#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
harden.py —— 对抗「对方也是 AI」的加固层
  probe   用 BitBlt 抓整个屏幕，检查受保护窗口区域是否真的全黑（验证 WDA 没被绕过）
  scan    扫描可疑采集/监控进程（关键词 + 模块 + 命令行 + 窗口标题）
  obf     分析混淆样本：熵 / base64 / PyInstaller / marshal+zlib / exec 链
  guard   循环守护：affinity 掉了就补注入（常驻线程），不重复注入
用法：
  python harden.py probe
  python harden.py scan
  python harden.py obf <文件>
  python harden.py guard [--interval 2000]
"""
import argparse
import base64
import ctypes
from ctypes import wintypes
import math
import os
import re
import sys
import time

import win32gui
import win32process
import psutil

import inject_shield

try:
    import dpi_aware
    dpi_aware.ensure_dpi_aware()
except Exception:
    pass

u = ctypes.WinDLL("user32", use_last_error=True)
g = ctypes.WinDLL("gdi32", use_last_error=True)
WDA = 0x11
TARGETS = ("deepseek harness", "msedge", "chrome", "firefox")

SUSPICIOUS_NAMES = (
    "capture", "screenshot", "screen", "record", "recorder", "monitor",
    "spy", "watch", "keylog", "logger", "tracker", "surveil", "observ",
    "snap", "grab",
)
# 命令行只匹配真正有采集含义的组合，避免 "capture" 这种词命中正常程序参数
SUSPICIOUS_CMDLINE = (
    "screenshot", "pyautogui", "imagegrab", "bitblt", "printwindow",
    "getwindowtext", "enumwindows", "keylog", "pynput", "getasynckeystate",
    "setwinevent", "py -m mss", "import mss", "pillow",
)
# 常见正常程序，不算采集软件
WHITELIST = (
    "deepseek harness.exe", "doubao.exe", "chrome.exe", "msedge.exe",
    "firefox.exe", "code.exe", "explorer.exe", "svchost.exe", "python.exe",
    "pythonw.exe", "powershell.exe", "cmd.exe", "conhost.exe", "dwm.exe",
    "searchapp.exe", "shellexperiencehost.exe", "textinputhost.exe",
    "startmenuexperiencehost.exe", "applicationframehost.exe",
)


def target_windows():
    """自适应选每个目标进程的主窗口（排除 50x45 小弹窗/工具栏）"""
    import winpick
    return winpick.pick_all_main(TARGETS)


def grab_screen_region(x, y, w, h):
    """用 BitBlt 抓屏幕某区域（模拟对方软件抓屏），返回 bytes"""
    hdc = u.GetDC(0)
    mem = g.CreateCompatibleDC(hdc)
    bmp = g.CreateCompatibleBitmap(hdc, w, h)
    g.SelectObject(mem, bmp)
    g.BitBlt(mem, 0, 0, w, h, hdc, x, y, 0x00CC0020)  # SRCCOPY
    # 取像素
    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG),
            ("biHeight", wintypes.LONG), ("biPlanes", wintypes.WORD),
            ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
            ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
            ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
            ("biClrImportant", wintypes.DWORD),
        ]
    bi = BITMAPINFOHEADER()
    bi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    bi.biWidth = w
    bi.biHeight = -h
    bi.biPlanes = 1
    bi.biBitCount = 32
    buf = ctypes.create_string_buffer(w * h * 4)
    g.GetDIBits(mem, bmp, 0, h, buf, ctypes.byref(bi), 0)
    g.DeleteObject(bmp)
    g.DeleteDC(mem)
    u.ReleaseDC(0, hdc)
    return buf.raw


def _is_covered(hwnd, x, y):
    """窗口在 (x,y) 是否被别的窗口盖住"""
    import ctypes as _c
    from ctypes import wintypes as _w
    uu = _c.WinDLL("user32", use_last_error=True)
    uu.WindowFromPoint.argtypes = [_w.POINT]
    uu.WindowFromPoint.restype = _w.HWND
    h = uu.WindowFromPoint(_w.POINT(x, y))
    if not h:
        return True
    # 取最顶层祖先（子控件也可能盖着）
    while True:
        parent = win32gui.GetParent(h)
        if not parent:
            break
        h = parent
    return h != hwnd


PW_RENDERFULLCONTENT = 0x00000002


def _printwindow_probe(hwnd):
    """用 PrintWindow 抓目标窗口（不受遮挡影响），返回 (非黑像素占比, 尺寸)。

    抓取标志：
      必须用 PW_RENDERFULLCONTENT(2)，不能用 0。
      Electron/Chromium 架构窗口（DeepSeek Harness、Edge、Chrome 等，类名
      Chrome_WidgetWin_*）的渲染不走传统 GDI 路径，PrintWindow(flag=0) 会
      返回 TRUE 但缓冲区全 0。实测 DSH：flag=0 非黑 0.00%，flag=2 非黑 100%。
      用 flag=0 会让「无护盾基线」永远判为全黑，T2 必然失败，
      也让「护盾后全黑」的判定失去意义（前后都是 0，无法区分）。

    统计口径：
      按【像素】统计（B/G/R 三通道全为 0 才算黑），不能按字节统计。
      GetBitmapBits 返回 BGRA，alpha 通道通常是 255；按字节统计会把
      「纯黑 + alpha=255」误判为 25% 非黑。实测护盾后按字节是 25.00%，
      按像素是 0.00%（全黑）。

    逐像素循环在 1941x1243 上约 0.09 秒，测试场景可接受。
    """
    import win32ui
    l, t, r, b = win32gui.GetWindowRect(hwnd)
    w, h = max(1, r - l), max(1, b - t)
    hwndDC = win32gui.GetWindowDC(hwnd)
    mfcDC = win32ui.CreateDCFromHandle(hwndDC)
    saveDC = mfcDC.CreateCompatibleDC()
    bmp = win32ui.CreateBitmap()
    bmp.CreateCompatibleBitmap(mfcDC, w, h)
    saveDC.SelectObject(bmp)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
    user32.PrintWindow.restype = wintypes.BOOL
    user32.PrintWindow(hwnd, saveDC.GetSafeHdc(), PW_RENDERFULLCONTENT)
    bits = bmp.GetBitmapBits(True)
    win32gui.DeleteObject(bmp.GetHandle())
    saveDC.DeleteDC()
    mfcDC.DeleteDC()
    win32gui.ReleaseDC(hwnd, hwndDC)

    n = len(bits) // 4
    if n == 0:
        return 0.0, (w, h)
    black = 0
    for i in range(0, len(bits) - 3, 4):
        if bits[i] == 0 and bits[i + 1] == 0 and bits[i + 2] == 0:
            black += 1
    return (n - black) * 100.0 / n, (w, h)


def _probe_screen_diff(hwnd):
    """差分判定：WDA_EXCLUDEFROMCAPTURE 的语义是「窗口从抓屏里消失」，
    抓屏看到的是它后面的桌面，所以不能看黑不黑，要对比开关护盾前后是否一致。

    返回 (shielded: bool|None, 说明)
    """
    import inject_shield
    l, t, r, b = win32gui.GetWindowRect(hwnd)
    w, h = max(1, r - l), max(1, b - t)
    cx, cy = l + w // 4, t + h // 4
    cw, ch = max(1, w // 2), max(1, h // 2)

    aff = wintypes.DWORD()
    u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
    cur = aff.value

    # 常驻线程会每 100ms 把 affinity 重设为 0x11，差分期间必须先停掉，
    # 否则"临时关护盾"立刻被改回，差分结果无意义
    inject_shield.stop_resident()

    # 采样1：当前状态（护盾开）
    a1 = grab_screen_region(cx, cy, cw, ch)
    # 采样2：临时关护盾
    inject_shield.inject_set_affinity(hwnd, verify=False, value=0)
    import time
    time.sleep(0.2)
    a2 = grab_screen_region(cx, cy, cw, ch)
    # 恢复到差分前的原始状态
    inject_shield.inject_set_affinity(hwnd, verify=False, value=cur)
    time.sleep(0.2)

    # WDA_EXCLUDEFROMCAPTURE 语义：窗口内容从抓屏中被排除，抓屏看到的是它后面的背景。
    # 所以 护盾开(a1)=背景、护盾关(a2)=窗口内容；两者【不同】才说明护盾真的把窗口排除了。
    if cur != WDA:
        return None, "当前未开护盾（affinity=%d），无需做差分判定" % cur
    if a1 != a2:
        return True, "开关护盾后抓屏内容不同 -> 护盾确实把窗口排除在抓屏之外（生效）"
    return False, "开关护盾后抓屏内容一致 -> 护盾未生效，窗口仍出现在抓屏里（可能被绕过！）"


def cmd_probe():
    wins = target_windows()
    if not wins:
        print("[probe] 没有目标窗口")
        return 1
    for hwnd, pid, name in wins:
        aff = wintypes.DWORD()
        u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
        print(f"[probe] {name} PID={pid} hwnd={hwnd} affinity={aff.value}")

        # 1) PrintWindow（窗口自身渲染）应全黑
        pct, (pw, ph) = _printwindow_probe(hwnd)
        print(f"        PrintWindow {pw}x{ph}: 非黑 {pct:.2f}% "
              f"-> {'全黑（护盾生效）' if pct < 0.5 else '有画面（护盾可能被绕过！）'}")

        # 2) 屏幕 BitBlt 差分判定（不依赖黑不黑）
        l, t, r, b = win32gui.GetWindowRect(hwnd)
        cx, cy = l + (r - l) // 4, t + (b - t) // 4
        if _is_covered(hwnd, cx, cy):
            print("        窗口被其他窗口遮挡，跳过屏幕差分判定")
            continue
        ok, msg = _probe_screen_diff(hwnd)
        print(f"        屏幕 BitBlt 差分: {msg}")
    return 0


def cmd_scan():
    print("[scan] 扫描可疑采集/监控进程 ...")
    hits = []
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "username"]):
        try:
            name = (p.info["name"] or "").lower()
            cmd = " ".join(p.info["cmdline"] or []).lower()
            exe = (p.info["exe"] or "").lower()
            if name in WHITELIST:
                continue
            if "anticap" in cmd or "anticap" in exe:
                continue
            score = 0
            reasons = []
            for kw in SUSPICIOUS_NAMES:
                if kw in name:
                    score += 2
                    reasons.append(f"name~{kw}")
                    break
            for kw in SUSPICIOUS_CMDLINE:
                if kw in cmd:
                    score += 2
                    reasons.append(f"cmd~{kw}")
                    break
            if score >= 2:
                hits.append((score, p.info["pid"], p.info["name"],
                             (p.info["exe"] or "")[:70], reasons))
        except Exception:
            pass
    hits.sort(reverse=True)
    if not hits:
        print("  未发现明显可疑进程")
    for score, pid, name, exe, reasons in hits[:20]:
        print(f"  [?] 评分={score} PID={pid:<6} {name:<24} {exe}")
        print(f"       理由: {', '.join(reasons)}")
    print(f"[scan] 共 {len(hits)} 个候选（评分≥2）")
    return 0


def shannon_entropy(data):
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    ent = 0.0
    for c in freq:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def cmd_obf(path):
    if not os.path.exists(path):
        print(f"[obf] 文件不存在: {path}")
        return 1
    data = open(path, "rb").read()
    print(f"[obf] 文件: {path}  大小: {len(data)}")
    print(f"[obf] 熵: {shannon_entropy(data[:2000000]):.3f} "
          f"(>7.2 通常表示加密/压缩/加壳)")
    low = data.lower()
    marks = []
    if b"pyinstaller" in low or b"mei" in low[:4096]:
        marks.append("PyInstaller")
    if b"nuitka" in low:
        marks.append("Nuitka")
    if b"electron" in low or b"app.asar" in low:
        marks.append("Electron")
    if b"py2exe" in low:
        marks.append("py2exe")
    if b"cx_freeze" in low:
        marks.append("cx_Freeze")
    if b"marshal" in low:
        marks.append("marshal")
    if b"zlib" in low or b"gzip" in low:
        marks.append("zlib/gzip")
    if b"exec(" in low or b"eval(" in low:
        marks.append("exec/eval")
    if b"base64" in low:
        marks.append("base64")
    if b".net" in low or b"mscoree" in low:
        marks.append(".NET")
    print(f"[obf] 特征: {', '.join(marks) if marks else '无明显打包/混淆特征'}")

    # base64 长串
    b64 = re.findall(rb"[A-Za-z0-9+/]{80,}={0,2}", data)
    if b64:
        print(f"[obf] 发现 {len(b64)} 段长 base64（最长 {max(len(x) for x in b64)} 字符）")
        try:
            sample = base64.b64decode(b64[0][:4000])
            print(f"        首段解码: {sample[:80]!r}")
        except Exception:
            pass

    # pyc 魔数 / 嵌入 python
    if b"pyc" in low or b"\x55\x0d\x0d\x0a" in data:
        print("[obf] 发现 .pyc 魔数（Python 字节码）")
    # 可疑 API 字符串
    api = re.findall(rb"(BitBlt|PrintWindow|GetWindowText[AW]?|EnumWindows|"
                     rb"GetForegroundWindow|SetWinEventHook|GetAsyncKeyState|"
                     rb"SetWindowsHookEx|ImageGrab|pyautogui|mss)", data)
    if api:
        from collections import Counter
        c = Counter(x.decode() for x in api)
        print("[obf] 采集类 API 字符串:")
        for k, v in c.most_common(12):
            print(f"        {k:<22} x{v}")
    return 0


def cmd_guard(interval=2000):
    print(f"[guard] 循环守护（间隔 {interval}ms）：affinity 掉了补常驻注入，不再重复注入")
    done = set()
    while True:
        wins = target_windows()
        for hwnd, pid, name in wins:
            aff = wintypes.DWORD()
            u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
            if aff.value == WDA:
                done.add((pid, hwnd))
                continue
            if (pid, hwnd) in done:
                done.discard((pid, hwnd))
            try:
                if inject_shield.inject_set_affinity(hwnd, verify=True, resident=True):
                    done.add((pid, hwnd))
                    print(f"[guard] 补装常驻护盾 {name} PID={pid} hwnd={hwnd}", flush=True)
            except Exception as e:
                print(f"[guard] 注入失败 {name}: {e}")
        time.sleep(interval / 1000.0)


def main():
    ap = argparse.ArgumentParser(description="对抗 AI 对手的加固层")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("probe")
    sub.add_parser("scan")
    p = sub.add_parser("obf"); p.add_argument("path")
    p2 = sub.add_parser("guard"); p2.add_argument("--interval", type=int, default=2000)
    a = ap.parse_args()
    if a.cmd == "probe":
        return cmd_probe()
    if a.cmd == "scan":
        return cmd_scan()
    if a.cmd == "obf":
        return cmd_obf(a.path)
    if a.cmd == "guard":
        return cmd_guard(a.interval)
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
