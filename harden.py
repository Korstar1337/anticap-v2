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
    "startmenuexperiencehost.exe", "applicationframehost.exe", "anticapv2.exe",
)


def suspicious_reasons(name, cmd):
    """综合判定可疑监控特征：白名单只豁免进程名关键词，不豁免采集/抓屏命令行参数"""
    n = (name or "").lower()
    c = (cmd or "").lower()
    if "anticap" in c:
        return []
    reasons = []
    if n not in WHITELIST:
        for kw in SUSPICIOUS_NAMES:
            if kw in n:
                reasons.append(f"name~{kw}")
                break
    for kw in SUSPICIOUS_CMDLINE:
        if kw in c:
            reasons.append(f"cmd~{kw}")
            break
    return reasons


def _nonblack_pct(bits):
    """按 32bpp 像素 BGR 三通道统计非纯黑像素占比（不把 alpha 通道当成非黑）"""
    total_px = len(bits) // 4
    if not total_px:
        return 0.0
    nb = sum(1 for b, g, r in zip(bits[0::4], bits[1::4], bits[2::4]) if (b or g or r))
    return nb * 100.0 / total_px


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


def _printwindow_probe(hwnd):
    """用 PrintWindow 抓目标窗口（不受遮挡影响），返回 (非黑像素占比%, (w, h))"""
    import win32ui
    l, t, r, b = win32gui.GetWindowRect(hwnd)
    w, h = max(1, r - l), max(1, b - t)
    hwndDC = win32gui.GetWindowDC(hwnd)
    mfcDC = win32ui.CreateDCFromHandle(hwndDC)
    saveDC = mfcDC.CreateCompatibleDC()
    bmp = win32ui.CreateBitmap()
    bmp.CreateCompatibleBitmap(mfcDC, w, h)
    old_obj = saveDC.SelectObject(bmp)
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
        user32.PrintWindow.restype = wintypes.BOOL
        if not user32.PrintWindow(hwnd, saveDC.GetSafeHdc(), 0x00000002):  # PW_RENDERFULLCONTENT
            user32.PrintWindow(hwnd, saveDC.GetSafeHdc(), 0)
        bits = bmp.GetBitmapBits(True)
        return _nonblack_pct(bits), (w, h)
    finally:
        try:
            if old_obj:
                saveDC.SelectObject(old_obj)
        except Exception:
            pass
        win32gui.DeleteObject(bmp.GetHandle())
        saveDC.DeleteDC()
        mfcDC.DeleteDC()
        win32gui.ReleaseDC(hwnd, hwndDC)


def _set_aff_fast(hwnd, val):
    u.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
    u.SetWindowDisplayAffinity.restype = wintypes.BOOL
    if u.SetWindowDisplayAffinity(hwnd, val):
        time.sleep(0.08)
        a = wintypes.DWORD()
        if u.GetWindowDisplayAffinity(hwnd, ctypes.byref(a)) and a.value == val:
            return True
    return inject_shield.inject_set_affinity(hwnd, verify=True, value=val, quiet=True)


def _probe_screen_diff(hwnd):
    """差分判定：只临时暂停【本窗口】的常驻护盾线程，结束后恢复原始 affinity 与常驻状态。

    返回 (shielded: bool|None, 说明)
    """
    l, t, r, b = win32gui.GetWindowRect(hwnd)
    w, h = max(1, r - l), max(1, b - t)
    cx, cy = l + w // 4, t + h // 4
    cw, ch = max(1, w // 2), max(1, h // 2)

    aff = wintypes.DWORD()
    u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
    cur = aff.value
    if cur != WDA:
        return None, "当前未开护盾（affinity=%d），无需做差分判定" % cur

    _, pid = win32process.GetWindowThreadProcessId(hwnd)
    had_resident = inject_shield.has_live_resident(pid, hwnd)
    # 只停被测窗口上的常驻线程，绝不影响其它已保护窗口
    inject_shield.stop_resident(hwnds={hwnd})

    # 第二采样区（中心附近），避免单点被小型悬浮遮挡物覆盖造成假阴性
    cx2, cy2 = l + w * 3 // 8, t + h * 3 // 8
    cw2, ch2 = max(1, w // 4), max(1, h // 4)
    # 提升置顶顺序但不抢焦点
    u.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
                               ctypes.c_int, ctypes.c_int, wintypes.UINT]
    u.SetWindowPos(hwnd, wintypes.HWND(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010)
    u.RedrawWindow(hwnd, None, None, 0x0001 | 0x0004)  # RDW_INVALIDATE | RDW_UPDATENOW
    time.sleep(0.15)

    a1 = a1b = a2 = a2b = b""
    try:
        # 确保采样时护盾处于开启状态（差分开头只暂停常驻，不把已开的盾弄丢）
        _set_aff_fast(hwnd, cur)
        time.sleep(0.2)
        a1 = grab_screen_region(cx, cy, cw, ch)
        a1b = grab_screen_region(cx2, cy2, cw2, ch2)
        _set_aff_fast(hwnd, 0)
        u.RedrawWindow(hwnd, None, None, 0x0001 | 0x0004)
        time.sleep(0.35)
        a2 = grab_screen_region(cx, cy, cw, ch)
        a2b = grab_screen_region(cx2, cy2, cw2, ch2)
    finally:
        # 无论抓图是否异常，都恢复差分前的护盾状态与常驻线程
        try:
            if had_resident:
                inject_shield.inject_set_affinity(hwnd, verify=False, value=cur, resident=True, quiet=True)
            else:
                _set_aff_fast(hwnd, cur)
            time.sleep(0.2)
        except Exception:
            pass

    if a1 != a2 or a1b != a2b:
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
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            pid = p.info["pid"]
            if pid == os.getpid() or inject_shield.is_self_process(pid):
                continue
            name = (p.info["name"] or "").lower()
            cmd = " ".join(p.info["cmdline"] or []).lower()
            exe = (p.info["exe"] or "").lower()
            if "anticap" in exe:
                continue
            reasons = suspicious_reasons(name, cmd)
            if reasons:
                hits.append((2 * len(reasons), pid, p.info["name"],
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
            try:
                if aff.value == WDA and (inject_shield.has_live_resident(pid, hwnd)
                                         or inject_shield.get_resident_entry(pid, hwnd) is None):
                    done.add((pid, hwnd))
                    continue
                done.discard((pid, hwnd))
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
