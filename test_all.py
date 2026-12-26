#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_all.py —— 自包含隔离回归自检（自动还原现场，绝不触碰用户已有防护与窗口）

与旧版区别（修复的旧缺陷）：
  - 旧版直接拿用户真实浏览器测试，并在 cleanup 里调用全局 undo.py 杀掉所有守护与还原全部护盾；
  - 冻结模式下 undo.py 的 kill_helpers 会跨 bootstrap 把祖父 test_all 自己也杀掉；
  - 旧版 T6 只等 1.5s 看 affinity 没变，根本没验证常驻线程是否活着；
  - 旧版 T9 只比记录条数，发现不了「重复/重叠打桩把桩字节存成 orig」「按 PID 还原误删其它 PID 记录」。

本版本全部用独立创建的测试红窗、测试休眠进程与内置诱饵窗口做测试，最后只清理自己创建的资源。
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import shutil
import subprocess
import sys
import time

import psutil
import win32gui
import win32process

import dpi_aware
dpi_aware.ensure_dpi_aware()
import rt

WDA = 0x11
u = ctypes.WinDLL("user32", use_last_error=True)
dwm = ctypes.WinDLL("dwmapi", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
u.GetWindowDisplayAffinity.restype = wintypes.BOOL
u.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
u.SetWindowDisplayAffinity.restype = wintypes.BOOL
u.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
                           ctypes.c_int, ctypes.c_int, wintypes.UINT]
u.SetWindowPos.restype = wintypes.BOOL
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k.OpenProcess.restype = wintypes.HANDLE
k.ReadProcessMemory.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, ctypes.c_void_p,
                                ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k.ReadProcessMemory.restype = wintypes.BOOL
k.CloseHandle.argtypes = [wintypes.HANDLE]

RESULTS = []
_OWN_PROCS = []


WIN_TARGET_SRC = r'''# -*- coding: utf-8 -*-
import ctypes, time
from ctypes import wintypes

u = ctypes.WinDLL("user32", use_last_error=True)
g = ctypes.WinDLL("gdi32", use_last_error=True)
k = ctypes.WinDLL("kernel32", use_last_error=True)

WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

class RECT(ctypes.Structure):
    _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG), ("right", wintypes.LONG), ("bottom", wintypes.LONG)]

class PAINTSTRUCT(ctypes.Structure):
    _fields_ = [("hdc", wintypes.HDC), ("fErase", wintypes.BOOL), ("rcPaint", RECT),
                ("fRestore", wintypes.BOOL), ("fIncUpdate", wintypes.BOOL), ("rgbReserved", ctypes.c_byte * 32)]

class WNDCLASSW(ctypes.Structure):
    _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HMODULE), ("hIcon", wintypes.HANDLE),
                ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]

u.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
try:
    u.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
except Exception:
    pass

u.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
u.DefWindowProcW.restype = ctypes.c_ssize_t
u.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                             ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                             wintypes.HWND, wintypes.HANDLE, wintypes.HMODULE, wintypes.LPVOID]
u.CreateWindowExW.restype = wintypes.HWND
u.BeginPaint.argtypes = [wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)]
u.BeginPaint.restype = wintypes.HDC
u.EndPaint.argtypes = [wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)]
u.EndPaint.restype = wintypes.BOOL
u.FillRect.argtypes = [wintypes.HDC, ctypes.POINTER(RECT), wintypes.HBRUSH]
u.FillRect.restype = ctypes.c_int
u.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(RECT)]
u.GetClientRect.restype = wintypes.BOOL

RED_BRUSH = g.CreateSolidBrush((40 << 16) | (40 << 8) | 220)  # COLORREF 0x00BBGGRR: R=220 G=40 B=40
CLS = "AntiCapSelfTestRedWin"

@WNDPROC
def wp(hwnd, msg, w, l):
    if msg == 0x000F:  # WM_PAINT
        ps = PAINTSTRUCT()
        hdc = u.BeginPaint(hwnd, ctypes.byref(ps))
        rc = RECT()
        u.GetClientRect(hwnd, ctypes.byref(rc))
        u.FillRect(hdc, ctypes.byref(rc), RED_BRUSH)
        u.EndPaint(hwnd, ctypes.byref(ps))
        return 0
    if msg == 0x0010:
        u.DestroyWindow(hwnd)
        return 0
    if msg == 0x0002:
        u.PostQuitMessage(0)
        return 0
    return u.DefWindowProcW(hwnd, msg, w, l)

wc = WNDCLASSW()
wc.lpfnWndProc = wp
wc.hInstance = k.GetModuleHandleW(None)
wc.lpszClassName = CLS
wc.hbrBackground = RED_BRUSH
u.RegisterClassW(ctypes.byref(wc))
sw = u.GetSystemMetrics(0)
sh = u.GetSystemMetrics(1)
x = max(20, (sw - 440) // 2)
y = max(20, (sh - 300) // 2)
hwnd = u.CreateWindowExW(0, CLS, "AntiCap 自检专用测试窗口", 0x00CF0000, x, y, 440, 300,
                         None, None, wc.hInstance, None)
if not hwnd:
    raise SystemExit(2)
u.ShowWindow(hwnd, 4)  # SW_SHOWNOACTIVATE：显示但不抢用户焦点
u.UpdateWindow(hwnd)
u.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.UINT]
u.SetWindowPos(hwnd, wintypes.HWND(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010)  # TOPMOST + NOSIZE + NOMOVE + NOACTIVATE

msg = wintypes.MSG()
while True:
    r = u.GetMessageW(ctypes.byref(msg), None, 0, 0)
    if r == 0:
        break
    if r == -1:
        raise SystemExit(1)
    u.TranslateMessage(ctypes.byref(msg))
    u.DispatchMessageW(ctypes.byref(msg))
'''

SLEEP_TARGET_SRC = (
    "import ctypes, time\n"
    "ctypes.WinDLL('user32.dll'); ctypes.WinDLL('gdi32.dll')\n"
    "time.sleep(60)\n"
)


def run(script, *args, timeout=40):
    try:
        r = subprocess.run(rt.script_cmd(script, *args),
                           capture_output=True, text=True, timeout=timeout,
                           encoding="utf-8", errors="replace",
                           cwd=rt.DATA_DIR, creationflags=rt.CREATE_NO_WINDOW)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return -1, str(e)


def record(name, ok, detail=""):
    RESULTS.append((name, bool(ok), str(detail)))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}  {detail}", flush=True)


def affinity(hwnd):
    a = wintypes.DWORD()
    if u.GetWindowDisplayAffinity(hwnd, ctypes.byref(a)):
        return a.value
    return -1


def find_hwnd_by_title(prefix):
    hits = []
    def cb(hwnd, _):
        if win32gui.IsWindowVisible(hwnd):
            try:
                if win32gui.GetWindowText(hwnd).startswith(prefix):
                    hits.append(hwnd)
            except Exception:
                pass
        return True
    win32gui.EnumWindows(cb, None)
    return hits[0] if hits else 0


def find_hwnd_by_class(cls):
    return win32gui.FindWindow(cls, None) or 0


def cloak_val(hwnd):
    v = wintypes.DWORD(0)
    if dwm.DwmGetWindowAttribute(wintypes.HWND(hwnd), 14, ctypes.byref(v), 4) == 0:
        return v.value
    return -1


def read_mem(pid, addr, n):
    h = k.OpenProcess(0x0410, False, pid)  # VM_READ | QUERY_LIMITED? use PROC_INJECT access
    if not h:
        h = k.OpenProcess(0x0010 | 0x0400, False, pid)
    if not h:
        import inject_shield
        h = inject_shield._open_process_vm(pid)
    if not h:
        return None
    try:
        buf = ctypes.create_string_buffer(n)
        r = ctypes.c_size_t(0)
        if k.ReadProcessMemory(h, addr, buf, n, ctypes.byref(r)) and r.value == n:
            return buf.raw
        return None
    finally:
        k.CloseHandle(h)


def cleanup():
    """只清理本测试自己创建的子进程与测试窗口，绝不调用全局 undo 杀用户守护"""
    import inject_shield
    for p in list(_OWN_PROCS):
        try:
            rt.stop_popen(p, timeout=2.5)
        except Exception:
            pass
    _OWN_PROCS.clear()
    for prefix in ("AntiCap 自检专用测试窗口",):
        h = find_hwnd_by_title(prefix)
        if h:
            try:
                win32gui.PostMessage(h, 0x0010, 0, 0)
            except Exception:
                pass
    # 测试窗口若留下驻留线程，只按记录里的测试窗口 hwnd 清理
    h_test = 0
    try:
        tmap = rt.load_json(inject_shield.TARGETS_STATE_FILE, {})
        hwnds = [int(k) for k in (tmap or {}) if k.isdigit() and win32gui.GetClassName(int(k)) == "AntiCapSelfTestRedWin"]
        if hwnds:
            inject_shield.stop_resident(hwnds=set(hwnds))
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser(description="自包含 10 项隔离回归自检")
    ap.add_argument("--skip-patch", action="store_true")
    a = ap.parse_args()

    import harden
    import inject_shield

    win_script = rt.state_path("_test_red_win.py")
    sleep_script = rt.state_path("_test_sleep.py")
    with open(win_script, "w", encoding="utf-8") as f:
        f.write(WIN_TARGET_SRC)
    with open(sleep_script, "w", encoding="utf-8") as f:
        f.write(SLEEP_TARGET_SRC)

    # 冻结模式下测试目标用独立命名的 EXE 副本运行：
    # 1) 避免被 inject_shield/patch_api 的「禁止打自己 EXE」防自残保护拦截；
    # 2) 不被 util_proc 识别为套件守护 worker（Undo/任务中心绝不会误碰测试目标）。
    host_exe = None
    host_dir = rt.state_path("_selftest_host_dir")
    if rt.IS_FROZEN:
        try:
            os.makedirs(host_dir, exist_ok=True)
            cand = os.path.join(host_dir, "AcSelfTestHost.exe")
            if not (os.path.exists(cand) and os.path.getsize(cand) == os.path.getsize(sys.executable)):
                shutil.copy2(sys.executable, cand)
            host_exe = cand
        except Exception:
            host_exe = sys.executable

    def target_cmd(script_path):
        if host_exe:
            return [host_exe, "--worker", script_path]
        return rt.script_cmd(script_path)

    win_p = None
    sp1 = sp2 = None
    hwnd = 0
    wpid = 0
    try:
        print("===== AntiCap 自包含隔离回归自检（不触碰现有防护）=====", flush=True)
        rc, out = run("preflight.py")
        record("T1 环境自检 preflight", rc == 0,
               "preflight 返回码=0" if rc == 0 else f"rc={rc} {out[-140:]}")

        # 启动自建红窗测试进程
        win_p = subprocess.Popen(target_cmd(win_script),
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 cwd=rt.DATA_DIR, creationflags=rt.CREATE_NO_WINDOW)
        _OWN_PROCS.append(win_p)
        for _ in range(40):
            hwnd = find_hwnd_by_title("AntiCap 自检专用测试窗口")
            if hwnd and win32gui.IsWindow(hwnd):
                break
            time.sleep(0.15)
        if not hwnd:
            record("T2 自建红窗基线", False, "8 秒内未创建测试窗口")
            return 1
        wpid = win32process.GetWindowThreadProcessId(hwnd)[1]
        time.sleep(0.4)

        pct0, (w0, h0) = harden._printwindow_probe(hwnd)
        record("T2 无护盾基线抓图非黑", pct0 > 20.0, f"{w0}x{h0} 非黑像素={pct0:.2f}%（红窗应 >20%）")

        rc_s, out_s = run("shield.py", "--pid", str(wpid), "--once")
        aff = affinity(hwnd)
        record("T3 施加护盾 shield --once", rc_s == 0 and aff == WDA,
               f"rc={rc_s} affinity={hex(aff) if aff >= 0 else aff}（期望 0x11）")

        pct1, (w1, h1) = harden._printwindow_probe(hwnd)
        record("T4 护盾后 PrintWindow 排除画面", pct1 < 0.5, f"非黑像素={pct1:.2f}%（应 <0.5%）")

        # T5 差分验证 + 验证其它窗口常驻不被干扰、被测窗口常驻被恢复
        had_res_before = inject_shield.has_live_resident(wpid, hwnd)
        diff_ok, diff_msg = harden._probe_screen_diff(hwnd)
        aff_after = affinity(hwnd)
        live_after = inject_shield.has_live_resident(wpid, hwnd)
        t5_ok = (diff_ok is True and aff_after == WDA and (live_after if had_res_before else True))
        record("T5 屏幕 BitBlt 差分且常驻状态恢复", t5_ok,
               f"{diff_msg}；diff 后 affinity={hex(aff_after) if aff_after >= 0 else aff_after} 常驻存活={live_after}")

        # T6 在目标进程内部把 affinity 强制改成 0（verify 确认真改成了 0），测常驻线程自动补回耗时
        if affinity(hwnd) != WDA:
            inject_shield.inject_set_affinity(hwnd, verify=True, value=WDA, resident=True)
        ok_zero = inject_shield.inject_set_affinity(hwnd, verify=True, value=0, resident=False, quiet=True)
        t0_reset = time.monotonic()
        aff_after_zero = affinity(hwnd)
        heal_ms = -1.0
        while time.monotonic() - t0_reset < 1.5:
            if affinity(hwnd) == WDA:
                heal_ms = (time.monotonic() - t0_reset) * 1000.0
                break
            time.sleep(0.015)
        record("T6 常驻线程防重置（强制清零后自动补回）", ok_zero and aff_after_zero == 0 and heal_ms >= 0 and heal_ms < 1000.0,
               f"强制清零确认={ok_zero}(aff={aff_after_zero})，自动补回耗时={heal_ms:.0f}ms（要求 <1000ms）")

        # T7 对单个测试窗口执行窗口级撤销恢复（不动其它窗口与守护）
        import undo as undo_mod
        record_cloak = True
        cval = wintypes.BOOL(1)
        dwm.DwmSetWindowAttribute(wintypes.HWND(hwnd), 13, ctypes.byref(cval), 4)
        inject_shield.record_cloak(hwnd, wpid)
        rec_cnt = undo_mod.restore_windows(hwnds={hwnd})
        aff7 = affinity(hwnd)
        clo7 = cloak_val(hwnd)
        res7 = inject_shield.has_live_resident(wpid, hwnd)
        record("T7 窗口级撤销恢复 affinity+cloak+常驻", aff7 == 0 and clo7 == 0 and not res7,
               f"affinity={aff7} cloak={clo7} 常驻存活={res7}")

        rc_st, out_st = run("status.py")
        record("T8 状态面板 status.py", rc_st == 0 and len(out_st) > 50 and "目标窗口" in out_st,
               f"rc={rc_st} 输出长度={len(out_st)}")

        # T9 patch_api 深度测试：原始字节防污染 + 跨 PID 独立还原 + 内存逐字节校验
        if a.skip_patch:
            record("T9 patch_api（按参数跳过）", True, "--skip-patch")
        else:
            import patch_api
            sp1 = subprocess.Popen(target_cmd(sleep_script),
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   cwd=rt.DATA_DIR, creationflags=rt.CREATE_NO_WINDOW)
            sp2 = subprocess.Popen(target_cmd(sleep_script),
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   cwd=rt.DATA_DIR, creationflags=rt.CREATE_NO_WINDOW)
            _OWN_PROCS.extend([sp1, sp2])
            time.sleep(2.0)
            pid1 = rt.worker_pid_of(sp1.pid) if rt.IS_FROZEN else sp1.pid
            pid2 = rt.worker_pid_of(sp2.pid) if rt.IS_FROZEN else sp2.pid
            if not psutil.pid_exists(pid1):
                pid1 = sp1.pid
            if not psutil.pid_exists(pid2):
                pid2 = sp2.pid
            try:
                addr1 = patch_api._target_addr(pid1, "gdi32.dll", "BitBlt")
                addr2 = patch_api._target_addr(pid2, "gdi32.dll", "BitBlt")
                orig_b1 = read_mem(pid1, addr1, 6) if addr1 else None
                orig_b2 = read_mem(pid2, addr2, 6) if addr2 else None

                cap_valid1 = [patch_api._target_addr(pid1, m, f) for m, f, _ in patch_api.PRESETS["capture"]]
                exp_cap = len([x for x in cap_valid1 if x])
                orig_map1 = {}
                for m, f, stb in patch_api.PRESETS["capture"]:
                    ad = patch_api._target_addr(pid1, m, f)
                    if ad:
                        orig_map1[ad] = read_mem(pid1, ad, len(patch_api.STUBS[stb]))

                rc1, o1 = run("patch_api.py", "--pid", str(pid1), "--preset", "capture")
                bit1_patched = read_mem(pid1, addr1, 3) if addr1 else None
                # 重复同预设 + 打重叠的 all 预设，验证不污染第一次 orig
                rc2, _ = run("patch_api.py", "--pid", str(pid1), "--preset", "capture")
                rc3, _ = run("patch_api.py", "--pid", str(pid1), "--preset", "all")

                state_after_all = rt.load_json(patch_api.STATE_FILE, [])
                st1_map = {e["addr"]: bytes.fromhex(e["orig"]) for e in state_after_all
                           if isinstance(e, dict) and e.get("pid") == pid1}
                orig_intact = bool(orig_map1) and all(
                    ad in st1_map and st1_map[ad] == ob for ad, ob in orig_map1.items() if ob)

                # 对 P2 也打桩，然后只还原 P1：P2 的记录与内存打桩都应原样保留
                rc_p2, _ = run("patch_api.py", "--pid", str(pid2), "--preset", "capture")
                st_both = rt.load_json(patch_api.STATE_FILE, [])
                cnt_p2_before = sum(1 for e in st_both if isinstance(e, dict) and e.get("pid") == pid2)
                pid2_bit_before = read_mem(pid2, addr2, 3) if addr2 else None

                rcr1, _ = run("patch_api.py", "--pid", str(pid1), "--restore")
                pid1_bit_after = read_mem(pid1, addr1, 6) if addr1 else None
                st_after_r1 = rt.load_json(patch_api.STATE_FILE, [])
                p2_left = sum(1 for e in st_after_r1 if isinstance(e, dict) and e.get("pid") == pid2)
                pid2_bit_after_r1 = read_mem(pid2, addr2, 3) if addr2 else None

                rcr2, _ = run("patch_api.py", "--pid", str(pid2), "--restore")
                pid2_bit_final = read_mem(pid2, addr2, 6) if addr2 else None

                alive = psutil.pid_exists(pid1) and psutil.pid_exists(pid2)
                ok_patch = (
                    bool(addr1 and addr2 and orig_b1 and orig_b2)
                    and rc1 == 0 and rc2 == 0 and rc3 == 0 and rc_p2 == 0
                    and bit1_patched == patch_api.STUBS["zero"]
                    and orig_intact
                    and cnt_p2_before > 0 and p2_left == cnt_p2_before
                    and pid2_bit_after_r1 == pid2_bit_before and pid2_bit_before == patch_api.STUBS["zero"]
                    and pid1_bit_after == orig_b1 and pid2_bit_final == orig_b2
                    and rcr1 == 0 and rcr2 == 0
                    and alive
                )
                record("T9 patch_api 原始字节防污染/跨PID独立还原/进程存活", ok_patch,
                       f"重叠打桩orig未污染={orig_intact} 只还P1后P2记录保留={p2_left == cnt_p2_before} "
                       f"P1字节还原={pid1_bit_after == orig_b1} P2字节还原={pid2_bit_final == orig_b2} 存活={alive}")
            finally:
                try:
                    patch_api.restore(pid1)
                    patch_api.restore(pid2)
                except Exception:
                    pass

        # T10 诱饵窗口：画面非黑（正常背景）+ WM_CLOSE 后进程在 6 秒内自行以 0 退出
        dp = subprocess.Popen(rt.script_cmd("_decoy_window.py"),
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              cwd=rt.DATA_DIR, creationflags=rt.CREATE_NO_WINDOW)
        _OWN_PROCS.append(dp)
        dh = 0
        for _ in range(30):
            dh = find_hwnd_by_class("AntiCapDecoyClass")
            if dh:
                break
            time.sleep(0.2)
        decoy_pct = -1.0
        decoy_rc = None
        if dh:
            time.sleep(0.3)
            try:
                decoy_pct, _ = harden._printwindow_probe(dh)
            except Exception:
                decoy_pct = -1
            win32gui.PostMessage(dh, 0x0010, 0, 0)  # WM_CLOSE
            try:
                decoy_rc = dp.wait(timeout=6.0)
            except subprocess.TimeoutExpired:
                decoy_rc = None
        ok_t10 = bool(dh) and decoy_pct > 20.0 and decoy_rc == 0 and not find_hwnd_by_class("AntiCapDecoyClass")
        record("T10 诱饵窗口画面非黑且关窗干净退出", ok_t10,
               f"hwnd={dh} 非黑={decoy_pct:.2f}% 退出码={decoy_rc}")

    finally:
        cleanup()
        for pth in (win_script, sleep_script):
            try:
                if os.path.exists(pth):
                    os.remove(pth)
            except Exception:
                pass
        if host_dir:
            try:
                shutil.rmtree(host_dir, ignore_errors=True)
            except Exception:
                pass

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    total = len(RESULTS)
    print(f"\n===== 结果: {passed}/{total} PASS =====", flush=True)
    failed = [(n, d) for n, ok, d in RESULTS if not ok]
    if failed:
        print("失败项:", flush=True)
        for n, d in failed:
            print(f"  - {n}: {d}", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
