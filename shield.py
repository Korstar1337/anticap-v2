#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
shield.py —— 窗口防截图护盾（通用版，自动处理 UIPI 拒绝）

原理：对每个目标窗口调用 SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)，
      使 GDI BitBlt / PrintWindow / Desktop Duplication / DWM 缩略图抓到的区域全黑。
      叠加 DWMWA_CLOAK 让窗口从合成输出中消失。

重要：对浏览器/AI 这类高完整性窗口，本进程直接调用会返回 error=5 (UIPI 拒绝)。
      本脚本检测到 error=5 时自动回落到远程注入（inject_shield），
      让目标进程自己给自己设护盾，并且每个窗口只注入一次（常驻线程）。

用法：
  python shield.py                     保护当前所有可见顶层窗口
  python shield.py --pid 1234          只保护指定 PID 的窗口
  python shield.py --name notepad      保护进程名含 notepad 的窗口
  python shield.py --cloak             叠加 DWM 隐藏
  python shield.py --interval 300      重设周期毫秒，默认 500
  python shield.py --no-inject         禁用 error=5 时的注入回落
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import sys
import time

try:
    import dpi_aware
    dpi_aware.ensure_dpi_aware()
except Exception:
    pass

user32 = ctypes.WinDLL("user32", use_last_error=True)
dwmapi = ctypes.WinDLL("dwmapi", use_last_error=True)

WDA_NONE = 0x00000000
WDA_MONITOR = 0x00000001
WDA_EXCLUDEFROMCAPTURE = 0x00000011
DWMWA_CLOAK = 13
ERROR_ACCESS_DENIED = 5

WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
user32.SetWindowDisplayAffinity.restype = wintypes.BOOL
user32.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowDisplayAffinity.restype = wintypes.BOOL
user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]

try:
    import psutil
except ImportError:
    psutil = None

try:
    import inject_shield
except ImportError:
    inject_shield = None


def proc_name(pid):
    if not psutil:
        return ""
    try:
        return psutil.Process(pid).name().lower()
    except Exception:
        return ""


def parse_names(name):
    return [n.strip().lower() for n in name.split(",") if n.strip()]


def make_filter(args):
    import rt
    names = parse_names(args.name)
    include_self = bool(getattr(args, "include_self", False))

    def ok(hwnd, pid):
        if pid == os.getpid():
            return False
        if not include_self and rt.is_own_gui_proc(proc_name(pid)):
            return False
        if args.pid and pid != args.pid:
            return False
        if names and not any(n in proc_name(pid) for n in names):
            return False
        return True
    return ok


def apply_once(args, filt, injected):
    """返回 (新设数, 命中数, 注入回落数, 失败数)"""
    st = {"n": 0, "eligible": 0, "injected": 0, "failed": 0}

    @WNDENUMPROC
    def cb(hwnd, lparam):
        if not user32.IsWindowVisible(hwnd):
            return True
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not filt(hwnd, pid.value):
            return True
        st["eligible"] += 1

        aff = wintypes.DWORD()
        if user32.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff)):
            if aff.value == WDA_EXCLUDEFROMCAPTURE:
                injected.add((pid.value, hwnd))
                return True

        ctypes.set_last_error(0)
        r = user32.SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)
        err = ctypes.get_last_error()
        if r:
            st["n"] += 1
        else:
            # UIPI 拒绝：高完整性窗口必须让目标进程自己设
            if err == ERROR_ACCESS_DENIED and inject_shield and not args.no_inject:
                key = (pid.value, hwnd)
                if key not in injected:
                    try:
                        if inject_shield.inject_set_affinity(hwnd, verify=False, resident=True):
                            injected.add(key)
                            st["injected"] += 1
                            print(f"  [shield] error=5 -> 已回落注入 {proc_name(pid.value)} "
                                  f"PID={pid.value} hwnd={hwnd}", flush=True)
                    except Exception as e:
                        print(f"  [x] 注入回落失败: {e}")
            else:
                st["failed"] += 1

        if args.cloak:
            cloak = wintypes.BOOL(1)
            dwmapi.DwmSetWindowAttribute(hwnd, DWMWA_CLOAK, ctypes.byref(cloak),
                                         ctypes.sizeof(cloak))
        return True

    user32.EnumWindows(cb, 0)
    return st["n"], st["eligible"], st["injected"], st["failed"]


def main():
    ap = argparse.ArgumentParser(description="窗口防截图护盾")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--name", default="")
    ap.add_argument("--cloak", action="store_true")
    ap.add_argument("--interval", type=int, default=500)
    ap.add_argument("--no-inject", action="store_true",
                    help="禁用 error=5 时的远程注入回落")
    ap.add_argument("--include-self", action="store_true",
                    help="连本控制台面板一起加护盾（默认跳过面板）")
    args = ap.parse_args()

    filt = make_filter(args)
    injected = set()
    print(f"[shield] pid={args.pid} name={args.name!r} cloak={args.cloak} "
          f"interval={args.interval}ms no_inject={args.no_inject}")
    print("[shield] 运行中，Ctrl+C 退出。被保护窗口对 BitBlt/PrintWindow/桌面复制均呈全黑。")
    tick = 0
    try:
        while True:
            n, eligible, inj, failed = apply_once(args, filt, injected)
            tick += 1
            if tick == 1 or tick % 20 == 0:
                print(f"[shield] 心跳#{tick} 命中 {eligible} 个（新设 {n}，"
                      f"注入回落 {inj}，失败 {failed}）", flush=True)
            time.sleep(args.interval / 1000.0)
    except KeyboardInterrupt:
        print("\n[shield] 已退出。")


if __name__ == "__main__":
    main()
