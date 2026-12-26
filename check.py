#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
check.py —— 反制效果自检
1) 统计可见窗口中带 WDA_EXCLUDEFROMCAPTURE(0x11) 的数量
2) 用 PrintWindow 抓第一个受保护窗口检查非黑像素比例
3) 打印当前前台窗口标题（辅助看标题迷雾是否生效）
用法：python check.py [pid]
"""
import ctypes
from ctypes import wintypes
import os
import sys

import win32gui
import win32process

try:
    import dpi_aware
    dpi_aware.ensure_dpi_aware()
except Exception:
    pass

user32 = ctypes.WinDLL("user32", use_last_error=True)
user32.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowDisplayAffinity.restype = wintypes.BOOL
WDA_EXCLUDEFROMCAPTURE = 0x11


def main():
    target_pid = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 0
    protected = []
    all_visible = 0

    def cb(hwnd, _):
        nonlocal all_visible
        if not win32gui.IsWindowVisible(hwnd):
            return True
        all_visible += 1
        aff = wintypes.DWORD()
        ok = user32.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
        pid = win32process.GetWindowThreadProcessId(hwnd)[1]
        if ok and aff.value == WDA_EXCLUDEFROMCAPTURE:
            if not target_pid or pid == target_pid:
                protected.append((hwnd, pid, win32gui.GetWindowText(hwnd)))
        return True

    win32gui.EnumWindows(cb, None)
    print(f"[check] 可见窗口 {all_visible} 个，已加 WDA_EXCLUDEFROMCAPTURE 护盾 {len(protected)} 个")
    for hwnd, pid, title in protected[:10]:
        print(f"  hwnd={hwnd} pid={pid} title={title!r}")

    if protected:
        import harden
        hwnd = protected[0][0]
        try:
            pct, (w, h) = harden._printwindow_probe(hwnd)
            print(f"[check] PrintWindow 抓 {w}x{h}: 非黑像素比例 {pct:.2f}% "
                  f"({'全黑/被排除，反制生效' if pct < 0.5 else '有画面，护盾未覆盖此窗口'})")
        except Exception as e:
            print(f"[check] PrintWindow 测试异常: {e}")

    fg = win32gui.GetForegroundWindow()
    print(f"[check] 当前前台窗口: pid={win32process.GetWindowThreadProcessId(fg)[1]} "
          f"title={win32gui.GetWindowText(fg)!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
