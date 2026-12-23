#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
check.py —— 反制效果自检
1) 读回所有可见窗口的 GetWindowDisplayAffinity，统计受保护数量
2) 用 PrintWindow 抓一个受保护窗口，检查像素是否全黑（0 亮度）
3) 列出当前前台窗口标题，确认是否已是诱饵
用法：python check.py [pid]
"""
import ctypes
from ctypes import wintypes
import sys

import win32gui
import win32process
import win32ui
import win32con

try:
    import dpi_aware
    dpi_aware.ensure_dpi_aware()
except Exception:
    pass

user32 = ctypes.WinDLL("user32", use_last_error=True)
user32.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
user32.PrintWindow.restype = wintypes.BOOL
WDA_EXCLUDEFROMCAPTURE = 0x11

target_pid = int(sys.argv[1]) if len(sys.argv) > 1 else 0
protected = []
all_visible = 0


def cb(hwnd, _):
    global all_visible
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
    hwnd = protected[0][0]
    try:
        l, t, r, b = win32gui.GetWindowRect(hwnd)
        w, h = max(1, r - l), max(1, b - t)
        hwndDC = win32gui.GetWindowDC(hwnd)
        mfcDC = win32ui.CreateDCFromHandle(hwndDC)
        saveDC = mfcDC.CreateCompatibleDC()
        bmp = win32ui.CreateBitmap()
        bmp.CreateCompatibleBitmap(mfcDC, w, h)
        saveDC.SelectObject(bmp)
        # 必须用 PW_RENDERFULLCONTENT(2)：Electron/Chromium 架构窗口用 flag=0
        # 会返回 TRUE 但缓冲区全 0，无法区分「护盾生效」与「根本抓不到内容」。
        user32.PrintWindow(hwnd, saveDC.GetSafeHdc(), 0x00000002)
        bits = bmp.GetBitmapBits(True)
        # 按【像素】统计：BGRA 的 alpha 通道通常为 255，按字节统计会把
        # 「纯黑 + alpha=255」误判为 25% 非黑。B/G/R 三通道全为 0 才算黑。
        npx = len(bits) // 4
        black = 0
        for i in range(0, len(bits) - 3, 4):
            if bits[i] == 0 and bits[i + 1] == 0 and bits[i + 2] == 0:
                black += 1
        nonblack = npx - black
        print(f"[check] PrintWindow 抓 {w}x{h}: 非黑像素 {nonblack}/{npx} "
              f"({'全黑，反制生效' if nonblack == 0 else '有画面，护盾未覆盖此窗口'})")
        win32gui.DeleteObject(bmp.GetHandle())
        saveDC.DeleteDC(); mfcDC.DeleteDC()
        win32gui.ReleaseDC(hwnd, hwndDC)
    except Exception as e:
        print(f"[check] PrintWindow 测试异常: {e}")

fg = win32gui.GetForegroundWindow()
print(f"[check] 当前前台窗口: pid={win32process.GetWindowThreadProcessId(fg)[1]} "
      f"title={win32gui.GetWindowText(fg)!r}")
