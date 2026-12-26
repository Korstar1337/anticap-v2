# -*- coding: utf-8 -*-
"""诱饵窗口：纯 ctypes 原生 Win32 窗口（正常浅色窗口底色 + 伪系统资源列表文本，关窗即正常退出）"""
import ctypes
import random
import time
from ctypes import wintypes

u = ctypes.WinDLL("user32", use_last_error=True)
k = ctypes.WinDLL("kernel32", use_last_error=True)

WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT,
                             wintypes.WPARAM, wintypes.LPARAM)

WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_TIMER = 0x0113
WM_PAINT = 0x000F
WM_ERASEBKGND = 0x0014
WM_QUIT = 0x0012
COLOR_WINDOW = 5
DT_LEFT = 0x0000
DT_TOP = 0x0000
FW_NORMAL = 400


class RECT(ctypes.Structure):
    _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG),
                ("right", wintypes.LONG), ("bottom", wintypes.LONG)]


class PAINTSTRUCT(ctypes.Structure):
    _fields_ = [("hdc", wintypes.HDC), ("fErase", wintypes.BOOL),
                ("rcPaint", RECT), ("fRestore", wintypes.BOOL),
                ("fIncUpdate", wintypes.BOOL), ("rgbReserved", ctypes.c_byte * 32)]


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT), ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HMODULE), ("hIcon", wintypes.HANDLE),
        ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR),
    ]


u.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
u.DefWindowProcW.restype = ctypes.c_ssize_t
u.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                             ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                             wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
u.CreateWindowExW.restype = wintypes.HWND
u.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
u.RegisterClassW.restype = wintypes.ATOM
u.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
u.ShowWindow.restype = wintypes.BOOL
u.UpdateWindow.argtypes = [wintypes.HWND]
u.UpdateWindow.restype = wintypes.BOOL
u.SetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPCWSTR]
u.SetWindowTextW.restype = wintypes.BOOL
u.SetTimer.argtypes = [wintypes.HWND, ctypes.c_size_t, wintypes.UINT, ctypes.c_void_p]
u.SetTimer.restype = ctypes.c_size_t
u.KillTimer.argtypes = [wintypes.HWND, ctypes.c_size_t]
u.KillTimer.restype = wintypes.BOOL
u.DestroyWindow.argtypes = [wintypes.HWND]
u.DestroyWindow.restype = wintypes.BOOL
u.PostQuitMessage.argtypes = [ctypes.c_int]
u.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
u.GetMessageW.restype = ctypes.c_int
u.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
u.TranslateMessage.restype = wintypes.BOOL
u.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
u.DispatchMessageW.restype = ctypes.c_ssize_t
u.BeginPaint.argtypes = [wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)]
u.BeginPaint.restype = wintypes.HDC
u.EndPaint.argtypes = [wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)]
u.EndPaint.restype = wintypes.BOOL
u.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(RECT)]
u.GetClientRect.restype = wintypes.BOOL
u.DrawTextW.argtypes = [wintypes.HDC, wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(RECT), wintypes.UINT]
u.DrawTextW.restype = ctypes.c_int
u.LoadCursorW.argtypes = [wintypes.HMODULE, wintypes.LPCWSTR]
u.LoadCursorW.restype = wintypes.HANDLE

k.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
k.GetModuleHandleW.restype = wintypes.HMODULE

NAMES = ["svchost.exe", "explorer.exe", "dwm.exe", "spoolsv.exe", "SearchIndexer.exe"]
_ROWS = ["" for _ in range(8)]


def _make_rows():
    out = []
    for i in range(8):
        out.append("  %-22s PID=%-6d CPU=%5.2f%%   内存=%5.1f MB   状态=正在运行" % (
            random.choice(NAMES), random.randint(1000, 30000),
            random.uniform(0.0, 4.5), random.uniform(12.0, 280.0)))
    return out


def _redraw(hwnd):
    global _ROWS
    _ROWS = _make_rows()
    u.SetWindowTextW(hwnd, "系统资源监视器 | %s PID=%d CPU=%.2f%%" % (
        random.choice(NAMES), random.randint(1000, 30000), random.uniform(0, 3)))


@WNDPROC
def wndproc(hwnd, msg, wp, lp):
    if msg == WM_DESTROY:
        u.KillTimer(hwnd, 1)
        u.PostQuitMessage(0)
        return 0
    if msg == WM_CLOSE:
        u.DestroyWindow(hwnd)
        return 0
    if msg == WM_TIMER:
        _redraw(hwnd)
        # 触发客户区重绘刷新假进程列表
        u.InvalidateRect(hwnd, None, True)
        return 0
    if msg == WM_PAINT:
        ps = PAINTSTRUCT()
        hdc = u.BeginPaint(hwnd, ctypes.byref(ps))
        rc = RECT()
        u.GetClientRect(hwnd, ctypes.byref(rc))
        u.SetTextColor.argtypes = [wintypes.HDC, wintypes.DWORD]
        u.SetTextColor.restype = wintypes.DWORD
        u.SetTextColor(hdc, 0x00202020)
        u.SetBkMode.argtypes = [wintypes.HDC, ctypes.c_int]
        u.SetBkMode.restype = ctypes.c_int
        u.SetBkMode(hdc, 1)  # TRANSPARENT
        header = RECT(18, 14, rc.right - 12, 44)
        u.DrawTextW(hdc, "进程列表        映像名称                 CPU 占用        工作集内存", -1,
                    ctypes.byref(header), DT_LEFT | DT_TOP)
        y = 50
        for line in _ROWS:
            r2 = RECT(18, y, rc.right - 12, y + 28)
            u.DrawTextW(hdc, line, -1, ctypes.byref(r2), DT_LEFT | DT_TOP)
            y += 30
        u.EndPaint(hwnd, ctypes.byref(ps))
        return 0
    return u.DefWindowProcW(hwnd, msg, wp, lp)


u.InvalidateRect.argtypes = [wintypes.HWND, ctypes.c_void_p, wintypes.BOOL]
u.InvalidateRect.restype = wintypes.BOOL


def main():
    global _ROWS
    _ROWS = _make_rows()
    hinst = k.GetModuleHandleW(None)
    wc = WNDCLASSW()
    wc.lpfnWndProc = wndproc
    wc.hInstance = hinst
    wc.hbrBackground = wintypes.HBRUSH(COLOR_WINDOW + 1)  # 标准窗口底色画刷（系统共享，无需释放）
    wc.hCursor = u.LoadCursorW(None, wintypes.LPCWSTR(32512))  # IDC_ARROW
    wc.lpszClassName = "AntiCapDecoyClass"
    if not u.RegisterClassW(ctypes.byref(wc)) and ctypes.get_last_error() != 1410:
        raise SystemExit("RegisterClassW failed: %d" % ctypes.get_last_error())

    hwnd = u.CreateWindowExW(0, "AntiCapDecoyClass", "系统资源监视器", 0x10CF0000,
                             60, 60, 900, 600, None, None, hinst, None)
    if not hwnd:
        raise SystemExit("CreateWindowExW failed: %d" % ctypes.get_last_error())
    u.SetWindowTextW(hwnd, "任务管理器 - 系统进程监控")
    u.ShowWindow(hwnd, 5)
    u.UpdateWindow(hwnd)
    u.SetTimer(hwnd, 1, 1200, None)

    msg = wintypes.MSG()
    while True:
        r = u.GetMessageW(ctypes.byref(msg), None, 0, 0)
        if r == 0:
            return 0
        if r == -1:
            return 1
        u.TranslateMessage(ctypes.byref(msg))
        u.DispatchMessageW(ctypes.byref(msg))


if __name__ == "__main__":
    raise SystemExit(main())
