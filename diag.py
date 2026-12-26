#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""diag.py —— 诊断跨进程 SetWindowDisplayAffinity / OpenProcess 失败原因（UIPI / 完整性级别）"""
import argparse
import ctypes
from ctypes import wintypes
import sys

import psutil
import win32gui
import win32process

k = ctypes.WinDLL("kernel32", use_last_error=True)
u = ctypes.WinDLL("user32", use_last_error=True)
a = ctypes.WinDLL("advapi32", use_last_error=True)

PROCESS_ALL_ACCESS = 0x1F0FFF
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
TokenIntegrityLevel = 25

k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k.OpenProcess.restype = wintypes.HANDLE
k.CloseHandle.argtypes = [wintypes.HANDLE]
k.CloseHandle.restype = wintypes.BOOL
k.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
k.GetModuleHandleW.restype = wintypes.HMODULE
k.GetProcAddress.argtypes = [wintypes.HMODULE, wintypes.LPCSTR]
k.GetProcAddress.restype = wintypes.LPVOID
k.GetCurrentProcessId.restype = wintypes.DWORD

a.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
a.OpenProcessToken.restype = wintypes.BOOL
a.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                  wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
a.GetTokenInformation.restype = wintypes.BOOL
a.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
a.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
a.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
a.GetSidSubAuthority.restype = ctypes.POINTER(ctypes.c_ulong)


def il_of(pid):
    h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return "OpenProcess-limited-fail(err=%d)" % ctypes.get_last_error()
    tok = wintypes.HANDLE()
    try:
        if not a.OpenProcessToken(h, TOKEN_QUERY, ctypes.byref(tok)):
            return "token-fail(err=%d)" % ctypes.get_last_error()
        need = wintypes.DWORD(0)
        a.GetTokenInformation(tok, TokenIntegrityLevel, None, 0, ctypes.byref(need))
        sz = max(256, need.value)
        buf = ctypes.create_string_buffer(sz)
        if not a.GetTokenInformation(tok, TokenIntegrityLevel, buf, sz, ctypes.byref(need)):
            return "il-fail(err=%d)" % ctypes.get_last_error()
        base_addr = ctypes.addressof(buf)
        # TOKEN_MANDATORY_LABEL 第一个字段就是 Sid 指针（偏移 0）
        sid_addr = ctypes.c_void_p.from_address(base_addr).value
        if not sid_addr:
            return "no-sid"
        cnt_ptr = a.GetSidSubAuthorityCount(sid_addr)
        if not cnt_ptr or cnt_ptr.contents.value == 0:
            return "no-subauth"
        cnt = cnt_ptr.contents.value
        val = a.GetSidSubAuthority(sid_addr, cnt - 1).contents.value
        return "0x%x (%d)" % (val, val)
    finally:
        if tok:
            k.CloseHandle(tok)
        k.CloseHandle(h)


def main():
    ap = argparse.ArgumentParser(description="跨进程 UIPI / 完整性级别诊断")
    ap.add_argument("--pid", type=int, default=0)
    args = ap.parse_args()
    names_filter = ("deepseek harness", "msedge") if not args.pid else None

    print("my pid=%d IL=%s admin=%s" % (
        k.GetCurrentProcessId(), il_of(k.GetCurrentProcessId()),
        ctypes.windll.shell32.IsUserAnAdmin()))
    m = k.GetModuleHandleW("user32.dll")
    fp = k.GetProcAddress(m, b"SetWindowDisplayAffinity") if m else None
    print("my user32 base=%s SetWindowDisplayAffinity=%s" % (
        hex(m or 0), hex(fp or 0)))

    def cb(hw, _):
        if not win32gui.IsWindowVisible(hw):
            return True
        tid, pid = win32process.GetWindowThreadProcessId(hw)
        try:
            n = psutil.Process(pid).name()
        except Exception:
            return True
        if args.pid and pid != args.pid:
            return True
        if names_filter and not any(t in n.lower() for t in names_filter):
            return True
        ph = k.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
        err = ctypes.get_last_error()
        print(f"PID={pid} {n} IL={il_of(pid)} hwnd={hw} "
              f"OpenProcess_ALL={bool(ph)} err={err}")
        if ph:
            k.CloseHandle(ph)
        return True

    win32gui.EnumWindows(cb, None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
