#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
clipguard.py —— 剪贴板防护（防止对方监控剪贴板内容）
  watch    监听剪贴板变化并打印
  scrub    周期性清空剪贴板
  lock     把剪贴板内容锁定为诱饵（仅内容不一致时写入，避免无脑清空触发监听风暴）
"""
import argparse
import ctypes
from ctypes import wintypes
import time

u = ctypes.WinDLL("user32", use_last_error=True)
k = ctypes.WinDLL("kernel32", use_last_error=True)
u.OpenClipboard.argtypes = [wintypes.HWND]
u.OpenClipboard.restype = wintypes.BOOL
u.CloseClipboard.argtypes = []
u.CloseClipboard.restype = wintypes.BOOL
u.EmptyClipboard.argtypes = []
u.EmptyClipboard.restype = wintypes.BOOL
u.GetClipboardData.argtypes = [wintypes.UINT]
u.GetClipboardData.restype = wintypes.HANDLE
u.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
u.SetClipboardData.restype = wintypes.HANDLE
k.GlobalLock.argtypes = [wintypes.HGLOBAL]
k.GlobalLock.restype = wintypes.LPVOID
k.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
k.GlobalUnlock.restype = wintypes.BOOL
k.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
k.GlobalAlloc.restype = wintypes.HGLOBAL
k.GlobalFree.argtypes = [wintypes.HGLOBAL]
k.GlobalFree.restype = wintypes.HGLOBAL
CF_UNICODETEXT = 13


def _open_clipboard(retries=4):
    for i in range(retries):
        if u.OpenClipboard(None):
            return True
        time.sleep(0.04)
    return False


def get_text():
    if not _open_clipboard(retries=2):
        return None
    try:
        h = u.GetClipboardData(CF_UNICODETEXT)
        if not h:
            return None
        p = k.GlobalLock(h)
        if not p:
            return None
        try:
            # 有界读取最多 65536 宽字符，防止异常剪贴板句柄无 NUL 结尾导致越界读
            chars = []
            addr = int(p)
            for i in range(65536):
                ch = ctypes.c_wchar.from_address(addr + i * 2).value
                if not ch or ch == "\x00":
                    break
                chars.append(ch)
            return "".join(chars)
        finally:
            k.GlobalUnlock(h)
    finally:
        u.CloseClipboard()


def set_text(text):
    data = (text + "\0").encode("utf-16-le")
    h = k.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
    if not h:
        return False
    p = k.GlobalLock(h)
    if not p:
        k.GlobalFree(h)
        return False
    ctypes.memmove(p, data, len(data))
    k.GlobalUnlock(h)
    if not _open_clipboard(retries=4):
        # 打开剪贴板失败时必须释放分配的 HGLOBAL，否则每轮泄漏一块全局内存
        k.GlobalFree(h)
        return False
    try:
        u.EmptyClipboard()
        if not u.SetClipboardData(CF_UNICODETEXT, h):
            # SetClipboardData 失败时所有权仍归调用方，必须释放
            k.GlobalFree(h)
            return False
        return True
    finally:
        u.CloseClipboard()


def cmd_watch():
    print("[clipguard] 监听剪贴板变化（Ctrl+C 退出）")
    last = None
    while True:
        t = get_text()
        if t != last:
            last = t
            print(f"[clipguard] 剪贴板: {(t or '')[:120]!r}", flush=True)
        time.sleep(0.5)
    return 0


def cmd_scrub(interval):
    interval = max(50, int(interval))
    print(f"[clipguard] 每 {interval}ms 清空剪贴板")
    while True:
        if _open_clipboard(retries=2):
            try:
                u.EmptyClipboard()
            finally:
                u.CloseClipboard()
        time.sleep(interval / 1000.0)
    return 0


def cmd_lock(text):
    print(f"[clipguard] 锁定剪贴板为: {text!r}（仅在不一致时写入）")
    while True:
        cur = get_text()
        if cur != text:
            set_text(text)
        time.sleep(0.5)
    return 0


def main():
    ap = argparse.ArgumentParser(description="剪贴板防护")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("watch")
    p = sub.add_parser("scrub"); p.add_argument("--interval", type=int, default=2000)
    p2 = sub.add_parser("lock"); p2.add_argument("--text", default="[clipboard blocked]")
    a = ap.parse_args()
    if a.cmd == "watch":
        return cmd_watch()
    elif a.cmd == "scrub":
        return cmd_scrub(a.interval)
    elif a.cmd == "lock":
        return cmd_lock(a.text)
    else:
        ap.print_help()
        return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
