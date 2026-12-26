#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
patch_api.py —— 远程 patch 对方进程的采集 API（比护盾更釜底抽薪）

原理：对目标（采集）进程的 API 函数首字节打桩（VirtualProtectEx + WriteProcessMemory），
      让它调用 BitBlt / PrintWindow / GetWindowTextW 时直接返回 0，
      从调用点就废掉采集能力，而不是被动等它抓完再变黑。

用法：
  python patch_api.py --pid 1234 --list              列出可 patch 的函数与目标进程地址
  python patch_api.py --pid 1234 --preset capture    打采集类 API（BitBlt/PrintWindow/GetWindowTextW...）
  python patch_api.py --pid 1234 --preset enum       打窗口/进程枚举
  python patch_api.py --pid 1234 --preset keys       打键盘状态查询
  python patch_api.py --pid 1234 --preset all        全打
  python patch_api.py --pid 1234 --restore           恢复原字节
  python patch_api.py --pid 1234 --preset capture --dry-run   只看会改哪些地址

桩代码：
  zero   31 C0 C3                 xor eax,eax; ret      -> 返回 0/FALSE
  one    B8 01 00 00 00 C3        mov eax,1; ret        -> 返回 1/TRUE
  void   C3                       ret                   -> 直接返回
  invalid B8 FF FF FF FF C3       mov eax,-1; ret       -> INVALID_HANDLE_VALUE

安全：只对 x64 进程、跳过系统关键进程；函数地址必须落在目标模块区间内；
      原始字节存 _patch_state.json，可一键还原。
"""
import argparse
import ctypes
from ctypes import wintypes
import json
import os
import sys

import psutil

import inject_shield as inj
import rt

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k.OpenProcess.restype = wintypes.HANDLE
k.CloseHandle.argtypes = [wintypes.HANDLE]
k.ReadProcessMemory.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, wintypes.LPVOID,
                                ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k.ReadProcessMemory.restype = wintypes.BOOL
k.WriteProcessMemory.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.LPCVOID,
                                 ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k.WriteProcessMemory.restype = wintypes.BOOL
k.VirtualProtectEx.argtypes = [wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t,
                               wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k.VirtualProtectEx.restype = wintypes.BOOL
k.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
k.GetModuleHandleW.restype = wintypes.HMODULE
k.GetProcAddress.argtypes = [wintypes.HMODULE, wintypes.LPCSTR]
k.GetProcAddress.restype = wintypes.LPVOID

PAGE_EXECUTE_READWRITE = 0x40
STATE_FILE = rt.state_path("_patch_state.json")

STUBS = {
    "zero": bytes([0x31, 0xC0, 0xC3]),
    "one": bytes([0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]),
    "void": bytes([0xC3]),
    "invalid": bytes([0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xC3]),
}

# (模块, 函数, 桩)
PRESETS = {
    # 注意：这里刻意不包含 GetForegroundWindow。
    # switch_guard.py 第 16 行已明确警告：user32 的 GetForegroundWindow 等是
    # API Set 跳转（api-ms-win-* 转发），直接改首字节会破坏指令流导致目标进程崩溃。
    # 前台窗口的反制请走 switch_guard.py 的独立桌面 / fog.py 标题诱饵方案。
    "capture": [
        ("gdi32.dll", "BitBlt", "zero"),
        ("gdi32.dll", "StretchBlt", "zero"),
        ("gdi32.dll", "GetDIBits", "zero"),
        ("user32.dll", "PrintWindow", "zero"),
        ("user32.dll", "GetWindowTextW", "zero"),
        ("user32.dll", "GetWindowTextA", "zero"),
        ("user32.dll", "GetWindowDC", "zero"),
        ("user32.dll", "GetDC", "zero"),
    ],
    "enum": [
        ("user32.dll", "EnumWindows", "one"),
        ("user32.dll", "EnumDesktopWindows", "one"),
        ("kernel32.dll", "CreateToolhelp32Snapshot", "invalid"),
    ],
    "keys": [
        ("user32.dll", "GetAsyncKeyState", "zero"),
        ("user32.dll", "GetKeyState", "zero"),
        ("user32.dll", "GetKeyboardState", "zero"),
    ],
    "clip": [
        ("user32.dll", "GetClipboardData", "zero"),
        ("user32.dll", "OpenClipboard", "zero"),
    ],
}
PRESETS["all"] = PRESETS["capture"] + PRESETS["enum"] + PRESETS["keys"] + PRESETS["clip"]


def _target_addr(pid, modname, funcname):
    """目标进程里 modname!funcname 的地址；算不出返回 None（绝不兜底）"""
    my_base = k.GetModuleHandleW(modname)
    my_func = k.GetProcAddress(my_base, funcname.encode())
    if not my_base or not my_func:
        return None
    offset = my_func - my_base
    tbase, tsize = inj.module_info(pid, modname)
    if not tbase:
        return None
    addr = tbase + offset
    if tsize and not (tbase <= addr < tbase + tsize):
        return None
    return addr


def _load_state():
    data = rt.load_json(STATE_FILE, [])
    return data if isinstance(data, list) else []


def _save_state(data):
    rt.save_json_atomic(STATE_FILE, data)


def _proc_name(pid):
    try:
        return psutil.Process(pid).name()
    except Exception:
        return "?"


def list_funcs(pid):
    print(f"[patch] 目标 PID={pid} {_proc_name(pid)}")
    for preset, items in PRESETS.items():
        if preset == "all":
            continue
        print(f"  preset={preset}")
        for mod, fn, stub in items:
            a = _target_addr(pid, mod, fn)
            print(f"    {mod}!{fn:<28} -> {hex(a) if a else '未找到'}  stub={stub}")
    return 0


def apply_preset(pid, preset, dry_run=False):
    if preset not in PRESETS:
        print(f"[patch] 未知 preset: {preset}（可用: {', '.join(PRESETS)}）")
        return 1
    if pid in (0, 4) or pid == os.getpid():
        print("[patch] 拒绝：目标 PID 非法")
        return 1
    name = _proc_name(pid)
    if name.lower() in inj.PROTECTED_NAMES:
        print(f"[patch] 拒绝：{name} 是系统关键进程")
        return 1
    if inj.is_wow64(pid):
        print(f"[patch] 拒绝：{name} 是 32 位进程")
        return 1

    h = k.OpenProcess(0x1F0FFF, False, pid)
    if not h:
        print(f"[patch] OpenProcess 失败 err={ctypes.get_last_error()}")
        return 1

    done = 0
    new_entries = []
    try:
        for mod, fn, stub in PRESETS[preset]:
            addr = _target_addr(pid, mod, fn)
            if not addr:
                print(f"  [--] {mod}!{fn}: 目标进程未加载该模块/函数，跳过")
                continue
            stub_bytes = STUBS[stub]
            orig = ctypes.create_string_buffer(len(stub_bytes))
            read = ctypes.c_size_t(0)
            if not k.ReadProcessMemory(h, addr, orig, len(stub_bytes), ctypes.byref(read)):
                print(f"  [x] {mod}!{fn}: ReadProcessMemory 失败 err={ctypes.get_last_error()}")
                continue
            orig_hex = orig.raw.hex()
            if dry_run:
                print(f"  [dry] {mod}!{fn} @ {hex(addr)} 原字节={orig_hex} -> 桩={stub_bytes.hex()} ({stub})")
                continue
            old = wintypes.DWORD(0)
            if not k.VirtualProtectEx(h, addr, len(stub_bytes), PAGE_EXECUTE_READWRITE,
                                      ctypes.byref(old)):
                print(f"  [x] {mod}!{fn}: VirtualProtectEx 失败 err={ctypes.get_last_error()}")
                continue
            written = ctypes.c_size_t(0)
            ok = k.WriteProcessMemory(h, addr, stub_bytes, len(stub_bytes), ctypes.byref(written))
            k.VirtualProtectEx(h, addr, len(stub_bytes), old.value, ctypes.byref(old))
            if not ok:
                print(f"  [x] {mod}!{fn}: WriteProcessMemory 失败 err={ctypes.get_last_error()}")
                continue
            new_entries.append({"pid": pid, "name": name, "module": mod, "func": fn,
                                "addr": addr, "orig": orig_hex})
            done += 1
            already = orig_hex == stub_bytes.hex()
            print(f"  [ok] {mod}!{fn} @ {hex(addr)} "
                  f"{'已是桩（保持原字节）' if already else '已打桩'} ({stub})")
    finally:
        k.CloseHandle(h)
    if new_entries and not dry_run:
        with rt.state_lock():
            state = _load_state()
            for e in new_entries:
                # 去重：同一 (pid, addr) 只保留第一次写入的原始字节
                state = [x for x in state if not (x["pid"] == e["pid"] and x["addr"] == e["addr"])]
                state.append(e)
            _save_state(state)
    print(f"[patch] preset={preset} 完成: {done} 个函数"
          f"{'（dry-run 未改动）' if dry_run else ''}")
    return 0 if done or dry_run else 1


def restore(pid=None):
    state = _load_state()
    if not state:
        print("[patch] 没有可恢复的记录")
        return 0
    by_pid = {}
    for e in state:
        if pid and e["pid"] != pid:
            continue
        by_pid.setdefault(e["pid"], []).append(e)
    if not by_pid:
        print("[patch] 没有匹配的记录")
        return 0
    left = []
    for p, entries in by_pid.items():
        h = k.OpenProcess(0x1F0FFF, False, p)
        if not h:
            print(f"  [--] PID={p} 已退出，跳过")
            continue
        try:
            for e in entries:
                orig = bytes.fromhex(e["orig"])
                old = wintypes.DWORD(0)
                if not k.VirtualProtectEx(h, e["addr"], len(orig), PAGE_EXECUTE_READWRITE,
                                          ctypes.byref(old)):
                    print(f"  [x] {e['module']}!{e['func']} VirtualProtectEx 失败")
                    left.append(e)
                    continue
                written = ctypes.c_size_t(0)
                ok = k.WriteProcessMemory(h, e["addr"], orig, len(orig), ctypes.byref(written))
                k.VirtualProtectEx(h, e["addr"], len(orig), old.value, ctypes.byref(old))
                if ok:
                    print(f"  [ok] {e['module']}!{e['func']} @ {hex(e['addr'])} 已恢复原字节")
                else:
                    print(f"  [x] {e['module']}!{e['func']} 写回失败")
                    left.append(e)
        finally:
            k.CloseHandle(h)
    _save_state(left)
    print(f"[patch] 恢复完成，剩余未恢复 {len(left)} 条")
    return 0


def main():
    ap = argparse.ArgumentParser(description="远程 patch 采集 API")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--preset", default="")
    ap.add_argument("--restore", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    if a.restore:
        return restore(a.pid or None)
    if not a.pid:
        ap.print_help()
        return 0
    if a.list:
        return list_funcs(a.pid)
    if a.preset:
        return apply_preset(a.pid, a.preset, a.dry_run)
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
