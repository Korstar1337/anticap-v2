#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
patch_api.py —— 远程 patch 对方进程的采集 API（比护盾更釜底抽薪）

安全与可靠性保证：
  1. 同一 (pid, addr) 第一次成功写入前记录原始字节，后续重复打桩或跨预设重叠打桩
     绝不把桩字节覆盖进 orig 存档；
  2. 每成功 patch 一个函数立即在互斥锁内原子保存状态（进程中途被杀也不丢原始字节）；
  3. --pid 单独还原只移除该 PID 的记录，绝不影响其他 PID 的还原记录；
  4. 写入后 FlushInstructionCache 并核对实际写入字节数；
  5. 拒绝 patch 系统关键进程、32 位进程、本套件自身/祖先进程。

用法：
  python patch_api.py --pid 1234 --list
  python patch_api.py --pid 1234 --preset capture
  python patch_api.py --pid 1234 --preset all
  python patch_api.py --pid 1234 --restore
  python patch_api.py --restore              还原全部
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import sys

import psutil

import inject_shield as inj
import rt

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k.OpenProcess.restype = wintypes.HANDLE
k.CloseHandle.argtypes = [wintypes.HANDLE]
k.CloseHandle.restype = wintypes.BOOL
k.ReadProcessMemory.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, wintypes.LPVOID,
                                ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k.ReadProcessMemory.restype = wintypes.BOOL
k.WriteProcessMemory.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.LPCVOID,
                                 ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k.WriteProcessMemory.restype = wintypes.BOOL
k.VirtualProtectEx.argtypes = [wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t,
                               wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k.VirtualProtectEx.restype = wintypes.BOOL
k.FlushInstructionCache.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, ctypes.c_size_t]
k.FlushInstructionCache.restype = wintypes.BOOL

PAGE_EXECUTE_READWRITE = 0x40
STATE_FILE = rt.state_path("_patch_state.json")

STUBS = {
    "zero": bytes([0x31, 0xC0, 0xC3]),
    "one": bytes([0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]),
    "void": bytes([0xC3]),
    "invalid": bytes([0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xC3]),
}

PRESETS = {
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
    """目标进程里 modname!funcname 的地址；算不出或不在目标模块区间内返回 None"""
    my_base, my_func = inj.local_proc_addr(modname, funcname)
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
    return rt.save_json_atomic(STATE_FILE, data)


def _record_entry(entry):
    """原子记录原始字节：若 (pid, addr) 已存在则保留其第一次的 orig，绝不覆盖成桩字节"""
    with rt.state_lock():
        state = _load_state()
        found = False
        for x in state:
            if x.get("pid") == entry["pid"] and x.get("addr") == entry["addr"]:
                found = True
                break
        if not found:
            state.append(entry)
        _save_state(state)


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
    if pid in (0, 4) or pid == os.getpid() or inj.is_self_process(pid):
        print("[patch] 拒绝：目标 PID 是本进程/本套件自身或祖先进程（防止把控制台自己打坏）")
        return 1
    name = _proc_name(pid)
    if name == "?":
        print(f"[patch] 目标进程 PID={pid} 不存在")
        return 1
    if name.lower() in inj.PROTECTED_NAMES:
        print(f"[patch] 拒绝：{name} 是系统关键进程")
        return 1
    if inj.is_wow64(pid):
        print(f"[patch] 拒绝：{name} 是 32 位进程")
        return 1

    h = inj._open_process_vm(pid, want_all=True)
    if not h:
        print(f"[patch] OpenProcess 失败 err={ctypes.get_last_error()}")
        return 1

    done = 0
    already_cnt = 0
    try:
        for mod, fn, stub in PRESETS[preset]:
            addr = _target_addr(pid, mod, fn)
            if not addr:
                print(f"  [--] {mod}!{fn}: 目标进程未加载该模块/函数或转发地址不在模块内，跳过")
                continue
            stub_bytes = STUBS[stub]
            orig = ctypes.create_string_buffer(len(stub_bytes))
            read = ctypes.c_size_t(0)
            if not k.ReadProcessMemory(h, addr, orig, len(stub_bytes), ctypes.byref(read)) or read.value != len(stub_bytes):
                print(f"  [x] {mod}!{fn}: ReadProcessMemory 失败 err={ctypes.get_last_error()}")
                continue
            orig_hex = orig.raw.hex()
            if dry_run:
                print(f"  [dry] {mod}!{fn} @ {hex(addr)} 原字节={orig_hex} -> 桩={stub_bytes.hex()} ({stub})")
                continue

            # 先确保原始字节已落盘保护：如果此前已打过桩，_record_entry 会保留第一次的原字节
            _record_entry({"pid": pid, "name": name, "module": mod, "func": fn,
                           "addr": addr, "orig": orig_hex})
            if orig_hex == stub_bytes.hex():
                already_cnt += 1
                done += 1
                print(f"  [ok] {mod}!{fn} @ {hex(addr)} 已是桩（保留首次原始字节存档）")
                continue

            old = wintypes.DWORD(0)
            if not k.VirtualProtectEx(h, addr, len(stub_bytes), PAGE_EXECUTE_READWRITE,
                                      ctypes.byref(old)):
                print(f"  [x] {mod}!{fn}: VirtualProtectEx 失败 err={ctypes.get_last_error()}")
                continue
            written = ctypes.c_size_t(0)
            ok = k.WriteProcessMemory(h, addr, stub_bytes, len(stub_bytes), ctypes.byref(written)) and written.value == len(stub_bytes)
            old_back = wintypes.DWORD(0)
            k.VirtualProtectEx(h, addr, len(stub_bytes), old.value, ctypes.byref(old_back))
            k.FlushInstructionCache(h, addr, len(stub_bytes))
            if not ok:
                print(f"  [x] {mod}!{fn}: WriteProcessMemory 失败 err={ctypes.get_last_error()}")
                continue
            # 写完后回读校验确认目标内存确实已改
            verify_buf = ctypes.create_string_buffer(len(stub_bytes))
            vr = ctypes.c_size_t(0)
            k.ReadProcessMemory(h, addr, verify_buf, len(stub_bytes), ctypes.byref(vr))
            if verify_buf.raw != stub_bytes:
                print(f"  [x] {mod}!{fn}: 写入后回读校验不一致")
                continue
            done += 1
            print(f"  [ok] {mod}!{fn} @ {hex(addr)} 已打桩 ({stub})")
    finally:
        k.CloseHandle(h)

    print(f"[patch] preset={preset} 完成: {done} 个函数"
          f"{'（其中已是桩 ' + str(already_cnt) + ' 个）' if already_cnt else ''}"
          f"{'（dry-run 未改动）' if dry_run else ''}")
    return 0 if done or dry_run else 1


def _write_remote_bytes(h, addr, data):
    old = wintypes.DWORD(0)
    if not k.VirtualProtectEx(h, addr, len(data), PAGE_EXECUTE_READWRITE, ctypes.byref(old)):
        return False, "VirtualProtectEx 失败"
    written = ctypes.c_size_t(0)
    ok = k.WriteProcessMemory(h, addr, data, len(data), ctypes.byref(written)) and written.value == len(data)
    old_back = wintypes.DWORD(0)
    k.VirtualProtectEx(h, addr, len(data), old.value, ctypes.byref(old_back))
    k.FlushInstructionCache(h, addr, len(data))
    if not ok:
        return False, f"WriteProcessMemory 失败 err={ctypes.get_last_error()}"
    back = ctypes.create_string_buffer(len(data))
    br = ctypes.c_size_t(0)
    if not k.ReadProcessMemory(h, addr, back, len(data), ctypes.byref(br)) or back.raw != data:
        return False, "写回后回读校验不一致"
    return True, ""


def restore(pid=None):
    """还原记录的原字节。

    只清理本次成功恢复（或进程已退出无需再恢复）且属于目标 pid 范围的记录；
    其它 PID 的记录、以及写回失败的记录全部保留，绝不丢档。
    """
    state = _load_state()
    if not state:
        print("[patch] 没有可恢复的记录")
        return 0

    scope = [e for e in state if isinstance(e, dict) and (not pid or e.get("pid") == pid)]
    if not scope:
        print("[patch] 没有匹配的记录")
        return 0

    by_pid = {}
    for e in scope:
        by_pid.setdefault(int(e["pid"]), []).append(e)

    resolved_keys = set()  # (pid, addr, orig) 确认可移除的记录
    ok_cnt = 0
    for p, entries in by_pid.items():
        if not psutil.pid_exists(p):
            for e in entries:
                resolved_keys.add((p, e["addr"], e.get("orig")))
                print(f"  [--] PID={p} 已退出（进程内存随退出释放，无需写回）")
            continue
        h = inj._open_process_vm(p, want_all=True)
        if not h:
            print(f"  [x] PID={p} OpenProcess 失败 err={ctypes.get_last_error()}，保留还原记录")
            continue
        try:
            for e in entries:
                try:
                    orig = bytes.fromhex(e["orig"])
                except Exception:
                    print(f"  [x] {e.get('module')}!{e.get('func')} 原字节记录损坏")
                    continue
                ok, msg = _write_remote_bytes(h, int(e["addr"]), orig)
                if ok:
                    ok_cnt += 1
                    resolved_keys.add((p, int(e["addr"]), e.get("orig")))
                    print(f"  [ok] PID={p} {e['module']}!{e['func']} @ {hex(int(e['addr']))} 已恢复原字节")
                else:
                    print(f"  [x] {e['module']}!{e['func']} {msg}，保留记录")
        finally:
            k.CloseHandle(h)

    with rt.state_lock():
        cur = _load_state()
        left = []
        for x in cur:
            if not isinstance(x, dict):
                continue
            key = (int(x.get("pid", 0)), int(x.get("addr", 0)), x.get("orig"))
            if key not in resolved_keys:
                left.append(x)
        _save_state(left)
    print(f"[patch] 恢复完成，本次成功写回 {ok_cnt} 条，剩余未恢复记录 {len(left)} 条")
    return 0 if not left or all((not pid or e.get("pid") != pid) for e in left) else 1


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
