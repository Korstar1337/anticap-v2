#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
inject_shield.py —— 远程线程注入，让目标进程自己给自己加防截图护盾（安全加固版）

背景：外部进程对高完整性窗口(浏览器/AI)调用 SetWindowDisplayAffinity
      会被 UIPI 拦截 (ERROR_ACCESS_DENIED=5)。
解法：CreateRemoteThread 注入一段 shellcode 到目标进程，
      在目标进程上下文里调用 SetWindowDisplayAffinity(hwnd, 0x11)。

安全规则（防止把目标进程搞崩）：
  1. 绝不使用"本进程地址"兜底 —— 算不出目标进程里的函数地址就放弃注入；
  2. 函数地址必须落在目标模块的 [base, base+size) 区间内；
  3. 只对 x64 进程注入，跳过系统关键进程（csrss/winlogon/lsass/...）；
  4. 等待远程线程真正退出（WAIT_OBJECT_0）后才释放远程内存，超时就不释放；
  5. 默认一次性注入；--resident 安装常驻线程（只注入一次，自己循环维持护盾）。

用法：
  python inject_shield.py                        # 默认保护 DeepSeek Harness + msedge
  python inject_shield.py --names "msedge,chrome"
  python inject_shield.py --all
  python inject_shield.py --resident             # 常驻维持（推荐，只注入一次）
  python inject_shield.py --status               # 只读查看
"""
import argparse
import ctypes
from ctypes import wintypes
import json
import os
import sys

import win32gui
import win32process
import psutil

try:
    import dpi_aware
    dpi_aware.ensure_dpi_aware()
except Exception:
    pass

k = ctypes.WinDLL("kernel32", use_last_error=True)
u = ctypes.WinDLL("user32", use_last_error=True)

PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READWRITE = 0x40
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
WDA_EXCLUDEFROMCAPTURE = 0x11
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102

# 绝不注入的系统关键进程
PROTECTED_NAMES = {
    "system", "system idle process", "smss.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe",
    "dwm.exe", "fontdrvhost.exe", "spoolsv.exe", "sihost.exe", "ctfmon.exe",
}

import rt

HERE = os.path.dirname(os.path.abspath(__file__))
STATE_FILE = rt.state_path("_resident_state.json")
try:
    rt.enable_debug_privilege()
except Exception:
    pass

# ---- 函数原型 ----
k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k.OpenProcess.restype = wintypes.HANDLE
k.CloseHandle.argtypes = [wintypes.HANDLE]
k.VirtualAllocEx.argtypes = [wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t,
                             wintypes.DWORD, wintypes.DWORD]
k.VirtualAllocEx.restype = wintypes.LPVOID
k.VirtualFreeEx.argtypes = [wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD]
k.VirtualFreeEx.restype = wintypes.BOOL
k.WriteProcessMemory.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.LPVOID,
                                 ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k.WriteProcessMemory.restype = wintypes.BOOL
k.CreateRemoteThread.argtypes = [wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t,
                                 wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD,
                                 ctypes.POINTER(wintypes.DWORD)]
k.CreateRemoteThread.restype = wintypes.HANDLE
k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
k.WaitForSingleObject.restype = wintypes.DWORD
k.GetExitCodeThread.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
k.GetExitCodeThread.restype = wintypes.BOOL
k.GetCurrentProcessId.restype = wintypes.DWORD
k.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
k.IsWow64Process.restype = wintypes.BOOL
# 指针返回函数必须显式设 restype，否则 64 位地址被 c_int 截断成 0
k.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
k.GetModuleHandleW.restype = wintypes.HMODULE
k.GetProcAddress.argtypes = [wintypes.HMODULE, wintypes.LPCSTR]
k.GetProcAddress.restype = wintypes.LPVOID

u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
u.GetWindowDisplayAffinity.restype = wintypes.BOOL
u.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
u.SetWindowDisplayAffinity.restype = wintypes.BOOL

# ---- shellcode ----
# 一次性：参数 {hwnd:u64, affinity:u64, funcAddr:u64}
#   mov rax,rcx; mov rcx,[rax]; mov rdx,[rax+8]; mov r10,[rax+16];
#   sub rsp,0x28; call r10; add rsp,0x28; xor eax,eax; ret
SHELLCODE_X64 = bytes([
    0x48, 0x89, 0xC8,
    0x48, 0x8B, 0x08,
    0x48, 0x8B, 0x50, 0x08,
    0x4C, 0x8B, 0x50, 0x10,
    0x48, 0x83, 0xEC, 0x28,
    0x41, 0xFF, 0xD2,
    0x48, 0x83, 0xC4, 0x28,
    0x31, 0xC0,
    0xC3,
])

# 常驻循环：参数 {hwnd, affinity, SetWindowDisplayAffinity, Sleep, stopFlag(u32)}
#   push rbx; mov rbx,rcx
# loop: mov eax,[rbx+32]; test eax,eax; jnz done
#       mov rcx,[rbx]; mov rdx,[rbx+8]; mov r10,[rbx+16]
#       sub rsp,0x30; call r10; add rsp,0x30
#       mov rcx,[rbx+24]; mov edx,100; sub rsp,0x30; call rcx; add rsp,0x30
#       jmp loop
# done: pop rbx; xor eax,eax; ret
SHELLCODE_RESIDENT = bytes([
    0x53, 0x48, 0x89, 0xCB,
    0x8B, 0x43, 0x20,
    0x85, 0xC0,
    0x75, 0x2B,
    0x48, 0x8B, 0x0B,
    0x48, 0x8B, 0x53, 0x08,
    0x4C, 0x8B, 0x53, 0x10,
    0x48, 0x83, 0xEC, 0x30,
    0x41, 0xFF, 0xD2,
    0x48, 0x83, 0xC4, 0x30,
    0x48, 0x8B, 0x4B, 0x18,
    0xBA, 0x64, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xEC, 0x30,
    0xFF, 0xD1,
    0x48, 0x83, 0xC4, 0x30,
    0xEB, 0xCE,
    0x5B, 0x31, 0xC0, 0xC3,
])


class MODULEENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", ctypes.c_char * 256),
        ("szExePath", ctypes.c_char * 260),
    ]


k.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
k.Module32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32)]
k.Module32First.restype = wintypes.BOOL
k.Module32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32)]
k.Module32Next.restype = wintypes.BOOL


def module_info(pid, modname):
    """返回 (base, size)，失败返回 (None, None)"""
    snap = k.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if not snap or snap == wintypes.HANDLE(-1).value:
        return None, None
    me = MODULEENTRY32()
    me.dwSize = ctypes.sizeof(MODULEENTRY32)
    found = (None, None)
    try:
        if k.Module32First(snap, ctypes.byref(me)):
            while True:
                if me.szModule.lower().decode(errors="ignore") == modname.lower():
                    found = (me.modBaseAddr, me.modBaseSize)
                    break
                if not k.Module32Next(snap, ctypes.byref(me)):
                    break
    finally:
        k.CloseHandle(snap)
    return found


def module_base(pid, modname):
    return module_info(pid, modname)[0]


def remote_func_addr(pid, modname, funcname):
    """目标进程里 modname!funcname 的绝对地址；算不出返回 None（绝不兜底）"""
    my_base = k.GetModuleHandleW(modname)
    my_func = k.GetProcAddress(my_base, funcname.encode())
    if not my_base or not my_func:
        return None
    offset = my_func - my_base
    tbase, tsize = module_info(pid, modname)
    if not tbase:
        return None
    addr = tbase + offset
    # 地址必须落在目标模块区间内，否则说明偏移对不上（版本不同/被篡改），宁可不注入
    if tsize and not (tbase <= addr < tbase + tsize):
        return None
    return addr


def is_wow64(pid):
    """True = 32 位进程（x64 shellcode 不适用）"""
    h = k.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return False
    try:
        wow = wintypes.BOOL(0)
        if k.IsWow64Process(h, ctypes.byref(wow)):
            return bool(wow.value)
        return False
    finally:
        k.CloseHandle(h)


def _safe_target(pid, name):
    if pid in (0, 4):
        return False
    if pid == k.GetCurrentProcessId():
        return False
    if name.lower() in PROTECTED_NAMES:
        return False
    if is_wow64(pid):
        return False
    return True


def _alloc_and_write(hproc, code, param_bytes):
    p_code = k.VirtualAllocEx(hproc, None, len(code), MEM_COMMIT | MEM_RESERVE,
                              PAGE_EXECUTE_READWRITE)
    if not p_code:
        return None, None
    p_param = k.VirtualAllocEx(hproc, None, len(param_bytes), MEM_COMMIT | MEM_RESERVE,
                               PAGE_READWRITE)
    if not p_param:
        k.VirtualFreeEx(hproc, p_code, 0, 0x8000)
        return None, None
    written = ctypes.c_size_t(0)
    ok1 = k.WriteProcessMemory(hproc, p_code, code, len(code), ctypes.byref(written))
    ok2 = k.WriteProcessMemory(hproc, p_param, param_bytes, len(param_bytes),
                               ctypes.byref(written))
    if not ok1 or not ok2:
        k.VirtualFreeEx(hproc, p_code, 0, 0x8000)
        k.VirtualFreeEx(hproc, p_param, 0, 0x8000)
        return None, None
    return p_code, p_param


def _run_remote(hproc, p_code, p_param, timeout=3000):
    th = k.CreateRemoteThread(hproc, None, 0, p_code, p_param, 0, None)
    if not th:
        return False, None
    try:
        wait = k.WaitForSingleObject(th, timeout)
        code = wintypes.DWORD(0)
        k.GetExitCodeThread(th, ctypes.byref(code))
        return wait == WAIT_OBJECT_0, code.value
    finally:
        k.CloseHandle(th)


def inject_set_affinity(hwnd, verify=True, value=None, resident=False, quiet=False):
    """在目标进程上下文里调用 SetWindowDisplayAffinity。

    resident=True 时安装常驻循环线程（只注入一次，线程自己维持护盾）。
    """
    if value is None:
        value = WDA_EXCLUDEFROMCAPTURE
    tid, pid = win32process.GetWindowThreadProcessId(hwnd)
    try:
        proc = psutil.Process(pid)
        name = proc.name()
    except Exception:
        return False

    if not _safe_target(pid, name):
        if not quiet:
            print(f"  [skip] {name} PID={pid} 是系统/32位/自身进程，跳过")
        return False

    func_addr = remote_func_addr(pid, "user32.dll", "SetWindowDisplayAffinity")
    if not func_addr:
        if not quiet:
            print(f"  [x] {name} PID={pid} 无法定位目标进程里的 SetWindowDisplayAffinity（放弃注入，绝不兜底）")
        return False

    hproc = k.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hproc:
        if not quiet:
            print(f"  [x] {name} PID={pid} OpenProcess失败 err={ctypes.get_last_error()}")
        return False

    try:
        if resident:
            sleep_addr = remote_func_addr(pid, "kernel32.dll", "Sleep")
            if not sleep_addr:
                if not quiet:
                    print(f"  [x] {name} PID={pid} 无法定位 Sleep")
                return False
            params = ctypes.create_string_buffer(40)
            ctypes.memmove(params, ctypes.byref(ctypes.c_ulonglong(hwnd)), 8)
            ctypes.memmove(ctypes.byref(params, 8),
                           ctypes.byref(ctypes.c_ulonglong(value)), 8)
            ctypes.memmove(ctypes.byref(params, 16),
                           ctypes.byref(ctypes.c_ulonglong(func_addr)), 8)
            ctypes.memmove(ctypes.byref(params, 24),
                           ctypes.byref(ctypes.c_ulonglong(sleep_addr)), 8)
            ctypes.memmove(ctypes.byref(params, 32),
                           ctypes.byref(ctypes.c_ulong(0)), 4)
            p_code, p_param = _alloc_and_write(hproc, SHELLCODE_RESIDENT, params)
            if not p_code:
                if not quiet:
                    print(f"  [x] {name} 远程内存分配/写入失败 err={ctypes.get_last_error()}")
                return False
            th = k.CreateRemoteThread(hproc, None, 0, p_code, p_param, 0, None)
            if not th:
                if not quiet:
                    print(f"  [x] {name} CreateRemoteThread失败 err={ctypes.get_last_error()}")
                k.VirtualFreeEx(hproc, p_code, 0, 0x8000)
                k.VirtualFreeEx(hproc, p_param, 0, 0x8000)
                return False
            k.CloseHandle(th)
            # 常驻线程不退出 → 不释放远程内存，记录状态供 undo 停止
            _save_resident(pid, name, hwnd, p_code, p_param)
            if verify:
                aff = wintypes.DWORD()
                got = u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
                ok = bool(got) and aff.value == value
                if not quiet:
                    print(f"  [{'ok' if ok else 'x'}] {name} PID={pid} hwnd={hwnd} "
                          f"常驻护盾 affinity={aff.value}")
                return ok
            return True

        params = ctypes.create_string_buffer(24)
        ctypes.memmove(params, ctypes.byref(ctypes.c_ulonglong(hwnd)), 8)
        ctypes.memmove(ctypes.byref(params, 8),
                       ctypes.byref(ctypes.c_ulonglong(value)), 8)
        ctypes.memmove(ctypes.byref(params, 16),
                       ctypes.byref(ctypes.c_ulonglong(func_addr)), 8)
        p_code, p_param = _alloc_and_write(hproc, SHELLCODE_X64, params)
        if not p_code:
            if not quiet:
                print(f"  [x] {name} 远程内存分配/写入失败 err={ctypes.get_last_error()}")
            return False

        ok_run, exit_code = _run_remote(hproc, p_code, p_param, 3000)
        if not ok_run:
            # 线程没在 3 秒内退出：不要释放内存（释放正在执行的页会崩目标进程）
            if not quiet:
                print(f"  [x] {name} PID={pid} 远程线程超时未退出，保留内存不释放")
            return False
        k.VirtualFreeEx(hproc, p_code, 0, 0x8000)
        k.VirtualFreeEx(hproc, p_param, 0, 0x8000)

        if verify:
            aff = wintypes.DWORD()
            got = u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
            ok = bool(got) and aff.value == value
            if not quiet:
                print(f"  [{'ok' if ok else 'x'}] {name} PID={pid} hwnd={hwnd} "
                      f"affinity={aff.value} "
                      f"({'0x11=受保护' if value == WDA_EXCLUDEFROMCAPTURE else '0=已取消'})")
            return ok
        return True
    finally:
        k.CloseHandle(hproc)


def _stop_entry_memory(pid, p_code, p_param):
    h = k.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        return False
    try:
        written = ctypes.c_size_t(0)
        flag = ctypes.c_ulong(1)
        ok = k.WriteProcessMemory(h, p_param + 32, ctypes.byref(flag), 4,
                                  ctypes.byref(written))
        return bool(ok)
    finally:
        k.CloseHandle(h)


def _free_entry_memory(pid, p_code, p_param):
    h = k.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        return
    try:
        if p_code:
            k.VirtualFreeEx(h, p_code, 0, 0x8000)
        k.VirtualFreeEx(h, p_param, 0, 0x8000)
    finally:
        k.CloseHandle(h)


def _save_resident(pid, name, hwnd, p_code, p_param):
    key = f"{pid}:{hwnd}"
    to_free = []
    with rt.state_lock():
        data = rt.load_json(STATE_FILE, {})
        if not isinstance(data, dict):
            data = {}
        if key in data:
            old = data[key]
            if _stop_entry_memory(pid, old.get("p_code"), old.get("p_param")):
                to_free.append(old)
        data[key] = {"pid": pid, "name": name, "hwnd": hwnd,
                     "p_code": p_code, "p_param": p_param}
        rt.save_json_atomic(STATE_FILE, data)
    if to_free:
        import time
        time.sleep(0.25)
        for old in to_free:
            _free_entry_memory(pid, old.get("p_code"), old.get("p_param"))


def stop_resident(hwnds=None, pids=None):
    """给常驻线程的 stopFlag 写 1，等它们退出后释放远程内存。

    hwnds / pids 为 None 时停止全部（原行为）；指定其中之一时只停匹配的常驻线程，
    其余常驻线程与 _resident_state.json 记录保持不动。
    """
    import time
    hwnd_filter = set(hwnds) if hwnds is not None else None
    pid_filter = set(pids) if pids is not None else None

    with rt.state_lock():
        data = rt.load_json(STATE_FILE, {})
        if not isinstance(data, dict):
            data = {}
        if not data:
            if hwnd_filter is None and pid_filter is None:
                try:
                    if os.path.exists(STATE_FILE):
                        os.remove(STATE_FILE)
                except Exception:
                    pass
            return 0

        chosen, keep = [], {}
        for key, ent in data.items():
            pid = ent.get("pid")
            hwnd = ent.get("hwnd")
            match = True
            if hwnd_filter is not None and hwnd not in hwnd_filter:
                match = False
            if pid_filter is not None and pid not in pid_filter:
                match = False
            if match:
                chosen.append(ent)
            else:
                keep[key] = ent

        handles = []
        for ent in chosen:
            pid = ent.get("pid")
            p_param = ent.get("p_param")
            if not pid or not p_param:
                continue
            h = k.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
            if not h:
                continue
            handles.append((h, ent))

        stopped = 0
        try:
            for h, ent in handles:
                written = ctypes.c_size_t(0)
                flag = ctypes.c_ulong(1)
                if k.WriteProcessMemory(h, ent["p_param"] + 32, ctypes.byref(flag), 4,
                                        ctypes.byref(written)):
                    stopped += 1
        finally:
            for h, _ in handles:
                k.CloseHandle(h)

        # 等所有已标记退出的常驻线程真正离开代码页（Sleep 100ms），再统一释放内存
        if stopped:
            time.sleep(0.35)
            for ent in chosen:
                _free_entry_memory(ent.get("pid"), ent.get("p_code"), ent.get("p_param"))

        # 顺带清理目标进程已退出的陈旧记录
        for key in list(keep):
            pid = keep[key].get("pid")
            if pid and not psutil.pid_exists(pid):
                del keep[key]

        if keep:
            rt.save_json_atomic(STATE_FILE, keep)
        else:
            try:
                if os.path.exists(STATE_FILE):
                    os.remove(STATE_FILE)
            except Exception:
                pass
    return stopped


def inject_dll(pid, dll_path, quiet=False):
    """把 DLL 注入目标进程（LoadLibrary 远程线程法）。

    经典流程：VirtualAllocEx 写 DLL 路径 -> CreateRemoteThread 调
    目标进程里的 kernel32!LoadLibraryW -> 等线程退出 -> 释放路径内存。

    安全规则与 inject_set_affinity 一致：
      1. 绝不使用本进程地址兜底，算不出 LoadLibraryW 就放弃；
      2. 只对 x64 进程注入，跳过系统关键进程与自身；
      3. 线程超时就不释放内存（避免释放正在使用的页）。
    """
    dll_path = os.path.abspath(dll_path)
    if not os.path.exists(dll_path):
        if not quiet:
            print(f"  [x] DLL 不存在: {dll_path}")
        return False
    try:
        name = psutil.Process(pid).name()
    except Exception:
        if not quiet:
            print(f"  [x] PID={pid} 不存在")
        return False
    if not _safe_target(pid, name):
        if not quiet:
            print(f"  [skip] {name} PID={pid} 是系统/32位/自身进程，跳过")
        return False

    loadlib = remote_func_addr(pid, "kernel32.dll", "LoadLibraryW")
    if not loadlib:
        if not quiet:
            print(f"  [x] {name} PID={pid} 无法定位目标进程里的 LoadLibraryW（放弃注入，绝不兜底）")
        return False

    hproc = k.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hproc:
        if not quiet:
            print(f"  [x] {name} PID={pid} OpenProcess失败 err={ctypes.get_last_error()}")
        return False
    try:
        path_bytes = dll_path.encode("utf-16-le") + b"\x00\x00"
        p_mem = k.VirtualAllocEx(hproc, None, len(path_bytes),
                                 MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
        if not p_mem:
            if not quiet:
                print(f"  [x] VirtualAllocEx 失败 err={ctypes.get_last_error()}")
            return False
        written = ctypes.c_size_t(0)
        if not k.WriteProcessMemory(hproc, p_mem, path_bytes, len(path_bytes),
                                    ctypes.byref(written)):
            if not quiet:
                print(f"  [x] WriteProcessMemory 失败 err={ctypes.get_last_error()}")
            k.VirtualFreeEx(hproc, p_mem, 0, 0x8000)
            return False
        # LoadLibraryW 的线程入口是单参数（lpParameter = 路径指针），
        # CreateRemoteThread 会把该值放进 rcx，符合 x64 调用约定。
        th = k.CreateRemoteThread(hproc, None, 0, loadlib, p_mem, 0, None)
        if not th:
            if not quiet:
                print(f"  [x] CreateRemoteThread 失败 err={ctypes.get_last_error()}")
            k.VirtualFreeEx(hproc, p_mem, 0, 0x8000)
            return False
        try:
            wait = k.WaitForSingleObject(th, 10000)
            code = wintypes.DWORD(0)
            k.GetExitCodeThread(th, ctypes.byref(code))
            if wait != WAIT_OBJECT_0:
                # 线程没退出：不能释放路径内存（LoadLibrary 可能仍在读）
                if not quiet:
                    print(f"  [x] {name} PID={pid} 远程线程超时未退出，保留内存不释放")
                return False
        finally:
            k.CloseHandle(th)
        k.VirtualFreeEx(hproc, p_mem, 0, 0x8000)
        # 线程退出码即 LoadLibraryW 返回的 HMODULE，非 0 表示加载成功
        ok = code.value != 0
        if not quiet:
            print(f"  [{'ok' if ok else 'x'}] {name} PID={pid} "
                  f"LoadLibraryW 返回 HMODULE={hex(code.value)}")
        return ok
    finally:
        k.CloseHandle(hproc)


def collect(names=None, all_windows=False):
    """自适应选目标进程的主窗口；--all 时才枚举全部可见窗口"""
    if not all_windows:
        import winpick
        return [hwnd for hwnd, _, _ in winpick.pick_all_main(names or [])]
    out = []

    def cb(hwnd, _):
        if win32gui.IsWindowVisible(hwnd):
            out.append(hwnd)
        return True

    win32gui.EnumWindows(cb, None)
    return out


def main():
    ap = argparse.ArgumentParser(description="远程注入自设防截图护盾（安全版）")
    ap.add_argument("--names", default="DeepSeek Harness,msedge")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--resident", action="store_true")
    ap.add_argument("--stop-resident", action="store_true")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--verify", action="store_true", default=True)
    ap.add_argument("--dll", default="",
                    help="把指定 DLL 注入到 --target-pid 指定的进程（配合 evasion_hook.dll 使用）")
    ap.add_argument("--target-pid", type=int, default=0,
                    help="DLL 注入的目标进程 PID")
    args = ap.parse_args()

    if args.dll:
        if not args.target_pid:
            print("[inject] --dll 需要同时指定 --target-pid")
            return 1
        ok = inject_dll(args.target_pid, args.dll)
        print(f"[inject] DLL 注入{'成功' if ok else '失败'}")
        return 0 if ok else 1

    if args.stop_resident:
        n = stop_resident()
        print(f"[inject] 已通知 {n} 个常驻线程退出")
        return 0

    if args.status:
        for hwnd in collect(args.names, args.all):
            aff = wintypes.DWORD()
            u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
            tid, pid = win32process.GetWindowThreadProcessId(hwnd)
            try:
                n = psutil.Process(pid).name()
            except Exception:
                n = "?"
            print(f"  PID={pid:<6} {n:<22} hwnd={hwnd:<8} affinity={aff.value} "
                  f"{'受保护' if aff.value == WDA_EXCLUDEFROMCAPTURE else '未保护'}")
        return 0

    hwnds = collect(args.names, args.all)
    print(f"[inject] 目标窗口 {len(hwnds)} 个: names={args.names!r} all={args.all} "
          f"resident={args.resident}")
    okc = 0
    for h in hwnds:
        try:
            if inject_set_affinity(h, verify=args.verify, resident=args.resident):
                okc += 1
        except Exception as e:
            print(f"  [x] hwnd={h} 异常: {e}")
    print(f"[inject] 完成: {okc}/{len(hwnds)} 个窗口已加护盾")
    return 0 if okc else 1


if __name__ == "__main__":
    sys.exit(main())
