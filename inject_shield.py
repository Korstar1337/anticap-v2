#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
inject_shield.py —— 远程线程注入，让目标进程自己给自己加防截图护盾（安全加固版）

安全规则（防止把目标进程搞崩）：
  1. 绝不使用"本进程地址"兜底 —— 算不出目标进程里的函数地址就放弃注入；
  2. 函数地址必须落在目标模块的 [base, base+size) 区间内；
  3. 只对 x64 进程注入，跳过系统关键进程、本套件自身/祖先进程与 32 位进程；
  4. 常驻线程记录 TID：停止时先写 stopFlag 并 WaitForSingleObject 等线程真正退出，
     确认退出后才释放远程代码/参数内存，绝不盲等后强释放崩掉目标进程；
  5. 同一 (pid, hwnd) 已有活着的常驻线程时不重复注入。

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
import time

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
# CREATE_THREAD(0x2) | VM_OPERATION(0x8) | VM_READ(0x10) | VM_WRITE(0x20) | QUERY_INFORMATION(0x400)
PROC_INJECT_ACCESS = 0x043A
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READWRITE = 0x40
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
WDA_EXCLUDEFROMCAPTURE = 0x11
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
STILL_ACTIVE = 0x00000103
ERROR_INVALID_PARAMETER = 87
SYNCHRONIZE = 0x00100000
THREAD_QUERY_LIMITED_INFORMATION = 0x0800

# 绝不注入的系统关键进程
PROTECTED_NAMES = {
    "system", "system idle process", "smss.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe",
    "dwm.exe", "fontdrvhost.exe", "spoolsv.exe", "sihost.exe", "ctfmon.exe",
}

# --all 等全窗枚举时额外跳过的系统外壳进程（不给任务栏/桌面/输入法外壳加盾或注入）
SHELL_NAMES = {
    "explorer.exe", "textinputhost.exe", "applicationframehost.exe",
    "shellexperiencehost.exe", "startmenuexperiencehost.exe", "searchapp.exe",
    "searchhost.exe", "systemsettings.exe", "lockapp.exe", "logonui.exe",
}

import rt

HERE = os.path.dirname(os.path.abspath(__file__))
STATE_FILE = rt.state_path("_resident_state.json")
TARGETS_STATE_FILE = rt.state_path("_shield_targets.json")
CLOAK_STATE_FILE = rt.state_path("_shield_cloak.json")
try:
    rt.enable_debug_privilege()
except Exception:
    pass

# ---- 函数原型 ----
k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k.OpenProcess.restype = wintypes.HANDLE
k.CloseHandle.argtypes = [wintypes.HANDLE]
k.CloseHandle.restype = wintypes.BOOL
k.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k.OpenThread.restype = wintypes.HANDLE
k.VirtualAllocEx.argtypes = [wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t,
                             wintypes.DWORD, wintypes.DWORD]
k.VirtualAllocEx.restype = wintypes.LPVOID
k.VirtualFreeEx.argtypes = [wintypes.HANDLE, wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD]
k.VirtualFreeEx.restype = wintypes.BOOL
k.WriteProcessMemory.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.LPCVOID,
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
k.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
k.GetModuleHandleW.restype = wintypes.HMODULE
k.LoadLibraryW.argtypes = [wintypes.LPCWSTR]
k.LoadLibraryW.restype = wintypes.HMODULE
k.GetProcAddress.argtypes = [wintypes.HMODULE, wintypes.LPCSTR]
k.GetProcAddress.restype = wintypes.LPVOID

u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
u.GetWindowDisplayAffinity.restype = wintypes.BOOL
u.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
u.SetWindowDisplayAffinity.restype = wintypes.BOOL
u.IsWindow.argtypes = [wintypes.HWND]
u.IsWindow.restype = wintypes.BOOL

# ---- shellcode ----
# 一次性：参数 {hwnd:u64, affinity:u64, funcAddr:u64}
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
# 注意 Windows x64 第 1 参数在 RCX：Sleep 是单参数函数，必须 mov ecx,100 且把 Sleep 地址放 rax 再 call rax
# （上游原版写 mov rcx,[Sleep]; mov edx,100; call rcx 实际调成了 Sleep(Sleep地址≈25天)，导致循环只跑一次！）
SHELLCODE_RESIDENT = bytes([
    0x53, 0x48, 0x89, 0xCB,              # push rbx; mov rbx, rcx
    0x8B, 0x43, 0x20,                    # loop: mov eax, [rbx+32] (stopFlag)
    0x85, 0xC0,                          # test eax, eax
    0x75, 0x2B,                          # jnz done (+0x2B)
    0x48, 0x8B, 0x0B,                    # mov rcx, [rbx]      (hwnd)
    0x48, 0x8B, 0x53, 0x08,              # mov rdx, [rbx+8]    (affinity)
    0x4C, 0x8B, 0x53, 0x10,              # mov r10, [rbx+16]   (SetWindowDisplayAffinity)
    0x48, 0x83, 0xEC, 0x30,              # sub rsp, 0x30
    0x41, 0xFF, 0xD2,                    # call r10
    0x48, 0x83, 0xC4, 0x30,              # add rsp, 0x30
    0x48, 0x8B, 0x43, 0x18,              # mov rax, [rbx+24]   (Sleep 函数地址放 rax)
    0xB9, 0x64, 0x00, 0x00, 0x00,        # mov ecx, 100        (第 1 参数 dwMilliseconds=100 放 rcx!)
    0x48, 0x83, 0xEC, 0x30,              # sub rsp, 0x30
    0xFF, 0xD0,                          # call rax            (调用 Sleep(100))
    0x48, 0x83, 0xC4, 0x30,              # add rsp, 0x30
    0xEB, 0xCE,                          # jmp loop (-0x32)
    0x5B, 0x31, 0xC0, 0xC3,              # done: pop rbx; xor eax, eax; ret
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


def _self_family_pids():
    out = {k.GetCurrentProcessId()}
    try:
        cur = psutil.Process(os.getpid())
        for _ in range(32):
            ppid = cur.ppid()
            if not ppid or ppid in out:
                break
            out.add(ppid)
            cur = psutil.Process(ppid)
    except Exception:
        pass
    return out


_SELF_FAMILY = _self_family_pids()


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


def local_proc_addr(modname, funcname):
    my_base = k.GetModuleHandleW(modname)
    if not my_base:
        my_base = k.LoadLibraryW(modname)
    if not my_base:
        return None, None
    my_func = k.GetProcAddress(my_base, funcname.encode())
    return my_base, my_func


def remote_func_addr(pid, modname, funcname):
    """目标进程里 modname!funcname 的绝对地址；算不出返回 None（绝不兜底）"""
    my_base, my_func = local_proc_addr(modname, funcname)
    if not my_base or not my_func:
        return None
    offset = my_func - my_base
    tbase, tsize = module_info(pid, modname)
    if not tbase:
        return None
    addr = tbase + offset
    if tsize and not (tbase <= addr < tbase + tsize):
        return None
    return addr


def is_wow64(pid):
    """True = 32 位进程（x64 shellcode 不适用）"""
    h = k.OpenProcess(0x1000, False, pid)
    if not h:
        return False
    try:
        wow = wintypes.BOOL(0)
        if k.IsWow64Process(h, ctypes.byref(wow)):
            return bool(wow.value)
        return False
    finally:
        k.CloseHandle(h)


def is_self_process(pid):
    if pid in _SELF_FAMILY:
        return True
    if rt.IS_FROZEN:
        try:
            return os.path.normcase(psutil.Process(pid).exe()) == os.path.normcase(sys.executable)
        except Exception:
            return False
    return False


def _safe_target(pid, name):
    if pid in (0, 4) or pid in _SELF_FAMILY:
        return False
    if name.lower() in PROTECTED_NAMES:
        return False
    if is_self_process(pid):
        return False
    if is_wow64(pid):
        return False
    return True


def _open_process_vm(pid, want_all=False):
    h = k.OpenProcess(PROC_INJECT_ACCESS, False, pid)
    if not h and want_all:
        h = k.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    return h


def record_shield_target(hwnd, pid, prev_aff):
    """记录本套件加盾前的原始 affinity，供撤销时精准还原（保留首次记录不覆盖）"""
    try:
        with rt.state_lock():
            data = rt.load_json(TARGETS_STATE_FILE, {})
            if not isinstance(data, dict):
                data = {}
            key = str(int(hwnd))
            if key not in data:
                data[key] = {"pid": int(pid), "prev_aff": int(prev_aff)}
                rt.save_json_atomic(TARGETS_STATE_FILE, data)
    except Exception:
        pass


def record_cloak(hwnd, pid=0):
    try:
        with rt.state_lock():
            data = rt.load_json(CLOAK_STATE_FILE, {})
            if not isinstance(data, dict):
                data = {}
            data[str(int(hwnd))] = int(pid or 0)
            rt.save_json_atomic(CLOAK_STATE_FILE, data)
    except Exception:
        pass


def _alloc_and_write(hproc, code, param_bytes):
    p_code = k.VirtualAllocEx(hproc, None, len(code), MEM_COMMIT | MEM_RESERVE,
                              PAGE_EXECUTE_READWRITE)
    if not p_code:
        return None, None
    p_param = k.VirtualAllocEx(hproc, None, len(param_bytes), MEM_COMMIT | MEM_RESERVE,
                              PAGE_READWRITE)
    if not p_param:
        k.VirtualFreeEx(hproc, p_code, 0, MEM_RELEASE)
        return None, None
    written = ctypes.c_size_t(0)
    ok1 = k.WriteProcessMemory(hproc, p_code, code, len(code), ctypes.byref(written)) and written.value == len(code)
    written2 = ctypes.c_size_t(0)
    ok2 = k.WriteProcessMemory(hproc, p_param, param_bytes, len(param_bytes), ctypes.byref(written2)) and written2.value == len(param_bytes)
    if not ok1 or not ok2:
        k.VirtualFreeEx(hproc, p_code, 0, MEM_RELEASE)
        k.VirtualFreeEx(hproc, p_param, 0, MEM_RELEASE)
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


k.GetProcessIdOfThread.argtypes = [wintypes.HANDLE]
k.GetProcessIdOfThread.restype = wintypes.DWORD


def _open_thread_wait(tid, expected_pid=None):
    if not tid:
        return None, "notid"
    h = k.OpenThread(SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION, False, int(tid))
    if h:
        # TID 可能被系统复用给其它进程的线程：必须校验线程所属 PID
        if expected_pid:
            owner = k.GetProcessIdOfThread(h)
            if owner and owner != int(expected_pid):
                k.CloseHandle(h)
                return None, "dead"
        return h, "ok"
    if ctypes.get_last_error() in (ERROR_INVALID_PARAMETER, 5):
        # 87=线程不存在；若 expected_pid 仍活着而 OpenThread 报 5 权限错则保守按 unknown
        if ctypes.get_last_error() == 5 and expected_pid and psutil.pid_exists(int(expected_pid)):
            return None, "unknown"
        return None, "dead"
    return None, "unknown"


def is_thread_alive(tid, expected_pid=None):
    h, st = _open_thread_wait(tid, expected_pid)
    if st == "dead":
        return False
    if st == "notid":
        return None
    if not h:
        return None
    try:
        w = k.WaitForSingleObject(h, 0)
        if w == WAIT_OBJECT_0:
            return False
        if w == WAIT_TIMEOUT:
            return True
        return None
    finally:
        k.CloseHandle(h)


def _free_entry_memory(pid, p_code, p_param):
    if not pid or not psutil.pid_exists(pid):
        return
    h = _open_process_vm(pid)
    if not h:
        h = k.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        return
    try:
        if p_code:
            k.VirtualFreeEx(h, p_code, 0, MEM_RELEASE)
        if p_param:
            k.VirtualFreeEx(h, p_param, 0, MEM_RELEASE)
    finally:
        k.CloseHandle(h)


def _terminate_resident_entry(ent, wait_ms=2000, legacy_sleep_ms=800):
    """安全停一个常驻条目并释放内存：返回 True 表示已确认退出（或进程已消亡）可删记录"""
    try:
        pid = int(ent.get("pid") or 0)
        p_code = int(ent.get("p_code") or 0)
        p_param = int(ent.get("p_param") or 0)
        tid = int(ent.get("tid") or 0)
    except Exception:
        return False
    if not pid or not psutil.pid_exists(pid):
        return True

    h = _open_process_vm(pid)
    if not h:
        # 打不开目标进程（权限不够或已退出）：不能乱释放，若进程已消失则可清记录
        return not psutil.pid_exists(pid)

    th = None
    try:
        written = ctypes.c_size_t(0)
        flag = ctypes.c_ulong(1)
        if p_param:
            k.WriteProcessMemory(h, p_param + 32, ctypes.byref(flag), 4, ctypes.byref(written))

        if tid:
            th, st = _open_thread_wait(tid, pid)
            if st == "dead":
                exited = True
            elif th:
                w = k.WaitForSingleObject(th, wait_ms)
                exited = (w == WAIT_OBJECT_0)
            else:
                # OpenThread 被拒绝但进程可写：保守处理，确认进程还在就不释放内存
                exited = not psutil.pid_exists(pid)
        else:
            # 兼容没有记录 tid 的旧版条目：写标志后多等一会儿，但不释放内存防崩目标
            time.sleep(legacy_sleep_ms / 1000.0)
            exited = not psutil.pid_exists(pid)
            if not exited and p_code and p_param:
                # 无法确认线程退出，内存留给目标进程（仅 2 页），但保留状态记录供下次重试
                return False

        if exited:
            if p_code:
                k.VirtualFreeEx(h, p_code, 0, MEM_RELEASE)
            if p_param:
                k.VirtualFreeEx(h, p_param, 0, MEM_RELEASE)
            return True
        return False
    finally:
        if th:
            k.CloseHandle(th)
        k.CloseHandle(h)


def _load_resident_dict():
    data = rt.load_json(STATE_FILE, {})
    return data if isinstance(data, dict) else {}


def get_resident_entry(pid, hwnd):
    data = _load_resident_dict()
    ent = data.get(f"{int(pid)}:{int(hwnd)}")
    return ent if isinstance(ent, dict) else None


def has_live_resident(pid, hwnd):
    """指定窗口是否已有仍存活的常驻护盾线程（用于守护自愈与去重）"""
    ent = get_resident_entry(pid, hwnd)
    if not ent:
        return False
    alive = is_thread_alive(ent.get("tid"), int(pid))
    if alive is True:
        return True
    if alive is False:
        # 线程已退出：顺手清理它的远程内存与陈旧状态（不影响新记录）
        try:
            if _terminate_resident_entry(ent, wait_ms=200):
                with rt.state_lock():
                    cur = _load_resident_dict()
                    key = f"{int(pid)}:{int(hwnd)}"
                    if key in cur and cur[key].get("p_param") == ent.get("p_param"):
                        del cur[key]
                        if cur:
                            rt.save_json_atomic(STATE_FILE, cur)
                        elif os.path.exists(STATE_FILE):
                            os.remove(STATE_FILE)
        except Exception:
            pass
        return False
    # 无法打开线程句柄时（跨权限场景），若目标进程还在且条目存在则视为可能存活，避免反复堆线程
    return psutil.pid_exists(int(pid))


def inject_set_affinity(hwnd, verify=True, value=None, resident=False, quiet=False):
    """在目标进程上下文里调用 SetWindowDisplayAffinity。

    resident=True 时安装常驻循环线程（每个窗口最多一个存活常驻线程，不重复堆叠）。
    """
    if value is None:
        value = WDA_EXCLUDEFROMCAPTURE
    if not u.IsWindow(hwnd):
        if not quiet:
            print(f"  [x] hwnd={hwnd} 已不存在")
        return False
    tid, pid = win32process.GetWindowThreadProcessId(hwnd)
    try:
        proc = psutil.Process(pid)
        name = proc.name()
    except Exception:
        return False

    if not _safe_target(pid, name):
        if not quiet:
            print(f"  [skip] {name} PID={pid} 是系统/自身/32位进程，跳过")
        return False

    prev_aff = wintypes.DWORD()
    has_prev = u.GetWindowDisplayAffinity(hwnd, ctypes.byref(prev_aff))
    if value in (WDA_EXCLUDEFROMCAPTURE, 1):
        record_shield_target(hwnd, pid, prev_aff.value if has_prev else 0)

    func_addr = remote_func_addr(pid, "user32.dll", "SetWindowDisplayAffinity")
    if not func_addr:
        if not quiet:
            print(f"  [x] {name} PID={pid} 无法定位目标进程里的 SetWindowDisplayAffinity（放弃注入）")
        return False

    if resident:
        key = f"{pid}:{hwnd}"
        existing = get_resident_entry(pid, hwnd)
        if existing:
            alive = is_thread_alive(existing.get("tid"), pid)
            if alive is True and existing.get("p_param"):
                # 已有存活常驻线程：更新远程参数 affinity 字段，由常驻线程在 100ms 周期内应用
                hproc_w = _open_process_vm(pid)
                okw = False
                if hproc_w:
                    try:
                        vbuf = ctypes.c_ulonglong(value)
                        written = ctypes.c_size_t(0)
                        okw = bool(k.WriteProcessMemory(hproc_w, existing["p_param"] + 8,
                                                        ctypes.byref(vbuf), 8, ctypes.byref(written)))
                    finally:
                        k.CloseHandle(hproc_w)
                if not okw:
                    u.SetWindowDisplayAffinity(hwnd, value)
                aff = wintypes.DWORD()
                for _ in range(24):
                    if u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff)) and aff.value == value:
                        if not quiet:
                            print(f"  [ok] {name} PID={pid} hwnd={hwnd} 复用已有常驻线程，affinity={aff.value}")
                        return True
                    time.sleep(0.05)
                if not verify:
                    return False
                print(f"  [x] {name} PID={pid} hwnd={hwnd} 常驻线程未在预期时间内应用 affinity={value}")
                return False
            elif alive is False:
                # 旧常驻线程已死：先释放其残留远程内存并清记录，再注入新的
                if _terminate_resident_entry(existing, wait_ms=100):
                    with rt.state_lock():
                        cur = _load_resident_dict()
                        if key in cur and cur[key].get("p_param") == existing.get("p_param"):
                            del cur[key]
                            if cur:
                                rt.save_json_atomic(STATE_FILE, cur)
                            elif os.path.exists(STATE_FILE):
                                os.remove(STATE_FILE)

    hproc = _open_process_vm(pid, want_all=True)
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
            tid_val = wintypes.DWORD(0)
            th = k.CreateRemoteThread(hproc, None, 0, p_code, p_param, 0, ctypes.byref(tid_val))
            if not th:
                if not quiet:
                    print(f"  [x] {name} CreateRemoteThread失败 err={ctypes.get_last_error()}")
                k.VirtualFreeEx(hproc, p_code, 0, MEM_RELEASE)
                k.VirtualFreeEx(hproc, p_param, 0, MEM_RELEASE)
                return False
            thread_id = int(tid_val.value or 0)
            k.CloseHandle(th)
            # 常驻线程不退出 → 不释放远程内存，记录 TID 供安全停止时等待确认退出
            new_ent = {"pid": pid, "name": name, "hwnd": hwnd,
                       "p_code": p_code, "p_param": p_param, "tid": thread_id}
            with rt.state_lock():
                data = _load_resident_dict()
                old = data.get(key)
                data[key] = new_ent
                rt.save_json_atomic(STATE_FILE, data)
            # 若覆盖了同 key 的其它旧条目且内存页不同，安全终止并释放旧页
            if isinstance(old, dict) and old.get("p_param") not in (None, p_param):
                _terminate_resident_entry(old, wait_ms=1500)

            if verify:
                ok = False
                aff = wintypes.DWORD()
                for _ in range(24):
                    if u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff)) and aff.value == value:
                        ok = True
                        break
                    time.sleep(0.05)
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
            if not quiet:
                print(f"  [x] {name} PID={pid} 远程线程超时未退出，保留内存不释放")
            return False
        k.VirtualFreeEx(hproc, p_code, 0, MEM_RELEASE)
        k.VirtualFreeEx(hproc, p_param, 0, MEM_RELEASE)

        if verify:
            aff = wintypes.DWORD()
            for _ in range(10):
                got = u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
                if got and aff.value == value:
                    break
                time.sleep(0.04)
            ok = bool(got) and aff.value == value
            if not quiet:
                print(f"  [{'ok' if ok else 'x'}] {name} PID={pid} hwnd={hwnd} "
                      f"affinity={aff.value} "
                      f"({'0x11=受保护' if value == WDA_EXCLUDEFROMCAPTURE else '已设 ' + hex(value)})")
            return ok
        return True
    finally:
        k.CloseHandle(hproc)


def stop_resident(hwnds=None, pids=None):
    """给常驻线程的 stopFlag 写 1，等待线程真正退出后再释放远程内存。

    hwnds / pids 为 None 时停止全部；指定其中之一时只停匹配的常驻线程。
    顺带清理已死进程的陈旧记录，并尝试停掉目标窗口已销毁但仍空转的常驻线程。
    """
    hwnd_filter = set(int(h) for h in hwnds) if hwnds is not None else None
    pid_filter = set(int(p) for p in pids) if pids is not None else None

    with rt.state_lock():
        data = _load_resident_dict()
        snapshot = dict(data)

    to_stop = []
    for key, ent in snapshot.items():
        if not isinstance(ent, dict):
            to_stop.append((key, ent, True))
            continue
        pid = ent.get("pid")
        hwnd = ent.get("hwnd")
        if not pid or not psutil.pid_exists(pid):
            to_stop.append((key, ent, True))  # 进程已死，直接清记录
            continue
        match = True
        if hwnd_filter is not None and hwnd not in hwnd_filter:
            match = False
        if pid_filter is not None and pid not in pid_filter:
            match = False
        # 窗口已销毁但线程可能仍空转：无论过滤条件如何都清理掉它
        win_gone = bool(hwnd) and not bool(u.IsWindow(hwnd))
        if match or win_gone:
            to_stop.append((key, ent, win_gone and not match))

    stopped = 0
    done_keys = {}  # key -> 已处理条目的 p_param（防并发新注入被误删）
    for key, ent, implicit in to_stop:
        if not isinstance(ent, dict):
            done_keys[key] = None
            continue
        ok = _terminate_resident_entry(ent, wait_ms=2000)
        if ok:
            done_keys[key] = ent.get("p_param")
            if not implicit:
                stopped += 1

    with rt.state_lock():
        cur = _load_resident_dict()
        for key, pp in done_keys.items():
            if key in cur and (cur[key].get("p_param") == pp if isinstance(cur[key], dict) else True):
                del cur[key]
        # 再清一遍已死进程的陈旧记录
        for key in list(cur):
            ent = cur[key]
            if isinstance(ent, dict) and ent.get("pid") and not psutil.pid_exists(ent["pid"]):
                del cur[key]
        if cur:
            rt.save_json_atomic(STATE_FILE, cur)
        else:
            try:
                if os.path.exists(STATE_FILE):
                    os.remove(STATE_FILE)
            except Exception:
                pass
    return stopped


def inject_dll(pid, dll_path, quiet=False):
    """把 DLL 注入目标进程（LoadLibraryW 远程线程法）。"""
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
            print(f"  [skip] {name} PID={pid} 是系统/自身/32位进程，跳过")
        return False

    loadlib = remote_func_addr(pid, "kernel32.dll", "LoadLibraryW")
    if not loadlib:
        if not quiet:
            print(f"  [x] {name} PID={pid} 无法定位目标进程里的 LoadLibraryW（放弃注入）")
        return False

    hproc = _open_process_vm(pid, want_all=True)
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
        ok_w = k.WriteProcessMemory(hproc, p_mem, path_bytes, len(path_bytes), ctypes.byref(written)) and written.value == len(path_bytes)
        if not ok_w:
            if not quiet:
                print(f"  [x] WriteProcessMemory 失败 err={ctypes.get_last_error()}")
            k.VirtualFreeEx(hproc, p_mem, 0, MEM_RELEASE)
            return False
        th = k.CreateRemoteThread(hproc, None, 0, loadlib, p_mem, 0, None)
        if not th:
            if not quiet:
                print(f"  [x] CreateRemoteThread 失败 err={ctypes.get_last_error()}")
            k.VirtualFreeEx(hproc, p_mem, 0, MEM_RELEASE)
            return False
        try:
            wait = k.WaitForSingleObject(th, 10000)
            code = wintypes.DWORD(0)
            k.GetExitCodeThread(th, ctypes.byref(code))
            if wait != WAIT_OBJECT_0:
                if not quiet:
                    print(f"  [x] {name} PID={pid} 远程线程超时未退出，保留内存不释放")
                return False
        finally:
            k.CloseHandle(th)
        k.VirtualFreeEx(hproc, p_mem, 0, MEM_RELEASE)
        ok = code.value != 0
        if not quiet:
            print(f"  [{'ok' if ok else 'x'}] {name} PID={pid} "
                  f"LoadLibraryW 返回 HMODULE={hex(code.value)}")
        return ok
    finally:
        k.CloseHandle(hproc)


def collect(names=None, all_windows=False):
    """自适应选目标进程的主窗口；--all 枚举可见窗口（跳过系统外壳、系统关键与本套件自身进程）"""
    if not all_windows:
        import winpick
        return [hwnd for hwnd, _, _ in winpick.pick_all_main(names or [])]
    out = []

    def cb(hwnd, _):
        if not win32gui.IsWindowVisible(hwnd):
            return True
        try:
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
            n = psutil.Process(pid).name().lower()
        except Exception:
            return True
        if n in PROTECTED_NAMES or n in SHELL_NAMES or is_self_process(pid):
            return True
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
        print(f"[inject] 已通知 {n} 个常驻线程退出并安全回收内存")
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
