#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
virtual_screen.py —— 虚拟屏（Windows 独立桌面隔离）
原理：EnumWindows / GetForegroundWindow / BitBlt(桌面DC) / SetWinEventHook
      全都只看「调用线程所在桌面」的窗口。
      把老师软件留在默认桌面(配诱饵窗口)，把 AI/浏览器放到独立桌面，
      对方枚举不到你的窗口、抓不到你的画面、记不到你的切换。

用法：
  python virtual_screen.py status                    查看桌面与窗口分布
  python virtual_screen.py create [名称]              创建独立桌面
  python virtual_screen.py switch [名称]              切换到独立桌面
  python virtual_screen.py back                      切回默认桌面
  python virtual_screen.py launch <exe> [参数...]     在独立桌面启动程序
  python virtual_screen.py decoy                     在默认桌面放诱饵窗口
  python virtual_screen.py setup                     一键：建桌面+放诱饵+切过去
  python virtual_screen.py verify                    证明两桌面窗口互不可见
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import subprocess
import sys
import time

import win32gui
import win32process
import psutil

k = ctypes.WinDLL("kernel32", use_last_error=True)
u = ctypes.WinDLL("user32", use_last_error=True)
k.GetCurrentThreadId.restype = wintypes.DWORD
k.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
k.GetModuleHandleW.restype = wintypes.HMODULE
k.GetProcAddress.argtypes = [wintypes.HMODULE, wintypes.LPCSTR]
k.GetProcAddress.restype = wintypes.LPVOID

GENERIC_ALL = 0x10000000
DESKTOP_SWITCHDESKTOP = 0x0100
UOI_NAME = 2
STARTF_USESHOWWINDOW = 0x00000001
SW_SHOW = 5
VIRTUAL_NAME = "AntiSpyVirtual"

u.CreateDesktopW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPVOID,
                             wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID]
u.CreateDesktopW.restype = wintypes.HANDLE
u.OpenDesktopW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
u.OpenDesktopW.restype = wintypes.HANDLE
u.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
u.OpenInputDesktop.restype = wintypes.HANDLE
u.SwitchDesktop.argtypes = [wintypes.HANDLE]
u.SwitchDesktop.restype = wintypes.BOOL
u.GetThreadDesktop.argtypes = [wintypes.DWORD]
u.GetThreadDesktop.restype = wintypes.HANDLE
u.SetThreadDesktop.argtypes = [wintypes.HANDLE]
u.SetThreadDesktop.restype = wintypes.BOOL
u.CloseDesktop.argtypes = [wintypes.HANDLE]
u.CloseDesktop.restype = wintypes.BOOL
u.GetUserObjectInformationW.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
                                        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
u.GetUserObjectInformationW.restype = wintypes.BOOL
u.EnumDesktopWindows.argtypes = [wintypes.HANDLE, ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM), wintypes.LPARAM]
u.EnumDesktopWindows.restype = wintypes.BOOL


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p), ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE), ("hStdError", wintypes.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
                ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]


k.CreateProcessW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.LPVOID, wintypes.LPVOID,
    wintypes.BOOL, wintypes.DWORD, wintypes.LPVOID, wintypes.LPCWSTR,
    ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
]
k.CreateProcessW.restype = wintypes.BOOL


def desktop_name(hdesk):
    buf = ctypes.create_unicode_buffer(256)
    need = wintypes.DWORD()
    if u.GetUserObjectInformationW(hdesk, UOI_NAME, buf, 512, ctypes.byref(need)):
        return buf.value
    return "?"


def current_desktop():
    return desktop_name(u.GetThreadDesktop(k.GetCurrentThreadId()))


def input_desktop():
    h = u.OpenInputDesktop(0, False, 0x0001)  # DESKTOP_READOBJECTS（最小权限，避免 GENERIC_ALL 被拒）
    if not h:
        h = u.OpenInputDesktop(0, False, GENERIC_ALL)
    if not h:
        return None, "?"
    name = desktop_name(h)
    return h, name


def open_desktop(name):
    # 桌面全部具体权限位 0x1FF（含 DESKTOP_SWITCHDESKTOP），不带 WRITE_DAC/WRITE_OWNER 更易授权
    h = u.OpenDesktopW(name, 0, False, 0x1FF)
    if not h:
        h = u.OpenDesktopW(name, 0, False, GENERIC_ALL | DESKTOP_SWITCHDESKTOP)
    return h


def create_desktop(name=VIRTUAL_NAME):
    h = open_desktop(name)
    if h:
        print(f"[vscreen] 桌面 {name!r} 已存在")
        return h
    h = u.CreateDesktopW(name, None, None, 0, GENERIC_ALL, None)
    if not h:
        err = ctypes.get_last_error()
        print(f"[vscreen] CreateDesktopW 失败 err={err}")
        return None
    print(f"[vscreen] 已创建独立桌面 {name!r}")
    return h


def switch_to(name):
    h = open_desktop(name)
    if not h:
        print(f"[vscreen] 找不到桌面 {name!r}")
        return False
    ok = u.SwitchDesktop(h)
    u.CloseDesktop(h)
    print(f"[vscreen] 切换桌面 -> {name!r} {'成功' if ok else '失败 err=%d' % ctypes.get_last_error()}")
    return bool(ok)


def windows_on(name):
    h = open_desktop(name)
    if not h:
        return []
    out = []
    CB = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    @CB
    def cb(hwnd, lp):
        if not win32gui.IsWindowVisible(hwnd):
            return True
        tid, pid = win32process.GetWindowThreadProcessId(hwnd)
        try:
            pname = psutil.Process(pid).name()
        except Exception:
            pname = "?"
        out.append((hwnd, pid, pname, win32gui.GetWindowText(hwnd)))
        return True
    u.EnumDesktopWindows(h, cb, 0)
    u.CloseDesktop(h)
    return out


def launch_on(exe, desktop=VIRTUAL_NAME, args=()):
    h = create_desktop(desktop)
    if not h:
        return None
    u.CloseDesktop(h)
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    # lpDesktop 必须带 window station 前缀，否则子进程在独立桌面上加载 DLL 会失败
    si.lpDesktop = desktop if "\\" in desktop else f"winsta0\\{desktop}"
    si.dwFlags = STARTF_USESHOWWINDOW
    si.wShowWindow = SW_SHOW
    pi = PROCESS_INFORMATION()
    # 含空格的路径必须加双引号，否则 CreateProcessW 解析失败
    def _q(s):
        s = str(s)
        return s if (s.startswith('"') and s.endswith('"')) or (" " not in s) else f'"{s}"'
    cmdline = " ".join([_q(exe)] + [_q(a) for a in args])
    ok = k.CreateProcessW(None, cmdline, None, None, False, 0, None, None,
                          ctypes.byref(si), ctypes.byref(pi))
    if not ok:
        print(f"[vscreen] CreateProcessW 失败 err={ctypes.get_last_error()}")
        return None
    print(f"[vscreen] 已在桌面 {desktop!r} 启动 {exe} (PID={pi.dwProcessId})")
    k.CloseHandle(pi.hThread)
    k.CloseHandle(pi.hProcess)
    try:
        import rt
        with rt.state_lock():
            st = rt.load_json(rt.state_path("_vscreen_launched.json"), {})
            if not isinstance(st, dict):
                st = {}
            st[str(int(pi.dwProcessId))] = {"pid": int(pi.dwProcessId), "exe": str(exe), "desktop": desktop}
            rt.save_json_atomic(rt.state_path("_vscreen_launched.json"), st)
    except Exception:
        pass
    return pi.dwProcessId


def cleanup_tracked_virtual_apps(terminate=True):
    """切回 Default，并清理本套件记录、拉起到独立桌面的程序（防宿主被杀后程序困在不可见桌面）"""
    import psutil
    switch_to("Default")
    st = []
    try:
        import rt
        raw = rt.load_json(rt.state_path("_vscreen_launched.json"), {})
        if isinstance(raw, dict):
            st = list(raw.values())
        rt.save_json_atomic(rt.state_path("_vscreen_launched.json"), {})
    except Exception:
        pass

    import inject_shield
    live = []
    for ent in st:
        try:
            pid = int(ent.get("pid") or 0)
            if not pid or pid == os.getpid() or inject_shield.is_self_process(pid):
                continue
            if psutil.pid_exists(pid):
                live.append(pid)
                if terminate:
                    p = psutil.Process(pid)
                    for c in reversed(p.children(recursive=True)):
                        try:
                            c.kill()
                        except Exception:
                            pass
                    p.kill()
                    print(f"[vscreen] 已清理独立桌面内由本套件启动的进程 PID={pid} ({ent.get('exe')})")
        except Exception:
            pass
    return len(live)


def spawn_decoy(desktop="Default"):
    """在默认桌面（老师软件所在桌面）放诱饵窗口，让它抓到无害画面"""
    import rt
    cmd = rt.script_cmd("_decoy_window.py")
    return launch_on(cmd[0], desktop, cmd[1:])


def cmd_status():
    hin, dname = input_desktop()
    print(f"[vscreen] 当前线程桌面={current_desktop()!r}  输入桌面={dname!r}")
    if hin:
        u.CloseDesktop(hin)
    for d in ("Default", VIRTUAL_NAME):
        wins = windows_on(d)
        print(f"[vscreen] 桌面 {d!r} 可见窗口 {len(wins)} 个")
        for hwnd, pid, n, t in wins[:8]:
            print(f"    PID={pid:<6} {n:<22} {t[:50]!r}")


def cmd_verify():
    d0 = windows_on("Default")
    d1 = windows_on(VIRTUAL_NAME)
    s0 = {(p, n) for _, p, n, _ in d0}
    s1 = {(p, n) for _, p, n, _ in d1}
    print(f"[verify] Default 桌面 {len(d0)} 窗 {sorted(s0)}")
    print(f"[verify] {VIRTUAL_NAME} 桌面 {len(d1)} 窗 {sorted(s1)}")
    print(f"[verify] 交集={sorted(s0 & s1)} (空=完全隔离)")
    if s0 and s1 and not (s0 & s1):
        print("[verify] 隔离成立：两个桌面的窗口彼此不可见，EnumWindows/抓屏互不影响。")


def main():
    ap = argparse.ArgumentParser(description="虚拟屏（独立桌面隔离）")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("status")
    sub.add_parser("verify")
    sub.add_parser("create"); sub.add_parser("switch"); sub.add_parser("back")
    sub.add_parser("decoy")
    pv = sub.add_parser("visit"); pv.add_argument("--seconds", type=int, default=15)
    p = sub.add_parser("launch"); p.add_argument("exe"); p.add_argument("args", nargs="*")
    sub.add_parser("setup")
    args = ap.parse_args()
    name = VIRTUAL_NAME

    if args.cmd == "status":
        cmd_status()
    elif args.cmd == "verify":
        cmd_verify()
    elif args.cmd == "create":
        create_desktop(name)
    elif args.cmd == "switch":
        switch_to(name)
    elif args.cmd == "back":
        switch_to("Default")
    elif args.cmd == "decoy":
        spawn_decoy()
    elif args.cmd == "visit":
        secs = max(3, int(args.seconds))
        if switch_to(name):
            print(f"[vscreen] 已切到独立桌面 {name}，{secs} 秒后自动切回 Default（也可点「切回默认桌面」提前返回）", flush=True)
            try:
                time.sleep(secs)
            finally:
                switch_to("Default")
                print("[vscreen] 已自动切回 Default 桌面", flush=True)
        else:
            return 1
    elif args.cmd == "launch":
        launch_on(args.exe, name, args.args)
    elif args.cmd == "setup":
        create_desktop(name)
        spawn_decoy()
        time.sleep(1)
        switch_to(name)
        print("[vscreen] setup 完成：诱饵在 Default，你的工作桌面是 AntiSpyVirtual。")
        print("[vscreen] 接下来在此桌面启动 AI 与浏览器：")
        print(f'  python virtual_screen.py launch "C:\\path\\to\\app.exe"')
    else:
        ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
