#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fog.py —— 窗口切换记录反制（通用，不依赖目标软件名）
用 SetWinEventHook(EVENT_SYSTEM_FOREGROUND) 监听前台切换，把目标窗口标题改成诱饵；
原始标题持久化到 _fog_titles.json（合并写保留首次原标题，多实例不互相覆盖），
--restore-all 或「一键全部恢复」可完整还原。
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import random
import time
import sys

import win32gui
import win32process
import psutil

try:
    import dpi_aware
    dpi_aware.ensure_dpi_aware()
except Exception:
    pass

user32 = ctypes.WinDLL("user32", use_last_error=True)

EVENT_SYSTEM_FOREGROUND = 0x0003
WINEVENT_OUTOFCONTEXT = 0x0000
WINEVENT_SKIPOWNPROCESS = 0x0002
HWINEVENTHOOK = ctypes.c_void_p
WINEVENTPROC = ctypes.WINFUNCTYPE(
    None, HWINEVENTHOOK, wintypes.DWORD, wintypes.HWND,
    wintypes.LONG, wintypes.LONG, wintypes.DWORD, wintypes.DWORD,
)

user32.SetWinEventHook.argtypes = [
    wintypes.UINT, wintypes.UINT, wintypes.HMODULE, WINEVENTPROC,
    wintypes.DWORD, wintypes.DWORD, wintypes.UINT,
]
user32.SetWinEventHook.restype = HWINEVENTHOOK
user32.UnhookWinEvent.argtypes = [HWINEVENTHOOK]
user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]

DECOYS = [
    "Windows 资源管理器",
    "系统空闲进程",
    "任务管理器",
    "命令提示符",
    "Windows 安全中心",
    "显示属性",
]

# 系统外壳类不迷雾（避免任务栏/桌面类窗口异常）
SKIP_CLASSES = ("Shell_TrayWnd", "Shell_SecondaryTrayWnd", "Progman", "WorkerW",
                "#32768", "tooltips_class32")

state = {
    "pid": 0,
    "name": "",
    "decoy": "",
    "restore": False,
    "log": "",
    "orig": {},
    "switches": 0,
}


def proc_name(pid):
    try:
        return psutil.Process(pid).name().lower()
    except Exception:
        return ""


def protected(hwnd):
    try:
        tid, pid = win32process.GetWindowThreadProcessId(hwnd)
    except Exception:
        return False
    if pid == os.getpid():
        return False
    if state["pid"] and pid != state["pid"]:
        return False
    pn = proc_name(pid)
    try:
        import rt
        if rt.is_own_gui_proc(pn):
            return False
    except Exception:
        pass
    try:
        if win32gui.GetClassName(hwnd) in SKIP_CLASSES:
            return False
    except Exception:
        pass
    names = [n.strip().lower() for n in state["name"].split(",") if n.strip()]
    if names and not any(n in pn for n in names):
        return False
    return True


def decoy_title():
    return state["decoy"] or random.choice(DECOYS)


def _fog_state_path():
    import rt
    return rt.state_path("_fog_titles.json")


def _save_orig():
    """与磁盘记录做合并写：已有 hwnd 保留磁盘上第一次的原始标题，新 hwnd 追加，绝不整表覆盖丢别人的记录"""
    import rt
    with rt.state_lock():
        disk = rt.load_json(_fog_state_path(), {})
        merged = {}
        if isinstance(disk, dict):
            for k, v in disk.items():
                try:
                    ik = int(k)
                    if v is not None and str(v) != "":
                        merged[ik] = str(v)
                except Exception:
                    continue
        for k, v in state["orig"].items():
            if k not in merged and v:
                merged[int(k)] = str(v)
        rt.save_json_atomic(_fog_state_path(), {str(k): v for k, v in merged.items()})
        state["orig"] = merged


def restore_all():
    import rt
    with rt.state_lock():
        data = rt.load_json(_fog_state_path(), {})
        # 先在锁内清空记录，再逐窗恢复，防止其它运行中的 fog 读到旧记录
        rt.save_json_atomic(_fog_state_path(), {})
    n = 0
    if isinstance(data, dict):
        for k, orig in data.items():
            try:
                hwnd = int(k)
            except Exception:
                continue
            try:
                if orig is not None and win32gui.IsWindow(hwnd):
                    if win32gui.GetWindowText(hwnd) != str(orig):
                        win32gui.SetWindowText(hwnd, str(orig))
                    n += 1
            except Exception:
                pass
    try:
        if os.path.exists(_fog_state_path()):
            os.remove(_fog_state_path())
    except Exception:
        pass
    print(f"[fog] 已恢复 {n} 个窗口的原始标题", flush=True)
    return 0


def write_log(hwnd, old, new, pid):
    if not state["log"]:
        return
    try:
        with open(state["log"], "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%H:%M:%S')} switch hwnd={hwnd} pid={pid} "
                    f"'{old}' -> '{new}'\n")
    except Exception:
        pass


def fog_one(hwnd):
    if not win32gui.IsWindow(hwnd) or not protected(hwnd):
        return
    try:
        cur = win32gui.GetWindowText(hwnd)
    except Exception:
        return
    # 原本就没有标题的窗口不改（避免把无标题工具窗改成诱饵后又无原标题可还原）
    if not cur or not cur.strip():
        return
    target = decoy_title()
    if cur == target:
        return
    # 不把一个已知的诱饵标题当成「原始标题」存进去
    if hwnd not in state["orig"] and cur and cur not in DECOYS:
        state["orig"][hwnd] = cur
        _save_orig()
    try:
        win32gui.SetWindowText(hwnd, target)
    except Exception:
        return
    write_log(hwnd, cur, target,
              win32process.GetWindowThreadProcessId(hwnd)[1])


def restore_one(hwnd):
    if not state["restore"]:
        return
    orig = state["orig"].get(hwnd)
    if not orig or not win32gui.IsWindow(hwnd):
        return
    try:
        win32gui.SetWindowText(hwnd, orig)
    except Exception:
        pass


@WINEVENTPROC
def on_foreground(hook, event, hwnd, idObject, idChild, dwEventThread, dwmsEventTime):
    if event != EVENT_SYSTEM_FOREGROUND or not hwnd:
        return
    state["switches"] += 1
    fg = hwnd
    if state["restore"]:
        for h in list(state["orig"].keys()):
            if h != fg:
                restore_one(h)
    fog_one(fg)


def sweep():
    def cb(hwnd, _):
        if win32gui.IsWindowVisible(hwnd) and protected(hwnd):
            fog_one(hwnd)
        return True
    try:
        win32gui.EnumWindows(cb, None)
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser(description="窗口切换记录反制")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--name", default="")
    ap.add_argument("--decoy", default="")
    ap.add_argument("--restore", action="store_true")
    ap.add_argument("--log", default="")
    ap.add_argument("--interval", type=int, default=400)
    ap.add_argument("--restore-all", action="store_true", help="从持久化记录恢复全部被改窗口的原始标题")
    args = ap.parse_args()

    if args.restore_all:
        return restore_all()

    import rt
    disk_orig = rt.load_json(_fog_state_path(), {})
    state["orig"] = {}
    if isinstance(disk_orig, dict):
        for k, v in disk_orig.items():
            try:
                if v is not None and str(v) != "":
                    state["orig"][int(k)] = str(v)
            except Exception:
                pass

    state.update(pid=args.pid, name=args.name, decoy=args.decoy,
                 restore=args.restore, log=args.log)
    interval = max(50, int(args.interval))

    hook = user32.SetWinEventHook(
        EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, None,
        on_foreground, 0, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS)
    if not hook:
        print("[fog] SetWinEventHook 失败", file=sys.stderr)
        return 1

    print(f"[fog] pid={args.pid} name={args.name!r} decoy={args.decoy!r} "
          f"restore={args.restore} interval={interval}ms")
    print("[fog] 运行中，Ctrl+C 退出。切换窗口时对方日志将记录诱饵标题。")
    tick = 0
    try:
        while True:
            sweep()
            tick += 1
            if tick == 1 or tick % 25 == 0:
                print(f"[fog] 心跳#{tick} 捕获切换 {state['switches']} 次，"
                      f"已迷雾窗口 {len(state['orig'])} 个", flush=True)
            time.sleep(interval / 1000.0)
    except KeyboardInterrupt:
        print("\n[fog] 已退出。")
    finally:
        user32.UnhookWinEvent(hook)
    return 0


if __name__ == "__main__":
    sys.exit(main())
