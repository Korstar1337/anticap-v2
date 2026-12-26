#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fog.py —— 窗口切换记录反制（通用，不依赖目标软件名）
原理：监控软件靠 GetForegroundWindow + GetWindowTextW 记录"你切到了哪个窗口"。
      本程序用 SetWinEventHook(EVENT_SYSTEM_FOREGROUND) 全局监听前台切换，
      在切换瞬间把受保护窗口的标题改成诱饵，并定时轮询持续压制，
      让对方日志里记录的窗口标题全部失真。
用法：
  python fog.py                          保护所有可见顶层窗口，标题改成随机诱饵
  python fog.py --pid 1234               只保护指定 PID
  python fog.py --name chrome            只保护进程名含 chrome 的窗口
  python fog.py --decoy "系统进程"        固定诱饵标题
  python fog.py --restore               离开前台时恢复真实标题
  python fog.py --log switch_log.txt    把切换事件记到本地（看对方是否还在记）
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

state = {
    "pid": 0,
    "name": "",
    "decoy": "",
    "restore": False,
    "log": "",
    "orig": {},        # hwnd -> 原始标题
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
    if state["pid"] and pid != state["pid"]:
        return False
    pn = proc_name(pid)
    try:
        import rt
        if rt.is_own_gui_proc(pn):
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
    try:
        import rt
        rt.save_json_atomic(_fog_state_path(), {str(k): v for k, v in state["orig"].items()})
    except Exception:
        pass


def restore_all():
    import rt
    data = rt.load_json(_fog_state_path(), {})
    n = 0
    if isinstance(data, dict):
        for k, orig in data.items():
            try:
                hwnd = int(k)
            except Exception:
                continue
            try:
                if win32gui.IsWindow(hwnd):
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
    target = decoy_title()
    if cur == target:
        return
    if hwnd not in state["orig"] and cur:
        state["orig"][hwnd] = cur
        _save_orig()
    try:
        win32gui.SetWindowText(hwnd, target)   # 跨进程改标题：发送 WM_SETTEXT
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
    # 先把上一个前台恢复（可选），再迷雾当前前台
    fg = hwnd
    if state["restore"]:
        for h in list(state["orig"].keys()):
            if h != fg:
                restore_one(h)
    fog_one(fg)


def sweep():
    """定时兜底：持续把所有受保护窗口标题压成诱饵，防止程序自己改回。"""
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
    state["orig"] = {int(k): v for k, v in rt.load_json(_fog_state_path(), {}).items() if str(k).isdigit()}

    state.update(pid=args.pid, name=args.name, decoy=args.decoy,
                 restore=args.restore, log=args.log)

    hook = user32.SetWinEventHook(
        EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, None,
        on_foreground, 0, 0, WINEVENT_OUTOFCONTEXT)
    if not hook:
        print("[fog] SetWinEventHook 失败", file=sys.stderr)
        return 1

    print(f"[fog] pid={args.pid} name={args.name!r} decoy={args.decoy!r} "
          f"restore={args.restore} interval={args.interval}ms")
    print("[fog] 运行中，Ctrl+C 退出。切换窗口时对方日志将记录诱饵标题。")
    tick = 0
    try:
        while True:
            sweep()
            tick += 1
            if tick == 1 or tick % 25 == 0:
                print(f"[fog] 心跳#{tick} 捕获切换 {state['switches']} 次，"
                      f"已迷雾窗口 {len(state['orig'])} 个", flush=True)
            time.sleep(args.interval / 1000.0)
    except KeyboardInterrupt:
        user32.UnhookWinEvent(hook)
        print("\n[fog] 已退出。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
