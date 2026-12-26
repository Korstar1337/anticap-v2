#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
protect_mine.py —— 只保护指定进程的专用入口（常驻线程版，每窗口最多一个存活常驻）

安全设计：
  1. 每个窗口只装一个常驻线程，之后只读检查 + 常驻线程活性检查；
  2. 常驻线程意外死亡但护盾值还在时也能检测到并补装；
  3. --fog 子进程独立写日志文件（不共享 stdout 管道导致 GUI 读取卡死），
     退出时用 rt.stop_popen 整树回收（冻结模式不会留下内层 fog 孤儿进程）。

用法：
  python protect_mine.py
  python protect_mine.py --interval 2000
  python protect_mine.py --names "DeepSeek Harness,msedge,chrome"
  python protect_mine.py --fog --decoy "系统空闲进程"
  python protect_mine.py --once
  python protect_mine.py --status
  python protect_mine.py --cleanup
"""
import argparse
import ctypes
from ctypes import wintypes
import sys
import time

import win32gui
import win32process
import psutil

import inject_shield
import rt

try:
    import dpi_aware
    dpi_aware.ensure_dpi_aware()
except Exception:
    pass

u = ctypes.WinDLL("user32", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
WDA = 0x11
DEFAULT_NAMES = ["DeepSeek Harness", "msedge"]


def target_windows(names):
    import winpick
    return winpick.pick_all_main(names)


def get_affinity(hwnd):
    aff = wintypes.DWORD()
    if u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff)):
        return aff.value
    return -1


def status(names):
    wins = target_windows(names)
    print(f"[status] 找到 {len(wins)} 个目标窗口")
    for hwnd, pid, n in wins:
        a = get_affinity(hwnd)
        print(f"  PID={pid:<6} {n:<22} hwnd={hwnd:<8} "
              f"affinity={a} {'受保护' if a == WDA else '未保护'}")
    return wins


def main():
    ap = argparse.ArgumentParser(description="定向保护（常驻线程版）")
    ap.add_argument("--names", default="")
    ap.add_argument("--interval", type=int, default=2000)
    ap.add_argument("--fog", action="store_true")
    ap.add_argument("--decoy", default="系统空闲进程")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--cleanup", action="store_true")
    args = ap.parse_args()

    if args.cleanup:
        n = inject_shield.stop_resident()
        print(f"[protect_mine] 已停止 {n} 个常驻线程并回收远程内存")
        return 0

    names = [n.strip() for n in args.names.split(",") if n.strip()] if args.names else DEFAULT_NAMES
    interval = max(100, int(args.interval))

    if args.status:
        status(names)
        return 0

    fog_proc = None
    done = set()
    last_wins = []
    okc = 0
    print(f"[protect_mine] 定向保护: {', '.join(names)}")
    print("[protect_mine] 模式: 每窗口最多一个常驻线程自维持 + 活性检查")
    try:
        if args.fog:
            fog_proc = rt.spawn_script(
                "fog.py",
                "--name", ",".join(names), "--decoy", args.decoy,
                "--interval", str(interval), log_name="fog_pm.log")
            print(f"[protect_mine] 已启动切换迷雾 fog.py (PID={fog_proc.pid}，日志见 logs\\fog_pm.log)", flush=True)

        tick = 0
        while True:
            wins = target_windows(names)
            last_wins = wins
            okc = 0
            for hwnd, pid, n in wins:
                a = get_affinity(hwnd)
                if a == WDA:
                    # 若已有常驻状态记录但线程死了，补装；其它非本进程装的非 WDA 护盾不打扰
                    if inject_shield.get_resident_entry(pid, hwnd) is not None and not inject_shield.has_live_resident(pid, hwnd):
                        done.discard((pid, hwnd))
                    else:
                        okc += 1
                        done.add((pid, hwnd))
                        continue
                try:
                    if inject_shield.inject_set_affinity(hwnd, verify=True, resident=True):
                        okc += 1
                        done.add((pid, hwnd))
                        print(f"[protect_mine] 常驻护盾已装 {n} PID={pid} hwnd={hwnd}", flush=True)
                except Exception as e:
                    print(f"  [x] {n} PID={pid}: {e}")
            tick += 1
            if tick == 1 or tick % 10 == 0:
                print(f"[protect_mine] 心跳#{tick} {okc}/{len(wins)} 个窗口受护盾保护", flush=True)
            if args.once:
                break
            time.sleep(interval / 1000.0)
    except KeyboardInterrupt:
        pass
    finally:
        if fog_proc is not None:
            rt.stop_popen(fog_proc, timeout=3.0)
        print("\n[protect_mine] 已退出（常驻线程仍在目标进程里维持护盾，"
              "用 --cleanup 或「一键全部恢复」彻底取消）")
    if args.once:
        return 0 if (last_wins and okc == len(last_wins)) else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
