#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
protect_mine.py —— 只保护「AI 界面 + 浏览器」的专用入口（常驻线程版，零重复注入）

原理：外部进程对浏览器/AI 窗口调 SetWindowDisplayAffinity 会被 UIPI 拒绝(err=5)，
      所以用远程线程注入让目标进程自己设 WDA_EXCLUDEFROMCAPTURE。
安全设计（防止把目标进程搞崩）：
  1. 每个窗口只注入一次，装一个常驻循环线程（Sleep 100ms 自维持护盾）；
  2. 之后每轮只读 GetWindowDisplayAffinity 检查，不再重复注入；
  3. 目标进程重启（PID 变了）才重新注入一次；
  4. 退出时通过 stopFlag 让常驻线程优雅退出，并释放远程内存。

默认目标：DeepSeek Harness.exe（AI 界面）、msedge.exe（浏览器）
用法：
  python protect_mine.py                  # 守护（每个窗口只注入一次）
  python protect_mine.py --interval 2000  # 只读检查间隔毫秒
  python protect_mine.py --names "DeepSeek Harness,msedge,chrome"
  python protect_mine.py --fog            # 额外开启窗口切换标题迷雾
  python protect_mine.py --once           # 设一次就退出
  python protect_mine.py --status         # 只读查看护盾状态
  python protect_mine.py --cleanup        # 通知所有常驻线程退出
"""
import argparse
import ctypes
from ctypes import wintypes
import os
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
    """每个目标 PID 只选自适应打分最高的主窗口"""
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
    ap = argparse.ArgumentParser(description="只保护 AI 界面与浏览器（常驻线程版）")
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
        print(f"[protect_mine] 已通知 {n} 个常驻线程退出")
        return 0

    names = [n.strip() for n in args.names.split(",") if n.strip()] if args.names else DEFAULT_NAMES

    if args.status:
        status(names)
        return 0

    here = os.path.dirname(os.path.abspath(__file__))
    fog_proc = None
    done = set()  # (pid, hwnd) 已装常驻线程的窗口，绝不重复注入
    print(f"[protect_mine] 定向保护: {', '.join(names)}")
    print("[protect_mine] 模式: 每个窗口只注入一次（常驻线程自维持），之后只读检查")
    try:
        if args.fog:
            fog_proc = rt.spawn_script(
                "fog.py",
                "--name", ",".join(names), "--decoy", args.decoy,
                "--interval", str(args.interval), inherit=True)
            print(f"[protect_mine] 已启动切换迷雾 fog.py (PID={fog_proc.pid})")

        tick = 0
        while True:
            wins = target_windows(names)
            okc = 0
            for hwnd, pid, n in wins:
                a = get_affinity(hwnd)
                if a == WDA:
                    okc += 1
                    done.add((pid, hwnd))
                    continue
                if (pid, hwnd) in done:
                    # 已装常驻线程但护盾没了（可能被对方程序重置），重新装一次
                    done.discard((pid, hwnd))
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
            time.sleep(args.interval / 1000.0)
    except KeyboardInterrupt:
        pass
    finally:
        if fog_proc and fog_proc.poll() is None:
            fog_proc.terminate()
            try:
                fog_proc.wait(timeout=3)
            except Exception:
                fog_proc.kill()
        print("\n[protect_mine] 已退出（常驻线程仍在目标进程里维持护盾，"
              "用 --cleanup 或 undo.py 停止）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
