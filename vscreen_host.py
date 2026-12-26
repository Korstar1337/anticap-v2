#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vscreen_host.py —— 常驻宿主：持有独立桌面句柄，保证桌面存活
桌面对象在最后一个句柄关闭时被销毁，所以必须有一个长驻进程握着它。
用法：
  python vscreen_host.py                 # 创建并持有 AntiSpyVirtual 桌面，前台守候
  python vscreen_host.py --name X        # 自定义桌面名
  python vscreen_host.py --launch C:\\path\\app.exe [args...]   # 在该桌面启动程序
  python vscreen_host.py --list          # 列出该桌面上的窗口
  python vscreen_host.py --switch        # 切换到该桌面
  python vscreen_host.py --decoy         # 在默认桌面放诱饵窗口
  Ctrl+C 退出（释放桌面句柄；若当前正处于该桌面会先切回 Default 桌面）
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import sys
import time

import virtual_screen as vs

u = ctypes.WinDLL("user32", use_last_error=True)


def main():
    ap = argparse.ArgumentParser(description="独立桌面常驻宿主")
    ap.add_argument("--name", default=vs.VIRTUAL_NAME)
    ap.add_argument("--launch", default="")
    ap.add_argument("args", nargs="*")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--switch", action="store_true")
    ap.add_argument("--decoy", action="store_true")
    a = ap.parse_args()

    if a.list:
        for hwnd, pid, n, t in vs.windows_on(a.name):
            print(f"  PID={pid:<6} {n:<24} {t[:60]!r}")
        return 0

    hdesk = vs.open_desktop(a.name) or vs.create_desktop(a.name)
    if not hdesk:
        print("[host] 无法创建/打开桌面")
        return 1
    print(f"[host] 已持有桌面 {a.name!r} (handle={hdesk})，保持存活中...")

    if a.switch:
        vs.switch_to(a.name)
    if a.decoy:
        vs.spawn_decoy()
    if a.launch:
        exe = a.launch
        # 用 pythonw 启动 GUI 程序，避免控制台子系统在独立桌面上的 DLL 加载问题
        if exe.lower().endswith("python.exe"):
            exe = exe[:-4] + "w.exe"
        vs.launch_on(exe, a.name, a.args)

    print("[host] Ctrl+C 退出（释放桌面句柄；其中程序不会被 Windows 自动结束）")
    try:
        while True:
            time.sleep(2)
            wins = vs.windows_on(a.name)
            if wins:
                print(f"[host] 桌面 {a.name!r} 上 {len(wins)} 个窗口: "
                      f"{[w[2] for w in wins[:5]]}", flush=True)
    except KeyboardInterrupt:
        print("\n[host] 退出")
    finally:
        # 若当前输入桌面还停留在该独立桌面，先切回 Default 防止用户卡在失联桌面
        try:
            hin, dname = vs.input_desktop()
            if hin:
                u.CloseDesktop(hin)
            if dname == a.name:
                vs.switch_to("Default")
        except Exception:
            pass
        u.CloseDesktop(hdesk)
    return 0


if __name__ == "__main__":
    sys.exit(main())
