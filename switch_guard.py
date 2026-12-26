#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
switch_guard.py —— 切屏日志反制（实测有效方案）

分析对方 AI 软件记录切屏的三条链路与对应反制：

  链路1  定时 GetForegroundWindow() + GetWindowTextW() 轮询
         -> 独立桌面：对方桌面里根本没有你的窗口，GetForegroundWindow 返回它自己的窗口
  链路2  SetWinEventHook(EVENT_SYSTEM_FOREGROUND) 事件回调
         -> 独立桌面：WinEventHook 只看同一桌面，跨桌面收不到你的切换事件
  链路3  写日志落盘（WriteFile 到 png/log/csv）
         -> 进程查杀 + 日志封锁（sentinel.py kill / lock）

另外提供 decoy 标题模式（不切桌面时）：切屏瞬间把标题改成诱饵。
注意：不要去 inline patch user32 的 GetForegroundWindow 等系统函数——
      它们是 API Set 跳转，直接改字节会破坏指令流导致目标进程崩溃。

用法：
  python switch_guard.py status              # 看当前切屏监听面
  python switch_guard.py decoy               # 独立桌面+诱饵（最彻底，推荐）
  python switch_guard.py fog                 # 仅标题诱饵（不切桌面）
  python switch_guard.py back                # 切回默认桌面
  python switch_guard.py kill <进程名>        # 断掉采集进程
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import subprocess
import sys

import win32gui
import win32process
import psutil

HERE = os.path.dirname(os.path.abspath(__file__))


def status():
    print("===== 切屏监听面 =====")
    fg = win32gui.GetForegroundWindow()
    tid, pid = win32process.GetWindowThreadProcessId(fg)
    try:
        pname = psutil.Process(pid).name()
    except Exception:
        pname = "?"
    print(f"当前前台: PID={pid} {pname} hwnd={fg} title={win32gui.GetWindowText(fg)[:60]!r}")

    import harden
    cands = []
    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            n = (p.info["name"] or "").lower()
            if n in harden.WHITELIST:
                continue
            if any(k in n for k in harden.SUSPICIOUS_NAMES):
                cands.append((p.info["pid"], p.info["name"]))
        except Exception:
            pass
    print(f"可疑监听进程: {len(cands)} 个")
    for c in cands[:10]:
        print(f"  PID={c[0]:<6} {c[1]}")

    try:
        import virtual_screen as vs
        hin, dname = vs.input_desktop()
        print(f"当前输入桌面: {dname}")
        hd = vs.open_desktop(vs.VIRTUAL_NAME)
        print(f"AntiSpyVirtual: {'已创建' if hd else '未创建'}")
        if hd:
            vs.u.CloseDesktop(hd)
        if hin:
            vs.u.CloseDesktop(hin)
    except Exception as e:
        print(f"桌面查询失败: {e}")
    print("\n推荐: python switch_guard.py decoy")


def decoy():
    """独立桌面 + 默认桌面诱饵窗口 + 切到独立桌面（后台宿主保持桌面句柄）"""
    import rt
    print("[switch_guard] 启动独立桌面隔离 + 诱饵窗口 ...")
    p = rt.spawn_script("vscreen_host.py", "--decoy", "--switch",
                        log_name="vscreen_host_switch.log")
    print(f"[switch_guard] 虚拟屏宿主已启动 PID={p.pid}（停止该进程即释放桌面）")


def fog():
    """仅标题诱饵（不切桌面）"""
    import rt
    print("[switch_guard] 启动标题诱饵 ...")
    p = rt.spawn_script("fog.py", log_name="fog_switch.log")
    print(f"[switch_guard] 标题迷雾已启动 PID={p.pid}")


def back():
    import rt
    rt.run_script("virtual_screen.py", "back")


def main():
    ap = argparse.ArgumentParser(description="切屏日志反制")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("status")
    sub.add_parser("decoy")
    sub.add_parser("fog")
    sub.add_parser("back")
    p = sub.add_parser("kill"); p.add_argument("name")
    a = ap.parse_args()

    if a.cmd == "status":
        return status()
    if a.cmd == "decoy":
        return decoy()
    if a.cmd == "fog":
        return fog()
    if a.cmd == "back":
        return back()
    if a.cmd == "kill":
        import rt
        return rt.run_script("sentinel.py", "kill", a.name, timeout=None).returncode
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
