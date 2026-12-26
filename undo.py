#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
undo.py —— 一键取消全部反制，恢复原样
顺序很重要：
  1. 先通知所有常驻线程退出（stopFlag=1），否则它们 100ms 后会把护盾重新设回来
  2. 停掉所有防护进程（严格只杀我们自己的 python 脚本，绝不误杀 DSH）
  3. 把 AI 界面与浏览器窗口的 affinity 归 0
  4. 清理临时文件
用法：
  python undo.py              # 全部撤销
  python undo.py --status     # 只看当前状态，不动
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import sys

import win32gui
import win32process
import psutil

import inject_shield

u = ctypes.WinDLL("user32", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
WDA = 0x11


def scan_windows():
    """扫描所有可见且带护盾的窗口（不限进程名）。

    tia_only.py 会给白名单以外的任意进程加护盾，所以不能只扫固定几个进程名；
    直接按 affinity == WDA 判定，才能把所有被隐藏的窗口恢复干净。
    """
    out = []

    def cb(hwnd, _):
        if not win32gui.IsWindowVisible(hwnd):
            return True
        aff = wintypes.DWORD()
        if not u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff)):
            return True
        if aff.value != WDA:
            return True
        tid, pid = win32process.GetWindowThreadProcessId(hwnd)
        try:
            n = psutil.Process(pid).name().lower()
        except Exception:
            n = "?"
        out.append((hwnd, pid, n, aff.value))
        return True

    win32gui.EnumWindows(cb, None)
    return out


def main():
    ap = argparse.ArgumentParser(description="一键取消反制")
    ap.add_argument("--status", action="store_true")
    a = ap.parse_args()

    wins = scan_windows()
    print("[undo] 当前受保护窗口:")
    for hwnd, pid, n, aff in wins:
        print(f"  PID={pid:<6} {n:<22} hwnd={hwnd:<8} affinity={aff} "
              f"{'受保护' if aff == WDA else '未保护'}")

    if a.status:
        return 0

    print("\n[undo] 步骤1：通知常驻线程退出")
    n_stop = inject_shield.stop_resident()
    print(f"  已通知 {n_stop} 个常驻线程")

    print("[undo] 步骤2：结束防护进程")
    import util_proc
    # 允许其他 undo.py 实例存活，避免并发停止时互相杀掉
    for pid, name in util_proc.kill_helpers(allow=("undo.py",)):
        print(f"  已结束 PID={pid} {name}")

    print("[undo] 步骤3：还原已打桩的采集 API + 取消窗口护盾（affinity -> 0）")
    try:
        import patch_api
        patch_api.restore()
    except Exception as e:
        print(f"  还原打桩 API 异常: {e}")
    n = 0
    dwm = ctypes.WinDLL("dwmapi", use_last_error=True)
    for hwnd, pid, name, aff in wins:
        if aff == WDA:
            cloak = ctypes.c_ulong(0)
            dwm.DwmSetWindowAttribute(hwnd, 13, ctypes.byref(cloak), 4)
            if inject_shield.inject_set_affinity(hwnd, verify=True, value=0):
                n += 1
    print(f"  已取消 {n} 个窗口的护盾")

    print("[undo] 步骤4：清理临时文件")
    import rt
    for f in ("demo_tmp.bmp", "_before.json", "_after.json", "_resident_state.json",
              "_patch_state.json"):
        p = rt.state_path(f)
        if os.path.exists(p):
            try:
                os.remove(p)
                print(f"  已删除 {f}")
            except Exception as e:
                print(f"  删除 {f} 失败: {e}")

    print("\n[undo] 复查:")
    for hwnd, pid, n, aff in scan_windows():
        print(f"  PID={pid:<6} {n:<22} affinity={aff} "
              f"{'仍受保护' if aff == WDA else '已恢复'}")
    print("[undo] 完成。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
