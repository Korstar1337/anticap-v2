#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
watch.py —— 守护进程（自愈版）
监控对象：
  1. 目标窗口护盾：affinity 掉了就补常驻注入
  2. 对方进程：发现可疑采集进程就记录/可选结束
  3. 自身：被结束自动重启（由 run_all.bat / master 拉起）
  4. helper 进程：protect_mine 挂了就重启它（自愈）
用法：
  python watch.py                  # 守护（护盾 + 记录可疑进程 + 自愈）
  python watch.py --kill           # 发现可疑进程直接结束（谨慎）
  python watch.py --no-heal        # 关掉 helper 自愈
  python watch.py --interval 2000
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import subprocess
import sys
import time

import psutil
import win32gui
import win32process

import inject_shield
import harden
import rt

u = ctypes.WinDLL("user32", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
WDA = 0x11
HERE = os.path.dirname(os.path.abspath(__file__))

# 需要自愈的 helper（自己不在里面，避免自己重启自己）
HEAL_TARGETS = ("protect_mine.py",)


def helpers_running():
    try:
        import util_proc
        return {s for _, s in util_proc.list_helpers()}
    except Exception:
        return set()


def heal(missing):
    for script in missing:
        try:
            p = rt.spawn_script(script, log_name=script.replace(".py", "_heal.log"))
            print(f"[watch] 自愈: 已重启 {script} PID={p.pid}", flush=True)
        except Exception as e:
            print(f"[watch] 自愈失败 {script}: {e}")


def main():
    ap = argparse.ArgumentParser(description="守护进程（自愈版）")
    ap.add_argument("--kill", action="store_true")
    ap.add_argument("--no-heal", action="store_true")
    ap.add_argument("--interval", type=int, default=2000)
    a = ap.parse_args()

    print(f"[watch] 守护启动 interval={a.interval}ms kill={a.kill} heal={not a.no_heal}")
    seen = set()
    tick = 0
    while True:
        tick += 1
        # 1) 护盾守护
        for hwnd, pid, name in harden.target_windows():
            aff = wintypes.DWORD()
            u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
            if aff.value != WDA:
                try:
                    inject_shield.inject_set_affinity(hwnd, verify=True, resident=True)
                    print(f"[watch] 护盾掉了已补: {name} PID={pid}", flush=True)
                except Exception as e:
                    print(f"[watch] 补护盾失败: {e}")

        # 2) 可疑进程
        for p in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                name = (p.info["name"] or "").lower()
                cmd = " ".join(p.info["cmdline"] or []).lower()
                if "anticap" in cmd:
                    continue
                if name in harden.WHITELIST:
                    continue
                for kw in harden.SUSPICIOUS_NAMES:
                    if kw in name and (p.info["pid"], name) not in seen:
                        seen.add((p.info["pid"], name))
                        print(f"[watch] 可疑进程: PID={p.info['pid']} {name}", flush=True)
                        if a.kill:
                            p.kill()
                            print(f"[watch] 已结束 PID={p.info['pid']} {name}")
                        break
            except Exception:
                pass

        # 3) helper 自愈（每 5 轮查一次）
        if not a.no_heal and tick % 5 == 1:
            running = helpers_running()
            missing = [s for s in HEAL_TARGETS if s not in running]
            if missing:
                heal(missing)

        time.sleep(a.interval / 1000.0)


if __name__ == "__main__":
    sys.exit(main())
