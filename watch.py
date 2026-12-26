#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
watch.py —— 守护进程（自愈版）
监控：
  1. 目标窗口护盾：affinity 掉了或常驻线程死了自动补装常驻
  2. 可疑采集/抓屏进程：记录或可选结束（绝不误伤本套件自身/祖先）
  3. helper 自愈：protect_mine 挂了就重启它
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import time

import psutil

import inject_shield
import harden
import rt

u = ctypes.WinDLL("user32", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
WDA = 0x11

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
    interval = max(100, int(a.interval))

    print(f"[watch] 守护启动 interval={interval}ms kill={a.kill} heal={not a.no_heal}")
    seen = set()
    tick = 0
    try:
        while True:
            tick += 1
            for hwnd, pid, name in harden.target_windows():
                aff = wintypes.DWORD()
                u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
                try:
                    if aff.value == WDA and (inject_shield.has_live_resident(pid, hwnd)
                                             or inject_shield.get_resident_entry(pid, hwnd) is None):
                        continue
                    if inject_shield.inject_set_affinity(hwnd, verify=True, resident=True):
                        print(f"[watch] 护盾或常驻线程已补: {name} PID={pid}", flush=True)
                except Exception as e:
                    print(f"[watch] 补护盾失败: {e}")

            for p in psutil.process_iter(["pid", "name", "cmdline"]):
                try:
                    pid = p.info["pid"]
                    if pid == os.getpid() or inject_shield.is_self_process(pid):
                        continue
                    name = (p.info["name"] or "").lower()
                    cmd = " ".join(p.info["cmdline"] or [])
                    reasons = harden.suspicious_reasons(name, cmd)
                    if reasons and (pid, tuple(reasons)) not in seen:
                        seen.add((pid, tuple(reasons)))
                        print(f"[watch] 可疑进程: PID={pid} {name} 理由={','.join(reasons)}", flush=True)
                        if a.kill:
                            p.kill()
                            print(f"[watch] 已结束 PID={pid} {name}", flush=True)
                except Exception:
                    pass

            if not a.no_heal and tick % 5 == 1:
                running = helpers_running()
                missing = [s for s in HEAL_TARGETS if s not in running]
                if missing:
                    heal(missing)

            time.sleep(interval / 1000.0)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
