#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
status.py —— 一键状态面板（一屏看全：护盾/进程/监控面/风险）
用法：
  python status.py
  python status.py --json    机器可读输出
"""
import argparse
import ctypes
from ctypes import wintypes
import json
import os
import sys
import time

import psutil
import win32gui
import win32process

try:
    import dpi_aware
    dpi_aware.ensure_dpi_aware()
except Exception:
    pass

WDA = 0x11
TARGET_KEYS = ("deepseek harness", "msedge", "chrome", "firefox")
HERE = os.path.dirname(os.path.abspath(__file__))

u = ctypes.WinDLL("user32", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]


def collect():
    data = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "admin": False,
        "windows": [],
        "helpers": [],
        "suspicious": [],
        "monitor": {},
        "patch_state": [],
    }
    try:
        data["admin"] = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        pass

    # 目标窗口
    def cb(hwnd, _):
        if not win32gui.IsWindowVisible(hwnd):
            return True
        tid, pid = win32process.GetWindowThreadProcessId(hwnd)
        try:
            n = psutil.Process(pid).name().lower()
        except Exception:
            return True
        if any(k in n for k in TARGET_KEYS):
            aff = wintypes.DWORD()
            u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
            data["windows"].append({
                "pid": pid, "name": n, "hwnd": hwnd,
                "affinity": aff.value, "protected": aff.value == WDA,
            })
        return True

    win32gui.EnumWindows(cb, None)

    # helper 进程
    try:
        import util_proc
        data["helpers"] = util_proc.list_helpers()
    except Exception:
        pass

    # 可疑进程
    try:
        import harden
        for p in psutil.process_iter(["pid", "name", "exe"]):
            try:
                n = (p.info["name"] or "").lower()
                if n in harden.WHITELIST:
                    continue
                if any(kw in n for kw in harden.SUSPICIOUS_NAMES):
                    data["suspicious"].append({"pid": p.info["pid"], "name": n})
            except Exception:
                pass
    except Exception:
        pass

    # 监控面
    try:
        import subprocess
        r = subprocess.run(["sc", "query", "Sysmon"], capture_output=True, text=True,
                           timeout=10, encoding="utf-8", errors="ignore")
        data["monitor"]["sysmon"] = "installed" if "SERVICE_NAME" in (r.stdout or "") else "absent"
        r2 = subprocess.run(["sc", "query", "eventlog"], capture_output=True, text=True,
                            timeout=10, encoding="utf-8", errors="ignore")
        data["monitor"]["eventlog"] = "running" if "RUNNING" in (r2.stdout or "") else "stopped"
    except Exception:
        pass

    # patch 状态
    try:
        import rt
        pf = rt.state_path("_patch_state.json")
        if os.path.exists(pf):
            data["patch_state"] = json.load(open(pf, encoding="utf-8"))
    except Exception:
        pass
    return data


def render(d):
    lines = []
    lines.append(f"===== anticap 状态面板  {d['time']} =====")
    lines.append(f"管理员: {'是' if d['admin'] else '否'}")

    lines.append("")
    lines.append(f"[目标窗口] {len(d['windows'])} 个")
    for w in d["windows"]:
        mark = "受保护" if w["protected"] else "未保护"
        lines.append(f"  PID={w['pid']:<6} {w['name']:<22} affinity={w['affinity']:<4} {mark}")

    lines.append("")
    lines.append(f"[防护进程] {len(d['helpers'])} 个")
    if d["helpers"]:
        for pid, script in d["helpers"]:
            lines.append(f"  PID={pid:<6} {script}")
    else:
        lines.append("  （无）")

    lines.append("")
    lines.append(f"[可疑进程] {len(d['suspicious'])} 个")
    for s in d["suspicious"][:10]:
        lines.append(f"  PID={s['pid']:<6} {s['name']}")

    lines.append("")
    lines.append("[监控面]")
    for k, v in d["monitor"].items():
        lines.append(f"  {k}: {v}")

    if d["patch_state"]:
        lines.append("")
        lines.append(f"[已打桩 API] {len(d['patch_state'])} 条")
        for e in d["patch_state"][:10]:
            lines.append(f"  {e['name']} PID={e['pid']} {e['module']}!{e['func']}")

    lines.append("")
    lines.append("建议动作:")
    prot = sum(1 for w in d["windows"] if w["protected"])
    if d["windows"] and prot < len(d["windows"]):
        lines.append("  python protect_mine.py --once    # 补护盾")
    if d["suspicious"]:
        lines.append("  python sentinel.py kill <进程名>   # 断根")
    if d["monitor"].get("sysmon") == "installed":
        lines.append("  python evasion.py sysmon-off      # 停 Sysmon")
    if not d["helpers"]:
        lines.append("  python watch.py                  # 起守护")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="一键状态面板")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    d = collect()
    if a.json:
        print(json.dumps(d, ensure_ascii=False, indent=1))
    else:
        print(render(d))
    return 0


if __name__ == "__main__":
    sys.exit(main())
