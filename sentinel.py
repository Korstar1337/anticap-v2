#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sentinel.py —— 可疑采集进程嗅探 + 断根（通用）
  snapshot <path>   进程快照
  diff <a> <b>      对比新增进程（按 PID+进程名判定新实例）
  sniff [--seconds] 可疑采集行为嗅探
  kill <进程名>      结束进程树 + 清 Run 键/服务/计划任务（豁免自身与祖先/本套件）
  lock <日志文件>    清空并锁定写入 ACL
  unlock <日志文件>  恢复继承 ACL（解除 lock）
"""
import argparse
import csv
import io
import json
import os
import re
import subprocess
import sys
import time

import psutil

RUN_KEYS = [
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
]

CAPTURE_HINTS = ("gdi32", "user32", "dwmapi", "windows.graphics.capture")
FILE_HINTS = (".png", ".jpg", ".jpeg", ".bmp", ".log", ".txt", ".csv")


def snapshot(path):
    rows = []
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "create_time"]):
        try:
            i = p.info
            rows.append({
                "pid": i["pid"], "name": i["name"], "exe": i["exe"],
                "cmdline": " ".join(i["cmdline"] or []),
                "create_time": i["create_time"],
            })
        except Exception:
            pass
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False, indent=1)
    print(f"[snap] {len(rows)} 个进程 -> {path}")
    return 0


def diff(a, b):
    try:
        with open(a, encoding="utf-8") as f:
            da = json.load(f)
        with open(b, encoding="utf-8") as f:
            db = json.load(f)
    except Exception as e:
        print(f"[diff] 读取快照失败: {e}")
        return 1
    ka = {(r.get("pid"), (r.get("name") or "").lower()) for r in da}
    print("[diff] 新出现的进程实例：")
    n = 0
    for r in db:
        key = (r.get("pid"), (r.get("name") or "").lower())
        if key not in ka:
            n += 1
            print(f"  PID={r.get('pid'):<6} {str(r.get('name')):<28} {r.get('exe')}")
            if r.get("cmdline"):
                print(f"        cmdline: {r['cmdline']}")
    print(f"[diff] 共 {n} 个新增进程实例")
    return 0


def loaded_capture_modules(pid):
    hits = []
    try:
        import win32process
        import win32api
        h = win32api.OpenProcess(0x0400 | 0x0010, False, pid)
        if not h:
            return hits
        try:
            mods = win32process.EnumProcessModules(h)
            for m in mods:
                try:
                    name = win32process.GetModuleFileNameEx(h, m)
                except Exception:
                    continue
                low = name.lower()
                if any(k in low for k in CAPTURE_HINTS):
                    hits.append(os.path.basename(low))
        finally:
            win32api.CloseHandle(h)
    except Exception:
        pass
    return sorted(set(hits))


def _read_handle_count():
    """一次 NtQuerySystemInformation 拿到所有进程句柄数，缓冲不够时自动扩容重试"""
    import ctypes
    from ctypes import wintypes
    import platform
    if platform.architecture()[0] != "64bit":
        out = {}
        for p in psutil.process_iter(["pid"]):
            try:
                out[p.pid] = p.num_handles()
            except Exception:
                pass
        return out
    ntdll = ctypes.WinDLL("ntdll")
    ntdll.NtQuerySystemInformation.argtypes = [wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
                                               ctypes.POINTER(wintypes.ULONG)]
    ntdll.NtQuerySystemInformation.restype = ctypes.c_uint32
    SystemProcessInformation = 5
    STATUS_INFO_LENGTH_MISMATCH = 0xC0000004

    size = 2 * 1024 * 1024
    for _ in range(7):
        buf = ctypes.create_string_buffer(size)
        ret_len = wintypes.ULONG(0)
        ret = ntdll.NtQuerySystemInformation(SystemProcessInformation, buf, size, ctypes.byref(ret_len))
        if ret == STATUS_INFO_LENGTH_MISMATCH:
            size *= 2
            continue
        if ret != 0:
            return {}
        limit = min(size, ret_len.value if ret_len.value else size)
        out = {}
        off = 0
        guard = 0
        while off + 0x68 <= limit and guard < 65536:
            guard += 1
            nxt = ctypes.c_ulong.from_buffer(buf, off).value
            if nxt != 0 and (nxt < 0x68 or off + nxt > limit):
                break  # 异常偏移保护，防止死循环或越界
            pid = ctypes.c_ulonglong.from_buffer(buf, off + 0x50).value & 0xFFFFFFFF
            hc = ctypes.c_ulong.from_buffer(buf, off + 0x60).value
            if pid:
                out[pid] = hc
            if nxt == 0:
                break
            off += nxt
        return out
    return {}


def sniff(seconds=6):
    seconds = max(1, int(seconds))
    print(f"[sniff] 采样 {seconds}s，寻找：加载采集模块 + 句柄数异常 + 新写入图片/日志 ...")
    base = {}
    for p in psutil.process_iter(["pid", "name"]):
        try:
            base[p.pid] = (p.info["name"], p.num_handles())
        except Exception:
            pass

    cand = {}
    for p in psutil.process_iter(["pid", "name"]):
        try:
            pid = p.pid
            mods = loaded_capture_modules(pid)
            if mods:
                cand[pid] = (p.info["name"], mods)
        except Exception:
            pass

    hc = _read_handle_count()
    growth = sorted(
        ((pid, hc[pid] - base.get(pid, ("", 0))[1]) for pid in cand if pid in hc),
        key=lambda x: -x[1])
    top = {pid for pid, g in growth[:8] if g > 20}
    open_files = {}
    for pid in top:
        try:
            fs = set()
            for f in psutil.Process(pid).open_files():
                low = f.path.lower()
                if any(h in low for h in FILE_HINTS):
                    fs.add(f.path)
            open_files[pid] = fs
        except Exception:
            open_files[pid] = set()

    end = time.time() + seconds
    while time.time() < end:
        time.sleep(1)
        hc2 = _read_handle_count()
        for pid, (name, mods) in cand.items():
            try:
                handles = hc2.get(pid, 0)
                bhandles = base.get(pid, (name, 0))[1]
                score = 0
                if handles - bhandles > 20:
                    score += 2
                newfiles = []
                if pid in top:
                    cur = set()
                    for f in psutil.Process(pid).open_files():
                        low = f.path.lower()
                        if any(h in low for h in FILE_HINTS):
                            cur.add(f.path)
                    newfiles = list(cur - open_files.get(pid, set()))
                    open_files[pid] = cur
                    if newfiles:
                        score += 3
                if "dwmapi.dll" in mods or "windows.graphics.capture" in mods:
                    score += 1
                if score >= 3:
                    print(f"  [?] PID={pid:<6} {name:<26} 评分={score} "
                          f"模块={mods} 句柄+{handles-bhandles} 新文件={newfiles[:3]}", flush=True)
            except Exception:
                pass
    print("[sniff] 采样结束。评分>=3 且持续写图片/日志的进程即高度可疑。")
    return 0


def kill_tree(name):
    name = (name or "").strip()
    if len(name) < 3:
        print(f"[kill] 拒绝执行：进程名关键字 {name!r} 过短（至少 3 个字符），防止模糊子串误杀大批进程")
        return 1
    import util_proc
    import inject_shield
    skip_pids = {os.getpid()} | set(util_proc.ancestor_pids(os.getpid()))
    targets = []
    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            pn = (p.info["name"] or "")
            pid = p.info["pid"]
            if pid in skip_pids or inject_shield.is_self_process(pid):
                continue
            if name.lower() in pn.lower():
                targets.append(p)
        except Exception:
            pass
    if not targets:
        print(f"[kill] 未找到可安全结束的、进程名含 {name!r} 的目标（已自动排除本套件与父进程链）")
        return 1
    failed = 0
    killed = 0
    for p in targets:
        try:
            kids = p.children(recursive=True)
            for c in reversed(kids):
                try:
                    c.kill()
                except Exception:
                    pass
            p.kill()
            killed += 1
            print(f"[kill] 已结束 PID={p.pid} {p.name()} 及其 {len(kids)} 个子进程")
        except Exception as e:
            failed += 1
            print(f"[kill] 失败 PID={p.pid}: {e}")
    clean_persistence(name)
    return 0 if killed > 0 and failed == 0 else 1


def clean_persistence(name):
    import winreg
    print("[clean] 清理 Run 键/服务/计划任务 ...")
    removed_run = 0
    for key in RUN_KEYS:
        hive, sub = (winreg.HKEY_CURRENT_USER, key.split("\\", 1)[1]) if key.startswith("HKCU") \
            else (winreg.HKEY_LOCAL_MACHINE, key.split("\\", 1)[1])
        try:
            access = winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY
            with winreg.OpenKey(hive, sub, 0, access) as k:
                vals = []
                i = 0
                while True:
                    try:
                        vals.append(winreg.EnumValue(k, i))
                        i += 1
                    except OSError:
                        break
                # 先完整枚举再按名删除，避免边删边递增下标漏掉紧随其后的项
                for n, v, _ in vals:
                    if name.lower() in str(v).lower() or name.lower() in n.lower():
                        try:
                            winreg.DeleteValue(k, n)
                            removed_run += 1
                            print(f"  [-] {key} -> {n}")
                        except Exception as e:
                            print(f"  [x] 删除 {n} 失败: {e}")
        except Exception:
            pass
    print(f"  Run 键共清除 {removed_run} 项")

    # 服务
    try:
        out = subprocess.run(["sc", "query", "state=", "all"], capture_output=True,
                             timeout=30, encoding="oem", errors="replace").stdout or ""
        for line in out.splitlines():
            ls = line.lstrip()
            if not ls.upper().startswith("SERVICE_NAME"):
                continue
            svc = ls.split(":", 1)[1].strip()
            if not svc or name.lower() not in svc.lower():
                continue
            subprocess.run(["sc", "stop", svc], capture_output=True, timeout=15,
                           encoding="oem", errors="replace")
            subprocess.run(["sc", "config", svc, "start=", "disabled"], capture_output=True,
                           timeout=15, encoding="oem", errors="replace")
            print(f"  [-] 服务已停止并禁用: {svc}")
    except Exception as e:
        print(f"  [--] 服务清理跳过: {e}")

    # 计划任务（用 csv 模块正确解析字段内逗号，保留任务路径前导反斜杠）
    try:
        out = subprocess.run(["schtasks", "/query", "/fo", "csv"],
                             capture_output=True, timeout=45,
                             encoding="oem", errors="replace").stdout or ""
        rows = list(csv.reader(io.StringIO(out)))
        for idx, row in enumerate(rows):
            if not row:
                continue
            tname = row[0].strip()
            if idx == 0 and (tname.lower() == "taskname" or "任务" in tname):
                continue
            if name.lower() not in tname.lower():
                continue
            if tname.lower().startswith("\\microsoft\\windows\\"):
                continue  # 绝不动 Windows 系统自带计划任务
            subprocess.run(["schtasks", "/delete", "/tn", tname, "/f"],
                           capture_output=True, timeout=20,
                           encoding="oem", errors="replace")
            print(f"  [-] 已尝试删除计划任务: {tname}")
    except Exception as e:
        print(f"  [--] 计划任务清理跳过: {e}")


def lock_log(path):
    if not os.path.exists(path):
        print(f"[lock] 文件不存在: {path}")
        return 1
    truncated = False
    try:
        with open(path, "w", encoding="utf-8"):
            pass
        truncated = True
        print(f"[lock] 已清空: {path}")
    except Exception as e:
        print(f"[lock] 清空失败（文件可能被占用，将继续尝试 ACL 拒绝写入）: {e}")
    r = subprocess.run(["icacls", path, "/inheritance:r", "/deny", "*S-1-1-0:(W,D,M)"],
                       capture_output=True, timeout=15, encoding="oem", errors="replace")
    print(f"[lock] ACL (rc={r.returncode}): {((r.stdout or '') + (r.stderr or '')).strip()}")
    return 0 if r.returncode == 0 else 1


def unlock_log(path):
    if not os.path.exists(path):
        print(f"[unlock] 文件不存在: {path}")
        return 1
    r = subprocess.run(["icacls", path, "/reset"],
                       capture_output=True, timeout=15, encoding="oem", errors="replace")
    print(f"[unlock] ACL 重置 (rc={r.returncode}): {((r.stdout or '') + (r.stderr or '')).strip()}")
    return 0 if r.returncode == 0 else 1


def main():
    ap = argparse.ArgumentParser(description="可疑采集进程嗅探与断根")
    sub = ap.add_subparsers(dest="cmd")
    p1 = sub.add_parser("snapshot"); p1.add_argument("path")
    p2 = sub.add_parser("diff"); p2.add_argument("a"); p2.add_argument("b")
    psn = sub.add_parser("sniff"); psn.add_argument("--seconds", type=int, default=6)
    p3 = sub.add_parser("kill"); p3.add_argument("name")
    p4 = sub.add_parser("lock"); p4.add_argument("path")
    p5 = sub.add_parser("unlock"); p5.add_argument("path")
    args = ap.parse_args()
    if args.cmd == "snapshot":
        return snapshot(args.path)
    elif args.cmd == "diff":
        return diff(args.a, args.b)
    elif args.cmd == "sniff":
        return sniff(args.seconds)
    elif args.cmd == "kill":
        return kill_tree(args.name)
    elif args.cmd == "lock":
        return lock_log(args.path)
    elif args.cmd == "unlock":
        return unlock_log(args.path)
    else:
        ap.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
