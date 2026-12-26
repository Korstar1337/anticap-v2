#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""util_proc.py —— 进程识别公共模块（防止误杀 DSH / GUI 主进程 / 其他进程）"""
import os
import sys

import rt

HERE = os.path.dirname(os.path.abspath(__file__))

HELPER_SCRIPTS = (
    "protect_mine.py", "vscreen_host.py", "shield.py", "fog.py",
    "sentinel.py", "master.py", "watch.py", "harden.py", "evasion.py",
    "demo.py", "undo.py", "check.py", "tia_only.py", "switch_guard.py",
    "virtual_screen.py", "hotkey.py", "clipguard.py", "test_all.py",
    "patch_api.py", "preflight.py", "drvscan.py", "status.py", "inject_shield.py",
)


def _norm(p):
    try:
        return os.path.normcase(os.path.abspath(p))
    except Exception:
        return os.path.normcase(p or "")


def is_python_proc(proc):
    """python.exe / pythonw.exe，或打包后的本套件 EXE"""
    try:
        exe = (proc.info.get("exe") or "").lower()
        name = (proc.info.get("name") or "").lower()
        if rt.IS_FROZEN and _norm(exe) == _norm(sys.executable):
            return True
        if name in ("python.exe", "pythonw.exe"):
            return True
        return exe.endswith("python.exe") or exe.endswith("pythonw.exe")
    except Exception:
        return False


def helper_script_of(proc):
    """若该进程是我们套件的 worker 脚本，返回脚本名（如 protect_mine.py）；否则返回 None。

    严格规则：
      - 冻结模式：进程 exe 必须与当前 sys.executable 完全一致（普通双击打开的 GUI
        主进程 argv 里没有脚本名，因此绝不会被当成 helper 杀掉）；
      - 脚本模式：必须是 python 解释器，且某个 argv 元素精确等于套件脚本名。
    """
    if not is_python_proc(proc):
        return None
    try:
        args = proc.info.get("cmdline") or []
    except Exception:
        return None
    if len(args) < 2:
        return None

    if rt.IS_FROZEN and _norm(proc.info.get("exe")) == _norm(sys.executable):
        # 显式 --worker <script.py> 标记优先
        for i in range(1, len(args) - 1):
            if args[i] == "--worker":
                base = os.path.basename(args[i + 1]).lower()
                if base in HELPER_SCRIPTS or base.endswith(".py"):
                    return base
                return None
        # 兼容不带 --worker 的直传脚本路径（如 virtual_screen / test_all 旧式调用）
        if args[1].startswith("-"):
            return None
        base = os.path.basename(args[1]).lower()
        if base in HELPER_SCRIPTS:
            return base
        return None

    if not is_python_proc(proc):
        return None
    for a in args[1:]:
        if not a or a.startswith("-"):
            continue
        base = os.path.basename(a).lower()
        if base in HELPER_SCRIPTS:
            return base
    return None


def _inner_worker_entries():
    """一次枚举找出内层 Python worker（剔除 PyInstaller onefile 的引导父进程）。

    性能要点：先用不含 cmdline/exe 的轻量快照字段（pid/name，内核快照直取，
    不触发跨进程 ReadProcessMemory 换页）按进程名筛候选，只对候选读 cmdline，
    避免对几百个进程读内存把 GIL 卡住数秒导致 GUI 卡死。
    """
    import psutil
    our_name = (os.path.basename(sys.executable).lower() if rt.IS_FROZEN else "")
    allowed_names = {"python.exe", "pythonw.exe"}
    if our_name:
        allowed_names.add(our_name)

    cands = []  # [(pid, ppid, tuple_cmdline, script)]
    for p in psutil.process_iter(["pid", "name"]):
        try:
            nm = (p.info.get("name") or "").lower()
            if nm not in allowed_names:
                continue
            p.info["ppid"] = p.ppid()
            p.info["exe"] = p.exe()
            p.info["cmdline"] = p.cmdline()
            sc = helper_script_of(p)
            if sc:
                cands.append((p.info["pid"], p.info.get("ppid") or -1,
                              tuple(p.info["cmdline"] or ()), sc))
        except Exception:
            continue
    # 若某候选进程的 pid 是另一个命令行完全相同的候选进程的父进程，
    # 则说明它是 PyInstaller onefile 的引导父进程，真正干活的是它的子进程。
    by_pid = {c[0]: c for c in cands}
    inner = []
    for pid, ppid, cmd_t, s in cands:
        is_boot_parent = False
        for pid2, ppid2, cmd_t2, _ in cands:
            if ppid2 == pid and pid2 != pid and cmd_t2 == cmd_t:
                is_boot_parent = True
                break
        if not is_boot_parent:
            inner.append((pid, s))
    return inner


def list_helpers(include_self=False):
    """列出当前所有套件内层 Python worker 进程 [(pid, script)]（不含引导父进程）"""
    me = os.getpid()
    out = []
    for pid, s in _inner_worker_entries():
        if not include_self and pid == me:
            continue
        out.append((pid, s))
    return out


def kill_helpers(allow=(), exclude_pids=()):
    """只杀我们自己的 helper 进程，绝不碰 GUI 主进程、DSH、powershell 或父进程"""
    import psutil
    killed = []
    my_pid = os.getpid()
    try:
        parent = psutil.Process(my_pid).ppid()
    except Exception:
        parent = -1
    keep = set(allow)
    skip_pids = set(exclude_pids or ()) | {my_pid, parent}
    for pid, s in _inner_worker_entries():
        try:
            if pid in skip_pids or s in keep:
                continue
            psutil.Process(pid).kill()
            killed.append((pid, s))
        except Exception:
            pass
    return killed
