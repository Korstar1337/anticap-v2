#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""util_proc.py —— 进程识别公共模块（防止误杀 GUI 主进程 / 祖先进程 / 一次性工具）"""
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

# 长驻守护型脚本：普通「停止守护」默认只停这些，不误杀正在跑的 check/status/preflight/patch_api 等短任务
DAEMON_SCRIPTS = frozenset({
    "protect_mine.py", "vscreen_host.py", "shield.py", "fog.py",
    "watch.py", "tia_only.py", "hotkey.py", "clipguard.py",
})


def _norm(p):
    try:
        return os.path.normcase(os.path.abspath(p))
    except Exception:
        return os.path.normcase(p or "")


def ancestor_pids(pid=None):
    """返回指定进程（默认当前进程）的全部祖先进程 PID 列表"""
    import psutil
    if pid is None:
        pid = os.getpid()
    out = []
    try:
        cur = psutil.Process(pid)
        for _ in range(32):
            ppid = cur.ppid()
            if not ppid or ppid == pid or ppid in out:
                break
            out.append(ppid)
            cur = psutil.Process(ppid)
    except Exception:
        pass
    return out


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
        for i in range(1, len(args) - 1):
            if args[i] == "--worker":
                base = os.path.basename(args[i + 1]).lower()
                if base in HELPER_SCRIPTS or base.endswith(".py"):
                    return base
                return None
        if args[1].startswith("-"):
            return None
        base = os.path.basename(args[1]).lower()
        if base in HELPER_SCRIPTS:
            return base
        return None

    for a in args[1:]:
        if not a or a.startswith("-"):
            continue
        base = os.path.basename(a).lower()
        if base in HELPER_SCRIPTS:
            return base
    return None


def _inner_worker_entries():
    """一次枚举找出内层 Python worker（剔除 PyInstaller onefile 的引导父进程）。"""
    import psutil
    our_name = (os.path.basename(sys.executable).lower() if rt.IS_FROZEN else "")
    allowed_names = {"python.exe", "pythonw.exe"}
    if our_name:
        allowed_names.add(our_name)

    cands = []
    for p in psutil.process_iter(["pid", "name"]):
        try:
            nm = (p.info.get("name") or "").lower()
            if nm not in allowed_names:
                continue
            # 新建未缓存的 Process 实例，避免 process_iter 复用对象上缓存的 exe() 在 PID 复用时过期
            q = psutil.Process(p.info["pid"])
            class _V:  # 轻量结构适配 helper_script_of 读取 .info 的接口
                pass
            v = _V()
            v.info = {"pid": q.pid, "name": nm, "ppid": q.ppid(), "exe": q.exe(), "cmdline": q.cmdline()}
            sc = helper_script_of(v)
            if sc:
                cands.append((v.info["pid"], v.info.get("ppid") or -1,
                              tuple(v.info["cmdline"] or ()), sc))
        except Exception:
            continue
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


def _matching_helpers(allow=(), exclude_pids=(), daemons_only=False, scripts=None):
    my_pid = os.getpid()
    keep = {str(s).lower() for s in allow}
    script_filter = {str(s).lower() for s in scripts} if scripts is not None else None
    # 豁免自身与全部祖先链（冻结模式下跨 bootstrap 多一层也不会误杀父任务/测试）
    skip_pids = set(exclude_pids or ()) | {my_pid} | set(ancestor_pids(my_pid))
    matched = []
    for pid, s in _inner_worker_entries():
        sl = s.lower()
        if pid in skip_pids or sl in keep:
            continue
        if daemons_only and sl not in DAEMON_SCRIPTS:
            continue
        if script_filter is not None and sl not in script_filter:
            continue
        # 绝不杀任何无脚本参数的 GUI 主进程（helper_script_of 已过滤，双保险）
        matched.append((pid, s))
    return matched


def kill_helpers(allow=(), exclude_pids=(), daemons_only=True, scripts=None):
    """只结束匹配的 worker（始终豁免自身与全部祖先链），返回 [(pid, script)]"""
    import psutil
    killed = []
    for pid, s in _matching_helpers(allow, exclude_pids, daemons_only, scripts):
        try:
            psutil.Process(pid).kill()
            killed.append((pid, s))
        except Exception:
            pass
    return killed


def stop_helpers(allow=(), exclude_pids=(), daemons_only=True, scripts=None, timeout=3.0):
    """用 rt.stop_pids 批量优雅停止匹配 worker 树（回收子进程与引导父进程，不残留 _MEI）"""
    matched = _matching_helpers(allow, exclude_pids, daemons_only, scripts)
    if matched:
        rt.stop_pids([pid for pid, _ in matched], timeout=timeout)
    return matched
