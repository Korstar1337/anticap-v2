#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
master.py —— 一键总控：分析老师软件 + 自动反制
用法：
  python master.py analyze <软件路径>     静态分析：类型/哈希/可疑API/字符串/打包特征
  python master.py run <软件路径>         全自动：存基线 -> 起防护 -> 装软件 -> 抓进程 -> 报告
  python master.py protect                只启动防护（护盾+虚拟屏+嗅探）
  python master.py report                 生成当前环境报告
  python master.py stop                   停掉所有防护
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time

import psutil

import rt

HERE = os.path.dirname(os.path.abspath(__file__))

# 采集类软件的高频 API / 特征词
SUSPICIOUS = [
    "BitBlt", "StretchBlt", "PrintWindow", "GetDIBits", "GetWindowDC", "GetDC",
    "GetWindowText", "EnumWindows", "GetForegroundWindow", "GetWindowRect",
    "SetWinEventHook", "GetWindowThreadProcessId", "CreateToolhelp32Snapshot",
    "OpenProcess", "WriteFile", "CreateFile", "RegQueryValueEx",
    "GetAsyncKeyState", "SetWindowsHookEx", "keybd_event", "SendInput",
    "screenshot", "capture", "grab", "pyautogui", "PIL.ImageGrab", "mss",
    "win32gui", "win32api", "ctypes.windll", "ImageGrab", "pynput",
    "requests.post", "socket", "smtplib", "telegram", "discord", "webhook",
]

PY_PACKERS = ["pyinstaller", "nuitka", "cx_Freeze", "py2exe", "MEI", "PYZ", "pyi-"]
ELECTRON_MARKS = ["electron", "app.asar", "resources/app"]
PE_MARKS = ["MZ", "PE\\0\\0", "This program cannot be run in DOS mode"]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_head(path, n=0x400000):
    with open(path, "rb") as f:
        return f.read(n)


def strings_of(data, minlen=5):
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data):
        out.append(m.group().decode("ascii", "ignore"))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % minlen, data):
        s = m.group().decode("utf-16le", "ignore")
        out.append(s)
    return out


def cmd_analyze(path):
    if not os.path.exists(path):
        print(f"[analyze] 文件不存在: {path}")
        return 1
    st = os.stat(path)
    print(f"[analyze] 文件: {path}")
    print(f"[analyze] 大小: {st.st_size} bytes  修改: {time.ctime(st.st_mtime)}")
    print(f"[analyze] SHA256: {sha256(path)}")

    data = read_head(path)
    head = data[:2]
    kind = "未知"
    if head == b"MZ":
        kind = "Windows PE (.exe/.dll)"
    elif head[:4] == b"PK\x03\x04":
        kind = "ZIP/JAR/APK/Office (zip 容器)"
    elif data[:4] == b"\x7fELF":
        kind = "ELF"
    elif head[:2] in (b"#!", b"# "):
        kind = "脚本"
    print(f"[analyze] 类型: {kind}")

    # 打包特征
    low = data.lower()
    marks = []
    if b"pyinstaller" in low or b"mei" in low[:0x1000] and b"python" in low:
        marks.append("PyInstaller")
    if b"nuitka" in low:
        marks.append("Nuitka")
    if b"electron" in low or b"app.asar" in low:
        marks.append("Electron")
    if b"py2exe" in low:
        marks.append("py2exe")
    if b"cx_freeze" in low:
        marks.append("cx_Freeze")
    if b".net" in low or b"mscoree" in low:
        marks.append(".NET")
    if marks:
        print(f"[analyze] 打包/运行时: {', '.join(marks)}")

    strs = strings_of(data)
    hits = {}
    for s in strs:
        for kw in SUSPICIOUS:
            if kw.lower() in s.lower():
                hits.setdefault(kw, 0)
                hits[kw] += 1
    if hits:
        print(f"[analyze] 可疑特征命中 {len(hits)} 类:")
        for k, v in sorted(hits.items(), key=lambda x: -x[1]):
            print(f"    {k:<28} x{v}")
    else:
        print("[analyze] 未在可见字符串里发现采集类 API 特征（可能被加壳/加密）")

    # 输出文件路径线索
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>]+", " ".join(strs))))[:10]
    if urls:
        print("[analyze] 内嵌 URL:")
        for u in urls:
            print(f"    {u}")
    paths = sorted(set(re.findall(r"[A-Za-z]:\\[^\s\"'<>|]+", " ".join(strs))))[:10]
    if paths:
        print("[analyze] 内嵌路径:")
        for p in paths:
            print(f"    {p}")
    return 0


def spawn_protection():
    """启动护盾 + 虚拟屏宿主，返回进程列表"""
    procs = []
    for script, args in (("protect_mine.py", []), ("vscreen_host.py", ["--decoy"])):
        p = rt.spawn_script(script, *args,
                            log_name=script.replace(".py", "_master.log"))
        procs.append((script, p.pid))
        print(f"[master] 已启动 {script} PID={p.pid}", flush=True)
    return procs


def cmd_run(path):
    if not os.path.exists(path):
        print(f"[master] 文件不存在: {path}")
        return 1
    print("[master] ===== 阶段0 环境自检 =====", flush=True)
    rt.run_script("preflight.py")
    print("[master] ===== 阶段1 基线快照 =====", flush=True)
    before = rt.state_path("_before.json")
    rt.run_script("sentinel.py", "snapshot", before)

    print("[master] ===== 阶段2 静态分析 =====", flush=True)
    cmd_analyze(path)

    print("[master] ===== 阶段3 启动防护 =====", flush=True)
    procs = spawn_protection()

    print("[master] ===== 阶段4 启动目标软件 =====", flush=True)
    try:
        ext = os.path.splitext(path)[1].lower()
        if ext == ".py":
            import shutil
            real_py = shutil.which("python.exe") or shutil.which("python")
            cmd = [real_py, path] if real_py and not rt.IS_FROZEN else rt.script_cmd(path)
        elif ext in (".bat", ".cmd"):
            cmd = ["cmd", "/c", path]
        else:
            cmd = [path]
        p = subprocess.Popen(cmd, creationflags=rt.CREATE_NO_WINDOW if ext == ".py" else 0)
        print(f"[master] 目标已启动 PID={p.pid}", flush=True)
    except Exception as e:
        print(f"[master] 启动失败: {e}")
        return 1

    time.sleep(4)
    print("[master] ===== 阶段5 安装后快照 + diff =====", flush=True)
    after = rt.state_path("_after.json")
    rt.run_script("sentinel.py", "snapshot", after)
    rt.run_script("sentinel.py", "diff", before, after)

    print("[master] ===== 阶段6 可疑进程嗅探(5s) =====", flush=True)
    rt.run_script("sentinel.py", "sniff")

    print("[master] ===== 阶段6b 加固层检查 =====", flush=True)
    rt.run_script("harden.py", "scan")
    rt.run_script("harden.py", "probe")
    rt.run_script("drvscan.py")

    print("[master] ===== 阶段7 生成报告 =====")
    cmd_report()
    print("[master] 防护进程仍在运行：", procs)
    print("[master] 彻底结束并恢复：master.py stop 或控制台右上角「一键全部恢复」")
    return 0


def cmd_report():
    import util_proc
    print("[report] 当前受保护状态:")
    helpers = {}
    for pid, script in util_proc.list_helpers():
        helpers.setdefault(script, []).append(pid)
    for name in ("protect_mine.py", "vscreen_host.py", "sentinel.py"):
        found = helpers.get(name, [])
        print(f"    {name:<18} PID={found if found else '未运行'}")
    try:
        rt.run_script("protect_mine.py", "--status")
    except Exception as e:
        print(f"    状态查询失败: {e}")
    return 0


def cmd_stop():
    """停掉防护并完整还原现场（统一走 undo.py，避免只杀 worker 却把常驻线程和打桩留在目标进程里）"""
    print("[master] 执行完整停止与恢复（停守护 + 停常驻线程 + 还原打桩 + 还原标题/护盾）...", flush=True)
    r = rt.run_script("undo.py", timeout=150, capture=True)
    if r.stdout:
        print(r.stdout.rstrip())
    if r.stderr:
        print(r.stderr.rstrip(), file=sys.stderr)
    return r.returncode


def cmd_protect():
    spawn_protection()
    print("[master] 防护已启动。Ctrl+C 后请用 python master.py stop 清理。")
    try:
        while True:
            time.sleep(5)
    except KeyboardInterrupt:
        print("\n[master] 退出（防护进程继续运行）")
    return 0


def cmd_status():
    return rt.run_script("status.py").returncode


def cmd_patch(rest):
    return rt.run_script("patch_api.py", *rest).returncode


def main():
    # patch / tia_only 子命令的参数直接透传，不走 argparse（避免 REMAINDER 的坑）
    if len(sys.argv) > 1 and sys.argv[1] == "patch":
        return cmd_patch(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "tia_only":
        return rt.run_script("tia_only.py", *sys.argv[2:], timeout=None).returncode
    ap = argparse.ArgumentParser(description="一键总控")
    sub = ap.add_subparsers(dest="cmd")
    p1 = sub.add_parser("analyze"); p1.add_argument("path")
    p2 = sub.add_parser("run"); p2.add_argument("path")
    sub.add_parser("protect")
    sub.add_parser("report")
    sub.add_parser("stop")
    sub.add_parser("status")
    sub.add_parser("tia_only", help="透传给 tia_only.py（白名单排除模式）")
    a = ap.parse_args()
    if a.cmd == "analyze":
        return cmd_analyze(a.path)
    if a.cmd == "run":
        return cmd_run(a.path)
    if a.cmd == "protect":
        return cmd_protect()
    if a.cmd == "report":
        return cmd_report()
    if a.cmd == "stop":
        return cmd_stop()
    if a.cmd == "status":
        return cmd_status()
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
