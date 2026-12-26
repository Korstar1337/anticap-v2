#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
preflight.py —— 开跑前环境自检 + 自动提权
检查项：管理员 / 依赖库 / Windows 版本 / 会话与桌面 / DPI / 目标进程 / 现有护盾
用法：
  python preflight.py            # 只检查
  python preflight.py --elevate  # 不是管理员就用 UAC 重新拉起自己
"""
import argparse
import ctypes
from ctypes import wintypes
import importlib
import os
import platform
import sys

NEED_MODULES = ("psutil", "win32gui", "win32process", "win32api", "win32ui", "win32con")
OPTIONAL_MODULES = ("pefile", "capstone")


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def elevate():
    """用 UAC 重新拉起自己（管理员）"""
    import subprocess
    import rt
    if is_admin():
        return True
    try:
        if rt.IS_FROZEN:
            exe = sys.executable
            # run_worker 会把 sys.argv 设为 [script_arg, ...args]，这里必须补回 --worker <script> 前缀
            base = os.path.basename(str(sys.argv[0]))
            script_name = base if base.lower().endswith(".py") else "preflight.py"
            rest = [a for a in sys.argv[1:] if a != "--elevate"]
            tail = ["--worker", script_name] + rest
            params = subprocess.list2cmdline(tail)
            r = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        else:
            script = os.path.abspath(sys.argv[0])
            params = subprocess.list2cmdline([script] + sys.argv[1:])
            r = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        if r > 32:
            print("[preflight] 已请求管理员权限，新窗口启动后请重跑命令")
            return False
    except Exception as e:
        print(f"[preflight] 提权失败: {e}")
    return False


def check():
    ok = True
    print(f"[preflight] Python {platform.python_version()} "
          f"{platform.architecture()[0]} on {platform.system()} {platform.release()}")
    print(f"[preflight] 管理员: {is_admin()}  "
          f"会话: {os.environ.get('SESSIONNAME', '?')}")

    for m in NEED_MODULES:
        try:
            importlib.import_module(m)
            print(f"  [ok] {m}")
        except Exception as e:
            print(f"  [x]  {m} 缺失: {e}")
            ok = False
    for m in OPTIONAL_MODULES:
        try:
            importlib.import_module(m)
            print(f"  [ok] {m}（可选）")
        except Exception:
            print(f"  [--] {m}（可选，未装）")

    # 64 位检查（sentinel 的 NtQuerySystemInformation 偏移只适用于 x64）
    bits = platform.architecture()[0]
    if bits != "64bit":
        print(f"  [!] 当前是 {bits} Python，sentinel 的句柄偏移按 x64 写的，需改用 psutil 路径")
        ok = False

    # 目标进程
    try:
        import psutil
        found = {}
        for p in psutil.process_iter(["name"]):
            n = (p.info["name"] or "").lower()
            for key in ("deepseek harness", "msedge", "chrome", "firefox"):
                if key in n:
                    found[key] = found.get(key, 0) + 1
        print(f"[preflight] 目标进程: {found if found else '未发现（先打开 AI 界面/浏览器）'}")
    except Exception as e:
        print(f"[preflight] 进程枚举失败: {e}")

    # 现有护盾状态
    try:
        import win32gui
        import win32process
        u = ctypes.WinDLL("user32", use_last_error=True)
        u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        n_prot = 0
        n_tot = 0

        def cb(hwnd, _):
            nonlocal n_prot, n_tot
            if not win32gui.IsWindowVisible(hwnd):
                return True
            tid, pid = win32process.GetWindowThreadProcessId(hwnd)
            try:
                nm = psutil.Process(pid).name().lower()
            except Exception:
                return True
            if any(k in nm for k in ("deepseek harness", "msedge", "chrome", "firefox")):
                n_tot += 1
                aff = wintypes.DWORD()
                if u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff)) and aff.value == 0x11:
                    n_prot += 1
            return True

        win32gui.EnumWindows(cb, None)
        print(f"[preflight] 护盾状态: {n_prot}/{n_tot} 个目标窗口已受保护")
    except Exception as e:
        print(f"[preflight] 护盾检查失败: {e}")

    print(f"[preflight] 结论: {'可以开跑' if ok else '有缺失项，见上'}")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="环境自检")
    ap.add_argument("--elevate", action="store_true")
    a = ap.parse_args()
    if a.elevate and not is_admin():
        elevate()
        return 0
    return check()


if __name__ == "__main__":
    sys.exit(main())
