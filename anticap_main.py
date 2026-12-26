#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""anticap_main.py —— AntiCap V2 单文件 EXE 统一入口

用法：
  AntiCap.exe                              打开图形控制台（GUI）
  AntiCap.exe --worker <脚本.py> [参数...]  作为内置 worker 执行套件脚本（供守护/一次性任务子进程调用）
  AntiCap.exe <脚本.py> [参数...]           兼容旧的 [sys.executable, script.py] 直传调用
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

BUNDLED_MODULES = {
    "master", "protect_mine", "inject_shield", "shield", "virtual_screen",
    "vscreen_host", "fog", "sentinel", "evasion", "harden", "watch",
    "preflight", "hotkey", "clipguard", "drvscan", "demo", "undo", "check",
    "util_proc", "tia_only", "winpick", "switch_guard", "dpi_aware",
    "patch_api", "status", "test_all", "_decoy_window", "diag", "rt",
}

_GUI_MUTEX = None


def setup_runtime():
    import rt
    rt.install_subprocess_guard()
    rt.enable_debug_privilege()
    try:
        import dpi_aware
        dpi_aware.ensure_dpi_aware()
    except Exception:
        pass


def run_worker(script_arg, script_args):
    import runpy
    import traceback

    # 显式重绑 stdout / stderr 到 UTF-8 行缓冲句柄
    out = _ensure_stdio_out()
    err = _ensure_stdio_err()
    sys.stdout = out
    sys.stderr = err
    if sys.stdin is None:
        try:
            sys.stdin = open(os.devnull, "r", encoding="utf-8")
        except Exception:
            pass

    sys.argv = [script_arg] + [str(a) for a in script_args]
    base = os.path.basename(str(script_arg))
    mod_name = base[:-3] if base.lower().endswith(".py") else base

    rc = 0
    try:
        if mod_name in BUNDLED_MODULES:
            runpy.run_module(mod_name, run_name="__main__")
        elif os.path.isfile(str(script_arg)):
            runpy.run_path(os.path.abspath(str(script_arg)), run_name="__main__")
        else:
            print(f"[worker] 未找到脚本或内置模块: {script_arg}", file=sys.stderr, flush=True)
            rc = 2
    except SystemExit as e:
        code = e.code
        if code is None:
            rc = 0
        elif isinstance(code, int):
            rc = code
        else:
            try:
                print(str(code), file=sys.stderr)
            except Exception:
                pass
            rc = 1
    except KeyboardInterrupt:
        rc = 0
    except BaseException:
        try:
            traceback.print_exc()
        except Exception:
            pass
        rc = 1
    finally:
        for f in (out, err):
            try:
                f.flush()
            except Exception:
                pass
    os._exit(rc)


def _make_handle_stream(std_handle_const, fd_fallback, mode):
    import ctypes
    import msvcrt
    try:
        s = sys.stdout if mode == "w" and std_handle_const == -11 else (
            sys.stderr if mode == "w" and std_handle_const == -12 else None)
        if s is not None:
            try:
                s.fileno()
                s.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
                return s
            except Exception:
                pass
    except Exception:
        pass
    try:
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.GetStdHandle.argtypes = [ctypes.c_long]
        k.GetStdHandle.restype = ctypes.c_void_p
        k.GetCurrentProcess.restype = ctypes.c_void_p
        k.DuplicateHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.POINTER(ctypes.c_void_p), ctypes.c_ulong,
                                      ctypes.c_bool, ctypes.c_ulong]
        k.DuplicateHandle.restype = ctypes.c_bool
        h = k.GetStdHandle(std_handle_const)
        if h and h != 0 and h != 0xFFFFFFFFFFFFFFFF:
            cur = k.GetCurrentProcess()
            dup = ctypes.c_void_p()
            if k.DuplicateHandle(cur, ctypes.c_void_p(h), cur, ctypes.byref(dup), 0, False, 2):
                flags = (os.O_WRONLY if mode == "w" else os.O_RDONLY) | getattr(os, "O_BINARY", 0)
                cfd = msvcrt.open_osfhandle(dup.value, flags)
                return os.fdopen(cfd, mode, encoding="utf-8", errors="replace", buffering=1)
    except Exception:
        pass
    try:
        fd2 = os.dup(fd_fallback)
        return os.fdopen(fd2, mode, encoding="utf-8", errors="replace", buffering=1)
    except Exception:
        return open(os.devnull, mode, encoding="utf-8")


def _ensure_stdio_out():
    return _make_handle_stream(-11, 1, "w")


def _ensure_stdio_err():
    return _make_handle_stream(-12, 2, "w")


def _activate_existing_gui():
    try:
        import win32gui
        import win32con
        target = []

        def cb(hwnd, _):
            try:
                if win32gui.GetClassName(hwnd) == "TkTopLevel" and \
                        win32gui.GetWindowText(hwnd) == "AntiCap V2 · 反采集防护控制台":
                    target.append(hwnd)
                    return False
            except Exception:
                pass
            return True

        win32gui.EnumWindows(cb, None)
        if target:
            hwnd = target[0]
            win32gui.ShowWindow(hwnd, 9)  # SW_RESTORE
            try:
                win32gui.SetForegroundWindow(hwnd)
            except Exception:
                pass
            return True
    except Exception:
        pass
    return False


def main():
    args = sys.argv[1:]
    setup_runtime()

    # 1) worker 子命令
    if args and args[0] == "--worker":
        if len(args) < 2:
            print("usage: AntiCap.exe --worker <script.py> [args...]", file=sys.stderr)
            os._exit(2)
        rc = run_worker(args[1], args[2:])
        sys.exit(rc)

    # 2) 兼容直传 script.py
    if args and str(args[0]).lower().endswith(".py"):
        rc = run_worker(args[0], args[1:])
        sys.exit(rc)

    # 3) GUI 单实例互斥（跨管理员/标准用户共享 DACL；UAC 提权重启时等待旧实例退出释放锁）
    global _GUI_MUTEX
    import ctypes
    import time
    import rt
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    k.WaitForSingleObject.restype = ctypes.c_ulong
    k.CloseHandle.argtypes = [ctypes.c_void_p]

    replace_mode = ("--replace-gui" in args)
    _GUI_MUTEX, last_err = rt.create_named_mutex(rt.GUI_MUTEX_NAME, initial_owner=True)
    if not _GUI_MUTEX:
        if not replace_mode:
            _activate_existing_gui()
        return 0

    have_mutex = False
    if last_err != 183:  # 不是 ERROR_ALREADY_EXISTS，本进程创建成功并持有
        have_mutex = True
    elif replace_mode:
        # UAC 提权重启：旧进程刚关闭窗口还没完全退出，直接等它释放互斥锁（最多 12s）
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline:
            r = k.WaitForSingleObject(_GUI_MUTEX, 300)
            if r in (0x0, 0x80):
                have_mutex = True
                break
            if r != 0x102:
                break
    else:
        # 普通双击：优先立即激活已有窗口；若已有互斥锁但窗口尚未创建出来（启动中/即将退出），短轮询等待接管
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if _activate_existing_gui():
                k.CloseHandle(_GUI_MUTEX)
                _GUI_MUTEX = None
                return 0
            r = k.WaitForSingleObject(_GUI_MUTEX, 150)
            if r in (0x0, 0x80):
                have_mutex = True
                break
            if r != 0x102:
                break
        if not have_mutex:
            _activate_existing_gui()
            k.CloseHandle(_GUI_MUTEX)
            _GUI_MUTEX = None
            return 0

    if not have_mutex:
        # replace 模式等待超时仍未释放：激活旧窗口后退出，避免开出两个控制台
        if replace_mode:
            _activate_existing_gui()
        k.CloseHandle(_GUI_MUTEX)
        _GUI_MUTEX = None
        return 0

    sys.stdout = sys.stdout or open(os.devnull, "w", encoding="utf-8")
    sys.stderr = sys.stderr or open(os.devnull, "w", encoding="utf-8")
    import gui_app
    gui_app.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
