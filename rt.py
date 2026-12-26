# -*- coding: utf-8 -*-
"""rt.py —— 单文件 EXE / 源码双模式运行时适配层

统一负责：
  1. 子进程脚本调用改为调用自身 EXE 的 --worker 子命令（不再依赖外部 .py 文件）
  2. 跨进程共享的状态文件（_resident_state.json / _patch_state.json 等）放到固定数据目录
  3. 跨进程互斥锁 + 原子写 JSON，避免多个守护进程并发改状态文件丢记录
  4. 禁止子进程弹黑框（CREATE_NO_WINDOW）、强制 UTF-8 输出
  5. 提权辅助（SeDebugPrivilege / UAC 重启）
"""
import contextlib
import ctypes
import json
import os
import subprocess
import sys

IS_FROZEN = bool(getattr(sys, "frozen", False))
BUNDLE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.dirname(os.path.abspath(__file__))
EXE_DIR = os.path.dirname(os.path.abspath(sys.executable if IS_FROZEN else __file__))

CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_CONSOLE = 0x00000010

DATA_DIR = os.path.join(
    os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"),
    "AntiCapV2",
)
LOG_DIR = os.path.join(DATA_DIR, "logs")
STATE_MUTEX_NAME = r"Local\AntiCapV2_StateMutex"


def ensure_dirs():
    for d in (DATA_DIR, LOG_DIR):
        try:
            os.makedirs(d, exist_ok=True)
        except Exception:
            pass


ensure_dirs()


def state_path(name):
    return os.path.join(DATA_DIR, name)


def own_exe_name():
    return os.path.basename(sys.executable).lower() if IS_FROZEN else "python.exe"


def is_own_gui_proc(pid_name):
    return bool(IS_FROZEN) and (pid_name or "").lower() == own_exe_name()


@contextlib.contextmanager
def state_lock(timeout_ms=8000):
    """Windows 命名互斥体，跨进程保护 JSON 状态读写"""
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    k.CreateMutexW.restype = ctypes.c_void_p
    k.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    k.WaitForSingleObject.restype = ctypes.c_ulong
    k.ReleaseMutex.argtypes = [ctypes.c_void_p]
    k.CloseHandle.argtypes = [ctypes.c_void_p]
    h = k.CreateMutexW(None, False, STATE_MUTEX_NAME)
    locked = False
    try:
        if h:
            r = k.WaitForSingleObject(h, timeout_ms)
            locked = r in (0x0, 0x80)  # WAIT_OBJECT_0 / WAIT_ABANDONED
        yield
    finally:
        if h:
            if locked:
                k.ReleaseMutex(h)
            k.CloseHandle(h)


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json_atomic(path, obj):
    ensure_dirs()
    tmp = f"{path}.{os.getpid()}.{id(obj) & 0xffff:x}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
            f.flush()
        os.replace(tmp, path)
        return True
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass
        return False


def script_cmd(script, *args):
    """构造调用套件脚本（或任意 .py 路径）的命令行"""
    script = str(script)
    sargs = [str(a) for a in args]
    if IS_FROZEN:
        return [sys.executable, "--worker", script, *sargs]
    path = script if os.path.isabs(script) else os.path.join(SRC_DIR, script)
    return [sys.executable, path, *sargs]


def run_script(script, *args, timeout=120, capture=False, cwd=None, check=False):
    cmd = script_cmd(script, *args)
    kw = {
        "cwd": cwd or DATA_DIR,
        "timeout": timeout,
        "check": check,
        "creationflags": CREATE_NO_WINDOW,
    }
    if capture:
        kw.update(capture_output=True, text=True, encoding="utf-8", errors="replace")
    return subprocess.run(cmd, **kw)


def spawn_script(script, *args, pipe=False, log_name=None, cwd=None, extra_kwargs=None, inherit=False):
    """后台拉起脚本子进程；默认 stdout/stderr 丢弃或写日志文件，防管道塞满卡死"""
    cmd = script_cmd(script, *args)
    kw = {
        "cwd": cwd or DATA_DIR,
        "creationflags": CREATE_NO_WINDOW,
        "close_fds": True,
    }
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    kw["env"] = env

    f = None
    if inherit:
        pass
    elif pipe:
        kw["stdout"] = subprocess.PIPE
        kw["stderr"] = subprocess.STDOUT
    elif log_name:
        ensure_dirs()
        f = open(os.path.join(LOG_DIR, log_name), "ab", buffering=0)
        kw["stdout"] = f
        kw["stderr"] = subprocess.STDOUT
    else:
        kw["stdout"] = subprocess.DEVNULL
        kw["stderr"] = subprocess.DEVNULL
    if extra_kwargs:
        kw.update(extra_kwargs)
    try:
        return subprocess.Popen(cmd, **kw)
    finally:
        if f is not None:
            try:
                f.close()
            except Exception:
                pass


def install_subprocess_guard():
    """给本进程所有 subprocess 调用默认补 CREATE_NO_WINDOW，避免 sc/powershell 闪黑框"""
    orig_init = subprocess.Popen.__init__
    if getattr(orig_init, "_anticap_guarded", False):
        return

    def _init(self, args, *a, **kw):
        cf = kw.get("creationflags", 0) or 0
        if not (cf & CREATE_NEW_CONSOLE):
            kw["creationflags"] = cf | CREATE_NO_WINDOW
        orig_init(self, args, *a, **kw)

    _init._anticap_guarded = True
    subprocess.Popen.__init__ = _init


def enable_debug_privilege(priv="SeDebugPrivilege"):
    """尝试启用 SeDebugPrivilege（非管理员或失败时静默返回 False）"""
    try:
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k = ctypes.WinDLL("kernel32", use_last_error=True)

        class LUID(ctypes.Structure):
            _fields_ = [("LowPart", ctypes.c_ulong), ("HighPart", ctypes.c_long)]

        class LUID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("Luid", LUID), ("Attributes", ctypes.c_ulong)]

        class TOKEN_PRIVILEGES(ctypes.Structure):
            _fields_ = [("PrivilegeCount", ctypes.c_ulong),
                        ("Privileges", LUID_AND_ATTRIBUTES * 1)]

        adv.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_void_p)]
        adv.LookupPrivilegeValueW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.POINTER(LUID)]
        adv.AdjustTokenPrivileges.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.POINTER(TOKEN_PRIVILEGES),
                                              ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
        htok = ctypes.c_void_p()
        if not adv.OpenProcessToken(k.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(htok)):
            return False
        try:
            luid = LUID()
            if not adv.LookupPrivilegeValueW(None, priv, ctypes.byref(luid)):
                return False
            tp = TOKEN_PRIVILEGES(1, (LUID_AND_ATTRIBUTES * 1)((luid, 2)))
            ctypes.set_last_error(0)
            ok = adv.AdjustTokenPrivileges(htok, False, ctypes.byref(tp), 0, None, None)
            return bool(ok) and ctypes.get_last_error() == 0
        finally:
            k.CloseHandle(htok)
    except Exception:
        return False


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_elevated(extra_args=()):
    """以管理员身份重新启动当前 EXE / 当前脚本"""
    try:
        if IS_FROZEN:
            exe = sys.executable
            params = subprocess.list2cmdline(list(extra_args)) if extra_args else ""
        else:
            exe = sys.executable
            script = os.path.abspath(sys.argv[0])
            tail = list(extra_args) if extra_args else sys.argv[1:]
            params = subprocess.list2cmdline([script] + tail)
        r = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params or None, EXE_DIR, 1)
        return r > 32
    except Exception:
        return False


def bundled_resource_path(name):
    """找到打包进 EXE 的资源文件（如 evasion_hook.dll）"""
    p = os.path.join(BUNDLE_DIR, name)
    return p if os.path.exists(p) else ""


def ensure_hook_dll_deployed():
    """把内嵌的 evasion_hook.dll 释放到数据目录（远程 LoadLibraryW 需要真实磁盘路径）"""
    import shutil
    dst = state_path("evasion_hook.dll")
    src = bundled_resource_path("evasion_hook.dll")
    if src:
        try:
            need_copy = True
            if os.path.exists(dst):
                s1, s2 = os.stat(src).st_size, os.stat(dst).st_size
                need_copy = (s1 != s2)
            if need_copy:
                shutil.copyfile(src, dst)
        except Exception:
            pass
    return dst if os.path.exists(dst) else src


def worker_pid_of(pid):
    """若 pid 是 onefile 引导父进程，返回真正执行 Python 的内层子进程 PID；否则原样返回"""
    try:
        import psutil
        cur = psutil.Process(pid)
        exe = (cur.exe() or "").lower()
        for _ in range(3):
            ch = [c for c in cur.children() if (c.exe() or "").lower() == exe]
            if not ch:
                break
            cur = ch[0]
        return cur.pid
    except Exception:
        return pid


def stop_popen(popen_or_pid, timeout=3.0):
    """停止由本套件 EXE 拉起的子进程：先停内层 Python worker，让引导父进程自然清理退出"""
    import time
    pid = popen_or_pid.pid if hasattr(popen_or_pid, "pid") else int(popen_or_pid)
    try:
        import psutil
    except Exception:
        try:
            popen_or_pid.kill()
        except Exception:
            pass
        return

    # 若进程已退出，仅确认
    try:
        root = psutil.Process(pid)
        if root.status() == psutil.STATUS_ZOMBIE:
            return
    except Exception:
        return

    inner_pid = worker_pid_of(pid) if IS_FROZEN else pid

    # 1) 先杀内层 Python worker 自身的子进程，再杀内层 worker（不要先杀引导父进程以免孤儿）
    try:
        inner = psutil.Process(inner_pid)
        children = inner.children(recursive=True)
        for c in reversed(children):
            try:
                c.kill()
            except Exception:
                pass
        inner.kill()
    except Exception:
        pass

    # 2) 给引导父进程最多 timeout 秒自然退出（它会自动清理 _MEI 临时目录）
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if not psutil.pid_exists(pid):
                return
        except Exception:
            return
        time.sleep(0.05)

    # 3) 超时兜底：清整棵树，避免残留
    try:
        root = psutil.Process(pid)
        for c in root.children(recursive=True):
            try:
                c.kill()
            except Exception:
                pass
        root.kill()
    except Exception:
        pass
