# -*- coding: utf-8 -*-
"""rt.py —— 单文件 EXE / 源码双模式运行时适配层

统一负责：
  1. 子进程脚本调用改为调用自身 EXE 的 --worker 子命令（不再依赖外部 .py 文件）
  2. 跨进程共享的状态文件放到固定数据目录（%LOCALAPPDATA%\\AntiCapV2）
  3. 跨权限/跨进程互斥锁 + 原子写 JSON，避免标准用户与管理员进程并发写丢记录
  4. 禁止子进程弹黑框（CREATE_NO_WINDOW）、强制 UTF-8 输出、批量停止 worker 树
  5. 提权辅助（SeDebugPrivilege / UAC 重启）、内嵌 DLL 按内容哈希防锁死部署
"""
import contextlib
import ctypes
from ctypes import wintypes
import json
import os
import subprocess
import sys
import time
import uuid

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
GUI_MUTEX_NAME = r"Local\AntiCapV2_MainGuiMutex"

# 允许 SYSTEM / Administrators / 当前交互式用户 在管理员与非管理员进程间共享同一命名互斥体
_MUTEX_SDDL = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)"
_SEC_ATTR_BUF = None
_SEC_KEEPALIVE = None


def _security_attributes():
    global _SEC_ATTR_BUF, _SEC_KEEPALIVE
    if _SEC_ATTR_BUF is not None:
        return _SEC_ATTR_BUF if _SEC_ATTR_BUF is not False else None
    try:
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD),
        ]
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

        psd = ctypes.c_void_p()
        if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                _MUTEX_SDDL, 1, ctypes.byref(psd), None):
            _SEC_ATTR_BUF = False
            return None

        class SECATTR(ctypes.Structure):
            _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                        ("bInheritHandle", wintypes.BOOL)]
        sa = SECATTR(ctypes.sizeof(SECATTR), psd.value, False)
        # 安全描述符与结构体一起常驻至进程退出，保证互斥体存活期指针有效
        _SEC_KEEPALIVE = (sa, psd)
        _SEC_ATTR_BUF = sa
        return sa
    except Exception:
        _SEC_ATTR_BUF = False
        return None


def create_named_mutex(name, initial_owner=False):
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    k.CreateMutexW.restype = wintypes.HANDLE
    sa = _security_attributes()
    sa_ptr = ctypes.byref(sa) if sa is not None else None
    h = k.CreateMutexW(sa_ptr, bool(initial_owner), name)
    if not h:
        h = k.CreateMutexW(None, bool(initial_owner), name)
    return h, ctypes.get_last_error()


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
    """Windows 命名互斥体，跨进程/跨完整性级别保护 JSON 与配置读写"""
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k.WaitForSingleObject.restype = wintypes.DWORD
    k.ReleaseMutex.argtypes = [wintypes.HANDLE]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    h, _ = create_named_mutex(STATE_MUTEX_NAME)
    locked = False
    try:
        if h:
            deadline = time.monotonic() + max(0, timeout_ms) / 1000.0
            while True:
                remain = max(1, int((deadline - time.monotonic()) * 1000))
                r = k.WaitForSingleObject(h, min(remain, 1000))
                if r in (0x0, 0x80):  # WAIT_OBJECT_0 / WAIT_ABANDONED
                    locked = True
                    break
                if r != 0x102 or time.monotonic() >= deadline:  # 非 WAIT_TIMEOUT 或超时
                    break
        yield locked
    finally:
        if h:
            if locked:
                k.ReleaseMutex(h)
            k.CloseHandle(h)


def load_json(path, default):
    for attempt in range(4):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            return default
        except Exception:
            if attempt < 3:
                time.sleep(0.03)
    return default


def _atomic_write(path, writer):
    parent = os.path.dirname(os.path.abspath(path))
    try:
        os.makedirs(parent, exist_ok=True)
    except Exception:
        pass
    tmp = f"{path}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            writer(f)
            f.flush()
        for attempt in range(8):
            try:
                os.replace(tmp, path)
                return True
            except PermissionError:
                time.sleep(0.04 * (attempt + 1))
            except OSError as e:
                if getattr(e, "winerror", None) in (5, 32) and attempt < 7:
                    time.sleep(0.04 * (attempt + 1))
                else:
                    raise
        return False
    except Exception:
        return False
    finally:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass


def save_json_atomic(path, obj):
    def _w(f):
        json.dump(obj, f, ensure_ascii=False, indent=1)
    return _atomic_write(path, _w)


def save_text_atomic(path, text):
    def _w(f):
        f.write(text)
    return _atomic_write(path, _w)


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
    """尝试启用指定特权（非管理员或未授予时静默返回 False）"""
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
    """把内嵌的 evasion_hook.dll 按内容哈希释放到数据目录。

    旧版固定文件名在 DLL 已被目标进程加载时会被 Windows 锁定导致新版复制静默失败；
    按内容哈希命名后每次构建都是独立文件，原子落盘不覆盖已加载镜像。
    INI 仍在同一目录 DATA_DIR 下（C 代码按 DLL 所在目录读取 evasion_hook.ini）。
    """
    import hashlib
    import shutil
    src = bundled_resource_path("evasion_hook.dll")
    if not src and not IS_FROZEN:
        cand = os.path.join(SRC_DIR, "evasion_hook.dll")
        src = cand if os.path.exists(cand) else ""
    if not src or not os.path.exists(src):
        return ""
    try:
        with open(src, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()[:16]
        dst = state_path(f"evasion_hook_{digest}.dll")
        src_size = os.path.getsize(src)
        if os.path.exists(dst) and os.path.getsize(dst) == src_size:
            return dst
        tmp = state_path(f"evasion_hook_{digest}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
        try:
            shutil.copyfile(src, tmp)
            for _ in range(6):
                try:
                    os.replace(tmp, dst)
                    break
                except PermissionError:
                    time.sleep(0.05)
            if not os.path.exists(dst) and os.path.exists(tmp):
                shutil.copyfile(tmp, dst)
        finally:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except Exception:
                pass
        # 顺手清理未被占用的旧哈希 DLL（正被目标进程加载的会被系统拒绝删除，静默忽略）
        try:
            for fn in os.listdir(DATA_DIR):
                if fn.startswith("evasion_hook_") and fn.endswith(".dll") and fn != os.path.basename(dst):
                    try:
                        os.remove(os.path.join(DATA_DIR, fn))
                    except Exception:
                        pass
        except Exception:
            pass
        return dst if os.path.exists(dst) else ""
    except Exception:
        return src if os.path.exists(src) else ""


def worker_pid_of(pid):
    """若 pid 是 onefile 引导父进程，沿「命令行完全相同」的子进程找到内层 Python PID。

    只跟命令行一致的直接子进程（PyInstaller 内层与外层 argv 相同），
    避免把该 worker 自己再拉起的其它 worker 孙进程误当成自己的内层。
    """
    try:
        import psutil
        cur = psutil.Process(pid)
        exe = (cur.exe() or "").lower()
        cur_cmd = cur.cmdline()
        for _ in range(3):
            nxt = None
            for c in cur.children():
                try:
                    if (c.exe() or "").lower() == exe and c.cmdline() == cur_cmd:
                        nxt = c
                        break
                except Exception:
                    continue
            if nxt is None:
                break
            cur = nxt
            cur_cmd = cur.cmdline()
        return cur.pid
    except Exception:
        return pid


def _ancestor_pids_ps(pid):
    out = []
    try:
        import psutil
        cur = psutil.Process(pid)
        for _ in range(32):
            ppid = cur.ppid()
            if not ppid or ppid in out or ppid == pid:
                break
            out.append(ppid)
            cur = psutil.Process(ppid)
    except Exception:
        pass
    return out


def stop_pids(pids, timeout=3.0):
    """批量停止一组 worker 进程：先杀各自内层 Python 与子进程，再统一等引导父进程清理退出"""
    import psutil
    orig_pids = []
    for p in pids:
        try:
            ip = int(p)
            if ip not in orig_pids and ip != os.getpid():
                orig_pids.append(ip)
        except Exception:
            pass
    if not orig_pids:
        return

    inner_map = {}
    outer_procs = {}
    inner_procs = []
    seen_inner = set()
    for pid in orig_pids:
        try:
            root = psutil.Process(pid)
            outer_procs[pid] = root
        except Exception:
            root = None
        inner_pid = worker_pid_of(pid) if IS_FROZEN else pid
        inner_map[pid] = inner_pid
        try:
            ip = psutil.Process(inner_pid)
            if inner_pid not in seen_inner:
                seen_inner.add(inner_pid)
                inner_procs.append(ip)
        except Exception:
            pass

    # 1) 先杀内层 worker 拉起的子进程，再杀内层 worker（非阻塞 kill，全部发完再统一等）
    for ip in inner_procs:
        try:
            kids = ip.children(recursive=True)
        except Exception:
            kids = []
        for c in reversed(kids):
            try:
                c.kill()
            except Exception:
                pass
        try:
            ip.kill()
        except Exception:
            pass

    # 2) 等引导父进程自然退出清理 _MEI（最长 timeout 秒）
    deadline = time.monotonic() + max(0.1, timeout)
    while time.monotonic() < deadline:
        any_alive = False
        for pid, root in outer_procs.items():
            try:
                if root.is_running() and root.status() != psutil.STATUS_ZOMBIE:
                    any_alive = True
                    break
            except Exception:
                pass
        if not any_alive:
            break
        time.sleep(0.05)

    # 3) 超时兜底：清理残留引导父进程整棵树与未退出内层
    for root in outer_procs.values():
        try:
            if not root.is_running() or root.status() == psutil.STATUS_ZOMBIE:
                continue
            for c in reversed(root.children(recursive=True)):
                try:
                    c.kill()
                except Exception:
                    pass
            root.kill()
        except Exception:
            pass
    for ip in inner_procs:
        try:
            if ip.is_running():
                ip.kill()
        except Exception:
            pass


def stop_popen(popen_or_pid, timeout=3.0):
    """停止由本套件 EXE 拉起的子进程，并回收 Popen 句柄"""
    pid = popen_or_pid.pid if hasattr(popen_or_pid, "pid") else int(popen_or_pid)
    try:
        import psutil  # noqa: F401
    except Exception:
        try:
            popen_or_pid.kill()
        except Exception:
            pass
        return
    stop_pids([pid], timeout=timeout)
    if hasattr(popen_or_pid, "wait"):
        try:
            popen_or_pid.wait(timeout=1.5)
        except Exception:
            pass


def split_cmdline(cmdline_str):
    """用 Win32 CommandLineToArgvW 按 Windows 规则解析参数串（正确处理双引号与反斜杠）"""
    s = (cmdline_str or "").strip()
    if not s:
        return []
    try:
        sh = ctypes.WinDLL("shell32", use_last_error=True)
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        sh.CommandLineToArgvW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
        sh.CommandLineToArgvW.restype = ctypes.POINTER(ctypes.c_wchar_p)
        k.LocalFree.argtypes = [ctypes.c_void_p]
        k.LocalFree.restype = ctypes.c_void_p
        argc = ctypes.c_int(0)
        argv = sh.CommandLineToArgvW(s, ctypes.byref(argc))
        if not argv:
            return [s]
        try:
            return [argv[i] for i in range(argc.value)]
        finally:
            k.LocalFree(ctypes.cast(argv, ctypes.c_void_p))
    except Exception:
        return s.split()
