#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tia_only.py —— 排除模式：只让白名单软件被录屏/监控看到，其余窗口一律隐藏。

行为约定（与其它模块互不抢状态）：
  - 白名单窗口完全不动（不会主动清掉 protect_mine 等其它工具给白名单装的护盾）；
  - 只把「由本脚本从非 WDA 改成 WDA」的窗口记入 _tia_only_state.json；
  - --restore 只恢复本脚本记录过的窗口与标题，绝不动其它工具装的护盾；
  - --fog 改标题前先持久化原始标题，--restore 与 undo 都能还原。

用法：
  python tia_only.py --status
  python tia_only.py --once
  python tia_only.py                       事件驱动守护（默认）
  python tia_only.py --no-watch
  python tia_only.py --keep "微信,chrome" --fog --decoy "系统空闲进程"
  python tia_only.py --restore
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import sys
import time

import win32gui
import win32process
import psutil

import rt
import inject_shield

try:
    import dpi_aware
    dpi_aware.ensure_dpi_aware()
except Exception:
    pass

u = ctypes.WinDLL("user32", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
u.GetWindowDisplayAffinity.restype = wintypes.BOOL
WDA = 0x11

EVENT_OBJECT_CREATE = 0x8000
EVENT_OBJECT_SHOW = 0x8002
OBJID_WINDOW = 0
CHILDID_SELF = 0
WINEVENT_OUTOFCONTEXT = 0x0000
WINEVENT_SKIPOWNPROCESS = 0x0002
HWINEVENTHOOK = ctypes.c_void_p
WINEVENTPROC = ctypes.WINFUNCTYPE(
    None, HWINEVENTHOOK, wintypes.DWORD, wintypes.HWND,
    wintypes.LONG, wintypes.LONG, wintypes.DWORD, wintypes.DWORD,
)
u.SetWinEventHook.argtypes = [
    wintypes.UINT, wintypes.UINT, wintypes.HMODULE, WINEVENTPROC,
    wintypes.DWORD, wintypes.DWORD, wintypes.UINT,
]
u.SetWinEventHook.restype = HWINEVENTHOOK
u.UnhookWinEvent.argtypes = [HWINEVENTHOOK]
u.PeekMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND,
                           wintypes.UINT, wintypes.UINT, wintypes.UINT]
u.PeekMessageW.restype = wintypes.BOOL
u.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
u.TranslateMessage.restype = wintypes.BOOL
u.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
u.DispatchMessageW.restype = ctypes.c_ssize_t

DEFAULT_ALLOW = (
    "siemens.automation.portal",
    "siemens.automation",
    "tiamcpserver",
)

SHELL = (
    "explorer.exe", "textinputhost.exe", "applicationframehost.exe",
    "shellexperiencehost.exe", "startmenuexperiencehost.exe",
    "searchapp.exe", "searchhost.exe", "dwm.exe", "csrss.exe",
    "sihost.exe", "ctfmon.exe", "runtimebroker.exe", "systemsettings.exe",
    "lockapp.exe", "logonui.exe",
)

STATE_FILE = rt.state_path("_tia_only_state.json")


def _state_rw(mutator):
    with rt.state_lock():
        st = rt.load_json(STATE_FILE, {})
        if not isinstance(st, dict):
            st = {}
        if not isinstance(st.get("applied"), dict):
            st["applied"] = {}
        if not isinstance(st.get("titles"), dict):
            st["titles"] = {}
        ret = mutator(st)
        rt.save_json_atomic(STATE_FILE, st)
        return ret


def _record_applied(pid, hwnd):
    def _m(st):
        st["applied"][f"{int(pid)}:{int(hwnd)}"] = {"pid": int(pid), "hwnd": int(hwnd)}
    _state_rw(_m)


def _load_own_applied_set():
    st = rt.load_json(STATE_FILE, {})
    out = set()
    if isinstance(st, dict) and isinstance(st.get("applied"), dict):
        for v in st["applied"].values():
            try:
                if isinstance(v, dict):
                    out.add((int(v["pid"]), int(v["hwnd"])))
                else:
                    p, h = v.split(":", 1)
                    out.add((int(p), int(h)))
            except Exception:
                pass
    return out


def _apply_tia_fog(hwnd, decoy):
    if not decoy:
        return
    try:
        cur = win32gui.GetWindowText(hwnd)
        if not cur or cur == decoy:
            return
        def _m(st):
            st["titles"].setdefault(str(int(hwnd)), str(cur))
        _state_rw(_m)
        win32gui.SetWindowText(hwnd, decoy)
    except Exception:
        pass


def restore_titles():
    """只恢复本模式记录过的原始窗口标题并清掉这些标题记录（不动窗口护盾）"""
    st = rt.load_json(STATE_FILE, {})
    titles = st.get("titles", {}) if isinstance(st, dict) and isinstance(st.get("titles"), dict) else {}
    done = 0
    done_keys = []
    for k, orig in titles.items():
        try:
            hwnd = int(k)
        except Exception:
            continue
        try:
            if win32gui.IsWindow(hwnd) and orig is not None:
                if win32gui.GetWindowText(hwnd) != str(orig):
                    win32gui.SetWindowText(hwnd, str(orig))
                done += 1
                done_keys.append(str(k))
        except Exception:
            pass

    def _m(cur):
        for k in done_keys:
            cur["titles"].pop(k, None)
        return len(done_keys)
    removed = _state_rw(_m) if done_keys else 0
    print(f"[tia_only] 已恢复 {done} 个窗口标题（清记录 {removed}）", flush=True)
    return done


def aff(hwnd):
    a = wintypes.DWORD()
    if u.GetWindowDisplayAffinity(hwnd, ctypes.byref(a)):
        return a.value
    return -1


def scan(allow, extra_allow=()):
    """返回 [(hwnd, pid, name, title, rect, affinity, is_allowed)]"""
    rows = []

    def cb(hwnd, _):
        if not win32gui.IsWindowVisible(hwnd):
            return True
        title = win32gui.GetWindowText(hwnd)
        if not title.strip():
            return True
        l, t, r, b = win32gui.GetWindowRect(hwnd)
        w, h = r - l, b - t
        if w < 120 or h < 80:
            return True
        tid, pid = win32process.GetWindowThreadProcessId(hwnd)
        try:
            name = psutil.Process(pid).name().lower()
        except Exception:
            return True
        if pid == os.getpid() or rt.is_own_gui_proc(name):
            return True
        if name in SHELL:
            return True
        keys = tuple(allow) + tuple(extra_allow)
        is_allowed = any(k in name for k in keys)
        rows.append((hwnd, pid, name, title, (l, t, r, b), aff(hwnd), is_allowed))
        return True

    win32gui.EnumWindows(cb, None)
    return rows


def cmd_status(allow, extra):
    rows = scan(allow, extra)
    allowed = [r for r in rows if r[6]]
    others = [r for r in rows if not r[6]]
    print("[tia_only] 可见窗口 %d 个：白名单 %d，应隐藏 %d" % (len(rows), len(allowed), len(others)))
    print()
    print("  --- 白名单（保持可见，完全不动）---")
    for hwnd, pid, name, title, rect, a, _ in allowed:
        print("    hwnd=%-9s PID=%-6s %-32s aff=%-3d %r" % (hwnd, pid, name[:32], a, title[:34]))
    if not allowed:
        print("    (无 —— 白名单程序未运行)")
    print()
    print("  --- 其余窗口（应被隐藏）---")
    hid = sum(1 for r in others if r[5] == WDA)
    for hwnd, pid, name, title, rect, a, _ in others:
        mark = "已隐藏" if a == WDA else "未处理"
        print("    hwnd=%-9s PID=%-6s %-32s aff=%-3d %s %r" % (hwnd, pid, name[:32], a, mark, title[:28]))
    print()
    print("  已隐藏 %d/%d" % (hid, len(others)))
    return 0


def apply(allow, extra, decoy="", fog=False, quiet=False, applied=None, ours=None):
    """施加护盾。applied 为本会话集合；ours 为已持久化由本模式施加的 (pid, hwnd) 集合。"""
    rows = scan(allow, extra)
    okc = failc = skip = 0
    our_set = ours if ours is not None else (applied if applied is not None else set())
    for hwnd, pid, name, title, rect, a, is_allowed in rows:
        if is_allowed:
            # 白名单完全不动：不清别人装的盾，也不加本模式的盾
            skip += 1
            continue
        if a == WDA:
            is_ours = ((pid, hwnd) in our_set) or (applied is not None and (pid, hwnd) in applied)
            if is_ours:
                # 本模式的窗口若常驻线程已死（如被外部停掉），自动补装常驻
                try:
                    if not inject_shield.has_live_resident(pid, hwnd):
                        inject_shield.inject_set_affinity(hwnd, verify=False, value=WDA, resident=True, quiet=True)
                except Exception:
                    pass
                okc += 1
            else:
                # 其它工具（如 protect_mine）已装的护盾：不动也不认领
                skip += 1
        else:
            try:
                if inject_shield.inject_set_affinity(hwnd, verify=True, resident=True, quiet=quiet):
                    okc += 1
                    if applied is not None:
                        applied.add((pid, hwnd))
                    _record_applied(pid, hwnd)
                    our_set.add((pid, hwnd))
                else:
                    failc += 1
            except Exception as e:
                if not quiet:
                    print("  [x] %s PID=%d: %s" % (name, pid, e))
                failc += 1
        if fog and decoy:
            _apply_tia_fog(hwnd, decoy)
    return okc, failc, skip, len(rows)


def cmd_restore(allow, extra, only_ours=None):
    """只恢复本模式施加的护盾与本模式改过的标题，不动其它工具装的护盾"""
    if only_ours is None:
        only_ours = _load_own_applied_set()
    targets = []
    for pid, hwnd in sorted(only_ours):
        try:
            if not win32gui.IsWindow(hwnd):
                continue
            _, cur_pid = win32process.GetWindowThreadProcessId(hwnd)
            if cur_pid != pid:
                continue
            if aff(hwnd) == WDA:
                targets.append((hwnd, pid, ""))
        except Exception:
            continue

    if targets:
        stopped = inject_shield.stop_resident(hwnds={t[0] for t in targets})
        print("[tia_only] 已停止本模式窗口上的 %d 个常驻线程" % stopped)
    back = 0
    for hwnd, pid, _ in targets:
        try:
            ok = False
            u.SetWindowDisplayAffinity(hwnd, 0)
            if aff(hwnd) == 0:
                ok = True
            else:
                ok = inject_shield.inject_set_affinity(hwnd, verify=True, value=0, quiet=True)
            if ok:
                back += 1
        except Exception as e:
            print("  [x] hwnd=%d PID=%d: %s" % (hwnd, pid, e))

    restored_keys = {(p, h) for h, p, _ in targets}

    def _m(st):
        for k in list(st["applied"].keys()):
            try:
                ent = st["applied"][k]
                p, h = (int(ent["pid"]), int(ent["hwnd"])) if isinstance(ent, dict) else tuple(int(x) for x in k.split(":", 1))
                if (p, h) in only_ours and ((p, h) in restored_keys or not win32gui.IsWindow(h)):
                    del st["applied"][k]
            except Exception:
                pass
    _state_rw(_m)

    print("[tia_only] 已恢复 %d 个本模式护盾窗口（未触碰其它工具的护盾）" % back)
    restore_titles()
    return 0


def run_event_loop(allow, extra, decoy, fog, applied, interval, ours=None):
    pending = set()
    PENDING_MAX = 512
    our_set = ours if ours is not None else set()

    @WINEVENTPROC
    def on_event(hook, event, hwnd, idObject, idChild, dwThread, dwTime):
        if idObject != OBJID_WINDOW or idChild != CHILDID_SELF:
            return
        if not hwnd:
            return
        if len(pending) >= PENDING_MAX:
            return
        pending.add(hwnd)

    hook = u.SetWinEventHook(
        EVENT_OBJECT_CREATE, EVENT_OBJECT_SHOW, None, on_event,
        0, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS)
    if not hook:
        print("[tia_only] SetWinEventHook 失败，回退到纯轮询模式")
        return run_poll_loop(allow, extra, decoy, fog, applied, interval, ours=our_set)

    print("[tia_only] 事件驱动已启用（新窗口约 0.1 秒内补护盾），轮询兜底间隔 %d ms" % interval)
    print("[tia_only] Ctrl+C 退出")
    tick = 0
    last_poll = time.time()
    try:
        while True:
            msg = wintypes.MSG()
            while u.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
                u.TranslateMessage(ctypes.byref(msg))
                u.DispatchMessageW(ctypes.byref(msg))

            if pending:
                batch = list(pending)
                pending.clear()
                for hwnd in batch:
                    if not win32gui.IsWindow(hwnd) or not win32gui.IsWindowVisible(hwnd):
                        continue
                    if not win32gui.GetWindowText(hwnd).strip():
                        continue
                    try:
                        tid, pid = win32process.GetWindowThreadProcessId(hwnd)
                    except Exception:
                        continue
                    if pid == os.getpid():
                        continue
                    try:
                        name = psutil.Process(pid).name().lower()
                    except Exception:
                        continue
                    if rt.is_own_gui_proc(name) or name in SHELL:
                        continue
                    if any(k in name for k in tuple(allow) + tuple(extra)):
                        continue
                    cur_a = aff(hwnd)
                    is_ours = ((pid, hwnd) in our_set) or ((pid, hwnd) in applied)
                    if cur_a == WDA and not is_ours:
                        continue  # 其它工具已加盾，不认领
                    if cur_a != WDA:
                        try:
                            if inject_shield.inject_set_affinity(hwnd, verify=True, resident=True, quiet=True):
                                applied.add((pid, hwnd))
                                _record_applied(pid, hwnd)
                                our_set.add((pid, hwnd))
                                print("[tia_only] 事件触发补护盾: %s PID=%d hwnd=%d" % (name, pid, hwnd), flush=True)
                        except Exception:
                            pass
                    if fog and decoy:
                        _apply_tia_fog(hwnd, decoy)

            now = time.time()
            if now - last_poll >= interval / 1000.0:
                last_poll = now
                tick += 1
                okc, failc, skip, total = apply(allow, extra, decoy, fog,
                                               quiet=True, applied=applied, ours=our_set)
                if tick == 1 or tick % 10 == 0:
                    print("[tia_only] 心跳#%d 跳过/白名单 %d，已隐藏 %d，失败 %d（共 %d 窗口）"
                          % (tick, skip, okc, failc, total), flush=True)

            time.sleep(0.02)
    except KeyboardInterrupt:
        pass
    finally:
        u.UnhookWinEvent(hook)
    return 0


def run_poll_loop(allow, extra, decoy, fog, applied, interval, ours=None):
    tick = 0
    our_set = ours if ours is not None else set()
    try:
        while True:
            okc, failc, skip, total = apply(allow, extra, decoy, fog,
                                           quiet=True, applied=applied, ours=our_set)
            tick += 1
            if tick == 1 or tick % 10 == 0:
                print("[tia_only] 心跳#%d  跳过/白名单 %d，已隐藏 %d，失败 %d（共 %d 窗口）"
                      % (tick, skip, okc, failc, total), flush=True)
            time.sleep(max(50, interval) / 1000.0)
    except KeyboardInterrupt:
        pass
    return 0


def main():
    ap = argparse.ArgumentParser(description="排除模式：只让白名单可见，其余窗口隐藏")
    ap.add_argument("--allow", default=",".join(DEFAULT_ALLOW),
                    help="白名单进程名关键字（逗号分隔），保持可见且完全不动")
    ap.add_argument("--keep", default="",
                    help="额外保留的程序名关键字（逗号分隔）")
    ap.add_argument("--decoy", default="系统空闲进程")
    ap.add_argument("--fog", action="store_true", help="同时把标题改成诱饵（--restore 自动还原）")
    ap.add_argument("--interval", type=int, default=3000,
                    help="兜底轮询间隔毫秒（事件驱动模式下仅作兜底）")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--restore", action="store_true")
    ap.add_argument("--no-watch", action="store_true",
                    help="禁用事件驱动，回退到纯轮询")
    a = ap.parse_args()

    allow = tuple(k.strip().lower() for k in a.allow.split(",") if k.strip())
    extra = tuple(k.strip().lower() for k in a.keep.split(",") if k.strip())

    if a.status:
        return cmd_status(allow, extra)
    if a.restore:
        return cmd_restore(allow, extra)

    print("[tia_only] 白名单(保持可见不动): %s" % ", ".join(allow + extra))
    print("[tia_only] 其余可见窗口隐藏（常驻 WDA 自维持，仅记录本模式施加的窗口）")
    ours = _load_own_applied_set()
    applied = set(ours)

    if a.once:
        okc, failc, skip, total = apply(allow, extra, a.decoy, a.fog,
                                       quiet=True, applied=applied, ours=ours)
        print("[tia_only] 跳过/白名单 %d，已隐藏 %d，失败 %d（共 %d 窗口）"
              % (skip, okc, failc, total))
        return 0 if failc == 0 else 1

    if a.no_watch:
        run_poll_loop(allow, extra, a.decoy, a.fog, applied, a.interval, ours=ours)
    else:
        run_event_loop(allow, extra, a.decoy, a.fog, applied, a.interval, ours=ours)

    print("\n[tia_only] 已退出（常驻线程仍在目标进程里维持护盾）")
    print("[tia_only] 恢复本模式护盾与标题: --restore；全部恢复请用「一键全部恢复」")
    return 0


if __name__ == "__main__":
    sys.exit(main())
