#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
undo.py —— 一键取消全部反制，恢复原样（顺序严格保证不回弹、不丢原始字节）

顺序：
  1. 切回 Default 桌面（防止宿主被杀后用户滞留在失联桌面）
  2. 先结束防护/守护 worker 进程（豁免自身与全部祖先链，绝不再杀调用方 test_all/master）
  3. 停止目标进程里的常驻自维持线程（确认线程退出后才释放内存）并防止再注入
  4. 还原所有已打桩采集 API 的原始字节
  5. 恢复全部 fog / tia 改过的窗口原始标题（此时改标题的进程已死，不会回改）
  6. 取消护盾窗口 affinity 并解除 DWMWA_CLOAK（含不可见窗口；按首次记录恢复原值）
  7. 清空 Hook DLL 配置（已注入的 hook 2 秒内热重载为全放行）并清理状态记录
  注意：不删除用户的 _before.json / _after.json 基线快照。

用法：
  python undo.py              # 全部撤销
  python undo.py --status     # 只看当前状态，不动
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import sys

import win32gui
import win32process
import psutil

import inject_shield
import rt

u = ctypes.WinDLL("user32", use_last_error=True)
dwm = ctypes.WinDLL("dwmapi", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
u.GetWindowDisplayAffinity.restype = wintypes.BOOL
u.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
u.SetWindowDisplayAffinity.restype = wintypes.BOOL
u.IsWindow.argtypes = [wintypes.HWND]
u.IsWindow.restype = wintypes.BOOL

WDA_MONITOR = 0x1
WDA = 0x11
DWMWA_CLOAK = 13


def get_aff(hwnd):
    a = wintypes.DWORD()
    if u.GetWindowDisplayAffinity(hwnd, ctypes.byref(a)):
        return a.value
    return None


def enum_all_hwnds():
    out = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def cb(hwnd, _):
        out.append(int(hwnd))
        return True

    u.EnumWindows(cb, 0)
    return out


def scan_windows():
    """扫描当前所有带非零 affinity 的顶层窗口（含不可见窗口）"""
    out = []
    for hwnd in enum_all_hwnds():
        a = get_aff(hwnd)
        if a is None or a == 0:
            continue
        try:
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
        except Exception:
            pid = 0
        try:
            n = psutil.Process(pid).name().lower() if pid else "?"
        except Exception:
            n = "?"
        out.append((hwnd, pid, n, a))
    return out


def restore_windows(hwnds=None):
    """恢复指定 hwnd 集合（None=全部本套件护盾相关窗口）的 affinity 与 DWM cloak，返回处理成功数"""
    tmap = rt.load_json(inject_shield.TARGETS_STATE_FILE, {})
    if not isinstance(tmap, dict):
        tmap = {}
    cmap = rt.load_json(inject_shield.CLOAK_STATE_FILE, {})
    if not isinstance(cmap, dict):
        cmap = {}

    scope_set = set(int(h) for h in hwnds) if hwnds is not None else None
    candidates = []
    for hwnd in enum_all_hwnds():
        if scope_set is not None:
            if hwnd in scope_set and u.IsWindow(hwnd):
                candidates.append(hwnd)
            continue
        a = get_aff(hwnd)
        sk = str(hwnd)
        if (a == WDA) or (sk in tmap) or (sk in cmap):
            candidates.append(hwnd)

    # 先停掉这些目标窗口上的常驻自维持线程，避免它们 100ms 后把刚归零的护盾重新写回
    if candidates:
        inject_shield.stop_resident(hwnds=set(candidates))

    ok_cnt = 0
    for hwnd in candidates:
        sk = str(hwnd)
        cur_aff = get_aff(hwnd)
        target_aff = 0
        ent = tmap.get(sk)
        if isinstance(ent, dict):
            pa = ent.get("prev_aff", 0)
            if pa in (0, WDA_MONITOR):
                target_aff = pa
            else:
                target_aff = 0
        # 不碰其它软件自己设置的 WDA_MONITOR(1)（除非它在本套件记录里明确由我们改过）
        if sk not in tmap and cur_aff not in (None, WDA):
            # 只解记录过的 cloak，不改它的 affinity
            if sk in cmap:
                cloak0 = ctypes.c_int(0)
                dwm.DwmSetWindowAttribute(hwnd, DWMWA_CLOAK, ctypes.byref(cloak0), 4)
            continue

        aff_ok = True
        if cur_aff is not None and cur_aff != target_aff:
            aff_ok = False
            ctypes.set_last_error(0)
            if u.SetWindowDisplayAffinity(hwnd, target_aff):
                for _ in range(8):
                    if get_aff(hwnd) == target_aff:
                        aff_ok = True
                        break
                    import time
                    time.sleep(0.03)
            if not aff_ok:
                try:
                    aff_ok = inject_shield.inject_set_affinity(
                        hwnd, verify=True, value=target_aff, resident=False, quiet=True)
                except Exception:
                    aff_ok = False
        if cur_aff is None:
            aff_ok = False

        if sk in cmap or cur_aff == WDA:
            cloak0 = ctypes.c_int(0)
            dwm.DwmSetWindowAttribute(hwnd, DWMWA_CLOAK, ctypes.byref(cloak0), 4)

        if aff_ok:
            ok_cnt += 1

    # 清理已成功处理的窗口的记录项（保留未处理到的其它窗口记录）
    cand_set = {str(h) for h in candidates}
    with rt.state_lock():
        t_cur = rt.load_json(inject_shield.TARGETS_STATE_FILE, {})
        c_cur = rt.load_json(inject_shield.CLOAK_STATE_FILE, {})
        changed = False
        if isinstance(t_cur, dict) and any(k in t_cur for k in cand_set):
            for k in cand_set:
                t_cur.pop(k, None)
            rt.save_json_atomic(inject_shield.TARGETS_STATE_FILE, t_cur)
            changed = True
        if isinstance(c_cur, dict) and any(k in c_cur for k in cand_set):
            for k in cand_set:
                c_cur.pop(k, None)
            rt.save_json_atomic(inject_shield.CLOAK_STATE_FILE, c_cur)
    return ok_cnt


def _switch_back_to_default():
    k = ctypes.WinDLL("user32", use_last_error=True)
    k.OpenDesktopW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.OpenDesktopW.restype = wintypes.HANDLE
    k.SwitchDesktop.argtypes = [wintypes.HANDLE]
    k.SwitchDesktop.restype = wintypes.BOOL
    k.CloseDesktop.argtypes = [wintypes.HANDLE]
    h = k.OpenDesktopW("Default", 0, False, 0x100)  # DESKTOP_SWITCHDESKTOP
    if h:
        ok = k.SwitchDesktop(h)
        k.CloseDesktop(h)
        if ok:
            print("[undo] 已确保输入桌面位于 Default 桌面")


def main():
    ap = argparse.ArgumentParser(description="一键取消反制")
    ap.add_argument("--status", action="store_true")
    a = ap.parse_args()

    wins = scan_windows()
    print("[undo] 当前带非零 affinity 的顶层窗口:")
    for hwnd, pid, n, aff in wins:
        print(f"  PID={pid:<6} {n:<22} hwnd={hwnd:<8} affinity={hex(aff)}")
    if a.status:
        return 0

    print("\n[undo] 步骤1：确保切回 Default 桌面并先停止防护 worker 进程（防边恢复边重设）")
    _switch_back_to_default()
    try:
        import virtual_screen
        virtual_screen.cleanup_tracked_virtual_apps(terminate=True)
    except Exception as e:
        print(f"  [虚拟桌面清理提示] {e}")
    import util_proc
    stopped = util_proc.stop_helpers(allow=("undo.py",), daemons_only=False, timeout=3.0)
    for pid, name in stopped:
        print(f"  已停止 worker PID={pid} {name}")

    print("[undo] 步骤2：通知目标进程内常驻护盾线程退出并安全回收内存")
    n_stop = inject_shield.stop_resident()
    print(f"  已停止 {n_stop} 个常驻线程")

    print("[undo] 步骤3：还原已打桩的采集 API 原始字节")
    import patch_api
    patch_api.restore()

    print("[undo] 步骤4：恢复全部被改窗口的原始标题（fog + tia_only）")
    import fog
    fog.restore_all()
    import tia_only
    tia_only.restore_titles()

    print("[undo] 步骤5：取消护盾窗口 affinity 并解除 DWM 隐藏（含不可见窗口）")
    n = restore_windows()
    print(f"  已恢复 {n} 个窗口的 affinity/状态")

    print("[undo] 步骤6：清空 Hook 过滤配置并清理临时状态文件（保留用户基线快照）")
    hook_ini = os.path.join(rt.DATA_DIR, "evasion_hook.ini")
    rt.save_text_atomic(hook_ini, "[cfg]\npids=\nlogdir=\n")
    print("  已置空 evasion_hook.ini（已注入的 Hook DLL 将在 2 秒内热重载为全放行）")

    for f in ("demo_tmp.bmp", "_shield_targets.json", "_shield_cloak.json",
              "_tia_only_state.json"):
        p = rt.state_path(f)
        if os.path.exists(p):
            try:
                os.remove(p)
                print(f"  已删除 {f}")
            except Exception as e:
                print(f"  删除 {f} 失败: {e}")
    ps = rt.state_path("_patch_state.json")
    if rt.load_json(ps, []) == [] and os.path.exists(ps):
        try:
            os.remove(ps)
        except Exception:
            pass

    print("\n[undo] 复查:")
    left = [x for x in scan_windows() if x[3] == WDA]
    print(f"  仍带 0x11 护盾的顶层窗口剩余 {len(left)} 个；剩余还原补丁记录 "
          f"{len(rt.load_json(inject_shield.STATE_FILE, {}))} 条常驻状态")
    print("[undo] 完成。")
    return 0 if not left else 1


if __name__ == "__main__":
    sys.exit(main())
