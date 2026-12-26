#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_all.py —— 一键回归自检（自动还原现场）

逐项验证：
  T1 环境自检（管理员/依赖/64位/目标进程）
  T2 无护盾基线：PrintWindow 抓目标窗口应有画面（非黑 > 5%）
  T3 装护盾：protect_mine --once 后 affinity == 0x11
  T4 护盾生效：PrintWindow 抓图应全黑（非黑 < 0.5%）
  T5 差分判定：harden probe 应报"生效"（需窗口未被遮挡）
  T6 防重置：等 1.5 秒后 affinity 仍为 0x11（常驻线程维持）
  T7 撤销：undo.py 后 affinity 归 0
  T8 状态面板：status.py 正常输出
  T9 patch_api：在无害测试进程上打桩 -> 去重 -> 还原 -> 进程存活
  T10 诱饵窗口：_decoy_window.py 能创建原生窗口

用法：
  python test_all.py
  python test_all.py --skip-patch    跳过 T9
"""
import argparse
import ctypes
from ctypes import wintypes
import json
import os
import subprocess
import sys
import time

import win32gui

import dpi_aware
dpi_aware.ensure_dpi_aware()
import rt

HERE = os.path.dirname(os.path.abspath(__file__))
WDA = 0x11
u = ctypes.WinDLL("user32", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
u.GetWindowDisplayAffinity.restype = wintypes.BOOL

RESULTS = []


def run(script, *args, timeout=30):
    try:
        r = subprocess.run(rt.script_cmd(script, *args),
                           capture_output=True, text=True, timeout=timeout,
                           encoding="utf-8", errors="replace",
                           cwd=rt.DATA_DIR, creationflags=rt.CREATE_NO_WINDOW)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return -1, str(e)


def _safe(s):
    """避免 GBK 控制台打印偶发非 GBK 字符导致 UnicodeEncodeError"""
    return str(s).encode("gbk", "replace").decode("gbk")


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {_safe(name)}  {_safe(detail)}", flush=True)


def affinity(hwnd):
    a = wintypes.DWORD()
    if u.GetWindowDisplayAffinity(hwnd, ctypes.byref(a)):
        return a.value
    return -1


def first_target():
    import harden
    wins = harden.target_windows()
    return wins[0] if wins else None


def printwindow_nonblack(hwnd):
    import harden
    pct, (w, h) = harden._printwindow_probe(hwnd)
    return pct, w, h


def cleanup():
    """无论测试成功失败，最后都恢复现场"""
    import inject_shield
    inject_shield.stop_resident()
    run("undo.py")
    run("patch_api.py", "--restore")


def main():
    ap = argparse.ArgumentParser(description="一键回归自检")
    ap.add_argument("--skip-patch", action="store_true")
    a = ap.parse_args()

    print("===== anticap 一键回归自检 =====", flush=True)
    try:
        # T1 环境自检
        rc, out = run("preflight.py")
        record("T1 环境自检", rc == 0,
               "admin/deps/64bit OK" if rc == 0 else out[:120])

        t = first_target()
        if not t:
            record("T2 目标窗口", False, "请先打开 AI 界面或浏览器")
            return 1
        hwnd, pid, name = t[0], t[1], t[2]
        print(f"  目标窗口: {name} PID={pid} hwnd={hwnd}", flush=True)

        # 确保从无护盾状态开始
        cleanup()

        # T2 无护盾基线
        pct0, w, h = printwindow_nonblack(hwnd)
        record("T2 无护盾基线抓图", pct0 > 5.0,
               f"{w}x{h} 非黑={pct0:.2f}% (应 >5%)")

        # T3 装护盾
        rc, out = run("protect_mine.py", "--once")
        aff = affinity(hwnd)
        record("T3 装护盾 affinity=0x11", aff == WDA, f"affinity={aff}")

        # T4 护盾生效
        pct1, w, h = printwindow_nonblack(hwnd)
        record("T4 护盾后 PrintWindow 全黑", pct1 < 0.5,
               f"{w}x{h} 非黑={pct1:.2f}% (应 <0.5%)")

        # T5 差分判定：直接调用 harden 的函数，不依赖子进程中文输出编码
        import harden
        diff_ok, diff_msg = harden._probe_screen_diff(hwnd)
        record("T5 probe 差分判定", diff_ok is True,
               "shielded" if diff_ok is True else _safe(diff_msg)[:150])

        # T6 防重置（常驻线程维持）
        time.sleep(1.5)
        aff2 = affinity(hwnd)
        record("T6 常驻线程维持护盾", aff2 == WDA, f"1.5s 后 affinity={aff2}")

        # T7 撤销
        cleanup()
        aff3 = affinity(hwnd)
        record("T7 undo 撤销护盾", aff3 == 0, f"affinity={aff3}")

        # T8 状态面板
        rc, out = run("status.py")
        record("T8 状态面板", rc == 0 and len(out) > 50, "输出正常")

        # T9 patch_api 无害测试
        if not a.skip_patch:
            tp = rt.state_path("_test_target.py")
            with open(tp, "w", encoding="utf-8") as f:
                f.write('import ctypes, time\n'
                        'ctypes.WinDLL("user32"); ctypes.WinDLL("gdi32")\n'
                        'time.sleep(30)\n')
            if rt.IS_FROZEN:
                target_cmd = [sys.executable, tp]
            else:
                target_cmd = [sys.executable, tp]
            proc = subprocess.Popen(target_cmd,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    creationflags=rt.CREATE_NO_WINDOW)
            time.sleep(1.2)
            try:
                rc1, o1 = run("patch_api.py", "--pid", str(proc.pid), "--preset", "capture")
                alive1 = proc.poll() is None
                rc2, o2 = run("patch_api.py", "--pid", str(proc.pid), "--preset", "capture")
                st = rt.state_path("_patch_state.json")
                # 期望条数从 PRESETS 动态读取，避免改 preset 后这里又写死对不上
                import patch_api
                expected = len(patch_api.PRESETS["capture"])
                got = len(json.load(open(st, encoding="utf-8"))) if os.path.exists(st) else -1
                dedup = got == expected
                rc3, o3 = run("patch_api.py", "--restore")
                alive2 = proc.poll() is None
                record("T9 patch_api 打桩/去重/还原",
                       rc1 == 0 and rc3 == 0 and alive1 and alive2 and dedup,
                       f"打桩={'OK' if rc1==0 else 'FAIL'} 去重={'OK' if dedup else 'FAIL'} "
                       f"还原={'OK' if rc3==0 else 'FAIL'} 进程存活={alive1 and alive2}")
            finally:
                rt.stop_popen(proc, timeout=3.0)
                try:
                    os.remove(tp)
                except Exception:
                    pass

        # T10 诱饵窗口
        proc = subprocess.Popen(rt.script_cmd("_decoy_window.py"),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                cwd=rt.DATA_DIR, creationflags=rt.CREATE_NO_WINDOW)
        time.sleep(1.5)
        try:
            h = win32gui.FindWindow("AntiCapDecoyClass", None)
            record("T10 诱饵窗口", bool(h), f"hwnd={h}" if h else "未创建")
        finally:
            rt.stop_popen(proc, timeout=3.0)

    finally:
        cleanup()

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    total = len(RESULTS)
    print(f"\n===== 结果: {passed}/{total} PASS =====", flush=True)
    failed = [(n, d) for n, ok, d in RESULTS if not ok]
    if failed:
        print("失败项:", flush=True)
        for n, d in failed:
            print(f"  - {_safe(n)}: {_safe(d)}", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
