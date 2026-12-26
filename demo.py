#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
demo.py —— 反制效果实测演示
对比目标窗口加护盾前后的 PrintWindow 非黑像素比例；--restore 恢复演示前的原始 affinity 与常驻状态。
只暂停被测窗口自身的常驻线程，绝不停掉其它窗口的护盾守护。
"""
import argparse
import ctypes
from ctypes import wintypes
import os

import win32gui

import inject_shield
import rt

u = ctypes.WinDLL("user32", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
u.GetWindowDisplayAffinity.restype = wintypes.BOOL
u.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
u.PrintWindow.restype = wintypes.BOOL
WDA = 0x11


def grab(hwnd, save_path=None):
    import win32ui
    l, t, r, b = win32gui.GetWindowRect(hwnd)
    w, h = max(1, r - l), max(1, b - t)
    hwndDC = win32gui.GetWindowDC(hwnd)
    mfcDC = win32ui.CreateDCFromHandle(hwndDC)
    saveDC = mfcDC.CreateCompatibleDC()
    bmp = win32ui.CreateBitmap()
    bmp.CreateCompatibleBitmap(mfcDC, w, h)
    old_obj = saveDC.SelectObject(bmp)
    try:
        if not u.PrintWindow(hwnd, saveDC.GetSafeHdc(), 0x00000002):
            u.PrintWindow(hwnd, saveDC.GetSafeHdc(), 0)
        bits = bmp.GetBitmapBits(True)
        if save_path:
            bmp.SaveBitmapFile(saveDC, save_path)
        return bits, w, h
    finally:
        try:
            if old_obj:
                saveDC.SelectObject(old_obj)
        except Exception:
            pass
        win32gui.DeleteObject(bmp.GetHandle())
        saveDC.DeleteDC()
        mfcDC.DeleteDC()
        win32gui.ReleaseDC(hwnd, hwndDC)


def stats(bits):
    import harden
    pct = harden._nonblack_pct(bits)
    nb_px = int(round(pct * (len(bits) // 4) / 100.0))
    return nb_px, len(bits) // 4, pct


def main():
    ap = argparse.ArgumentParser(description="反制效果演示")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--save", action="store_true")
    ap.add_argument("--restore", action="store_true")
    a = ap.parse_args()

    import winpick
    picked = winpick.pick_main(pid_filter=a.pid) if a.pid else winpick.pick_main(
        ["DeepSeek Harness", "msedge", "chrome", "firefox"])
    if not picked:
        print("[demo] 没有找到合适的主窗口（先打开 AI 界面或浏览器，或指定 --pid）")
        return 1
    hwnd, pid, name, rect = picked
    w, h = rect[2] - rect[0], rect[3] - rect[1]
    print(f"[demo] 目标: {name} PID={pid} hwnd={hwnd} 尺寸={w}x{h}")

    aff = wintypes.DWORD()
    u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
    orig_aff = aff.value
    had_resident = inject_shield.has_live_resident(pid, hwnd)
    print(f"[demo] 当前 affinity={orig_aff} ({'已受保护' if orig_aff == WDA else '未保护'})")

    try:
        if orig_aff == WDA:
            print("[demo] 窗口已经受保护，仅临时暂停本窗口常驻线程做对比（不影响其它窗口）...")
            inject_shield.stop_resident(hwnds={hwnd})
            inject_shield.inject_set_affinity(hwnd, verify=True, value=0, quiet=True)
            u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
            print(f"[demo] 取消后 affinity={aff.value}")

        print("[demo] 步骤1：护盾前抓图...")
        save1 = os.path.join(rt.DATA_DIR, "demo_before.bmp") if a.save else None
        bits1, w1, h1 = grab(hwnd, save1)
        nb1, px1, pct1 = stats(bits1)
        print(f"[demo]   非黑像素 {nb1}/{px1} ({pct1:.2f}%) -> {'有画面' if pct1 > 0.5 else '全黑'}")

        print("[demo] 步骤2：施加护盾...")
        ok = inject_shield.inject_set_affinity(hwnd, verify=True)
        print(f"[demo]   注入结果: {'成功' if ok else '失败'}")

        print("[demo] 步骤3：护盾后抓图...")
        save2 = os.path.join(rt.DATA_DIR, "demo_after.bmp") if a.save else None
        bits2, w2, h2 = grab(hwnd, save2)
        nb2, px2, pct2 = stats(bits2)
        print(f"[demo]   非黑像素 {nb2}/{px2} ({pct2:.2f}%) -> {'有画面' if pct2 > 0.5 else '全黑'}")

        print("\n===== 对比结果 =====")
        print(f"  护盾前: {pct1:.2f}% 像素非黑   护盾后: {pct2:.2f}% 像素非黑")
        if save1 or save2:
            print(f"  对比图已保存到: {rt.DATA_DIR}")
        ok_demo = pct1 > 5.0 and pct2 < 0.5
        if ok_demo:
            print("  [OK] 反制生效：护盾前能抓到画面，护盾后 PrintWindow 抓到全黑/被排除")
        else:
            print("  [WARN] 对比不明显：可能窗口本身全黑或未被护盾覆盖")
        return 0
    finally:
        if a.restore:
            print("[demo] 恢复演示前状态...")
            inject_shield.stop_resident(hwnds={hwnd})
            if orig_aff == WDA and had_resident:
                inject_shield.inject_set_affinity(hwnd, verify=True, value=orig_aff, resident=True, quiet=True)
            else:
                inject_shield.inject_set_affinity(hwnd, verify=True, value=orig_aff, resident=False, quiet=True)
            u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
            print(f"[demo]   恢复后 affinity={aff.value}")


if __name__ == "__main__":
    import sys
    sys.exit(main())
