#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
drvscan.py —— 驱动级抓屏 / 内核采集检测
检查已加载驱动、可疑驱动名/路径、镜像/过滤驱动与键盘过滤驱动栈。
"""
import argparse
import csv
import io
import subprocess
import sys

import rt

SUSPICIOUS_DRV = (
    "capture", "screenshot", "grab", "keylog", "spy", "record",
    "framebuffer", "mirror", "screen",
)
DRV_WHITELIST = (
    "basicdisplay", "basicrender", "monitor", "hidusb", "kbdclass", "mouclass",
    "kbdhid", "mouhid", "i8042prt", "wdmcompanionfilter", "wdfilter",
    "hikkgevefilter", "ipfilterdriver", "net_filter", "scfilter",
    "spatialgraphfilter", "nahimic", "nvdisplay", "nvcontainer", "igfx",
    "amdkmdag", "rt640x64", "rtwlanu", "rtwlane", "usbhub", "usbccgp",
)


def run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30,
                           encoding="oem", errors="replace",
                           creationflags=rt.CREATE_NO_WINDOW)
        return r.stdout or ""
    except Exception as e:
        return ""


def _col_index(header, keys, default):
    for i, h in enumerate(header):
        hl = h.lower().strip()
        if any(k in hl for k in keys):
            return i
    return default


def list_drivers():
    """用 csv.reader 正确解析 driverquery /v /fo csv（字段内含逗号也不会错位），兼容中英文表头"""
    out = run(["driverquery", "/v", "/fo", "csv"])
    rows = list(csv.reader(io.StringIO(out)))
    rows = [r for r in rows if r and any(c.strip() for c in r)]
    if len(rows) < 2:
        return []
    header = [h.strip().strip('"') for h in rows[0]]
    name_idx = _col_index(header, ("module name", "模块名", "模块名称"), 0)
    path_idx = _col_index(header, ("path", "路径"), 13)
    res = []
    for r in rows[1:]:
        if len(r) <= max(name_idx, path_idx):
            continue
        res.append((r[name_idx].strip(), r[path_idx].strip()))
    return res


def scan_drivers():
    rows = list_drivers()
    print(f"[drvscan] 已加载驱动 {len(rows)} 个")
    hits = []
    for name, path in rows:
        low_name = name.lower()
        low_path = path.lower()
        if any(w in low_name or w in low_path for w in DRV_WHITELIST):
            continue
        for kw in SUSPICIOUS_DRV:
            if kw in low_name or kw in low_path:
                hits.append((name, path, kw))
                break
    if hits:
        print("[drvscan] 可疑驱动:")
        for name, path, kw in hits:
            print(f"  [?] {name:<28} {path[:70]}  (关键词: {kw})")
    else:
        print("[drvscan] 未发现可疑采集类驱动")
    return hits


def scan_filters():
    print("[drvscan] 键盘/鼠标/文件系统过滤驱动栈:")
    out = run(["fltmc", "filters"])
    print(out[:3000] if out.strip() else "  (fltmc 无输出，需管理员)")
    out2 = run(["reg", "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}",
                "/s"])
    if "UpperFilters" in out2 or "LowerFilters" in out2:
        for line in out2.splitlines():
            if "UpperFilters" in line or "LowerFilters" in line:
                print(f"  键盘类过滤: {line.strip()}")
    return []


def main():
    ap = argparse.ArgumentParser(description="驱动级抓屏检测")
    ap.add_argument("--drivers", action="store_true")
    ap.add_argument("--filters", action="store_true")
    a = ap.parse_args()
    if a.drivers:
        scan_drivers()
    elif a.filters:
        scan_filters()
    else:
        scan_drivers()
        print()
        scan_filters()
    return 0


if __name__ == "__main__":
    sys.exit(main())
