#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
drvscan.py —— 驱动级抓屏 / 内核采集检测
有些软件不走 GDI/桌面复制，而是装内核驱动直接读帧缓冲（绕 WDA_EXCLUDEFROMCAPTURE）。
本工具检查：
  - 已加载的驱动（driverquery / EnumDeviceDrivers）
  - 可疑驱动名/路径（capture/screen/display/hook/keyboard/mouse/filter）
  - 采集相关服务（镜像驱动、键盘过滤驱动、文件系统过滤驱动）
  - 键盘过滤驱动栈（防键盘记录）
用法：
  python drvscan.py            # 全量检查
  python drvscan.py --drivers   # 只看驱动
  python drvscan.py --filters   # 只看过滤驱动栈
"""
import argparse
import ctypes
from ctypes import wintypes
import subprocess
import sys

SUSPICIOUS_DRV = (
    "capture", "screenshot", "grab", "keylog", "spy", "record",
    "framebuffer", "mirror", "screen",
)
# 常见系统/厂商驱动，不算采集软件
DRV_WHITELIST = (
    "basicdisplay", "basicrender", "monitor", "hidusb", "kbdclass", "mouclass",
    "kbdhid", "mouhid", "i8042prt", "wdmcompanionfilter", "wdfilter",
    "hikkgevefilter", "ipfilterdriver", "net_filter", "scfilter",
    "spatialgraphfilter", "nahimic", "nvdisplay", "nvcontainer", "igfx",
    "amdkmdag", "rt640x64", "rtwlanu", "rtwlane", "usbhub", "usbccgp",
)


def run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20,
                           encoding="utf-8", errors="ignore")
        return r.stdout or ""
    except Exception as e:
        return f"ERR {e}"


def list_drivers():
    """返回 [(name, path)]，按 driverquery 表头动态定位 Path 列。

    `driverquery /v /fo csv` 的列顺序会随系统语言/版本变化，
    本机表头为：Module Name,Display Name,Description,Driver Type,Start Mode,
    State,Status,Accept Stop,Accept Pause,Paged Pool,Code,BSS,Link Date,Path,Init
    —— Path 实际在索引 13，而旧代码写死 r[4]（那是 Start Mode），
    导致所有基于路径的关键词匹配全部失效。
    """
    out = run(["driverquery", "/v", "/fo", "csv"])
    lines = [l for l in out.splitlines() if l.strip()]
    if len(lines) < 2:
        return []
    header = [h.strip().strip('"').lower() for h in lines[0].split('","')]
    try:
        name_idx = header.index("module name")
    except ValueError:
        name_idx = 0
    try:
        path_idx = header.index("path")
    except ValueError:
        path_idx = 13  # 兜底：英文表头的 Path 位置
    rows = []
    for line in lines[1:]:
        parts = line.strip('"').split('","')
        if len(parts) <= max(name_idx, path_idx):
            continue
        rows.append((parts[name_idx], parts[path_idx]))
    return rows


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
    print(out[:2000] if out.strip() else "  (fltmc 无输出，需管理员)")
    out2 = run(["reg", "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}",
                "/s"])
    if "UpperFilters" in out2:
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
