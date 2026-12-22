#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
watch.py —— 守护进程（防对方反制）
监控对象：
  1. 目标窗口护盾：affinity 掉了就补常驻注入
  2. 对方进程：发现可疑采集进程就记录/可选结束
  3. 自身：被结束自动重启（由 run_all.bat / master 拉起）
用法：
  python watch.py                  # 守护（只检查护盾 + 记录可疑进程）
  python watch.py --kill           # 发现可疑进程直接结束（谨慎）
  python watch.py --interval 2000
"""
import argparse
import ctypes
from ctypes import wintypes
import sys
import time

import win32gui
import win32process
import psutil

import inject_shield
import harden

u = ctypes.WinDLL("user32", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
WDA = 0x11


def main():
    ap = argparse.ArgumentParser(description="守护进程")
    ap.add_argument("--kill", action="store_true")
    ap.add_argument("--interval", type=int, default=2000)
    a = ap.parse_args()

    print(f"[watch] 守护启动 interval={a.interval}ms kill={a.kill}")
    seen = set()
    while True:
        # 1) 护盾守护
        for hwnd, pid, name in harden.target_windows():
            aff = wintypes.DWORD()
            u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
            if aff.value != WDA:
                try:
                    inject_shield.inject_set_affinity(hwnd, verify=True, resident=True)
                    print(f"[watch] 护盾掉了已补: {name} PID={pid}", flush=True)
                except Exception as e:
                    print(f"[watch] 补护盾失败: {e}")
        # 2) 可疑进程
        for p in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                name = (p.info["name"] or "").lower()
                cmd = " ".join(p.info["cmdline"] or []).lower()
                if "anticap" in cmd:
                    continue
                for kw in harden.SUSPICIOUS_NAMES:
                    if kw in name and (p.info["pid"], name) not in seen:
                        seen.add((p.info["pid"], name))
                        print(f"[watch] 可疑进程: PID={p.info['pid']} {name}", flush=True)
                        if a.kill:
                            p.kill()
                            print(f"[watch] 已结束 PID={p.info['pid']} {name}")
                        break
            except Exception:
                pass
        time.sleep(a.interval / 1000.0)


if __name__ == "__main__":
    sys.exit(main())
