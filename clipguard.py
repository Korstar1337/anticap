#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
clipguard.py —— 剪贴板防护（防止对方监控剪贴板内容）
对方 AI 软件常见手法：SetClipboardViewer / AddClipboardFormatListener / 定时
GetClipboardData(CF_UNICODETEXT) 记录你复制的所有文本（包括密码、token）。

本工具：
  watch    监听剪贴板变化并记录/打印（看谁在抓）
  scrub    周期性清空剪贴板（防止被读）
  lock     把剪贴板内容替换成诱饵（保留长度但内容无意义）
用法：
  python clipguard.py watch
  python clipguard.py scrub --interval 2000
  python clipguard.py lock --text "[clipboard blocked]"
"""
import argparse
import ctypes
from ctypes import wintypes
import sys
import time

u = ctypes.WinDLL("user32", use_last_error=True)
k = ctypes.WinDLL("kernel32", use_last_error=True)
u.OpenClipboard.argtypes = [wintypes.HWND]
u.OpenClipboard.restype = wintypes.BOOL
u.EmptyClipboard.restype = wintypes.BOOL
u.GetClipboardData.argtypes = [wintypes.UINT]
u.GetClipboardData.restype = wintypes.HANDLE
u.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
u.SetClipboardData.restype = wintypes.HANDLE
k.GlobalLock.argtypes = [wintypes.HGLOBAL]
k.GlobalLock.restype = wintypes.LPVOID
k.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
k.GlobalUnlock.restype = wintypes.BOOL
k.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
k.GlobalAlloc.restype = wintypes.HGLOBAL
CF_UNICODETEXT = 13


def get_text():
    if not u.OpenClipboard(None):
        return None
    try:
        h = u.GetClipboardData(CF_UNICODETEXT)
        if not h:
            return None
        p = k.GlobalLock(h)
        if not p:
            return None
        try:
            return ctypes.wstring_at(p)
        finally:
            k.GlobalUnlock(h)
    finally:
        u.CloseClipboard()


def set_text(text):
    data = (text + "\0").encode("utf-16-le")
    h = k.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
    if not h:
        return False
    p = k.GlobalLock(h)
    ctypes.memmove(p, data, len(data))
    k.GlobalUnlock(h)
    if not u.OpenClipboard(None):
        return False
    try:
        u.EmptyClipboard()
        u.SetClipboardData(CF_UNICODETEXT, h)
        return True
    finally:
        u.CloseClipboard()


def cmd_watch():
    print("[clipguard] 监听剪贴板变化（Ctrl+C 退出）")
    last = None
    while True:
        t = get_text()
        if t != last:
            last = t
            print(f"[clipguard] 剪贴板: {t[:120]!r}", flush=True)
        time.sleep(0.5)


def cmd_scrub(interval):
    print(f"[clipguard] 每 {interval}ms 清空剪贴板")
    while True:
        if u.OpenClipboard(None):
            try:
                u.EmptyClipboard()
            finally:
                u.CloseClipboard()
        time.sleep(interval / 1000.0)


def cmd_lock(text):
    print(f"[clipguard] 锁定剪贴板为: {text!r}")
    while True:
        set_text(text)
        time.sleep(0.8)


def main():
    ap = argparse.ArgumentParser(description="剪贴板防护")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("watch")
    p = sub.add_parser("scrub"); p.add_argument("--interval", type=int, default=2000)
    p2 = sub.add_parser("lock"); p2.add_argument("--text", default="[clipboard blocked]")
    a = ap.parse_args()
    if a.cmd == "watch":
        cmd_watch()
    elif a.cmd == "scrub":
        cmd_scrub(a.interval)
    elif a.cmd == "lock":
        cmd_lock(a.text)
    else:
        ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
