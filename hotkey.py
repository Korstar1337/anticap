#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hotkey.py —— 全局热键（不用切命令行就能开关防护）
热键（默认修饰键 ctrl+alt+shift，可用 --mod 改）：
  Ctrl+Alt+Shift+S  切换护盾（开/关）
  Ctrl+Alt+Shift+D  显示当前状态
  Ctrl+Alt+Shift+Q  退出热键监听
用法：
  python hotkey.py
  python hotkey.py --no-shield   只注册状态/退出热键
  python hotkey.py --mod ctrl+alt  改成 Ctrl+Alt+S/D/Q
"""
import argparse
import ctypes
from ctypes import wintypes
import sys

import win32gui
import win32con
import win32process

import inject_shield
import harden

MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_SHIFT = 0x0004
WM_HOTKEY = 0x0312
WDA = 0x11

u = ctypes.WinDLL("user32", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
u.GetWindowDisplayAffinity.restype = wintypes.BOOL

state = {"on": False, "no_shield": False}


def sync_state():
    """从实际 affinity 同步护盾开关状态，避免启动后状态显示与实际不符"""
    wins = harden.target_windows()
    state["on"] = bool(wins) and all(
        (lambda a: (u.GetWindowDisplayAffinity(h, ctypes.byref(a)) and a.value == WDA))(
            wintypes.DWORD())
        for h, _, _ in wins)
    return state["on"]


def toggle_shield():
    state["on"] = not state["on"]
    if state["on"]:
        for hwnd, pid, name in harden.target_windows():
            inject_shield.inject_set_affinity(hwnd, verify=True, resident=True)
        print("[hotkey] 护盾: 开", flush=True)
    else:
        # 通知常驻线程退出 + affinity 归 0
        inject_shield.stop_resident()
        for hwnd, pid, name in harden.target_windows():
            inject_shield.inject_set_affinity(hwnd, verify=True, value=0)
        print("[hotkey] 护盾: 关", flush=True)


def show_status():
    wins = harden.target_windows()
    print(f"[hotkey] 护盾={state['on']} 目标窗口 {len(wins)} 个:", flush=True)
    for hwnd, pid, name in wins:
        aff = wintypes.DWORD()
        u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
        print(f"   {name} PID={pid} affinity={aff.value}", flush=True)


def main():
    ap = argparse.ArgumentParser(description="全局热键")
    ap.add_argument("--no-shield", action="store_true")
    ap.add_argument("--mod", default="ctrl+alt+shift",
                    help="修饰键: ctrl / alt / shift / ctrl+alt / ctrl+shift ...")
    a = ap.parse_args()
    state["no_shield"] = a.no_shield
    sync_state()
    print(f"[hotkey] 当前护盾状态: {'开' if state['on'] else '关'}")

    mods = {"ctrl": MOD_CONTROL, "alt": MOD_ALT, "shift": MOD_SHIFT}
    mod = 0
    for part in a.mod.lower().split("+"):
        mod |= mods.get(part.strip(), 0)
    if not mod:
        mod = MOD_CONTROL | MOD_ALT

    hwnd = win32gui.CreateWindow("STATIC", "anticap_hotkey", 0, 0, 0, 0, 0, 0, 0, 0, None)
    registered = []
    for hid, key, name in ((1, ord("S"), "切换护盾"),
                           (2, ord("D"), "状态"),
                           (3, ord("Q"), "退出")):
        try:
            win32gui.RegisterHotKey(hwnd, hid, mod, key)
            registered.append((hid, key, name))
        except Exception as e:
            print(f"[hotkey] 热键 {a.mod}+{chr(key)} 注册失败（可能被占用）: {e}")

    if not registered:
        print("[hotkey] 所有热键都注册失败，退出")
        return 1
    print("[hotkey] 已注册: " + " / ".join(
        f"{a.mod}+{chr(k)} {n}" for _, k, n in registered))

    # 用 ctypes 直接调 user32 的消息循环，避免 pywin32 包装层签名不一致
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.PeekMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND,
                                    wintypes.UINT, wintypes.UINT, wintypes.UINT]
    user32.PeekMessageW.restype = wintypes.BOOL
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    import time
    msg = wintypes.MSG()
    while True:
        if user32.PeekMessageW(ctypes.byref(msg), hwnd, 0, 0, 1):  # PM_REMOVE
            if msg.message == WM_HOTKEY:
                if msg.wParam == 1 and not state["no_shield"]:
                    toggle_shield()
                elif msg.wParam == 2:
                    show_status()
                elif msg.wParam == 3:
                    print("[hotkey] 退出")
                    break
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        else:
            time.sleep(0.05)
    return 0


if __name__ == "__main__":
    sys.exit(main())
