#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""诊断跨进程 SetWindowDisplayAffinity 失败原因"""
import ctypes
from ctypes import wintypes
import win32gui, win32process, psutil

k = ctypes.WinDLL("kernel32", use_last_error=True)
u = ctypes.WinDLL("user32", use_last_error=True)
a = ctypes.WinDLL("advapi32", use_last_error=True)

PROCESS_ALL_ACCESS = 0x1F0FFF
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
TokenIntegrityLevel = 25


def il_of(pid):
    h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return "OpenProcess-limited-fail(err=%d)" % ctypes.get_last_error()
    tok = wintypes.HANDLE()
    if not a.OpenProcessToken(h, TOKEN_QUERY, ctypes.byref(tok)):
        k.CloseHandle(h)
        return "token-fail(err=%d)" % ctypes.get_last_error()
    buf = ctypes.create_string_buffer(0x200)
    need = wintypes.DWORD()
    ok = a.GetTokenInformation(tok, TokenIntegrityLevel, buf, 0x200, ctypes.byref(need))
    if not ok:
        k.CloseHandle(tok); k.CloseHandle(h)
        return "il-fail(err=%d)" % ctypes.get_last_error()
    p = ctypes.cast(buf, wintypes.LPVOID)
    cnt = k.GetSidSubAuthorityCount(p).contents.value
    val = k.GetSidSubAuthority(p, cnt - 1).contents.value
    k.CloseHandle(tok); k.CloseHandle(h)
    return "0x%x (%d)" % (val, val)


def cb(hw, _):
    if not win32gui.IsWindowVisible(hw):
        return True
    tid, pid = win32process.GetWindowThreadProcessId(hw)
    try:
        n = psutil.Process(pid).name()
    except Exception:
        return True
    if not any(t in n.lower() for t in ("deepseek harness", "msedge")):
        return True
    ph = k.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    err = ctypes.get_last_error()
    print(f"PID={pid} {n} IL={il_of(pid)} hwnd={hw} "
          f"OpenProcess_ALL={bool(ph)} err={err}")
    if ph:
        k.CloseHandle(ph)
    return True


print("my pid=%d IL=%s admin=%s" % (
    k.GetCurrentProcessId(), il_of(k.GetCurrentProcessId()),
    ctypes.windll.shell32.IsUserAnAdmin()))
m = u.GetModuleHandleW("user32.dll")
print("my user32 base=%s SetWindowDisplayAffinity=%s" % (
    hex(m), hex(u.GetProcAddress(m, b"SetWindowDisplayAffinity"))))
win32gui.EnumWindows(cb, None)
