# -*- coding: utf-8 -*-
"""诱饵窗口：纯 ctypes 原生 Win32 窗口，不依赖 tkinter（本机 _tkinter DLL 加载失败）"""
import ctypes
import random
import time
from ctypes import wintypes

u = ctypes.WinDLL("user32", use_last_error=True)
k = ctypes.WinDLL("kernel32", use_last_error=True)

WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT,
                             wintypes.WPARAM, wintypes.LPARAM)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT), ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR),
    ]


u.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
u.DefWindowProcW.restype = ctypes.c_ssize_t
u.CreateWindowExW.restype = wintypes.HWND
u.SetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPCWSTR]

NAMES = ["svchost.exe", "explorer.exe", "dwm.exe", "spoolsv.exe", "SearchIndexer.exe"]


@WNDPROC
def wndproc(hwnd, msg, wp, lp):
    if msg == 0x0002:  # WM_DESTROY
        u.PostQuitMessage(0)
        return 0
    return u.DefWindowProcW(hwnd, msg, wp, lp)


hinst = k.GetModuleHandleW(None)
wc = WNDCLASSW()
wc.lpfnWndProc = wndproc
wc.hInstance = hinst
wc.lpszClassName = "AntiCapDecoyClass"
u.RegisterClassW(ctypes.byref(wc))

hwnd = u.CreateWindowExW(0, "AntiCapDecoyClass", "系统资源监视器", 0x10CF0000,
                         60, 60, 900, 600, None, None, hinst, None)
if not hwnd:
    raise SystemExit("CreateWindowExW failed: %d" % ctypes.get_last_error())
u.ShowWindow(hwnd, 5)
u.UpdateWindow(hwnd)

# 标题滚动显示假进程状态，让对方日志抓到无害内容
while True:
    title = "系统资源监视器 | %s PID=%d CPU=%.2f%%" % (
        random.choice(NAMES), random.randint(1000, 30000), random.uniform(0, 3))
    u.SetWindowTextW(hwnd, title)
    msg = wintypes.MSG()
    # 用 PeekMessage 轮询，兼顾消息处理和定时刷新
    while u.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
        if msg.message == 0x0002:
            raise SystemExit(0)
        u.TranslateMessage(ctypes.byref(msg))
        u.DispatchMessageW(ctypes.byref(msg))
    time.sleep(1.2)
