#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
dpi_aware.py —— DPI 感知声明（避免 125%/150% 缩放下窗口坐标错位）

Windows 默认会给 DPI 虚拟化：进程看到的窗口坐标是缩放后的，和物理屏幕对不上，
BitBlt/GetWindowRect 就会错位。所有脚本在 import 时调用 ensure_dpi_aware()。

用法：
  import dpi_aware
  dpi_aware.ensure_dpi_aware()
"""
import ctypes
import sys

_APPLIED = False


def ensure_dpi_aware():
    """声明 per-monitor v2 DPI 感知；失败则退到 v1 / 系统级。幂等。"""
    global _APPLIED
    if _APPLIED or sys.platform != "win32":
        return False
    _APPLIED = True
    u = ctypes.WinDLL("user32", use_last_error=True)
    try:
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
        u.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        u.SetProcessDpiAwarenessContext.restype = ctypes.c_bool
        if u.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return True
    except Exception:
        pass
    try:
        # shcore.SetProcessDpiAwareness(2) = PROCESS_PER_MONITOR_DPI_AWARE
        sh = ctypes.WinDLL("shcore")
        sh.SetProcessDpiAwareness.argtypes = [ctypes.c_int]
        if sh.SetProcessDpiAwareness(2) == 0:
            return True
    except Exception:
        pass
    try:
        u.SetProcessDPIAware()
        return True
    except Exception:
        return False


def dpi_scale():
    """返回当前主屏缩放比例（1.0 = 96dpi）"""
    u = ctypes.WinDLL("user32")
    try:
        u.GetDpiForSystem.restype = ctypes.c_uint
        return u.GetDpiForSystem() / 96.0
    except Exception:
        return 1.0


if __name__ == "__main__":
    ok = ensure_dpi_aware()
    print(f"dpi aware applied: {ok}  scale={dpi_scale():.2f}")
