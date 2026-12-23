#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
winpick.py —— 自适应主窗口选择器

解决：Edge/Chrome 等程序会开很多 50x45 的小辅助窗、弹窗、隐藏窗，
      按"第一个窗口"或"最大窗口"都不够稳。
策略：对所有可见顶层窗口打分，选真正的主工作窗口：
  - 必须有非空标题
  - 必须有 WS_CAPTION（排除无标题工具窗/悬浮球）
  - 面积占屏比、宽高比、是否在前台、是否被 DWM 隐藏 综合打分
  - 排除已知工具小窗标题/类名
用法：
  from winpick import pick_main, pick_all_main, score_window
  hwnd, pid, name, rect = pick_main(["msedge", "deepseek harness"])
"""
import ctypes
from ctypes import wintypes
import math
import os

import win32gui
import win32con
import win32process
import psutil

import dpi_aware
dpi_aware.ensure_dpi_aware()

u = ctypes.WinDLL("user32", use_last_error=True)
u.GetSystemMetrics.argtypes = [ctypes.c_int]
u.GetSystemMetrics.restype = ctypes.c_int

WS_CAPTION = 0x00C00000
WS_EX_TOOLWINDOW = 0x00000080
WS_EX_NOACTIVATE = 0x08000000
DWMWA_CLOAKED = 14

# 明显不是主窗口的标题/类名关键词
BAD_TITLE = ("chrome legacy window", "message", "toast", "notification",
             "tooltip", "overlay", "popup")
BAD_CLASS = ("#32768", "tooltips_class32", "shell_traywnd")


def _screen_area():
    w = u.GetSystemMetrics(0)
    h = u.GetSystemMetrics(1)
    return max(1, w * h), w, h


def _is_cloaked(hwnd):
    try:
        dwm = ctypes.WinDLL("dwmapi")
        val = wintypes.BOOL(0)
        if dwm.DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED,
                                     ctypes.byref(val), ctypes.sizeof(val)) == 0:
            return bool(val.value)
    except Exception:
        pass
    return False


def score_window(hwnd):
    """给窗口打分；<0 表示直接排除。分数越高越可能是主工作窗口。"""
    if not win32gui.IsWindowVisible(hwnd):
        return -1
    title = win32gui.GetWindowText(hwnd)
    cls = win32gui.GetClassName(hwnd)
    if not title.strip():
        return -1
    low = title.lower()
    if any(b in low for b in BAD_TITLE) or cls in BAD_CLASS:
        return -1
    style = win32gui.GetWindowLong(hwnd, win32con.GWL_STYLE)
    exstyle = win32gui.GetWindowLong(hwnd, win32con.GWL_EXSTYLE)
    if not (style & WS_CAPTION):
        return -1
    if exstyle & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE):
        return -1
    if _is_cloaked(hwnd):
        return -1

    l, t, r, b = win32gui.GetWindowRect(hwnd)
    w, h = max(0, r - l), max(0, b - t)
    if w < 200 or h < 150:
        return -1

    scr_area, sw, sh = _screen_area()
    area = w * h
    ratio = area / scr_area
    # 宽高比过扁或过窄的通常是工具栏
    aspect = w / max(1, h)
    if aspect < 0.3 or aspect > 4.0:
        return -1

    score = ratio * 100.0
    # 尺寸越接近屏幕越像主窗口（但不要求全屏）
    score += min(w / sw, h / sh) * 20.0
    # 前台窗口加分
    try:
        if win32gui.GetForegroundWindow() == hwnd:
            score += 15.0
    except Exception:
        pass
    # 面积过小惩罚
    if area < 0.02 * scr_area:
        score -= 20.0
    return score


def candidates(names=None, pid_filter=0):
    """返回 [(score, hwnd, pid, procname, title, rect)] 按分数降序"""
    names = [n.strip().lower() for n in (names or []) if n.strip()]
    out = []
    scr_w, scr_h = u.GetSystemMetrics(0), u.GetSystemMetrics(1)

    def cb(hwnd, _):
        tid, pid = win32process.GetWindowThreadProcessId(hwnd)
        if pid_filter and pid != pid_filter:
            return True
        try:
            n = psutil.Process(pid).name().lower()
        except Exception:
            return True
        if names and not any(k in n for k in names):
            return True
        sc = score_window(hwnd)
        if sc < 0:
            return True
        rect = win32gui.GetWindowRect(hwnd)
        out.append((sc, hwnd, pid, n, win32gui.GetWindowText(hwnd), rect))
        return True

    win32gui.EnumWindows(cb, None)
    out.sort(key=lambda x: -x[0])
    return out


def pick_main(names=None, pid_filter=0):
    """选最可能的主窗口，返回 (hwnd, pid, name, rect)；没有返回 None"""
    c = candidates(names, pid_filter)
    if not c:
        return None
    _, hwnd, pid, n, _, rect = c[0]
    return hwnd, pid, n, rect


def pick_all_main(names=None, pid_filter=0):
    """每个 PID 只取其得分最高的主窗口，返回 [(hwnd, pid, name)]

    注意：这里刻意返回 3 元组（不含 rect），与 harden/watch/hotkey/protect_mine
    等所有调用方的 `for hwnd, pid, name in ...` 解包方式保持一致。
    需要 rect 的场景请用 pick_main()（返回 4 元组）。
    """
    best = {}
    for sc, hwnd, pid, n, _, _rect in candidates(names, pid_filter):
        if pid not in best:
            best[pid] = (hwnd, pid, n)
    return list(best.values())


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="自适应主窗口选择器")
    ap.add_argument("--names", default="DeepSeek Harness,msedge,chrome,firefox")
    ap.add_argument("--pid", type=int, default=0)
    a = ap.parse_args()
    print("screen:", u.GetSystemMetrics(0), "x", u.GetSystemMetrics(1))
    for sc, hwnd, pid, n, title, rect in candidates(a.names.split(","), a.pid):
        w, h = rect[2] - rect[0], rect[3] - rect[1]
        print(f"  score={sc:6.1f} PID={pid:<6} {n:<22} {w}x{h} {title[:50]!r}")
