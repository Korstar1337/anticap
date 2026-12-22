#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
demo.py —— 反制效果实测演示
步骤：
  1. 找一个目标窗口（默认 DeepSeek Harness / msedge）
  2. 先读当前 affinity 状态
  3. 用 PrintWindow 抓一次图，统计非黑像素
  4. 施加护盾（远程注入），再抓一次
  5. 对比：护盾前有画面 vs 护盾后全黑
  6. 可选：把抓到的两张图存到 demo_before.png / demo_after.png
用法：
  python demo.py                 # 自动选一个目标窗口
  python demo.py --pid 1234      # 指定 PID
  python demo.py --save          # 保存前后对比图
  python demo.py --restore       # 演示完把 affinity 还原为 0（取消保护）
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import sys

import win32gui
import win32process
import win32ui
import psutil

import inject_shield

try:
    import dpi_aware
    dpi_aware.ensure_dpi_aware()
except Exception:
    pass

u = ctypes.WinDLL("user32", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
u.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
u.PrintWindow.restype = wintypes.BOOL
WDA = 0x11

TARGETS = ("deepseek harness", "msedge")


def find_target(pid_filter=0):
    out = []

    def cb(hwnd, _):
        if not win32gui.IsWindowVisible(hwnd):
            return True
        tid, pid = win32process.GetWindowThreadProcessId(hwnd)
        if pid_filter and pid != pid_filter:
            return True
        try:
            n = psutil.Process(pid).name().lower()
        except Exception:
            return True
        if pid_filter or any(k in n for k in TARGETS):
            r = win32gui.GetWindowRect(hwnd)
            out.append((hwnd, pid, n, r[2] - r[0], r[3] - r[1]))
        return True

    win32gui.EnumWindows(cb, None)
    return out


def grab(hwnd, save_path=None):
    """PrintWindow 抓图，返回 (bytes, w, h)"""
    l, t, r, b = win32gui.GetWindowRect(hwnd)
    w, h = max(1, r - l), max(1, b - t)
    hwndDC = win32gui.GetWindowDC(hwnd)
    mfcDC = win32ui.CreateDCFromHandle(hwndDC)
    saveDC = mfcDC.CreateCompatibleDC()
    bmp = win32ui.CreateBitmap()
    bmp.CreateCompatibleBitmap(mfcDC, w, h)
    saveDC.SelectObject(bmp)
    u.PrintWindow(hwnd, saveDC.GetSafeHdc(), 0)
    bits = bmp.GetBitmapBits(True)
    if save_path:
        bmp.SaveBitmapFile(saveDC, save_path)
    win32gui.DeleteObject(bmp.GetHandle())
    saveDC.DeleteDC()
    mfcDC.DeleteDC()
    win32gui.ReleaseDC(hwnd, hwndDC)
    return bits, w, h


def stats(bits):
    total = len(bits)
    # bytes.count 走 C 实现，比 Python 逐字节循环快几十倍
    nonblack = total - bits.count(0)
    return nonblack, total, (nonblack * 100.0 / total if total else 0)


def main():
    ap = argparse.ArgumentParser(description="反制效果演示")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--save", action="store_true")
    ap.add_argument("--restore", action="store_true")
    a = ap.parse_args()

    targets = find_target(a.pid)
    if not targets:
        print("[demo] 没有找到目标窗口（先打开 AI 界面或浏览器）")
        return 1
    hwnd, pid, name, w, h = targets[0]
    print(f"[demo] 目标: {name} PID={pid} hwnd={hwnd} 尺寸={w}x{h}")

    aff = wintypes.DWORD()
    u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
    print(f"[demo] 当前 affinity={aff.value} ({'已受保护' if aff.value == WDA else '未保护'})")

    if aff.value == WDA:
        print("[demo] 窗口已经受保护，先临时取消再演示对比...")
        inject_shield.inject_set_affinity(hwnd, verify=False)  # 占位：下面直接写 0
        # 直接设 0 取消（同一进程内注入方法只支持设 0x11，这里用简单远程方式）
        # 用 SetWindowDisplayAffinity 直接设 0 会被 UIPI 拦，所以用注入 shellcode 传 0
        set_affinity_via_inject(hwnd, 0)
        u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
        print(f"[demo] 取消后 affinity={aff.value}")

    print("[demo] 步骤1：护盾前抓图...")
    bits1, w1, h1 = grab(hwnd, "demo_before.bmp" if a.save else None)
    nb1, tot1, pct1 = stats(bits1)
    print(f"[demo]   非黑字节 {nb1}/{tot1} ({pct1:.2f}%) -> {'有画面' if nb1 else '全黑'}")

    print("[demo] 步骤2：施加护盾（远程注入让目标进程自设 WDA_EXCLUDEFROMCAPTURE）...")
    ok = inject_shield.inject_set_affinity(hwnd, verify=True)
    print(f"[demo]   注入结果: {'成功' if ok else '失败'}")

    print("[demo] 步骤3：护盾后抓图...")
    bits2, w2, h2 = grab(hwnd, "demo_after.bmp" if a.save else None)
    nb2, tot2, pct2 = stats(bits2)
    print(f"[demo]   非黑字节 {nb2}/{tot2} ({pct2:.2f}%) -> {'有画面' if nb2 else '全黑'}")

    print("\n===== 对比结果 =====")
    print(f"  护盾前: {pct1:.2f}% 像素非黑")
    print(f"  护盾后: {pct2:.2f}% 像素非黑")
    if nb1 > 0 and nb2 == 0:
        print("  [OK] 反制生效：护盾前能抓到画面，护盾后 PrintWindow 抓到全黑")
    elif nb1 == 0 and nb2 == 0:
        print("  [WARN] 两次都全黑：可能窗口本身是黑的，或之前已经加了护盾")
    else:
        print("  [WARN] 结果异常：护盾后仍有画面")

    if a.restore:
        print("[demo] 取消保护（affinity 归 0）...")
        inject_shield.inject_set_affinity(hwnd, verify=True, value=0)
        u.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
        print(f"[demo]   恢复后 affinity={aff.value}")
    return 0


def set_affinity_via_inject(hwnd, value):
    """注入 shellcode 设任意 affinity 值（0=取消，0x11=保护）"""
    import ctypes
    from ctypes import wintypes
    import win32process
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    tid, pid = win32process.GetWindowThreadProcessId(hwnd)
    func_addr = inject_shield.remote_func_addr(pid, "user32.dll", "SetWindowDisplayAffinity")
    if not func_addr:
        print("[demo] 无法定位函数地址")
        return False
    hproc = k.OpenProcess(0x1F0FFF, False, pid)
    if not hproc:
        print(f"[demo] OpenProcess 失败 err={ctypes.get_last_error()}")
        return False
    try:
        params = ctypes.create_string_buffer(24)
        ctypes.memmove(params, ctypes.byref(ctypes.c_ulonglong(hwnd)), 8)
        ctypes.memmove(ctypes.byref(params, 8), ctypes.byref(ctypes.c_ulonglong(value)), 8)
        ctypes.memmove(ctypes.byref(params, 16), ctypes.byref(ctypes.c_ulonglong(func_addr)), 8)
        p_code = k.VirtualAllocEx(hproc, None, len(inject_shield.SHELLCODE_X64), 0x3000, 0x40)
        p_param = k.VirtualAllocEx(hproc, None, 24, 0x3000, 0x04)
        written = ctypes.c_size_t(0)
        k.WriteProcessMemory(hproc, p_code, inject_shield.SHELLCODE_X64,
                             len(inject_shield.SHELLCODE_X64), ctypes.byref(written))
        k.WriteProcessMemory(hproc, p_param, params, 24, ctypes.byref(written))
        th = k.CreateRemoteThread(hproc, None, 0, p_code, p_param, 0, None)
        k.WaitForSingleObject(th, 3000)
        k.CloseHandle(th)
        k.VirtualFreeEx(hproc, p_code, 0, 0x8000)
        k.VirtualFreeEx(hproc, p_param, 0, 0x8000)
        return True
    finally:
        k.CloseHandle(hproc)


if __name__ == "__main__":
    sys.exit(main())
