#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sentinel.py —— 可疑采集进程嗅探 + 断根（通用）
功能：
  1) 快照 diff：找出安装老师软件后新出现的进程
  2) 句柄/模块嗅探：找出周期性写 png/jpg/log、加载 gdi32/user32 的进程
  3) 断根：结束进程树 + 清 Run 键/服务/计划任务
  4) 日志封锁：清空目标日志并拒绝 Everyone 写入
用法：
  python sentinel.py snapshot before.json
  python sentinel.py snapshot after.json
  python sentinel.py diff before.json after.json
  python sentinel.py sniff                      # 列出可疑进程
  python sentinel.py kill <进程名>               # 结束进程树+清持久化
  python sentinel.py lock <日志文件路径>         # 清空并锁死日志
"""
import argparse
import json
import os
import sys
import time

import psutil

RUN_KEYS = [
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
]

CAPTURE_HINTS = ("gdi32", "user32", "dwmapi", "windows.graphics.capture")
FILE_HINTS = (".png", ".jpg", ".jpeg", ".bmp", ".log", ".txt", ".csv")


def snapshot(path):
    rows = []
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "create_time"]):
        try:
            i = p.info
            rows.append({
                "pid": i["pid"], "name": i["name"], "exe": i["exe"],
                "cmdline": " ".join(i["cmdline"] or []),
                "create_time": i["create_time"],
            })
        except Exception:
            pass
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False, indent=1)
    print(f"[snap] {len(rows)} 个进程 -> {path}")


def diff(a, b):
    da = json.load(open(a, encoding="utf-8"))
    db = json.load(open(b, encoding="utf-8"))
    ka = {(r["name"], r["exe"]) for r in da}
    print("[diff] 新出现的进程：")
    for r in db:
        if (r["name"], r["exe"]) not in ka:
            print(f"  PID={r['pid']:<6} {r['name']:<28} {r['exe']}")
            if r["cmdline"]:
                print(f"        cmdline: {r['cmdline']}")


def loaded_capture_modules(pid):
    """用 EnumProcessModules 快速取模块名（比 memory_maps 快几十倍）"""
    hits = []
    try:
        import win32process
        import win32api
        h = win32api.OpenProcess(0x0400 | 0x0010, False, pid)  # QUERY_INFORMATION | VM_READ
        if not h:
            return hits
        try:
            mods = win32process.EnumProcessModules(h)
            for m in mods:
                try:
                    name = win32process.GetModuleFileNameEx(h, m)
                except Exception:
                    continue
                low = name.lower()
                if any(k in low for k in CAPTURE_HINTS):
                    hits.append(os.path.basename(low))
        finally:
            win32api.CloseHandle(h)
    except Exception:
        pass
    return sorted(set(hits))


def _read_handle_count():
    """一次 NtQuerySystemInformation 拿到所有进程句柄数，避免逐个 open_files

    结构偏移只在 x64 上成立；32 位 Python 走 psutil 兜底，避免读错内存。
    """
    import ctypes
    import platform
    if platform.architecture()[0] != "64bit":
        out = {}
        for p in psutil.process_iter(["pid"]):
            try:
                out[p.pid] = p.num_handles()
            except Exception:
                pass
        return out
    ntdll = ctypes.WinDLL("ntdll")
    ntdll.NtQuerySystemInformation.restype = ctypes.c_uint32
    SystemProcessInformation = 5
    size = 0x100000
    buf = ctypes.create_string_buffer(size)
    ret = ntdll.NtQuerySystemInformation(SystemProcessInformation, buf, size, None)
    if ret != 0:
        return {}
    out = {}
    off = 0
    while True:
        # SYSTEM_PROCESS_INFORMATION (x64): UniqueProcessId @0x50, HandleCount @0x60
        # (0x58 是 InheritedFromUniqueProcessId 父进程 PID，不是句柄数)
        pid = ctypes.c_ulonglong.from_buffer(buf, off + 0x50).value & 0xFFFFFFFF
        hc = ctypes.c_ulong.from_buffer(buf, off + 0x60).value
        if pid:
            out[pid] = hc
        nxt = ctypes.c_ulong.from_buffer(buf, off).value
        if nxt == 0:
            break
        off += nxt
    return out


def sniff(seconds=6):
    print(f"[sniff] 采样 {seconds}s，寻找：加载采集模块 + 句柄数异常 + 新写入图片/日志 ...")
    base = {}
    for p in psutil.process_iter(["pid", "name"]):
        try:
            base[p.pid] = (p.info["name"], p.num_handles())
        except Exception:
            pass

    def candidates():
        cand = {}
        for p in psutil.process_iter(["pid", "name"]):
            try:
                pid = p.pid
                mods = loaded_capture_modules(pid)
                if mods:
                    cand[pid] = (p.info["name"], mods)
            except Exception:
                pass
        return cand

    cand = candidates()
    # open_files 在 Windows 上极慢（每个进程枚举全部句柄），只对句柄增长最多的前 8 个做
    hc = _read_handle_count()
    growth = sorted(
        ((pid, hc[pid] - base.get(pid, ("", 0))[1]) for pid in cand if pid in hc),
        key=lambda x: -x[1])
    top = {pid for pid, g in growth[:8] if g > 20}
    open_files = {}
    for pid in top:
        try:
            fs = set()
            for f in psutil.Process(pid).open_files():
                low = f.path.lower()
                if any(h in low for h in FILE_HINTS):
                    fs.add(f.path)
            open_files[pid] = fs
        except Exception:
            open_files[pid] = set()

    end = time.time() + seconds
    while time.time() < end:
        time.sleep(1)
        hc2 = _read_handle_count()
        for pid, (name, mods) in cand.items():
            try:
                handles = hc2.get(pid, 0)
                bhandles = base.get(pid, (name, 0))[1]
                score = 0
                if handles - bhandles > 20:
                    score += 2
                newfiles = []
                if pid in top:
                    cur = set()
                    for f in psutil.Process(pid).open_files():
                        low = f.path.lower()
                        if any(h in low for h in FILE_HINTS):
                            cur.add(f.path)
                    newfiles = list(cur - open_files.get(pid, set()))
                    open_files[pid] = cur
                    if newfiles:
                        score += 3
                if "dwmapi.dll" in mods or "windows.graphics.capture" in mods:
                    score += 1
                if score >= 3:
                    print(f"  [?] PID={pid:<6} {name:<26} 评分={score} "
                          f"模块={mods} 句柄+{handles-bhandles} 新文件={newfiles[:3]}")
            except Exception:
                pass
    print("[sniff] 采样结束。评分>=3 且持续写图片/日志的进程即高度可疑。")


def kill_tree(name):
    targets = []
    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            if name.lower() in (p.info["name"] or "").lower():
                targets.append(p)
        except Exception:
            pass
    if not targets:
        print(f"[kill] 未找到进程名含 {name!r} 的进程")
        return
    for p in targets:
        try:
            kids = p.children(recursive=True)
            for c in kids:
                try:
                    c.kill()
                except Exception:
                    pass
            p.kill()
            print(f"[kill] 已结束 PID={p.pid} {p.name()} 及其 {len(kids)} 个子进程")
        except Exception as e:
            print(f"[kill] 失败 PID={p.pid}: {e}")
    clean_persistence(name)


def clean_persistence(name):
    import winreg
    print("[clean] 清理 Run 键/服务/计划任务 ...")
    for key in RUN_KEYS:
        hive, sub = (winreg.HKEY_CURRENT_USER, key.split("\\", 1)[1]) if key.startswith("HKCU") \
            else (winreg.HKEY_LOCAL_MACHINE, key.split("\\", 1)[1])
        try:
            k = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | winreg.KEY_WRITE)
            i = 0
            while True:
                try:
                    n, v, _ = winreg.EnumValue(k, i)
                    if name.lower() in str(v).lower() or name.lower() in n.lower():
                        winreg.DeleteValue(k, n)
                        print(f"  [-] {key} -> {n}")
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(k)
        except Exception:
            pass
    # 服务
    try:
        import subprocess
        out = subprocess.run(["sc", "query", "state=", "all"], capture_output=True,
                             text=True, timeout=15).stdout
        for line in out.splitlines():
            # sc query 的行格式是 `SERVICE_NAME: AdobeUpdateService`（冒号后带空格），
            # 必须按 ':' 切分取右侧，否则会拿到字面量 "SERVICE_NAME:" 导致 sc stop 失败
            if not line.startswith("SERVICE_NAME"):
                continue
            svc = line.split(":", 1)[1].strip()
            if not svc or name.lower() not in svc.lower():
                continue
            subprocess.run(["sc", "stop", svc], capture_output=True)
            subprocess.run(["sc", "config", svc, "start=", "disabled"], capture_output=True)
            print(f"  [-] 服务已禁用: {svc}")
    except Exception:
        pass
    # 计划任务
    try:
        import subprocess
        out = subprocess.run(["schtasks", "/query", "/fo", "csv", "/v"],
                             capture_output=True, text=True, timeout=20).stdout
        for line in out.splitlines():
            if name.lower() in line.lower():
                parts = line.strip('"').split('","')
                if parts:
                    tname = parts[0].strip('"\\')
                    subprocess.run(["schtasks", "/delete", "/tn", tname, "/f"],
                                   capture_output=True)
                    print(f"  [-] 计划任务已删除: {tname}")
    except Exception:
        pass


def lock_log(path):
    if not os.path.exists(path):
        print(f"[lock] 文件不存在: {path}")
        return
    with open(path, "w", encoding="utf-8") as f:
        f.write("")
    print(f"[lock] 已清空: {path}")
    import subprocess
    cmd = ('icacls "' + path + '" /deny Everyone:(W,D,M) /inheritance:r')
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    print(f"[lock] ACL: {r.stdout.strip() or r.stderr.strip()}")


def main():
    ap = argparse.ArgumentParser(description="可疑采集进程嗅探与断根")
    sub = ap.add_subparsers(dest="cmd")
    p1 = sub.add_parser("snapshot"); p1.add_argument("path")
    p2 = sub.add_parser("diff"); p2.add_argument("a"); p2.add_argument("b")
    sub.add_parser("sniff")
    p3 = sub.add_parser("kill"); p3.add_argument("name")
    p4 = sub.add_parser("lock"); p4.add_argument("path")
    args = ap.parse_args()
    if args.cmd == "snapshot":
        snapshot(args.path)
    elif args.cmd == "diff":
        diff(args.a, args.b)
    elif args.cmd == "sniff":
        sniff()
    elif args.cmd == "kill":
        kill_tree(args.name)
    elif args.cmd == "lock":
        lock_log(args.path)
    else:
        ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
