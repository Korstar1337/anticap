#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""util_proc.py —— 进程识别公共模块（防止误杀 DSH / 其他进程）"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))

HELPER_SCRIPTS = (
    "protect_mine.py", "vscreen_host.py", "shield.py", "fog.py",
    "sentinel.py", "master.py", "watch.py", "harden.py", "evasion.py",
    "demo.py", "undo.py", "check.py", "tia_only.py", "switch_guard.py",
    "virtual_screen.py", "hotkey.py", "clipguard.py", "test_all.py",
)


def _norm(p):
    try:
        return os.path.normcase(os.path.abspath(p))
    except Exception:
        return os.path.normcase(p)


def is_python_proc(proc):
    """只有 python.exe / pythonw.exe 才可能是我们的脚本进程"""
    try:
        name = (proc.info.get("name") or "").lower()
        if name in ("python.exe", "pythonw.exe"):
            return True
        exe = (proc.info.get("exe") or "").lower()
        return exe.endswith("python.exe") or exe.endswith("pythonw.exe")
    except Exception:
        return False


def helper_script_of(proc):
    """若该进程是我们套件里的脚本，返回脚本名；否则返回 None。

    严格规则：必须是 python 解释器，且某个 argv 元素（绝对路径或文件名）
    精确等于套件脚本名 —— 不能是长命令行里的子串（DSH 的 subprocess runner
    会把整段 powershell 命令当作参数，子串匹配会误杀它）。
    """
    if not is_python_proc(proc):
        return None
    try:
        args = proc.info.get("cmdline") or []
    except Exception:
        return None
    for a in args[1:]:
        if not a or a.startswith("-"):
            continue
        base = os.path.basename(a).lower()
        if base in HELPER_SCRIPTS:
            return base
    return None


def list_helpers(include_self=False):
    """列出当前所有套件脚本进程 [(pid, script)]

    默认排除当前进程自身（undo.py / master.py stop 也在名单里，
    不排除就会自杀 —— 实测 exit code 15）。
    """
    import psutil
    me = os.getpid()
    out = []
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        s = helper_script_of(p)
        if s:
            if not include_self and p.info["pid"] == me:
                continue
            out.append((p.info["pid"], s))
    return out


def kill_helpers(allow=()):
    """只杀我们自己的 python 脚本进程，绝不碰 DSH / powershell，也绝不杀自己。

    allow: 允许存活的脚本名集合（如 undo.py 调用时允许其他 undo.py 实例，
           避免多个 undo 并发时互相杀掉导致 exit code 15）。
    """
    import psutil
    killed = []
    my_pid = os.getpid()
    # 我的父进程（例如 master.py 调 undo.py）也不杀，避免把调用方干掉
    try:
        parent = psutil.Process(my_pid).ppid()
    except Exception:
        parent = -1
    allow = set(allow)
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            pid = p.info["pid"]
            if pid in (my_pid, parent):
                continue
            s = helper_script_of(p)
            if s and s not in allow:
                p.kill()
                killed.append((pid, p.info["name"]))
        except Exception:
            pass
    return killed
