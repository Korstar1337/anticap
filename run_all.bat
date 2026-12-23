@echo off
chcp 65001 >nul
title 通用反采集套件 - 一键启动
cd /d "%~dp0"

echo ============================================
echo   通用反采集套件  (截图 / 窗口状态 / 切换记录)
echo ============================================
echo.
echo  [0] 一键总控 run <软件路径>  master.py run
echo  [1] 保护我的AI+浏览器(推荐)  protect_mine.py
echo  [2] 虚拟屏(独立桌面隔离)     vscreen_host.py
echo  [3] 保护全部窗口shield.py    shield.py
echo  [4] 窗口切换记录反制 fog.py
echo  [5] 屏蔽检测+绕系统日志      evasion.py check
echo  [6] 可疑进程嗅探    sentinel.py sniff
echo  [7] 反制效果自检    check.py
echo  [8] 护盾状态查看    protect_mine.py --status
echo  [9] 效果演示        demo.py
echo  [a] 护盾穿透检测    harden.py probe
echo  [b] 可疑进程扫描    harden.py scan
echo  [c] 混淆样本分析    harden.py obf
echo  [d] 循环守护        watch.py
echo  [e] 一键取消全部    undo.py
echo  [f] 环境自检        preflight.py
echo  [g] 驱动抓屏检测    drvscan.py
echo  [h] 剪贴板防护      clipguard.py watch
echo  [i] 全局热键        hotkey.py
echo  [j] 状态面板        status.py
echo  [k] 远程patch采集API patch_api.py
echo  [l] 守护自愈        watch.py
echo  [m] 切屏日志反制    switch_guard.py
echo  [n] 自适应主窗口    winpick.py
echo  [o] 白名单排除模式  tia_only.py --status
echo  [t] 一键回归自检    test_all.py
echo  [q] 退出
echo.
set /p choice=请选择 [0-9/a-o/t/q]:

if "%choice%"=="0" (
  set /p target=请输入软件路径: 
  python master.py run "%target%"
  pause
  goto :eof
)
if "%choice%"=="1" (
  start "我的护盾" cmd /k "python protect_mine.py"
  goto :eof
)
if "%choice%"=="2" (
  start "虚拟屏" cmd /k "python vscreen_host.py"
  goto :eof
)
if "%choice%"=="3" (
  start "全窗护盾" cmd /k "python shield.py"
  goto :eof
)
if "%choice%"=="4" (
  start "切换反制" cmd /k "python fog.py"
  goto :eof
)
if "%choice%"=="5" (
  python evasion.py check
  pause
  goto :eof
)
if "%choice%"=="6" (
  python sentinel.py sniff
  pause
  goto :eof
)
if "%choice%"=="7" (
  python check.py
  pause
  goto :eof
)
if "%choice%"=="8" (
  python protect_mine.py --status
  pause
  goto :eof
)
if "%choice%"=="9" (
  python demo.py
  pause
  goto :eof
)
if /i "%choice%"=="a" (
  python harden.py probe
  pause
  goto :eof
)
if /i "%choice%"=="b" (
  python harden.py scan
  pause
  goto :eof
)
if /i "%choice%"=="c" (
  set /p target=请输入样本路径: 
  python harden.py obf "%target%"
  pause
  goto :eof
)
if /i "%choice%"=="d" (
  start "守护" cmd /k "python watch.py"
  goto :eof
)
if /i "%choice%"=="e" (
  python undo.py
  pause
  goto :eof
)
if /i "%choice%"=="f" (
  python preflight.py
  pause
  goto :eof
)
if /i "%choice%"=="g" (
  python drvscan.py
  pause
  goto :eof
)
if /i "%choice%"=="h" (
  start "剪贴板" cmd /k "python clipguard.py watch"
  goto :eof
)
if /i "%choice%"=="i" (
  start "热键" cmd /k "python hotkey.py"
  goto :eof
)
if /i "%choice%"=="j" (
  python status.py
  pause
  goto :eof
)
if /i "%choice%"=="k" (
  set /p target=请输入采集软件 PID: 
  python patch_api.py --pid %target% --preset capture
  pause
  goto :eof
)
if /i "%choice%"=="l" (
  start "守护" cmd /k "python watch.py"
  goto :eof
)
if /i "%choice%"=="m" (
  python switch_guard.py status
  pause
  goto :eof
)
if /i "%choice%"=="n" (
  python winpick.py
  pause
  goto :eof
)
if /i "%choice%"=="o" (
  python tia_only.py --status
  pause
  goto :eof
)
if /i "%choice%"=="t" (
  python -u test_all.py
  pause
  goto :eof
)
if /i "%choice%"=="q" exit
goto :eof
