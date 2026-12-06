@echo off
chcp 65001 >nul
setlocal
set "PATH=D:\clash;%PATH%"
cd /d "%~dp0"
title Clash IP Checker
if not exist ".runtime\Scripts\python.exe" (
    echo 缺少运行环境，请先运行 setup.py 安装依赖。
    pause
    exit /b 1
)
".runtime\Scripts\python.exe" -u -B -X utf8 "%~dp0launch.py"
set "tool_exit=%errorlevel%"
if not "%tool_exit%"=="0" (
    echo.
    echo 工具未正常启动，请查看上方错误信息。
    pause
)
exit /b %tool_exit%

