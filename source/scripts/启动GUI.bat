@echo off
chcp 65001 >nul
echo ========================================
echo    CM941Sim GUI 启动脚本
echo ========================================
echo.

REM 本脚本在 ROOT\scripts 下；切到项目根，让日志写在根目录
cd /d "%~dp0.."

REM 检查Python是否安装
python --version >nul 2>&1
if errorlevel 1 (
    echo [错误] 未检测到Python，请先安装Python 3.7或更高版本
    pause
    exit /b 1
)

echo [信息] 检测到Python环境

REM 检查依赖包
echo [信息] 检查依赖包...
pip show scapy >nul 2>&1
if errorlevel 1 (
    echo [信息] 正在安装依赖包...
    pip install -r requirements.txt
    if errorlevel 1 (
        echo [错误] 依赖包安装失败
        pause
        exit /b 1
    )
)

echo [信息] 启动CM941Sim GUI...
echo.

REM 启动GUI（应用源码在 src\ 下）
python scripts\run_gui.py

if errorlevel 1 (
    echo.
    echo [错误] 程序运行出错
    pause
)
