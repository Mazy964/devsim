@echo off
rem ---------------------------------------------------------------
rem  Rename PyInstaller exe(s) by their embedded version string.
rem  Usage:
rem    double-click            -> dry-run preview (no file changed)
rem    rename_exe_version.bat apply   -> actually rename
rem  (Messages are ASCII on purpose: cmd.exe would garble UTF-8 Chinese
rem   in a .bat file. See 使用说明.md chapter 14.2 for details.)
rem
rem  Default target is the release output dir: <deliver-root>\Release
rem  (onefile) or <deliver-root>\Release\CM941Sim (onedir). From this .bat
rem  (<deliver-root>\source\scripts\tools) that is three levels up.
rem ---------------------------------------------------------------
setlocal
set "SCRIPT=%~dp0exe_version_rename.py"
set "TARGET=%~dp0..\..\..\Release"
if exist "%TARGET%\CM941Sim\*.exe" set "TARGET=%TARGET%\CM941Sim"

where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] python not found in PATH. Install Python 3.8+ first.
  pause
  exit /b 1
)

if /i "%~1"=="apply" (
  echo [MODE] apply - renaming files
  python "%SCRIPT%" --dir "%TARGET%" --apply
) else (
  echo [MODE] dry-run - preview only, add "apply" argument to rename
  python "%SCRIPT%" --dir "%TARGET%"
)

echo.
pause
endlocal
