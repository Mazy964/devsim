@echo off
rem ---------------------------------------------------------------
rem  CM941Sim release build: clean -> PyInstaller -> rename exe by
rem  embedded version (e.g. CM941Sim_v1.7.9.exe)
rem
rem  Usage: double-click, or run "build_release.bat --no-clean"
rem  (ASCII-only messages on purpose: cmd.exe garbles UTF-8 Chinese
rem   inside .bat files on a GBK console.)
rem
rem  The script lives in <src-root>\scripts; cd to the source root so the
rem  intermediate build/ lands there. The exe itself is always written to
rem  <deliver-root>\Release (build_release.py passes --distpath).
rem ---------------------------------------------------------------
setlocal
cd /d "%~dp0.."

where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] python not found in PATH. Install Python 3.8+ first.
  pause
  exit /b 1
)

python scripts\build_release.py %*
set RC=%ERRORLEVEL%
echo.
if "%RC%"=="0" (echo [OK] build finished) else (echo [FAILED] exit code %RC%)
pause
exit /b %RC%
