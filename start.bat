@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
if "%~1"=="" (
  python triagehound.py --help
) else (
  python triagehound.py %*
)
if errorlevel 1 pause
