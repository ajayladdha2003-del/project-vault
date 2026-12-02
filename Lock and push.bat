@echo off
cd /d "%~dp0"
py -3.11 lock_and_push.py %*
echo.
pause
