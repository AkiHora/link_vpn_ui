@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PYTHONIOENCODING=utf-8
python vpn_proxy_watchdog.py --stop-proxy
if exist vpn_proxy_watchdog.pid (
  for /f %%p in (vpn_proxy_watchdog.pid) do taskkill /PID %%p /F >nul 2>&1
  del /f /q vpn_proxy_watchdog.pid >nul 2>&1
)
echo Done.
pause
