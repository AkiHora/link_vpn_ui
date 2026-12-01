@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PYTHONIOENCODING=utf-8
echo === research link, 180s ===
echo Happ must be OFF. System proxy is not touched.
echo Report: vpn_link_report.txt
echo.
python vpn_proxy_watchdog.py --budget 180
echo.
pause
