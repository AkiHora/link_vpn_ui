@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PYTHONIOENCODING=utf-8
echo === VPN proxy ===
echo 1) Выключи Happ на этом ПК
echo 2) Подписки: vpn_secrets.local.txt
echo Системный прокси включится только если gpt, youtube и cursor одновременно живы.
echo SOCKS 127.0.0.1:18080  HTTP 127.0.0.1:18081
echo.
python vpn_proxy_watchdog.py --set-proxy
echo.
pause
