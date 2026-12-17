@echo off
:: One elevated run on Tavain (or any remote PC). After this, SSH stays up across reboots.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0ensure_remote_ssh.ps1"
echo.
echo Log: %TEMP%\ensure_remote_ssh.log
pause
