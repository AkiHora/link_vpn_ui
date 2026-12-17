@echo off
echo Enabling OpenSSH Server...
winget install -e --id Microsoft.OpenSSH.Beta --accept-package-agreements --accept-source-agreements 2>nul
powershell -NoProfile -Command "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 -ErrorAction SilentlyContinue; Start-Service sshd; Set-Service -Name sshd -StartupType Automatic; New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force -ErrorAction SilentlyContinue; if (-not (Test-Path $env:USERPROFILE\.ssh)) { mkdir $env:USERPROFILE\.ssh | Out-Null }"
echo.
echo Done. If UAC asked - allow it.
echo Next: tell admin SSH is ready (need your Windows username).
pause
