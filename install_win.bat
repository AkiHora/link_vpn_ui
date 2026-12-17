@echo off
setlocal EnableExtensions
cd /d "%~dp0"

echo === LinkVPN install ===
where python >nul 2>&1
if errorlevel 1 (
  echo Python not found. Trying winget...
  winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
  where python >nul 2>&1
  if errorlevel 1 (
    echo ERROR: install Python manually, then re-run this bat.
    pause
    exit /b 1
  )
)

echo pip: nicegui pillow pywebview
python -m pip install --upgrade pip
python -m pip install nicegui pillow pywebview
if errorlevel 1 (
  echo ERROR: pip failed
  pause
  exit /b 1
)

if not exist "xray\xray.exe" (
  echo WARNING: xray\xray.exe missing — put xray next to this bat.
)

echo Starting panel...
start "" pythonw vpn_panel.py
echo Done. Insert subscription in the window if asked, then turn Link on.
exit /b 0
