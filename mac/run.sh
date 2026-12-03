#!/usr/bin/env bash
set -euo pipefail
MAC_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$MAC_DIR/.." && pwd)"
cd "$ROOT"

# Предпочитаем python.org 3.12 (системный /usr/bin/python3 часто без SSL-сертификатов)
if [[ -x /Library/Frameworks/Python.framework/Versions/3.12/bin/python3 ]]; then
	export PATH="/Library/Frameworks/Python.framework/Versions/3.12/bin:$PATH"
fi
CERT="/Library/Frameworks/Python.framework/Versions/3.12/etc/openssl/cert.pem"
if [[ -f "$CERT" ]]; then
	export SSL_CERT_FILE="$CERT"
	export REQUESTS_CA_BUNDLE="$CERT"
fi

if ! command -v python3 >/dev/null 2>&1; then
	echo "нужен python3"
	exit 1
fi
python3 - <<'PY'
import sys
if sys.version_info < (3, 10):
	raise SystemExit("нужен Python 3.10+")
print("python", ".".join(map(str, sys.version_info[:3])))
PY

python3 -m pip install --user -q nicegui pillow pywebview
"$MAC_DIR/fetch_xray.sh"

export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
# Обычный запуск: минька в меню баре + окно
exec python3 "$MAC_DIR/menubar_launch.py"
