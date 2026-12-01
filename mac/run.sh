#!/usr/bin/env bash
set -euo pipefail
MAC_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$MAC_DIR/.." && pwd)"
cd "$ROOT"

if ! command -v python3 >/dev/null 2>&1; then
	echo "нужен python3"
	exit 1
fi
PY_VER="$(python3 -c 'import sys; print("%d.%d"%sys.version_info[:2])')"
python3 - <<'PY'
import sys
if sys.version_info < (3, 10):
	raise SystemExit("нужен Python 3.10+")
print("python", ".".join(map(str, sys.version_info[:3])))
PY

python3 -m pip install --user -q nicegui pillow
"$MAC_DIR/fetch_xray.sh"

export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
exec python3 "$MAC_DIR/vpn_panel_mac.py"
