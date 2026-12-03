#!/usr/bin/env bash
# Одноразовая настройка прав для LinkVPN на macOS (без пароля при следующих включениях).
set -euo pipefail
MAC_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$MAC_DIR/.." && pwd)"
USER_NAME="${1:-${SUDO_USER:-$(whoami)}}"
PY_BIN="${2:-/Library/Frameworks/Python.framework/Versions/3.12/bin/python3}"
if [[ ! -x "$PY_BIN" ]]; then
	PY_BIN="$(command -v python3)"
fi
HELPER="$MAC_DIR/vpn_mac_tun.py"
RULE_FILE="/etc/sudoers.d/linkvpn"
TMP_FILE="$(mktemp)"

cat > "$TMP_FILE" <<EOF
$USER_NAME ALL=(root) NOPASSWD: $PY_BIN $HELPER
$USER_NAME ALL=(root) NOPASSWD: $PY_BIN $HELPER *
EOF

visudo -cf "$TMP_FILE" >/dev/null
install -m 0440 -o root -g wheel "$TMP_FILE" "$RULE_FILE"
rm -f "$TMP_FILE"
echo "LINKVPN_HELPER_OK"
