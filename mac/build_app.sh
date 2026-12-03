#!/usr/bin/env bash
# Собирает LinkVPN.app — двойной клик как у обычной программы + минька в меню баре.
set -euo pipefail
MAC_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$MAC_DIR/.." && pwd)"
APP_DIR="${1:-$ROOT/LinkVPN.app}"
CONTENTS="$APP_DIR/Contents"
MACOS="$CONTENTS/MacOS"
RES="$CONTENTS/Resources"

rm -rf "$APP_DIR"
mkdir -p "$MACOS" "$RES"

# Иконка .icns из preview png
PNG="$ROOT/assets/icons/link_preview.png"
if [[ -f "$PNG" ]]; then
	if ! sips -s format icns "$PNG" --out "$RES/AppIcon.icns" >/dev/null 2>&1; then
		echo "предупреждение: icns не собрался, приложение без иконки"
	fi
fi
rm -rf "$MAC_DIR/_icon.iconset" "$MAC_DIR/AppIcon.icns" "$MAC_DIR/AppIcon2.icns" 2>/dev/null || true

cat > "$MACOS/LinkVPN" <<'EOF'
#!/bin/bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT_CAND=(
	"$HERE/../../.."
	"$HOME/link_vpn_ui"
)
ROOT=""
for c in "${ROOT_CAND[@]}"; do
	if [[ -f "$c/mac/menubar_launch.py" ]]; then
		ROOT="$(cd "$c" && pwd)"
		break
	fi
done
if [[ -z "$ROOT" ]]; then
	osascript -e 'display alert "LinkVPN" message "Не найден ~/link_vpn_ui (mac/menubar_launch.py)." as critical'
	exit 1
fi
export PATH="/Library/Frameworks/Python.framework/Versions/3.12/bin:/usr/local/bin:$PATH"
CERT="/Library/Frameworks/Python.framework/Versions/3.12/etc/openssl/cert.pem"
if [[ -f "$CERT" ]]; then
	export SSL_CERT_FILE="$CERT"
	export REQUESTS_CA_BUNDLE="$CERT"
fi
PY=/Library/Frameworks/Python.framework/Versions/3.12/bin/python3
if [[ ! -x "$PY" ]]; then
	PY="$(command -v python3)"
fi
cd "$ROOT"
# на Apple Silicon не даём .app уехать в Rosetta/x86_64
if [[ "$(uname -m)" == "arm64" ]] && [[ -x /usr/bin/arch ]]; then
	exec /usr/bin/arch -arm64 "$PY" "$ROOT/mac/menubar_launch.py"
fi
exec "$PY" "$ROOT/mac/menubar_launch.py"
EOF
chmod +x "$MACOS/LinkVPN"

ICON_KEY=""
if [[ -f "$RES/AppIcon.icns" ]]; then
	ICON_KEY=$'\t<key>CFBundleIconFile</key>\n\t<string>AppIcon</string>'
fi

cat > "$CONTENTS/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>ru</string>
	<key>CFBundleExecutable</key>
	<string>LinkVPN</string>
	<key>CFBundleIdentifier</key>
	<string>local.linkvpn.mac</string>
	<key>CFBundleName</key>
	<string>LinkVPN</string>
	<key>CFBundleDisplayName</key>
	<string>LinkVPN</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>1.0</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>LSMinimumSystemVersion</key>
	<string>12.0</string>
	<key>LSUIElement</key>
	<true/>
$ICON_KEY
	<key>NSHighResolutionCapable</key>
	<true/>
</dict>
</plist>
EOF

# Один экземпляр LinkVPN.app в «Программы» (/Applications, либо ~/Applications)
TARGET="/Applications/LinkVPN.app"
if [[ ! -w "/Applications" ]]; then
	mkdir -p "$HOME/Applications"
	TARGET="$HOME/Applications/LinkVPN.app"
fi
if [[ "$APP_DIR" != "$TARGET" ]]; then
	rm -rf "$TARGET" 2>/dev/null || true
	cp -R "$APP_DIR" "$TARGET"
	rm -rf "$APP_DIR" 2>/dev/null || true
	if [[ "$TARGET" == "/Applications/LinkVPN.app" ]]; then
		rm -rf "$HOME/Applications/LinkVPN.app" 2>/dev/null || true
	fi
fi
# Копия на Рабочий стол (если macOS разрешает запись)
if [[ -w "$HOME/Desktop" ]]; then
	rm -rf "$HOME/Desktop/LinkVPN.app" 2>/dev/null || true
	cp -R "$TARGET" "$HOME/Desktop/LinkVPN.app" 2>/dev/null || true
fi
xattr -cr "$TARGET" 2>/dev/null || true

echo "готово: $TARGET"
