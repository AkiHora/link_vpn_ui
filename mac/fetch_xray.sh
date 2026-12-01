#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
DEST="$ROOT/xray"
BIN="$DEST/xray"
if [[ -x "$BIN" ]]; then
	echo "xray уже есть: $BIN"
	exit 0
fi
mkdir -p "$DEST"
ARCH="$(uname -m)"
case "$ARCH" in
	arm64|aarch64) ASSET="Xray-macos-arm64-v8a.zip" ;;
	x86_64) ASSET="Xray-macos-64.zip" ;;
	*) echo "неизвестная архитектура: $ARCH"; exit 1 ;;
esac
TMP="$(mktemp -d)"
URL="https://github.com/XTLS/Xray-core/releases/latest/download/$ASSET"
echo "качаю $URL"
curl -fsSL "$URL" -o "$TMP/xray.zip"
unzip -qo "$TMP/xray.zip" -d "$TMP/out"
if [[ -f "$TMP/out/xray" ]]; then
	cp "$TMP/out/xray" "$BIN"
elif [[ -f "$TMP/out/Xray-macos-arm64-v8a/xray" ]]; then
	cp "$TMP/out/Xray-macos-arm64-v8a/xray" "$BIN"
elif [[ -f "$TMP/out/Xray-macos-64/xray" ]]; then
	cp "$TMP/out/Xray-macos-64/xray" "$BIN"
else
	FOUND="$(find "$TMP/out" -type f -name xray | head -n 1)"
	if [[ -z "$FOUND" ]]; then
		echo "в архиве нет xray"
		exit 1
	fi
	cp "$FOUND" "$BIN"
fi
chmod +x "$BIN"
# geo файлы, если лежат в архиве
for f in geoip.dat geosite.dat; do
	SRC="$(find "$TMP/out" -type f -name "$f" | head -n 1 || true)"
	if [[ -n "${SRC:-}" ]]; then
		cp "$SRC" "$DEST/$f"
	fi
done
rm -rf "$TMP"
echo "готово: $BIN"
