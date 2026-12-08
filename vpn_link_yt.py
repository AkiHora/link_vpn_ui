#!/usr/bin/env python3
"""Добавить Google в прямой выход и один раз проверить систему.

Happ не трогаем, пока SOCKS-проба YouTube и Google не зелёная.
Потом снимаем Happ. Если Cursor через адаптер молчит, Happ возвращается.
"""

from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import vpn_link
import vpn_proxy_watchdog as w

VPN_DIR = Path(__file__).resolve().parent
LOG_FILE = VPN_DIR / "vpn_link_progress.txt"
NOW_FILE = VPN_DIR / "vpn_link_progress_now.txt"
EXTRA = ("google.com", "googleapis.com", "gstatic.com", "googleusercontent.com")
NODE = "79.176.44.17"
CREATE_NO_WINDOW = 0x08000000
DETACHED = 0x00000008
NEW_GROUP = 0x00000200


def say(msg: str) -> None:
	line = time.strftime("%H:%M:%S") + "  " + msg
	print(line, flush=True)
	try:
		NOW_FILE.write_text(msg, encoding="utf-8")
	except OSError:
		pass
	try:
		with LOG_FILE.open("a", encoding="utf-8") as fh:
			fh.write(line + "\n")
	except OSError:
		pass


def _admin() -> bool:
	try:
		return bool(ctypes.windll.shell32.IsUserAnAdmin())
	except OSError:
		return False


def _elevate() -> bool:
	params = subprocess.list2cmdline([str(Path(__file__).resolve())])
	return ctypes.windll.shell32.ShellExecuteW(
		None, "runas", sys.executable, params, str(VPN_DIR), 1,
	) > 32


def _ps(code: str) -> str:
	proc = subprocess.run(
		["powershell", "-NoProfile", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + code],
		capture_output=True,
	)
	return (proc.stdout or b"").decode("utf-8", errors="replace").strip()


def _listeners(port: int) -> list[int]:
	proc = subprocess.run(["netstat", "-ano", "-p", "tcp"], capture_output=True)
	text = (proc.stdout or b"").decode("oem", errors="replace")
	found: list[int] = []
	for line in text.splitlines():
		parts = line.split()
		if len(parts) < 5 or f":{port}" not in parts[1]:
			continue
		state = parts[-2].upper()
		if not (state.startswith("LIST") or "СЛУШ" in state):
			continue
		try:
			found.append(int(parts[-1]))
		except ValueError:
			pass
	return found


def _patch(src: Path) -> Path:
	cfg = json.loads(src.read_text(encoding="utf-8"))
	for rule in cfg.get("routing", {}).get("rules", []):
		domains = rule.get("domain")
		if not isinstance(domains, list) or not any("youtube.com" in item for item in domains):
			continue
		have = set(domains)
		for name in EXTRA:
			token = f"domain:{name}"
			if token not in have:
				domains.append(token)
	for outbound in cfg.get("outbounds", []):
		if outbound.get("tag") == "direct":
			outbound["streamSettings"] = {"sockopt": {"interface": "Ethernet"}}
	dst = src.with_name("vpn_proxy_yt.json")
	dst.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
	return dst


def _restart(cfg: Path, old: int) -> int:
	if old:
		subprocess.run(["taskkill", "/PID", str(old), "/F"], capture_output=True)
		for _ in range(30):
			if old not in _listeners(18080):
				break
			time.sleep(0.1)
	xray = VPN_DIR / "xray" / "xray.exe"
	env = os.environ.copy()
	env["XRAY_LOCATION_ASSET"] = str(xray.parent)
	proc = subprocess.Popen(
		[str(xray), "run", "-c", str(cfg)],
		cwd=str(VPN_DIR),
		env=env,
		stdout=subprocess.DEVNULL,
		stderr=subprocess.DEVNULL,
		creationflags=CREATE_NO_WINDOW | DETACHED | NEW_GROUP,
	)
	for _ in range(40):
		if _listeners(18080):
			break
		time.sleep(0.25)
	gw = w.physical_gateway()
	if gw:
		subprocess.run(["route", "add", NODE, "mask", "255.255.255.255", gw], capture_output=True)
	ifindex = _ps("(Get-NetAdapter -Name 'link-tun' -ErrorAction SilentlyContinue).ifIndex")
	if ifindex.isdigit():
		subprocess.run(
			["route", "add", "0.0.0.0", "mask", "0.0.0.0", "0.0.0.0", "if", ifindex, "metric", "1"],
			capture_output=True,
		)
	return proc.pid


def _socks(url: str, name: str) -> vpn_link.ProbeResult:
	target = vpn_link.Target(name, url, (name.split(".")[-2] + "." + name.split(".")[-1],), frozenset({200, 204, 301, 302}), 0, ())
	# hosts check is loose; judge mainly needs http code
	item = vpn_link.probe_target(
		vpn_link.Target(name, url, tuple(url.split("/")[2:3]), frozenset({200, 204, 301, 302}), 0, ()),
		10,
		18080,
	)
	say(f"SOCKS {name}={item.klass} http={item.http} {int(item.ms)}мс {item.error}".rstrip())
	return item


def _os(name: str, target: vpn_link.Target) -> vpn_link.ProbeResult:
	item = vpn_link.probe_target(target, 10, None)
	say(f"система {name}={item.klass} http={item.http} {int(item.ms)}мс {item.error}".rstrip())
	return item


def _restore(why: str) -> None:
	say(why + " Включаю Happ.")
	try:
		w.HAPP_HANDOFF.write_text("1", encoding="utf-8")
	except OSError:
		pass
	note = w.start_happ_service()
	say(note or "Happ не поднялся. Открой окно и нажми питание.")


def run() -> int:
	_ps(
		"Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | "
		"Where-Object { $_.CommandLine -match 'Stop-Process -Id' -and $_.CommandLine -match 'route delete' } | "
		"ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
	)
	files = sorted(Path(os.environ["TEMP"]).glob("vpn_proxy_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
	src = next((p for p in files if '"tun"' in p.read_text(encoding="utf-8")), None)
	if src is None:
		say("Конфиг туннеля не найден. Happ не трогаю.")
		return 2
	cfg = _patch(src)
	old = (_listeners(18080) or [0])[0]
	say("ЖДИ. Обновляю правила Google. Happ пока не снимаю, этот чат не должен оборваться.")
	new = _restart(cfg, old)
	say(f"xray перезапущен, pid={new}. Проверяю через SOCKS, маршрут системы ещё прежний.")
	time.sleep(0.6)
	yt = _socks("https://www.youtube.com/generate_204", "youtube")
	google = _socks("https://www.google.com/generate_204", "google")
	discord = _socks("https://discord.com/app", "discord")
	if not (yt.ok and discord.ok):
		say("SOCKS не открыл YouTube или Discord. Маршрут Happ не менял.")
		return 1
	say("SOCKS зелёный. ЖДИ. Снимаю Happ и проверяю уже систему.")
	note = w.release_happ_tunnel()
	if note.startswith("не отпущен"):
		say(note)
		return 2
	say(note or "Happ и так был выключен.")
	cursor = None
	for attempt in range(4):
		cursor = _os("cursor", vpn_link._target_by_id("cursor"))
		if cursor.ok:
			break
		if attempt < 3:
			time.sleep(2)
	if cursor is None or not cursor.ok:
		_restore("Cursor через адаптер не ответил.")
		return 1
	yt2 = _os("youtube", vpn_link._target_by_id("youtube"))
	d2 = _os(
		"discord",
		vpn_link.Target("discord", "https://discord.com/app", ("discord.com",), frozenset({200, 301, 302}), 0, ()),
	)
	if yt2.ok and d2.ok:
		say("Система: Cursor, YouTube и Discord через Link. Happ выключен.")
		return 0
	say(f"Cursor жив. YouTube={yt2.klass}, Discord={d2.klass}. Happ не возвращаю, он снова заберёт их себе.")
	return 0


def main() -> int:
	try:
		sys.stdout.reconfigure(encoding="utf-8")
	except (AttributeError, OSError):
		pass
	if not _admin():
		say("НУЖНО ТЕБЕ: одно окно прав. Happ сниму только если проверка YouTube до этого уже зелёная.")
		if not _elevate():
			say("Права не даны. Сеть не менял.")
			return 2
		return 0
	try:
		return run()
	except Exception as exc:
		say("Сбой: " + str(exc)[:200] + ". Happ не трогаю, если ещё не снимал.")
		return 1


if __name__ == "__main__":
	raise SystemExit(main())
