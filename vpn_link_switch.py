#!/usr/bin/env python3
"""Отдать маршрут Link вместо Happ. xray не перезапускать.

YouTube и Discord уже открываются через его прямой выход на Ethernet.
Если Cursor через адаптер не ответит после нескольких проб, Happ включается обратно.
"""

from __future__ import annotations

import ctypes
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
NODE = "79.176.44.17"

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
	rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, str(VPN_DIR), 1)
	return rc > 32


def _ps(code: str) -> str:
	proc = subprocess.run(
		["powershell", "-NoProfile", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + code],
		capture_output=True,
	)
	return (proc.stdout or b"").decode("utf-8", errors="replace").strip()


def _stop_watchers() -> None:
	text = _ps(
		"Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | "
		"Where-Object { $_.CommandLine -match 'Stop-Process -Id' -and $_.CommandLine -match 'route delete' } | "
		"ForEach-Object { Stop-Process -Id $_.ProcessId -Force; $_.ProcessId }"
	)
	if text:
		say("снял сторож, который убивал бы xray при закрытии окна: " + text.replace("\n", " "))


def _ensure_routes() -> int:
	gw = w.physical_gateway()
	if gw:
		subprocess.run(["route", "add", NODE, "mask", "255.255.255.255", gw], capture_output=True)
	ifindex = _ps("(Get-NetAdapter -Name 'link-tun' -ErrorAction SilentlyContinue).ifIndex")
	if not ifindex.isdigit():
		return 0
	subprocess.run(
		["route", "add", "0.0.0.0", "mask", "0.0.0.0", "0.0.0.0", "if", ifindex, "metric", "1"],
		capture_output=True,
	)
	return int(ifindex)


def _via() -> str:
	return _ps(
		"(Find-NetRoute -RemoteIPAddress 142.251.150.4 | "
		"Where-Object { $_.InterfaceAlias } | Select-Object -First 1 -ExpandProperty InterfaceAlias)"
	)


def _probe(name: str, target: vpn_link.Target) -> vpn_link.ProbeResult:
	item = vpn_link.probe_target(target, 12, None)
	say(f"{name}={item.klass} http={item.http} {int(item.ms)}мс {item.error}".rstrip())
	return item


def _restore(why: str) -> None:
	say(why + " Включаю Happ.")
	try:
		w.HAPP_HANDOFF.write_text("1", encoding="utf-8")
	except OSError:
		pass
	note = w.start_happ_service()
	say(note or "Happ не поднялся. Открой его окно и нажми питание.")


def run() -> int:
	say("ЖДИ. YouTube через Link уже отвечал. Снимаю маршрут Happ. xray не перезапускаю.")
	_stop_watchers()
	if not _ps("(Get-NetAdapter -Name 'link-tun' -ErrorAction SilentlyContinue).Status"):
		say("link-tun нет. Happ не трогаю.")
		return 2
	note = w.release_happ_tunnel()
	if note.startswith("не отпущен"):
		say(note + " Маршрут не переключал.")
		return 2
	say(note or "Happ и так был выключен.")
	ifindex = _ensure_routes()
	via = _via()
	say(f"YouTube сейчас пойдёт через: {via or 'неизвестно'} (link-tun if={ifindex})")
	if via and via != "link-tun":
		_restore(f"Маршрут ушёл в {via}, не в Link.")
		return 1
	cursor = None
	for attempt in range(4):
		cursor = _probe("cursor", vpn_link._target_by_id("cursor"))
		if cursor.ok:
			break
		if cursor.klass in ("dns", "refused", "timeout") and attempt < 3:
			say("ЖДИ. Это ещё прогрев после снятия Happ, не откат.")
			time.sleep(2)
			continue
		break
	if cursor is None or not cursor.ok:
		_restore("Cursor через Link не ответил.")
		return 1
	yt = _probe("youtube", vpn_link._target_by_id("youtube"))
	discord = _probe(
		"discord",
		vpn_link.Target("discord", "https://discord.com/app", ("discord.com",), frozenset({200, 301, 302}), 0, ()),
	)
	cdn = _probe("youtube_cdn", vpn_link.DIAGNOSTIC[0])
	if yt.ok and discord.ok:
		say("Готово. Cursor, YouTube и Discord идут через Link. Happ выключен. Чат может моргнуть и вернуться.")
		return 0
	say(
		"Cursor через Link жив. Happ не возвращаю, иначе снова заберёт YouTube. "
		f"YouTube={yt.klass}, Discord={discord.klass}, CDN={cdn.klass}."
	)
	return 0


def main() -> int:
	try:
		sys.stdout.reconfigure(encoding="utf-8")
	except (AttributeError, OSError):
		pass
	if not _admin():
		say("НУЖНО ТЕБЕ: одно окно прав. После него Happ снимется сам, второе окно не подтверждай.")
		if not _elevate():
			say("Права не даны. Сеть не менял.")
			return 2
		return 0
	try:
		return run()
	except Exception as exc:
		_restore("Сбой переключения: " + str(exc)[:200])
		return 1


if __name__ == "__main__":
	raise SystemExit(main())
