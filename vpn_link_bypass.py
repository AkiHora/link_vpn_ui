#!/usr/bin/env python3
"""Добить видео YouTube и Discord: их адреса мимо туннеля, на роутер.

Чат и Happ не трогает.
"""

from __future__ import annotations

import ctypes
import subprocess
import sys
import time
from pathlib import Path

import vpn_link
import vpn_proxy_watchdog as w

VPN_DIR = Path(__file__).resolve().parent
LOG_FILE = VPN_DIR / "vpn_link_progress.txt"
NOW_FILE = VPN_DIR / "vpn_link_progress_now.txt"
NETS = (
	("77.37.252.0", "255.255.255.0"),
	("173.194.0.0", "255.255.0.0"),
	("162.159.128.0", "255.255.128.0"),
)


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


def run() -> int:
	gw = w.physical_gateway()
	if not gw:
		say("Шлюз провода не найден. Маршруты не трогал.")
		return 1
	for net, mask in NETS:
		proc = subprocess.run(["route", "add", net, "mask", mask, gw], capture_output=True)
		text = ((proc.stdout or b"") + (proc.stderr or b"")).decode("oem", errors="replace").strip()
		say(net + " -> роутер: " + (text or "ок"))
	for name, target in (
		("youtube", vpn_link._target_by_id("youtube")),
		("discord", vpn_link.Target("discord", "https://discord.com/app", ("discord.com",), frozenset({200, 301, 302}), 0, ())),
		("cursor", vpn_link._target_by_id("cursor")),
	):
		item = vpn_link.probe_target(target, 12, None)
		say(f"{name}={item.klass} http={item.http} {int(item.ms)}мс {item.error}".rstrip())
	return 0


def main() -> int:
	try:
		sys.stdout.reconfigure(encoding="utf-8")
	except (AttributeError, OSError):
		pass
	if not _admin():
		if not _elevate():
			say("Права не даны. Ничего не менял.")
			return 2
		return 0
	return run()


if __name__ == "__main__":
	raise SystemExit(main())
