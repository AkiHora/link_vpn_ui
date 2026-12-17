#!/usr/bin/env python3
"""Battle.net и HotS мимо туннеля.

Папка версии не используется. Игра ловится по имени процесса
HeroesOfTheStorm* и по пути, где есть «Heroes of the Storm», плюс
адреса самой Blizzard (AS57976) и имена Battle.net.
Чат, Happ и маршрут по умолчанию не трогает.
"""

from __future__ import annotations

import ctypes
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import vpn_proxy_watchdog as w

VPN_DIR = Path(__file__).resolve().parent
LOG_FILE = VPN_DIR / "vpn_link_progress.txt"
NOW_FILE = VPN_DIR / "vpn_link_progress_now.txt"
PID_FILE = VPN_DIR / "vpn_link_games.pid"

# IRR AS-BLIZZARD на 2026-11-27. Это сеть Blizzard, не общие CDN.
BLIZZARD_NETS = (
	"4.14.106.208/28",
	"5.42.160.0/19",
	"24.105.0.0/18",
	"37.244.0.0/18",
	"59.153.40.0/22",
	"64.111.160.0/20",
	"64.224.0.0/21",
	"64.224.24.0/21",
	"64.227.216.0/21",
	"64.227.228.0/22",
	"64.227.232.0/21",
	"66.40.176.0/20",
	"103.4.114.0/23",
	"103.198.32.0/23",
	"110.45.208.0/24",
	"137.221.64.0/18",
	"150.116.9.0/24",
	"158.115.192.0/19",
	"185.22.80.0/22",
	"185.34.104.0/22",
	"185.60.112.0/22",
	"198.74.32.0/21",
	"198.74.40.0/23",
	"202.9.66.0/23",
	"209.249.12.0/24",
	"54.207.104.145/32",
)

NAMES = (
	"battle.net",
	"www.battle.net",
	"account.battle.net",
	"eu.battle.net",
	"us.battle.net",
	"kr.battle.net",
	"eu.actual.battle.net",
	"us.actual.battle.net",
	"kr.actual.battle.net",
	"eu.version.battle.net",
	"us.version.battle.net",
	"eu.patch.battle.net",
	"us.patch.battle.net",
	"oauth.battle.net",
	"dist.blizzard.com",
	"level3.blizzard.com",
	"blzddist1-a.akamaihd.net",
	"bnetproduct-a.akamaihd.net",
)

_PS_IPS = r"""
$want = @{}
Get-CimInstance Win32_Process | ForEach-Object {
  $n = $_.Name.ToLowerInvariant()
  $p = ([string]$_.ExecutablePath).ToLowerInvariant()
  $hit = $n.StartsWith('heroesofthestorm') -or $n.StartsWith('battle.net') -or $n.StartsWith('blizzard') -or $p.Contains('heroes of the storm') -or (($n -eq 'agent.exe') -and ($p.Contains('battle.net') -or $p.Contains('blizzard') -or $p.Contains('heroes of the storm')))
  if ($hit) { $want[[int]$_.ProcessId] = $true }
}
if ($want.Count -eq 0) { return }
Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $want.ContainsKey([int]$_.OwningProcess) } | ForEach-Object { $_.RemoteAddress }
"""


def say(msg: str) -> None:
	line = time.strftime("%H:%M:%S") + "  " + msg
	print(line, flush=True)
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
		None, "runas", sys.executable, params, str(VPN_DIR), 0,
	) > 32


def _pack(ip: str) -> int:
	value = 0
	for part in ip.split("."):
		value = (value << 8) | int(part)
	return value


def _in_net(ip: str, net: str, prefix: int) -> bool:
	mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF if prefix else 0
	return (_pack(ip) & mask) == (_pack(net) & mask)


def _public(ip: str) -> bool:
	try:
		parts = [int(x) for x in ip.split(".")]
	except ValueError:
		return False
	if len(parts) != 4 or any(part < 0 or part > 255 for part in parts):
		return False
	first, second = parts[0], parts[1]
	if first in (0, 10, 127) or first >= 224:
		return False
	if first == 169 and second == 254:
		return False
	if first == 192 and second == 168:
		return False
	if first == 172 and 16 <= second <= 31:
		return False
	return True


def _mask(prefix: int) -> str:
	bits = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
	return ".".join(str((bits >> shift) & 255) for shift in (24, 16, 8, 0))


def _gateway() -> str:
	proc = subprocess.run(
		[
			"powershell", "-NoProfile", "-Command",
			"$up = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty ifIndex); "
			"$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | "
			"Where-Object { $up -contains $_.InterfaceIndex -and $_.InterfaceAlias -notmatch 'happ|link-tun|Loopback|vEthernet|WSL|Radmin|Tailscale' } | "
			"Sort-Object RouteMetric, InterfaceIndex | Select-Object -First 1; "
			"if ($r) { $r.NextHop }",
		],
		capture_output=True,
		creationflags=subprocess.CREATE_NO_WINDOW,
	)
	text = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
	if text.count(".") == 3 and text != "0.0.0.0":
		return text
	return ""


def _add(dest: str, mask: str, hop: str) -> bool:
	proc = subprocess.run(
		["route", "add", dest, "mask", mask, hop],
		capture_output=True,
		creationflags=subprocess.CREATE_NO_WINDOW,
	)
	text = ((proc.stdout or b"") + (proc.stderr or b"")).decode("oem", errors="replace").lower()
	return proc.returncode == 0 or "already exists" in text or "уже существует" in text or "объект" in text


def _resolve(name: str) -> set[str]:
	found: set[str] = set()
	try:
		infos = socket.getaddrinfo(name, None, socket.AF_INET)
	except socket.gaierror:
		return found
	for info in infos:
		ip = info[4][0]
		if _public(ip):
			found.add(ip)
	return found


def _protected_ips() -> set[str]:
	found: set[str] = set()
	for name in ("agentn.api5.cursor.sh", "chatgpt.com", "api.openai.com"):
		found |= _resolve(name)
	return found


def _route_iface(ip: str) -> str:
	proc = subprocess.run(
		[
			"powershell", "-NoProfile", "-Command",
			f"(Find-NetRoute -RemoteIPAddress '{ip}' | Select-Object -First 1).InterfaceAlias",
		],
		capture_output=True,
		creationflags=subprocess.CREATE_NO_WINDOW,
	)
	return (proc.stdout or b"").decode("utf-8", errors="replace").strip()


def _process_ips() -> set[str]:
	proc = subprocess.run(
		["powershell", "-NoProfile", "-Command", _PS_IPS],
		capture_output=True,
		creationflags=subprocess.CREATE_NO_WINDOW,
	)
	found: set[str] = set()
	for line in (proc.stdout or b"").decode("utf-8", errors="replace").splitlines():
		ip = line.strip()
		if _public(ip):
			found.add(ip)
	return found


def _pid_alive(pid: int) -> bool:
	if pid <= 0:
		return False
	proc = subprocess.run(
		["tasklist", "/FI", f"PID eq {pid}", "/NH"],
		capture_output=True,
		text=True,
		creationflags=subprocess.CREATE_NO_WINDOW,
	)
	return str(pid) in (proc.stdout or "")


def _take_pid() -> bool:
	try:
		pid = int(PID_FILE.read_text(encoding="utf-8").strip())
	except (OSError, ValueError):
		pid = 0
	if pid and pid != os.getpid() and _pid_alive(pid):
		say("Обход Battle.net и HotS уже работает.")
		return False
	PID_FILE.write_text(str(os.getpid()), encoding="utf-8")
	return True


def _drop_pid() -> None:
	try:
		if PID_FILE.is_file() and PID_FILE.read_text(encoding="utf-8").strip() == str(os.getpid()):
			PID_FILE.unlink()
	except OSError:
		pass


def run() -> int:
	if not _take_pid():
		return 0
	try:
		return _run()
	finally:
		_drop_pid()


def _run() -> int:
	hop = _gateway()
	if not hop:
		say("Шлюз мимо туннеля не найден. Battle.net не переключал.")
		return 1
	protected = _protected_ips()
	added = 0
	for cidr in BLIZZARD_NETS:
		net, prefix_s = cidr.split("/")
		prefix = int(prefix_s)
		if any(_in_net(ip, net, prefix) for ip in protected):
			say(f"пропускаю {cidr}: туда же смотрит чат")
			continue
		if _add(net, _mask(prefix), hop):
			added += 1
	names = 0
	seen: set[str] = set()
	for name in NAMES:
		for ip in _resolve(name):
			if ip in seen or ip in protected:
				continue
			seen.add(ip)
			if _add(ip, "255.255.255.255", hop):
				names += 1
	hots = _route_iface("185.60.112.157")
	login = ""
	for ip in _resolve("eu.actual.battle.net"):
		login = ip + " " + _route_iface(ip)
		break
	cursor_ip = next(iter(_resolve("agentn.api5.cursor.sh")), "")
	cursor_if = _route_iface(cursor_ip) if cursor_ip else ""
	say(
		f"Battle.net и HotS мимо туннеля: сетей {added}, имён {names}. "
		f"EU-сервер -> {hots or 'не видно'}. вход -> {login or 'нет'}. "
		f"чат -> {cursor_if or 'не видно'}."
	)
	try:
		NOW_FILE.write_text("Battle.net и HotS идут мимо туннеля.", encoding="utf-8")
	except OSError:
		pass
	last_dns = time.time()
	while True:
		time.sleep(3)
		note = w.sync_zapret_routes()
		if note:
			say(note)
		if time.time() - last_dns >= 45:
			last_dns = time.time()
			for name in NAMES:
				for ip in _resolve(name):
					if ip in seen or ip in protected:
						continue
					seen.add(ip)
					_add(ip, "255.255.255.255", hop)
		for ip in _process_ips():
			if ip in seen or ip in protected:
				continue
			seen.add(ip)
			if _add(ip, "255.255.255.255", hop):
				say("мимо туннеля, адрес процесса: " + ip)
	return 0


def main() -> int:
	try:
		sys.stdout.reconfigure(encoding="utf-8")
	except (AttributeError, OSError):
		pass
	if not _admin():
		say("Нужны права, чтобы пустить Battle.net мимо туннеля. Сеть пока не меняю.")
		if not _elevate():
			say("Права не даны. Battle.net не переключал.")
			return 2
		return 0
	return run()


if __name__ == "__main__":
	raise SystemExit(main())
