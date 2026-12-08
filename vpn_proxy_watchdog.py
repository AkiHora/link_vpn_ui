#!/usr/bin/env python3
"""
Свой VPN-прокси без Happ: Xray SOCKS/HTTP + автопереключение нод.

Админка не нужна. Happ на ПК лучше выключить (иначе конфликт).

Запуск:
  python vpn_proxy_watchdog.py
  python vpn_proxy_watchdog.py --set-proxy
  python vpn_proxy_watchdog.py --stop-proxy

Подписки: строки https://... в vpn_secrets.local.txt (несколько URL ок).
Статус: vpn_proxy_status.json и .progress_live.txt
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import winreg
from datetime import datetime
from pathlib import Path
from typing import Any

import vpn_sub_autotest as v
from vpn_progress import Progress

VPN_DIR = Path(__file__).resolve().parent
STATUS_FILE = VPN_DIR / "vpn_proxy_status.json"
PID_FILE = VPN_DIR / "vpn_proxy_watchdog.pid"
DEFAULT_SOCKS = 18080
DEFAULT_HTTP = 18081
PROBE_URL = v.PROBE_URL


def _ts() -> str:
	return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def load_all_sub_urls() -> list[str]:
	urls: list[str] = []
	seen: set[str] = set()
	for path in (v.SECRETS_FILE, VPN_DIR / "vpn_secrets.local.txt.example"):
		if not path.is_file():
			continue
		for ln in path.read_text(encoding="utf-8").splitlines():
			ln = ln.strip()
			if not ln or ln.startswith("#") or not ln.startswith("http"):
				continue
			if ln in seen:
				continue
			seen.add(ln)
			urls.append(ln)
	env = os.environ.get("VPN_SUB_URL", "").strip()
	if env and env.startswith("http") and env not in seen:
		urls.append(env)
	if not urls:
		raise ValueError(f"Нет URL подписки в {v.SECRETS_FILE.name}")
	return urls


def load_nodes(timeout: float) -> list[v.NodeLink]:
	nodes: list[v.NodeLink] = []
	seen_host: set[str] = set()
	for url in load_all_sub_urls():
		try:
			text = v._fetch_subscription(url, timeout)
			for n in v._extract_nodes(text):
				key = f"{n.host}:{n.port}"
				if key in seen_host:
					continue
				seen_host.add(key)
				nodes.append(n)
		except Exception as exc:
			print(f"[warn] sub fail: {type(exc).__name__}: {exc}", flush=True)
	return nodes


# Эти имена Запрет уже чинит на прямом проводе (winws, general ALT).
# Их нельзя уводить в туннель: иначе winws видит только SNI сервера VPN.
# ytimg/ggpht сюда не входят: часть CDN (192.178 и часть 142.251) Запрет
# не открывает. Когда такие IP попадают в link-tun — уходят в proxy.
ZAPRET_DIRECT = (
	"youtube.com",
	"youtu.be",
	"googlevideo.com",
	"google.com",
	"googleapis.com",
	"gstatic.com",
	"googleusercontent.com",
	"youtube-nocookie.com",
	"discord.com",
	"discord.gg",
	"discordapp.com",
	"discordapp.net",
	"discord.media",
	"discord.co",
	"discordcdn.com",
)
PROXY_BACKUP = VPN_DIR / "vpn_proxy_proxy_backup.json"
HAPP_HANDOFF = VPN_DIR / "vpn_happ_handoff.txt"


# Эти сети уходят на роутер, только пока Запрет запущен.
# Иначе пакет должен попасть в link-tun и уйти в прокси.
ZAPRET_BYPASS = (
	"142.250.0.0/15",
	"172.217.0.0/16",
	"172.253.0.0/16",
	"216.58.0.0/16",
	"74.125.0.0/16",
	"77.37.252.0/24",
	"173.194.0.0/16",
	"162.159.128.0/17",
)
# Диапазоны Google CDN, которые Запрет у провайдера не открывает (чёрные thumbs).
# Не в BYPASS — попадают в link-tun и ниже уходят в proxy раньше domain-direct.
ZAPRET_PROXY_FORCE = (
	"192.178.0.0/15",
)
# DNS на link-tun: НЕ LAN-шлюз. Резолв через роутер с TUN default route
# машинозависим (на части ПК — сплошные dns timeout). Публичные резолверы
# идут в туннель осознанно; UDP/53 в xray уходит в dns-out.
TUN_DNS_SERVERS = (
	"1.1.1.1",
	"8.8.8.8",
)
ZAPRET_MODE_FILE = VPN_DIR / "vpn_link_zapret_mode.txt"
_zapret_route_mode: bool | None = None
_zapret_block_logged = False


def zapret_running() -> bool:
	out = subprocess.run(
		["tasklist", "/FI", "IMAGENAME eq winws.exe", "/NH"],
		capture_output=True,
		text=True,
		creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
	)
	return "winws.exe" in (out.stdout or "")


def _mask(prefix: int) -> str:
	bits = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF if prefix else 0
	return ".".join(str((bits >> shift) & 255) for shift in (24, 16, 8, 0))


def physical_gateway() -> str:
	proc = subprocess.run(
		[
			"powershell",
			"-NoProfile",
			"-Command",
			"[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
			"$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | "
			"Where-Object { $_.InterfaceAlias -notmatch 'happ|link-tun|Loopback|vEthernet|WSL|Radmin|Tailscale' } | "
			"Sort-Object RouteMetric | Select-Object -First 1; "
			"if ($r) { $r.NextHop }",
		],
		capture_output=True,
		creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
	)
	text = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
	if text.count(".") == 3 and text != "0.0.0.0":
		return text
	return ""


def _public_v4(ip: str) -> bool:
	return bool(ip) and ip.count(".") == 3 and not ip.startswith(
		("127.", "10.", "192.168.", "169.254.", "100.")
	)


def tailscale_direct_ips() -> list[str]:
	"""Активные DERP + controlplane. Весь derp-map (~100 IP) не берём — route add минутами вешает старт."""
	ips: set[str] = set()
	relays: set[str] = set()
	ts = "tailscale"
	try:
		proc = subprocess.run(
			[ts, "status", "--json"],
			capture_output=True,
			timeout=8,
			creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
		)
		if proc.returncode == 0 and proc.stdout:
			data = json.loads(proc.stdout.decode("utf-8", "replace"))
			self = data.get("Self") if isinstance(data.get("Self"), dict) else {}
			relay = str(self.get("Relay") or "").strip().lower()
			if relay:
				relays.add(relay)
			for peer in (data.get("Peer") or {}).values():
				if not isinstance(peer, dict):
					continue
				r = str(peer.get("Relay") or "").strip().lower()
				if r:
					relays.add(r)
				for key in ("CurAddr", "Active"):
					raw = str(peer.get(key) or "")
					m = re.match(r"(\d+\.\d+\.\d+\.\d+)", raw)
					if m and _public_v4(m.group(1)):
						ips.add(m.group(1))
	except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
		pass
	if relays:
		try:
			proc = subprocess.run(
				[ts, "debug", "derp-map"],
				capture_output=True,
				timeout=8,
				creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
			)
			if proc.returncode == 0 and proc.stdout:
				data = json.loads(proc.stdout.decode("utf-8", "replace"))
				regions = data.get("Regions") if isinstance(data.get("Regions"), dict) else {}
				for region in regions.values():
					if not isinstance(region, dict):
						continue
					code = str(region.get("RegionCode") or "").strip().lower()
					if code not in relays:
						continue
					for node in region.get("Nodes") or []:
						if not isinstance(node, dict):
							continue
						ip = str(node.get("IPv4") or "")
						if _public_v4(ip):
							ips.add(ip)
		except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
			pass
	for host in (
		"controlplane.tailscale.com",
		"log.tailscale.io",
		"login.tailscale.com",
	):
		try:
			for info in socket.getaddrinfo(host, None, socket.AF_INET):
				ip = info[4][0]
				if _public_v4(ip):
					ips.add(ip)
		except OSError:
			pass
	return sorted(ips)


def zapret_rules_are_direct() -> bool:
	"""Текущий xray отдаёт YouTube/Discord мимо узла. Тогда снятие маршрутов их в Link не переведёт."""
	try:
		mode = ZAPRET_MODE_FILE.read_text(encoding="utf-8").strip()
	except OSError:
		mode = ""
	if mode == "proxy":
		return False
	if mode == "direct":
		return True
	return True


def mark_zapret_mode(cfg: dict[str, Any]) -> None:
	direct = False
	for rule in cfg.get("routing", {}).get("rules", []):
		domains = rule.get("domain") or []
		if rule.get("outboundTag") == "direct" and any("youtube.com" in str(name) for name in domains):
			direct = True
			break
	try:
		ZAPRET_MODE_FILE.write_text("direct" if direct else "proxy", encoding="utf-8")
	except OSError:
		pass


def sync_zapret_routes() -> str:
	"""Маршруты YouTube/Discord на роутер, только пока жив winws и xray готов отдать их напрямую.

	Пустая строка — ничего не менялось. Иначе одна фраза в лог.
	"""
	global _zapret_route_mode, _zapret_block_logged
	want = zapret_running()
	if not want and zapret_rules_are_direct():
		if _zapret_block_logged:
			return ""
		_zapret_block_logged = True
		return "Запрет выключен. Этот запуск Link всё ещё отдаёт YouTube напрямую и заберёт его в туннель со следующего включения."
	_zapret_block_logged = False
	if want == _zapret_route_mode:
		return ""
	hop = physical_gateway()
	if not hop:
		return ""
	for cidr in ZAPRET_BYPASS:
		net, bits_s = cidr.split("/")
		mask = _mask(int(bits_s))
		flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
		if want:
			subprocess.run(["route", "add", net, "mask", mask, hop], capture_output=True, creationflags=flags)
		else:
			subprocess.run(["route", "delete", net], capture_output=True, creationflags=flags)
	_zapret_route_mode = want
	if want:
		return "YouTube и Discord снова на проводе, их чинит Запрет."
	return "Запрета нет. YouTube и Discord идут через Link."


_ts_routes_on: list[str] = []


def _physical_ifindex() -> str:
	proc = subprocess.run(
		[
			"powershell",
			"-NoProfile",
			"-Command",
			"$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | "
			"Where-Object { $_.InterfaceAlias -notmatch 'happ|link-tun|Loopback|vEthernet|WSL|Radmin|Tailscale' } | "
			"Sort-Object RouteMetric | Select-Object -First 1; "
			"if ($r) { $r.InterfaceIndex }",
		],
		capture_output=True,
		creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
	)
	text = (proc.stdout or b"").decode("utf-8", "replace").strip()
	return text if text.isdigit() else ""


def sync_tailscale_routes(enable: bool) -> str:
	"""Host-маршруты DERP/controlplane мимо link-tun. Иначе Tailscale по DERP отваливается."""
	global _ts_routes_on
	flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
	if not enable:
		for ip in list(_ts_routes_on):
			subprocess.run(["route", "delete", ip], capture_output=True, creationflags=flags)
		_ts_routes_on = []
		return "маршруты Tailscale сняты"
	hop = physical_gateway()
	ifindex = _physical_ifindex()
	if not hop:
		return "шлюз для Tailscale не найден"
	ips = tailscale_direct_ips()
	if not ips:
		return "IP Tailscale не собрал"
	# Снимаем прошлые, ставим заново на физический ifIndex.
	for ip in list(_ts_routes_on):
		subprocess.run(["route", "delete", ip], capture_output=True, creationflags=flags)
	_ts_routes_on = []
	for ip in ips:
		cmd = ["route", "add", ip, "mask", "255.255.255.255", hop]
		if ifindex:
			cmd.extend(["if", ifindex])
		subprocess.run(["route", "delete", ip], capture_output=True, creationflags=flags)
		subprocess.run(cmd, capture_output=True, creationflags=flags)
		_ts_routes_on.append(ip)
	return f"Tailscale мимо туннеля: {len(_ts_routes_on)} IP через {hop} if={ifindex or '?'}"


def physical_iface() -> str:
	"""Имя физического адаптера, через который ходит uplink. Пусто, если не нашли."""
	proc = subprocess.run(
		[
			"powershell",
			"-NoProfile",
			"-Command",
			"[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
			"$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | "
			"Where-Object { $_.InterfaceAlias -notmatch 'happ|link-tun|Loopback|vEthernet|WSL|Radmin|Tailscale' } | "
			"Sort-Object RouteMetric | Select-Object -First 1; "
			"if ($r) { $r.InterfaceAlias }",
		],
		capture_output=True,
		creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
	)
	return (proc.stdout or b"").decode("utf-8", errors="replace").strip()


def happ_tunnel_up() -> bool:
	out = subprocess.run(
		["netsh", "interface", "show", "interface", "name=happ-xray"],
		capture_output=True,
		text=True,
		encoding="utf-8",
		errors="replace",
		creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
	)
	text = (out.stdout or "") + (out.stderr or "")
	return "Connected" in text or "Подключен" in text


def release_happ_tunnel() -> str:
	"""Пустая строка — туннеля не было. Иначе короткая фраза, с «не отпущен» при ошибке."""
	if not happ_tunnel_up():
		return ""
	proc = subprocess.run(
		["sc.exe", "stop", "HappService"],
		capture_output=True,
		text=True,
		encoding="utf-8",
		errors="replace",
		creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
	)
	for _ in range(25):
		if not happ_tunnel_up():
			HAPP_HANDOFF.write_text("1", encoding="utf-8")
			return "туннель Happ отпущен, YouTube и Discord остаются Запрету"
		time.sleep(0.4)
	detail = " ".join((proc.stdout or proc.stderr or "").split())
	return "не отпущен: " + (detail or "адаптер happ-xray всё ещё поднят")


def start_happ_service() -> str:
	"""Поднять Happ обратно. Пустая строка — мы его не гасили и он не нужен."""
	if not HAPP_HANDOFF.is_file():
		return ""
	subprocess.run(
		["sc.exe", "start", "HappService"],
		capture_output=True,
		text=True,
		encoding="utf-8",
		errors="replace",
		creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
	)
	for _ in range(25):
		if happ_tunnel_up():
			try:
				HAPP_HANDOFF.unlink()
			except OSError:
				pass
			return "туннель Happ поднят обратно"
		time.sleep(0.4)
	return "Happ не поднялся сам. Открой его окно и нажми питание."


def clear_dead_link_proxy() -> bool:
	"""Если системный прокси Windows смотрит на любой мёртвый локальный порт (127.0.0.1/localhost) — выключить."""
	import socket
	import urllib.parse

	key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
	try:
		with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_QUERY_VALUE) as key:
			enabled = int(winreg.QueryValueEx(key, "ProxyEnable")[0])
			server = str(winreg.QueryValueEx(key, "ProxyServer")[0]).strip()
	except (OSError, ValueError):
		return False
	if not enabled or not server:
		return False
	# Может быть "127.0.0.1:10808", "http://127.0.0.1:3067" или "http=127.0.0.1:8080;https=127.0.0.1:8080"
	first = server.split(";")[0].split("=")[-1].strip()
	parsed = urllib.parse.urlparse(first if "://" in first else "http://" + first)
	host = (parsed.hostname or "").lower()
	port = parsed.port
	if host not in ("127.0.0.1", "localhost") or not port:
		return False
	sock = socket.socket()
	sock.settimeout(0.35)
	try:
		listening = sock.connect_ex(("127.0.0.1", int(port))) == 0
	finally:
		sock.close()
	if listening:
		return False
	with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
		winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
	notify_proxy_change()
	return True


def build_runtime_config(
	outbound: dict[str, Any],
	socks_port: int,
	http_port: int,
	ru_direct: bool,
	tun: bool = False,
	tun_route: bool = True,
	direct_iface: str = "",
) -> dict[str, Any]:
	# Сначала Tailscale/LAN/private — иначе DERP (публичные IP) уедет в узел
	# и удалёнка по Tailscale отвалится при включённом Link.
	rules: list[dict[str, Any]] = [
		{"type": "field", "ip": ["geoip:private", "100.64.0.0/10"], "outboundTag": "direct"},
		{
			"type": "field",
			"domain": [
				"domain:tailscale.com",
				"domain:tailscale.io",
				"domain:anydesk.com",
				"domain:anydesk.net",
			],
			"outboundTag": "direct",
		},
	]
	ts_ips = tailscale_direct_ips()
	if ts_ips:
		rules.append({"type": "field", "ip": ts_ips, "outboundTag": "direct"})
	# DNS после private/Tailscale. Без inboundTag dns-out зациклится на :53.
	rules.append({
		"type": "field",
		"inboundTag": ["tun-in", "socks-in", "http-in"],
		"port": "53",
		"network": "udp,tcp",
		"outboundTag": "dns-out",
	})
	if zapret_running():
		# Сломанные CDN раньше domain→direct, иначе SNI ytimg снова уйдёт на провод.
		if ZAPRET_PROXY_FORCE:
			rules.append({
				"type": "field",
				"ip": list(ZAPRET_PROXY_FORCE),
				"outboundTag": "proxy",
			})
		rules.append({
			"type": "field",
			"domain": [f"domain:{name}" for name in ZAPRET_DIRECT],
			"outboundTag": "direct",
		})
		# Голос Discord без имени. Запрет чинит его только на прямом проводе.
		rules.append({"type": "field", "network": "udp", "port": "19294-19344", "outboundTag": "direct"})
		rules.append({"type": "field", "network": "udp", "port": "50000-50100", "outboundTag": "direct"})
	if ru_direct:
		rules.append({"type": "field", "domain": ["regexp:.*\\.ru$"], "outboundTag": "direct"})
		rules.append({"type": "field", "domain": ["geosite:category-ru"], "outboundTag": "direct"})
		rules.append({"type": "field", "ip": ["geoip:ru"], "outboundTag": "direct"})
	rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "proxy"})

	inbounds: list[dict[str, Any]] = []
	if tun:
		inbounds.append({
			"tag": "tun-in",
			"port": 0,
			"protocol": "tun",
			"settings": {
				"name": "link-tun",
				"mtu": 1500,
				"autoOutboundsInterface": "auto",
				**(
					{"autoSystemRoutingTable": ["0.0.0.0/0"]}
					if tun_route
					else {}
				),
			},
			"sniffing": {
				"enabled": True,
				"destOverride": ["http", "tls", "quic"],
				"routeOnly": True,
			},
		})
	inbounds.extend([
		{
			"tag": "socks-in",
			"port": socks_port,
			"listen": "127.0.0.1",
			"protocol": "socks",
			"settings": {"udp": True},
			"sniffing": {
				"enabled": True,
				"destOverride": ["http", "tls", "quic"],
				"routeOnly": True,
			},
		},
		{
			"tag": "http-in",
			"port": http_port,
			"listen": "127.0.0.1",
			"protocol": "http",
			"sniffing": {
				"enabled": True,
				"destOverride": ["http", "tls", "quic"],
				"routeOnly": True,
			},
		},
	])

	direct: dict[str, Any] = {"tag": "direct", "protocol": "freedom"}
	if tun:
		iface = direct_iface or physical_iface()
		if iface:
			# Иначе freedom берёт адрес link-tun и прямой трафик зацикливается, Запрет его не видит.
			direct["streamSettings"] = {"sockopt": {"interface": iface}}
	cfg: dict[str, Any] = {
		"log": {"loglevel": "warning"},
		"inbounds": inbounds,
		"outbounds": [
			outbound,
			direct,
			{"tag": "dns-out", "protocol": "dns"},
			{"tag": "block", "protocol": "blackhole"},
		],
		"routing": {
			# AsIs: IP-правила (ZAPRET_PROXY_FORCE) матчятся по порядку.
			# IPIfNonMatch сначала гонит SNI в domain→direct и обходит IP→proxy.
			"domainStrategy": "AsIs",
			"rules": rules,
		},
	}
	if tun:
		# Резолверы для dns-out; сами запросы к ним пойдут в proxy (не private).
		cfg["dns"] = {
			"servers": list(TUN_DNS_SERVERS),
			"queryStrategy": "UseIPv4",
		}
	return cfg


def write_status(data: dict[str, Any]) -> None:
	data = dict(data)
	data["updated"] = _ts()
	try:
		STATUS_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
	except OSError:
		pass


def _proxy_override() -> str:
	parts = ["localhost", "127.*", "10.*", "192.168.*", "*.local", "<local>", "*.ru", "*.su", "*.xn--p1ai"]
	if zapret_running():
		for name in ZAPRET_DIRECT:
			parts.append(name)
			parts.append("*." + name)
	return ";".join(parts)


def _remember_proxy(key_path: str) -> None:
	if PROXY_BACKUP.is_file():
		return
	found: dict[str, Any] = {}
	with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_QUERY_VALUE) as key:
		for name in ("ProxyEnable", "ProxyServer", "ProxyOverride"):
			try:
				found[name] = winreg.QueryValueEx(key, name)[0]
			except FileNotFoundError:
				pass
	PROXY_BACKUP.write_text(json.dumps(found, ensure_ascii=False), encoding="utf-8")


def _restore_proxy(key) -> bool:
	if not PROXY_BACKUP.is_file():
		return False
	try:
		saved = json.loads(PROXY_BACKUP.read_text(encoding="utf-8"))
	except (OSError, json.JSONDecodeError):
		return False
	saved_server = str(saved.get("ProxyServer") or "")
	saved_enable = int(saved.get("ProxyEnable") or 0)
	if saved_server in (f"127.0.0.1:{DEFAULT_HTTP}", f"127.0.0.1:{DEFAULT_SOCKS}"):
		saved_enable = 0
	if "ProxyEnable" in saved:
		winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, saved_enable)
	if "ProxyServer" in saved:
		winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, str(saved["ProxyServer"]))
	if "ProxyOverride" in saved:
		winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, str(saved["ProxyOverride"]))
	try:
		PROXY_BACKUP.unlink()
	except OSError:
		pass
	return True


def set_windows_user_proxy(http_host: str, http_port: int, enable: bool) -> None:
	"""HKCU Internet Settings — без админки."""
	key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
	if enable:
		_remember_proxy(key_path)
	with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
		if enable:
			winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
			winreg.SetValueEx(
				key,
				"ProxyServer",
				0,
				winreg.REG_SZ,
				f"{http_host}:{http_port}",
			)
			winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, _proxy_override())
		elif not _restore_proxy(key):
			winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)


def notify_proxy_change() -> None:
	"""Пинаем WinINet, чтобы подхватил ProxyEnable без релога."""
	try:
		import ctypes

		internet_set_option = ctypes.windll.Wininet.InternetSetOptionW
		# INTERNET_OPTION_SETTINGS_CHANGED=39, INTERNET_OPTION_REFRESH=37
		internet_set_option(0, 39, 0, 0)
		internet_set_option(0, 37, 0, 0)
	except Exception:
		pass


def _free_listen_ports(ports: tuple[int, ...]) -> None:
	"""Убить процесс, который слушает наши локальные порты (обычно зомби-xray)."""
	flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
	try:
		proc = subprocess.run(
			["netstat", "-ano", "-p", "tcp"],
			capture_output=True,
			creationflags=flags,
		)
	except OSError:
		return
	text = (proc.stdout or b"").decode("utf-8", "replace")
	pids: set[int] = set()
	for line in text.splitlines():
		low = line.lower()
		if "127.0.0.1" not in low:
			continue
		if "listen" not in low and "прослуш" not in low:
			continue
		if not any(f":{port}" in line for port in ports):
			continue
		parts = line.split()
		if not parts:
			continue
		try:
			pids.add(int(parts[-1]))
		except ValueError:
			pass
	me = os.getpid()
	for pid in pids:
		if pid <= 0 or pid == me:
			continue
		subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, creationflags=flags)


class XraySession:
	def __init__(
		self,
		xray: Path,
		socks: int,
		http: int,
		ru_direct: bool,
		tun: bool = False,
		tun_route: bool = True,
	) -> None:
		self.xray = xray
		self.socks = socks
		self.http = http
		self.ru_direct = ru_direct
		self.tun = tun
		self.tun_route = tun_route
		self.proc: subprocess.Popen[Any] | None = None
		self.cfg_path: str | None = None
		self.error_log: Path | None = None
		self.node: v.NodeLink | None = None

	def start(self, node: v.NodeLink, startup_wait: float, error_log: Path | None = None) -> None:
		self.stop()
		outbound = v._vless_to_xray_outbound(node)
		outbound["tag"] = "proxy"
		cfg = build_runtime_config(
			outbound, self.socks, self.http, self.ru_direct, self.tun, self.tun_route,
		)
		if error_log is not None:
			error_log.parent.mkdir(parents=True, exist_ok=True)
			error_log.write_bytes(b"")
			cfg["log"] = {"loglevel": "info", "error": str(error_log)}
		fd, path = tempfile.mkstemp(suffix=".json", prefix="vpn_proxy_")
		os.close(fd)
		with open(path, "w", encoding="utf-8") as f:
			json.dump(cfg, f, ensure_ascii=False)
		mark_zapret_mode(cfg)
		self.cfg_path = path
		self.error_log = error_log
		# XRAY_LOCATION_ASSET рядом с geoip.dat
		env = dict(os.environ)
		env["XRAY_LOCATION_ASSET"] = str(self.xray.parent)
		flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
		if os.name == "nt":
			# Зомби-xray держит :18080/:18081 → новый процесс умирает сразу после TUN.
			_free_listen_ports((self.socks, self.http))
		if self.tun and os.name == "nt":
			# Зависший link-tun после краша: имя занято → xray не поднимает TUN.
			# Отключать нельзя (имя остаётся). Переименовываем, xray создаст новый.
			subprocess.run(
				[
					"powershell", "-NoProfile", "-Command",
					"$a = Get-NetAdapter -Name 'link-tun' -ErrorAction SilentlyContinue; "
					"if ($a) { "
					"  $n = 'link-tun-old-' + (Get-Random -Maximum 99999); "
					"  Rename-NetAdapter -Name 'link-tun' -NewName $n -ErrorAction SilentlyContinue; "
					"  Disable-NetAdapter -Name $n -Confirm:$false -ErrorAction SilentlyContinue "
					"}",
				],
				capture_output=True,
				creationflags=flags,
			)
			time.sleep(0.3)
		self.proc = subprocess.Popen(
			[str(self.xray), "run", "-c", path],
			stdout=subprocess.DEVNULL,
			stderr=subprocess.DEVNULL,
			env=env,
			creationflags=flags,
		)
		time.sleep(startup_wait)
		if self.proc.poll() is not None:
			hint = ""
			if error_log and error_log.is_file():
				try:
					hint = error_log.read_text(encoding="utf-8", errors="replace").strip()[-240:]
				except OSError:
					hint = ""
			raise RuntimeError("xray умер сразу после старта" + (": " + hint if hint else ""))
		self.node = node

	def stop(self) -> None:
		if self.proc and self.proc.poll() is None:
			self.proc.terminate()
			try:
				self.proc.wait(timeout=3)
			except subprocess.TimeoutExpired:
				self.proc.kill()
		self.proc = None
		if self.cfg_path:
			try:
				os.remove(self.cfg_path)
			except OSError:
				pass
			self.cfg_path = None

	def alive(self) -> bool:
		return self.proc is not None and self.proc.poll() is None


def probe(socks: int, timeout: float) -> tuple[bool, float, str | None]:
	return v._curl_via_socks(socks, PROBE_URL, timeout)


def rank_nodes(
	nodes: list[v.NodeLink],
	xray: Path,
	base_port: int,
	startup_wait: float,
	probe_timeout: float,
	max_try: int,
) -> list[v.NodeLink]:
	"""Быстрый отбор: уникальные host, первые max_try живых по порядку."""
	ordered: list[v.NodeLink] = []
	dead: list[v.NodeLink] = []
	prog = Progress(min(len(nodes), max_try), title="быстрый отбор нод", heartbeat_sec=30)
	tried = 0
	for node in nodes:
		if tried >= max_try:
			dead.append(node)
			continue
		tried += 1
		port = v._pick_free_port(base_port + 200)
		prog.status(f"probe {node.host}:{node.port} ({node.name[:40]})")
		res = v.test_node(node, xray, port, startup_wait, probe_timeout, fetch_ip=False)
		prog.step(f"{'OK' if res.ok else 'FAIL'} {node.host} {res.latency_ms or 0:.0f}ms")
		if res.ok:
			ordered.append(node)
		else:
			dead.append(node)
	prog.finish(f"живых в отборе: {len(ordered)}")
	# сначала живые, потом остальные (на случай если все в отборе мертвы — всё равно перебирать)
	rest = [n for n in dead if n not in ordered]
	return ordered + rest


def run_watchdog(args: argparse.Namespace) -> int:
	xray = v.find_xray(args.xray)
	if not xray:
		print("xray.exe не найден в vpn_check/xray/", file=sys.stderr)
		return 2

	print("Выключи Happ на этом ПК (TUN/Proxy), иначе конфликт.", flush=True)
	nodes = load_nodes(args.sub_timeout)
	if not nodes:
		print("Нод не найдено в подписках", file=sys.stderr)
		return 2
	print(f"нод в пуле: {len(nodes)} (уникальные host:port)", flush=True)

	pool = rank_nodes(
		nodes,
		xray,
		args.socks_port,
		args.startup_wait,
		args.probe_timeout,
		args.rank_try,
	)
	if not pool:
		print("пул пуст", file=sys.stderr)
		return 2

	session = XraySession(xray, args.socks_port, args.http_port, args.ru_direct)
	stop = False

	def _sig(_s: int, _f: Any) -> None:
		nonlocal stop
		stop = True

	signal.signal(signal.SIGINT, _sig)
	signal.signal(signal.SIGTERM, _sig)

	PID_FILE.write_text(str(os.getpid()), encoding="utf-8")
	idx = 0
	fails = 0
	switches = 0
	proxy_on = False

	try:
		while not stop:
			node = pool[idx % len(pool)]
			print(f"[{_ts()}] connect {node.name!r} {node.host}:{node.port}", flush=True)
			try:
				session.start(node, args.startup_wait)
			except Exception as exc:
				print(f"[{_ts()}] start fail: {exc}", flush=True)
				idx += 1
				switches += 1
				time.sleep(1)
				continue

			ok, ms, err = probe(args.socks_port, args.probe_timeout)
			if not ok:
				print(f"[{_ts()}] probe fail after start: {err}", flush=True)
				idx += 1
				switches += 1
				session.stop()
				continue

			print(f"[{_ts()}] UP {ms:.0f}ms  SOCKS 127.0.0.1:{args.socks_port}  HTTP 127.0.0.1:{args.http_port}", flush=True)
			if args.set_proxy and not proxy_on:
				set_windows_user_proxy("127.0.0.1", args.http_port, True)
				notify_proxy_change()
				proxy_on = True
				print(f"[{_ts()}] системный прокси пользователя ВКЛ (HTTP 127.0.0.1:{args.http_port})", flush=True)

			fails = 0
			write_status(
				{
					"state": "up",
					"node": node.name,
					"host": node.host,
					"port": node.port,
					"socks": f"127.0.0.1:{args.socks_port}",
					"http": f"127.0.0.1:{args.http_port}",
					"latency_ms": ms,
					"fails": fails,
					"switches": switches,
					"system_proxy": proxy_on,
					"pid": os.getpid(),
				}
			)

			while not stop and session.alive():
				time.sleep(args.interval)
				ok, ms, err = probe(args.socks_port, args.probe_timeout)
				if ok:
					fails = 0
					write_status(
						{
							"state": "up",
							"node": node.name,
							"host": node.host,
							"port": node.port,
							"socks": f"127.0.0.1:{args.socks_port}",
							"http": f"127.0.0.1:{args.http_port}",
							"latency_ms": ms,
							"fails": fails,
							"switches": switches,
							"system_proxy": proxy_on,
							"pid": os.getpid(),
						}
					)
					print(f"[{_ts()}] ok {ms:.0f}ms  node={node.host}", flush=True)
					continue

				fails += 1
				print(f"[{_ts()}] FAIL {fails}/{args.fail_limit}: {err}", flush=True)
				write_status(
					{
						"state": "degraded",
						"node": node.name,
						"host": node.host,
						"error": err,
						"fails": fails,
						"switches": switches,
						"system_proxy": proxy_on,
						"pid": os.getpid(),
					}
				)
				if fails >= args.fail_limit:
					print(f"[{_ts()}] switch → next node", flush=True)
					idx += 1
					switches += 1
					session.stop()
					break
	finally:
		session.stop()
		if proxy_on and args.set_proxy:
			try:
				set_windows_user_proxy("127.0.0.1", args.http_port, False)
				notify_proxy_change()
				print(f"[{_ts()}] системный прокси ВЫКЛ", flush=True)
			except OSError as exc:
				print(f"[{_ts()}] не смог выключить прокси: {exc}", flush=True)
		try:
			PID_FILE.unlink(missing_ok=True)
		except OSError:
			pass
		write_status({"state": "stopped", "pid": None})
	return 0


def main() -> int:
	try:
		if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
			sys.stdout.reconfigure(encoding="utf-8")
	except AttributeError:
		pass

	p = argparse.ArgumentParser(description="VPN proxy watchdog без Happ")
	p.add_argument("--xray", help="путь к xray.exe")
	p.add_argument("--socks-port", type=int, default=DEFAULT_SOCKS)
	p.add_argument("--http-port", type=int, default=DEFAULT_HTTP)
	p.add_argument("--interval", type=float, default=8.0, help="сек между пробами")
	p.add_argument("--fail-limit", type=int, default=2, help="фейлов подряд → смена ноды")
	p.add_argument("--probe-timeout", type=float, default=10.0)
	p.add_argument("--startup-wait", type=float, default=2.0)
	p.add_argument("--sub-timeout", type=float, default=20.0)
	p.add_argument("--rank-try", type=int, default=12, help="сколько нод пробовать при старте")
	p.add_argument("--ru-direct", action="store_true", default=True, help="*.ru мимо VPN")
	p.add_argument("--no-ru-direct", action="store_true", help="весь трафик через VPN")
	p.add_argument("--set-proxy", action="store_true", help="включить пользовательский HTTP-прокси Windows, только когда все контрольные живы")
	p.add_argument("--tun", action="store_true", help="раздельный туннель: Cursor и прочее через VLESS, YouTube и Discord напрямую")
	p.add_argument("--stop-proxy", action="store_true", help="только выключить системный прокси и выйти")
	p.add_argument("--budget", type=float, default=0, help="секунд и выйти (0 = пока не Ctrl+C)")
	p.add_argument("--confirm", type=int, default=2, help="сколько одинаковых отказов нужно, чтобы бросить семейство")
	p.add_argument("--canary-timeout", type=float, default=5, help="таймаут короткой пробы пути")
	p.add_argument("--target-timeout", type=float, default=8, help="таймаут пробы сайта")
	args = p.parse_args()
	if args.no_ru_direct:
		args.ru_direct = False

	if args.stop_proxy:
		set_windows_user_proxy("127.0.0.1", args.http_port, False)
		notify_proxy_change()
		print("системный прокси выключен")
		return 0

	if args.tun and not _is_admin():
		if _elevate():
			print("жду подтверждение прав на туннель", flush=True)
			return 0
		print("права на туннель не даны, сеть не менял", flush=True)
		return 2

	import vpn_link
	return vpn_link.run_link(args)


def _is_admin() -> bool:
	try:
		import ctypes
		return bool(ctypes.windll.shell32.IsUserAnAdmin())
	except OSError:
		return False


def _elevate() -> bool:
	import ctypes
	params = subprocess.list2cmdline(sys.argv)
	rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, str(VPN_DIR), 0)
	return rc > 32


if __name__ == "__main__":
	raise SystemExit(main())
