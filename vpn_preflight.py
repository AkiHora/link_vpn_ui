#!/usr/bin/env python3
"""Проверки до включения и снимок сети для отчёта.

check() — что мешает Link на этом ПК, человеческим языком.
net_snapshot() — DNS адаптеров, шлюз, прокси, резолв: то, что раньше
приходилось выпрашивать скриншотами.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

VPN_DIR = Path(__file__).resolve().parent
NO_WINDOW = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
FATAL = "fatal"
WARN = "warn"
OK = "ok"


def _ps(script: str, timeout: float = 8.0) -> str:
	try:
		proc = subprocess.run(
			["powershell", "-NoProfile", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script],
			capture_output=True,
			timeout=timeout,
			creationflags=NO_WINDOW,
		)
	except (OSError, subprocess.TimeoutExpired):
		return ""
	return (proc.stdout or b"").decode("utf-8", "replace").strip()


def _ps_json(script: str, timeout: float = 8.0) -> Any:
	text = _ps(script + " | ConvertTo-Json -Compress -Depth 3", timeout)
	if not text:
		return None
	try:
		return json.loads(text)
	except json.JSONDecodeError:
		return None


def _as_list(value: Any) -> list[Any]:
	if value is None:
		return []
	return value if isinstance(value, list) else [value]


def _subscription_count() -> int:
	try:
		import vpn_link

		return len(vpn_link._subscription_urls())
	except Exception:
		return 0


def _task_registered() -> bool:
	try:
		proc = subprocess.run(
			["schtasks", "/Query", "/TN", "LinkVPN"],
			capture_output=True,
			timeout=6,
			creationflags=NO_WINDOW,
		)
	except (OSError, subprocess.TimeoutExpired):
		return False
	return proc.returncode == 0


def _user_proxy() -> dict[str, Any]:
	if os.name != "nt":
		return {}
	import winreg

	out: dict[str, Any] = {}
	try:
		with winreg.OpenKey(
			winreg.HKEY_CURRENT_USER,
			r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
		) as key:
			for name in ("ProxyEnable", "ProxyServer"):
				try:
					out[name] = winreg.QueryValueEx(key, name)[0]
				except OSError:
					pass
	except OSError:
		pass
	return out


def _proxy_dead(info: dict[str, Any]) -> bool:
	if not int(info.get("ProxyEnable") or 0):
		return False
	server = str(info.get("ProxyServer") or "")
	first = server.split(";")[0].split("=")[-1].strip()
	host, _, port = first.replace("http://", "").partition(":")
	if host not in ("127.0.0.1", "localhost") or not port.isdigit():
		return False
	sock = socket.socket()
	sock.settimeout(0.35)
	try:
		return sock.connect_ex(("127.0.0.1", int(port))) != 0
	finally:
		sock.close()


def check() -> list[dict[str, str]]:
	"""Список проверок: level ok|warn|fatal, msg — что сделать."""
	items: list[dict[str, str]] = []

	def add(key: str, level: str, msg: str) -> None:
		items.append({"id": key, "level": level, "msg": msg})

	xray = VPN_DIR / "xray" / "xray.exe"
	if not xray.is_file():
		add("xray", FATAL, "нет xray\\xray.exe — папка неполная, скачай заново")
	elif not (VPN_DIR / "xray" / "wintun.dll").is_file():
		add("xray", FATAL, "нет xray\\wintun.dll — туннель не поднимется")
	else:
		add("xray", OK, "xray на месте")

	subs = _subscription_count()
	if subs == 0:
		add("subs", FATAL, "нет подписки — вставь ссылку в шестерёнке")
	else:
		add("subs", OK, f"подписок: {subs}")

	if os.name == "nt":
		if _task_registered():
			add("task", OK, "задача LinkVPN есть (без UAC)")
		else:
			add("task", WARN, "нет задачи LinkVPN — будет спрашивать права при каждом включении")

	proxy = _user_proxy()
	if _proxy_dead(proxy):
		add("proxy", WARN, f"системный прокси на мёртвый порт {proxy.get('ProxyServer')} — уберу при включении")
	else:
		add("proxy", OK, "системный прокси в порядке")

	try:
		socket.getaddrinfo("github.com", 443, socket.AF_INET)
		add("dns", OK, "имена резолвятся")
	except OSError:
		add("dns", WARN, "имена не резолвятся даже без Link — проблема сети/DNS этого ПК")
	return items


def quick_fatal() -> str:
	"""Быстро (без сети и schtasks): то, без чего включать бессмысленно."""
	if not (VPN_DIR / "xray" / "xray.exe").is_file():
		return "нет xray\\xray.exe — папка неполная, скачай заново"
	if not (VPN_DIR / "xray" / "wintun.dll").is_file():
		return "нет xray\\wintun.dll — туннель не поднимется"
	if _subscription_count() == 0:
		return "нет подписки — вставь ссылку в шестерёнке"
	return ""


def summary(items: list[dict[str, str]]) -> str:
	bad = [i for i in items if i["level"] != OK]
	if not bad:
		return "проверка: всё на месте"
	return bad[0]["msg"] + (f" (+{len(bad) - 1})" if len(bad) > 1 else "")


def net_snapshot() -> dict[str, Any]:
	"""Что видит Windows: адаптеры, DNS, маршруты, прокси, резолв."""
	snap: dict[str, Any] = {}
	if os.name == "nt":
		snap["dns_servers"] = [
			{"if": d.get("InterfaceAlias"), "dns": d.get("ServerAddresses")}
			for d in _as_list(_ps_json(
				"Get-DnsClientServerAddress -AddressFamily IPv4 | "
				"Where-Object { $_.ServerAddresses } | Select-Object InterfaceAlias, ServerAddresses"
			))
			if isinstance(d, dict)
		]
		snap["default_routes"] = [
			{"if": r.get("InterfaceAlias"), "hop": r.get("NextHop"), "metric": r.get("RouteMetric")}
			for r in _as_list(_ps_json(
				"Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | "
				"Select-Object InterfaceAlias, NextHop, RouteMetric"
			))
			if isinstance(r, dict)
		]
		snap["adapters_up"] = [
			a.get("Name")
			for a in _as_list(_ps_json("Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object Name"))
			if isinstance(a, dict)
		]
		try:
			import vpn_proxy_watchdog as w

			snap["physical_gateway"] = w.physical_gateway()
		except Exception as exc:
			snap["physical_gateway"] = f"ошибка: {exc}"[:80]
	proxy = _user_proxy()
	snap["user_proxy"] = proxy
	snap["user_proxy_dead"] = _proxy_dead(proxy)
	resolve: dict[str, str] = {}
	for name in ("chatgpt.com", "www.youtube.com", "api2.cursor.sh", "github.com"):
		try:
			infos = socket.getaddrinfo(name, 443, socket.AF_INET)
			resolve[name] = ",".join(sorted({ai[4][0] for ai in infos})[:3])
		except OSError as exc:
			resolve[name] = f"FAIL {exc}"[:80]
	snap["resolve"] = resolve
	snap["python"] = sys.executable
	snap["git"] = bool(shutil.which("git"))
	return snap


if __name__ == "__main__":
	try:
		sys.stdout.reconfigure(encoding="utf-8")
	except (AttributeError, OSError):
		pass
	for row in check():
		print(f"[{row['level']}] {row['msg']}")
	print(json.dumps(net_snapshot(), ensure_ascii=False, indent=2))
