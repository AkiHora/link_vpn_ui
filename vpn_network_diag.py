#!/usr/bin/env python3
"""
Локальная диагностика сети / VPN (запускать на своём ПК в каждой среде: дом, работа, телефон через ПК).

Не нужны ключи подписки. Для проверки IP сервера Blanc передайте только hostname:
  python vpn_network_diag.py --tcp hostname-from-node

Два прогона: сначала VPN выкл., Enter, потом VPN вкл. (TUN предпочтительнее).
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

# HTTP-пробы: доступность и задержка (не «обход блокировок», а сравнение до/после VPN)
HTTP_TARGETS = [
	("cloudflare", "https://www.cloudflare.com/cdn-cgi/trace"),
	("google", "https://www.google.com/generate_204"),
	("youtube", "https://www.youtube.com/generate_204"),
	("wikipedia", "https://www.wikipedia.org"),
]

IP_APIS = [
	"https://ipinfo.io/json",
	"http://ip-api.com/json/?fields=status,message,query,isp,org,as,country,city",
]


@dataclass
class IpInfo:
	source: str
	ip: str | None
	isp: str | None
	org: str | None
	city: str | None
	country: str | None
	raw: dict[str, Any]


@dataclass
class HttpProbe:
	name: str
	url: str
	ok: bool
	status: int | None
	ms: float | None
	error: str | None


@dataclass
class TcpProbe:
	host: str
	port: int
	ok: bool
	ms: float | None
	error: str | None


@dataclass
class DnsProbe:
	name: str
	ok: bool
	addresses: list[str]
	ms: float | None
	error: str | None


def _fetch_json(url: str, timeout: float) -> dict[str, Any]:
	req = urllib.request.Request(url, headers={"User-Agent": "vpn_network_diag/1.0"})
	with urllib.request.urlopen(req, timeout=timeout) as resp:
		return json.loads(resp.read().decode("utf-8", errors="replace"))


def get_ip_info(timeout: float) -> IpInfo | None:
	for url in IP_APIS:
		try:
			data = _fetch_json(url, timeout)
			if "ipinfo.io" in url:
				return IpInfo(
					source="ipinfo.io",
					ip=data.get("ip"),
					isp=data.get("org"),
					org=data.get("org"),
					city=data.get("city"),
					country=data.get("country"),
					raw=data,
				)
			if data.get("status") == "success":
				return IpInfo(
					source="ip-api.com",
					ip=data.get("query"),
					isp=data.get("isp"),
					org=data.get("org"),
					city=data.get("city"),
					country=data.get("country"),
					raw=data,
				)
		except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
			last = str(exc)
			continue
	else:
		print(f"  [!] не удалось получить IP/ISP: {last}", file=sys.stderr)
		return None


def http_probe(name: str, url: str, timeout: float) -> HttpProbe:
	t0 = time.perf_counter()
	try:
		req = urllib.request.Request(url, headers={"User-Agent": "vpn_network_diag/1.0"})
		with urllib.request.urlopen(req, timeout=timeout) as resp:
			ms = (time.perf_counter() - t0) * 1000.0
			return HttpProbe(name, url, True, resp.status, ms, None)
	except urllib.error.HTTPError as exc:
		ms = (time.perf_counter() - t0) * 1000.0
		# generate_204 может вернуть 204 — для нас это успех
		ok = exc.code in (200, 204)
		return HttpProbe(name, url, ok, exc.code, ms, None if ok else str(exc))
	except (urllib.error.URLError, TimeoutError, OSError) as exc:
		return HttpProbe(name, url, False, None, None, str(exc))


def tcp_probe(host: str, port: int, timeout: float) -> TcpProbe:
	t0 = time.perf_counter()
	try:
		with socket.create_connection((host, port), timeout=timeout):
			ms = (time.perf_counter() - t0) * 1000.0
			return TcpProbe(host, port, True, ms, None)
	except OSError as exc:
		return TcpProbe(host, port, False, None, str(exc))


def dns_probe(name: str, timeout: float) -> DnsProbe:
	t0 = time.perf_counter()
	try:
		socket.setdefaulttimeout(timeout)
		_, _, addrs = socket.gethostbyname_ex(name)
		ms = (time.perf_counter() - t0) * 1000.0
		return DnsProbe(name, True, sorted(set(addrs)), ms, None)
	except OSError as exc:
		return DnsProbe(name, False, [], None, str(exc))


def tls_probe(host: str, port: int, timeout: float) -> dict[str, Any]:
	t0 = time.perf_counter()
	try:
		ctx = ssl.create_default_context()
		with socket.create_connection((host, port), timeout=timeout) as sock:
			with ctx.wrap_socket(sock, server_hostname=host) as tls:
				ms = (time.perf_counter() - t0) * 1000.0
				cert = tls.getpeercert()
				return {
					"ok": True,
					"ms": ms,
					"tls_version": tls.version(),
					"subject": cert.get("subject") if cert else None,
					"error": None,
				}
	except OSError as exc:
		return {"ok": False, "ms": None, "error": str(exc)}


def run_snapshot(label: str, timeout: float, tcp_hosts: list[tuple[str, int]]) -> dict[str, Any]:
	print(f"\n=== {label} ===")
	ip = get_ip_info(timeout)
	if ip:
		print(f"  IP: {ip.ip}  |  ISP/org: {ip.isp or ip.org}  |  {ip.city}, {ip.country}")

	http_results = []
	for name, url in HTTP_TARGETS:
		r = http_probe(name, url, timeout)
		http_results.append(r)
		status = f"{r.status}" if r.status is not None else "—"
		lat = f"{r.ms:.0f} ms" if r.ms is not None else "—"
		mark = "OK" if r.ok else "FAIL"
		err = f"  ({r.error})" if r.error else ""
		print(f"  HTTP {name:10} {mark:4}  {status:>3}  {lat:>8}{err}")

	dns_results = [dns_probe("google.com", timeout), dns_probe("www.youtube.com", timeout)]
	for d in dns_results:
		if d.ok:
			print(f"  DNS {d.name:16} OK    {d.ms:.0f} ms  -> {', '.join(d.addresses[:4])}")
		else:
			print(f"  DNS {d.name:16} FAIL  {d.error}")

	tcp_results = []
	for host, port in tcp_hosts:
		t = tcp_probe(host, port, timeout)
		tcp_results.append(t)
		if t.ok:
			print(f"  TCP {host}:{port}  OK  {t.ms:.0f} ms")
		else:
			print(f"  TCP {host}:{port}  FAIL  {t.error}")

	tls_results = {}
	for host, port in tcp_hosts:
		if port == 443:
			tls_results[host] = tls_probe(host, port, timeout)
			t = tls_results[host]
			if t.get("ok"):
				print(f"  TLS {host}  OK  {t['ms']:.0f} ms")
			else:
				print(f"  TLS {host}  FAIL  {t.get('error')}")

	return {
		"label": label,
		"utc": datetime.now(timezone.utc).isoformat(),
		"ip": asdict(ip) if ip else None,
		"http": [asdict(x) for x in http_results],
		"dns": [asdict(x) for x in dns_results],
		"tcp": [asdict(x) for x in tcp_results],
		"tls": tls_results,
	}


def compare(before: dict[str, Any], after: dict[str, Any]) -> None:
	print("\n=== Сравнение (после VPN vs до) ===")
	b_ip = (before.get("ip") or {}).get("ip")
	a_ip = (after.get("ip") or {}).get("ip")
	if b_ip and a_ip:
		if b_ip == a_ip:
			print("  [!] Публичный IP НЕ сменился — трафик, возможно, не через VPN (Proxy-режим или утечка).")
		else:
			print(f"  IP сменился: {b_ip} -> {a_ip}")

	for b, a in zip(before["http"], after["http"], strict=True):
		if b["ok"] != a["ok"]:
			print(f"  HTTP {b['name']}: {'OK' if b['ok'] else 'FAIL'} -> {'OK' if a['ok'] else 'FAIL'}")
		elif b["ms"] is not None and a["ms"] is not None and a["ms"] > b["ms"] * 3 and a["ms"] > 2000:
			print(f"  HTTP {b['name']}: сильный рост задержки {b['ms']:.0f} -> {a['ms']:.0f} ms")


def main() -> int:
	parser = argparse.ArgumentParser(description="Локальная диагностика сети/VPN")
	parser.add_argument(
		"--tcp",
		action="append",
		default=[],
		metavar="HOST",
		help="Проверить TCP/TLS :443 до хоста ноды (только hostname из Happ, без ключей)",
	)
	parser.add_argument("--timeout", type=float, default=12.0, help="Таймаут, сек (по умолчанию 12)")
	parser.add_argument(
		"-o",
		"--output",
		type=str,
		default="",
		help="Сохранить JSON (например vpn_diag_home.json)",
	)
	parser.add_argument(
		"--once",
		action="store_true",
		help="Один снимок без паузы (укажите --label)",
	)
	parser.add_argument("--label", type=str, default="", help="Подпись снимка для --once")
	args = parser.parse_args()

	tcp_hosts = [(h, 443) for h in args.tcp]

	try:
		if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
			sys.stdout.reconfigure(encoding="utf-8")
	except AttributeError:
		pass

	report: dict[str, Any] = {"tcp_hosts": args.tcp, "snapshots": []}

	if args.once:
		label = args.label or "snapshot"
		report["snapshots"].append(run_snapshot(label, args.timeout, tcp_hosts))
	else:
		print("Сеть/VPN диагностика")
		print("1) Выключите VPN (Happ). Рекомендуется режим TUN при следующем включении.")
		input("   Enter — замер БЕЗ VPN...")
		report["snapshots"].append(run_snapshot("без VPN", args.timeout, tcp_hosts))

		print("\n2) Включите VPN (лучше TUN), подключитесь к нужной ноде.")
		input("   Enter — замер С VPN...")
		after = run_snapshot("с VPN", args.timeout, tcp_hosts)
		report["snapshots"].append(after)
		compare(report["snapshots"][0], after)

	if args.output:
		with open(args.output, "w", encoding="utf-8") as f:
			json.dump(report, f, ensure_ascii=False, indent=2)
		print(f"\nСохранено: {args.output}")

	print("\nГотово. Файл JSON или текст вывода можно прислать для разбора (без ссылок подписки).")
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
