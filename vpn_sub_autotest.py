#!/usr/bin/env python3
"""
Автотест подписки VPN (VLESS и др.) через Xray — только на вашем ПК.

Подписку НЕ коммитить. URL в vpn_secrets.local.txt (рядом со скриптом)
или:  set VPN_SUB_URL=https://...
       python vpn_sub_autotest.py

Xray: xray/xray.exe в этой папке или в PATH.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VPN_DIR = Path(__file__).resolve().parent
SECRETS_FILE = VPN_DIR / "vpn_secrets.local.txt"
DEFAULT_SOCKS_PORT = 17890
PROBE_URL = "https://www.google.com/generate_204"
IP_URL = "https://ipinfo.io/ip"


@dataclass
class NodeLink:
	name: str
	scheme: str
	raw: str
	uuid: str
	host: str
	port: int
	params: dict[str, str]
	source: str = ""


@dataclass
class NodeResult:
	name: str
	host: str
	port: int
	scheme: str
	ok: bool
	latency_ms: float | None
	exit_ip: str | None
	error: str | None
	skipped: bool = False
	skip_reason: str | None = None


def _fetch_subscription(url: str, timeout: float) -> str:
	if url.strip().lower().startswith("happ://"):
		raise ValueError(
			"Подписка happ://crypto — Happ расшифровывает её сам. "
			"Возьмите у Blanc обычный HTTPS URL подписки (или экспорт из Happ, если есть)."
		)
	req = urllib.request.Request(
		url,
		headers={
			"User-Agent": "v2rayNG/1.8.29",
			"Accept": "*/*",
		},
	)
	# Мимо системного прокси: иначе мёртвый 127.0.0.1:18081 даёт WinError 10061 на всё.
	opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
	with opener.open(req, timeout=timeout) as resp:
		body = resp.read()
	text = body.decode("utf-8", errors="replace").strip()
	# часто base64
	if not text.startswith("vless://") and not text.startswith("vmess://"):
		try:
			decoded = base64.b64decode(text + "==="[: (4 - len(text) % 4) % 4], validate=False)
			text2 = decoded.decode("utf-8", errors="replace")
			if "://" in text2:
				text = text2
		except (ValueError, UnicodeDecodeError):
			pass
	return text


def _parse_share_link(line: str) -> NodeLink | None:
	line = line.strip()
	if not line or line.startswith("#"):
		return None
	m = re.match(r"^(vless|vmess|trojan|ss)://", line, re.I)
	if not m:
		return None
	scheme = m.group(1).lower()
	if scheme != "vless":
		return None  # пока только vless; остальное — в отчёте как skipped

	rest = line[len(scheme) + 3 :]
	if "#" in rest:
		body, frag = rest.split("#", 1)
		name = urllib.parse.unquote(frag)
	else:
		body, name = rest, ""

	if "@" not in body:
		return None
	userinfo, hostport = body.split("@", 1)
	uuid = urllib.parse.unquote(userinfo)
	if "?" in hostport:
		hp, q = hostport.split("?", 1)
		query = urllib.parse.parse_qs(q, keep_blank_values=True)
		params = {k: v[0] if v else "" for k, v in query.items()}
	else:
		hp, params = hostport, {}

	if hp.startswith("["):
		end = hp.index("]")
		host = hp[1:end]
		port_s = hp[end + 2 :] if hp[end + 1] == ":" else ""
	else:
		if ":" in hp:
			host, port_s = hp.rsplit(":", 1)
		else:
			host, port_s = hp, "443"
	try:
		port = int(port_s)
	except ValueError:
		return None

	if not name:
		name = f"{host}:{port}"
	return NodeLink(name, scheme, line, uuid, host, port, params)


def _xray_outbound_to_node(out: dict[str, Any], name: str) -> NodeLink | None:
	if not isinstance(out, dict) or out.get("protocol") != "vless":
		return None
	vnext = (out.get("settings") or {}).get("vnext") or []
	if not vnext or not isinstance(vnext[0], dict):
		return None
	srv = vnext[0]
	host = str(srv.get("address") or "").strip()
	try:
		port = int(srv.get("port") or 0)
	except (TypeError, ValueError):
		return None
	users = srv.get("users") or []
	if not host or port <= 0 or not users or not isinstance(users[0], dict):
		return None
	u0 = users[0]
	uuid = str(u0.get("id") or "").strip()
	if not uuid:
		return None
	params: dict[str, str] = {
		"encryption": str(u0.get("encryption") or "none"),
	}
	if u0.get("flow"):
		params["flow"] = str(u0["flow"])
	ss = out.get("streamSettings") or {}
	if isinstance(ss, dict):
		net = str(ss.get("network") or "tcp")
		params["type"] = net
		sec = str(ss.get("security") or "none")
		params["security"] = sec
		if sec == "reality":
			rs = ss.get("realitySettings") or {}
			if rs.get("serverName"):
				params["sni"] = str(rs["serverName"])
			if rs.get("fingerprint"):
				params["fp"] = str(rs["fingerprint"])
			if rs.get("publicKey"):
				params["pbk"] = str(rs["publicKey"])
			if rs.get("shortId"):
				params["sid"] = str(rs["shortId"])
			if rs.get("spiderX"):
				params["spx"] = str(rs["spiderX"])
		elif sec == "tls":
			ts = ss.get("tlsSettings") or {}
			if ts.get("serverName"):
				params["sni"] = str(ts["serverName"])
			if ts.get("fingerprint"):
				params["fp"] = str(ts["fingerprint"])
			if ts.get("allowInsecure"):
				params["allowInsecure"] = "1"
		if net == "ws":
			ws = ss.get("wsSettings") or {}
			if ws.get("path"):
				params["path"] = str(ws["path"])
			hdrs = ws.get("headers") or {}
			if hdrs.get("Host"):
				params["host"] = str(hdrs["Host"])
		elif net == "grpc":
			gs = ss.get("grpcSettings") or {}
			if gs.get("serviceName"):
				params["serviceName"] = str(gs["serviceName"])
		elif net in ("xhttp", "splithttp"):
			xs = ss.get("xhttpSettings") or {}
			if xs.get("path"):
				params["path"] = str(xs["path"])
			if xs.get("mode"):
				params["mode"] = str(xs["mode"])
	label = name.strip() or f"{host}:{port}"
	return NodeLink(label, "vless", f"vless://{uuid}@{host}:{port}", uuid, host, port, params)


def _xray_json_to_nodes(data: Any) -> list[NodeLink]:
	items = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
	out_nodes: list[NodeLink] = []
	for cfg in items:
		if not isinstance(cfg, dict):
			continue
		rem = str(cfg.get("remarks") or cfg.get("name") or "").strip()
		for ob in cfg.get("outbounds") or []:
			node = _xray_outbound_to_node(ob, rem)
			if node is not None:
				out_nodes.append(node)
				break
	return out_nodes


def _extract_nodes(text: str) -> list[NodeLink]:
	nodes: list[NodeLink] = []
	# JSON xray subscription (массив конфигов как у Duck или одиночный конфиг)
	stripped = text.lstrip()
	if stripped.startswith(("[", "{")):
		try:
			data = json.loads(stripped)
			json_nodes = _xray_json_to_nodes(data)
			if json_nodes:
				return json_nodes
		except json.JSONDecodeError:
			pass
	for line in re.split(r"[\r\n]+", text):
		n = _parse_share_link(line)
		if n:
			nodes.append(n)
	return nodes


def _vless_to_xray_outbound(node: NodeLink) -> dict[str, Any]:
	p = node.params
	network = p.get("type", "tcp")
	security = p.get("security", "none")
	user: dict[str, Any] = {
		"id": node.uuid,
		"encryption": p.get("encryption", "none"),
	}
	if p.get("flow"):
		user["flow"] = p["flow"]

	out: dict[str, Any] = {
		"tag": "proxy",
		"protocol": "vless",
		"settings": {
			"vnext": [
				{
					"address": node.host,
					"port": node.port,
					"users": [user],
				}
			]
		},
		"streamSettings": {"network": network},
	}

	ss = out["streamSettings"]
	if security == "reality":
		ss["security"] = "reality"
		ss["realitySettings"] = {
			"serverName": p.get("sni") or p.get("host", ""),
			"fingerprint": p.get("fp", "chrome"),
			"publicKey": p.get("pbk", ""),
			"shortId": p.get("sid", ""),
		}
		if p.get("spx"):
			ss["realitySettings"]["spiderX"] = p["spx"]
	elif security == "tls":
		ss["security"] = "tls"
		ss["tlsSettings"] = {
			"serverName": p.get("sni") or node.host,
			"fingerprint": p.get("fp", "chrome"),
			"allowInsecure": p.get("allowInsecure", "0") == "1",
		}
	else:
		ss["security"] = "none"

	if network == "ws":
		ss["wsSettings"] = {
			"path": p.get("path", "/"),
			"headers": {"Host": p.get("host", p.get("sni", node.host))},
		}
	elif network == "grpc":
		ss["grpcSettings"] = {
			"serviceName": p.get("serviceName", ""),
		}
	elif network in ("xhttp", "splithttp"):
		ss["network"] = "xhttp"
		ss["xhttpSettings"] = {
			"path": p.get("path", "/"),
			"mode": p.get("mode", "auto"),
		}

	return out


def _build_xray_config(outbound: dict[str, Any], socks_port: int) -> dict[str, Any]:
	return {
		"log": {"loglevel": "warning"},
		"inbounds": [
			{
				"tag": "socks-in",
				"port": socks_port,
				"listen": "127.0.0.1",
				"protocol": "socks",
				"settings": {"udp": True},
			}
		],
		"outbounds": [
			outbound,
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "block", "protocol": "blackhole"},
		],
		"routing": {
			"rules": [
				{
					"type": "field",
					"inboundTag": ["socks-in"],
					"outboundTag": "proxy",
				}
			]
		},
	}


def find_xray(explicit: str | None) -> Path | None:
	if explicit:
		p = Path(explicit)
		if p.is_file():
			return p
	if shutil.which("xray"):
		return Path(shutil.which("xray"))  # type: ignore[arg-type]
	for candidate in (
		VPN_DIR / "xray" / "xray.exe",
		VPN_DIR / "xray" / "xray",
		VPN_DIR / "xray.exe",
	):
		if candidate.is_file():
			return candidate
	return None


def _curl_via_socks(socks_port: int, url: str, timeout: float) -> tuple[bool, float, str | None]:
	curl = shutil.which("curl") or shutil.which("curl.exe")
	if not curl:
		return False, 0.0, "curl не найден (нужен для пробы через SOCKS)"
	proxy = f"socks5h://127.0.0.1:{socks_port}"
	cmd = [
		curl,
		"-x",
		proxy,
		"-m",
		str(int(max(3, timeout))),
		"-s",
		"-o",
		"NUL" if os.name == "nt" else "/dev/null",
		"-w",
		"%{http_code} %{time_total}",
		url,
	]
	try:
		t0 = time.perf_counter()
		out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2)
		elapsed = (time.perf_counter() - t0) * 1000.0
		if out.returncode != 0:
			err = (out.stderr or out.stdout or "").strip() or f"curl exit {out.returncode}"
			return False, elapsed, err
		parts = (out.stdout or "").strip().split()
		if not parts:
			return False, elapsed, "пустой ответ curl"
		code = int(parts[0])
		ok = code in (200, 204)
		if len(parts) >= 2:
			elapsed = float(parts[1]) * 1000.0
		return ok, elapsed, None if ok else f"HTTP {code}"
	except (subprocess.TimeoutExpired, OSError) as exc:
		return False, 0.0, str(exc)


def _get_exit_ip(socks_port: int, timeout: float) -> str | None:
	ok, _, err = _curl_via_socks(socks_port, IP_URL, timeout)
	if not ok:
		return None
	curl = shutil.which("curl") or shutil.which("curl.exe")
	if not curl:
		return None
	try:
		out = subprocess.run(
			[curl, "-x", f"socks5h://127.0.0.1:{socks_port}", "-m", "8", "-s", IP_URL],
			capture_output=True,
			text=True,
			timeout=timeout + 2,
		)
		if out.returncode == 0:
			return (out.stdout or "").strip()
	except (subprocess.TimeoutExpired, OSError):
		pass
	return None


def test_node(
	node: NodeLink,
	xray: Path,
	socks_port: int,
	startup_wait: float,
	probe_timeout: float,
	fetch_ip: bool,
) -> NodeResult:
	base = NodeResult(node.name, node.host, node.port, node.scheme, False, None, None, None)
	try:
		outbound = _vless_to_xray_outbound(node)
	except (KeyError, ValueError) as exc:
		return NodeResult(
			node.name, node.host, node.port, node.scheme,
			False, None, None, str(exc), True, "parse",
		)

	cfg = _build_xray_config(outbound, socks_port)
	fd, cfg_path = tempfile.mkstemp(suffix=".json", prefix="xray_test_")
	os.close(fd)
	proc: subprocess.Popen[Any] | None = None
	try:
		with open(cfg_path, "w", encoding="utf-8") as f:
			json.dump(cfg, f, ensure_ascii=False)
		proc = subprocess.Popen(
			[str(xray), "run", "-c", cfg_path],
			stdout=subprocess.DEVNULL,
			stderr=subprocess.DEVNULL,
		)
		time.sleep(startup_wait)
		if proc.poll() is not None:
			return NodeResult(
				node.name, node.host, node.port, node.scheme,
				False, None, None, "xray завершился сразу (неверный конфиг?)",
			)
		ok, ms, err = _curl_via_socks(socks_port, PROBE_URL, probe_timeout)
		exit_ip = _get_exit_ip(socks_port, probe_timeout) if ok and fetch_ip else None
		return NodeResult(node.name, node.host, node.port, node.scheme, ok, ms, exit_ip, err)
	finally:
		if proc and proc.poll() is None:
			proc.terminate()
			try:
				proc.wait(timeout=3)
			except subprocess.TimeoutExpired:
				proc.kill()
		try:
			os.remove(cfg_path)
		except OSError:
			pass


def _pick_free_port(base: int) -> int:
	for port in range(base, base + 500):
		with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
			try:
				s.bind(("127.0.0.1", port))
				return port
			except OSError:
				continue
	raise RuntimeError("не найден свободный порт для SOCKS")


def load_sub_url(args: argparse.Namespace) -> str:
	if args.sub:
		return args.sub.strip()
	if args.sub_file:
		return Path(args.sub_file).read_text(encoding="utf-8").strip()
	if os.environ.get("VPN_SUB_URL"):
		return os.environ["VPN_SUB_URL"].strip()
	for path in (SECRETS_FILE, VPN_DIR / "vpn_secrets.local.txt.example"):
		if path.is_file():
			for ln in path.read_text(encoding="utf-8").splitlines():
				ln = ln.strip()
				if ln and not ln.startswith("#") and ln.startswith("http"):
					return ln
	raise ValueError(
		f"Укажите URL: --sub, VPN_SUB_URL или {SECRETS_FILE.name}"
	)


def main() -> int:
	parser = argparse.ArgumentParser(description="Автотест нод подписки через Xray")
	parser.add_argument("--sub", help="URL подписки (лучше не в чат, а в vpn_secrets.local.txt)")
	parser.add_argument("--sub-file", help="Файл с URL")
	parser.add_argument("--xray", help="Путь к xray.exe")
	parser.add_argument("--timeout", type=float, default=15.0, help="Таймаут загрузки подписки")
	parser.add_argument("--probe-timeout", type=float, default=12.0, help="Таймаут HTTP-пробы")
	parser.add_argument("--startup-wait", type=float, default=2.5, help="Сек после старта xray")
	parser.add_argument("--workers", type=int, default=1, help="Параллельных тестов (1=последовательно)")
	parser.add_argument("--max-nodes", type=int, default=0, help="Лимит нод (0=все)")
	parser.add_argument("--filter", dest="name_filter", default="", help="Подстрока в имени ноды")
	parser.add_argument("--network-label", default="", help="Метка сети: home, work, tbank")
	parser.add_argument("--no-ip", action="store_true", help="Не запрашивать exit IP")
	parser.add_argument("-o", "--output", default="", help="JSON отчёт")
	args = parser.parse_args()

	try:
		if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
			sys.stdout.reconfigure(encoding="utf-8")
	except AttributeError:
		pass

	xray = find_xray(args.xray)
	if not xray:
		print(
			"Xray не найден.\n"
			"  1) Скачайте Windows xray-core: https://github.com/XTLS/Xray-core/releases\n"
			"  2) Положите xray.exe в vpn_check/xray/xray.exe или добавьте в PATH\n",
			file=sys.stderr,
		)
		return 2

	try:
		sub_url = load_sub_url(args)
	except ValueError as exc:
		print(exc, file=sys.stderr)
		return 2

	print(f"Xray: {xray}")
	print(f"Сеть: {args.network_label or '(не указана)'}")
	print("Загрузка подписки...")
	try:
		raw = _fetch_subscription(sub_url, args.timeout)
	except (urllib.error.URLError, ValueError, TimeoutError) as exc:
		print(f"Ошибка подписки: {exc}", file=sys.stderr)
		return 1

	nodes = _extract_nodes(raw)
	if args.name_filter:
		nodes = [n for n in nodes if args.name_filter.lower() in n.name.lower()]
	if args.max_nodes > 0:
		nodes = nodes[: args.max_nodes]

	if not nodes:
		print("VLESS-нод в подписке не найдено (или только happ:// / Clash JSON).", file=sys.stderr)
		return 1

	print(f"Нод к тесту: {len(nodes)} (workers={args.workers})\n")

	from vpn_progress import Progress

	results: list[NodeResult] = []
	port_base = DEFAULT_SOCKS_PORT
	prog = Progress(len(nodes), title="vpn_sub_autotest")

	def run_one(idx_node: tuple[int, NodeLink]) -> NodeResult:
		idx, node = idx_node
		port = _pick_free_port(port_base + (idx % 400) * 10)
		return test_node(
			node, xray, port, args.startup_wait, args.probe_timeout, not args.no_ip
		)

	if args.workers <= 1:
		for i, node in enumerate(nodes):
			prog.status(f"{node.name[:45]} — запуск Xray (таймаут до {args.probe_timeout:.0f}s)…")
			r = run_one((i, node))
			results.append(r)
			status = "OK" if r.ok else ("SKIP" if r.skipped else "FAIL")
			lat = f"{r.latency_ms:.0f} ms" if r.latency_ms else "—"
			prog.step(f"{node.name[:40]} {status} {lat}")
	else:
		with ThreadPoolExecutor(max_workers=args.workers) as pool:
			futs = {pool.submit(run_one, (i, n)): n for i, n in enumerate(nodes)}
			for fut in as_completed(futs):
				r = fut.result()
				results.append(r)
				status = "OK" if r.ok else "FAIL"
				print(f"  {r.name}: {status}")

	ok_nodes = [r for r in results if r.ok]
	ok_nodes.sort(key=lambda x: x.latency_ms or 99999)
	fail = [r for r in results if not r.ok and not r.skipped]

	print("\n=== Итог ===")
	print(f"  OK: {len(ok_nodes)} / {len(results)}")
	if ok_nodes:
		print("  Топ-5:")
		for r in ok_nodes[:5]:
			print(f"    • {r.name}  {r.latency_ms:.0f} ms  IP={r.exit_ip or '?'}")
	if fail:
		print(f"  FAIL: {len(fail)}")

	report = {
		"utc": datetime.now(timezone.utc).isoformat(),
		"network_label": args.network_label,
		"xray": str(xray),
		"total": len(results),
		"ok_count": len(ok_nodes),
		"results": [asdict(r) for r in results],
		"top_ok": [asdict(r) for r in ok_nodes[:10]],
	}
	out_path = args.output or f"vpn_autotest_{args.network_label or 'run'}.json"
	out_file = Path(out_path)
	if not out_file.is_absolute():
		out_file = VPN_DIR / out_file.name
	out_file.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
	prog.finish(f"отчёт {out_file.name}")
	return 0 if ok_nodes else 1


if __name__ == "__main__":
	raise SystemExit(main())
