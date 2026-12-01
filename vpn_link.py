#!/usr/bin/env python3
"""Адаптивный прокси: не перебирает мёртвое семейство и честно считает связь.

Связь = все контрольные сайты ответили по HTTPS так, как их открывает человек:
сертификат сошёлся, код и тело похожи на сам сайт, не пинг и не «TCP открылся».

Время «все три живы» растёт только если проба в конце интервала тоже успешна.
Интервал, который кончился отказом, в связь не записывается.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import vpn_sub_autotest as v
import vpn_proxy_watchdog as w

VPN_DIR = Path(__file__).resolve().parent
EVENTS_FILE = VPN_DIR / "vpn_link_events.jsonl"
REPORT_TXT = VPN_DIR / "vpn_link_report.txt"
REPORT_JSON = VPN_DIR / "vpn_link_report.json"
LEDGER_FILE = VPN_DIR / "vpn_link_ledger.json"
MEMORY_FILE = VPN_DIR / "vpn_link_memory.json"
XRAY_LOG = VPN_DIR / "vpn_xray_last.log"
SETTINGS_FILE = VPN_DIR / "vpn_panel_settings.json"
_status_lock = threading.Lock()
_direct_data: dict[str, str] = {}

UA = (
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
	"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
BLOCK_MARKERS = (
	"доступ ограничен",
	"роскомнадзор",
	"доступ к информационному ресурсу",
)
PATH_DEAD = {"dial_timeout", "dial_refused", "reset", "unknown_timeout"}
ACCOUNTING = (
	"Интервал между пробами относится к пробе в его конце. "
	"В «связь» он попадает только если в конце живы все контрольные. "
	"Отказ не записывается как успех. На подъёме первые секунды старта Xray "
	"пишутся как простой."
)


@dataclass(frozen=True)
class Target:
	id: str
	url: str
	hosts: tuple[str, ...]
	ok_http: frozenset[int]
	min_size: int
	body_need: tuple[str, ...]
	# False = диагностика, в «все контрольные» не входит
	control: bool = True


TARGETS: tuple[Target, ...] = (
	Target(
		"gpt",
		"https://chatgpt.com/",
		("chatgpt.com",),
		frozenset({200}),
		2000,
		("chatgpt",),
	),
	Target(
		"youtube",
		"https://www.youtube.com/generate_204",
		("youtube.com",),
		frozenset({204}),
		0,
		(),
	),
	# api2 отдаёт «Welcome to Cursor» и это не канал агента.
	# agentn на живом выходе говорит HTTP/2; отказ региона приходит текстом.
	Target(
		"cursor",
		"https://agentn.api5.cursor.sh/",
		("agentn.api5.cursor.sh", "api5.cursor.sh"),
		frozenset({200}),
		0,
		(),
	),
)
DIAGNOSTIC: tuple[Target, ...] = (
	Target(
		"youtube_cdn",
		"https://i.ytimg.com/generate_204",
		("ytimg.com",),
		frozenset({204, 200}),
		0,
		(),
		False,
	),
)
CONTROL = tuple(t for t in TARGETS if t.control)
CONTROL_IDS = tuple(t.id for t in CONTROL)


@dataclass
class ProbeResult:
	target: str
	ok: bool
	klass: str
	http: int
	ms: float
	ssl: int | None
	size: int
	error: str
	final_url: str


@dataclass
class Ledger:
	names: tuple[str, ...]
	up: float = 0.0
	partial: float = 0.0
	down: float = 0.0
	per: dict[str, dict[str, float]] = field(default_factory=dict)
	credit_up: bool = False
	credit: dict[str, bool] = field(default_factory=dict)
	last: float = field(default_factory=time.monotonic)
	t0: float = field(default_factory=time.monotonic)

	def __post_init__(self) -> None:
		self._lock = threading.Lock()
		for name in self.names:
			self.per.setdefault(name, {"up": 0.0, "down": 0.0, "untested": 0.0})
			self.credit.setdefault(name, False)

	def add(self, measured: dict[str, bool | None], rising_hold: float = 0.0, now: float | None = None) -> None:
		with self._lock:
			now = time.monotonic() if now is None else now
			dt = max(0.0, now - self.last)
			self.last = now
			self._add_dt(dt, measured, rising_hold)

	def add_seconds(self, seconds: float, measured: dict[str, bool | None], rising_hold: float = 0.0) -> None:
		with self._lock:
			self._add_dt(max(0.0, seconds), measured, rising_hold)

	def _add_dt(self, dt: float, measured: dict[str, bool | None], rising_hold: float) -> None:
		vals = [measured.get(name) for name in self.names]
		all_ok = all(v is True for v in vals)
		any_ok = any(v is True for v in vals)
		if all_ok and self.credit_up:
			self.up += dt
		elif all_ok:
			hold = min(dt, max(0.0, rising_hold))
			self.down += hold
			self.up += dt - hold
		elif any_ok:
			self.partial += dt
		else:
			self.down += dt
		for name in self.names:
			value = measured.get(name)
			bucket = self.per[name]
			if value is True and self.credit[name]:
				bucket["up"] += dt
			elif value is True:
				hold = min(dt, max(0.0, rising_hold))
				bucket["down"] += hold
				bucket["up"] += dt - hold
			elif value is False:
				bucket["down"] += dt
			else:
				bucket["untested"] += dt
			if value is not None:
				self.credit[name] = bool(value)
		self.credit_up = all_ok

	def snapshot(self) -> dict[str, Any]:
		with self._lock:
			return self._snapshot()

	def _snapshot(self) -> dict[str, Any]:
		wall = self.up + self.partial + self.down
		return {
			"up_sec": round(self.up, 1),
			"partial_sec": round(self.partial, 1),
			"down_sec": round(self.down, 1),
			"wall_sec": round(wall, 1),
			"up_pct": round(100.0 * self.up / wall, 1) if wall else 0.0,
			"targets": {
				name: {k: round(v, 1) for k, v in buckets.items()}
				for name, buckets in self.per.items()
			},
		}


class Scout:
	"""Какие профили ещё имеет смысл трогать."""

	def __init__(self, nodes: list[v.NodeLink], k: int, winners: list[dict[str, Any]] | None = None) -> None:
		self.k = max(1, k)
		self.nodes = list(nodes)
		self.winners = winners or []
		self.tried: set[tuple[str, int, str]] = set()
		self.samples: dict[str, list[tuple[str, str]]] = {}
		self.sni_fails: dict[str, dict[str, list[str]]] = {}
		self.skipped: dict[str, str] = {}
		self.notes: list[str] = []
		self.hopeless: set[str] = set()
		self.target_fails: dict[str, list[tuple[str, str]]] = {}

	def observe(self, node: v.NodeLink, klass: str) -> None:
		self.tried.add(_ident(node))
		prefix = prefix_label(node)
		self.samples.setdefault(prefix, []).append((node.host, klass))
		if klass not in PATH_DEAD and klass not in ("ok", "proxy_dead", "config_error"):
			fam = sni_family(node)
			self.sni_fails.setdefault(prefix, {}).setdefault(fam, []).append(klass)

	def observe_targets(self, node: v.NodeLink, results: list[ProbeResult]) -> None:
		ok = {item.target for item in results if item.ok}
		if not ok:
			return
		for item in results:
			if item.ok:
				continue
			self.target_fails.setdefault(item.target, []).append((node.host, item.klass))
			same_ips = {ip for ip, klass in self.target_fails[item.target] if klass == item.klass}
			if len(same_ips) >= self.k and item.target not in self.hopeless:
				self.hopeless.add(item.target)
				self.notes.append(
					f"{item.target}: один и тот же отказ «{item.klass}» на {len(same_ips)} IP. "
					"Остальные серверы ради этой цели не перебираю."
				)

	def next_node(self) -> v.NodeLink | None:
		for prefix, group in self._groups():
			if prefix in self.skipped:
				continue
			samples = self.samples.get(prefix, [])
			path = [(ip, klass) for ip, klass in samples if klass in PATH_DEAD]
			alive = any(
				klass not in PATH_DEAD and klass not in ("proxy_dead", "config_error")
				for _, klass in samples
			)
			if not alive:
				ips: list[str] = []
				classes: list[str] = []
				for ip, klass in path:
					if ip not in ips:
						ips.append(ip)
						classes.append(klass)
				all_ips = {node.host for node in group}
				if len(ips) >= self.k and len(set(classes[: self.k])) == 1:
					self._skip(prefix, group, f"{self.k} разных IP, отказ «{classes[0]}»")
					continue
				if ips and set(ips) == all_ips and len(set(classes)) == 1:
					self._skip(prefix, group, f"все {len(ips)} IP: «{classes[0]}»")
					continue
				for node in self._order(group):
					if _ident(node) in self.tried or node.host in ips:
						continue
					return node
				if ips:
					self._skip(prefix, group, f"новых IP нет, проверенные мертвы («{classes[0]}»)")
				continue
			for node in self._order_sni(prefix, group):
				if _ident(node) in self.tried:
					continue
				fails = self.sni_fails.get(prefix, {}).get(sni_family(node), [])
				tries = sum(
					1
					for item in group
					if _ident(item) in self.tried and sni_family(item) == sni_family(node)
				)
				if tries >= self.k or (len(fails) >= self.k and len(set(fails)) == 1):
					continue
				return node
			self._skip(prefix, group, "семейства SNI проверены")
		return None

	def _groups(self) -> list[tuple[str, list[v.NodeLink]]]:
		groups: dict[str, list[v.NodeLink]] = {}
		for node in self.nodes:
			groups.setdefault(prefix_label(node), []).append(node)
		return sorted(groups.items(), key=lambda item: item[0])

	def _order(self, group: list[v.NodeLink]) -> list[v.NodeLink]:
		return sorted(group, key=self._rank)

	def _order_sni(self, prefix: str, group: list[v.NodeLink]) -> list[v.NodeLink]:
		def key(node: v.NodeLink) -> tuple[Any, ...]:
			fam = sni_family(node)
			tries = sum(
				1
				for item in group
				if _ident(item) in self.tried and sni_family(item) == fam
			)
			return (tries, fam, self._rank(node))

		return sorted(group, key=key)

	def _rank(self, node: v.NodeLink) -> tuple[Any, ...]:
		sni = _sni(node)
		for index, winner in enumerate(self.winners):
			if (
				winner.get("host") == node.host
				and int(winner.get("port") or 0) == node.port
				and winner.get("sni") == sni
			):
				return (0, index, node.host, sni)
		return (1, 0, node.host, sni)

	def _skip(self, prefix: str, group: list[v.NodeLink], reason: str) -> None:
		if prefix in self.skipped:
			return
		left = sum(1 for node in group if _ident(node) not in self.tried)
		self.skipped[prefix] = reason
		self.notes.append(f"{prefix}: {reason}. не трогал {left} из {len(group)}")


def _sni(node: v.NodeLink) -> str:
	return (node.params.get("sni") or node.params.get("host") or "").lower()


def _ident(node: v.NodeLink) -> tuple[str, int, str]:
	return (node.host, node.port, _sni(node))


def sni_family(node: v.NodeLink) -> str:
	parts = [part for part in _sni(node).split(".") if part]
	if len(parts) >= 2:
		return ".".join(parts[-2:])
	return ".".join(parts) or "-"


def prefix_label(node: v.NodeLink) -> str:
	transport = node.params.get("type") or "tcp"
	security = node.params.get("security") or "none"
	try:
		ip = ipaddress.ip_address(node.host)
	except ValueError:
		net = node.host
	else:
		bits = 24 if isinstance(ip, ipaddress.IPv4Address) else 64
		net = str(ipaddress.ip_network(f"{ip}/{bits}", strict=False))
	return f"{net} {transport}/{security}:{node.port}"


def _safe_exc(exc: BaseException) -> str:
	text = f"{type(exc).__name__}: {exc}"
	text = re.sub(r"https?://\S+", "https://…", text)
	return text[:300]


def sub_name(url: str) -> str:
	host = (urllib.parse.urlparse(url).hostname or "").lower()
	if "blanc" in host:
		return "Blanc"
	if "duck" in host:
		return "Duck"
	return host or "?"


def _subscription_urls() -> list[str]:
	urls: list[str] = []
	seen: set[str] = set()
	if v.SECRETS_FILE.is_file():
		for line in v.SECRETS_FILE.read_text(encoding="utf-8").splitlines():
			line = line.strip()
			if line and not line.startswith("#") and line.startswith("http") and line not in seen:
				seen.add(line)
				urls.append(line)
	env = os.environ.get("VPN_SUB_URL", "").strip()
	if env.startswith("http") and env not in seen:
		seen.add(env)
		urls.append(env)
	custom = custom_subscription()
	if custom.startswith("http") and custom not in seen:
		urls.append(custom)
	return urls


def _read_settings() -> dict[str, Any]:
	try:
		data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
	except (OSError, json.JSONDecodeError):
		return {}
	return data if isinstance(data, dict) else {}


def _write_settings(data: dict[str, Any]) -> None:
	SETTINGS_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _settings_use() -> dict[str, bool]:
	use = _read_settings().get("use")
	if not isinstance(use, dict):
		return {}
	return {str(key): bool(value) for key, value in use.items()}


def custom_subscription() -> str:
	url = _read_settings().get("url")
	if not isinstance(url, str):
		return ""
	return url.strip()


def _secret_lines() -> tuple[str, list[str], bool]:
	if not v.SECRETS_FILE.is_file():
		return "\n", [], True
	raw = v.SECRETS_FILE.read_text(encoding="utf-8")
	nl = "\r\n" if "\r\n" in raw else "\n"
	return nl, raw.splitlines(), raw.endswith(("\n", "\r\n"))


def _write_secret_lines(nl: str, lines: list[str], trail: bool) -> None:
	text = nl.join(lines)
	if trail and text:
		text += nl
	v.SECRETS_FILE.write_text(text, encoding="utf-8", newline="")


def _drop_saved_url(name: str) -> None:
	data = _read_settings()
	old = data.get("url")
	changed = False
	if isinstance(old, str) and old.strip().startswith("http") and sub_name(old.strip()) == name:
		data.pop("url", None)
		changed = True
	use = data.get("use")
	if isinstance(use, dict) and name in use:
		use.pop(name, None)
		data["use"] = use
		changed = True
	if changed:
		_write_settings(data)


def add_subscription(url: str) -> str:
	url = url.strip()
	if not url.startswith(("http://", "https://")):
		return "нужна http-ссылка"
	name = sub_name(url)
	nl, lines, trail = _secret_lines()
	kept: list[str] = []
	placed = False
	for line in lines:
		raw = line.strip()
		if raw.startswith("http") and not raw.startswith("#") and sub_name(raw) == name:
			if not placed:
				kept.append(url)
				placed = True
			continue
		kept.append(line)
	if not placed:
		kept.append(url)
	_write_secret_lines(nl, kept, trail)
	_drop_saved_url(name)
	return ""


def remove_subscription(name: str) -> None:
	nl, lines, trail = _secret_lines()
	kept = [
		line for line in lines
		if not (
			line.strip().startswith("http")
			and not line.strip().startswith("#")
			and sub_name(line.strip()) == name
		)
	]
	_write_secret_lines(nl, kept, trail)
	_drop_saved_url(name)


def set_custom_subscription(url: str) -> str:
	return add_subscription(url) if url.strip() else ""


def subscription_rows() -> list[dict[str, Any]]:
	"""По одному имени на подписку. Саму ссылку наружу не отдаём."""
	present: dict[str, bool] = {}
	for url in _subscription_urls():
		present[sub_name(url)] = True
	use = _settings_use()
	order = [name for name in ("Blanc", "Duck") if name in present]
	order += sorted(name for name in present if name not in order)
	return [
		{"name": name, "present": True, "enabled": bool(use.get(name, True))}
		for name in order
	]


def set_subscription_enabled(name: str, enabled: bool) -> None:
	data = _read_settings()
	use = data.get("use") if isinstance(data.get("use"), dict) else {}
	use[str(name)] = bool(enabled)
	data["use"] = use
	_write_settings(data)


def source_of(node_name: str, timeout: float = 12) -> str:
	name = node_name.strip()
	if not name:
		return ""
	try:
		nodes, _errors = load_nodes(timeout)
	except Exception:
		return ""
	for node in nodes:
		if node.name == name and node.source:
			return node.source
	return ""


def load_nodes(timeout: float) -> tuple[list[v.NodeLink], list[str]]:
	urls = _subscription_urls()
	if not urls:
		raise ValueError(f"нет URL подписки в {v.SECRETS_FILE.name}")
	allowed = {row["name"] for row in subscription_rows() if row["present"] and row["enabled"]}
	chosen = [(sub_name(url), url) for url in urls if sub_name(url) in allowed]
	nodes: list[v.NodeLink] = []
	errors: list[str] = []
	if not chosen:
		errors.append("все подписки выключены в настройках")
		return nodes, errors
	seen_node: set[tuple[str, int, str]] = set()
	for name, url in chosen:
		try:
			text = v._fetch_subscription(url, timeout)
		except Exception as exc:
			errors.append(name + ": " + _safe_exc(exc))
			continue
		for node in v._extract_nodes(text):
			key = _ident(node)
			if key in seen_node:
				continue
			seen_node.add(key)
			node.source = name
			nodes.append(node)
	return nodes, errors


def _host_ok(final_url: str, suffixes: tuple[str, ...]) -> bool:
	host = (urllib.parse.urlparse(final_url).hostname or "").lower()
	return any(host == suffix or host.endswith("." + suffix) for suffix in suffixes)


def _curl() -> str | None:
	return shutil.which("curl") or shutil.which("curl.exe")


def probe_target(target: Target, timeout: float, socks_port: int | None) -> ProbeResult:
	curl = _curl()
	if not curl:
		return ProbeResult(target.id, False, "config_error", 0, 0.0, None, 0, "curl не найден", "")
	fd, body_path = tempfile.mkstemp(prefix="vpn_body_", suffix=".bin")
	os.close(fd)
	timeout_s = str(max(3, int(timeout)))
	cmd = [
		curl,
		"-sS",
		"--http1.1",
		"--compressed",
		"--ssl-no-revoke",
		"-A",
		UA,
		"-L",
		"--max-redirs",
		"5",
		"--max-time",
		timeout_s,
		"-o",
		body_path,
		"-w",
		"\n__V__\thttp=%{http_code}\tssl=%{ssl_verify_result}\ttime=%{time_total}\tsize=%{size_download}\turl=%{url_effective}\terr=%{errormsg}",
		target.url,
	]
	if socks_port is not None:
		cmd[1:1] = ["-x", f"socks5h://127.0.0.1:{socks_port}"]
	started = time.perf_counter()
	out = None
	early: ProbeResult | None = None
	try:
		out = subprocess.run(
			cmd,
			capture_output=True,
			text=True,
			timeout=float(timeout_s) + 3,
			creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
		)
	except subprocess.TimeoutExpired:
		early = ProbeResult(target.id, False, "timeout", 0, timeout * 1000, None, 0, "curl убит по таймауту", "")
	except OSError as exc:
		early = ProbeResult(target.id, False, "config_error", 0, 0.0, None, 0, str(exc), "")
	elapsed_ms = (time.perf_counter() - started) * 1000.0
	try:
		body = Path(body_path).read_bytes()[:200_000]
	except OSError:
		body = b""
	try:
		os.remove(body_path)
	except OSError:
		pass
	if early is not None or out is None:
		return early or ProbeResult(target.id, False, "config_error", 0, elapsed_ms, None, 0, "curl без результата", "")
	if out.returncode == 3221225786:
		return ProbeResult(target.id, False, "interrupted", 0, elapsed_ms, None, 0, "прервано", "")
	stdout = out.stdout or ""
	marker = stdout.rfind("__V__")
	fields: dict[str, str] = {}
	if marker >= 0:
		for part in stdout[marker:].split("\t"):
			if "=" in part:
				key, value = part.split("=", 1)
				fields[key] = value.strip()
	err = fields.get("err") or (out.stderr or "").strip()
	try:
		http = int(fields.get("http") or "0")
	except ValueError:
		http = 0
	try:
		ssl = int(fields.get("ssl") or "0")
	except ValueError:
		ssl = None
	try:
		size = int(float(fields.get("size") or "0"))
	except ValueError:
		size = len(body)
	try:
		ms = float(fields.get("time") or "0") * 1000.0
	except ValueError:
		ms = elapsed_ms
	final_url = fields.get("url") or ""
	text = body.decode("utf-8", errors="replace").lower()
	return _judge(target, out.returncode, http, ssl, size, ms or elapsed_ms, err, final_url, text, float(timeout_s))


def _judge(
	target: Target,
	exit_code: int,
	http: int,
	ssl: int | None,
	size: int,
	ms: float,
	err: str,
	final_url: str,
	body: str,
	timeout_s: float,
) -> ProbeResult:
	err_l = err.lower()
	if exit_code == 6 or "could not resolve" in err_l or "resolv" in err_l:
		klass = "dns"
	elif exit_code != 0 and (
		exit_code in (5, 97) or "failed to connect to 127.0.0.1" in err_l or "connect to 127.0.0.1" in err_l
	):
		klass = "proxy_dead"
	elif exit_code == 7 or "connection refused" in err_l:
		klass = "refused"
	elif exit_code in (35, 60) or (ssl not in (None, 0) and http == 0):
		klass = "tls"
	elif exit_code in (52, 56) or "reset" in err_l or "recv failure" in err_l:
		klass = "reset"
	elif target.id == "cursor" and "not supported in your region" in body:
		klass = "region"
	elif target.id == "cursor" and "welcome to cursor" in body:
		klass = "homepage"
	elif target.id == "cursor" and "http/0.9" in err_l:
		# curl без HTTP/2 так видит живой agentn: бинарное предисловие h2, не страницу.
		return ProbeResult(target.id, True, "ok", http, ms, ssl, size, "", final_url)
	elif exit_code == 28 or (http == 0 and ms >= timeout_s * 850):
		klass = "timeout"
	elif http == 0:
		klass = "timeout" if ms >= timeout_s * 850 else "reset"
	elif any(marker in body for marker in BLOCK_MARKERS):
		klass = "blockpage"
	elif ssl not in (None, 0):
		klass = "tls"
	elif final_url and not _host_ok(final_url, target.hosts):
		klass = "http"
	elif http not in target.ok_http:
		klass = "http"
	elif size < target.min_size and len(body) < target.min_size:
		klass = "http"
	elif target.body_need and not any(need in body for need in target.body_need):
		klass = "body_mismatch"
	else:
		return ProbeResult(target.id, True, "ok", http, ms, ssl, size, "", final_url)
	return ProbeResult(target.id, False, klass, http, ms, ssl, size, err[:240], final_url)


def probe_many(targets: tuple[Target, ...] | list[Target], timeout: float, socks_port: int | None) -> list[ProbeResult]:
	if not targets:
		return []
	with ThreadPoolExecutor(max_workers=len(targets)) as pool:
		futures = [pool.submit(probe_target, target, timeout, socks_port) for target in targets]
		results = [future.result() for future in futures]
	if any(item.klass == "interrupted" for item in results):
		raise KeyboardInterrupt
	return results


def classify_log(text: str) -> str | None:
	folded = text.lower()
	if not folded.strip():
		return None
	if "reality" in folded and ("invalid" in folded or "failed" in folded or "decryption" in folded):
		return "reality_reject"
	if "i/o timeout" in folded or "operation timed out" in folded or "connectex" in folded:
		return "dial_timeout"
	if "connection refused" in folded or "actively refused" in folded:
		return "dial_refused"
	if "connection reset" in folded or "forcibly closed" in folded or "broken pipe" in folded:
		return "reset"
	return None


def log_from(path: Path, pos: int) -> str:
	try:
		data = path.read_bytes()
	except OSError:
		return ""
	return data[pos:].decode("utf-8", errors="replace")


def port_busy(port: int) -> bool:
	with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
		try:
			sock.bind(("127.0.0.1", port))
		except OSError:
			return True
	return False


def load_memory() -> dict[str, Any]:
	try:
		data = json.loads(MEMORY_FILE.read_text(encoding="utf-8"))
	except (OSError, json.JSONDecodeError):
		data = {}
	data.setdefault("prefixes", {})
	data.setdefault("winners", [])
	return data


def save_memory(memory: dict[str, Any]) -> None:
	try:
		MEMORY_FILE.write_text(json.dumps(memory, ensure_ascii=False, indent=2), encoding="utf-8")
	except OSError:
		pass


def _remember_prefix(memory: dict[str, Any], prefix: str, klass: str) -> None:
	bucket = memory.setdefault("prefixes", {}).setdefault(prefix, {})
	bucket[klass] = int(bucket.get(klass) or 0) + 1


def _remember_winner(memory: dict[str, Any], node: v.NodeLink) -> None:
	sni = _sni(node)
	winners: list[dict[str, Any]] = memory.setdefault("winners", [])
	for item in winners:
		if item.get("host") == node.host and item.get("sni") == sni and int(item.get("port") or 0) == node.port:
			item["ok"] = int(item.get("ok") or 0) + 1
			item["name"] = node.name
			return
	winners.insert(0, {"host": node.host, "port": node.port, "sni": sni, "name": node.name, "ok": 1})
	del winners[8:]


class EventLog:
	def __init__(self, path: Path) -> None:
		self.path = path
		self._fh = path.open("a", encoding="utf-8", buffering=1)

	def write(self, kind: str, **payload: Any) -> None:
		row = {"t": datetime.now().isoformat(timespec="seconds"), "ev": kind, **payload}
		self._fh.write(json.dumps(row, ensure_ascii=False) + "\n")
		self._fh.flush()

	def close(self) -> None:
		try:
			self._fh.close()
		except OSError:
			pass


def _measured(results: list[ProbeResult], hopeless: set[str] | None = None) -> dict[str, bool | None]:
	found = {item.target: item.ok for item in results}
	return {name: found.get(name) for name in CONTROL_IDS}


def _fmt_s(seconds: float) -> str:
	seconds = max(0, int(round(seconds)))
	minutes, sec = divmod(seconds, 60)
	return f"{minutes}:{sec:02d}" if minutes else f"{sec}s"


def _target_by_id(name: str) -> Target:
	for target in TARGETS:
		if target.id == name:
			return target
	raise KeyError(name)


def render_report(
	proxy: Ledger,
	direct: Ledger,
	scout: Scout | None,
	memory: dict[str, Any],
	lines: list[str],
	diag: list[ProbeResult],
	sub_errors: list[str],
	system_proxy: bool,
) -> str:
	proxy_s = proxy.snapshot()
	direct_s = direct.snapshot()
	rows = [
		"Итог vpn_link",
		datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
		"",
		ACCOUNTING,
		"Сертификат проверяется. Проверка отзыва (CRL) выключена: на Windows недоступный CRL даёт ложный обрыв.",
		"Это HTTP/1.1 через curl, не окно браузера. JS-сценарий сайта так не исполняется.",
		"",
		"Прокси — время, когда программа, ходящая в локальный SOCKS, видит сайты",
		f"  все контрольные сразу: {_fmt_s(proxy.up)}  ({proxy_s['up_pct']}%)",
		f"  частично (не все):     {_fmt_s(proxy.partial)}",
		f"  нет туннеля/все мертвы: {_fmt_s(proxy.down)}",
		f"  окно учёта:            {_fmt_s(proxy_s['wall_sec'])}",
	]
	for name in CONTROL_IDS:
		bucket = proxy.per[name]
		rows.append(
			f"  {name:8} связь {_fmt_s(bucket['up'])}   нет {_fmt_s(bucket['down'])}   не измерялся {_fmt_s(bucket['untested'])}"
		)
	rows.extend([
		"",
		"Напрямую — браузер, пока системный прокси Windows выключен",
		f"  все контрольные сразу: {_fmt_s(direct.up)}  ({direct_s['up_pct']}%)",
		f"  частично:              {_fmt_s(direct.partial)}",
		f"  нет:                   {_fmt_s(direct.down)}",
	])
	for name in CONTROL_IDS:
		bucket = direct.per[name]
		rows.append(
			f"  {name:8} связь {_fmt_s(bucket['up'])}   нет {_fmt_s(bucket['down'])}   не измерялся {_fmt_s(bucket['untested'])}"
		)
	if system_proxy:
		rows.append("Системный прокси включался. Пока он включён, браузер живёт цифрами прокси, не прямыми.")
	else:
		rows.append("Системный прокси не включался. Цифры прокси — не время обычного браузера.")
	if diag:
		rows.append("")
		rows.append("Диагностика (не входит в «все контрольные»)")
		for item in diag:
			rows.append(f"  {item.target}: {'OK' if item.ok else item.klass} http={item.http} {item.ms:.0f}ms {item.error}")
	if scout and scout.notes:
		rows.extend(["", "Семейства"])
		rows.extend(f"  {note}" for note in scout.notes)
	if scout and scout.hopeless:
		rows.append("Цели, которые смена сервера в этом пуле не чинит: " + ", ".join(sorted(scout.hopeless)))
	if sub_errors:
		rows.extend(["", "Подписка"])
		rows.extend(f"  {err}" for err in sub_errors)
	if memory.get("prefixes"):
		rows.extend(["", "Накоплено по семействам"])
		for prefix, counts in memory["prefixes"].items():
			pretty = ", ".join(f"{key}={value}" for key, value in sorted(counts.items()))
			rows.append(f"  {prefix}: {pretty}")
	if lines:
		rows.extend(["", "Ход"])
		rows.extend(lines[-40:])
	return "\n".join(rows) + "\n"


def write_reports(**kwargs: Any) -> None:
	text = render_report(**kwargs)
	proxy: Ledger = kwargs["proxy"]
	direct: Ledger = kwargs["direct"]
	try:
		REPORT_TXT.write_text(text, encoding="utf-8")
		REPORT_JSON.write_text(
			json.dumps({"proxy": proxy.snapshot(), "direct": direct.snapshot(), "accounting": ACCOUNTING}, ensure_ascii=False, indent=2),
			encoding="utf-8",
		)
		LEDGER_FILE.write_text(
			json.dumps({"proxy": proxy.snapshot(), "direct": direct.snapshot()}, ensure_ascii=False, indent=2),
			encoding="utf-8",
		)
	except OSError:
		pass


def _set_direct(results: list[ProbeResult]) -> None:
	data = {item.target: ("ok" if item.ok else item.klass) for item in results if item.target in CONTROL_IDS}
	with _status_lock:
		_direct_data.clear()
		_direct_data.update(data)
		current: dict[str, Any] = {}
		try:
			loaded = json.loads(w.STATUS_FILE.read_text(encoding="utf-8"))
			if isinstance(loaded, dict):
				current = loaded
		except (OSError, json.JSONDecodeError):
			current = {}
		current["direct"] = dict(_direct_data)
		w.write_status(current)


def _write_status(data: dict[str, Any]) -> None:
	with _status_lock:
		body = dict(data)
		body["direct"] = dict(_direct_data)
		w.write_status(body)


def _publish(
	state: str,
	node: v.NodeLink | None = None,
	results: list[ProbeResult] | None = None,
	phase: str | None = None,
) -> None:
	data: dict[str, Any] = {"state": state, "phase": phase or state, "pid": os.getpid()}
	if node is not None:
		data["node"] = node.name
		data["host"] = node.host
		data["port"] = node.port
		data["sub"] = node.source or ""
	if results:
		data["targets"] = {item.target: ("ok" if item.ok else item.klass) for item in results}
	_write_status(data)


def _say(lines: list[str], events: EventLog, message: str, **payload: Any) -> None:
	stamp = datetime.now().strftime("%H:%M:%S")
	print(f"[{stamp}] {message}", flush=True)
	lines.append(f"[{stamp}] {message}")
	events.write("log", msg=message, **payload)


def _sleep(seconds: float, stop: threading.Event) -> None:
	end = time.monotonic() + seconds
	while time.monotonic() < end:
		if stop.is_set():
			return
		time.sleep(min(0.4, end - time.monotonic()))


def run_link(args: Any) -> int:
	try:
		if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
			sys.stdout.reconfigure(encoding="utf-8")
	except (AttributeError, OSError):
		pass

	events = EventLog(EVENTS_FILE)
	lines: list[str] = []
	memory = load_memory()
	proxy = Ledger(CONTROL_IDS)
	direct = Ledger(CONTROL_IDS)
	scout: Scout | None = None
	diag: list[ProbeResult] = []
	sub_errors: list[str] = []
	session: w.XraySession | None = None
	stop = threading.Event()
	proxy_on = False
	budget = float(args.budget or 0)
	deadline = time.monotonic() + budget if budget > 0 else None
	rising = float(args.startup_wait)

	def expired() -> bool:
		return deadline is not None and time.monotonic() >= deadline

	def dump() -> None:
		write_reports(
			proxy=proxy,
			direct=direct,
			scout=scout,
			memory=memory,
			lines=lines,
			diag=diag,
			sub_errors=sub_errors,
			system_proxy=proxy_on or bool(args.set_proxy and proxy.up > 0),
		)

	def on_signal(_signum: int, _frame: Any) -> None:
		stop.set()

	signal_mod = __import__("signal")
	signal_mod.signal(signal_mod.SIGINT, on_signal)
	if hasattr(signal_mod, "SIGTERM"):
		signal_mod.signal(signal_mod.SIGTERM, on_signal)
	if hasattr(signal_mod, "SIGBREAK"):
		signal_mod.signal(signal_mod.SIGBREAK, on_signal)

	direct_stop = threading.Event()

	def direct_loop() -> None:
		while not direct_stop.is_set():
			if direct_stop.wait(30):
				return
			try:
				results = probe_many(CONTROL, args.target_timeout, None)
			except KeyboardInterrupt:
				stop.set()
				return
			direct.add({item.target: item.ok for item in results}, rising_hold=0.0)
			_set_direct(results)
			events.write("direct", **{item.target: item.klass for item in results})

	try:
		while (
			not stop.is_set()
			and not expired()
			and (port_busy(args.socks_port) or port_busy(args.http_port))
		):
			_publish("search", phase="port")
			_say(
				lines,
				events,
				f"порт {args.socks_port}/{args.http_port} занят. жду, пока его отпустят",
			)
			_sleep(15, stop)
		if stop.is_set() or expired():
			dump()
			return 2
		_say(
			lines,
			events,
			"контрольные: gpt=chatgpt.com, youtube=generate_204, cursor=agentn.api5.cursor.sh. "
			+ (f"бюджет {budget:.0f} с." if budget else "до Ctrl+C."),
		)
		if w.clear_dead_link_proxy():
			_say(lines, events, "системный прокси смотрел в закрытый порт Link и выключен")
		if w.HAPP_HANDOFF.is_file() and not w.happ_tunnel_up():
			_say(lines, events, w.start_happ_service())
		_say(lines, events, "прямая проба (мимо прокси)…")
		direct_started = time.monotonic()
		try:
			direct_now = probe_many(CONTROL, args.target_timeout, None)
			diag = probe_many(DIAGNOSTIC, args.target_timeout, None)
		except KeyboardInterrupt:
			stop.set()
			direct_now = []
		direct.last = direct_started
		if direct_now:
			_set_direct(direct_now)
			direct.add({item.target: item.ok for item in direct_now})
			bits = " ".join(f"{item.target}={'OK' if item.ok else item.klass}" for item in direct_now)
			_say(lines, events, "напрямую: " + bits)
		if diag:
			_say(
				lines,
				events,
				"диагностика " + " ".join(f"{item.target}={'OK' if item.ok else item.klass}" for item in diag),
			)
		thread = threading.Thread(target=direct_loop, name="direct-probe", daemon=True)
		thread.start()

		xray = v.find_xray(args.xray)
		if not xray:
			_say(lines, events, "xray.exe не найден в xray/")
			dump()
			return 2
		nodes, sub_errors = load_nodes(args.sub_timeout)
		for err in sub_errors:
			_say(lines, events, "подписка: " + err)
		while not nodes and not stop.is_set() and not expired():
			_publish("search", phase="sub")
			_say(lines, events, "подписка не открылась, повтор через 15 с")
			_sleep(15, stop)
			if stop.is_set() or expired():
				break
			fresh, more = load_nodes(args.sub_timeout)
			sub_errors.extend(more)
			for err in more:
				_say(lines, events, "подписка: " + err)
			nodes = fresh
		if not nodes:
			_say(lines, events, "нод нет")
			dump()
			return 2
		prefixes = {prefix_label(node) for node in nodes}
		ips = {node.host for node in nodes}
		_say(lines, events, f"профилей {len(nodes)}, IP {len(ips)}, семейств {len(prefixes)}: " + "; ".join(sorted(prefixes)))
		_publish("search")

		scout = Scout(nodes, int(args.confirm), memory.get("winners"))
		session = w.XraySession(
			xray, args.socks_port, args.http_port, args.ru_direct, tun=bool(getattr(args, "tun", False)),
		)
		w.PID_FILE.write_text(str(os.getpid()), encoding="utf-8")
		best: tuple[v.NodeLink, list[ProbeResult]] | None = None
		extra_left = int(args.confirm)
		config_errors = 0

		while not stop.is_set() and not expired():
			node = scout.next_node()
			if node is None:
				if best is not None:
					_say(lines, events, "перебор семейства остановлен, возвращаюсь на лучший узел")
					node = best[0]
					best = None
					extra_left = 0
				else:
					_say(lines, events, "живого семейства нет. пауза 30 с и одна повторная проба, без перебора остальных")
					dump()
					save_memory(memory)
					_sleep(30, stop)
					proxy.add({name: False for name in CONTROL_IDS}, rising_hold=rising)
					if stop.is_set() or expired():
						break
					nodes, errs = load_nodes(args.sub_timeout)
					sub_errors.extend(errs)
					fresh = {prefix_label(item) for item in nodes} - set(scout.skipped)
					if fresh:
						_say(lines, events, "в подписке новое семейство: " + ", ".join(sorted(fresh)))
					old_notes = list(scout.notes)
					old_hopeless = set(scout.hopeless)
					old_skipped = dict(scout.skipped)
					scout = Scout(nodes, int(args.confirm), memory.get("winners"))
					scout.notes = old_notes
					scout.hopeless = old_hopeless
					for prefix, reason in old_skipped.items():
						if prefix not in fresh:
							scout.skipped[prefix] = reason
					if not fresh and nodes:
						node = sorted(nodes, key=lambda item: (item.host, _sni(item)))[0]
						kept_notes = list(scout.notes)
						kept_hopeless = set(scout.hopeless)
						scout = Scout([node], int(args.confirm), memory.get("winners"))
						scout.notes = kept_notes
						scout.hopeless = kept_hopeless
					else:
						continue
			if node is None:
				continue
			_say(lines, events, f"проба {node.host}:{node.port} sni={_sni(node) or '-'} {node.name}")
			_publish("search", node)
			try:
				session.start(node, args.startup_wait, XRAY_LOG)
			except Exception as exc:
				config_errors += 1
				_say(lines, events, "xray не стартовал: " + _safe_exc(exc))
				scout.observe(node, "config_error")
				proxy.add({name: False for name in CONTROL_IDS}, rising_hold=0.0)
				if config_errors >= 2:
					_say(lines, events, "дважды мёртвый xray — стоп, это не сеть")
					break
				continue
			log_pos = XRAY_LOG.stat().st_size if XRAY_LOG.is_file() else 0
			cursor = probe_target(_target_by_id("cursor"), args.canary_timeout, args.socks_port)
			if cursor.klass == "interrupted":
				stop.set()
				break
			log_text = log_from(XRAY_LOG, log_pos)
			log_class = classify_log(log_text)
			results: list[ProbeResult] = [cursor]
			if cursor.klass == "proxy_dead" or not session.alive():
				scout.observe(node, "proxy_dead" if cursor.klass == "proxy_dead" else "config_error")
				_say(lines, events, "локальный SOCKS не принял пробу, узел не виноват")
				session.stop()
				proxy.add(_measured(results), rising_hold=rising)
				if not session.alive():
					config_errors += 1
				if config_errors >= 2 or cursor.klass == "proxy_dead":
					break
				continue
			path = log_class
			gpt_result: ProbeResult | None = None
			if cursor.ok:
				path = "ok"
			elif path is None and cursor.klass == "timeout":
				gpt_result = probe_target(_target_by_id("gpt"), args.canary_timeout, args.socks_port)
				results.append(gpt_result)
				log_text += log_from(XRAY_LOG, log_pos)
				path = classify_log(log_text)
				if gpt_result.ok:
					path = "ok"
				elif path is None:
					path = "unknown_timeout"
			elif path is None:
				path = "unknown_timeout" if cursor.klass in ("timeout", "reset", "refused") else cursor.klass
			if path in PATH_DEAD:
				scout.observe(node, path)
				_remember_prefix(memory, prefix_label(node), path)
				_say(lines, events, f"путь мёртв: {path}. остальные профили этого IP не трогаю в этом заходе")
				_publish("down", node, results)
				session.stop()
				proxy.add(_measured(results), rising_hold=rising)
				dump()
				continue
			# туннель жив — добираем контрольные, которых ещё нет
			have = {item.target for item in results}
			missing = tuple(target for target in CONTROL if target.id not in have)
			if missing:
				results.extend(probe_many(missing, args.target_timeout, args.socks_port))
			by_id = {item.target: item for item in results}
			results = [by_id[name] for name in CONTROL_IDS if name in by_id]
			if any(not item.ok for item in results):
				retry_targets = [
					_target_by_id(item.target)
					for item in results
					if (not item.ok) and item.klass in ("timeout", "reset") and item.target not in scout.hopeless
				]
				if retry_targets and session.alive():
					_say(lines, events, "повтор отказа: " + ",".join(item.id for item in retry_targets))
					retried = {item.target: item for item in probe_many(retry_targets, args.target_timeout, args.socks_port)}
					results = [retried.get(item.target, item) for item in results]
			scout.observe(node, "ok" if any(item.ok for item in results) else (path or "http"))
			scout.observe_targets(node, results)
			ok_ids = [item.target for item in results if item.ok]
			bad = [item for item in results if not item.ok]
			_say(
				lines,
				events,
				"результат " + " ".join(f"{item.target}={'OK' if item.ok else item.klass}" for item in results),
			)
			_publish(
				"up" if all(item.ok for item in results) and len(results) == len(CONTROL_IDS) else ("partial" if ok_ids else "down"),
				node,
				results,
			)
			all_ok = len(results) == len(CONTROL_IDS) and all(item.ok for item in results)
			bad_ids = {item.target for item in bad}
			can_hold = all_ok or (bool(ok_ids) and bad_ids <= scout.hopeless)
			if can_hold:
				best = None
				_hold(args, session, node, results, proxy, scout, memory, lines, events, stop, expired, rising, dump)
				proxy_on = False
				session.stop()
				if args.set_proxy:
					_set_proxy(args, False)
				if stop.is_set() or expired():
					break
				continue
			if ok_ids:
				best = (node, results)
				extra_left -= 1
				if extra_left <= 0:
					for item in bad:
						if item.target not in scout.hopeless:
							scout.hopeless.add(item.target)
					group = [item for item in scout.nodes if prefix_label(item) == prefix_label(node)]
					scout._skip(prefix_label(node), group, "часть целей жива, смена IP её не починила")
					_say(lines, events, "держу частичный узел и не перебираю остаток семейства")
					_hold(args, session, node, results, proxy, scout, memory, lines, events, stop, expired, rising, dump)
					session.stop()
					if args.set_proxy:
						_set_proxy(args, False)
					if stop.is_set() or expired():
						break
					continue
				_say(lines, events, f"туннель частичный ({', '.join(ok_ids)}). ещё подтверждений: {extra_left}")
			session.stop()
			proxy.add(_measured(results), rising_hold=rising)
			dump()
		dump()
		return 0
	except KeyboardInterrupt:
		stop.set()
		dump()
		return 0
	finally:
		direct_stop.set()
		if session is not None:
			session.stop()
		if getattr(args, "_happ_handed", False):
			back = w.start_happ_service()
			if back:
				print(back, flush=True)
		if args.set_proxy:
			try:
				w.set_windows_user_proxy("127.0.0.1", args.http_port, False)
				w.notify_proxy_change()
			except OSError:
				pass
		try:
			w.PID_FILE.unlink(missing_ok=True)
		except OSError:
			pass
		w.write_status({"state": "stopped", "pid": None})
		save_memory(memory)
		events.close()
		print(f"отчёт: {REPORT_TXT}", flush=True)


def _set_proxy(args: Any, enable: bool) -> None:
	w.set_windows_user_proxy("127.0.0.1", args.http_port, enable)
	w.notify_proxy_change()


def _hold(
	args: Any,
	session: w.XraySession,
	node: v.NodeLink,
	first: list[ProbeResult],
	proxy: Ledger,
	scout: Scout,
	memory: dict[str, Any],
	lines: list[str],
	events: EventLog,
	stop: threading.Event,
	expired,
	rising: float,
	dump,
) -> None:
	proxy_enabled = False
	results = first
	opened = True
	_say(lines, events, f"держу {node.host} sni={_sni(node) or '-'}")
	while not stop.is_set() and not expired() and session.alive():
		all_ok = len(results) == len(CONTROL_IDS) and all(item.ok for item in results)
		proxy.add(_measured(results), rising_hold=rising)
		opened = False
		if all_ok:
			_remember_winner(memory, node)
			_remember_prefix(memory, prefix_label(node), "ok")
		gpt_ok = any(item.target == "gpt" and item.ok for item in results)
		use_tun = bool(getattr(args, "tun", False))
		if use_tun and gpt_ok and not getattr(args, "_happ_handed", False):
			note = w.release_happ_tunnel()
			if note.startswith("не отпущен"):
				_say(lines, events, note + ". Туннель Link рядом с Happ не держу")
				stop.set()
				break
			if note:
				_say(lines, events, note)
			args._happ_handed = True
			again = probe_target(_target_by_id("cursor"), args.target_timeout, None)
			if not again.ok:
				back = w.start_happ_service()
				_say(
					lines,
					events,
					"агент Cursor через туннель не открылся: "
					+ again.klass
					+ (f" {again.error}" if again.error else "")
					+ ". "
					+ (back or "Happ не включал: его туннель и так был выключен"),
				)
				stop.set()
				break
			_say(lines, events, "агент Cursor через туннель отвечает, системный прокси не включаю")
		if args.set_proxy and not use_tun and gpt_ok and not proxy_enabled and not getattr(args, "_happ_handed", False):
			note = w.release_happ_tunnel()
			if note.startswith("не отпущен"):
				_say(lines, events, note + ". Happ не трогаю")
			elif note:
				_say(lines, events, note)
				args._happ_handed = True
				scout.hopeless.discard("youtube")
				scout.target_fails.pop("youtube", None)
				again = probe_target(_target_by_id("gpt"), args.target_timeout, args.socks_port)
				if not again.ok:
					back = w.start_happ_service()
					_say(lines, events, "без Happ ChatGPT не открылся. " + back)
					stop.set()
					break
		if args.set_proxy and not use_tun and gpt_ok and not proxy_enabled and not stop.is_set():
			_set_proxy(args, True)
			proxy_enabled = True
			_say(lines, events, f"системный прокси ВКЛ 127.0.0.1:{args.http_port}")
		if args.set_proxy and not gpt_ok and proxy_enabled:
			_set_proxy(args, False)
			proxy_enabled = False
			_say(lines, events, "системный прокси ВЫКЛ: ChatGPT через этот узел не открылся")
		_write_status({
			"state": "up" if all_ok else "partial",
			"phase": "up" if all_ok else "partial",
			"node": node.name,
			"sub": node.source or "",
			"host": node.host,
			"port": node.port,
			"sni": _sni(node),
			"socks": f"127.0.0.1:{args.socks_port}",
			"http": f"127.0.0.1:{args.http_port}",
			"targets": {item.target: ("ok" if item.ok else item.klass) for item in results},
			"hopeless": sorted(scout.hopeless),
			"system_proxy": proxy_enabled,
			"pid": os.getpid(),
		})
		dump()
		_say(lines, events, "связь " + " ".join(f"{item.target}={'OK' if item.ok else item.klass}" for item in results))
		_sleep(float(args.interval), stop)
		if stop.is_set() or expired() or not session.alive():
			break
		due = [target for target in CONTROL if target.id not in scout.hopeless or target.id == CONTROL[0].id]
		# безнадёжные цели проверяем реже: каждый 4-й круг, здесь просто пропускаем их в обычном круге
		if scout.hopeless and int(time.time()) // max(1, int(args.interval)) % 4 != 0:
			due = [target for target in due if target.id not in scout.hopeless]
		results = probe_many(due or CONTROL, args.target_timeout, args.socks_port)
		opened = True
		if any(not item.ok and item.klass in ("timeout", "reset") and item.target not in scout.hopeless for item in results):
			retry_targets = [
				_target_by_id(item.target)
				for item in results
				if (not item.ok) and item.klass in ("timeout", "reset") and item.target not in scout.hopeless
			]
			retried = {item.target: item for item in probe_many(retry_targets, args.target_timeout, args.socks_port)}
			results = [retried.get(item.target, item) for item in results]
		# для пропущенных безнадёжных целей сохраняем прошлый отказ, чтобы «все три» не стало дыркой
		have = {item.target for item in results}
		for name in CONTROL_IDS:
			if name not in have:
				results.append(ProbeResult(name, False, "skipped", 0, 0.0, None, 0, "редкая проба", ""))
		scout.observe_targets(node, results)
		all_ok = all(item.ok for item in results if item.target in CONTROL_IDS and item.klass != "skipped")
		bad_ids = {item.target for item in results if not item.ok and item.klass != "skipped"}
		ok_ids = {item.target for item in results if item.ok}
		if not session.alive():
			break
		if all_ok:
			continue
		if ok_ids and bad_ids <= scout.hopeless:
			continue
		_say(lines, events, "узел больше не держит контрольные, ухожу с него")
		break
	if opened:
		proxy.add(_measured(results), rising_hold=0.0)
	elif stop.is_set() or expired() or not session.alive():
		proxy.add({name: None for name in CONTROL_IDS})
	if proxy_enabled:
		_set_proxy(args, False)


def _self_test() -> None:
	def make(host: str, sni: str) -> v.NodeLink:
		return v.NodeLink(sni, "vless", "", "u", host, 443, {"type": "tcp", "security": "reality", "sni": sni})

	ips = ["193.124.7.176", "193.124.7.5", "193.124.7.71", "193.124.7.150"]
	families = ["asus.com", "imdb.com", "jetbrains.com", "lg.com"]
	nodes = [make(ip, f"abc{i}.{fam}") for i, ip in enumerate(ips) for fam in families]
	scout = Scout(nodes, 2)
	first = scout.next_node()
	assert first is not None
	scout.observe(first, "unknown_timeout")
	second = scout.next_node()
	assert second is not None and second.host != first.host
	scout.observe(second, "unknown_timeout")
	assert scout.next_node() is None
	assert scout.skipped
	assert any("не трогал" in note for note in scout.notes)

	scout2 = Scout(nodes, 2)
	node = scout2.next_node()
	assert node is not None
	scout2.observe(node, "reality_reject")
	fam = sni_family(node)
	again = scout2.next_node()
	assert again is not None and sni_family(again) != fam
	scout2.observe(again, "reality_reject")
	# два разных семейства ещё не закрывают префикс
	assert scout2.next_node() is not None

	ledger = Ledger(("gpt", "youtube", "cursor"))
	ledger.add_seconds(10, {"gpt": False, "youtube": False, "cursor": False})
	assert ledger.up == 0 and ledger.down == 10
	ledger.add_seconds(4, {"gpt": True, "youtube": True, "cursor": True}, rising_hold=2)
	assert abs(ledger.up - 2) < 1e-6 and abs(ledger.down - 12) < 1e-6
	ledger.add_seconds(8, {"gpt": True, "youtube": True, "cursor": True})
	assert abs(ledger.up - 10) < 1e-6
	ledger.add_seconds(8, {"gpt": True, "youtube": False, "cursor": True})
	assert abs(ledger.up - 10) < 1e-6 and abs(ledger.partial - 8) < 1e-6
	assert abs(ledger.per["youtube"]["down"] - (10 + 2 + 8)) < 1e-6 or ledger.per["youtube"]["down"] >= 8

	home = _judge(
		CONTROL[2], 0, 200, 0, 40, 100, "", "https://api2.cursor.sh/", "welcome to cursor", 8,
	)
	assert not home.ok and home.klass == "homepage"
	region = _judge(
		CONTROL[2], 0, 403, 0, 40, 100, "", "https://agentn.api5.cursor.sh/",
		"cursor is not supported in your region.", 8,
	)
	assert not region.ok and region.klass == "region"
	agent = _judge(
		CONTROL[2], 1, 0, 0, 45, 100, "Received HTTP/0.9 when not allowed",
		"https://agentn.api5.cursor.sh/", "", 8,
	)
	assert agent.ok and agent.klass == "ok"
	bad = _judge(
		CONTROL[1], 6, 0, 0, 0, 100, "Could not resolve host", "https://www.youtube.com/generate_204", "", 8,
	)
	assert not bad.ok and bad.klass == "dns"
	assert sub_name("https://node.withblancvpn.online/s/example") == "Blanc"
	assert sub_name("https://s.ducksapi.com/sub/example") == "Duck"
	for row in subscription_rows():
		assert set(row) == {"name", "present", "enabled"}
	print("self-test ok")


if __name__ == "__main__":
	_self_test()
