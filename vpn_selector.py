#!/usr/bin/env python3
"""Быстрый параллельный выбор и память узлов для LinkVPN (Windows + macOS).

Возможности:
1. Кэш подписок (TTL 45 мин) с фоновым обновлением.
2. Память узлов (EWMA-задержка, последний рабочий, cooldown на упавшие).
3. Один процесс Xray на N SOCKS-портов и параллельный замер всех 3 целей (cursor + gpt + youtube).
4. Выбор самого быстрого полностью рабочего узла + список запасных для автопереключения.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
	sys.path.insert(0, str(ROOT))

import vpn_link
import vpn_sub_autotest as v

CACHE_FILE = ROOT / "vpn_sub_cache.json"
STATS_FILE = ROOT / "vpn_node_stats.json"
SUB_CACHE_TTL_S = 45 * 60
PROBE_BASE_PORT = 18110
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_stats_lock = threading.Lock()
_cache_lock = threading.Lock()
_bg_refresh_running = False


@dataclass
class CandidateScore:
	node: v.NodeLink
	ok: bool
	score_ms: float
	cursor_ms: float
	gpt_ms: float
	youtube_ms: float
	results: dict[str, vpn_link.ProbeResult]


def node_key(node: v.NodeLink) -> str:
	return f"{node.source or ''}|{node.host}:{node.port}"


def _active_sub_fingerprint() -> str:
	urls = vpn_link._subscription_urls()
	rows = vpn_link.subscription_rows()
	enabled = sorted(r["name"] for r in rows if r.get("present") and r.get("enabled"))
	raw = json.dumps({"urls": urls, "enabled": enabled}, sort_keys=True)
	return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _serialize_node(n: v.NodeLink) -> dict[str, Any]:
	return {
		"name": n.name,
		"scheme": n.scheme,
		"raw": n.raw,
		"uuid": n.uuid,
		"host": n.host,
		"port": n.port,
		"params": dict(n.params),
		"source": n.source,
	}


def _deserialize_node(d: dict[str, Any]) -> v.NodeLink | None:
	try:
		n = v.NodeLink(
			str(d["name"]),
			str(d.get("scheme", "vless")),
			str(d.get("raw", "")),
			str(d["uuid"]),
			str(d["host"]),
			int(d["port"]),
			dict(d.get("params") or {}),
		)
		n.source = str(d.get("source") or "")
		return n
	except (KeyError, TypeError, ValueError):
		return None


def _save_sub_cache(fp: str, nodes: list[v.NodeLink]) -> None:
	payload = {
		"fp": fp,
		"ts": time.time(),
		"nodes": [_serialize_node(n) for n in nodes],
	}
	with _cache_lock:
		try:
			tmp = CACHE_FILE.with_suffix(".tmp")
			tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
			tmp.replace(CACHE_FILE)
		except OSError:
			pass


def _read_sub_cache(fp: str) -> tuple[list[v.NodeLink], float] | None:
	with _cache_lock:
		try:
			data = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
		except (OSError, json.JSONDecodeError):
			return None
	if not isinstance(data, dict) or data.get("fp") != fp:
		return None
	ts = float(data.get("ts") or 0.0)
	raw_nodes = data.get("nodes") or []
	nodes = [n for item in raw_nodes if isinstance(item, dict) and (n := _deserialize_node(item)) is not None]
	if not nodes:
		return None
	return nodes, ts


def _refresh_cache_bg(fp: str, timeout: float) -> None:
	global _bg_refresh_running
	with _cache_lock:
		if _bg_refresh_running:
			return
		_bg_refresh_running = True

	def _worker() -> None:
		global _bg_refresh_running
		try:
			nodes, _ = vpn_link.load_nodes(timeout)
			if nodes:
				_save_sub_cache(fp, nodes)
		except Exception:
			pass
		finally:
			with _cache_lock:
				_bg_refresh_running = False

	threading.Thread(target=_worker, name="sub-cache-refresh", daemon=True).start()


def load_nodes_cached(
	timeout: float = 15.0,
	force: bool = False,
	log_fn: Callable[[str], None] | None = None,
) -> tuple[list[v.NodeLink], list[str], bool]:
	"""Загрузить узлы: из свежего кэша мгновенно (+ фоновое обновление) или по сети."""
	fp = _active_sub_fingerprint()
	cached = _read_sub_cache(fp) if not force else None
	now = time.time()
	if cached is not None:
		nodes, ts = cached
		age = max(0.0, now - ts)
		if age < SUB_CACHE_TTL_S:
			if age > 120:
				_refresh_cache_bg(fp, timeout)
			if log_fn:
				log_fn(f"кэш подписки ({len(nodes)} узлов, {int(age // 60)}м назад)")
			return nodes, [], True

	try:
		nodes, errors = vpn_link.load_nodes(timeout)
	except Exception as exc:
		if cached is not None:
			if log_fn:
				log_fn("сеть подписки недоступна — беру резервный кэш")
			return cached[0], [str(exc)], True
		raise

	if nodes:
		_save_sub_cache(fp, nodes)
		return nodes, errors, False

	if cached is not None:
		if log_fn:
			log_fn("подписка пуста — беру резервный кэш")
		return cached[0], errors, True
	return nodes, errors, False


def _load_stats() -> dict[str, Any]:
	with _stats_lock:
		try:
			data = json.loads(STATS_FILE.read_text(encoding="utf-8"))
			if isinstance(data, dict):
				data.setdefault("nodes", {})
				return data
		except (OSError, json.JSONDecodeError):
			pass
	return {"last_good": "", "nodes": {}}


def _save_stats(data: dict[str, Any]) -> None:
	with _stats_lock:
		try:
			tmp = STATS_FILE.with_suffix(".tmp")
			tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
			tmp.replace(STATS_FILE)
		except OSError:
			pass


def record_success(node: v.NodeLink, latency_ms: float) -> None:
	key = node_key(node)
	data = _load_stats()
	nodes_map = data.setdefault("nodes", {})
	entry = nodes_map.get(key) if isinstance(nodes_map.get(key), dict) else {}
	prev = float(entry.get("ewma_ms") or latency_ms)
	ewma = prev * 0.65 + latency_ms * 0.35 if entry.get("ewma_ms") else latency_ms
	nodes_map[key] = {
		"name": node.name,
		"ewma_ms": round(ewma, 1),
		"ok": int(entry.get("ok") or 0) + 1,
		"fails": 0,
		"cooldown_until": 0.0,
		"last_ok": round(time.time(), 1),
	}
	data["last_good"] = key
	_save_stats(data)


def record_failure(node: v.NodeLink) -> None:
	key = node_key(node)
	data = _load_stats()
	nodes_map = data.setdefault("nodes", {})
	entry = nodes_map.get(key) if isinstance(nodes_map.get(key), dict) else {}
	fails = int(entry.get("fails") or 0) + 1
	# Прогрессивный cooldown: 3 мин -> 10 мин -> 25 мин
	cooldown_s = 180 if fails == 1 else (600 if fails == 2 else 1500)
	nodes_map[key] = {
		"name": node.name,
		"ewma_ms": float(entry.get("ewma_ms") or 0.0),
		"ok": int(entry.get("ok") or 0),
		"fails": fails,
		"cooldown_until": round(time.time() + cooldown_s, 1),
		"last_ok": float(entry.get("last_ok") or 0.0),
	}
	if data.get("last_good") == key:
		data["last_good"] = ""
	_save_stats(data)


def rank_nodes(
	nodes: list[v.NodeLink],
	exclude_keys: set[str] | None = None,
) -> list[v.NodeLink]:
	"""Упорядочить узлы: sticky -> round-robin по подпискам (без cooldown, без SMART, быстрые первыми)."""
	exclude = exclude_keys or set()
	stats = _load_stats()
	last_good = str(stats.get("last_good") or "")
	nmap: dict[str, dict[str, Any]] = stats.get("nodes") or {}
	now = time.time()

	# Убираем дубли по (host, port, source)
	unique: list[v.NodeLink] = []
	seen: set[str] = set()
	for n in nodes:
		k = node_key(n)
		if k in seen or k in exclude:
			continue
		seen.add(k)
		unique.append(n)

	def _sort_tuple(n: v.NodeLink) -> tuple[int, int, int, float]:
		k = node_key(n)
		st = nmap.get(k) or {}
		in_cd = 1 if float(st.get("cooldown_until") or 0.0) > now else 0
		is_smart = 1 if "smart" in (n.name or "").lower() else 0
		ewma = float(st.get("ewma_ms") or 0.0)
		# Проверенные быстрые (0) -> непроверенные (1) -> медленные/упавшие
		if ewma > 0 and int(st.get("fails") or 0) == 0:
			tier = 0
			ms_val = ewma
		else:
			tier = 1
			ms_val = 99999.0 + float(st.get("fails") or 0) * 1000.0
		return (in_cd, is_smart, tier, ms_val)

	sticky_node: v.NodeLink | None = None
	buckets: dict[str, list[v.NodeLink]] = {}
	for n in unique:
		k = node_key(n)
		st = nmap.get(k) or {}
		if k == last_good and float(st.get("cooldown_until") or 0.0) <= now:
			sticky_node = n
			continue
		buckets.setdefault(n.source or "", []).append(n)

	for src in buckets:
		buckets[src].sort(key=_sort_tuple)

	ordered: list[v.NodeLink] = []
	if sticky_node is not None:
		ordered.append(sticky_node)

	keys = list(buckets.keys())
	idx = 0
	while keys and any(buckets.values()):
		k = keys[idx % len(keys)]
		if buckets[k]:
			ordered.append(buckets[k].pop(0))
		idx += 1
	return ordered


def _probe_batch_single_xray(
	xray: Path,
	batch: list[v.NodeLink],
	phys_iface: str,
	timeout: float,
	targets: tuple[vpn_link.Target, ...],
	stop_check: Callable[[], bool] | None = None,
	xray_log: Path | None = None,
) -> list[CandidateScore]:
	"""Поднять ОДИН процесс Xray с N SOCKS-портами и замерить всю пачку параллельно."""
	if not batch:
		return []
	inbounds: list[dict[str, Any]] = []
	outbounds: list[dict[str, Any]] = []
	rules: list[dict[str, Any]] = []
	ports: list[int] = []

	for i, node in enumerate(batch):
		port = PROBE_BASE_PORT + i
		ports.append(port)
		in_tag = f"socks-{i}"
		out_tag = f"proxy-{i}"
		inbounds.append({
			"tag": in_tag,
			"listen": "127.0.0.1",
			"port": port,
			"protocol": "socks",
			"settings": {"udp": True},
		})
		ob = v._vless_to_xray_outbound(node)
		ob["tag"] = out_tag
		if phys_iface:
			ob.setdefault("streamSettings", {}).setdefault("sockopt", {})["interface"] = phys_iface
		outbounds.append(ob)
		rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})

	outbounds.append({"tag": "direct", "protocol": "freedom"})
	cfg: dict[str, Any] = {
		"log": {"loglevel": "warning"},
		"inbounds": inbounds,
		"outbounds": outbounds,
		"routing": {"rules": rules},
	}
	if xray_log is not None:
		cfg["log"]["error"] = str(xray_log)

	fd, cfg_path = tempfile.mkstemp(suffix=".json", prefix="linkvpn_batch_")
	os.close(fd)
	Path(cfg_path).write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")

	env = dict(os.environ)
	env["XRAY_LOCATION_ASSET"] = str(xray.parent)
	kwargs: dict[str, Any] = {
		"stdout": subprocess.DEVNULL,
		"stderr": subprocess.DEVNULL,
		"env": env,
	}
	if os.name == "nt":
		kwargs["creationflags"] = CREATE_NO_WINDOW

	proc = subprocess.Popen([str(xray), "run", "-c", cfg_path], **kwargs)
	try:
		time.sleep(0.9)
		if proc.poll() is not None:
			return []
		if stop_check and stop_check():
			return []

		def _probe_one(idx: int) -> CandidateScore:
			node = batch[idx]
			port = ports[idx]
			items = vpn_link.probe_many(targets, timeout, port)
			by_id = {it.target: it for it in items}
			cur = by_id.get("cursor")
			gpt = by_id.get("gpt")
			yt = by_id.get("youtube")
			all_ok = all(by_id.get(t.id) is not None and by_id[t.id].ok for t in targets)
			c_ms = cur.ms if cur else 9999.0
			g_ms = gpt.ms if gpt else 9999.0
			y_ms = yt.ms if yt else 9999.0
			score = c_ms + 0.5 * g_ms + 0.5 * y_ms
			return CandidateScore(node, all_ok, score, c_ms, g_ms, y_ms, by_id)

		results: list[CandidateScore] = []
		with concurrent.futures.ThreadPoolExecutor(max_workers=len(batch)) as pool:
			futs = [pool.submit(_probe_one, i) for i in range(len(batch))]
			for fut in concurrent.futures.as_completed(futs):
				try:
					results.append(fut.result())
				except Exception:
					pass
		return results
	finally:
		if proc.poll() is None:
			proc.terminate()
			try:
				proc.wait(timeout=2)
			except subprocess.TimeoutExpired:
				proc.kill()
		try:
			os.remove(cfg_path)
		except OSError:
			pass


def pick_best_nodes(
	xray: Path,
	nodes: list[v.NodeLink],
	*,
	phys_iface: str = "",
	batch_size: int = 6,
	max_waves: int = 2,
	probe_timeout: float = 5.5,
	exclude_keys: set[str] | None = None,
	stop_check: Callable[[], bool] | None = None,
	log_fn: Callable[[str], None] | None = None,
	on_wave: Callable[[list[v.NodeLink], int, int], None] | None = None,
	xray_log: Path | None = None,
) -> list[CandidateScore]:
	"""Параллельно найти и отсортировать лучшие узлы (Cursor + GPT + YouTube)."""
	ranked = rank_nodes(nodes, exclude_keys=exclude_keys)
	if not ranked:
		return []
	targets = (
		vpn_link._target_by_id("cursor"),
		vpn_link._target_by_id("gpt"),
		vpn_link._target_by_id("youtube"),
	)

	winners: list[CandidateScore] = []
	for wave in range(max_waves):
		if stop_check and stop_check():
			return []
		start = wave * batch_size
		batch = ranked[start : start + batch_size]
		if not batch:
			break
		if on_wave:
			on_wave(batch, wave + 1, max_waves)
		if log_fn:
			names = ", ".join(f"{n.name} ({n.source or '?'})" for n in batch[:3])
			more = f" +{len(batch) - 3}" if len(batch) > 3 else ""
			log_fn(f"волна {wave + 1}/{max_waves} ({len(batch)} узлов параллельно): {names}{more}")

		t0 = time.monotonic()
		scores = _probe_batch_single_xray(
			xray,
			batch,
			phys_iface=phys_iface,
			timeout=probe_timeout,
			targets=targets,
			stop_check=stop_check,
			xray_log=xray_log,
		)
		dt = time.monotonic() - t0
		if stop_check and stop_check():
			return []

		wave_ok: list[CandidateScore] = []
		for sc in scores:
			if sc.ok:
				wave_ok.append(sc)
				record_success(sc.node, sc.cursor_ms)
			else:
				record_failure(sc.node)
			if log_fn:
				st = "OK" if sc.ok else "FAIL"
				c_s = sc.results["cursor"].klass if "cursor" in sc.results else "-"
				g_s = sc.results["gpt"].klass if "gpt" in sc.results else "-"
				y_s = sc.results["youtube"].klass if "youtube" in sc.results else "-"
				log_fn(
					f"  [{st}] {sc.node.name} ({sc.node.source or ''}): "
					f"cur={c_s}({int(sc.cursor_ms)}мс) gpt={g_s}({int(sc.gpt_ms)}мс) yt={y_s}({int(sc.youtube_ms)}мс)"
				)

		if wave_ok:
			wave_ok.sort(key=lambda s: s.score_ms)
			winners.extend(wave_ok)
			if log_fn:
				best = wave_ok[0]
				log_fn(
					f"лучший узел за {dt:.1f}с: {best.node.name} ({best.node.source or ''}) "
					f"cur={int(best.cursor_ms)}мс (живых {len(wave_ok)}/{len(batch)})"
				)
			break
		if log_fn:
			log_fn(f"волна {wave + 1} за {dt:.1f}с: полных совпадений 0/{len(batch)}")

	winners.sort(key=lambda s: s.score_ms)
	return winners
