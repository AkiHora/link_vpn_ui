#!/usr/bin/env python3
"""
A/B настройек Xray на одной ноде (аналог MUX / фрагментации в Happ).
Happ выключен. Запуск: python vpn_settings_experiment.py
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vpn_sub_autotest import (
	PROBE_URL,
	VPN_DIR,
	NodeLink,
	_curl_via_socks,
	_extract_nodes,
	_fetch_subscription,
	_pick_free_port,
	_vless_to_xray_outbound,
	find_xray,
	load_sub_url,
)


@dataclass
class Variant:
	id: str
	label: str
	mux: bool
	fragment: bool
	fp: str | None = None


VARIANTS = [
	Variant("baseline", "без MUX, без фрагментации", False, False),
	Variant("mux", "MUX включён", True, False),
	Variant("fragment", "фрагментация TLS hello", False, True),
	Variant("mux_fragment", "MUX + фрагментация", True, True),
]


@dataclass
class VariantResult:
	variant_id: str
	label: str
	ok: bool
	latency_ms: float | None
	error: str | None
	xray_died: bool


def _build_config(
	outbound: dict[str, Any],
	socks_port: int,
	variant: Variant,
) -> dict[str, Any]:
	proxy = deepcopy(outbound)
	ss = proxy.setdefault("streamSettings", {})

	if variant.fp:
		sec = ss.get("security")
		if sec == "reality" and "realitySettings" in ss:
			ss["realitySettings"]["fingerprint"] = variant.fp
		elif sec == "tls" and "tlsSettings" in ss:
			ss["tlsSettings"]["fingerprint"] = variant.fp

	if variant.mux:
		proxy["mux"] = {"enabled": True, "concurrency": 8, "xudpProxyUDP443": "reject"}
	else:
		proxy.pop("mux", None)

	outbounds: list[dict[str, Any]] = []
	if variant.fragment:
		ss.setdefault("sockopt", {})["dialerProxy"] = "fragment"
		outbounds.append(
			{
				"tag": "fragment",
				"protocol": "freedom",
				"settings": {
					"fragment": {
						"packets": "tlshello",
						"length": "100-200",
						"interval": "10-20",
					}
				},
			}
		)

	outbounds.append(proxy)
	outbounds.extend(
		[
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "block", "protocol": "blackhole"},
		]
	)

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
		"outbounds": outbounds,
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


def _run_variant(
	xray: Path,
	cfg: dict[str, Any],
	socks_port: int,
	startup_wait: float,
	probe_timeout: float,
) -> tuple[bool, float | None, str | None, bool]:
	fd, cfg_path = tempfile.mkstemp(suffix=".json", prefix="xray_var_")
	os.close(fd)
	proc: subprocess.Popen[Any] | None = None
	xray_died = False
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
			xray_died = True
			return False, None, "xray не стартовал (конфиг?)", True
		ok, ms, err = _curl_via_socks(socks_port, PROBE_URL, probe_timeout)
		return ok, ms, err, False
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


def main() -> int:
	parser = argparse.ArgumentParser(description="A/B MUX и фрагментация на одной ноде")
	parser.add_argument("--node-filter", default="Будапешт", help="Подстрока в имени ноды")
	parser.add_argument("--repeats", type=int, default=2, help="Повторов каждого варианта")
	parser.add_argument("--startup-wait", type=float, default=2.5)
	parser.add_argument("--probe-timeout", type=float, default=12.0)
	parser.add_argument("-o", "--output", default="vpn_settings_experiment.json")
	args = parser.parse_args()

	try:
		if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
			sys.stdout.reconfigure(encoding="utf-8")
	except AttributeError:
		pass

	xray = find_xray(None)
	if not xray:
		print("Нет xray.exe в vpn_check/xray/", file=sys.stderr)
		return 2

	sub_url = load_sub_url(argparse.Namespace(sub=None, sub_file=None))
	raw = _fetch_subscription(sub_url, 20.0)
	nodes = [n for n in _extract_nodes(raw) if args.node_filter.lower() in n.name.lower()]
	if not nodes:
		print(f"Нода не найдена: {args.node_filter!r}", file=sys.stderr)
		return 1
	node = nodes[0]
	outbound = _vless_to_xray_outbound(node)

	print(f"Нода: {node.name}")
	print(f"Хост: {node.host}:{node.port}")
	print(f"Повторов: {args.repeats}\n")

	all_results: list[dict[str, Any]] = []
	summary: dict[str, list[float]] = {v.id: [] for v in VARIANTS}

	for variant in VARIANTS:
		print(f"--- {variant.label} ({variant.id}) ---")
		for rep in range(1, args.repeats + 1):
			port = _pick_free_port(17900 + hash(variant.id) % 50 + rep * 3)
			cfg = _build_config(outbound, port, variant)
			ok, ms, err, died = _run_variant(
				xray, cfg, port, args.startup_wait, args.probe_timeout
			)
			r = VariantResult(variant.id, variant.label, ok, ms, err, died)
			all_results.append({**asdict(r), "repeat": rep, "node": node.name})
			if ok and ms is not None:
				summary[variant.id].append(ms)
			status = "OK" if ok else "FAIL"
			lat = f"{ms:.0f} ms" if ms else "—"
			print(f"  [{rep}/{args.repeats}] {status}  {lat}  {err or ''}")
			time.sleep(0.5)

	print("\n=== Сводка (медиана OK-прогонов) ===")
	ranked: list[tuple[str, float]] = []
	for variant in VARIANTS:
		vals = sorted(summary[variant.id])
		if vals:
			med = vals[len(vals) // 2]
			ranked.append((variant.id, med))
			print(f"  {variant.label:30}  {med:.0f} ms  (n={len(vals)})")
		else:
			print(f"  {variant.label:30}  FAIL")

	ranked.sort(key=lambda x: x[1])
	if ranked:
		best = ranked[0]
		print(f"\nЛучше на Xray: {best[0]} (~{best[1]:.0f} ms)")
		print("В Happ: MUX и фрагментация выставить так же, как у лучшего варианта.")

	report = {
		"utc": datetime.now(timezone.utc).isoformat(),
		"node": node.name,
		"host": node.host,
		"results": all_results,
		"summary_median_ms": {k: (sorted(v)[len(v) // 2] if v else None) for k, v in summary.items()},
	}
	out = Path(args.output)
	if not out.is_absolute():
		out = VPN_DIR / out.name
	out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
	print(f"\nОтчёт: {out}")
	return 0 if any(summary[v.id] for v in VARIANTS) else 1


if __name__ == "__main__":
	raise SystemExit(main())
