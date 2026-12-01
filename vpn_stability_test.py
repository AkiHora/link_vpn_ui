#!/usr/bin/env python3
"""Несколько прогонов по каждой ноде — ловит «мигающие» серверы."""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from vpn_progress import Progress
from vpn_sub_autotest import (
	VPN_DIR,
	_extract_nodes,
	_fetch_subscription,
	_pick_free_port,
	_vless_to_xray_outbound,
	find_xray,
	load_sub_url,
	test_node,
)


@dataclass
class StabilityRow:
	name: str
	host: str
	ok: int
	fail: int
	latencies_ms: list[float]
	category: str


def main() -> int:
	parser = argparse.ArgumentParser(description="Стабильность нод (несколько прогонов)")
	parser.add_argument("--filter", dest="name_filter", default="Extra")
	parser.add_argument("--max-nodes", type=int, default=15)
	parser.add_argument("--rounds", type=int, default=3, help="Прогонов на ноду")
	parser.add_argument("--pause", type=float, default=8.0, help="Пауза между прогонами, сек")
	parser.add_argument("--probe-timeout", type=float, default=12.0)
	parser.add_argument("-o", "--output", default="vpn_stability_latest.json")
	args = parser.parse_args()

	try:
		if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
			sys.stdout.reconfigure(encoding="utf-8")
	except AttributeError:
		pass

	xray = find_xray(None)
	if not xray:
		print("Нет xray.exe", file=sys.stderr)
		return 2

	sub_url = load_sub_url(argparse.Namespace(sub=None, sub_file=None))
	raw = _fetch_subscription(sub_url, 25.0)
	nodes = _extract_nodes(raw)
	if args.name_filter:
		nodes = [n for n in nodes if args.name_filter.lower() in n.name.lower()]
	nodes = nodes[: args.max_nodes]
	if not nodes:
		print("Нод нет", file=sys.stderr)
		return 1

	print(f"Нод: {len(nodes)}, прогонов: {args.rounds}, пауза: {args.pause}s\n")

	prog = Progress(len(nodes) * args.rounds, title="vpn_stability_test")
	rows: list[StabilityRow] = []
	detail: list[dict] = []

	for i, node in enumerate(nodes):
		ok_n = 0
		fail_n = 0
		lats: list[float] = []
		for r in range(1, args.rounds + 1):
			prog.status(f"{node.name[:40]} r{r}/{args.rounds} — Xray…")
			port = _pick_free_port(18100 + i * 7 + r)
			res = test_node(node, xray, port, 2.5, args.probe_timeout, False)
			detail.append({**asdict(res), "round": r})
			if res.ok and res.latency_ms is not None:
				ok_n += 1
				lats.append(res.latency_ms)
				tag = f"OK {res.latency_ms:.0f} ms"
			else:
				fail_n += 1
				tag = f"FAIL {res.error or ''}"
			prog.step(f"{node.name[:35]} r{r} {tag}")
			if r < args.rounds:
				prog.pause(args.pause, "между прогонами")

		if ok_n == args.rounds:
			cat = "stable"
		elif ok_n == 0:
			cat = "dead"
		else:
			cat = "flaky"
		rows.append(StabilityRow(node.name, node.host, ok_n, fail_n, lats, cat))

	stable = [r for r in rows if r.category == "stable"]
	flaky = [r for r in rows if r.category == "flaky"]
	dead = [r for r in rows if r.category == "dead"]

	def med_lat(r: StabilityRow) -> float:
		if not r.latencies_ms:
			return 99999.0
		s = sorted(r.latencies_ms)
		return s[len(s) // 2]

	stable.sort(key=med_lat)
	flaky.sort(key=lambda r: (-r.ok, med_lat(r)))

	print("\n=== Стабильные (все прогоны OK) ===")
	if stable:
		for r in stable[:8]:
			print(f"  {r.name}  med {med_lat(r):.0f} ms  ({r.ok}/{args.rounds})")
	else:
		print("  нет")

	print("\n=== Мигающие (часть OK) ===")
	if flaky:
		for r in flaky[:6]:
			print(f"  {r.name}  {r.ok}/{args.rounds} OK  med {med_lat(r):.0f} ms")
	else:
		print("  нет")

	print(f"\n=== Мёртвые (0/{args.rounds}) === {len(dead)}")

	report = {
		"utc": datetime.now(timezone.utc).isoformat(),
		"rounds": args.rounds,
		"pause_sec": args.pause,
		"stable": [asdict(r) for r in stable],
		"flaky": [asdict(r) for r in flaky],
		"dead": [asdict(r) for r in dead],
		"detail": detail,
	}
	out = Path(args.output)
	if not out.is_absolute():
		out = VPN_DIR / out.name
	out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
	prog.finish(f"отчёт {out.name}")
	return 0 if stable else 1


if __name__ == "__main__":
	raise SystemExit(main())
