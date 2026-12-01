#!/usr/bin/env python3
"""Исследование нестабильности: до 5 серверов, много прогонов, метрики разброса."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from vpn_progress import Progress
from vpn_sub_autotest import (
	VPN_DIR,
	NodeLink,
	_extract_nodes,
	_fetch_subscription,
	_pick_free_port,
	find_xray,
	load_sub_url,
	test_node,
)


@dataclass
class ServerReport:
	name: str
	host: str
	attempts: int
	ok: int
	fail: int
	success_pct: float
	latency_ms: list[float]
	latency_median: float | None
	latency_stdev: float | None
	latency_min: float | None
	latency_max: float | None
	max_fail_streak: int
	pattern: str


def _streaks(bits: list[bool]) -> tuple[int, int]:
	mf = mo = cf = co = 0
	for ok in bits:
		if ok:
			co += 1
			cf = 0
			mo = max(mo, co)
		else:
			cf += 1
			co = 0
			mf = max(mf, cf)
	return mf, mo


def _classify(ok: int, n: int, lats: list[float], max_fail: int) -> str:
	if ok == 0:
		return "dead"
	if ok < n:
		return "flaky"
	if lats and max(lats) > 3000:
		return "slow"
	if max_fail >= 2:
		return "flaky"
	return "stable"


def pick_servers(
	nodes: list[NodeLink],
	xray,
	timeout: float,
	max_servers: int,
	prog: Progress,
) -> list[NodeLink]:
	scored: list[tuple[float, NodeLink]] = []
	for i, node in enumerate(nodes):
		prog.status(f"скан {i + 1}/{len(nodes)}: {node.name[:40]}…")
		port = _pick_free_port(19000 + i)
		res = test_node(node, xray, port, 2.5, timeout, False)
		prog.step(f"скан {node.name[:50]} → {'OK' if res.ok else 'FAIL'}")
		if res.ok and res.latency_ms is not None:
			scored.append((res.latency_ms, node))
	if not scored:
		return []
	scored.sort(key=lambda x: x[0])
	seen: set[str] = set()
	picked: list[NodeLink] = []
	for _, node in scored:
		if node.host in seen:
			continue
		seen.add(node.host)
		picked.append(node)
		if len(picked) >= max_servers:
			break
	return picked


def main() -> int:
	parser = argparse.ArgumentParser()
	parser.add_argument("--max-servers", type=int, default=5)
	parser.add_argument("--scan-pool", type=int, default=18)
	parser.add_argument("--rounds", type=int, default=8)
	parser.add_argument("--pause", type=float, default=10.0)
	parser.add_argument("--probe-timeout", type=float, default=12.0)
	parser.add_argument("--heartbeat", type=float, default=60.0, help="Сообщение «живой» каждые N сек")
	parser.add_argument("-o", "--output", default="vpn_instability_report.json")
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

	scan_steps = args.scan_pool
	test_steps = args.max_servers * args.rounds
	total = scan_steps + test_steps
	prog = Progress(total, title="VPN instability study", heartbeat_sec=args.heartbeat)

	prog.status("загрузка подписки…")
	sub_url = load_sub_url(argparse.Namespace(sub=None, sub_file=None))
	raw = _fetch_subscription(sub_url, 25.0)
	pool = [n for n in _extract_nodes(raw) if "extra" in n.name.lower()][: args.scan_pool]
	if not pool:
		print("Нет Extra-нод", file=sys.stderr)
		return 1

	servers = pick_servers(pool, xray, args.probe_timeout, args.max_servers, prog)
	if not servers:
		print("Ни одна нода не прошла скан", file=sys.stderr)
		return 1

	prog.status(f"отобрано {len(servers)} серверов, начинаю {args.rounds} прогонов на каждый")

	reports: list[ServerReport] = []
	detail: list[dict] = []

	for si, node in enumerate(servers):
		ok_bits: list[bool] = []
		lats: list[float] = []
		for r in range(1, args.rounds + 1):
			prog.status(f"сервер {si + 1}/{len(servers)} прогон {r}/{args.rounds}: запуск Xray…")
			port = _pick_free_port(20000 + si * 20 + r)
			res = test_node(node, xray, port, 2.5, args.probe_timeout, False)
			ok = bool(res.ok and res.latency_ms is not None)
			ok_bits.append(ok)
			if ok and res.latency_ms is not None:
				lats.append(res.latency_ms)
				tag = f"OK {res.latency_ms:.0f} ms"
			else:
				tag = f"FAIL {res.error or ''}"
			prog.step(f"{node.name[:35]} r{r}/{args.rounds} {tag}")
			detail.append({**asdict(res), "server_index": si, "round": r})
			if r < args.rounds:
				prog.pause(args.pause, "между прогонами")

		ok_n = sum(ok_bits)
		max_fail, _ = _streaks(ok_bits)
		med = statistics.median(lats) if lats else None
		stdev = statistics.stdev(lats) if len(lats) > 1 else (0.0 if lats else None)
		reports.append(
			ServerReport(
				name=node.name,
				host=node.host,
				attempts=args.rounds,
				ok=ok_n,
				fail=args.rounds - ok_n,
				success_pct=100.0 * ok_n / args.rounds,
				latency_ms=lats,
				latency_median=med,
				latency_stdev=stdev,
				latency_min=min(lats) if lats else None,
				latency_max=max(lats) if lats else None,
				max_fail_streak=max_fail,
				pattern=_classify(ok_n, args.rounds, lats, max_fail),
			)
		)

	reports.sort(key=lambda r: (-r.success_pct, r.latency_median or 99999, r.latency_stdev or 99999))

	print("\n=== ИТОГ ===")
	for r in reports:
		med = f"{r.latency_median:.0f}" if r.latency_median else "—"
		sd = f"{r.latency_stdev:.0f}" if r.latency_stdev is not None else "—"
		print(
			f"  [{r.pattern:6}] {r.success_pct:5.0f}%  med {med} ms  σ {sd}  "
			f"fail streak {r.max_fail_streak}  {r.name}"
		)

	stable = [r for r in reports if r.pattern == "stable"]
	if stable:
		best = min(stable, key=lambda r: (r.latency_median or 99999, r.latency_stdev or 99999))
		print(f"\nРекомендация Happ: {best.name}")
	elif reports:
		print(f"\nСтабильных нет. Меньше зло: {reports[0].name} ({reports[0].success_pct:.0f}%)")

	out = Path(args.output)
	if not out.is_absolute():
		out = VPN_DIR / out.name
	out.write_text(
		json.dumps(
			{
				"utc": datetime.now(timezone.utc).isoformat(),
				"params": vars(args),
				"reports": [asdict(r) for r in reports],
				"detail": detail,
			},
			ensure_ascii=False,
			indent=2,
		),
		encoding="utf-8",
	)
	prog.finish(f"отчёт {out.name}")
	return 0 if stable else 1


if __name__ == "__main__":
	raise SystemExit(main())
