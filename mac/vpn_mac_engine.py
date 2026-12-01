#!/usr/bin/env python3
"""Движок Mac-теста: диагностика, SOCKS-проба узла, без системного TUN."""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

MAC_DIR = Path(__file__).resolve().parent
ROOT = MAC_DIR.parent
if str(ROOT) not in sys.path:
	sys.path.insert(0, str(ROOT))

import vpn_link
import vpn_proxy_watchdog as w
import vpn_sub_autotest as v

LOG = MAC_DIR / "vpn_mac_progress.txt"
STATUS = MAC_DIR / "vpn_mac_status.json"
XRAY_LOG = MAC_DIR / "vpn_mac_xray.log"
PID_FILE = MAC_DIR / "vpn_mac.pid"


def say(msg: str) -> None:
	line = time.strftime("%H:%M:%S") + "  " + msg
	print(line, flush=True)
	try:
		with LOG.open("a", encoding="utf-8") as fh:
			fh.write(line + "\n")
	except OSError:
		pass


def write_status(data: dict[str, Any]) -> None:
	payload = dict(data)
	payload["updated"] = time.strftime("%Y-%m-%d %H:%M:%S")
	try:
		STATUS.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
	except OSError:
		pass


def read_status() -> dict[str, Any]:
	try:
		data = json.loads(STATUS.read_text(encoding="utf-8"))
	except (OSError, json.JSONDecodeError):
		return {}
	return data if isinstance(data, dict) else {}


def diagnostics() -> str:
	rows = [
		f"system={platform.system()} {platform.release()}",
		f"machine={platform.machine()}",
		f"python={sys.version.split()[0]}",
		f"root={ROOT}",
	]
	xray = find_xray()
	rows.append(f"xray={'есть ' + str(xray) if xray else 'нет'}")
	return "; ".join(rows)


def find_xray() -> Path | None:
	for candidate in (
		MAC_DIR / "xray" / "xray",
		ROOT / "xray" / "xray",
		ROOT / "xray" / "xray.exe",
	):
		if candidate.is_file():
			return candidate
	return v.find_xray(None)


class Engine:
	def __init__(self) -> None:
		self._lock = threading.Lock()
		self._thread: threading.Thread | None = None
		self._stop = threading.Event()
		self._starting = False
		self.session: w.XraySession | None = None
		self.shown = 0.0
		self.streak_t0: float | None = None
		write_status({"state": "off", "phase": "off", "node": "", "sub": "", "targets": {}, "note": "mac test"})

	def running(self) -> bool:
		return self._thread is not None and self._thread.is_alive()

	def toggle(self) -> None:
		if self.running() or self._starting:
			self.stop()
		else:
			self.start()

	def start(self) -> None:
		with self._lock:
			if self.running() or self._starting:
				return
			self._starting = True
			self._stop.clear()
			self._thread = threading.Thread(target=self._run, name="mac-link", daemon=True)
			self._thread.start()

	def stop(self) -> None:
		self._stop.set()
		self._starting = False
		session = self.session
		if session is not None:
			session.stop()
		if self._thread and self._thread.is_alive() and threading.current_thread() is not self._thread:
			self._thread.join(timeout=4)
		self._thread = None
		self.session = None
		self.streak_t0 = None
		self.shown = 0.0
		write_status({"state": "off", "phase": "off", "node": "", "sub": "", "targets": {}, "note": "остановлено"})
		say("остановлено")

	def tick(self) -> None:
		if not self.running():
			self.streak_t0 = None
			self.shown = 0.0
			return
		status = read_status()
		targets = status.get("targets") if isinstance(status.get("targets"), dict) else {}
		if targets.get("cursor") == "ok":
			now = time.time()
			if self.streak_t0 is None:
				self.streak_t0 = now
			self.shown = now - self.streak_t0
		else:
			self.streak_t0 = None
			self.shown = 0.0

	def _publish(self, state: str, phase: str, node: str = "", sub: str = "", targets: dict[str, str] | None = None, note: str = "") -> None:
		write_status({
			"state": state,
			"phase": phase,
			"node": node,
			"sub": sub,
			"targets": targets or {},
			"note": note,
			"pid": os.getpid(),
		})

	def _run(self) -> None:
		try:
			say("Mac-тест. Системный TUN пока не включаю.")
			say(diagnostics())
			self._publish("search", "boot", note="диагностика")
			xray = find_xray()
			if xray is None:
				say("xray не найден. Запусти mac/fetch_xray.sh")
				self._publish("down", "boot", note="нет xray")
				return
			if self._stop.is_set():
				return
			say("гружу подписку")
			self._publish("search", "socks", note="подписка")
			try:
				nodes, errors = vpn_link.load_nodes(20)
			except Exception as exc:
				say("подписка: " + str(exc)[:200])
				self._publish("down", "socks", note="подписка не открылась")
				return
			for err in errors:
				say("подписка: " + err.split("http")[0][:180])
			if not nodes:
				say("узлов нет")
				self._publish("down", "socks", note="узлов нет")
				return
			say(f"профилей {len(nodes)}. Ищу узел через SOCKS.")
			session = w.XraySession(xray, 18080, 18081, True, tun=False, tun_route=False)
			self.session = session
			picked = None
			tried = 0
			seen: set[tuple[str, str]] = set()
			for node in nodes:
				if self._stop.is_set():
					return
				key = (node.host, vpn_link._sni(node))
				if key in seen:
					continue
				seen.add(key)
				tried += 1
				if tried > 6:
					break
				say(f"проба {tried}/6: {node.name}")
				self._publish("search", "socks", node.name, node.source or "")
				try:
					session.start(node, 2.0, XRAY_LOG)
				except Exception as exc:
					say("xray: " + str(exc)[:160])
					continue
				item = vpn_link.probe_target(vpn_link._target_by_id("cursor"), 12, 18080)
				say(f"socks cursor={item.klass} http={item.http} {int(item.ms)}мс")
				if item.ok:
					picked = node
					break
				session.stop()
			if picked is None:
				say("рабочий узел не найден")
				self._publish("down", "socks", note="узел не найден")
				return
			gpt = vpn_link.probe_target(vpn_link._target_by_id("gpt"), 12, 18080)
			yt = vpn_link.probe_target(vpn_link._target_by_id("youtube"), 12, 18080)
			targets = {
				"cursor": "ok",
				"gpt": "ok" if gpt.ok else gpt.klass,
				"youtube": "ok" if yt.ok else yt.klass,
			}
			say(f"держи SOCKS на 18080. Cursor ок. GPT={targets['gpt']}. YT={targets['youtube']}.")
			say("системный туннель на Mac ещё не сделан: браузер сам через SOCKS не пойдёт.")
			self._publish("up", "socks", picked.name, picked.source or "", targets, "socks only")
			while not self._stop.is_set():
				time.sleep(0.5)
				if time.time() % 20 < 0.6:
					check = vpn_link.probe_target(vpn_link._target_by_id("cursor"), 12, 18080)
					say("проверка cursor=" + check.klass)
					targets["cursor"] = "ok" if check.ok else check.klass
					self._publish(
						"up" if check.ok else "down",
						"socks",
						picked.name,
						picked.source or "",
						targets,
						"socks only",
					)
					if not check.ok:
						break
		finally:
			if self.session is not None:
				self.session.stop()
				self.session = None
			self._starting = False
			if not self._stop.is_set():
				self._publish("down", "off", note="сессия закончилась")
			self._stop.set()
