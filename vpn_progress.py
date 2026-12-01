"""Прогресс для vpn_check — видно, жив ли процесс."""

from __future__ import annotations

import sys
import threading
import time
from datetime import datetime
from pathlib import Path

VPN_DIR = Path(__file__).resolve().parent
LIVE_FILE = VPN_DIR / ".progress_live.txt"
DEFAULT_HEARTBEAT_SEC = 60.0


class Progress:
	def __init__(
		self,
		total: int,
		title: str = "",
		heartbeat_sec: float = DEFAULT_HEARTBEAT_SEC,
	) -> None:
		self.total = max(1, total)
		self.done = 0
		self.title = title
		self.heartbeat_sec = heartbeat_sec
		self.t0 = time.perf_counter()
		self._last_msg = "старт"
		self._hb_stop = threading.Event()
		self._hb_thread: threading.Thread | None = None
		self._write_header()
		self._start_heartbeat()

	def _ts(self) -> str:
		return datetime.now().strftime("%H:%M:%S")

	def _bar(self) -> str:
		pct = self.done / self.total
		w = 24
		filled = int(w * pct)
		return "[" + "█" * filled + "░" * (w - filled) + f"] {self.done}/{self.total} ({pct * 100:.0f}%)"

	def _eta(self) -> str:
		if self.done <= 0:
			return "ETA —"
		elapsed = time.perf_counter() - self.t0
		per = elapsed / self.done
		rem = per * (self.total - self.done)
		return f"ETA {self._fmt(rem)}"

	def _elapsed(self) -> str:
		return f"прошло {self._fmt(time.perf_counter() - self.t0)}"

	@staticmethod
	def _fmt(sec: float) -> str:
		sec = max(0, int(sec))
		m, s = divmod(sec, 60)
		return f"{m}:{s:02d}" if m else f"{s}s"

	def _emit(self, line: str) -> None:
		try:
			LIVE_FILE.write_text(f"{self._ts()}  {line}\n", encoding="utf-8")
		except OSError:
			pass
		print(line, flush=True)

	def _write_header(self) -> None:
		if self.title:
			self._emit(f"=== {self.title} ===")
		self._emit(
			f"всего шагов: {self.total}  |  heartbeat каждые {int(self.heartbeat_sec)}s  |  {LIVE_FILE.name}"
		)

	def _start_heartbeat(self) -> None:
		def loop() -> None:
			while not self._hb_stop.wait(self.heartbeat_sec):
				self._emit(
					f"♥ ЖИВОЙ  {self._elapsed()}  {self._bar()}  {self._eta()}  |  {self._last_msg}"
				)

		self._hb_thread = threading.Thread(target=loop, name="vpn-progress-hb", daemon=True)
		self._hb_thread.start()

	def _stop_heartbeat(self) -> None:
		self._hb_stop.set()
		if self._hb_thread and self._hb_thread.is_alive():
			self._hb_thread.join(timeout=1.0)

	def status(self, msg: str) -> None:
		self._last_msg = msg
		self._emit(f"  [{self._ts()}] {msg}")

	def step(self, msg: str) -> None:
		self.done += 1
		self._last_msg = msg
		line = f"{self._bar()}  {self._elapsed()}  {self._eta()}  |  {msg}"
		self._emit(line)

	def pause(self, seconds: float, label: str = "пауза") -> None:
		whole = max(1, int(seconds))
		for left in range(whole, 0, -1):
			self._last_msg = f"{label} {left}s"
			self._emit(f"  … {label} {left}s")
			time.sleep(1.0)
		frac = seconds - whole
		if frac > 0:
			time.sleep(frac)

	def finish(self, msg: str = "готово") -> None:
		self._stop_heartbeat()
		self._emit(f"\n✓ {msg}  ({self._elapsed()})")
