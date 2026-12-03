#!/usr/bin/env python3
"""Движок LinkVPN для macOS: одноразовые права + системный TUN (utun)."""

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

LOG = MAC_DIR / "vpn_mac_progress.txt"
STATUS = MAC_DIR / "vpn_mac_status.json"
PID_FILE = MAC_DIR / "vpn_mac_tun.pid"
STOP_FILE = MAC_DIR / "vpn_mac_tun.stop"
TUN_SCRIPT = MAC_DIR / "vpn_mac_tun.py"
INSTALL_HELPER = MAC_DIR / "install_helper.sh"


def say(msg: str) -> None:
	line = time.strftime("%H:%M:%S") + "  " + msg
	try:
		print(line, flush=True)
	except Exception:
		pass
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


def _python() -> str:
	for cand in (
		"/Library/Frameworks/Python.framework/Versions/3.12/bin/python3",
		"/usr/local/bin/python3",
		sys.executable,
	):
		if cand and Path(cand).is_file():
			return cand
	return "python3"


def _pid_alive(pid: int) -> bool:
	if pid <= 0:
		return False
	try:
		os.kill(pid, 0)
		return True
	except PermissionError:
		# Процесс принадлежит root — значит жив!
		return True
	except OSError:
		return False


def _tun_pid() -> int:
	try:
		return int(PID_FILE.read_text(encoding="utf-8").strip())
	except (OSError, ValueError):
		return 0


def _helper_ready() -> bool:
	return Path("/etc/sudoers.d/linkvpn").exists()


def _install_helper_once() -> bool:
	"""Один раз спросить пароль администратора macOS, чтобы больше не спрашивать."""
	user = os.environ.get("USER") or ""
	py = _python()
	shell_cmd = f'bash "{INSTALL_HELPER}" "{user}" "{py}"'
	apple = f'do shell script "{shell_cmd.replace(chr(34), chr(92) + chr(34))}" with administrator privileges'
	proc = subprocess.run(["osascript", "-e", apple], capture_output=True, text=True)
	if proc.returncode == 0 and "LINKVPN_HELPER_OK" in (proc.stdout or ""):
		say("одноразовые права macOS сохранены")
		return True
	err = ((proc.stderr or "") + " " + (proc.stdout or "")).strip()
	say("права не выданы: " + err[:180])
	return False


def diagnostics() -> str:
	xray = MAC_DIR / "xray" / "xray"
	return (
		f"system={platform.system()} {platform.release()}; "
		f"machine={platform.machine()}; python={sys.version.split()[0]}; "
		f"xray={'есть' if xray.is_file() else 'нет'}; "
		f"helper={'есть' if _helper_ready() else 'нет'}"
	)


class Engine:
	def __init__(self) -> None:
		self._lock = threading.Lock()
		self._stopping = False
		self._starting = False
		self._gen = 0
		self.shown = 0.0
		self.streak_t0: float | None = None

	def running(self) -> bool:
		if self._stopping:
			return False
		return _pid_alive(_tun_pid())

	def toggle(self) -> None:
		if self.running() or self._starting:
			self.stop()
		else:
			self.start()

	def start(self) -> None:
		with self._lock:
			self._gen += 1
			gen = self._gen
			self._stopping = False
			if self.running():
				return
			self._starting = True
			self.streak_t0 = None
			self.shown = 0.0
			try:
				STOP_FILE.unlink(missing_ok=True)
			except OSError:
				pass
			write_status({"state": "search", "phase": "boot", "node": "", "sub": "", "targets": {}, "note": ""})
			threading.Thread(target=self._launch, args=(gen,), name="mac-start", daemon=True).start()

	def _launch(self, gen: int) -> None:
		try:
			if not _helper_ready():
				say("запрашиваю одноразовые права администратора macOS")
				if not _install_helper_once():
					if gen == self._gen:
						self._starting = False
						write_status({"state": "down", "phase": "boot", "note": "права не подтверждены"})
					return
			if gen != self._gen or self._stopping:
				return
			py = _python()
			env = dict(os.environ)
			cert = "/Library/Frameworks/Python.framework/Versions/3.12/etc/openssl/cert.pem"
			if Path(cert).is_file():
				env["SSL_CERT_FILE"] = cert
				env["REQUESTS_CA_BUNDLE"] = cert
			subprocess.Popen(
				["sudo", "-n", py, str(TUN_SCRIPT)],
				cwd=str(ROOT),
				env=env,
				stdout=subprocess.DEVNULL,
				stderr=subprocess.DEVNULL,
				start_new_session=True,
			)
			for _ in range(25):
				if gen != self._gen or self._stopping:
					return
				if _pid_alive(_tun_pid()):
					return
				time.sleep(0.2)
			if gen == self._gen and not _pid_alive(_tun_pid()):
				self._starting = False
				st = read_status()
				if st.get("state") != "down":
					write_status({"state": "down", "phase": "boot", "note": "туннель не стартовал"})
		except Exception as exc:
			if gen == self._gen:
				self._starting = False
				write_status({"state": "down", "phase": "boot", "note": str(exc)[:140]})

	def stop(self) -> None:
		with self._lock:
			self._gen += 1
			gen = self._gen
			self._stopping = True
			self._starting = False
			self.streak_t0 = None
			self.shown = 0.0
			try:
				STOP_FILE.write_text("nohapp", encoding="utf-8")
			except OSError:
				pass
			write_status({"state": "off", "phase": "off", "node": "", "sub": "", "targets": {}, "note": "остановлено"})
		threading.Thread(target=self._finish_stop, args=(gen,), name="mac-stop", daemon=True).start()

	def _finish_stop(self, gen: int) -> None:
		for _ in range(25):
			if gen != self._gen:
				return
			if not _pid_alive(_tun_pid()):
				break
			time.sleep(0.2)
		if gen == self._gen:
			self._stopping = False

	def tick(self) -> None:
		on = self.running()
		if not on:
			if self._starting:
				st = read_status()
				if st.get("state") in ("down", "off"):
					self._starting = False
			self.streak_t0 = None
			self.shown = 0.0
			return
		self._starting = False
		st = read_status()
		targets = st.get("targets") if isinstance(st.get("targets"), dict) else {}
		if all(targets.get(name) == "ok" for name in ("gpt", "youtube", "cursor")):
			now = time.time()
			if self.streak_t0 is None:
				self.streak_t0 = now
			self.shown = now - self.streak_t0
		else:
			self.streak_t0 = None
			self.shown = 0.0
