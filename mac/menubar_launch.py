#!/usr/bin/env python3
"""LinkVPN: иконка в меню баре + запуск окна как у обычной программы."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

MAC_DIR = Path(__file__).resolve().parent
ROOT = MAC_DIR.parent
STATUS = MAC_DIR / "vpn_mac_status.json"
MENUBAR_LOG = MAC_DIR / "vpn_mac_menubar.log"
MENUBAR_PID = MAC_DIR / "vpn_mac_menubar.pid"
PANEL_LOG = MAC_DIR / "vpn_mac_panel.log"
UI_PORT = 8792
PANEL = MAC_DIR / "vpn_panel_mac.py"


def _log(msg: str) -> None:
	line = time.strftime("%H:%M:%S") + "  " + msg
	try:
		with MENUBAR_LOG.open("a", encoding="utf-8") as fh:
			fh.write(line + "\n")
	except OSError:
		pass

if str(ROOT) not in sys.path:
	sys.path.insert(0, str(ROOT))


def _python() -> str:
	cands = [
		"/Library/Frameworks/Python.framework/Versions/3.12/bin/python3",
		"/usr/local/bin/python3",
		sys.executable,
	]
	for c in cands:
		if c and Path(c).is_file():
			return c
	return "python3"


def _panel_cmd() -> list[str]:
	# .app иногда стартует под Rosetta — принудительно arm64 на Apple Silicon
	py = _python()
	if platform_machine() == "arm64" or Path("/usr/bin/arch").is_file():
		# даже если текущий процесс под Rosetta, окно поднимаем native arm64
		return ["/usr/bin/arch", "-arm64", py, str(PANEL)]
	return [py, str(PANEL)]


def platform_machine() -> str:
	out = subprocess.run(["/usr/bin/uname", "-m"], capture_output=True, text=True)
	return (out.stdout or "").strip() or os.uname().machine


def _env() -> dict[str, str]:
	env = dict(os.environ)
	py_root = "/Library/Frameworks/Python.framework/Versions/3.12"
	cert = f"{py_root}/etc/openssl/cert.pem"
	bins = [
		f"{py_root}/bin",
		"/usr/local/bin",
		str(Path.home() / "Library/Python/3.12/bin"),
		env.get("PATH", ""),
	]
	env["PATH"] = ":".join(bins)
	env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
	if Path(cert).is_file():
		env["SSL_CERT_FILE"] = cert
		env["REQUESTS_CA_BUNDLE"] = cert
	return env


def _read_status() -> dict:
	try:
		data = json.loads(STATUS.read_text(encoding="utf-8"))
		return data if isinstance(data, dict) else {}
	except (OSError, json.JSONDecodeError):
		return {}


def _ui_up() -> bool:
	import socket

	s = socket.socket()
	s.settimeout(0.4)
	try:
		s.connect(("127.0.0.1", UI_PORT))
		return True
	except OSError:
		return False
	finally:
		s.close()


class Controller:
	def __init__(self) -> None:
		self.proc: subprocess.Popen | None = None

	def panel_alive(self) -> bool:
		if self.proc is not None and self.proc.poll() is None:
			return True
		self.proc = None
		return _ui_up()

	def start_panel(self, force_reopen: bool = False) -> None:
		if force_reopen and self.panel_alive():
			_log("переоткрываю окно панели")
			self.stop_panel()
			time.sleep(0.3)
		elif self.panel_alive():
			_log("окно уже есть — активирую")
			self.activate()
			return
		_log("стартую окно")
		try:
			PANEL_LOG.write_text("", encoding="utf-8")
		except OSError:
			pass
		logf = open(PANEL_LOG, "a", encoding="utf-8")
		cmd = _panel_cmd()
		_log("cmd: " + " ".join(cmd))
		self.proc = subprocess.Popen(
			cmd,
			cwd=str(ROOT),
			env=_env(),
			stdout=logf,
			stderr=logf,
			start_new_session=True,
		)
		_log(f"panel pid={self.proc.pid}")
		for _ in range(60):
			time.sleep(0.25)
			if _ui_up():
				_log("ui up")
				break
		else:
			_log("ui не поднялся — см. vpn_mac_panel.log")
		self.activate()

	def start_panel_async(self, force_reopen: bool = False) -> None:
		import threading

		threading.Thread(
			target=self.start_panel,
			kwargs={"force_reopen": force_reopen},
			name="start-panel",
			daemon=True,
		).start()

	def activate(self) -> None:
		pid = self.proc.pid if self.proc and self.proc.poll() is None else 0
		if not pid:
			# окно могло остаться от прошлого запуска
			out = subprocess.run(
				["pgrep", "-f", str(PANEL)],
				capture_output=True,
				text=True,
			)
			for line in (out.stdout or "").splitlines():
				line = line.strip()
				if line.isdigit():
					pid = int(line)
					break
		if pid:
			script = (
				'tell application "System Events" to set frontmost of '
				f"(first process whose unix id is {pid}) to true"
			)
			subprocess.run(["osascript", "-e", script], capture_output=True)
		else:
			subprocess.run(["open", f"http://127.0.0.1:{UI_PORT}/"], capture_output=True)

	def stop_panel(self) -> None:
		if self.proc and self.proc.poll() is None:
			self.proc.terminate()
			try:
				self.proc.wait(timeout=4)
			except subprocess.TimeoutExpired:
				self.proc.kill()
		self.proc = None
		# если окно висело от прошлого запуска
		subprocess.run(["pkill", "-f", str(PANEL)], capture_output=True)

	def quit_all(self) -> None:
		self.stop_panel()
		os._exit(0)


def run_menubar() -> None:
	from AppKit import (
		NSApplication,
		NSApplicationActivationPolicyAccessory,
		NSImage,
		NSMenu,
		NSMenuItem,
		NSObject,
		NSStatusBar,
		NSVariableStatusItemLength,
	)
	from Foundation import NSTimer

	ctl = Controller()
	icon_path = ROOT / "assets" / "icons" / "exe_icon.png"

	class AppDelegate(NSObject):
		def applicationDidFinishLaunching_(self, _note) -> None:
			self.status = NSStatusBar.systemStatusBar().statusItemWithLength_(NSVariableStatusItemLength)
			btn = self.status.button()
			if icon_path.is_file():
				img = NSImage.alloc().initWithContentsOfFile_(str(icon_path))
				if img is not None:
					img.setSize_((18, 18))
					img.setTemplate_(True)
					btn.setImage_(img)
			btn.setTitle_("VPN")
			menu = NSMenu.alloc().init()
			self.item_status = NSMenuItem.alloc().initWithTitle_action_keyEquivalent_("● выкл", None, "")
			self.item_status.setEnabled_(False)
			menu.addItem_(self.item_status)
			menu.addItem_(NSMenuItem.separatorItem())
			self.item_open = NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
				"Открыть окно", "openWindow:", ""
			)
			menu.addItem_(self.item_open)
			self.item_toggle = NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
				"Вкл / выкл (кнопка в окне)", None, ""
			)
			self.item_toggle.setEnabled_(False)
			menu.addItem_(self.item_toggle)
			menu.addItem_(NSMenuItem.separatorItem())
			item_quit = NSMenuItem.alloc().initWithTitle_action_keyEquivalent_("Выход", "quitApp:", "q")
			menu.addItem_(item_quit)
			self.status.setMenu_(menu)
			NSTimer.scheduledTimerWithTimeInterval_target_selector_userInfo_repeats_(
				1.0, self, "tick:", None, True
			)
			# окно в фоне, чтобы минька сразу появилась
			ctl.start_panel_async()

		def tick_(self, _timer) -> None:
			st = _read_status()
			state = str(st.get("state") or "off")
			node = str(st.get("node") or "").strip()
			alive = ctl.panel_alive()
			if not alive:
				title = "● окно закрыто"
			elif state == "up":
				title = "● on" + (f" · {node[:28]}" if node else "")
			elif state == "search":
				title = "● поиск…"
			elif state == "down":
				note = str(st.get("note") or "ошибка")
				title = "● " + note[:40]
			else:
				title = "● выкл"
			self.item_status.setTitle_(title)
			btn = self.status.button()
			if btn is not None:
				btn.setToolTip_("LinkVPN: " + title)

		def openWindow_(self, _sender) -> None:
			ctl.start_panel_async(force_reopen=True)

		def applicationShouldHandleReopen_hasVisibleWindows_(self, _app, _flag) -> bool:
			_log("reopen из Finder/Dock")
			ctl.start_panel_async(force_reopen=True)
			return True

		def quitApp_(self, _sender) -> None:
			_log("выход")
			try:
				if MENUBAR_PID.is_file() and MENUBAR_PID.read_text(encoding="utf-8").strip() == str(os.getpid()):
					MENUBAR_PID.unlink()
			except OSError:
				pass
			ctl.quit_all()

	def _on_reopen(_signum, _frame) -> None:
		ctl.start_panel_async(force_reopen=True)

	signal.signal(signal.SIGUSR1, _on_reopen)

	app = NSApplication.sharedApplication()
	delegate = AppDelegate.alloc().init()
	app.setDelegate_(delegate)
	# минька только в меню баре; окно панели — отдельный процесс
	app.setActivationPolicy_(NSApplicationActivationPolicyAccessory)
	app.run()


def _signal_existing() -> bool:
	try:
		pid = int(MENUBAR_PID.read_text(encoding="utf-8").strip())
	except (OSError, ValueError):
		return False
	if pid <= 0 or pid == os.getpid():
		return False
	try:
		os.kill(pid, signal.SIGUSR1)
		_log(f"повторный запуск -> SIGUSR1 в pid={pid}")
		return True
	except OSError:
		return False


def main() -> None:
	if sys.platform != "darwin":
		print("только macOS", file=sys.stderr)
		sys.exit(1)
	os.chdir(ROOT)
	if _signal_existing():
		return
	try:
		MENUBAR_PID.write_text(str(os.getpid()), encoding="utf-8")
	except OSError:
		pass
	signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
	run_menubar()


if __name__ == "__main__":
	main()
