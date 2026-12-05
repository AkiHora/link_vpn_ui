#!/usr/bin/env python3
"""Окно LinkVPN для macOS — минимализм и паритет с Windows."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from nicegui import app, ui

MAC_DIR = Path(__file__).resolve().parent
ROOT = MAC_DIR.parent
if str(ROOT) not in sys.path:
	sys.path.insert(0, str(ROOT))
if str(MAC_DIR) not in sys.path:
	sys.path.insert(0, str(MAC_DIR))

import vpn_close_guard
import vpn_link
from vpn_mac_engine import Engine, read_status

AUTHOR_FILE = ROOT / "LinkVPN.author"
VERSION_FILE = MAC_DIR / "VERSION_MAC"
CONFIRM_CLOSE_FLAG = MAC_DIR / "vpn_panel_confirm_close.flag"
REPO_NAME = "link_vpn_ui"
REPO_URL = "https://github.com/AkiHora/link_vpn_ui.git"
VERSION_URL = f"https://raw.githubusercontent.com/AkiHora/{REPO_NAME}/master/mac/VERSION_MAC"
UI_PORT = 8792
_versions = {"local": "", "remote": "", "busy": False, "ok": False}
_faces: list["Face"] = []

CSS = """
html, body, #app, .q-layout, .q-page-container, .q-page, .nicegui-content {
	margin: 0; background: #05060a !important; color: #d7deea; overflow: hidden;
	font-family: "SF Pro Display", "Segoe UI", sans-serif;
}
.q-page, .nicegui-content {
	width: 100% !important; min-height: 100vh !important; padding: 0 !important;
	display: flex !important; align-items: center !important; justify-content: center !important;
}
.face {
	position: relative; width: 100%; min-height: 100vh;
	display: flex; flex-direction: column; align-items: center; justify-content: center;
	gap: 28px;
	background: radial-gradient(420px 220px at 50% 28%, rgba(90, 140, 255, 0.10), transparent 70%), #05060a;
}
.ring {
	width: 188px; height: 188px; border-radius: 50%;
	display: grid; place-items: center; background: transparent;
	box-shadow: inset 0 0 0 1px #1c2230; transition: box-shadow 0.45s ease;
}
.ring.up { box-shadow: inset 0 0 0 2px #6ef3d0, 0 0 48px rgba(110,243,208,0.22); }
.ring.search, .ring.partial { box-shadow: inset 0 0 0 2px #e6c36a, 0 0 36px rgba(230,195,106,0.16); }
.ring.down { box-shadow: inset 0 0 0 2px #ff5d6c, 0 0 36px rgba(255,93,108,0.18); }
button.pwr {
	width: 132px; height: 132px; border-radius: 50%; border: 0; padding: 0; cursor: pointer;
	display: grid; place-items: center;
	background: radial-gradient(circle at 50% 38%, #1b2130, #0a0c11 72%);
	color: #7d8798; box-shadow: inset 0 0 0 1px #2a3142;
}
button.pwr.on { color: #8fffe6; box-shadow: inset 0 0 0 1px #1c6e5e, 0 0 28px rgba(110,243,208,0.35); }
button.pwr.wait { color: #e6c36a; }
button.pwr.bad { color: #ff5d6c; }
.time {
	font-size: 44px; letter-spacing: 0.12em; font-variant-numeric: tabular-nums;
	color: #edf2f8; line-height: 1;
}
.time.dim { color: #3c4454; }
.place { display: flex; flex-direction: column; align-items: center; gap: 5px; min-height: 40px; max-width: 340px; }
.place.dim { gap: 0; }
.vpn { min-height: 14px; font-size: 11px; letter-spacing: 0.34em; text-transform: uppercase; color: #6ef3d0; }
.place.dim .vpn { min-height: 0; color: transparent; }
.srvbox { position: relative; width: 320px; height: 22px; overflow: hidden; }
.srvline {
	position: absolute; left: 0; right: 0; height: 22px;
	font-size: 15px; letter-spacing: 0.02em; line-height: 22px;
	text-align: center; color: #e8eef8; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.srvline.prev { opacity: 0; transform: translateY(-100%); }
.place.dim .srvline { color: #3c4454; }
.srvbox.test:not(.swap) .now { animation: weak 1.8s ease-in-out infinite; }
.srvbox.swap .prev { animation: outup 0.42s ease forwards; }
.srvbox.swap .now { animation: inup 0.42s ease forwards; }
@keyframes weak { 50% { opacity: 0.4; } }
@keyframes outup {
	from { transform: translateY(0); opacity: 0.4; }
	to { transform: translateY(-110%); opacity: 0; }
}
@keyframes inup {
	from { transform: translateY(110%); opacity: 0; }
	to { transform: translateY(0); opacity: 1; }
}
.steps { display: flex; gap: 6px; width: 196px; height: 6px; }
.steps i { flex: 1; border-radius: 3px; background: #1c2230; display: block; }
.steps i.done { background: #6ef3d0; }
.steps i.now { background: #e6c36a; }
.steps i.bad { background: #ff5d6c; }
.lamps { display: flex; gap: 28px; }
.lamp { display: flex; flex-direction: column; align-items: center; gap: 8px; width: 54px; }
.dot { width: 14px; height: 14px; border-radius: 50%; background: #232833; box-shadow: inset 0 0 0 1px #111; }
.dot.ok { background: #6ef3d0; box-shadow: 0 0 12px rgba(110,243,208,0.85); }
.dot.bad { background: #ff5d6c; box-shadow: 0 0 12px rgba(255,93,108,0.75); }
.dot.wait { background: #e6c36a; box-shadow: 0 0 10px rgba(230,195,106,0.7); animation: blink 1.1s ease-in-out infinite; }
.tag { font-size: 11px; letter-spacing: 0.28em; color: #6d788c; }
.tools { position: absolute; top: 16px; right: 16px; z-index: 2; }
button.tool {
	width: 36px; height: 36px; border-radius: 10px; padding: 0; cursor: pointer;
	display: grid; place-items: center; border: 1px solid #2a3142; background: #0c1018; color: #8b95a8;
}
.sheet {
	display: none; position: absolute; inset: 0; z-index: 3; box-sizing: border-box;
	padding: 22px 22px 28px; overflow: auto; background: #05060a; flex-direction: column; gap: 18px;
}
.sheet.show { display: flex; }
.sheethead { display: flex; align-items: center; gap: 12px; }
button.back {
	width: 36px; height: 36px; border-radius: 10px; padding: 0; cursor: pointer;
	display: grid; place-items: center; border: 1px solid #2a3142; background: #0c1018; color: #d7deea;
}
.shtitle { font-size: 13px; letter-spacing: 0.22em; color: #8b95a8; text-transform: uppercase; }
.opts { display: flex; flex-direction: column; gap: 10px; }
.add { display: flex; gap: 8px; align-items: center; }
.sublink { flex: 1; }
.sublink .q-field__control {
	height: 48px; padding: 0 12px; border-radius: 12px; background: #0c1018; box-shadow: inset 0 0 0 1px #222833;
}
.sublink .q-field__native { color: #e8eef8; font-size: 13px; }
button.save, button.check, button.role {
	height: 48px; padding: 0 14px; border-radius: 12px; cursor: pointer;
	border: 1px solid #2a3142; background: #0c1018; color: #d7deea;
	letter-spacing: 0.12em; font-size: 12px; text-transform: uppercase;
}
button.check { height: 36px; padding: 0 12px; font-size: 11px; }
.opt {
	display: flex; align-items: center; justify-content: space-between;
	height: 52px; padding: 0 14px; border-radius: 12px; border: 1px solid #222833; background: #0c1018;
}
.optname { font-size: 12px; letter-spacing: 0.22em; text-transform: uppercase; color: #6ef3d0; }
button.del {
	width: 32px; height: 32px; border-radius: 10px; padding: 0; cursor: pointer;
	display: grid; place-items: center; border: 1px solid #2a3142; background: transparent; color: #8b95a8;
}
.miss { font-size: 12px; letter-spacing: 0.08em; color: #5c6678; }
.rolewrap { margin-top: auto; display: flex; flex-direction: column; gap: 8px; }
.verrow { display: flex; align-items: center; justify-content: space-between; gap: 10px; min-height: 40px; }
.vertext { font-size: 12px; letter-spacing: 0.06em; color: #8b95a8; line-height: 1.35; }
.vertext.new { color: #e6c36a; }
.facever {
	position: absolute; bottom: 16px; left: 0; right: 0;
	text-align: center; font-size: 11px; letter-spacing: 0.08em; color: #3c4454;
}
.facever.new { color: #8a7340; }
@keyframes blink { 50% { opacity: 0.35; } }
"""

_GEAR = (
	'<svg viewBox="0 0 24 24" width="18" height="18">'
	'<path fill="currentColor" d="M19.14 12.94c.04-.31.06-.63.06-.94s-.02-.63-.06-.94l2.03-1.58a.49.49 0 0 0 .12-.61l-1.92-3.32a.49.49 0 0 0-.59-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54a.48.48 0 0 0-.48-.41h-3.84c-.24 0-.43.17-.47.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96a.49.49 0 0 0-.59.22L2.74 8.87a.48.48 0 0 0 .12.61l2.03 1.58c-.04.31-.06.63-.06.94s.02.63.06.94l-2.03 1.58a.49.49 0 0 0-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.38 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.47-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-.22l1.92-3.32a.49.49 0 0 0-.12-.61l-2.03-1.58zM12 15.6A3.6 3.6 0 1 1 12 8.4a3.6 3.6 0 0 1 0 7.2z"/>'
	"</svg>"
)
_BACK = (
	'<svg viewBox="0 0 24 24" width="18" height="18">'
	'<path fill="currentColor" d="M15.4 7.4 14 6l-6 6 6 6 1.4-1.4L10.8 12z"/>'
	"</svg>"
)


def _step_html(on: bool, starting: bool, state: str, phase: str, full: bool) -> str:
	if not on and not starting:
		if state == "down":
			return '<i class="bad"></i><i></i><i></i><i></i>'
		return "<i></i><i></i><i></i><i></i>"
	if full:
		return '<i class="done"></i><i class="done"></i><i class="done"></i><i class="done"></i>'
	if state == "down":
		return '<i class="done"></i><i class="done"></i><i class="done"></i><i class="bad"></i>'
	if phase == "tun":
		return '<i class="done"></i><i class="done"></i><i class="now"></i><i></i>'
	if phase == "socks" or state == "search":
		return '<i class="done"></i><i class="now"></i><i></i><i></i>'
	return '<i class="now"></i><i></i><i></i><i></i>'


def _author() -> bool:
	return AUTHOR_FILE.is_file()


def _cmd(args: list[str]) -> tuple[int, str]:
	proc = subprocess.run(args, cwd=str(ROOT), capture_output=True)
	text = ((proc.stdout or b"") + (proc.stderr or b"")).decode("utf-8", "replace").strip()
	return proc.returncode, text


def _last(text: str) -> str:
	return (text.splitlines()[-1].strip() if text else "не вышло")[:140]


def _read_version(text: str) -> str:
	for line in text.splitlines():
		line = line.strip()
		if line and not line.startswith("#"):
			return line
	return ""


def _local_version() -> str:
	try:
		return _read_version(VERSION_FILE.read_text(encoding="utf-8")) or "?"
	except OSError:
		return "?"


def _fetch_remote_version() -> str:
	req = urllib.request.Request(VERSION_URL, headers={"User-Agent": "LinkVPN-mac"})
	try:
		with urllib.request.urlopen(req, timeout=8) as resp:
			return _read_version(resp.read().decode("utf-8", "replace")) or "?"
	except (urllib.error.URLError, TimeoutError, OSError):
		return "?"


def _version_tuple(text: str) -> tuple[int, ...] | None:
	raw = text.strip()
	if raw.startswith("mac/"):
		raw = raw[4:]
	parts = raw.split(".")
	if not parts or not all(part.isdigit() for part in parts):
		return None
	return tuple(int(part) for part in parts)


def _remote_newer() -> bool:
	local = _version_tuple(_versions.get("local") or "")
	remote = _version_tuple(_versions.get("remote") or "")
	return bool(local is not None and remote is not None and remote > local)


def _version_line() -> str:
	return f"лок {_versions.get('local') or _local_version()} · гит {_versions.get('remote') or '…'}"


def _refresh_versions() -> None:
	if _versions["busy"]:
		return
	_versions["busy"] = True
	try:
		_versions["local"] = _local_version()
		_versions["remote"] = _fetch_remote_version()
		_versions["ok"] = True
	finally:
		_versions["busy"] = False


def _update() -> str:
	code, text = _cmd(["git", "remote"])
	if code != 0 or "origin" not in text.split():
		return "обновлять пока неоткуда"
	code, text = _cmd(["git", "pull", "--ff-only"])
	if code != 0:
		return _last(text)
	_refresh_versions()
	if "Already up to date" in text:
		return "уже последняя версия"
	return "обновлено " + (_versions.get("local") or "")


class Face:
	def __init__(self, engine: Engine) -> None:
		self.engine = engine
		self.view = "main"
		self.dots: dict[str, object] = {}
		self._sub_cache: dict[str, str] = {}
		self._sub_busy: set[str] = set()
		self._srv_text = ""
		self._swap_until = 0.0
		self._clock_epoch: float | None = None
		self._clock_key: tuple[str, str] | None = None
		self._role_busy = False
		self._role_msg = ""
		self._role_shown = ""
		self._ver_shown = ""
		self._ver_new = False
		ui.add_head_html(
			"<script>"
			"setInterval(function(){"
			"var el=document.querySelector('.time');"
			"if(!el) return;"
			"var on=el.dataset.on==='1';"
			"var t0=parseFloat(el.dataset.t0||'0');"
			"var whole=0;"
			"if(on && t0) whole=Math.max(0, Math.floor(Date.now()/1000 - t0));"
			"var hh=String(Math.floor(whole/3600)).padStart(2,'0');"
			"var mm=String(Math.floor((whole%3600)/60)).padStart(2,'0');"
			"var ss=String(whole%60).padStart(2,'0');"
			"var text=hh+':'+mm+':'+ss;"
			"if(el.textContent!==text) el.textContent=text;"
			"el.classList.toggle('dim', !on);"
			"},250);"
			"</script>"
		)
		ui.add_css(CSS)
		with ui.element("div").classes("face"):
			with ui.element("div").classes("tools"):
				gear = ui.element("button").classes("tool")
				gear.props("type=button")
				gear.on("click", lambda: self._open("settings"))
				with gear:
					ui.html(_GEAR, sanitize=False)
			self.ring = ui.element("div").classes("ring off")
			with self.ring:
				self.pwr = ui.element("button").classes("pwr")
				self.pwr.props("type=button")
				self.pwr.on("click", self.engine.toggle)
				with self.pwr:
					ui.html(
						'<svg viewBox="0 0 24 24" width="46" height="46">'
						'<path fill="currentColor" d="M13 3h-2v10h2V3zm4.83 2.17-1.42 1.42A6.92 6.92 0 0 1 19 12c0 3.87-3.13 7-7 7s-7-3.13-7-7c0-2.05.88-3.89 2.28-5.17L5.86 5.17A8.96 8.96 0 0 0 3 12a9 9 0 1 0 18 0c0-2.74-1.23-5.18-3.17-6.83z"/>'
						"</svg>",
						sanitize=False,
					)
			self.time = ui.label("00:00:00").classes("time dim")
			self.time.props("data-t0=0 data-on=0")
			self.place = ui.element("div").classes("place dim")
			with self.place:
				self.vpn = ui.label("").classes("vpn")
				self.srvbox = ui.element("div").classes("srvbox").props("id=link-srv")
				with self.srvbox:
					self.srv_prev = ui.label("").classes("srvline prev")
					self.srv = ui.label("—").classes("srvline now")
			self.steps = ui.html("<i></i><i></i><i></i><i></i>").classes("steps")
			with ui.element("div").classes("lamps"):
				for key, title in (("gpt", "GPT"), ("youtube", "YT"), ("cursor", "CUR")):
					with ui.element("div").classes("lamp"):
						self.dots[key] = ui.element("div").classes("dot")
						ui.label(title).classes("tag")
			self.face_ver = ui.label(_version_line()).classes("facever")
			self.settings = ui.element("div").classes("sheet")
			with self.settings:
				with ui.element("div").classes("sheethead"):
					back = ui.element("button").classes("back")
					back.props("type=button")
					back.on("click", lambda: self._open("main"))
					with back:
						ui.html(_BACK, sanitize=False)
					ui.label("подписки").classes("shtitle")
				self.opts = ui.element("div").classes("opts")
				self._fill_opts()
				with ui.element("div").classes("add"):
					self.sub_input = ui.input(placeholder="ссылка на подписку").classes("sublink").props("borderless dark")
					self.sub_input.on("keydown.enter", self._save_sub)
					save = ui.element("button").classes("save")
					save.props("type=button")
					save.on("click", self._save_sub)
					with save:
						ui.label("ок")
				self.sub_hint = ui.label("").classes("miss")
				with ui.element("div").classes("rolewrap"):
					with ui.element("div").classes("verrow"):
						self.ver_label = ui.label(_version_line()).classes("vertext")
						check = ui.element("button").classes("check")
						check.props("type=button")
						check.on("click", self._check_versions)
						with check:
							ui.label("проверить")
					if not _author():
						role = ui.element("button").classes("role")
						role.props("type=button")
						role.on("click", self._role)
						with role:
							ui.label("обновить")
					self.role_hint = ui.label("").classes("miss")
		_faces.append(self)
		timer = ui.timer(0.4, self._tick)
		hour = ui.timer(3600, self._check_versions)
		self._check_versions()

		def _drop() -> None:
			timer.cancel()
			hour.cancel()
			if self in _faces:
				_faces.remove(self)

		ui.context.client.on_disconnect(_drop)

	def _fill_opts(self) -> None:
		self.opts.clear()
		with self.opts:
			for row in vpn_link.subscription_rows():
				with ui.element("div").classes("opt"):
					ui.label(row["name"]).classes("optname")
					btn = ui.element("button").classes("del")
					btn.props("type=button")
					btn.on("click", lambda n=row["name"]: self._drop_sub(n))
					with btn:
						ui.label("×")

	def _save_sub(self, *_a) -> None:
		err = vpn_link.add_subscription(str(self.sub_input.value or ""))
		self.sub_hint.set_text(err)
		if not err:
			self.sub_input.value = ""
			self._fill_opts()

	def _drop_sub(self, name: str) -> None:
		vpn_link.remove_subscription(name)
		self.sub_hint.set_text("")
		self._fill_opts()

	def _show_server(self, text: str, testing: bool, dim: bool) -> None:
		if dim:
			self.place.classes(add="dim")
		else:
			self.place.classes(remove="dim")
		real = text not in ("", "—", "поиск")
		prev_real = self._srv_text not in ("", "—", "поиск")
		changed = real and prev_real and text != self._srv_text
		if testing and changed:
			old = self._srv_text
			self.srv_prev.set_text(old)
			self.srv.set_text(text)
			self._srv_text = text
			self._swap_until = time.time() + 0.48
			self.srvbox.classes(add="test")
			self.srvbox.classes(add="swap")
			payload = json.dumps({"prev": old, "now": text}, ensure_ascii=False)
			ui.run_javascript(
				"const p=" + payload + ";"
				"const el=document.getElementById('link-srv');"
				"if(!el) return;"
				"const a=el.querySelector('.prev');"
				"const b=el.querySelector('.now');"
				"if(a) a.textContent=p.prev;"
				"if(b) b.textContent=p.now;"
				"el.classList.add('test');"
				"el.classList.remove('swap');"
				"void el.offsetWidth;"
				"el.classList.add('swap');"
			)
			return
		self.srv.set_text(text)
		self._srv_text = text
		if testing and real:
			self.srvbox.classes(add="test")
		else:
			self.srvbox.classes(remove="test")
		if time.time() >= self._swap_until:
			self.srvbox.classes(remove="swap")

	def _check_versions(self) -> None:
		if _versions["busy"]:
			return
		threading.Thread(target=_refresh_versions, daemon=True).start()

	def _role(self) -> None:
		if self._role_busy:
			return
		self._role_busy = True
		self._role_msg = "секунду"
		threading.Thread(target=self._role_work, daemon=True).start()

	def _role_work(self) -> None:
		try:
			self._role_msg = _update()
		except Exception as exc:
			self._role_msg = str(exc)[:140]
		self._role_busy = False

	def _vpn_name(self, node: str, published: str) -> str:
		if published:
			return published
		if not node or node in self._sub_cache:
			return self._sub_cache.get(node, "")
		if node not in self._sub_busy:
			self._sub_busy.add(node)
			threading.Thread(target=self._load_sub, args=(node,), daemon=True).start()
		return ""

	def _load_sub(self, node: str) -> None:
		try:
			found = vpn_link.source_of(node)
		except Exception:
			found = ""
		self._sub_cache[node] = found
		self._sub_busy.discard(node)

	def _open(self, view: str) -> None:
		self.view = view
		self.paint()

	def _tick(self) -> None:
		self.engine.tick()
		self.paint()

	def paint(self) -> None:
		on = self.engine.running()
		starting = self.engine._starting
		vpn_close_guard.sync_close_confirm(CONFIRM_CLOSE_FLAG, on or starting)
		status = read_status()
		state = str(status.get("state") or "")
		targets = status.get("targets") if isinstance(status.get("targets"), dict) else {}
		failed = (not on) and (not starting) and state == "down"
		full = on and all(targets.get(name) == "ok" for name in ("gpt", "youtube", "cursor"))
		if failed:
			mode = "down"
		elif not on and not starting:
			mode = "off"
		elif full or state == "up":
			mode = "up"
		elif state == "down":
			mode = "down"
		else:
			mode = "search"
		for name in ("off", "up", "search", "down", "partial"):
			self.ring.classes(remove=name)
		self.ring.classes(add=mode)
		for name in ("on", "wait", "bad"):
			self.pwr.classes(remove=name)
		pwr = {"up": "on", "search": "wait", "down": "bad"}.get(mode, "")
		if pwr:
			self.pwr.classes(add=pwr)
		if full:
			if self._clock_epoch is None:
				self._clock_epoch = time.time() - self.engine.shown
			t0 = f"{self._clock_epoch:.3f}"
			active = "1"
		else:
			self._clock_epoch = None
			t0 = "0"
			active = "0"
		if (t0, active) != self._clock_key:
			self._clock_key = (t0, active)
			ui.run_javascript(
				"const el=document.querySelector('.time');"
				f"if(el){{el.dataset.t0='{t0}';el.dataset.on='{active}';}}"
			)
		self.steps.set_content(_step_html(on, starting, state, str(status.get("phase") or ""), full))
		active_view = on or starting or failed
		node = str(status.get("node") or "").strip() if active_view else ""
		sub = self._vpn_name(node, str(status.get("sub") or "").strip()) if active_view else ""
		if failed:
			self.vpn.set_text(sub)
			self._show_server(node or str(status.get("note") or "ошибка"), False, not (node or sub))
		elif not on and not starting:
			self.vpn.set_text("")
			self._show_server("—", False, True)
		elif node or sub:
			self.vpn.set_text(sub)
			self._show_server(node or "поиск", mode == "search", False)
		else:
			self.vpn.set_text("")
			self._show_server("поиск", False, True)
		for name, el in self.dots.items():
			flag = targets.get(name) if on else None
			if not on or flag is None:
				kind = "wait" if (on or starting) and mode == "search" else ""
			elif flag == "ok":
				kind = "ok"
			else:
				kind = "bad"
			for old in ("ok", "bad", "wait"):
				el.classes(remove=old)
			if kind:
				el.classes(add=kind)
		if self.view == "settings":
			self.settings.classes(add="show")
		else:
			self.settings.classes(remove="show")
		if self._role_shown != self._role_msg:
			self._role_shown = self._role_msg
			self.role_hint.set_text(self._role_msg)
		line = _version_line()
		newer = _remote_newer()
		if self._ver_shown != line or self._ver_new != newer:
			self._ver_shown = line
			self._ver_new = newer
			self.face_ver.set_text(line)
			self.ver_label.set_text(line)
			if newer:
				self.face_ver.classes(add="new")
				self.ver_label.classes(add="new")
			else:
				self.face_ver.classes(remove="new")
				self.ver_label.classes(remove="new")


def main() -> None:
	if sys.platform != "darwin":
		print("это Mac-сборка; на этой системе запускай обычный vpn_panel.py", file=sys.stderr)
	vpn_close_guard.sync_close_confirm(CONFIRM_CLOSE_FLAG, False)
	vpn_close_guard.install_close_guard(CONFIRM_CLOSE_FLAG)
	engine = Engine()

	@ui.page("/")
	def _page() -> None:
		Face(engine)

	def _closed(*_a) -> None:
		vpn_close_guard.sync_close_confirm(CONFIRM_CLOSE_FLAG, False)
		engine.stop()

	try:
		app.native.on("closed", _closed)
	except Exception:
		app.on_shutdown(_closed)

	ui.run(
		title="LinkVPN",
		reload=False,
		show=True,
		native=True,
		dark=True,
		window_size=(400, 640),
		host="127.0.0.1",
		port=UI_PORT,
	)


if __name__ == "__main__":
	main()
