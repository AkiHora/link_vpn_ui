#!/usr/bin/env python3
"""Окно Link: питание, время, три индикатора. Разбор — в логе."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from nicegui import app, ui

import vpn_close_guard
import vpn_link
import vpn_preflight
import vpn_proxy_watchdog
import vpn_win

VPN_DIR = Path(__file__).resolve().parent
STATUS_FILE = VPN_DIR / "vpn_proxy_status.json"
PID_FILE = VPN_DIR / "vpn_proxy_watchdog.pid"
TRY_PID = VPN_DIR / "vpn_link_try.pid"
TRY_STOP = VPN_DIR / "vpn_link_try.stop"
LAST_RESULT = VPN_DIR / "vpn_link_last_result.txt"
ENGINE_LOG = VPN_DIR / "vpn_panel_engine.log"
CONFIRM_CLOSE_FLAG = VPN_DIR / "vpn_panel_confirm_close.flag"
UI_PORT = 8791
CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200

CSS = """
html, body, #app, .q-layout, .q-page-container, .q-page, .nicegui-content {
	margin: 0; background: #05060a !important; color: #d7deea; overflow: hidden;
	font-family: Bahnschrift, "Segoe UI", sans-serif;
}
.q-page, .nicegui-content {
	width: 100% !important; min-height: 100vh !important; padding: 0 !important;
	display: flex !important; align-items: center !important; justify-content: center !important;
}
.face {
	position: relative;
	width: 100%; min-height: 100vh;
	display: flex; flex-direction: column; align-items: center; justify-content: center;
	gap: 28px;
	background:
		radial-gradient(420px 220px at 50% 28%, rgba(90, 140, 255, 0.10), transparent 70%),
		#05060a;
}
.ring {
	width: 188px; height: 188px; border-radius: 50%;
	display: grid; place-items: center;
	background: transparent;
	box-shadow: inset 0 0 0 1px #1c2230;
	transition: box-shadow 0.45s ease;
}
.ring.up { box-shadow: inset 0 0 0 2px #6ef3d0, 0 0 48px rgba(110,243,208,0.22); }
.ring.search, .ring.partial { box-shadow: inset 0 0 0 2px #e6c36a, 0 0 36px rgba(230,195,106,0.16); }
.ring.down { box-shadow: inset 0 0 0 2px #ff5d6c, 0 0 36px rgba(255,93,108,0.18); }
button.pwr {
	width: 132px; height: 132px; border-radius: 50%; border: 0; padding: 0; cursor: pointer;
	display: grid; place-items: center;
	background: radial-gradient(circle at 50% 38%, #1b2130, #0a0c11 72%);
	color: #7d8798;
	box-shadow: inset 0 0 0 1px #2a3142;
}
button.pwr.on { color: #8fffe6; box-shadow: inset 0 0 0 1px #1c6e5e, 0 0 28px rgba(110,243,208,0.35); }
button.pwr.wait { color: #e6c36a; }
button.pwr.bad { color: #ff5d6c; }
.time {
	font-size: 44px; letter-spacing: 0.12em; font-variant-numeric: tabular-nums;
	color: #edf2f8; line-height: 1;
}
.time.dim { color: #3c4454; }
.place {
	display: flex; flex-direction: column; align-items: center; gap: 5px;
	min-height: 40px; max-width: 340px;
}
.place.dim { gap: 0; }
.vpn {
	min-height: 14px;
	font-size: 11px; letter-spacing: 0.34em; text-transform: uppercase;
	color: #6ef3d0;
}
.vpn.fail {
	letter-spacing: 0.04em; text-transform: none; color: #e6a06a;
	max-width: 300px; line-height: 1.35; white-space: normal; text-align: center;
}
.place.dim .vpn { min-height: 0; color: transparent; }
.place.dim .vpn.fail { min-height: 14px; color: #e6a06a; }
.srvbox {
	position: relative; width: 320px; height: 22px; overflow: hidden;
}
.srvline {
	position: absolute; left: 0; right: 0; height: 22px;
	font-size: 15px; letter-spacing: 0.02em; line-height: 22px;
	text-align: center; color: #e8eef8;
	white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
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
.rolewrap { margin-top: auto; display: flex; flex-direction: column; gap: 8px; }
.verrow {
	display: flex; align-items: center; justify-content: space-between; gap: 10px;
	min-height: 40px;
}
.vertext {
	font-size: 12px; letter-spacing: 0.06em; color: #8b95a8; line-height: 1.35;
}
.vertext.new { color: #e6c36a; }
button.check {
	height: 36px; padding: 0 12px; border-radius: 10px; cursor: pointer;
	border: 1px solid #2a3142; background: #0c1018; color: #d7deea;
	letter-spacing: 0.12em; font-size: 11px; text-transform: uppercase; white-space: nowrap;
}
button.role {
	width: 100%; height: 48px; border-radius: 12px; cursor: pointer;
	border: 1px solid #2a3142; background: #0c1018; color: #d7deea;
	letter-spacing: 0.18em; font-size: 12px; text-transform: uppercase;
}
.facever {
	position: absolute; bottom: 16px; left: 0; right: 0;
	text-align: center; font-size: 11px; letter-spacing: 0.08em; color: #3c4454;
}
.facever.new { color: #8a7340; }
.lamps { display: flex; gap: 28px; }
.lamp { display: flex; flex-direction: column; align-items: center; gap: 8px; width: 54px; }
.dot {
	width: 14px; height: 14px; border-radius: 50%; background: #232833;
	box-shadow: inset 0 0 0 1px #111;
}
.dot.ok { background: #6ef3d0; box-shadow: 0 0 12px rgba(110,243,208,0.85); }
.dot.bad { background: #ff5d6c; box-shadow: 0 0 12px rgba(255,93,108,0.75); }
.dot.wait { background: #e6c36a; box-shadow: 0 0 10px rgba(230,195,106,0.7); animation: blink 1.1s ease-in-out infinite; }
.tag { font-size: 11px; letter-spacing: 0.28em; color: #6d788c; }
.steps { display: flex; gap: 6px; width: 196px; height: 6px; }
.steps i { flex: 1; border-radius: 3px; background: #1c2230; display: block; }
.steps i.done { background: #6ef3d0; }
.steps i.now { background: #e6c36a; }
.steps i.bad { background: #ff5d6c; }
.tools { position: absolute; top: 16px; right: 16px; z-index: 2; display: flex; gap: 8px; }
button.tool {
	width: 36px; height: 36px; border-radius: 10px; padding: 0; cursor: pointer;
	display: grid; place-items: center;
	border: 1px solid #2a3142; background: #0c1018; color: #8b95a8;
}
button.tool:hover { color: #e8eef8; border-color: #3d4b63; }
.sheet {
	display: none; position: absolute; inset: 0; z-index: 3;
	box-sizing: border-box; padding: 22px 22px 28px; overflow: auto;
	background: #05060a; flex-direction: column; gap: 18px;
}
.sheet.show { display: flex; }
.sheethead { display: flex; align-items: center; gap: 12px; }
button.back {
	width: 36px; height: 36px; border-radius: 10px; padding: 0; cursor: pointer;
	display: grid; place-items: center;
	border: 1px solid #2a3142; background: #0c1018; color: #d7deea;
}
.shtitle { font-size: 13px; letter-spacing: 0.22em; color: #8b95a8; text-transform: uppercase; }
.opts { display: flex; flex-direction: column; gap: 10px; }
.opts:empty { display: none; }
.add { display: flex; gap: 8px; align-items: center; }
.sublink { flex: 1; }
.sublink .q-field__control {
	height: 48px; padding: 0 12px; border-radius: 12px;
	background: #0c1018; box-shadow: inset 0 0 0 1px #222833;
}
.sublink .q-field__native { color: #e8eef8; font-size: 13px; }
.sublink .q-field__label, .sublink input::placeholder { color: #5c6678; }
button.save {
	height: 48px; padding: 0 14px; border-radius: 12px; cursor: pointer;
	border: 1px solid #2a3142; background: #0c1018; color: #d7deea;
	letter-spacing: 0.12em; font-size: 12px;
}
.opt {
	display: flex; align-items: center; justify-content: space-between; gap: 10px;
	height: 52px; padding: 0 14px; border-radius: 12px;
	border: 1px solid #222833; background: #0c1018;
}
.optname {
	font-size: 12px; letter-spacing: 0.22em; text-transform: uppercase; color: #6ef3d0;
}
.optname.domain {
	letter-spacing: 0.04em; text-transform: none; color: #d7deea;
	min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
button.del {
	width: 32px; height: 32px; border-radius: 10px; padding: 0; cursor: pointer;
	flex-shrink: 0; display: grid; place-items: center;
	border: 1px solid #2a3142; background: transparent; color: #8b95a8;
}
button.del:hover { color: #ff5d6c; border-color: #5a3038; }
.miss { font-size: 12px; letter-spacing: 0.08em; color: #5c6678; }
.miss:empty { display: none; }
button.sw {
	width: 46px; height: 26px; border-radius: 13px; border: 1px solid #2a3142;
	background: #121722; padding: 0; cursor: pointer; position: relative;
}
button.sw i {
	position: absolute; top: 3px; left: 3px; width: 18px; height: 18px; border-radius: 50%;
	background: #7d8798; display: block;
}
button.sw.on { background: #14382f; border-color: #1c6e5e; }
button.sw.on i { left: 21px; background: #6ef3d0; }
@keyframes blink { 50% { opacity: 0.35; } }
"""

SITES = (("gpt", "GPT"), ("youtube", "YouTube"), ("cursor", "Cursor"))
AUTHOR_FILE = VPN_DIR / "LinkVPN.author"
VERSION_FILE = VPN_DIR / "VERSION_WIN"
REPO_NAME = "link_vpn_ui"
REPO_URL = "https://github.com/AkiHora/link_vpn_ui.git"
VERSION_URL = f"https://raw.githubusercontent.com/AkiHora/{REPO_NAME}/master/VERSION_WIN"
ARCHIVE_URL = f"https://github.com/AkiHora/{REPO_NAME}/archive/refs/heads/master.zip"
UPDATE_BACKUP = VPN_DIR / "vpn_update_backup"
# Локальные файлы клиента — zip-обновление их не трогает.
_UPDATE_KEEP = frozenset({
	"vpn_secrets.local.txt",
	"vpn_report_token.txt",
	"vpn_report_url.txt",
	"vpn_report_webhook.txt",
	"LinkVPN.author",
	"LinkVPN.path",
	"LinkVPN.task.xml",
	"LinkVPN.task.ps1",
	"LinkVPN.lnk",
	"vpn_panel_settings.json",
	"vpn_user_bypass.txt",
	"vpn_proxy_proxy_backup.json",
	"vpn_sub_cache.json",
	"vpn_node_stats.json",
	"vpn_link_memory.json",
	"vpn_link_ledger.json",
})
_versions = {
	"local": "",
	"remote": "",
	"busy": False,
	"ok": False,
	"phase": "idle",  # idle | checking | done | error
	"error": "",
	"ahead": 0,
	"dirty": False,
}
_version_lock = threading.Lock()


def _author() -> bool:
	return AUTHOR_FILE.is_file()


_git_exe: str | None = None


def _resolve_git() -> str:
	"""git из PATH или типичных путей Windows (у ноута часто нет в PATH панели)."""
	global _git_exe
	if _git_exe is not None:
		return _git_exe
	found = shutil.which("git")
	if found:
		_git_exe = found
		return _git_exe
	if os.name == "nt":
		cands = [
			Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "cmd" / "git.exe",
			Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Git" / "cmd" / "git.exe",
			Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Git" / "cmd" / "git.exe",
		]
		for path in cands:
			if path.is_file():
				_git_exe = str(path)
				return _git_exe
	_git_exe = ""
	return _git_exe


def _cmd(args: list[str]) -> tuple[int, str]:
	run = list(args)
	if run and run[0] == "git":
		git = _resolve_git()
		if not git:
			return 127, "нет Git — поставь git-scm.com и перезапусти"
		run[0] = git
	try:
		proc = subprocess.run(
			run,
			cwd=str(VPN_DIR),
			capture_output=True,
			creationflags=CREATE_NO_WINDOW,
		)
	except FileNotFoundError:
		return 127, f"нет команды: {run[0]}"
	except OSError as exc:
		return 127, str(exc)[:140]
	text = ((proc.stdout or b"") + (proc.stderr or b"")).decode("utf-8", "replace").strip()
	return proc.returncode, text


def _last(text: str) -> str:
	line = text.splitlines()[-1].strip() if text else "не вышло"
	return line[:140]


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


def _origin_version_ref() -> str:
	code, text = _cmd(["git", "rev-parse", "--abbrev-ref", "origin/HEAD"])
	if code == 0 and text.strip().startswith("origin/"):
		return text.strip() + ":VERSION_WIN"
	for name in ("origin/master", "origin/main"):
		code, _ = _cmd(["git", "rev-parse", "--verify", name])
		if code == 0:
			return name + ":VERSION_WIN"
	return "origin/master:VERSION_WIN"


def _fetch_version_http() -> tuple[str, str]:
	"""VERSION_WIN с raw.githubusercontent (для клиентов без Git)."""
	req = urllib.request.Request(
		VERSION_URL + f"?t={int(time.time())}",
		headers={"User-Agent": "LinkVPN", "Cache-Control": "no-cache"},
	)
	try:
		with urllib.request.urlopen(req, timeout=8) as resp:
			ver = _read_version(resp.read().decode("utf-8", "replace")) or ""
			if not ver:
				return "", "пустой VERSION_WIN"
			return ver, ""
	except TimeoutError:
		return "", "таймаут GitHub"
	except urllib.error.HTTPError as exc:
		return "", f"GitHub HTTP {exc.code}"
	except urllib.error.URLError as exc:
		return "", f"нет сети: {exc.reason}"
	except OSError as exc:
		return "", str(exc)[:80]


def _fetch_remote_version() -> tuple[str, str]:
	"""Автор: git fetch. Клиент: HTTP — Git не нужен."""
	if _author() and _resolve_git():
		code, text = _cmd(["git", "fetch", "--quiet", "origin"])
		if code == 0:
			code, text = _cmd(["git", "show", _origin_version_ref()])
			if code != 0:
				return "", _last(text) or "нет VERSION_WIN на origin"
			ver = _read_version(text) or ""
			if not ver:
				return "", "пустой VERSION_WIN на origin"
			return ver, ""
	return _fetch_version_http()


def _skip_update_path(rel: Path) -> bool:
	parts = rel.parts
	if "__pycache__" in parts or ".git" in parts or "vpn_update_backup" in parts:
		return True
	if rel.name in _UPDATE_KEEP:
		return True
	if rel.name.endswith((".pid", ".log", ".err", ".flag", ".stop")):
		return True
	return False


def _update_zip() -> str:
	"""Скачать master.zip с GitHub и наложить поверх папки (секреты не трогаем)."""
	req = urllib.request.Request(ARCHIVE_URL, headers={"User-Agent": "LinkVPN"})
	try:
		with urllib.request.urlopen(req, timeout=120) as resp:
			blob = resp.read()
	except TimeoutError:
		return "таймаут загрузки"
	except urllib.error.HTTPError as exc:
		return f"GitHub HTTP {exc.code}"
	except urllib.error.URLError as exc:
		return f"нет сети: {exc.reason}"
	except OSError as exc:
		return str(exc)[:80]
	if len(blob) < 1000:
		return "пустой архив с GitHub"
	locked = 0
	copied = 0
	with tempfile.TemporaryDirectory(prefix="linkvpn_upd_") as tmp:
		zpath = Path(tmp) / "repo.zip"
		zpath.write_bytes(blob)
		try:
			with zipfile.ZipFile(zpath, "r") as zf:
				zf.extractall(tmp)
		except zipfile.BadZipFile:
			return "битый архив с GitHub"
		roots = [
			p for p in Path(tmp).iterdir()
			if p.is_dir() and p.name.startswith(REPO_NAME)
		]
		if not roots:
			return "в архиве нет папки репо"
		src = roots[0]
		# Откат вручную: старые файлы лежат тут, если новая версия не взлетит.
		backup = UPDATE_BACKUP / (_local_version() or "old")
		for path in src.rglob("*"):
			if not path.is_file():
				continue
			rel = path.relative_to(src)
			if _skip_update_path(rel):
				continue
			dest = VPN_DIR / rel
			try:
				if dest.is_file():
					if dest.read_bytes() == path.read_bytes():
						continue
					(backup / rel).parent.mkdir(parents=True, exist_ok=True)
					shutil.copy2(dest, backup / rel)
				dest.parent.mkdir(parents=True, exist_ok=True)
				shutil.copy2(path, dest)
				copied += 1
			except OSError:
				locked += 1
	if copied == 0:
		return "не удалось записать файлы" if locked else "файлы и так свежие"
	_refresh_versions()
	ver = _versions.get("local") or _local_version() or ""
	if locked:
		return f"обновлено {ver}, но {locked} файлов занято — перезапусти Link"
	_relaunch_panel()
	return "обновлено " + ver + " — перезапускаю окно"


def _relaunch_panel() -> None:
	"""Новый процесс панели ждёт смерти этого и стартует; туннель не трогаем."""
	exe = Path(sys.executable)
	if exe.name.lower() == "python.exe" and exe.with_name("pythonw.exe").is_file():
		exe = exe.with_name("pythonw.exe")
	waiter = (
		"import ctypes,subprocess,sys,time\n"
		"pid=int(sys.argv[1])\n"
		"k=ctypes.windll.kernel32\n"
		"for _ in range(100):\n"
		"    h=k.OpenProcess(0x100000,False,pid)\n"
		"    if not h: break\n"
		"    r=k.WaitForSingleObject(h,100); k.CloseHandle(h)\n"
		"    if r==0: break\n"
		"time.sleep(0.8)\n"
		"subprocess.Popen([sys.executable,sys.argv[2]],cwd=sys.argv[3])\n"
	)
	subprocess.Popen(
		[str(exe), "-c", waiter, str(os.getpid()), str(VPN_DIR / "vpn_panel.py"), str(VPN_DIR)],
		cwd=str(VPN_DIR),
		creationflags=CREATE_NO_WINDOW | 0x00000008,  # DETACHED_PROCESS
	)
	threading.Timer(2.5, lambda: os._exit(0)).start()


def _commits_ahead() -> int:
	ref = _origin_version_ref().split(":")[0]  # origin/master
	code, text = _cmd(["git", "rev-list", "--left-right", "--count", f"{ref}...HEAD"])
	if code != 0 or not text.strip():
		return 0
	parts = text.strip().split()
	if len(parts) != 2:
		return 0
	try:
		_behind, ahead = int(parts[0]), int(parts[1])
	except ValueError:
		return 0
	return ahead


def _working_tree_dirty() -> bool:
	code, text = _cmd(["git", "status", "--porcelain"])
	return code == 0 and bool(text.strip())


def _version_tuple(text: str) -> tuple[int, ...] | None:
	raw = text.strip()
	if raw.startswith("W"):
		raw = raw[1:]
	parts = raw.split(".")
	if not parts or not all(part.isdigit() for part in parts):
		return None
	return tuple(int(part) for part in parts)


def _remote_newer() -> bool:
	local = _version_tuple(_versions.get("local") or "")
	remote = _version_tuple(_versions.get("remote") or "")
	if local is None or remote is None:
		return False
	return remote > local


def _version_line() -> str:
	local = _versions.get("local") or _local_version()
	# * = есть незалитые правки или незапушенные коммиты (версия ещё «сырая»).
	if _versions.get("dirty") or int(_versions.get("ahead") or 0) > 0:
		local = f"{local}*"
	phase = _versions.get("phase") or "idle"
	if phase == "checking":
		return f"лок {local} · гит …"
	if phase == "error":
		return f"лок {local} · гит ошибка"
	remote = _versions.get("remote") or "—"
	return f"лок {local} · гит {remote}"


def _version_hint() -> str:
	phase = _versions.get("phase") or "idle"
	if phase == "checking":
		return "спрашиваю GitHub…"
	if phase == "error":
		return str(_versions.get("error") or "не удалось проверить")
	if phase == "done":
		if _remote_newer():
			return "есть обновление — нажми обновить"
		local = _versions.get("local") or ""
		remote = _versions.get("remote") or ""
		if local and remote and local != remote:
			return "локально новее — нажми залить"
		if int(_versions.get("ahead") or 0) > 0:
			return "есть незапушенные коммиты — нажми залить"
		if _versions.get("dirty"):
			return "есть незалитые правки — нажми залить"
		return "уже совпадает с гитом"
	return ""


def _refresh_versions() -> None:
	if not _version_lock.acquire(blocking=False):
		return
	_versions["busy"] = True
	_versions["phase"] = "checking"
	_versions["error"] = ""
	try:
		_versions["local"] = _local_version()
		ver, err = _fetch_remote_version()
		if err:
			_versions["remote"] = ""
			_versions["error"] = err
			_versions["ok"] = False
			_versions["phase"] = "error"
			_versions["ahead"] = 0
			_versions["dirty"] = _working_tree_dirty()
		else:
			_versions["remote"] = ver
			_versions["error"] = ""
			_versions["ok"] = True
			_versions["phase"] = "done"
			_versions["ahead"] = _commits_ahead()
			_versions["dirty"] = _working_tree_dirty()
	except Exception as exc:
		_versions["remote"] = ""
		_versions["error"] = str(exc)[:80]
		_versions["ok"] = False
		_versions["phase"] = "error"
		_versions["ahead"] = 0
		_versions["dirty"] = False
	finally:
		_versions["busy"] = False
		_version_lock.release()


def _bump_version() -> str:
	cur = _local_version().strip()
	raw = cur[1:] if cur.startswith("W") else cur
	parts = raw.split(".")
	if len(parts) >= 1 and all(part.isdigit() for part in parts):
		while len(parts) < 4:
			parts.append("0")
		parts[-1] = str(int(parts[-1]) + 1)
		nxt = "W" + ".".join(parts)
	else:
		nxt = "W0.1.3.1"
	VERSION_FILE.write_text(nxt + "\n", encoding="utf-8")
	_versions["local"] = nxt
	return nxt


def _ensure_origin() -> str:
	code, text = _cmd(["git", "remote"])
	if code != 0:
		return _last(text)
	if "origin" not in text.split():
		code, text = _cmd(["git", "remote", "add", "origin", REPO_URL])
		if code != 0:
			return _last(text)
	return ""


def _push_origin() -> str:
	err = _ensure_origin()
	if err:
		return err
	code, text = _cmd(["git", "push", "-u", "origin", "HEAD"])
	if code != 0:
		return _last(text)
	return ""


def _upload() -> str:
	if not _author():
		return "это не ваша копия"
	code, _ = _cmd(["git", "check-ignore", "-q", "vpn_secrets.local.txt"])
	if code != 0:
		return "заливка остановлена: подписки не скрыты"
	code, text = _cmd(["git", "add", "-A"])
	if code != 0:
		return _last(text)
	code, text = _cmd(["git", "status", "--porcelain"])
	if code != 0:
		return _last(text)
	dirty = bool(text.strip())
	if dirty:
		_bump_version()
		code, text = _cmd(["git", "add", "-A"])
		if code != 0:
			return _last(text)
		code, text = _cmd([
			"git",
			"-c", "user.name=Даниил",
			"-c", "user.email=55024563+AkiHora@users.noreply.github.com",
			"commit", "-m", "обновление LinkVPN",
		])
		if code != 0:
			return _last(text)
	else:
		# Чистое дерево: возможно просто не запушили прошлые коммиты.
		_cmd(["git", "fetch", "--quiet", "origin"])
		if _commits_ahead() <= 0:
			_refresh_versions()
			return "уже в гите " + (_local_version() or "")
	err = _push_origin()
	if err:
		return err
	_refresh_versions()
	return "залито " + (_versions.get("local") or _local_version() or "")


def _update() -> str:
	"""Клиент: zip с GitHub, без установки Git."""
	before = _local_version()
	remote, err = _fetch_version_http()
	if err:
		return err
	if remote and before == remote:
		_refresh_versions()
		return "уже последняя версия"
	return _update_zip()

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


def _pid_alive(pid: int) -> bool:
	if pid <= 0:
		return False
	import ctypes
	kernel32 = ctypes.windll.kernel32
	kernel32.OpenProcess.restype = ctypes.c_void_p
	handle = kernel32.OpenProcess(0x1000, False, pid)
	if not handle:
		return False
	kernel32.CloseHandle(handle)
	return True


def _clock_boot(engine: Engine) -> tuple[str, str]:
	on = engine.running()
	status = _read_status() if on else {}
	targets = status.get("targets") if isinstance(status.get("targets"), dict) else {}
	full = on and all(targets.get(name) == "ok" for name in ("gpt", "youtube", "cursor"))
	if not full:
		return "0", "0"
	engine.tick()
	return f"{time.time() - engine.shown:.3f}", "1"


def _step_html(on: bool, starting: bool, state: str, phase: str, full: bool) -> str:
	mark = ["", "", "", ""]
	if on or starting:
		mark[0] = "done" if on else "now"
	if on and (phase == "socks" or state == "search"):
		mark[1] = "now"
	if on and (phase == "tun" or state in ("up", "partial", "down")):
		mark[1] = "done"
		mark[2] = "done"
		mark[3] = "done" if full else ("bad" if state == "down" else "now")
	return "".join(f"<i class='{item}'></i>" if item else "<i></i>" for item in mark)


def _read_status() -> dict:
	try:
		return json.loads(STATUS_FILE.read_text(encoding="utf-8"))
	except (OSError, json.JSONDecodeError):
		return {}


def _read_last_result() -> str:
	try:
		text = LAST_RESULT.read_text(encoding="utf-8").strip()
	except OSError:
		return ""
	# Не показываем успешный итог как «ошибку» под кнопкой.
	if not text or text.startswith("Link держит"):
		return ""
	return text[:160]


def _log(msg: str) -> None:
	line = time.strftime("%H:%M:%S") + "  " + msg
	try:
		with ENGINE_LOG.open("a", encoding="utf-8") as fh:
			fh.write(line + "\n")
	except OSError:
		pass


def _happ_running() -> bool:
	"""Любой чужой VPN (Happ/Karing) — только индикатор, не управление."""
	return bool(vpn_proxy_watchdog.foreign_vpns_active())


def _engine_pid() -> int:
	try:
		return int(PID_FILE.read_text(encoding="utf-8").strip())
	except (OSError, ValueError):
		return 0


def _try_pid() -> int:
	try:
		return int(TRY_PID.read_text(encoding="utf-8").strip())
	except (OSError, ValueError):
		return 0


class Engine:
	def __init__(self) -> None:
		self.proc: subprocess.Popen | None = None
		self.log = None
		self.streak_t0: float | None = None
		self.shown = 0.0
		self._happ = False
		self._trace_key: tuple | None = None
		self._stopping = False
		self._stop_gen = 0
		self._starting = False
		self.block_msg = ""
		self.last_fail = ""
		self._was_active = self.running()
		self.pre_summary = ""
		vpn_proxy_watchdog.clear_dead_link_proxy()
		threading.Thread(target=self._happ_loop, name="happ-watch", daemon=True).start()
		threading.Thread(target=self._pre_loop, name="preflight", daemon=True).start()

	def _pre_loop(self) -> None:
		while True:
			try:
				self.pre_summary = vpn_preflight.summary(vpn_preflight.check())
			except Exception as exc:
				self.pre_summary = "проверка не удалась: " + str(exc)[:80]
			time.sleep(60)

	def _happ_loop(self) -> None:
		while True:
			try:
				self._happ = _happ_running()
			except Exception:
				self._happ = False
			time.sleep(2)

	def running(self) -> bool:
		if self._stopping:
			return False
		return _pid_alive(_try_pid())

	def start(self) -> None:
		self._stop_gen += 1
		self._stopping = False
		if self.running():
			_log("включение пропущено: уже запущено")
			return
		self.block_msg = vpn_preflight.quick_fatal()
		if self.block_msg:
			_log("включение отменено: " + self.block_msg)
			return
		self.last_fail = ""
		try:
			LAST_RESULT.unlink(missing_ok=True)
		except OSError:
			pass
		vpn_proxy_watchdog.clear_dead_link_proxy()
		self.streak_t0 = None
		try:
			TRY_STOP.unlink(missing_ok=True)
		except OSError:
			pass
		import ctypes
		exe = Path(sys.executable)
		if exe.name.lower() == "pythonw.exe":
			exe = exe.with_name("python.exe")
		script = str(VPN_DIR / "vpn_link_try.py")
		task = subprocess.run(
			["schtasks", "/Run", "/TN", "LinkVPN"],
			capture_output=True,
			creationflags=CREATE_NO_WINDOW,
		)
		if task.returncode == 0:
			self._starting = True
			_log("включение")
			return
		rc = ctypes.windll.shell32.ShellExecuteW(
			None, "runas", str(exe), subprocess.list2cmdline([script]), str(VPN_DIR), 0,
		)
		if rc <= 32:
			self._starting = False
			_log("права не подтверждены, сеть не менялась")
		else:
			self._starting = True
			_log("включение")

	def stop(self) -> None:
		self._stop_gen += 1
		gen = self._stop_gen
		self._stopping = True
		self._starting = False
		self.streak_t0 = None
		try:
			TRY_STOP.write_text("stop", encoding="utf-8")
		except OSError:
			pass
		_log("выключение")
		threading.Thread(target=self._finish_stop, args=(gen,), daemon=True).start()

	def _finish_stop(self, gen: int) -> None:
		for _ in range(16):
			if gen != self._stop_gen or not _pid_alive(_try_pid()):
				break
			time.sleep(0.25)
		pid = _try_pid()
		if gen == self._stop_gen and _pid_alive(pid):
			subprocess.run(
				["taskkill", "/PID", str(pid), "/T", "/F"],
				capture_output=True,
				creationflags=CREATE_NO_WINDOW,
			)
			_log("процесс остановлен, чужие VPN не трогал")
		if gen == self._stop_gen:
			self._stopping = False
			self.proc = None
			vpn_proxy_watchdog.clear_dead_link_proxy()

	def toggle(self) -> None:
		try:
			if self.running():
				self.stop()
			else:
				self.start()
		except Exception as exc:
			try:
				with open(ENGINE_LOG, "a", encoding="utf-8") as fh:
					fh.write(f"toggle: {exc}\n")
			except OSError:
				pass
		_refresh_faces()

	def tick(self) -> None:
		on = self.running()
		if on:
			self._starting = False
			self._was_active = True
			self.last_fail = ""
		elif self._was_active:
			self._was_active = False
			# Показываем причину только если процесс реально работал в этой сессии и сам упал.
			if not self._stopping:
				fail = _read_last_result()
				if fail and not fail.startswith("Остановлено"):
					self.last_fail = fail
		status = _read_status() if on else {}
		self._note(on, status)
		targets = status.get("targets") if isinstance(status.get("targets"), dict) else {}
		full = self.running() and all(targets.get(name) == "ok" for name in ("gpt", "youtube", "cursor"))
		now = time.monotonic()
		if full:
			if self.streak_t0 is None:
				self.streak_t0 = now
			self.shown = now - self.streak_t0
		else:
			self.streak_t0 = None
			self.shown = 0.0

	def _note(self, on: bool, status: dict) -> None:
		targets = status.get("targets") if isinstance(status.get("targets"), dict) else {}
		direct = status.get("direct") if isinstance(status.get("direct"), dict) else {}
		phase = str(status.get("phase") or ("off" if not on else status.get("state") or ""))
		sub = str(status.get("sub") or "") if on else ""
		key = (
			on,
			phase,
			sub,
			tuple((name, targets.get(name)) for name, _title in SITES),
			tuple((name, direct.get(name)) for name, _title in SITES),
		)
		if key == self._trace_key:
			return
		self._trace_key = key
		_log(
			f"фаза {phase or 'off'}"
			f" gpt={targets.get('gpt') or '—'}"
			f" yt={targets.get('youtube') or '—'}"
			f" cur={targets.get('cursor') or '—'}"
			f" sub={sub or '—'}"
			f" direct={direct or {}}"
		)

_faces: list[Face] = []


def _refresh_faces() -> None:
	for face in list(_faces):
		try:
			face.paint()
		except Exception:
			if face in _faces:
				_faces.remove(face)


class Face:
	"""Элементы одного окна. Их нельзя делить между Cursor и отдельной программой."""

	def __init__(self, engine: Engine) -> None:
		self.engine = engine
		self.dots: dict[str, object] = {}
		self.view = "main"
		self._sub_cache: dict[str, str] = {}
		self._sub_busy: set[str] = set()
		self._srv_text = ""
		self._swap_until = 0.0
		# settings jobs: None | "upload" | "report" (проверка версий — отдельно в _versions)
		self._job: str | None = None
		self._job_msg = ""
		self._job_until = 0.0
		self._hint_shown = ""
		self._ver_shown = ""
		self._ver_new = False
		self._check_shown = ""
		self._role_cap = ""
		self._report_cap = ""
		self._clock_key: tuple[str, str] | None = None
		self._clock_epoch: float | None = None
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
				self.pwr.on("click", self.toggle)
				with self.pwr:
					ui.html(
						'<svg viewBox="0 0 24 24" width="46" height="46">'
						'<path fill="currentColor" d="M13 3h-2v10h2V3zm4.83 2.17-1.42 1.42A6.92 6.92 0 0 1 19 12c0 3.87-3.13 7-7 7s-7-3.13-7-7c0-2.05.88-3.89 2.28-5.17L5.86 5.17A8.96 8.96 0 0 0 3 12a9 9 0 1 0 18 0c0-2.74-1.23-5.18-3.17-6.83z"/>'
						'</svg>',
						sanitize=False,
					)
			boot_t0, boot_on = _clock_boot(engine)
			self.time = ui.label("00:00:00").classes("time" if boot_on == "1" else "time dim")
			self.time.props(f"data-t0={boot_t0} data-on={boot_on}")
			self.place = ui.element("div").classes("place dim")
			with self.place:
				self.vpn = ui.label("").classes("vpn")
				self.srvbox = ui.element("div").classes("srvbox").props("id=link-srv")
				with self.srvbox:
					self.srv_prev = ui.label("").classes("srvline prev")
					self.srv = ui.label("—").classes("srvline now")
			self.steps = ui.html("<i></i><i></i><i></i><i></i>").classes("steps")
			self._clock_key = (boot_t0, boot_on)
			if boot_on == "1":
				self._clock_epoch = float(boot_t0)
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
				ui.label("исключения").classes("shtitle")
				self.bypass_opts = ui.element("div").classes("opts")
				self._fill_bypass()
				with ui.element("div").classes("add"):
					self.bypass_input = ui.input(placeholder="сайт или ссылка").classes("sublink").props("borderless dark")
					self.bypass_input.on("keydown.enter", self._save_bypass)
					bsave = ui.element("button").classes("save")
					bsave.props("type=button")
					bsave.on("click", self._save_bypass)
					with bsave:
						ui.label("ок")
				self.bypass_hint = ui.label("").classes("miss")
				with ui.element("div").classes("rolewrap"):
					with ui.element("div").classes("verrow"):
						self.ver_label = ui.label(_version_line()).classes("vertext")
						check = ui.element("button").classes("check")
						check.props("type=button")
						check.on("click", self._check_versions)
						with check:
							self.check_label = ui.label("проверить")
					role = ui.element("button").classes("role")
					role.props("type=button")
					role.on("click", self._role)
					with role:
						self.role_label = ui.label("залить" if _author() else "обновить")
					rep = ui.element("button").classes("role")
					rep.props("type=button")
					rep.on("click", self._report)
					with rep:
						self.report_label = ui.label("отчёт")
					self.role_hint = ui.label("").classes("miss")
					self.pre_hint = ui.label("").classes("miss")
		self._pre_shown = ""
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
			self.engine.block_msg = ""
			self._fill_opts()

	def _drop_sub(self, name: str) -> None:
		vpn_link.remove_subscription(name)
		self.sub_hint.set_text("")
		self._fill_opts()

	def _fill_bypass(self) -> None:
		self.bypass_opts.clear()
		with self.bypass_opts:
			for dom in vpn_proxy_watchdog.load_user_bypass():
				with ui.element("div").classes("opt"):
					ui.label(vpn_proxy_watchdog.display_bypass_domain(dom)).classes("optname domain")
					btn = ui.element("button").classes("del")
					btn.props("type=button")
					btn.on("click", lambda d=dom: self._drop_bypass(d))
					with btn:
						ui.label("×")

	def _save_bypass(self, *_a) -> None:
		err = vpn_proxy_watchdog.add_user_bypass(str(self.bypass_input.value or ""))
		if err:
			self.bypass_hint.set_text(err)
			return
		self.bypass_input.value = ""
		self._fill_bypass()
		self.bypass_hint.set_text("перезапусти Link" if (self.engine.running() or self.engine._starting) else "")

	def _drop_bypass(self, dom: str) -> None:
		vpn_proxy_watchdog.remove_user_bypass(dom)
		self._fill_bypass()
		self.bypass_hint.set_text("перезапусти Link" if (self.engine.running() or self.engine._starting) else "")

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
		if _versions["busy"] or _version_lock.locked():
			return
		self._ver_shown = ""
		self._hint_shown = ""
		threading.Thread(target=_refresh_versions, daemon=True).start()

	def _begin_job(self, name: str, waiting: str) -> bool:
		if self._job:
			return False
		self._job = name
		self._job_msg = waiting
		self._job_until = 0.0
		self._hint_shown = ""
		return True

	def _finish_job(self, msg: str) -> None:
		self._job = None
		self._job_msg = msg[:140]
		self._job_until = time.time() + 12
		self._hint_shown = ""

	def _role(self) -> None:
		author = _author()
		waiting = "заливаю…" if author else "обновляю…"
		if not self._begin_job("upload", waiting):
			return
		threading.Thread(target=self._role_work, args=(author,), daemon=True).start()

	def _role_work(self, author: bool) -> None:
		try:
			msg = _upload() if author else _update()
		except Exception as exc:
			msg = str(exc)[:140]
		self._finish_job(msg)

	def _report(self) -> None:
		if not self._begin_job("report", "шлю отчёт…"):
			return
		threading.Thread(target=self._report_work, daemon=True).start()

	def _report_work(self) -> None:
		try:
			import vpn_report

			msg = vpn_report.send("")[:140]
		except Exception as exc:
			msg = str(exc)[:140]
		self._finish_job(msg)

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

	def toggle(self) -> None:
		self.engine.toggle()

	def _open(self, view: str) -> None:
		self.view = view
		if view == "settings":
			self._fill_opts()
			self._fill_bypass()
			self.bypass_hint.set_text("")
		self.paint()

	def _tick(self) -> None:
		try:
			self.engine.tick()
			self.paint()
		except Exception as exc:
			_log("tick: " + str(exc)[:200])

	def paint(self) -> None:
		engine = self.engine
		on = engine.running()
		vpn_close_guard.sync_close_confirm(CONFIRM_CLOSE_FLAG, on or engine._starting)
		status = _read_status() if on else {}
		state = str(status.get("state") or "")
		targets = status.get("targets") if isinstance(status.get("targets"), dict) else {}
		full = on and all(targets.get(name) == "ok" for name in ("gpt", "youtube", "cursor"))
		# Жёлтый «partial» только если чужой VPN реально в сети (туннель Happ / Karing),
		# не из‑за просто открытого Happ.exe — иначе кнопка врёт при живом Link.
		if not on:
			mode = "off"
		elif engine._happ:
			mode = "partial"
		elif full or state == "up":
			mode = "up"
		elif state == "partial":
			mode = "partial"
		elif state == "down":
			mode = "down"
		else:
			mode = "search"
		hint_foreign = ""
		try:
			names = vpn_proxy_watchdog.foreign_vpns_hint()
			if names and on:
				hint_foreign = "выключи " + " и ".join(names)
		except Exception:
			hint_foreign = ""

		for name in ("off", "up", "search", "down", "partial"):
			self.ring.classes(remove=name)
		self.ring.classes(add=mode)
		for name in ("on", "wait", "bad"):
			self.pwr.classes(remove=name)
		pwr_kind = {"up": "on", "partial": "wait", "down": "bad", "search": "wait"}.get(mode, "")
		if pwr_kind:
			self.pwr.classes(add=pwr_kind)
		# Таймер пока туннель реально держим (state=up), даже если одна точка временно красная.
		# Иначе 00:00:00 + зелёный GPT выглядит как ложь.
		holding = on and state == "up"
		if holding:
			if self._clock_epoch is None:
				self._clock_epoch = time.time() - engine.shown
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
		self.steps.set_content(_step_html(on, engine._starting, state, str(status.get("phase") or ""), full))
		node = str(status.get("node") or "").strip() if on else ""
		sub = self._vpn_name(node, str(status.get("sub") or "").strip()) if on else ""
		live_note = str(status.get("note") or "").strip() if on else ""
		fail_text = ""
		if not on:
			fail_text = engine.block_msg or engine.last_fail
			self.vpn.set_text(fail_text)
			self._show_server("—", False, True)
		elif live_note and mode in ("search", "down"):
			fail_text = live_note
			self.vpn.set_text(live_note)
			self._show_server(node or "поиск", mode == "search", False)
		elif node or sub:
			self.vpn.set_text(hint_foreign or sub)
			self._show_server(node or "поиск", mode == "search", False)
		else:
			self.vpn.set_text(hint_foreign)
			self._show_server("поиск", False, True)
		if fail_text:
			self.vpn.classes(add="fail")
		else:
			self.vpn.classes(remove="fail")
		phase = str(_versions.get("phase") or "idle")
		# Одна строка статуса: текущая работа → короткий результат → подсказка по версиям.
		if self._job:
			hint = self._job_msg
		elif self._job_msg and time.time() < self._job_until:
			hint = self._job_msg
		elif phase == "checking":
			hint = "спрашиваю GitHub…"
		else:
			hint = _version_hint()
		if self._hint_shown != hint:
			self._hint_shown = hint
			self.role_hint.set_text(hint)

		pre = engine.pre_summary
		if self._pre_shown != pre:
			self._pre_shown = pre
			self.pre_hint.set_text(pre)

		check_caption = "жду…" if phase == "checking" else "проверить"
		if self._check_shown != check_caption:
			self._check_shown = check_caption
			self.check_label.set_text(check_caption)

		role_idle = "залить" if _author() else "обновить"
		role_caption = "заливаю…" if self._job == "upload" else role_idle
		if self._role_cap != role_caption:
			self._role_cap = role_caption
			self.role_label.set_text(role_caption)

		report_caption = "шлю…" if self._job == "report" else "отчёт"
		if self._report_cap != report_caption:
			self._report_cap = report_caption
			self.report_label.set_text(report_caption)

		line = _version_line()
		newer = _remote_newer()
		ver_key = (line, newer, phase, str(_versions.get("error") or ""))
		if self._ver_shown != line or self._ver_new != newer or getattr(self, "_ver_key", None) != ver_key:
			self._ver_shown = line
			self._ver_new = newer
			self._ver_key = ver_key
			self.face_ver.set_text(line)
			self.ver_label.set_text(line)
			if newer:
				self.face_ver.classes(add="new")
				self.ver_label.classes(add="new")
			else:
				self.face_ver.classes(remove="new")
				self.ver_label.classes(remove="new")
		for name, el in self.dots.items():
			flag = targets.get(name) if on else None
			if not on or flag is None:
				kind = "wait" if on and mode == "search" else ""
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


def main() -> None:
	if not vpn_win.claim_single_instance():
		return
	vpn_win.prepare_windows_app()
	vpn_close_guard.sync_close_confirm(CONFIRM_CLOSE_FLAG, False)
	vpn_close_guard.install_close_guard(CONFIRM_CLOSE_FLAG)
	engine = Engine()

	@ui.page("/")
	def _page() -> None:
		Face(engine)

	def _closed(*_a) -> None:
		vpn_close_guard.sync_close_confirm(CONFIRM_CLOSE_FLAG, False)
		threading.Thread(target=engine.stop, daemon=True).start()
		threading.Timer(0.6, lambda: os._exit(0)).start()

	try:
		app.native.on("closed", _closed)
	except Exception:
		app.on_shutdown(_closed)

	if sys.platform == "win32":
		app.native.start_args["gui"] = "edgechromium"
		wv_dir = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "LinkVPN" / "WebView2"
		try:
			wv_dir.mkdir(parents=True, exist_ok=True)
			app.native.start_args["storage_path"] = str(wv_dir)
		except OSError:
			pass

	threading.Thread(target=vpn_win.watch_window_icon, daemon=True).start()
	icon = str(vpn_win.ICON_ICO) if vpn_win.ICON_ICO.is_file() else None
	ui.run(
		title=vpn_win.WINDOW_TITLE,
		reload=False,
		show=False,
		native=True,
		dark=True,
		window_size=(400, 640),
		host="127.0.0.1",
		port=UI_PORT,
		favicon=icon,
	)


if __name__ == "__main__":
	main()
