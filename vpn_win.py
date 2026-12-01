"""Иконка окна и ярлык, который Windows не путает с pythonw."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

VPN_DIR = Path(__file__).resolve().parent
ICON_DIR = VPN_DIR / "assets" / "icons"
ICON_ICO = ICON_DIR / "Link.ico"
APP_ID = "LinkVPN.App"
APP_NAME = "LinkVPN"
WINDOW_TITLE = "LinkVPN"


def pythonw() -> str:
	exe = Path(sys.executable)
	candidate = exe.with_name("pythonw.exe")
	return str(candidate if candidate.is_file() else exe)


def ensure_icon() -> Path:
	ICON_DIR.mkdir(parents=True, exist_ok=True)
	from PIL import Image, ImageDraw

	def draw(size: int) -> Image.Image:
		im = Image.new("RGBA", (size, size), (0, 0, 0, 0))
		g = ImageDraw.Draw(im)
		mint = (110, 243, 208, 255)
		disc = (10, 14, 20, 255)
		m = max(1, int(size * 0.06))
		outer = (m, m, size - 1 - m, size - 1 - m)
		g.ellipse(outer, fill=mint)
		ring = max(2, int(size * 0.11))
		inner = (m + ring, m + ring, size - 1 - m - ring, size - 1 - m - ring)
		g.ellipse(inner, fill=disc)
		cx = cy = size / 2
		r = size * 0.20
		stem = max(2, int(round(size * 0.07)))
		box = (cx - r, cy - r, cx + r, cy + r)
		g.arc(box, start=300, end=240, fill=mint, width=stem)
		g.line((cx, cy - r * 1.35, cx, cy), fill=mint, width=stem)
		return im

	sizes = (16, 20, 24, 32, 40, 48, 64, 96, 128, 256)
	frames = [draw(size) for size in sizes]
	frames[-1].save(
		ICON_ICO,
		format="ICO",
		sizes=[(size, size) for size in sizes],
		append_images=frames[:-1],
	)
	return ICON_ICO


def ensure_aumid() -> None:
	if sys.platform != "win32":
		return
	import ctypes

	ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)


def _desktop() -> Path:
	direct = Path.home() / "Desktop"
	if direct.is_dir():
		return direct
	one = Path.home() / "OneDrive" / "Desktop"
	return one if one.is_dir() else direct


def _stamp_shortcut(link: Path) -> None:
	import ctypes
	from ctypes import wintypes

	from nicegui.native.window_icon import (
		GUID,
		PKEY_AppUserModel_ID,
		PROPERTYKEY,
		PROPVARIANT,
		VT_LPWSTR,
	)

	ole32 = ctypes.windll.ole32
	shell32 = ctypes.windll.shell32
	ole32.CoInitialize(None)
	pps = ctypes.c_void_p()
	iid = GUID(0x886D8EEB, 0x8CF2, 0x4446, (0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99))
	shell32.SHGetPropertyStoreFromParsingName.argtypes = [
		wintypes.LPCWSTR,
		ctypes.c_void_p,
		ctypes.c_uint,
		ctypes.POINTER(GUID),
		ctypes.POINTER(ctypes.c_void_p),
	]
	shell32.SHGetPropertyStoreFromParsingName.restype = ctypes.HRESULT
	hr = shell32.SHGetPropertyStoreFromParsingName(
		str(link.resolve()), None, 2, ctypes.byref(iid), ctypes.byref(pps)
	)
	if hr != 0 or not pps:
		return
	vtable = ctypes.cast(
		ctypes.cast(pps, ctypes.POINTER(ctypes.c_void_p))[0],
		ctypes.POINTER(ctypes.c_void_p * 10),
	)[0]
	set_value = ctypes.WINFUNCTYPE(
		ctypes.HRESULT, ctypes.c_void_p, ctypes.POINTER(PROPERTYKEY), ctypes.POINTER(PROPVARIANT)
	)(vtable[6])
	commit = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p)(vtable[7])
	release = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(vtable[2])
	pv = PROPVARIANT(VT_LPWSTR, 0, 0, 0, APP_ID, 0)
	set_value(pps, ctypes.byref(PKEY_AppUserModel_ID), ctypes.byref(pv))
	commit(pps)
	release(pps)


def ensure_shortcut() -> Path | None:
	if sys.platform != "win32" or not ICON_ICO.is_file():
		return None
	py = pythonw()
	(VPN_DIR / "LinkVPN.path").write_text(py, encoding="utf-8")
	exe = VPN_DIR / "LinkVPN.exe"
	start_menu = Path.home() / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs"
	links = [VPN_DIR / "LinkVPN.lnk", _desktop() / "LinkVPN.lnk", start_menu / "LinkVPN.lnk"]
	if exe.is_file() and all(link.is_file() for link in links):
		return VPN_DIR / "LinkVPN.lnk"
	target = str(exe.resolve()) if exe.is_file() else py
	args = "" if exe.is_file() else str((VPN_DIR / "vpn_panel.py").resolve())
	icon = str(ICON_ICO.resolve())
	for link in links:
		ps = (
			"$s = (New-Object -ComObject WScript.Shell).CreateShortcut("
			+ json.dumps(str(link))
			+ "); "
			f"$s.TargetPath = {json.dumps(target)}; "
			f"$s.Arguments = {json.dumps(args)}; "
			f"$s.WorkingDirectory = {json.dumps(str(VPN_DIR))}; "
			f"$s.IconLocation = {json.dumps(icon + ',0')}; "
			f"$s.Description = {json.dumps(APP_NAME)}; "
			"$s.Save()"
		)
		subprocess.run(
			["powershell", "-NoProfile", "-Command", ps],
			capture_output=True,
			text=True,
			timeout=20,
			creationflags=0x08000000,
		)
		if link.is_file():
			try:
				_stamp_shortcut(link)
			except Exception:
				pass
	for stale in (VPN_DIR / "Link.lnk", _desktop() / "Link.lnk"):
		try:
			if stale.is_file():
				stale.unlink()
		except OSError:
			pass
	project = VPN_DIR / "LinkVPN.lnk"
	return project if project.is_file() else None


def _hwnds() -> list[int]:
	import ctypes
	from ctypes import wintypes

	user32 = ctypes.windll.user32
	found: list[int] = []

	@ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
	def _enum(hwnd, _lparam):
		length = user32.GetWindowTextLengthW(hwnd)
		if length:
			buf = ctypes.create_unicode_buffer(length + 1)
			user32.GetWindowTextW(hwnd, buf, length + 1)
			if buf.value == WINDOW_TITLE and user32.IsWindowVisible(hwnd):
				found.append(int(hwnd))
		return True

	user32.EnumWindows(_enum, 0)
	return found


def _monitor_dpi(hwnd: int) -> int:
	import ctypes

	user32 = ctypes.windll.user32
	shcore = ctypes.windll.shcore
	monitor = user32.MonitorFromWindow(int(hwnd), 2)
	x = ctypes.c_uint()
	y = ctypes.c_uint()
	if int(shcore.GetDpiForMonitor(monitor, 0, ctypes.byref(x), ctypes.byref(y))) == 0 and x.value:
		return int(x.value)
	return 96


def _snap_icon(px: int) -> int:
	choices = (16, 20, 24, 32, 40, 48, 64, 96, 128, 256)
	return min(choices, key=lambda size: (abs(size - px), size))


def _foreground(hwnd: int) -> None:
	import ctypes

	user32 = ctypes.windll.user32
	kernel32 = ctypes.windll.kernel32
	SW_RESTORE = 9
	hwnd = int(hwnd)
	fg = int(user32.GetForegroundWindow() or 0)
	fg_tid = int(user32.GetWindowThreadProcessId(fg, None) or 0) if fg else 0
	our = int(kernel32.GetCurrentThreadId())
	if fg_tid:
		user32.AttachThreadInput(our, fg_tid, True)
	user32.ShowWindow(hwnd, SW_RESTORE)
	user32.BringWindowToTop(hwnd)
	user32.SetForegroundWindow(hwnd)
	if fg_tid:
		user32.AttachThreadInput(our, fg_tid, False)


_mutex = None


def _close_leftover_windows() -> None:
	"""Окно pywebview переживает убитый процесс панели. Закрыть такие, своё ещё не создано."""
	import ctypes
	from ctypes import wintypes

	user32 = ctypes.windll.user32
	kernel32 = ctypes.windll.kernel32
	kernel32.OpenProcess.restype = ctypes.c_void_p
	kernel32.QueryFullProcessImageNameW.argtypes = [
		ctypes.c_void_p, wintypes.DWORD, ctypes.c_wchar_p, ctypes.POINTER(wintypes.DWORD),
	]
	for hwnd in _hwnds():
		pid = wintypes.DWORD()
		user32.GetWindowThreadProcessId(int(hwnd), ctypes.byref(pid))
		handle = kernel32.OpenProcess(0x1000, False, pid.value)
		if not handle:
			continue
		buf = ctypes.create_unicode_buffer(512)
		size = wintypes.DWORD(512)
		ok = kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size))
		kernel32.CloseHandle(handle)
		if not ok or Path(buf.value).name.lower() != "pythonw.exe":
			continue
		user32.PostMessageW(int(hwnd), 0x0010, 0, 0)


def claim_single_instance() -> bool:
	"""True — это единственное окно. False — уже есть Link, его вытащили вперёд, надо выйти."""
	global _mutex
	import ctypes

	kernel32 = ctypes.windll.kernel32
	kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
	kernel32.CreateMutexW.restype = ctypes.c_void_p
	_mutex = kernel32.CreateMutexW(None, False, "Local\\Link.App.SingleInstance")
	if kernel32.GetLastError() != 183:
		_close_leftover_windows()
		return True
	for _ in range(25):
		hwnds = _hwnds()
		if hwnds:
			_foreground(hwnds[0])
			return False
		time.sleep(0.12)
	return False


def _apply_hwnd(hwnd: int, icon: Path, relaunch: str) -> None:
	import ctypes
	from ctypes import wintypes

	from nicegui.native.window_icon import (
		GUID,
		PKEY_AppUserModel_ID,
		PROPERTYKEY,
		PROPVARIANT,
		VT_LPWSTR,
		shell32,
	)

	user32 = ctypes.windll.user32
	WM_SETICON, ICON_BIG, ICON_SMALL = 0x0080, 1, 0
	IMAGE_ICON, LR_LOADFROMFILE = 1, 0x00000010
	path = str(icon.resolve())
	dpi = _monitor_dpi(hwnd)
	big = int(user32.LoadImageW(None, path, IMAGE_ICON, _snap_icon(round(32 * dpi / 96)), _snap_icon(round(32 * dpi / 96)), LR_LOADFROMFILE) or 0)
	small = int(user32.LoadImageW(None, path, IMAGE_ICON, _snap_icon(round(16 * dpi / 96)), _snap_icon(round(16 * dpi / 96)), LR_LOADFROMFILE) or 0)
	root = int(user32.GetAncestor(int(hwnd), 2) or hwnd)
	for tgt in {int(hwnd), root}:
		if big:
			user32.SendMessageW(tgt, WM_SETICON, ICON_BIG, big)
		if small:
			user32.SendMessageW(tgt, WM_SETICON, ICON_SMALL, small)
	if shell32 is None:
		return
	fmt = GUID(0x9F4C2855, 0x9F79, 0x4B39, (0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3))
	keys = (
		(PKEY_AppUserModel_ID, APP_ID),
		(PROPERTYKEY(fmt, 2), relaunch),
		(PROPERTYKEY(fmt, 3), f"{path},0"),
		(PROPERTYKEY(fmt, 4), APP_NAME),
	)
	pps = ctypes.c_void_p()
	iid = GUID(0x886D8EEB, 0x8CF2, 0x4446, (0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99))
	shell32.SHGetPropertyStoreForWindow.argtypes = [
		wintypes.HWND, ctypes.POINTER(GUID), ctypes.POINTER(ctypes.c_void_p)
	]
	shell32.SHGetPropertyStoreForWindow.restype = ctypes.HRESULT
	hr = shell32.SHGetPropertyStoreForWindow(wintypes.HWND(root), ctypes.byref(iid), ctypes.byref(pps))
	if hr != 0 or not pps:
		return
	vtable = ctypes.cast(
		ctypes.cast(pps, ctypes.POINTER(ctypes.c_void_p))[0],
		ctypes.POINTER(ctypes.c_void_p * 10),
	)[0]
	set_value = ctypes.WINFUNCTYPE(
		ctypes.HRESULT, ctypes.c_void_p, ctypes.POINTER(PROPERTYKEY), ctypes.POINTER(PROPVARIANT)
	)(vtable[6])
	commit = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p)(vtable[7])
	release = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(vtable[2])
	for key, text in keys:
		pv = PROPVARIANT(VT_LPWSTR, 0, 0, 0, text, 0)
		if int(set_value(pps, ctypes.byref(key), ctypes.byref(pv))) & 0x80000000:
			release(pps)
			return
	commit(pps)
	release(pps)


def watch_window_icon() -> None:
	icon = ICON_ICO if ICON_ICO.is_file() else None
	link = VPN_DIR / "LinkVPN.lnk"
	relaunch = str(link.resolve()) if link.is_file() else f'"{pythonw()}" "{(VPN_DIR / "vpn_panel.py").resolve()}"'
	if icon is None:
		return
	deadline = time.time() + 8
	while time.time() < deadline:
		for hwnd in _hwnds():
			try:
				_apply_hwnd(hwnd, icon, relaunch)
			except Exception:
				pass
		time.sleep(0.4)


def prepare_windows_app() -> None:
	if sys.platform != "win32":
		return
	try:
		ctypes_mod = __import__("ctypes")
		ctypes_mod.windll.shcore.SetProcessDpiAwareness(2)
	except Exception:
		pass
	try:
		ensure_aumid()
	except Exception:
		pass
	try:
		if not ICON_ICO.is_file():
			ensure_icon()
	except Exception:
		pass
	try:
		ensure_shortcut()
	except Exception:
		pass
