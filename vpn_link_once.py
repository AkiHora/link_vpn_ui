#!/usr/bin/env python3
"""Один перевод маршрута с Happ на уже проверенный Link.

Службу Happ не удаляет и не отключает. sc stop обратим через sc start
и через кнопку питания в окне Happ.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from pathlib import Path

import vpn_link
import vpn_proxy_watchdog as w

VPN_DIR = Path(__file__).resolve().parent
LOG_FILE = VPN_DIR / "vpn_link_progress.txt"
NOW_FILE = VPN_DIR / "vpn_link_progress_now.txt"
LOCK = VPN_DIR / "vpn_link_once.lock"
HAPP_EXE = Path(r"C:\Program Files\FlyFrogLLC\Happ\Happ.exe")


def say(msg: str) -> None:
	line = time.strftime("%H:%M:%S") + "  " + msg
	print(line, flush=True)
	try:
		NOW_FILE.write_text(msg, encoding="utf-8")
	except OSError:
		pass
	try:
		with LOG_FILE.open("a", encoding="utf-8") as fh:
			fh.write(line + "\n")
	except OSError:
		pass


def _admin() -> bool:
	try:
		return bool(ctypes.windll.shell32.IsUserAnAdmin())
	except OSError:
		return False


def _elevate() -> bool:
	params = subprocess.list2cmdline([str(Path(__file__).resolve())])
	return ctypes.windll.shell32.ShellExecuteW(
		None, "runas", sys.executable, params, str(VPN_DIR), 1,
	) > 32


def _ps(code: str) -> str:
	proc = subprocess.run(
		["powershell", "-NoProfile", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + code],
		capture_output=True,
	)
	return (proc.stdout or b"").decode("utf-8", errors="replace").strip()


def _alive(pid: int) -> bool:
	if pid <= 0:
		return False
	proc = subprocess.run(
		["tasklist", "/FI", f"PID eq {pid}", "/NH"],
		capture_output=True,
		text=True,
		creationflags=0x08000000,
	)
	return str(pid) in (proc.stdout or "")


def _lock() -> bool:
	if LOCK.exists():
		try:
			old = int(LOCK.read_text(encoding="utf-8").strip())
		except (OSError, ValueError):
			old = 0
		if _alive(old):
			say("Уже идёт одна попытка. Вторую не запускаю и сеть не трогаю.")
			return False
		try:
			LOCK.unlink()
		except OSError:
			pass
	try:
		fd = os.open(str(LOCK), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
	except FileExistsError:
		say("Уже идёт одна попытка. Вторую не запускаю и сеть не трогаю.")
		return False
	os.write(fd, str(os.getpid()).encode())
	os.close(fd)
	return True


def _unlock() -> None:
	try:
		if LOCK.exists() and LOCK.read_text(encoding="utf-8").strip() == str(os.getpid()):
			LOCK.unlink()
	except OSError:
		pass


def _via(ip: str) -> str:
	return _ps(
		f"(Find-NetRoute -RemoteIPAddress {ip} | "
		"Where-Object { $_.InterfaceAlias } | Select-Object -First 1 -ExpandProperty InterfaceAlias)"
	)


def _probe(name: str, target: vpn_link.Target) -> vpn_link.ProbeResult:
	item = vpn_link.probe_target(target, 12, None)
	say(f"{name}={item.klass} http={item.http} {int(item.ms)}мс {item.error}".rstrip())
	return item


def _happ_intact() -> None:
	start = _ps("(Get-CimInstance Win32_Service -Filter \"Name='HappService'\").StartMode")
	say(
		"Happ на месте: файл "
		+ ("есть" if HAPP_EXE.is_file() else "ПРОПАЛ")
		+ ", автозапуск службы "
		+ (start or "не прочитан")
		+ ". Чтобы вернуть туннель: кнопка питания в окне Happ."
	)


def _restore(why: str) -> None:
	say(why + " Включаю службу Happ обратно. Файлы не удалял.")
	try:
		w.HAPP_HANDOFF.write_text("1", encoding="utf-8")
	except OSError:
		pass
	note = w.start_happ_service()
	say(note or "Служба не подняла туннель. Открой окно Happ и нажми питание. Программа Happ на диске.")
	_happ_intact()


def run() -> int:
	_ps(
		"Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | "
		"Where-Object { $_.CommandLine -match 'Stop-Process -Id' -and $_.CommandLine -match 'route delete' } | "
		"ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
	)
	if not w.happ_tunnel_up() and _via("142.251.150.4") == "link-tun":
		say("Happ уже выключен, маршрут уже Link. Только проверяю сайты.")
	else:
		say("ЖДИ. Снимаю туннель Happ. Службу не отключаю и программу не удаляю.")
		note = w.release_happ_tunnel()
		if note.startswith("не отпущен"):
			say(note + " Link не переключал.")
			_happ_intact()
			return 2
		say(note or "Туннель Happ и так был выключен.")
	via = _via("142.251.150.4")
	say("маршрут YouTube: " + (via or "неизвестно"))
	if via != "link-tun":
		_restore("Маршрут не на Link, а на " + (via or "пусто") + ".")
		return 1
	cursor = None
	for attempt in range(4):
		cursor = _probe("cursor", vpn_link._target_by_id("cursor"))
		if cursor.ok:
			break
		if cursor.klass in ("dns", "refused", "timeout") and attempt < 3:
			say("ЖДИ. Короткий обрыв после снятия Happ, это ещё не откат.")
			time.sleep(2)
			continue
		break
	if cursor is None or not cursor.ok:
		_restore("Cursor через Link не ответил.")
		return 1
	yt = _probe("youtube", vpn_link._target_by_id("youtube"))
	discord = _probe(
		"discord",
		vpn_link.Target("discord", "https://discord.com/app", ("discord.com",), frozenset({200, 301, 302}), 0, ()),
	)
	google = _probe(
		"google",
		vpn_link.Target("google", "https://www.google.com/generate_204", ("google.com",), frozenset({200, 204}), 0, ()),
	)
	if yt.ok and discord.ok and google.ok:
		say("Рабочее: Cursor, YouTube, Discord и Google идут через Link.")
		_happ_intact()
		return 0
	say(
		"Cursor через Link жив. YouTube="
		+ yt.klass
		+ ", Discord="
		+ discord.klass
		+ ", Google="
		+ google.klass
		+ ". Happ не включаю, иначе он снова заберёт эти сайты. Вернуть его можно кнопкой питания."
	)
	_happ_intact()
	return 0


def main() -> int:
	try:
		sys.stdout.reconfigure(encoding="utf-8")
	except (AttributeError, OSError):
		pass
	ctypes.windll.kernel32.SetConsoleTitleW("Link — один перевод")
	if not _admin():
		say("НУЖНО ТЕБЕ: подтверди права. Happ после этого выключится как туннель, не как программа.")
		if not _elevate():
			say("Права не даны. Ничего не менял.")
			return 2
		return 0
	if not _lock():
		return 0
	try:
		return run()
	except Exception as exc:
		_restore("Сбой: " + str(exc)[:180])
		return 1
	finally:
		_unlock()


if __name__ == "__main__":
	raise SystemExit(main())
