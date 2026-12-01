#!/usr/bin/env python3
"""Привязать прямой выход Link к физическому адаптеру, не снимая туннель Cursor.

Перезапускается только xray. Процесс проверки и маршрут до узла не трогаем.
Если Cursor после этого не отвечает, конфиг откатывается.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import vpn_link

VPN_DIR = Path(__file__).resolve().parent
LOG_FILE = VPN_DIR / "vpn_link_progress.txt"
NOW_FILE = VPN_DIR / "vpn_link_progress_now.txt"
XRAY_LOG = VPN_DIR / "vpn_xray_last.log"
TRY_PID = VPN_DIR / "vpn_link_try.pid"
XRAY_PID = VPN_DIR / "vpn_link_xray.pid"
CREATE_NO_WINDOW = 0x08000000
DETACHED = 0x00000008
NEW_GROUP = 0x00000200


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
	rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, str(VPN_DIR), 1)
	return rc > 32


def _listeners(port: int) -> list[int]:
	proc = subprocess.run(["netstat", "-ano", "-p", "tcp"], capture_output=True)
	text = (proc.stdout or b"").decode("oem", errors="replace")
	found: list[int] = []
	for line in text.splitlines():
		if f":{port} " not in line and not line.rstrip().endswith(f":{port}"):
			parts = line.split()
			if not parts or f":{port}" not in parts[1]:
				continue
		parts = line.split()
		if len(parts) < 4 or f":{port}" not in parts[1]:
			continue
		state = parts[-2].upper()
		if not (state.startswith("LIST") or "СЛУШ" in state):
			continue
		try:
			found.append(int(parts[-1]))
		except ValueError:
			pass
	return found


def _ifindex() -> int:
	proc = subprocess.run(
		[
			"powershell", "-NoProfile", "-Command",
			"[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
			"(Get-NetAdapter -Name 'link-tun' -ErrorAction SilentlyContinue).ifIndex",
		],
		capture_output=True,
	)
	text = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
	return int(text) if text.isdigit() else 0


def _route(ip: str, gw: str, ifindex: int) -> None:
	subprocess.run(["route", "add", ip, "mask", "255.255.255.255", gw], capture_output=True)
	subprocess.run(
		["route", "add", "0.0.0.0", "mask", "0.0.0.0", "0.0.0.0", "if", str(ifindex), "metric", "1"],
		capture_output=True,
	)


def _start_xray(cfg: Path) -> int:
	xray = VPN_DIR / "xray" / "xray.exe"
	env = os.environ.copy()
	env["XRAY_LOCATION_ASSET"] = str(xray.parent)
	proc = subprocess.Popen(
		[str(xray), "run", "-c", str(cfg)],
		cwd=str(VPN_DIR),
		env=env,
		stdout=subprocess.DEVNULL,
		stderr=subprocess.DEVNULL,
		creationflags=CREATE_NO_WINDOW | DETACHED | NEW_GROUP,
		close_fds=True,
	)
	return proc.pid


def _kill(pid: int) -> None:
	subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True)


def _alive(pid: int) -> bool:
	if pid <= 0:
		return False
	proc = subprocess.run(
		["tasklist", "/FI", f"PID eq {pid}", "/NH"],
		capture_output=True,
		text=True,
		creationflags=CREATE_NO_WINDOW,
	)
	return str(pid) in (proc.stdout or "")


def _watch(py_pid: int, xray_pid: int, ifindex: int) -> None:
	script = (
		f"$py={py_pid}; $xr={xray_pid}; $ifx={ifindex}; "
		"while (Get-Process -Id $py -ErrorAction SilentlyContinue) { Start-Sleep -Seconds 2 }; "
		"Start-Sleep -Seconds 1; "
		"Stop-Process -Id $xr -Force -ErrorAction SilentlyContinue; "
		"route delete 0.0.0.0 mask 0.0.0.0 if $ifx | Out-Null"
	)
	subprocess.Popen(
		["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script],
		creationflags=CREATE_NO_WINDOW | DETACHED | NEW_GROUP,
		close_fds=True,
	)


def _patch(src: Path, iface: str) -> Path:
	cfg = json.loads(src.read_text(encoding="utf-8"))
	for outbound in cfg.get("outbounds", []):
		if outbound.get("tag") == "direct":
			outbound["streamSettings"] = {"sockopt": {"interface": iface}}
	dst = src.with_name(src.stem + "_direct.json")
	dst.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
	return dst


def _node_ip(src: Path) -> str:
	cfg = json.loads(src.read_text(encoding="utf-8"))
	for outbound in cfg.get("outbounds", []):
		if outbound.get("tag") != "proxy":
			continue
		vnext = (outbound.get("settings") or {}).get("vnext") or []
		if vnext and vnext[0].get("address"):
			return str(vnext[0]["address"])
	return ""


def _endpoint(marker: str) -> str:
	try:
		text = XRAY_LOG.read_text(encoding="utf-8", errors="replace")
	except OSError:
		return ""
	last = ""
	for line in text.splitlines():
		if marker in line and "local endpoint" in line:
			last = line
	if "local endpoint" not in last:
		return ""
	return last.split("local endpoint", 1)[1].strip()[:80]


def _swap(src: Path, cfg: Path, old_pid: int, node_ip: str, gw: str) -> tuple[int, int]:
	_kill(old_pid)
	for _ in range(20):
		if not _alive(old_pid):
			break
		time.sleep(0.1)
	new_pid = _start_xray(cfg)
	ifindex = 0
	for _ in range(40):
		ifindex = _ifindex()
		if ifindex and _listeners(18080):
			break
		time.sleep(0.25)
	if ifindex and node_ip:
		_route(node_ip, gw, ifindex)
	XRAY_PID.write_text(str(new_pid), encoding="utf-8")
	return new_pid, ifindex


def run() -> int:
	import vpn_proxy_watchdog as w

	say("ЖДИ. Чиню прямой выход YouTube и Discord. Туннель Cursor не снимаю.")
	iface = w.physical_iface()
	if iface != "Ethernet" and not iface:
		say("Физический адаптер не найден. Ничего не перезапускал.")
		return 2
	say(f"Прямой выход привязываю к адаптеру {iface}.")
	files = sorted(Path(os.environ["TEMP"]).glob("vpn_proxy_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
	src = next((p for p in files if '"tun"' in p.read_text(encoding="utf-8")), None)
	if src is None:
		say("Рабочий конфиг туннеля не найден. Ничего не перезапускал.")
		return 2
	pids = _listeners(18080)
	if not pids:
		say("xray на порту 18080 не слушает. Ничего не менял.")
		return 2
	old_pid = pids[0]
	node_ip = _node_ip(src)
	_, gw = ("", "")
	gw_text = subprocess.run(
		[
			"powershell", "-NoProfile", "-Command",
			"[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
			"$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | "
			"Where-Object { $_.InterfaceAlias -eq 'Ethernet' } | Select-Object -First 1; "
			"if ($r) { $r.NextHop }",
		],
		capture_output=True,
	)
	gw = (gw_text.stdout or b"").decode("utf-8", errors="replace").strip()
	if not gw or not node_ip:
		say("Нет шлюза или адреса узла. xray не трогал.")
		return 2
	backup = src.with_name(src.stem + "_backup.json")
	shutil.copyfile(src, backup)
	patched = _patch(src, iface)
	say("ЖДИ. Перезапускаю только xray, около пары секунд. Happ не включаю.")
	new_pid, ifindex = _swap(src, patched, old_pid, node_ip, gw)
	if not ifindex or not _listeners(18080):
		say("Новый xray не поднял адаптер. Возвращаю прежний.")
		if _alive(new_pid):
			_kill(new_pid)
		new_pid, ifindex = _swap(src, backup, new_pid, node_ip, gw)
		say(f"прежний xray={new_pid} if={ifindex}")
		return 1
	time.sleep(0.8)
	cursor = vpn_link.probe_target(vpn_link._target_by_id("cursor"), 10, None)
	say("после привязки " + f"cursor={cursor.klass} http={cursor.http} {int(cursor.ms)}мс")
	if not cursor.ok:
		say("Cursor не ответил. Возвращаю прежний xray.")
		_kill(new_pid)
		back_pid, back_if = _swap(src, backup, new_pid, node_ip, gw)
		again = vpn_link.probe_target(vpn_link._target_by_id("cursor"), 10, None)
		say(f"откат cursor={again.klass}. xray={back_pid} if={back_if}")
		try:
			py = int(TRY_PID.read_text(encoding="utf-8").strip())
		except (OSError, ValueError):
			py = 0
		if py and back_if:
			_watch(py, back_pid, back_if)
		return 1
	yt = vpn_link.probe_target(vpn_link._target_by_id("youtube"), 12, None)
	say("после привязки " + f"youtube={yt.klass} http={yt.http} {int(yt.ms)}мс {yt.error}".rstrip())
	end = _endpoint("www.youtube.com") or _endpoint("googlevideo") or _endpoint("youtube")
	if end:
		say("выход YouTube: " + end)
	discord = vpn_link.probe_target(
		vpn_link.Target("discord", "https://discord.com/app", ("discord.com",), frozenset({200, 301, 302, 303, 307, 308}), 0, ()),
		12,
		None,
	)
	say("после привязки " + f"discord={discord.klass} http={discord.http} {int(discord.ms)}мс {discord.error}".rstrip())
	try:
		py = int(TRY_PID.read_text(encoding="utf-8").strip())
	except (OSError, ValueError):
		py = 0
	if py and ifindex:
		_watch(py, new_pid, ifindex)
	if yt.ok or discord.ok:
		say("Прямой выход через Ethernet. Cursor оставлен на Link. Чёрное окно не закрывай.")
		return 0
	say("Cursor жив, но YouTube и Discord через новый выход не открылись. Смотрю лог, конфиг не откатываю, пока выход уже не адрес туннеля.")
	return 1


def main() -> int:
	try:
		sys.stdout.reconfigure(encoding="utf-8")
	except (AttributeError, OSError):
		pass
	if not _admin():
		say("НУЖНО ТЕБЕ: подтверди права, чтобы поправить прямой выход. Туннель пока не трогаю.")
		if not _elevate():
			say("Права не даны. Ничего не менял.")
			return 2
		return 0
	try:
		return run()
	except Exception as exc:
		say("Сбой починки, туннель не снимал: " + str(exc)[:240])
		return 1


if __name__ == "__main__":
	raise SystemExit(main())
