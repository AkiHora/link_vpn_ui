#!/usr/bin/env python3
"""Видимая проверка Link.

Окно пишет каждый шаг. Happ не выключается, пока не нажата кнопка OK.
Если агент Cursor после этого не отвечает через адаптер, Happ включается сам.
Системный HTTP-прокси не включается: он режет HTTP/2 Cursor.
"""

from __future__ import annotations

import atexit
import ctypes
import os
import subprocess
import sys
import time
from pathlib import Path

import vpn_link
import vpn_proxy_watchdog as w
import vpn_sub_autotest as v

VPN_DIR = Path(__file__).resolve().parent
PID_FILE = VPN_DIR / "vpn_link_try.pid"
STOP_FILE = VPN_DIR / "vpn_link_try.stop"
LOG_FILE = VPN_DIR / "vpn_link_progress.txt"
NOW_FILE = VPN_DIR / "vpn_link_progress_now.txt"
XRAY_LOG = VPN_DIR / "vpn_xray_last.log"

_cleaned = False
happ_stopped = False
probe_failed = False
node_ip = ""
ifindex = 0
session: w.XraySession | None = None
result_text = ""
restore_note = ""


def say(msg: str) -> None:
	line = time.strftime("%H:%M:%S") + "  " + msg
	try:
		print(line, flush=True)
	except Exception:
		pass
	try:
		NOW_FILE.write_text(msg, encoding="utf-8")
	except OSError:
		pass
	try:
		with LOG_FILE.open("a", encoding="utf-8") as fh:
			fh.write(line + "\n")
	except OSError:
		pass


def _ps(code: str) -> str:
	proc = subprocess.run(
		["powershell", "-NoProfile", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + code],
		capture_output=True,
		creationflags=subprocess.CREATE_NO_WINDOW,
	)
	return (proc.stdout or b"").decode("utf-8", errors="replace").strip()


def _out(proc: subprocess.CompletedProcess[bytes]) -> str:
	raw = (proc.stdout or b"") + (proc.stderr or b"")
	for enc in ("utf-8", "oem", "cp866"):
		try:
			return raw.decode(enc).strip()
		except UnicodeDecodeError:
			continue
	return raw.decode("utf-8", errors="replace").strip()


def _pid_alive(pid: int) -> bool:
	if pid <= 0:
		return False
	proc = subprocess.run(
		["tasklist", "/FI", f"PID eq {pid}", "/NH"],
		capture_output=True,
		text=True,
		creationflags=subprocess.CREATE_NO_WINDOW,
	)
	return str(pid) in (proc.stdout or "")


def _admin() -> bool:
	try:
		return bool(ctypes.windll.shell32.IsUserAnAdmin())
	except OSError:
		return False


def _ps_text(data: bytes) -> str:
	if not data:
		return ""
	if data.startswith((b"\xff\xfe", b"\xfe\xff")):
		return data.decode("utf-16", "replace").strip()
	if b"\x00" in data[:40]:
		return data.decode("utf-16-le", "replace").strip()
	return data.decode("utf-8", "replace").strip()


def _install_launch_task() -> None:
	exe = Path(sys.executable)
	if exe.name.lower() == "python.exe":
		quiet = exe.with_name("pythonw.exe")
		if quiet.is_file():
			exe = quiet
	script = Path(__file__).resolve()
	ps1 = script.with_name("LinkVPN.task.ps1")
	ps1.write_text(
		"$ErrorActionPreference = 'Stop'\n"
		"try {\n"
		"  $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name\n"
		"  $action = New-ScheduledTaskAction -Execute $env:LINK_EXE "
		"-Argument $env:LINK_ARGS -WorkingDirectory $env:LINK_DIR\n"
		"  $principal = New-ScheduledTaskPrincipal -UserId $me "
		"-LogonType Interactive -RunLevel Highest\n"
		"  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries "
		"-DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -Hidden "
		"-ExecutionTimeLimit ([TimeSpan]::Zero)\n"
		"  Register-ScheduledTask -TaskName 'LinkVPN' -Action $action "
		"-Principal $principal -Settings $settings -Force | Out-Null\n"
		"  $saved = Get-ScheduledTask -TaskName 'LinkVPN'\n"
		"  if ($saved.Principal.RunLevel -ne 'Highest') { throw 'runlevel' }\n"
		"  Write-Output 'ok'\n"
		"} catch {\n"
		"  Write-Output $_.Exception.Message\n"
		"  exit 1\n"
		"}\n",
		encoding="utf-8-sig",
	)
	try:
		proc = subprocess.run(
			["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1)],
			capture_output=True,
			env={
				**os.environ,
				"LINK_EXE": str(exe),
				"LINK_ARGS": f'"{script}"',
				"LINK_DIR": str(script.parent),
			},
			creationflags=subprocess.CREATE_NO_WINDOW,
		)
	finally:
		try:
			ps1.unlink(missing_ok=True)
		except OSError:
			pass
	text = _ps_text(proc.stdout) or _ps_text(proc.stderr)
	if proc.returncode == 0 and text.lower() == "ok":
		say("задача запуска: сохранена")
	else:
		say("задача запуска: " + (text or "не сохранилась")[:300])


def _elevate() -> bool:
	params = subprocess.list2cmdline([str(Path(__file__).resolve())])
	rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, str(VPN_DIR), 0)
	return rc > 32


def _stopped() -> bool:
	return STOP_FILE.is_file()


def _routes() -> str:
	return _ps(
		"Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | "
		"Select-Object InterfaceAlias, NextHop, RouteMetric, ifIndex | "
		"Format-Table -AutoSize | Out-String -Width 200"
	)


def _gateway() -> tuple[str, str]:
	text = _ps(
		"$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | "
		"Where-Object { $_.InterfaceAlias -notmatch 'happ|link-tun|Loopback' } | "
		"Sort-Object RouteMetric | Select-Object -First 1; "
		"if (-not $r) { '' } else { '{0}|{1}' -f $r.InterfaceAlias, $r.NextHop }"
	)
	if "|" not in text:
		return "", ""
	alias, hop = text.split("|", 1)
	return alias.strip(), hop.strip()


def _start_game_bypass() -> None:
	script = VPN_DIR / "vpn_link_games.py"
	if not script.is_file():
		return
	pid_file = VPN_DIR / "vpn_link_games.pid"
	try:
		pid = int(pid_file.read_text(encoding="utf-8").strip())
	except (OSError, ValueError):
		pid = 0
	if pid and pid != os.getpid() and _pid_alive(pid):
		subprocess.run(
			["taskkill", "/PID", str(pid), "/F"],
			capture_output=True,
			creationflags=subprocess.CREATE_NO_WINDOW,
		)
	subprocess.Popen(
		[sys.executable, str(script)],
		cwd=str(VPN_DIR),
		creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP,
		close_fds=True,
	)
	say("Battle.net и HotS пускаю мимо туннеля. Папка версии не нужна.")


def _link_ifindex() -> int:
	text = _ps("(Get-NetAdapter -Name 'link-tun' -ErrorAction SilentlyContinue).ifIndex")
	return int(text) if text.isdigit() else 0


def _fmt(item: vpn_link.ProbeResult) -> str:
	err = f" {item.error}" if item.error else ""
	return f"{item.target}={item.klass} http={item.http} {int(item.ms)}мс{err}"


def _publish(state: str, phase: str, node: str, targets: dict[str, str] | None = None, sub: str = "") -> None:
	w.write_status({
		"state": state,
		"phase": phase,
		"pid": os.getpid(),
		"node": node,
		"sub": sub,
		"targets": targets or {},
	})


def cleanup() -> None:
	global _cleaned, restore_note
	if _cleaned:
		return
	_cleaned = True
	say("Снимаю адаптер Link.")
	if ifindex:
		proc = subprocess.run(
			["route", "delete", "0.0.0.0", "mask", "0.0.0.0", "if", str(ifindex)],
			capture_output=True,
			creationflags=subprocess.CREATE_NO_WINDOW,
		)
		say("маршрут по умолчанию снят: " + (_out(proc) or "ок"))
	if node_ip:
		proc = subprocess.run(
			["route", "delete", node_ip],
			capture_output=True,
			creationflags=subprocess.CREATE_NO_WINDOW,
		)
		say("маршрут до узла снят: " + (_out(proc) or "ок"))
	if session is not None:
		session.stop()
	w.clear_dead_link_proxy()
	user_off = False
	try:
		user_off = "nohapp" in STOP_FILE.read_text(encoding="utf-8")
	except OSError:
		user_off = False
	if happ_stopped and not user_off and not w.happ_tunnel_up():
		say("Включаю Happ.")
		try:
			w.HAPP_HANDOFF.write_text("1", encoding="utf-8")
		except OSError:
			pass
		restore_note = w.start_happ_service()
		say(restore_note or "Happ не поднялся. Открой его окно и нажми питание.")
	try:
		if PID_FILE.is_file() and PID_FILE.read_text(encoding="utf-8").strip() == str(os.getpid()):
			PID_FILE.unlink()
	except OSError:
		pass


def _pick_node(xray: Path) -> tuple[v.NodeLink, w.XraySession] | None:
	global session
	say("ЖДИ. Гружу подписку. Happ не трогаю.")
	nodes, errors = vpn_link.load_nodes(20)
	for err in errors:
		say("подписка: " + err.split("http")[0][:180])
	if not nodes:
		say("Нод нет. Happ не трогал.")
		return None
	say(f"профилей {len(nodes)}. Ищу узел, где Cursor отвечает через SOCKS. Это ещё не туннель.")
	seen: set[tuple[str, str]] = set()
	tried = 0
	for node in nodes:
		if _stopped():
			say("Остановлено до отключения Happ.")
			return None
		key = (node.host, vpn_link._sni(node))
		if key in seen:
			continue
		seen.add(key)
		tried += 1
		if tried > 6:
			break
		say(f"ЖДИ. Проба {tried}/6: {node.name} {node.host}")
		_publish("search", "socks", node.name, sub=node.source or "")
		try:
			session.start(node, 2.0, XRAY_LOG)
		except Exception as exc:
			say("xray не стартовал: " + str(exc)[:240])
			tail = ""
			try:
				tail = XRAY_LOG.read_text(encoding="utf-8", errors="replace")[-400:]
			except OSError:
				pass
			if tail:
				say(tail.replace("\n", " | ")[:300])
			continue
		results = vpn_link.probe_many(
			(vpn_link._target_by_id("cursor"), vpn_link._target_by_id("gpt")),
			10,
			session.socks,
		)
		say("SOCKS " + "; ".join(_fmt(item) for item in results))
		by_id = {item.target: item for item in results}
		if by_id.get("cursor") and by_id["cursor"].ok and by_id.get("gpt") and by_id["gpt"].ok:
			say(f"Узел годится для SOCKS: {node.name}. Дальше проверка уже через адаптер.")
			return node, session
		session.stop()
	say("Ни один из шести узлов не открыл Cursor и ChatGPT через SOCKS. Happ не трогал.")
	return None


def run() -> None:
	global happ_stopped, probe_failed, node_ip, ifindex, session, result_text
	say("ЖДИ. Смотрю текущую сеть. Пока ничего не переключаю.")
	say("Happ-адаптер: " + ("поднят" if w.happ_tunnel_up() else "выключен"))
	say("Запрет winws: " + ("запущен" if w.zapret_running() else "не запущен"))
	say("маршруты по умолчанию:\n" + (_routes() or "пусто"))
	w.clear_dead_link_proxy()
	if _stopped():
		result_text = "Остановлено до начала. Сеть не менял."
		return
	xray = v.find_xray(None)
	if xray is None:
		result_text = "xray.exe не найден. Сеть не менял."
		say(result_text)
		return
	session = w.XraySession(xray, 18080, 18081, True, tun=True, tun_route=False)
	picked = _pick_node(xray)
	if picked is None or session is None:
		result_text = result_text or "Рабочий узел не найден. Happ не трогал."
		return
	node, session = picked
	idx = 0
	for _ in range(15):
		idx = _link_ifindex()
		if idx:
			break
		time.sleep(0.4)
	ifindex = idx
	if not ifindex:
		result_text = "Адаптер link-tun не появился. Happ не трогал."
		say(result_text)
		return
	say(f"Адаптер link-tun есть, ifIndex={ifindex}. Маршрут по умолчанию на него ещё не ставлю.")
	alias, hop = _gateway()
	if not hop or hop == "0.0.0.0":
		result_text = "Не вижу шлюз физического адаптера. Happ не трогаю, иначе uplink зациклится."
		say(result_text)
		return
	say(f"Шлюз мимо туннелей: {alias} {hop}")
	node_ip = node.host
	proc = subprocess.run(
		["route", "add", node_ip, "mask", "255.255.255.255", hop],
		capture_output=True,
		creationflags=subprocess.CREATE_NO_WINDOW,
	)
	say("маршрут до узла " + node_ip + " через " + hop + ": " + (_out(proc) or "ок"))
	if _stopped():
		result_text = "Остановлено до отключения Happ."
		say(result_text)
		return
	say("ЖДИ. Отпускаю Happ. Связь может пропасть на несколько секунд.")
	note = w.release_happ_tunnel()
	if note.startswith("не отпущен"):
		result_text = note + " Маршрут Link не включал."
		say(result_text)
		return
	happ_stopped = True
	if note:
		say(note)
	else:
		say("Happ и так был выключен. Если проверка не пройдёт — включу его сам.")
	proc = subprocess.run(
		["route", "add", "0.0.0.0", "mask", "0.0.0.0", "0.0.0.0", "if", str(ifindex), "metric", "1"],
		capture_output=True,
		creationflags=subprocess.CREATE_NO_WINDOW,
	)
	say("маршрут по умолчанию в link-tun: " + (_out(proc) or "ок"))
	dns = subprocess.run(
		[
			"powershell", "-NoProfile", "-Command",
			"Set-DnsClientServerAddress -InterfaceAlias 'link-tun' -ServerAddresses '" + hop + "'",
		],
		capture_output=True,
		creationflags=subprocess.CREATE_NO_WINDOW,
	)
	say("DNS link-tun = " + hop + " (" + (_out(dns) or "записан") + ")")
	subprocess.run(
		["ipconfig", "/flushdns"],
		capture_output=True,
		creationflags=subprocess.CREATE_NO_WINDOW,
	)
	say("маршруты сейчас:\n" + (_routes() or "пусто"))
	say("ЖДИ. Проверяю агент Cursor уже без SOCKS, через адаптер.")
	again = vpn_link.probe_target(vpn_link._target_by_id("cursor"), 12, None)
	say("адаптер " + _fmt(again))
	for attempt in range(3):
		if again.ok or again.klass not in ("dns", "refused", "timeout"):
			break
		say("ЖДИ. Имя ещё не резолвится, повтор " + str(attempt + 1) + ". Это не откат.")
		time.sleep(2)
		again = vpn_link.probe_target(vpn_link._target_by_id("cursor"), 12, None)
		say("повтор " + _fmt(again))
	try:
		tail = XRAY_LOG.read_text(encoding="utf-8", errors="replace")[-1200:]
	except OSError:
		tail = ""
	if tail:
		say("хвост xray: " + tail.replace("\n", " | ")[-500:])
	if not again.ok:
		probe_failed = True
		result_text = (
			"Cursor через адаптер не открылся: "
			+ again.klass
			+ (f" ({again.error})" if again.error else "")
			+ ". Возвращаю Happ."
		)
		say(result_text)
		return
	gpt = vpn_link.probe_target(vpn_link._target_by_id("gpt"), 12, None)
	yt = vpn_link.probe_target(vpn_link._target_by_id("youtube"), 12, None)
	say("адаптер " + _fmt(gpt) + "; " + _fmt(yt))
	_publish(
		"up",
		"tun",
		node.name,
		{
			"cursor": "ok" if again.ok else again.klass,
			"gpt": "ok" if gpt.ok else gpt.klass,
			"youtube": "ok" if yt.ok else yt.klass,
		},
		node.source or "",
	)
	result_text = (
		"Link держит туннель. Это окно не закрывай: закроешь — верну Happ. "
		f"Cursor ок. ChatGPT: {gpt.klass}. YouTube: {yt.klass}."
	)
	say(result_text)
	_start_game_bypass()
	fails = 0
	next_probe = time.monotonic() + 20
	while not _stopped():
		time.sleep(0.5)
		if _stopped():
			break
		if time.monotonic() < next_probe:
			continue
		next_probe = time.monotonic() + 20
		note = w.sync_zapret_routes()
		if note:
			say(note)
		check = vpn_link.probe_target(vpn_link._target_by_id("cursor"), 12, None)
		say("проверка " + _fmt(check))
		_publish(
			"up" if check.ok else "down",
			"tun",
			node.name,
			{"cursor": "ok" if check.ok else check.klass, "gpt": "ok" if gpt.ok else gpt.klass, "youtube": "ok" if yt.ok else yt.klass},
			node.source or "",
		)
		if check.ok:
			fails = 0
			continue
		fails += 1
		if fails >= 2:
			probe_failed = True
			result_text = "Агент Cursor дважды не ответил через адаптер. Возвращаю Happ."
			say(result_text)
			return
	result_text = "Остановлено из окна Link."
	say(result_text)


def main() -> int:
	try:
		sys.stdout.reconfigure(encoding="utf-8")
	except (AttributeError, OSError):
		pass
	ctypes.windll.kernel32.SetConsoleTitleW("Link — проверка")
	try:
		pid = int(PID_FILE.read_text(encoding="utf-8").strip())
	except (OSError, ValueError):
		pid = 0
	if pid and pid != os.getpid() and _pid_alive(pid):
		say("Проверка уже запущена. Второе окно сеть не трогает.")
		_start_game_bypass()
		return 0
	if not _admin():
		say("нужны права администратора, сеть пока не меняю")
		if not _elevate():
			say("Права не даны. Сеть не менял.")
			return 2
		return 0
	_install_launch_task()
	try:
		STOP_FILE.unlink(missing_ok=True)
	except OSError:
		pass
	PID_FILE.write_text(str(os.getpid()), encoding="utf-8")
	atexit.register(cleanup)

	def _on_close(kind: int) -> bool:
		if kind in (0, 1, 2):
			cleanup()
		return False

	handler = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)(_on_close)
	ctypes.windll.kernel32.SetConsoleCtrlHandler(handler, True)
	main._handler = handler
	try:
		run()
	except Exception as exc:
		global result_text
		result_text = "Сбой проверки: " + str(exc)[:300] + ". Откатываю сеть."
		say(result_text)
	finally:
		cleanup()
	text = (result_text or "Проверка кончилась.") + (" " + restore_note if restore_note else "")
	say(text)
	return 0 if not probe_failed else 1


if __name__ == "__main__":
	raise SystemExit(main())
