#!/usr/bin/env python3
"""Видимая проверка Link.

Окно пишет каждый шаг. Чужие VPN (Happ/Karing) Link не гасит и не поднимает —
только пишет, чтобы пользователь выключил их сам при конфликте.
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
import vpn_selector as sel
import vpn_sub_autotest as v

VPN_DIR = Path(__file__).resolve().parent
PID_FILE = VPN_DIR / "vpn_link_try.pid"
STOP_FILE = VPN_DIR / "vpn_link_try.stop"
LOG_FILE = VPN_DIR / "vpn_link_progress.txt"
NOW_FILE = VPN_DIR / "vpn_link_progress_now.txt"
LAST_RESULT = VPN_DIR / "vpn_link_last_result.txt"
XRAY_LOG = VPN_DIR / "vpn_xray_last.log"

_cleaned = False
probe_failed = False
node_ip = ""
ifindex = 0
session: w.XraySession | None = None
result_text = ""
restore_note = ""
dns_failed: list[str] = []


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
	alias, hop, _ = w.physical_route()
	return alias, hop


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


def _publish(state: str, phase: str, node: str, targets: dict[str, str] | None = None, sub: str = "", note: str = "") -> None:
	payload = {
		"state": state,
		"phase": phase,
		"pid": os.getpid(),
		"node": node,
		"sub": sub,
		"targets": targets or {},
	}
	if note:
		payload["note"] = note
	w.write_status(payload)


def _remember_result(text: str) -> None:
	msg = (text or "").strip()
	if not msg:
		return
	try:
		LAST_RESULT.write_text(msg, encoding="utf-8")
	except OSError:
		pass
	try:
		NOW_FILE.write_text(msg, encoding="utf-8")
	except OSError:
		pass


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
	note_ts = w.sync_tailscale_routes(False)
	if note_ts:
		say(note_ts)
	if session is not None:
		session.stop()
	w.clear_dead_link_proxy()
	# Чужие VPN (Happ/Karing) не поднимаем — пользователь включает сам.
	try:
		w.start_happ_service()  # только чистит старый handoff-флаг, сервис не трогает
	except Exception:
		pass
	try:
		if PID_FILE.is_file() and PID_FILE.read_text(encoding="utf-8").strip() == str(os.getpid()):
			PID_FILE.unlink()
	except OSError:
		pass


def _pick_pool(
	xray: Path,
	exclude_keys: set[str] | None = None,
	force_refresh: bool = False,
) -> list[v.NodeLink]:
	say("ЖДИ. Гружу подписку.")
	nodes, errors, _from_cache = sel.load_nodes_cached(15.0, force=force_refresh, log_fn=say)
	for err in errors:
		say("подписка: " + err.split("http")[0][:180])
	if not nodes:
		say("Нод нет.")
		return []

	def _on_wave(batch: list[v.NodeLink], w_idx: int, w_total: int) -> None:
		first = batch[0]
		_publish("search", "socks", first.name, sub=first.source or "")

	winners = sel.pick_best_nodes(
		xray,
		nodes,
		batch_size=6,
		max_waves=2,
		probe_timeout=5.5,
		exclude_keys=exclude_keys,
		stop_check=_stopped,
		log_fn=say,
		on_wave=_on_wave,
		xray_log=XRAY_LOG,
	)
	if not winners:
		say("Ни один узел не открыл Cursor, ChatGPT и YouTube через SOCKS.")
		return []
	return [item.node for item in winners]


def _pick_node(xray: Path) -> tuple[v.NodeLink, w.XraySession] | None:
	global session
	pool = _pick_pool(xray)
	if not pool or session is None:
		return None
	node = pool[0]
	try:
		session.start(node, 2.0, XRAY_LOG)
	except Exception as exc:
		say("xray не стартовал: " + str(exc)[:240])
		return None
	return node, session


def run() -> None:
	global probe_failed, node_ip, ifindex, session, result_text
	say("ЖДИ. Смотрю текущую сеть. Пока ничего не переключаю.")
	say("Happ-адаптер: " + ("поднят" if w.happ_tunnel_up() else "выключен"))
	say("Запрет winws: " + ("запущен" if w.zapret_running() else "не запущен"))
	warn = w.warn_foreign_vpns()
	if warn:
		say(warn)
	say("маршруты по умолчанию:\n" + (_routes() or "пусто"))
	if w.clear_dead_link_proxy():
		say("выключил мёртвый локальный системный прокси Windows")
	if _stopped():
		result_text = "Остановлено до начала. Сеть не менял."
		return
	xray = v.find_xray(None)
	if xray is None:
		result_text = "xray.exe не найден. Сеть не менял."
		say(result_text)
		return
	session = w.XraySession(xray, 18080, 18081, True, tun=True, tun_route=False)
	failed_keys: set[str] = set()
	pool = _pick_pool(xray)
	if not pool or session is None:
		result_text = result_text or "Рабочий узел не найден."
		return
	alias, hop = _gateway()
	if not hop or hop == "0.0.0.0":
		result_text = "Не вижу шлюз физического адаптера — иначе uplink зациклится."
		say(result_text)
		return
	say(f"Шлюз мимо туннелей: {alias} {hop}")

	switches = 0
	max_switches = 2
	while not _stopped() and switches <= max_switches:
		if not pool:
			say("запасные узлы кончились — ищу новую волну")
			session.stop()
			pool = _pick_pool(xray, exclude_keys=failed_keys)
			if not pool:
				probe_failed = True
				result_text = "Новый рабочий узел не найден."
				say(result_text)
				return
		node = pool.pop(0)
		_publish("search", "tun", node.name, sub=node.source or "")
		if node_ip:
			subprocess.run(
				["route", "delete", node_ip],
				capture_output=True,
				creationflags=subprocess.CREATE_NO_WINDOW,
			)
		node_ip = node.host
		proc = subprocess.run(
			["route", "add", node_ip, "mask", "255.255.255.255", hop],
			capture_output=True,
			creationflags=subprocess.CREATE_NO_WINDOW,
		)
		say("маршрут до узла " + node_ip + " через " + hop + ": " + (_out(proc) or "ок"))
		# Собираем IP Tailscale параллельно со стартом xray и ожиданием link-tun (~2.5с экономии).
		from concurrent.futures import ThreadPoolExecutor as _TPE

		ts_pool = _TPE(max_workers=1)
		ts_fut = ts_pool.submit(w.tailscale_direct_ips)
		try:
			session.start(node, 2.0, XRAY_LOG)
		except Exception as exc:
			ts_pool.shutdown(wait=False)
			say("xray не стартовал: " + str(exc)[:240])
			sel.record_failure(node)
			failed_keys.add(sel.node_key(node))
			switches += 1
			continue
		idx = 0
		for _ in range(15):
			idx = _link_ifindex()
			if idx:
				break
			time.sleep(0.4)
		ifindex = idx
		if not ifindex:
			ts_pool.shutdown(wait=False)
			result_text = "Адаптер link-tun не появился."
			say(result_text)
			return
		warn = w.warn_foreign_vpns()
		if warn:
			say(warn)
		try:
			ts_ips = ts_fut.result(timeout=8)
		except Exception:
			ts_ips = None
		finally:
			ts_pool.shutdown(wait=False)
		# До default→link-tun: иначе DERP Tailscale уедет в узел и удалёнка отвалится.
		note_ts = w.sync_tailscale_routes(True, ips=ts_ips)
		if note_ts:
			say(note_ts)
		subprocess.run(
			["route", "delete", "0.0.0.0", "mask", "0.0.0.0", "0.0.0.0", "if", str(ifindex)],
			capture_output=True,
			creationflags=subprocess.CREATE_NO_WINDOW,
		)
		proc = subprocess.run(
			["route", "add", "0.0.0.0", "mask", "0.0.0.0", "0.0.0.0", "if", str(ifindex), "metric", "1"],
			capture_output=True,
			creationflags=subprocess.CREATE_NO_WINDOW,
		)
		say("маршрут по умолчанию в link-tun: " + (_out(proc) or "ок"))
		# Болезнь: DNS=LAN-шлюз. С default→link-tun резолв через роутер
		# на части машин даёт dns timeout (см. отчёт LAPTOP-RL514A20).
		# Лечим: публичные DNS на TUN → xray dns-out → узел, без домашнего роутера.
		dns_list = ",".join(w.TUN_DNS_SERVERS)
		dns = subprocess.run(
			[
				"powershell", "-NoProfile", "-Command",
				"Set-DnsClientServerAddress -InterfaceAlias 'link-tun' "
				f"-ServerAddresses @({','.join(repr(s) for s in w.TUN_DNS_SERVERS)})",
			],
			capture_output=True,
			creationflags=subprocess.CREATE_NO_WINDOW,
		)
		say("DNS link-tun = " + dns_list + " через туннель (" + (_out(dns) or "записан") + ")")
		# flushdns не зовём: на чужих ПК сбивает Tailscale/резолв в момент перехвата маршрута.
		# После смены DNS на TUN Windows ~5–15с может отдавать dns fail, хотя SOCKS-узел живой.
		# Ждём прогрева по дедлайну, а не 5 коротких попыток — иначе «2 минуты тыканья» и тишина.
		t_cur = vpn_link._target_by_id("cursor")
		t_gpt = vpn_link._target_by_id("gpt")
		t_yt = vpn_link._target_by_id("youtube")
		say("ЖДИ. Прогреваю DNS туннеля и проверяю Cursor, GPT и YouTube.")
		time.sleep(1.0)
		by_id = {it.target: it for it in vpn_link.probe_many((t_cur, t_gpt, t_yt), 10, None)}
		again, gpt, yt = by_id["cursor"], by_id["gpt"], by_id["youtube"]
		say("адаптер " + _fmt(again) + "; " + _fmt(gpt) + "; " + _fmt(yt))
		warm_deadline = time.monotonic() + 18.0
		attempt = 0
		while time.monotonic() < warm_deadline:
			if _stopped():
				break
			retry_list = []
			if not again.ok and again.klass in ("dns", "refused", "timeout"):
				retry_list.append(t_cur)
			if not gpt.ok and (gpt.klass == "dns" or (not again.ok and gpt.klass in ("refused", "timeout"))):
				retry_list.append(t_gpt)
			if not yt.ok and (yt.klass == "dns" or (not again.ok and yt.klass in ("refused", "timeout"))):
				retry_list.append(t_yt)
			if not retry_list:
				break
			attempt += 1
			# dns-промах почти мгновенный — даём TUN DNS дольше ожить, чем 0.6с.
			pause = 1.2 if all(by_id[t.id].klass == "dns" for t in retry_list) else 1.5
			time.sleep(pause)
			for it in vpn_link.probe_many(retry_list, 10, None):
				by_id[it.target] = it
			again, gpt, yt = by_id["cursor"], by_id["gpt"], by_id["youtube"]
			say("повтор " + str(attempt) + ": " + "; ".join(_fmt(by_id[t.id]) for t in retry_list))
		if _stopped():
			result_text = "Остановлено из окна Link."
			say(result_text)
			_remember_result(result_text)
			return
		if not again.ok:
			why = f"DNS туннеля не открыл Cursor на {node.name}" if again.klass == "dns" else f"Cursor не открылся через {node.name} ({again.klass})"
			if again.klass == "dns":
				dns_failed.append("agentn.api5.cursor.sh")
				import vpn_report

				vpn_report.auto_bg(f"dns fail на {node.name}: agentn.api5.cursor.sh")
			say(why + " — автопереключение")
			_publish("search", "tun", node.name, note=why)
			sel.record_failure(node)
			failed_keys.add(sel.node_key(node))
			session.stop()
			switches += 1
			continue
		sel.record_success(node, again.ms)
		_publish(
			"up",
			"tun",
			node.name,
			{
				"cursor": "ok",
				"gpt": "ok" if gpt.ok else gpt.klass,
				"youtube": "ok" if yt.ok else yt.klass,
			},
			node.source or "",
		)
		result_text = (
			"Link держит туннель. "
			f"Cursor ок. ChatGPT: {gpt.klass}. YouTube: {yt.klass}."
		)
		say(result_text)
		_remember_result(result_text)
		_start_game_bypass()
		fails = 0
		need_failover = False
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
			# Keepalive: смотрим все три цели. Один мигающий Cursor не рвёт туннель.
			alive = vpn_link.probe_many((t_cur, t_gpt, t_yt), 10, None)
			by_live = {it.target: it for it in alive}
			check = by_live["cursor"]
			gpt = by_live.get("gpt", gpt)
			yt = by_live.get("youtube", yt)
			say("проверка " + _fmt(check) + "; " + _fmt(gpt) + "; " + _fmt(yt))
			if check.ok or gpt.ok:
				fails = 0
				if check.ok:
					sel.record_success(node, check.ms)
				_publish(
					"up",
					"tun",
					node.name,
					{"cursor": "ok" if check.ok else check.klass, "gpt": "ok" if gpt.ok else gpt.klass, "youtube": "ok" if yt.ok else yt.klass},
					node.source or "",
				)
				continue
			fails += 1
			_publish(
				"search" if fails < 3 else "down",
				"tun",
				node.name,
				{"cursor": check.klass, "gpt": "ok" if gpt.ok else gpt.klass, "youtube": "ok" if yt.ok else yt.klass},
				node.source or "",
				note=f"узел молчит ({fails}/3)",
			)
			if fails >= 3:
				say(f"узел {node.name}: Cursor и GPT трижды не ответили — автопереключение")
				need_failover = True
				break
		if _stopped():
			result_text = "Остановлено из окна Link."
			say(result_text)
			return
		if need_failover:
			sel.record_failure(node)
			failed_keys.add(sel.node_key(node))
			session.stop()
			switches += 1
			continue
		return

	probe_failed = True
	result_text = (
		"Не удалось подключиться: DNS не отвечает"
		if dns_failed
		else "Не удалось подключиться: серверы не отвечают"
	)
	say(result_text)
	_remember_result(result_text)
	_publish("down", "off", "", note=result_text)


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
	_remember_result(text.strip())
	if probe_failed or result_text.startswith("Сбой") or dns_failed:
		reason = result_text[:120] or "сбой"
		if dns_failed:
			reason += " · dns fail: " + ",".join(sorted(set(dns_failed)))
		try:
			import vpn_report

			vpn_report.auto(reason)
		except Exception:
			pass
	return 0 if not probe_failed else 1


if __name__ == "__main__":
	raise SystemExit(main())
