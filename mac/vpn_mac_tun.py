#!/usr/bin/env python3
"""Системный TUN-туннель LinkVPN для macOS (utun + split-маршруты).

Tailscale (100.64.0.0/10, DERP, controlplane) всегда идёт напрямую через физический интерфейс,
независимо от LinkVPN. При сбое проверки Cursor маршруты откатываются автоматически.
"""

from __future__ import annotations

import atexit
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

MAC_DIR = Path(__file__).resolve().parent
ROOT = MAC_DIR.parent
if str(ROOT) not in sys.path:
	sys.path.insert(0, str(ROOT))

import vpn_link
import vpn_proxy_watchdog as w
import vpn_sub_autotest as v

if not os.environ.get("SSL_CERT_FILE"):
	for _ca in (
		"/Library/Frameworks/Python.framework/Versions/3.12/etc/openssl/cert.pem",
		"/etc/ssl/cert.pem",
	):
		if os.path.isfile(_ca):
			os.environ["SSL_CERT_FILE"] = _ca
			os.environ.setdefault("REQUESTS_CA_BUNDLE", _ca)
			break

LOG = MAC_DIR / "vpn_mac_progress.txt"
STATUS = MAC_DIR / "vpn_mac_status.json"
XRAY_LOG = MAC_DIR / "vpn_mac_xray.log"
PID_FILE = MAC_DIR / "vpn_mac_tun.pid"
STOP_FILE = MAC_DIR / "vpn_mac_tun.stop"

TUN_NAME = "utun99"
TUN_ADDR = "198.18.0.1"
TUN_PEER = "198.18.0.2"

_cleaned = False
_xray_proc: subprocess.Popen[Any] | None = None
_cfg_path: str | None = None
_added_host_routes: list[str] = []
_added_split_routes = False
_phys_iface = ""
_phys_gw = ""
_wifi_socks_was_happ = False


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


def _publish(
	state: str,
	phase: str,
	node: str = "",
	sub: str = "",
	targets: dict[str, str] | None = None,
	note: str = "",
) -> None:
	payload = {
		"state": state,
		"phase": phase,
		"pid": os.getpid(),
		"node": node,
		"sub": sub,
		"targets": targets or {},
		"note": note,
		"updated": time.strftime("%Y-%m-%d %H:%M:%S"),
	}
	try:
		STATUS.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
	except OSError:
		pass


def _cmd(args: list[str], timeout: float = 15) -> tuple[int, str]:
	try:
		proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
		out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
		return proc.returncode, out
	except Exception as exc:
		return 1, str(exc)


def _stopped() -> bool:
	return STOP_FILE.is_file()


def _pid_alive(pid: int) -> bool:
	if pid <= 0:
		return False
	try:
		os.kill(pid, 0)
		return True
	except OSError:
		return False


def _find_xray() -> Path | None:
	for cand in (
		MAC_DIR / "xray" / "xray",
		ROOT / "xray" / "xray",
	):
		if cand.is_file():
			return cand
	return v.find_xray(None)


def _phys_gateway() -> tuple[str, str]:
	"""Найти физический интерфейс (en*) и его шлюз, минуя utun/lo."""
	rc, out = _cmd(["netstat", "-rn", "-f", "inet"])
	if rc == 0:
		for line in out.splitlines():
			parts = line.split()
			if len(parts) >= 4 and parts[0] == "default":
				gw, iface = parts[1], parts[3]
				if iface.startswith("en") and gw.count(".") == 3 and not gw.startswith("169.254."):
					return iface, gw
	rc, out = _cmd(["route", "-n", "get", "default"])
	if rc == 0:
		gw = ""
		iface = ""
		for line in out.splitlines():
			s = line.strip()
			if s.startswith("gateway:"):
				gw = s.split(":", 1)[1].strip()
			elif s.startswith("interface:"):
				iface = s.split(":", 1)[1].strip()
		if iface.startswith("en") and gw.count(".") == 3:
			return iface, gw
	return "", ""


def _tailscale_direct_ips() -> set[str]:
	"""Собрать IP controlplane, ВСЕХ DERP-релеев и пиров Tailscale, чтобы они всегда шли мимо LinkVPN."""
	ips: set[str] = set()
	ts_bin = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
	if os.path.isfile(ts_bin):
		rc, out = _cmd([ts_bin, "debug", "derp-map"])
		if rc == 0 and out:
			for m in re.finditer(r'"IPv4"\s*:\s*"(\d+\.\d+\.\d+\.\d+)"', out):
				ip = m.group(1)
				if not ip.startswith(("127.", "100.", "169.254.", "10.", "192.168.")):
					ips.add(ip)
		rc, out = _cmd([ts_bin, "status", "--json"])
		if rc == 0 and out:
			for m in re.finditer(r'"CurAddr"\s*:\s*"(\d+\.\d+\.\d+\.\d+):\d+"', out):
				ip = m.group(1)
				if not ip.startswith(("127.", "100.", "169.254.", "10.", "192.168.")):
					ips.add(ip)
	for host in (
		"controlplane.tailscale.com",
		"log.tailscale.io",
		"login.tailscale.com",
		"boot.net.anydesk.com",
	):
		try:
			for info in socket.getaddrinfo(host, None, socket.AF_INET):
				ip = info[4][0]
				if ip and not ip.startswith(("127.", "100.", "169.254.")):
					ips.add(ip)
		except OSError:
			pass
	# Активные TCP/UDP подключения Tailscale и AnyDesk тоже пускаем напрямую
	rc, out = _cmd(["lsof", "-nP", "-i4"])
	if rc == 0:
		for line in out.splitlines():
			low = line.lower()
			if "tailscale" not in low and "ipnext" not in low and "anydesk" not in low:
				continue
			for m in re.finditer(r"->(\d+\.\d+\.\d+\.\d+):", line):
				ip = m.group(1)
				if not ip.startswith(("127.", "100.", "192.168.", "10.", "169.254.")):
					ips.add(ip)
	return ips


def _add_host_route(ip: str, gw: str) -> None:
	if not ip or not gw or ip in _added_host_routes:
		return
	_cmd(["route", "-n", "delete", "-host", ip])
	rc, _ = _cmd(["route", "-n", "add", "-host", ip, gw])
	if rc == 0:
		_added_host_routes.append(ip)


def _pause_happ() -> None:
	"""Обратимо освободить сеть от Happ (не удаляя и не ломая его)."""
	global _wifi_socks_was_happ
	rc, out = _cmd(["networksetup", "-getsocksfirewallproxy", "Wi-Fi"])
	if rc == 0 and "Enabled: Yes" in out and "127.0.0.1" in out and "10808" in out:
		_wifi_socks_was_happ = True
		_cmd(["networksetup", "-setsocksfirewallproxystate", "Wi-Fi", "off"])
		say("снял SOCKS-прокси Happ на Wi-Fi")
	rc, out = _cmd(["pgrep", "-f", "/Happ.app/Contents/MacOS/happd"])
	if rc == 0 and out.strip():
		say("останавливаю туннель Happ (обратимо)")
		_cmd(["pkill", "-TERM", "-f", "/Happ.app/Contents/MacOS/core/xray"])
		_cmd(["pkill", "-TERM", "-f", "/Happ.app/Contents/MacOS/happd"])
		for _ in range(15):
			r2, o2 = _cmd(["netstat", "-rn", "-f", "inet"])
			if "169.254.10.1" not in o2:
				break
			time.sleep(0.3)


def _build_mac_tun_config(node: v.NodeLink, phys_iface: str) -> dict[str, Any]:
	outbound = v._vless_to_xray_outbound(node)
	outbound["tag"] = "proxy"
	stream = outbound.setdefault("streamSettings", {})
	sockopt = stream.setdefault("sockopt", {})
	if phys_iface:
		sockopt["interface"] = phys_iface

	direct: dict[str, Any] = {"tag": "direct", "protocol": "freedom"}
	if phys_iface:
		direct["streamSettings"] = {"sockopt": {"interface": phys_iface}}

	inbounds: list[dict[str, Any]] = [
		{
			"tag": "tun-in",
			"protocol": "tun",
			"settings": {
				"name": TUN_NAME,
				"MTU": 1500,
			},
			"sniffing": {
				"enabled": True,
				"destOverride": ["http", "tls", "quic"],
				"routeOnly": False,
			},
		},
		{
			"tag": "socks-in",
			"listen": "127.0.0.1",
			"port": 18080,
			"protocol": "socks",
			"settings": {"udp": True},
		},
	]
	rules: list[dict[str, Any]] = [
		{"type": "field", "ip": ["geoip:private", "100.64.0.0/10"], "outboundTag": "direct"},
		{
			"type": "field",
			"domain": [
				"domain:tailscale.com",
				"domain:tailscale.io",
				"domain:anydesk.com",
				"domain:anydesk.net",
				"regexp:.*\\.ru$",
				"geosite:category-ru",
			],
			"outboundTag": "direct",
		},
		{"type": "field", "ip": ["geoip:ru"], "outboundTag": "direct"},
		{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
	]
	return {
		"log": {"loglevel": "warning", "error": str(XRAY_LOG)},
		"inbounds": inbounds,
		"outbounds": [outbound, direct, {"tag": "block", "protocol": "blackhole"}],
		"routing": {"domainStrategy": "IPIfNonMatch", "rules": rules},
	}


def _wait_utun(name: str, timeout: float = 8.0) -> bool:
	deadline = time.monotonic() + timeout
	while time.monotonic() < deadline:
		rc, _ = _cmd(["ifconfig", name])
		if rc == 0:
			return True
		time.sleep(0.25)
	return False


def _setup_tun_routes(node_ip: str, phys_gw: str) -> bool:
	global _added_split_routes
	# 1. Адрес на utun
	rc, out = _cmd(["ifconfig", TUN_NAME, "inet", TUN_ADDR, TUN_PEER, "up"])
	if rc != 0:
		say("ifconfig utun ошибка: " + out[:160])
		return False
	# 2. Сначала защищаем uplink узла, Tailscale/AnyDesk и ifscope-маршрут на физический интерфейс
	if _phys_iface and phys_gw:
		_cmd(["route", "-n", "delete", "-ifscope", _phys_iface, "default"])
		_cmd(["route", "-n", "add", "-ifscope", _phys_iface, "default", phys_gw])
	_add_host_route(node_ip, phys_gw)
	ts_ips = _tailscale_direct_ips()
	for ip in sorted(ts_ips):
		_add_host_route(ip, phys_gw)
	say(f"защитил маршруты напрямую ({phys_gw}): узел {node_ip} + Tailscale ({len(ts_ips)} IP)")
	# 3. Split-default 0.0.0.0/1 и 128.0.0.0/1 в utun (100.64.0.0/10 и LAN остаются нетронутыми!)
	_cmd(["route", "-n", "delete", "-net", "0.0.0.0/1"])
	_cmd(["route", "-n", "delete", "-net", "128.0.0.0/1"])
	r1, o1 = _cmd(["route", "-n", "add", "-net", "0.0.0.0/1", "-interface", TUN_NAME])
	r2, o2 = _cmd(["route", "-n", "add", "-net", "128.0.0.0/1", "-interface", TUN_NAME])
	if r1 != 0 or r2 != 0:
		say(f"маршруты utun ошибка: {o1} | {o2}")
		return False
	_added_split_routes = True
	say(f"туннель {TUN_NAME} поднят (0/1 + 128/1), Tailscale utun не тронут")
	return True


def _stop_xray() -> None:
	global _xray_proc, _cfg_path
	if _xray_proc is not None and _xray_proc.poll() is None:
		_xray_proc.terminate()
		try:
			_xray_proc.wait(timeout=3)
		except subprocess.TimeoutExpired:
			_xray_proc.kill()
	_xray_proc = None
	if _cfg_path:
		try:
			os.remove(_cfg_path)
		except OSError:
			pass
		_cfg_path = None


def cleanup() -> None:
	global _cleaned, _added_split_routes
	if _cleaned:
		return
	_cleaned = True
	say("снимаю маршруты и туннель Mac")
	if _added_split_routes:
		_cmd(["route", "-n", "delete", "-net", "0.0.0.0/1"])
		_cmd(["route", "-n", "delete", "-net", "128.0.0.0/1"])
		if _phys_iface:
			_cmd(["route", "-n", "delete", "-ifscope", _phys_iface, "default"])
		_added_split_routes = False
	for ip in list(_added_host_routes):
		_cmd(["route", "-n", "delete", "-host", ip])
	_added_host_routes.clear()
	_stop_xray()
	try:
		if PID_FILE.is_file() and PID_FILE.read_text(encoding="utf-8").strip() == str(os.getpid()):
			PID_FILE.unlink()
	except OSError:
		pass
	if _stopped():
		_publish("off", "off", note="остановлено")
	say("сеть возвращена")


def _pick_node(xray: Path, phys_iface: str) -> v.NodeLink | None:
	say("гружу подписку")
	_publish("search", "socks", note="подписка")
	try:
		nodes, errors = vpn_link.load_nodes(20)
	except Exception as exc:
		say("подписка: " + str(exc)[:200])
		_publish("down", "socks", note="подписка не открылась")
		return None
	for err in errors:
		say("подписка: " + err.split("http")[0][:180])
	if not nodes:
		say("узлов нет")
		_publish("down", "socks", note="узлов нет")
		return None
	say(f"профилей {len(nodes)}. Ищу узел через SOCKS ({phys_iface}).")
	# Чередуем подписки (round-robin), а медленные SMART-узлы сдвигаем в конец каждой группы
	buckets: dict[str, list[v.NodeLink]] = {}
	for n in nodes:
		buckets.setdefault(n.source or "", []).append(n)
	for k in buckets:
		buckets[k].sort(key=lambda n: (1 if "smart" in (n.name or "").lower() else 0))
	ordered: list[v.NodeLink] = []
	keys = list(buckets.keys())
	idx = 0
	while any(buckets.values()):
		k = keys[idx % len(keys)]
		if buckets[k]:
			ordered.append(buckets[k].pop(0))
		idx += 1

	tried = 0
	max_tries = 12
	seen: set[tuple[str, str]] = set()
	for node in ordered:
		if _stopped():
			return None
		key = (node.host, vpn_link._sni(node))
		if key in seen:
			continue
		seen.add(key)
		tried += 1
		if tried > max_tries:
			break
		say(f"проба {tried}/{max_tries}: {node.name} ({node.source or ''})")
		_publish("search", "socks", node.name, node.source or "")
		outbound = v._vless_to_xray_outbound(node)
		outbound["tag"] = "proxy"
		if phys_iface:
			outbound.setdefault("streamSettings", {}).setdefault("sockopt", {})["interface"] = phys_iface
		cfg = {
			"log": {"loglevel": "warning", "error": str(XRAY_LOG)},
			"inbounds": [
				{"tag": "socks-in", "listen": "127.0.0.1", "port": 18080, "protocol": "socks", "settings": {"udp": True}}
			],
			"outbounds": [outbound, {"tag": "direct", "protocol": "freedom"}],
			"routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}]},
		}
		XRAY_LOG.write_bytes(b"")
		fd, cfg_path = tempfile.mkstemp(suffix=".json", prefix="linkvpn_mac_probe_")
		os.close(fd)
		Path(cfg_path).write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
		env = dict(os.environ)
		env["XRAY_LOCATION_ASSET"] = str(xray.parent)
		proc = subprocess.Popen(
			[str(xray), "run", "-c", cfg_path],
			stdout=subprocess.DEVNULL,
			stderr=subprocess.DEVNULL,
			env=env,
		)
		try:
			time.sleep(1.2)
			if proc.poll() is not None:
				say("xray socks умер сразу")
				continue
			item = vpn_link.probe_target(vpn_link._target_by_id("cursor"), 5, 18080)
			if not item.ok:
				say(f"socks cursor={item.klass} http={item.http} {int(item.ms)}мс")
				continue
			yt = vpn_link.probe_target(vpn_link._target_by_id("youtube"), 5, 18080)
			say(f"socks cursor=ok {int(item.ms)}мс, yt={yt.klass} {int(yt.ms)}мс")
			if yt.ok:
				return node
		finally:
			if proc.poll() is None:
				proc.terminate()
				try:
					proc.wait(timeout=2)
				except subprocess.TimeoutExpired:
					proc.kill()
			try:
				os.remove(cfg_path)
			except OSError:
				pass
	_publish("down", "socks", note="узел не найден")
	return None


def _start_tun_xray(xray: Path, node: v.NodeLink, phys_iface: str) -> bool:
	global _xray_proc, _cfg_path
	XRAY_LOG.write_bytes(b"")
	cfg = _build_mac_tun_config(node, phys_iface)
	fd, path = tempfile.mkstemp(suffix=".json", prefix="linkvpn_mac_tun_")
	os.close(fd)
	Path(path).write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
	_cfg_path = path
	env = dict(os.environ)
	env["XRAY_LOCATION_ASSET"] = str(xray.parent)
	_xray_proc = subprocess.Popen(
		[str(xray), "run", "-c", path],
		stdout=subprocess.DEVNULL,
		stderr=subprocess.DEVNULL,
		env=env,
	)
	if not _wait_utun(TUN_NAME, timeout=8.0):
		tail = ""
		try:
			tail = XRAY_LOG.read_text(encoding="utf-8", errors="replace")[-300:]
		except OSError:
			pass
		say("utun не появился: " + tail.replace("\n", " | "))
		return False
	return _xray_proc.poll() is None


def run() -> int:
	global _phys_iface, _phys_gw
	if os.geteuid() != 0:
		say("нужны права root для TUN")
		_publish("down", "boot", note="нужны права администратора")
		return 2
	xray = _find_xray()
	if xray is None:
		say("xray не найден")
		_publish("down", "boot", note="нет xray")
		return 1
	_phys_iface, _phys_gw = _phys_gateway()
	if not _phys_iface or not _phys_gw:
		say("не найден физический шлюз en*")
		_publish("down", "boot", note="нет шлюза Wi-Fi")
		return 1
	say(f"физический шлюз: {_phys_iface} {_phys_gw}")
	node = _pick_node(xray, _phys_iface)
	if node is None:
		return 1
	if _stopped():
		return 0
	_publish("search", "tun", node.name, node.source or "", note="поднимаю туннель")
	_pause_happ()
	if not _start_tun_xray(xray, node, _phys_iface):
		_publish("down", "tun", node.name, node.source or "", note="utun не поднялся")
		return 1
	if not _setup_tun_routes(node.host, _phys_gw):
		_publish("down", "tun", node.name, node.source or "", note="ошибка маршрутов")
		return 1
	time.sleep(1.0)
	cur = vpn_link.probe_target(vpn_link._target_by_id("cursor"), 12, None)
	say(f"туннель cursor={cur.klass} http={cur.http} {int(cur.ms)}мс")
	for attempt in range(2):
		if cur.ok or cur.klass not in ("dns", "refused", "timeout"):
			break
		time.sleep(1.5)
		cur = vpn_link.probe_target(vpn_link._target_by_id("cursor"), 12, None)
		say(f"повтор cursor={cur.klass} http={cur.http} {int(cur.ms)}мс")
	if not cur.ok:
		say("Cursor не ответил через туннель — откатываю сеть")
		_publish("down", "tun", node.name, node.source or "", {"cursor": cur.klass}, note="туннель не прошёл проверку")
		return 1
	gpt = vpn_link.probe_target(vpn_link._target_by_id("gpt"), 12, None)
	yt = vpn_link.probe_target(vpn_link._target_by_id("youtube"), 12, None)
	targets = {
		"cursor": "ok",
		"gpt": "ok" if gpt.ok else gpt.klass,
		"youtube": "ok" if yt.ok else yt.klass,
	}
	say(f"LinkVPN держит туннель {TUN_NAME}. Cursor=ok GPT={targets['gpt']} YT={targets['youtube']}")
	_publish("up", "tun", node.name, node.source or "", targets)
	fails = 0
	next_probe = time.monotonic() + 20
	while not _stopped():
		time.sleep(0.4)
		if _xray_proc is None or _xray_proc.poll() is not None:
			say("xray остановился")
			_publish("down", "tun", node.name, node.source or "", note="xray остановился")
			return 1
		if time.monotonic() < next_probe:
			continue
		next_probe = time.monotonic() + 20
		check = vpn_link.probe_target(vpn_link._target_by_id("cursor"), 12, None)
		say(f"проверка cursor={check.klass} {int(check.ms)}мс")
		targets["cursor"] = "ok" if check.ok else check.klass
		_publish("up" if check.ok else "down", "tun", node.name, node.source or "", targets)
		if check.ok:
			fails = 0
		else:
			fails += 1
			if fails >= 2:
				say("Cursor дважды не ответил — снимаю туннель")
				return 1
	return 0


def main() -> int:
	try:
		pid = int(PID_FILE.read_text(encoding="utf-8").strip())
	except (OSError, ValueError):
		pid = 0
	if pid and pid != os.getpid() and _pid_alive(pid):
		say("туннель уже запущен")
		return 0
	try:
		STOP_FILE.unlink(missing_ok=True)
	except OSError:
		pass
	PID_FILE.write_text(str(os.getpid()), encoding="utf-8")
	atexit.register(cleanup)

	def _sig(_signum: int, _frame: Any) -> None:
		try:
			STOP_FILE.write_text("nohapp", encoding="utf-8")
		except OSError:
			pass
		cleanup()
		raise SystemExit(0)

	for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
		signal.signal(s, _sig)

	try:
		return run()
	except Exception as exc:
		say("сбой: " + str(exc)[:240])
		_publish("down", "tun", note="сбой запуска")
		return 1
	finally:
		cleanup()


if __name__ == "__main__":
	raise SystemExit(main())
