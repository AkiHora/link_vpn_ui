#!/usr/bin/env python3
"""Отчёты LinkVPN — одна кнопка, без возни у пользователя.

Куда уходит:
  по умолчанию на ntfy.sh (тема ниже). Открой тему на телефоне/ПК и читай.
  опционально: Discord/любой webhook в vpn_report_webhook.txt (кладёт автор
  в раздачу сам; пользователю файл не нужен руками).

Локальная копия всегда в vpn_reports/outbox/. Подписки не включаем.
"""

from __future__ import annotations

import json
import os
import platform
import re
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import vpn_preflight

VPN_DIR = Path(__file__).resolve().parent
OUTBOX = VPN_DIR / "vpn_reports" / "outbox"
WEBHOOK_FILE = VPN_DIR / "vpn_report_webhook.txt"
# Публичная тема ntfy: подписался автор — всё. Пользователю ничего ставить не надо.
NTFY_TOPIC = "linkvpn-akihora-r7f3k2"
NTFY_URL = f"https://ntfy.sh/{NTFY_TOPIC}"

_SECRET_RE = re.compile(
	r"(https?://[^\s\"']+/(?:s|sub)/[^\s\"']+)|([a-f0-9]{32,})",
	re.I,
)


def _webhook() -> str:
	env = (os.environ.get("LINKVPN_REPORT_WEBHOOK") or "").strip()
	if env:
		return env
	try:
		for line in WEBHOOK_FILE.read_text(encoding="utf-8").splitlines():
			line = line.strip()
			if line and not line.startswith("#"):
				return line
	except OSError:
		pass
	return ""


def _tail(path: Path, n: int) -> str:
	try:
		lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
	except OSError:
		return ""
	return "\n".join(lines[-n:])


def _redact(text: str) -> str:
	return _SECRET_RE.sub("[redacted]", text)


def _json_file(path: Path) -> Any:
	try:
		raw = path.read_text(encoding="utf-8")
	except OSError:
		return None
	try:
		return json.loads(raw)
	except json.JSONDecodeError:
		return {"_raw": _redact(raw)[:4000]}


def _tasklist_hit(name: str) -> bool:
	if os.name != "nt":
		return False
	out = subprocess.run(
		["tasklist", "/FI", f"IMAGENAME eq {name}", "/NH"],
		capture_output=True,
		text=True,
		creationflags=subprocess.CREATE_NO_WINDOW,
	)
	return name.lower() in (out.stdout or "").lower()


def pack(note: str = "") -> dict[str, Any]:
	version = ""
	try:
		version = (VPN_DIR / "VERSION_WIN").read_text(encoding="utf-8").strip()
	except OSError:
		pass
	status = _json_file(VPN_DIR / "vpn_proxy_status.json")
	if isinstance(status, dict):
		status = {
			k: v
			for k, v in status.items()
			if "secret" not in k.lower() and "token" not in k.lower() and "url" not in k.lower()
		}
	return {
		"schema": 1,
		"sent_at": time.strftime("%Y-%m-%d %H:%M:%S"),
		"note": (note or "")[:500],
		"version": version,
		"host": socket.gethostname(),
		"platform": platform.platform(),
		"python": platform.python_version(),
		"zapret_winws": _tasklist_hit("winws.exe") or _tasklist_hit("winws2.exe"),
		"happ": _tasklist_hit("Happ.exe"),
		"status": status,
		"zapret_mode": _tail(VPN_DIR / "vpn_link_zapret_mode.txt", 5),
		"progress_tail": _redact(_tail(VPN_DIR / "vpn_link_progress.txt", 200)),
		"progress_now": _redact(_tail(VPN_DIR / "vpn_link_progress_now.txt", 60)),
		"preflight": _safe(lambda: vpn_preflight.check()),
		"net": _safe(lambda: vpn_preflight.net_snapshot()),
		"panel_log": _redact(_tail(VPN_DIR / "vpn_panel_engine.log", 40)),
	}


def _safe(fn: Any) -> Any:
	try:
		return fn()
	except Exception as exc:
		return {"error": str(exc)[:200]}


def save_local(body: dict[str, Any]) -> Path:
	OUTBOX.mkdir(parents=True, exist_ok=True)
	name = (
		time.strftime("%Y%m%d-%H%M%S")
		+ "-"
		+ re.sub(r"[^\w.-]+", "_", body.get("host") or "host")[:40]
		+ ".json"
	)
	path = OUTBOX / name
	path.write_text(json.dumps(body, ensure_ascii=False, indent=2), encoding="utf-8")
	return path


def _summary(body: dict[str, Any]) -> str:
	st = body.get("status") if isinstance(body.get("status"), dict) else {}
	targets = st.get("targets") if isinstance(st.get("targets"), dict) else {}
	bits = [
		f"host={body.get('host')}",
		f"ver={body.get('version')}",
		f"state={st.get('state')}",
		f"node={st.get('node')}",
		f"yt={targets.get('youtube')}",
		f"gpt={targets.get('gpt')}",
		f"cur={targets.get('cursor')}",
		f"zapret={body.get('zapret_winws')}",
		f"note={body.get('note') or '—'}",
	]
	lines = [" | ".join(str(x) for x in bits)]
	pre = body.get("preflight")
	if isinstance(pre, list):
		bad = [f"[{i.get('level')}] {i.get('msg')}" for i in pre if isinstance(i, dict) and i.get("level") != "ok"]
		lines.append("preflight: " + ("; ".join(bad) if bad else "ок"))
	net = body.get("net") if isinstance(body.get("net"), dict) else {}
	if net:
		dns = "; ".join(
			f"{d.get('if')}={','.join(_as_strs(d.get('dns')))}" for d in net.get("dns_servers") or [] if isinstance(d, dict)
		)
		routes = "; ".join(
			f"{r.get('if')}→{r.get('hop')}/{r.get('metric')}" for r in net.get("default_routes") or [] if isinstance(r, dict)
		)
		resolve = "; ".join(f"{k}={v}" for k, v in (net.get("resolve") or {}).items())
		proxy = net.get("user_proxy") or {}
		lines.append(f"gw={net.get('physical_gateway')} git={net.get('git')}")
		lines.append("dns: " + (dns or "—"))
		lines.append("routes 0/0: " + (routes or "—"))
		lines.append(
			f"proxy: enable={proxy.get('ProxyEnable')} server={proxy.get('ProxyServer')} dead={net.get('user_proxy_dead')}"
		)
		lines.append("resolve: " + (resolve or "—"))
	return "\n".join(lines)


def _as_strs(value: Any) -> list[str]:
	if isinstance(value, list):
		return [str(x) for x in value]
	return [str(value)] if value else []


def _opener() -> urllib.request.OpenerDirector:
	# Иначе при залипшем ProxyEnable на 127.0.0.1:dead получаем WinError 10061
	# и думаем, что «ntfy недоступен».
	return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _post(url: str, data: bytes, headers: dict[str, str], timeout: float) -> str:
	req = urllib.request.Request(url, data=data, headers=headers, method="POST")
	with _opener().open(req, timeout=timeout) as resp:
		return resp.read().decode("utf-8", "replace")


def _send_discord(webhook: str, body: dict[str, Any], timeout: float) -> None:
	text = _summary(body)
	# полный JSON файлом — Discord принимает multipart, но проще truncated content + json в code block
	blob = json.dumps(body, ensure_ascii=False, indent=2)
	if len(blob) > 1800:
		blob = blob[:1800] + "\n… truncated"
	payload = {
		"content": f"**LinkVPN report**\n{text}",
		"embeds": [
			{
				"title": f"{body.get('host')} · {body.get('version')}",
				"description": f"```json\n{blob}\n```",
			}
		],
	}
	_post(
		webhook,
		json.dumps(payload, ensure_ascii=False).encode("utf-8"),
		{"Content-Type": "application/json", "User-Agent": "LinkVPN-Report"},
		timeout,
	)


def _send_ntfy(body: dict[str, Any], timeout: float) -> None:
	title = f"LinkVPN {body.get('host')} {body.get('version')}"
	# сообщение — краткое; полный JSON второй POST attachment-style через raw body limit
	# Сводка первой: хвост JSON может обрезаться, ключевые поля — нет.
	msg = _summary(body) + "\n\n" + json.dumps(body, ensure_ascii=False)
	if len(msg) > 3800:
		msg = msg[:3800] + "\n… truncated (полный JSON — vpn_reports/outbox)"
	_post(
		NTFY_URL,
		msg.encode("utf-8"),
		{
			"Title": title[:200],
			"Priority": "default",
			"Tags": "warning,linkvpn",
			"User-Agent": "LinkVPN-Report",
		},
		timeout,
	)


def send(note: str = "", timeout: float = 15.0) -> str:
	# Туннель часто оставляет мёртвый user-proxy — мешает и отчёту, и «нету интернета».
	try:
		import vpn_proxy_watchdog as w

		w.clear_dead_link_proxy()
	except Exception:
		pass
	body = pack(note)
	local = save_local(body)
	hook = _webhook()
	try:
		if hook and "discord.com/api/webhooks" in hook:
			_send_discord(hook, body, timeout)
			return f"отчёт в Discord · {local.name}"
		if hook:
			_post(
				hook,
				json.dumps(body, ensure_ascii=False).encode("utf-8"),
				{"Content-Type": "application/json; charset=utf-8", "User-Agent": "LinkVPN-Report"},
				timeout,
			)
			return f"отчёт на webhook · {local.name}"
		_send_ntfy(body, timeout)
		return f"отчёт отправлен · {local.name}"
	except urllib.error.HTTPError as exc:
		return f"HTTP {exc.code}; локально {local.name}"
	except urllib.error.URLError as exc:
		reason = str(exc.reason)
		if "10061" in reason:
			return f"прокси/порт мёртв (10061); локально {local.name}"
		return f"сеть: {reason}; локально {local.name}"
	except OSError as exc:
		return f"сбой: {exc}; локально {local.name}"


AUTO_STAMP = VPN_DIR / "vpn_reports" / "last_auto.txt"
AUTO_GAP_S = 30 * 60


def auto(reason: str) -> None:
	"""Сам шлёт отчёт при сбое, не чаще раза в 30 мин. Ошибки глотает."""
	try:
		last = float(AUTO_STAMP.read_text(encoding="utf-8").strip())
	except (OSError, ValueError):
		last = 0.0
	if time.time() - last < AUTO_GAP_S:
		return
	try:
		msg = send("auto: " + reason)
	except Exception:
		return
	# Неотправленный (сеть лежит) не считается: следующий сбой попробует снова.
	if "локально" in msg:
		return
	try:
		AUTO_STAMP.parent.mkdir(parents=True, exist_ok=True)
		AUTO_STAMP.write_text(str(time.time()), encoding="utf-8")
	except OSError:
		pass


def auto_bg(reason: str) -> None:
	import threading

	threading.Thread(target=auto, args=(reason,), daemon=True).start()


if __name__ == "__main__":
	print(send("cli"))
