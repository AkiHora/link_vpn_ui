#!/usr/bin/env python3
"""Снимок чата Cursor при включённом Link и закрытом Happ.

Ничего не запускает и не убивает. Секреты подписки не читает.
Пишет vpn_cursor_diag.txt и vpn_cursor_diag.json рядом с собой.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
import winreg
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

VPN_DIR = Path(__file__).resolve().parent
REPORT_TXT = VPN_DIR / "vpn_cursor_diag.txt"
REPORT_JSON = VPN_DIR / "vpn_cursor_diag.json"
STATUS_FILE = VPN_DIR / "vpn_proxy_status.json"
LOG_ROOT = Path.home() / "AppData" / "Roaming" / "Cursor" / "logs"
CREATE_NO_WINDOW = 0x08000000
SOCKS_PORT = 18080
HTTP_PORT = 18081
SOCKS = f"127.0.0.1:{SOCKS_PORT}"
WAIT_LOG_S = 40

URLS = (
	"https://api2.cursor.sh/",
	"https://agentn.api5.cursor.sh/",
	"https://agentn.global.api5.cursor.sh/",
	"https://1.1.1.1/cdn-cgi/trace",
)
HTTP2_URLS = URLS[:3]


def _curl() -> str | None:
	return shutil.which("curl") or shutil.which("curl.exe")


def _run(cmd: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
	return subprocess.run(
		cmd,
		capture_output=True,
		text=True,
		timeout=timeout,
		encoding="utf-8",
		errors="replace",
		creationflags=CREATE_NO_WINDOW,
	)


def _clip(text: str, limit: int = 240) -> str:
	flat = " ".join(text.split())
	return flat[:limit]


def _registry() -> dict[str, str]:
	path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
	out: dict[str, str] = {}
	with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
		for name in ("ProxyEnable", "ProxyServer", "ProxyOverride"):
			try:
				value, _typ = winreg.QueryValueEx(key, name)
			except OSError:
				continue
			out[name] = str(value)
	return out


def _listeners() -> list[dict[str, str]]:
	try:
		proc = _run(["netstat", "-ano", "-p", "tcp"], 15)
	except (OSError, subprocess.TimeoutExpired) as exc:
		return [{"error": str(exc)}]
	rows: list[dict[str, str]] = []
	pids: set[str] = set()
	for line in (proc.stdout or "").splitlines():
		if "LISTENING" not in line:
			continue
		if f":{SOCKS_PORT}" not in line and f":{HTTP_PORT}" not in line:
			continue
		parts = line.split()
		if len(parts) < 5:
			continue
		pid = parts[-1]
		pids.add(pid)
		rows.append({"local": parts[1], "pid": pid, "path": ""})
	paths: dict[str, str] = {}
	if pids:
		ps = (
			"Get-CimInstance Win32_Process -Filter '"
			+ " or ".join(f"ProcessId={pid}" for pid in pids)
			+ "' | Select-Object ProcessId,ExecutablePath | ConvertTo-Json -Compress"
		)
		try:
			got = _run(["powershell", "-NoProfile", "-Command", ps], 20)
			data = json.loads(got.stdout or "null")
		except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
			data = None
		if isinstance(data, dict):
			data = [data]
		if isinstance(data, list):
			for item in data:
				if isinstance(item, dict):
					paths[str(item.get("ProcessId"))] = str(item.get("ExecutablePath") or "")
	for row in rows:
		row["path"] = paths.get(row["pid"], "")
	return rows


def _happ() -> list[str]:
	try:
		proc = _run(["tasklist", "/FO", "CSV", "/NH"], 20)
	except (OSError, subprocess.TimeoutExpired) as exc:
		return [str(exc)]
	names = []
	for line in (proc.stdout or "").splitlines():
		low = line.lower()
		if "happ.exe" in low or "happd.exe" in low or "xray.exe" in low:
			names.append(line.strip())
	return names


def _status() -> dict:
	try:
		data = json.loads(STATUS_FILE.read_text(encoding="utf-8"))
	except (OSError, json.JSONDecodeError):
		return {}
	if not isinstance(data, dict):
		return {}
	keep = ("state", "phase", "sub", "node", "system_proxy", "targets", "direct", "updated", "pid")
	return {key: data.get(key) for key in keep if key in data}


def _probe(url: str, via_socks: bool, http2: bool) -> dict:
	curl = _curl()
	started = time.monotonic()
	item: dict[str, object] = {
		"url": url,
		"via": "socks" if via_socks else "direct",
		"http": "2" if http2 else "1.1",
	}
	if not curl:
		item["error"] = "curl не найден"
		return item
	cmd = [
		curl,
		"-sS",
		"--ssl-no-revoke",
		"--max-redirs",
		"3",
		"--max-time",
		"8",
		"-o",
		"-",
		"-w",
		"\n__CURL__%{http_code} %{time_total} %{remote_ip}",
		"--http2" if http2 else "--http1.1",
		url,
	]
	if via_socks:
		cmd[1:1] = ["--socks5-hostname", SOCKS]
	try:
		proc = _run(cmd, 12)
	except (OSError, subprocess.TimeoutExpired) as exc:
		item["error"] = type(exc).__name__
		item["ms"] = int((time.monotonic() - started) * 1000)
		return item
	text = proc.stdout or ""
	mark = text.rfind("\n__CURL__")
	body = text if mark < 0 else text[:mark]
	meta = "" if mark < 0 else text[mark + len("\n__CURL__"):].strip()
	bits = meta.split()
	item["status"] = bits[0] if bits else ""
	item["seconds"] = bits[1] if len(bits) > 1 else ""
	item["remote_ip"] = bits[2] if len(bits) > 2 else ""
	item["body"] = _clip(body)
	err = _clip(proc.stderr or "", 180)
	if err:
		item["stderr"] = err
	item["ms"] = int((time.monotonic() - started) * 1000)
	return item


def _interesting(line: str) -> bool:
	low = line.lower()
	keys = (
		"403",
		"permission",
		"region",
		"econnreset",
		"http/2",
		"agentn",
		"api2.cursor",
		"transport_mode",
	)
	return any(key in low for key in keys)


def _log_files() -> list[Path]:
	if not LOG_ROOT.is_dir():
		return []
	found = []
	for path in LOG_ROOT.rglob("*.log"):
		name = path.name
		if name.startswith("Cursor Agent Host") or name.startswith("main.log") or "Network" in name:
			found.append(path)
	found.sort(key=lambda item: item.stat().st_mtime, reverse=True)
	return found[:8]


def _log_sizes(paths: list[Path]) -> dict[str, int]:
	sizes = {}
	for path in paths:
		try:
			sizes[str(path)] = path.stat().st_size
		except OSError:
			sizes[str(path)] = -1
	return sizes


def _new_log_lines(before: dict[str, int]) -> list[str]:
	lines: list[str] = []
	for name, old in before.items():
		path = Path(name)
		try:
			data = path.read_bytes()
		except OSError:
			continue
		if old < 0 or old > len(data):
			chunk = data
		else:
			chunk = data[old:]
		text = chunk.decode("utf-8", errors="replace")
		for line in text.splitlines():
			if _interesting(line):
				lines.append(f"{path.name}: {_clip(line, 400)}")
	return lines[-80:]


def _trace_country(probes: list[dict]) -> str:
	for item in probes:
		if item.get("url") != "https://1.1.1.1/cdn-cgi/trace":
			continue
		if item.get("http") != "1.1":
			continue
		body = str(item.get("body") or "")
		loc = ""
		for part in body.split():
			if part.startswith("loc="):
				loc = part
			if part.startswith("ip="):
				loc = (loc + " " + part).strip()
		if loc:
			return f"{item.get('via')}: {loc}"
	return ""


def _conclude(listeners: list[dict], probes: list[dict], logs: list[str]) -> list[str]:
	lines = []
	foreign = [row for row in listeners if "Happ" in str(row.get("path", ""))]
	if foreign:
		who = foreign[0].get("path") or foreign[0].get("pid")
		lines.append(f"Порт {SOCKS_PORT}/{HTTP_PORT} слушает не Link, а {who}.")
	socks = [item for item in probes if item.get("via") == "socks" and item.get("http") == "1.1"]
	refused = any("refused" in str(item.get("stderr", "")).lower() or item.get("status") in ("000", "") for item in socks)
	if refused and not any(str(item.get("status", "")).startswith("2") or str(item.get("status", "")).startswith("3") for item in socks):
		lines.append(f"Через 127.0.0.1:{SOCKS_PORT} ответы не пришли. Link на этом порту не принял пробы.")
	countries = []
	for via in ("direct", "socks"):
		for item in probes:
			if item.get("via") == via and item.get("url") == "https://1.1.1.1/cdn-cgi/trace" and item.get("http") == "1.1":
				body = str(item.get("body") or "")
				loc = next((part for part in body.split() if part.startswith("loc=")), "")
				if loc:
					countries.append(f"{via} {loc}")
	if len(countries) == 2 and countries[0].split()[-1] == countries[1].split()[-1]:
		lines.append("Страна напрямую и через порт одна и та же. Порт не сменил выход.")
	elif countries:
		lines.append("Выход: " + ", ".join(countries))
	regionish = [
		item for item in probes
		if "region" in str(item.get("body", "")).lower() or item.get("status") == "403"
	]
	if regionish:
		bits = [f"{item.get('via')} {item.get('http')} {item.get('status')} {item.get('url')}" for item in regionish]
		lines.append("403 или слово region: " + "; ".join(bits))
	if logs:
		lines.append(f"В логе Cursor за ожидание {len(logs)} новых строк про 403/обрыв.")
	else:
		lines.append("Новых строк чата в логе нет. Либо сообщение не отправляли, либо чат в этот лог не пишет.")
	if not lines:
		lines.append("Явного отказа в пробах нет. Это ещё не значит, что чат прошёл: GET без токена — не запрос чата.")
	return lines


def main() -> int:
	print("Link должен быть включён уже после перезапуска Link.lnk. happd не закрывай.")
	print(f"Дальше {WAIT_LOG_S} с можно отправить одно сообщение в чат. Отчёт ляжет в {REPORT_TXT.name}")
	stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
	logs = _log_files()
	sizes = _log_sizes(logs)
	jobs = []
	for url in URLS:
		jobs.append((url, False, False))
		jobs.append((url, True, False))
	for url in HTTP2_URLS:
		jobs.append((url, False, True))
		jobs.append((url, True, True))
	print(f"пробы: {len(jobs)}")
	with ThreadPoolExecutor(max_workers=6) as pool:
		probes = list(pool.map(lambda job: _probe(*job), jobs))
	print("пробы сняты. если можешь, отправь одно сообщение в чат сейчас.")
	time.sleep(WAIT_LOG_S)
	fresh = _new_log_lines(sizes)
	report = {
		"at": stamp,
		"proxy": _registry(),
		"listeners": _listeners(),
		"tasklist": _happ(),
		"link": _status(),
		"probes": probes,
		"log_hits": fresh,
	}
	report["conclusion"] = _conclude(report["listeners"], probes, fresh)
	REPORT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
	rows = [f"снимок {stamp}", ""]
	rows.extend(report["conclusion"])
	rows.append("")
	rows.append("системный прокси: " + json.dumps(report["proxy"], ensure_ascii=False))
	rows.append("Link: " + json.dumps(report["link"], ensure_ascii=False))
	rows.append(f"слушают {SOCKS_PORT}/{HTTP_PORT}:")
	for row in report["listeners"]:
		rows.append("  " + json.dumps(row, ensure_ascii=False))
	if report["tasklist"]:
		rows.append("процессы:")
		rows.extend("  " + line for line in report["tasklist"])
	rows.append("")
	rows.append("пробы:")
	for item in probes:
		rows.append(
			f"  {item.get('via')} http{item.get('http')} {item.get('status') or '-'} "
			f"{item.get('ms')}мс {item.get('url')}"
		)
		if item.get("body"):
			rows.append("    " + str(item["body"]))
		if item.get("stderr"):
			rows.append("    " + str(item["stderr"]))
		country = _trace_country([item])
		if country:
			rows.append("    " + country)
	rows.append("")
	rows.append("новые строки лога:")
	rows.extend("  " + line for line in fresh) if fresh else rows.append("  нет")
	REPORT_TXT.write_text("\n".join(rows) + "\n", encoding="utf-8")
	print("\n".join(report["conclusion"]))
	print(REPORT_TXT)
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
