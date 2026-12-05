#!/usr/bin/env python3
"""Предупреждение при закрытии окна LinkVPN, пока туннель включён.

NiceGUI запускает pywebview в отдельном процессе (spawn на Windows).
Патч native_mode в родителе туда не попадает — поэтому подменяем
сам target Process (`native_mode._open_window`) на нашу функцию из
этого модуля (она пиклится по имени и выполняется уже в child),
а путь к флагу передаём через env.
"""

from __future__ import annotations

import os
from pathlib import Path

_MESSAGE = (
	"VPN-туннель ещё включён.\n"
	"Закрытие окна остановит туннель.\n\n"
	"Закрыть окно и остановить VPN?"
)
_installed = False


def sync_close_confirm(flag_path: Path, tunnel_on: bool) -> None:
	"""Флаг читает closing-хук в процессе окна."""
	try:
		if tunnel_on:
			flag_path.parent.mkdir(parents=True, exist_ok=True)
			flag_path.write_text("1", encoding="utf-8")
		elif flag_path.is_file():
			flag_path.unlink()
	except OSError:
		pass


def _open_window_guarded(  # noqa: PLR0913
	protocol: str,
	host: str,
	port: int,
	title: str,
	width: int,
	height: int,
	fullscreen: bool,
	frameless: bool,
	method_queue,
	response_queue,
	event_sender,
	favicon=None,
	window_args=None,
	settings=None,
	start_args=None,
	dropped_keys=None,
):
	"""Точка входа окна в child-процессе NiceGUI + closing-guard."""
	from nicegui.native import native_mode as nm
	from nicegui.native.native_mode import _open_window as real_open

	flag = Path(os.environ.get("LINKVPN_CONFIRM_CLOSE_FLAG", ""))
	msg = os.environ.get("LINKVPN_CONFIRM_CLOSE_MSG", _MESSAGE)
	orig_bind = nm._bind_pywebview_events

	def _bind(window, ev_sender) -> None:
		orig_bind(window, ev_sender)

		def _on_closing() -> None:
			on = False
			try:
				on = bool(str(flag)) and flag.is_file()
			except OSError:
				on = False
			try:
				window.confirm_close = on
			except Exception:
				pass
			if on:
				try:
					window.localization["global.quitConfirmation"] = msg
				except Exception:
					pass

		try:
			window.events.closing += _on_closing
		except Exception:
			pass

	nm._bind_pywebview_events = _bind  # type: ignore[assignment]
	return real_open(
		protocol,
		host,
		port,
		title,
		width,
		height,
		fullscreen,
		frameless,
		method_queue,
		response_queue,
		event_sender,
		favicon,
		window_args,
		settings,
		start_args,
		dropped_keys,
	)


def install_close_guard(flag_path: Path, message: str = _MESSAGE) -> None:
	"""Подменить native_mode._open_window до ui.run()."""
	global _installed
	if _installed:
		return
	_installed = True
	flag = Path(flag_path).resolve()
	os.environ["LINKVPN_CONFIRM_CLOSE_FLAG"] = str(flag)
	os.environ["LINKVPN_CONFIRM_CLOSE_MSG"] = message
	try:
		if flag.is_file():
			flag.unlink()
	except OSError:
		pass
	try:
		from nicegui import app
		from nicegui.native import native_mode

		loc = dict(app.native.start_args.get("localization") or {})
		loc["global.quitConfirmation"] = message
		app.native.start_args["localization"] = loc
		app.native.window_args["confirm_close"] = False
		native_mode._open_window = _open_window_guarded  # type: ignore[assignment]
	except Exception:
		pass
