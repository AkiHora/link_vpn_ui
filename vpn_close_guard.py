#!/usr/bin/env python3
"""Предупреждение при закрытии окна LinkVPN, пока туннель включён.

NiceGUI не пробрасывает pywebview-событие closing в основной процесс.
Поэтому: флаг-файл + хук в subprocess окна, который перед закрытием
включает штатный confirm_close диалог pywebview.
"""

from __future__ import annotations

from pathlib import Path

_MESSAGE = (
	"VPN-туннель ещё включён.\n"
	"Закрытие окна остановит туннель.\n\n"
	"Закрыть окно и остановить VPN?"
)
_patched = False


def sync_close_confirm(flag_path: Path, tunnel_on: bool) -> None:
	"""Включить/выключить подтверждение закрытия по факту живого туннеля."""
	try:
		if tunnel_on:
			flag_path.parent.mkdir(parents=True, exist_ok=True)
			flag_path.write_text("1", encoding="utf-8")
		elif flag_path.is_file():
			flag_path.unlink()
	except OSError:
		pass


def install_close_guard(flag_path: Path, message: str = _MESSAGE) -> None:
	"""Патч NiceGUI native_mode: перед закрытием окна спросить, если флаг есть."""
	global _patched
	if _patched:
		return
	try:
		from nicegui.native import native_mode
	except Exception:
		return

	_patched = True
	flag = Path(flag_path)
	msg = message
	orig = native_mode._bind_pywebview_events

	def _bind(window, event_sender):  # type: ignore[no-untyped-def]
		orig(window, event_sender)

		def _on_closing() -> None:
			on = False
			try:
				on = flag.is_file()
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

	native_mode._bind_pywebview_events = _bind  # type: ignore[assignment]

	# Текст на случай, если confirm_close уже был True
	try:
		from nicegui import app

		loc = dict(app.native.start_args.get("localization") or {})
		loc["global.quitConfirmation"] = msg
		app.native.start_args["localization"] = loc
	except Exception:
		pass
