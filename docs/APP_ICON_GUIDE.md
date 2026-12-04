# APP ICON GUIDE — LinkVPN (Windows + macOS)

Ключевые слова для поиска: иконка, IconLocation, AppUserModelID, PKEY_AppUserModel_ID, .lnk, WebView2, IE11 fallback, pywebview, pin taskbar, закрепить в Пуске, .icns, CFBundleIconFile, AppIcon.icns, sips, menubar, Dock, taskbar, Start Menu, Start screen, Jump List, system tray, window icon, WM_SETICON, SingleInstance, Leftover windows.

Источник правды в репозитории: исходники иконок — `assets/icons/Link.ico`, `assets/icons/exe_icon.png`, `assets/icons/link_preview.png`. Реализация: `vpn_win.py` (Windows), `mac/build_app.sh` + `mac/menubar_launch.py` (macOS). Не копировать иконку руками — всегда перегенерировать кодом.

---

## 1. Общий принцип (обе системы)

- Иконка никогда не берётся «как есть» из одного PNG. Для каждой поверхности ОС нужен свой размер и формат, а для закрепления — перетаскивания-пины — нужна **правильная привязка AppID**.
- Windows различает два слоя: **иконка файла `.lnk`** (Пуск, Desktop, Explorer) и **иконка окна** (панель задач, Alt-Tab, заголовок). Без AppID они рассинхронизируются: приложение покажет `pythonw.exe` в панели задач, а ярлык останется с дефолтной иконкой.
- macOS различает `Info.plist` (`CFBundleIconFile`) для Dock/Finder и отдельную 18x18 template-иконку для menu bar. Один `AppIcon.icns` в менюбаре будет выглядеть как пятно.

---

## 2. Windows: .ico, ярлыки, панель задач, Пуск

### 2.1. Формат .ico
- Многоразмерный ICO, размеры обязательны: `16, 20, 24, 32, 40, 48, 64, 96, 128, 256` (`256x256` обязателен для Start/Tiles и крупного вида).
- Генерация в `vpn_win.py::ensure_icon()` через Pillow, рисование на 256 и downscale — никогда не растягивать 64px до 256.
- Ни один размер не делать из PNG напрямую без ICO-контейнера — Explorer не подхватит PNG как `IconLocation` для пина.

### 2.2. AppUserModelID (самое важное для пина)
- Постоянный ID: `LinkVPN.App` (AUMID). Один ID на всё приложение, не менять.
- На старте процесса вызвать `SetCurrentProcessExplicitAppUserModelID` до создания окна (`vpn_win.py::ensure_aumid()`). Без этого Windows группирует все `pythonw.exe` вместе.
- Тому же ID должен соответствовать `PKEY_AppUserModel_ID` на `.lnk` (`vpn_win.py::_stamp_shortcut`) и на окне (`SHGetPropertyStoreForWindow` в `vpn_win.py::_apply_hwnd`).
- Если ID не записан на `.lnk`, ярлык не закрепится в Пуске как отдельная плитка и не будет виден в поиске Start.

### 2.3. Ярлыки .lnk (Пуск, Desktop, корень проекта)
- Создавать только через `ensure_shortcut()` (`vpn_win.py`): это PowerShell `WScript.Shell.CreateShortcut`, `TargetPath` = `pythonw.exe` (или готовый `LinkVPN.exe`, если появился), `Arguments` = `vpn_panel.py`, `WorkingDirectory` = папка проекта, `Description` = `LinkVPN`.
- **Критично:** `IconLocation = "<путь к Link.ico>,0"`. Без `,0` Windows покажет иконку `pythonw.exe`.
- Дважды писать те же `.lnk`: `<проект>/LinkVPN.lnk`, `Desktop/LinkVPN.lnk`, `Start Menu/Programs/LinkVPN.lnk`. Ярлык в `Start Menu/Programs` — предпосылка для закрепления в Пуске и поиска.
- Удалять устаревшие `Link.lnk` (старое имя), иначе будет две плитки.
- После записи сразу штамповать `PKEY_AppUserModel_ID` (`_stamp_shortcut`). COM `SHGetPropertyStoreFromParsingName` + `PROPVARIANT(VT_LPWSTR, APP_ID)`.

### 2.4. Иконка окна / панели задач / Alt-Tab
- `ui.run(favicon=icon)` ставит `favicon` только для браузера, **не** для нативного окна.
- Для pywebview/nativem ultimate icon окна: `SendMessageW(WM_SETICON, ICON_BIG/ICON_SMALL)` + `LoadImageW(IMAGE_ICON, LR_LOADFROMFILE)`. Реализация в `vpn_win.py::_apply_hwnd`, `watch_window_icon()` (цикл 8 сек, пока окно не появится — окно создаётся позже процесса).
- Размеры окна: `LoadImage` для `ICON_BIG` = ~32, `ICON_SMALL` = ~16, с DPI-корректировкой `_monitor_dpi()` + `_snap_icon()` (округление к `16/20/24/32/40/48/64/96/128/256`). Без DPI-корректировки на HiDPI таскбар даёт мыло.
- Не использовать `IconLocation` для `.lnk` как иконку окна — окна живут отдельно.

### 2.5. pywebview + WebView2 (почему окна «падают» в IE11)
- Принудительно задать `app.native.start_args["gui"] = "edgechromium"` в `vpn_panel.py` (Windows). Без этого pywebview может откатиться на **MSHTML (IE11)** при занятом кэше WebView2/GPU-процессе и показать `Your browser does not support ES modules`.
- Изолировать кэш: `app.native.start_args["storage_path"] = "%LOCALAPPDATA%/LinkVPN/WebView2"`. Без отдельной папки повторный запуск показывает чёрный экран 2с (перезапуск DWM/WebView2) и залипает.
- Single-instance мьютекс `Local\\Link.App.SingleInstance` (`claim_single_instance()`): при повторном запуске выходить, но выводить уже открытое окно вперёд (`_foreground()` / `AttachThreadInput`). Без этого будут два окна + кэш WebView2 конкфликт.
- Закрытие окна: `engine.stop()` в отдельном потоке + `os._exit(0)` через 0.6с. Если `engine.stop()` блокирующий — мьютекс держится 3-5с и повторный клик по ярлыку кажется «0 реакции».

### 2.6. Проверка после сборки
- Закрепить в Пуске: на ярлыке из `Start Menu/Programs` правый клик -> `Закрепить в начальном экране` или перетащить на панель задач.
- В панели задач должно быть одно сгруппированное окно с вашей иконкой, а не `pythonw.exe`.
- Поиск в Пуске `LinkVPN` находит ярлык из `Start Menu`, а не чем-то из `sys.path`.

---

## 3. macOS: AppIcon.icns, Dock, menu bar

### 3.1. Формат .icns
- Конвертация командой `sips -s format icns <png> --out AppIcon.icns` (см. `mac/build_app.sh`). `sips` создаёт multi-size `.icns` из одного PNG (нужна одна большая PNG с прозрачным фоном, >=1024px).
- Не копировать `AppIcon.icns` руками — генерировать в `build_app.sh` при каждой сборке. Артефакты `_icon.iconset`, `AppIcon.icns` в `mac/` нужно чистить после сборки, иначе Finder покажет старую иконку из кэша.
- В `Info.plist` обязательны `CFBundleIconFile=AppIcon` и `NSHighResolutionCapable=true`. Без `CFBundleIconFile` Dock/Finder покажет стандартный серый конверт.

### 3.2. Bundle / Finder / Launchpad
- Bundle:
  - `Contents/MacOS/LinkVPN` — исполняемый bash (единственный флаг `+x`, точка входа).
  - `Contents/Resources/AppIcon.icns` — иконка.
  - `Contents/Info.plist` — `CFBundleExecutable=LinkVPN`, `CFBundleIdentifier=local.linkvpn.mac`, `CFBundleName=LinkVPN`, `LSUIElement=true` (не показывать в Dock как обычное окно Finder, только menu bar).
- `*.app` — не должен быть в розетте/x86_64 на Apple Silicon: `arch -arm64` перед запуском (см. `mac/build_app.sh`, `mac/menubar_launch.py::_panel_cmd`).
- Finder-кэш: после пересборки вызвать `xattr -cr <app>` и `killall Dock`/`Touch`, если иконка не обновилась.
- `xattr -cr` в `build_app.sh` снимает `com.apple.quarantine`, без этого Gatekeeper перестанет запускать `.app` без подтверждения.

### 3.3. Menu bar (менюбар)
- `menubar_launch.py` рисует отдельную иконку 18x18 через `NSImage` из `assets/icons/exe_icon.png`, `setSize_(18,18)`, `setTitle_("VPN")`. Это **требование macOS**: menu bar-иконки должны быть 18pt template (одноцветные, полупрозрачные), не многоцветный 256px логотип.
- Состояние: `NSStatusBar.systemStatusBar().statusItemWithLength_(NSVariableStatusItemLength)`, тултип `LinkVPN: <статус>`.
- Сингл-инстанс: `mac/vpn_mac_menubar.pid` + `SIGUSR1` (повторный вызов `.app` / `open` открывает окно существующего окна через `applicationShouldHandleReopen`, а не второй процесс).

### 3.4. Проверка
- `open /Applications/LinkVPN.app` — окно + одна иконка `VPN` справа вверху.
- Двойной клик без `-n` после закрытия окна — тот же процесс открывет окно (`applicationShouldHandleReopen`), без дубля в menu bar.
- `~/Desktop/LinkVPN.app` — опциональная копия, основной — `/Applications/LinkVPN.app`.

---

## 4. Питфоллы, которые уже вылезли (не повторять)

1. **Не ставить `favicon=icon` как иконку окна/native.** Это только для web-браузера, для панели задач нужен `WM_SETICON`.
2. **Не менять AUMID/ID.** Если ID меняется между запусками, история пусков, пин и Jump List теряются.
3. **Не писать `.lnk` без `IconLocation=<ico>,0`.** Без `,0` Windows берёт иконку exe (`pythonw.exe`).
4. **Не держать кэш WebView2 и MSI/JSON в одной папке с `.lnk`.** WebView2-путь должен быть изолирован (`%LOCALAPPDATA%/LinkVPN/WebView2`), иначе гонка портов/кэша между экземплярами.
5. **Не давать `engine.stop()` блокировать закрытие окна.** Живой процесс окна pywebview переживёт убитый Python-процесс (`_close_leftover_windows`, `PostMessageW(WM_CLOSE)`).
6. **Не использовать PNG как `.icns` напрямую.** PNG < 1024px даст `AppIcon.icns` низкого качества на Retina.
7. **Не класть 256px логотип в menu bar macOS.** Нужна отдельная 18px template-иконка.
8. **Не держать дубли `.app` в `~/link_vpn_ui/LinkVPN.app`, `~/Applications/LinkVPN.app`, `~/Desktop/LinkVPN.app`** одновременно — Finder Spotlight покажет 3 одинаковых продукта и запустит не тот. Оставить один в `/Applications`, опциональная копия на Desktop.
