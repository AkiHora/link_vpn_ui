# link_vpn_ui

LinkVPN — интерфейс-проводник к подписке VPN.

## Windows

```powershell
python -m pip install nicegui pillow pywebview
pythonw vpn_panel.py
```

Или ярлык / `LinkVPN.exe` после первого запуска через `pythonw`.

## macOS (удалённый тест)

Отдельные файлы в [`mac/`](mac/README.md):

```bash
chmod +x mac/run.sh mac/fetch_xray.sh
./mac/run.sh
```

На Mac сейчас: окно, подписки, версии и SOCKS-проба узла.
Системный туннель как на Windows ещё не сделан.

## Секреты

Ссылки подписки — в `vpn_secrets.local.txt` (не в git) или в настройках окна.
Пример: `vpn_secrets.local.txt.example`.

## Репозиторий

https://github.com/AkiHora/link_vpn_ui
