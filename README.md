# vpn_check

Отдельно от прошивки МК: автотест подписки Blanc/Duck через Xray.

## Быстрый старт (работа / любая сеть)

```powershell
cd vpn_check
# URL в vpn_secrets.local.txt (скопировать из .example)

python vpn_sub_autotest.py --filter Extra --max-nodes 15
```

В Happ подключить ноду из топа в `vpn_autotest_*.json` (TUN, без MUX).

## Xray

Уже лежит в `xray/xray.exe` (Windows 64-bit). Переустановка: [Xray-core releases](https://github.com/XTLS/Xray-core/releases) → **Xray-windows-64.zip** → распаковать сюда.

## Скрипты

| Файл | Назначение |
|------|------------|
| `vpn_sub_autotest.py` | Прогон нод подписки через Xray |
| `vpn_network_diag.py` | IP/HTTP до и после VPN в Happ (интерактивно) |

URL подписки: `vpn_secrets.local.txt` или `.example`.
