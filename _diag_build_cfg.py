#!/usr/bin/env python3
import json
import sys
from pathlib import Path

ROOT = Path(r"C:\Users\natas\link_vpn_ui")
sys.path.insert(0, str(ROOT))
import vpn_proxy_watchdog as w  # noqa: E402

out = ROOT / "xray_diag.txt"
iface = w.physical_iface()
with out.open("a", encoding="utf-8") as fh:
	fh.write(f"iface={iface!r}\n")

ob = {
	"tag": "proxy",
	"protocol": "vless",
	"settings": {
		"vnext": [{
			"address": "1.1.1.1",
			"port": 443,
			"users": [{
				"id": "00000000-0000-0000-0000-000000000001",
				"encryption": "none",
				"flow": "",
			}],
		}],
	},
	"streamSettings": {"network": "tcp", "security": "none"},
}

cfg_full = w.build_runtime_config(ob, 18080, 18081, True, tun=True, tun_route=False)
(ROOT / "xray_diag_full.json").write_text(
	json.dumps(cfg_full, ensure_ascii=False), encoding="utf-8",
)

cfg_noface = w.build_runtime_config(ob, 18080, 18081, True, tun=True, tun_route=False)
direct = cfg_noface["outbounds"][1]
direct.pop("streamSettings", None)
(ROOT / "xray_diag_noface.json").write_text(
	json.dumps(cfg_noface, ensure_ascii=False), encoding="utf-8",
)
print("built")
