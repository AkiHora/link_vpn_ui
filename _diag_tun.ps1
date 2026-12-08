$ErrorActionPreference = "Continue"
$d = "C:\Users\natas\link_vpn_ui"
$x = Join-Path $d "xray\xray.exe"
$env:XRAY_LOCATION_ASSET = Join-Path $d "xray"
$out = Join-Path $d "xray_diag.txt"
$py = "C:\Users\natas\AppData\Local\Microsoft\WindowsApps\PythonSoftwareFoundation.Python.3.10_qbz5n2kfra8p0\python.exe"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
	[Security.Principal.WindowsBuiltInRole]::Administrator
)
"admin=$admin" | Set-Content $out -Encoding UTF8

function Clear-Tun {
	Get-NetAdapter -Name "link-tun*", "dead-tun-*" -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object {
		try {
			$n = "dead-tun-" + (Get-Random -Maximum 99999)
			Rename-NetAdapter -Name $_.Name -NewName $n -ErrorAction SilentlyContinue
			Disable-NetAdapter -Name $n -Confirm:$false -ErrorAction SilentlyContinue
		} catch {}
	}
}

Clear-Tun
& $py "$d\_diag_build_cfg.py" 2>&1 | Add-Content $out

function Test-Cfg($label, $path) {
	Clear-Tun
	Start-Sleep -Milliseconds 400
	$stderr = Join-Path $d "xray_stderr_$label.txt"
	$stdout = Join-Path $d "xray_stdout_$label.txt"
	Remove-Item $stderr, $stdout -Force -ErrorAction SilentlyContinue
	$p = Start-Process -FilePath $x -ArgumentList @("run", "-c", $path) `
		-RedirectStandardError $stderr -RedirectStandardOutput $stdout `
		-PassThru -WindowStyle Hidden
	Start-Sleep -Seconds 3
	$alive = -not $p.HasExited
	"cfg=$label alive=$alive exit=$($p.ExitCode)" | Add-Content $out
	if ($alive) {
		Stop-Process -Id $p.Id -Force
	} else {
		Get-Content $stdout -ErrorAction SilentlyContinue | Select-Object -Last 10 | ForEach-Object { "  $_" | Add-Content $out }
		Get-Content $stderr -ErrorAction SilentlyContinue | Select-Object -Last 10 | ForEach-Object { "  ERR $_" | Add-Content $out }
	}
	Start-Sleep -Seconds 1
}

Test-Cfg "full" (Join-Path $d "xray_diag_full.json")
Test-Cfg "noface" (Join-Path $d "xray_diag_noface.json")
