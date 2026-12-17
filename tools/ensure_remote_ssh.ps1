# One-shot + recurring: keep OpenSSH listening for Link remote admin.
# Run elevated once on the target PC. Creates task LinkRemoteSSH (every 5 min).
$ErrorActionPreference = "Continue"
$PubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINEhWxC08U5eT9d0dDKRLz7Zkf3y8nlxplrru27rhmEx tailscale-ai-from-macbook"
$Log = "$env:TEMP\ensure_remote_ssh.log"

function L([string]$m) {
	$line = "$(Get-Date -Format 'HH:mm:ss')  $m"
	Add-Content -Path $Log -Value $line -Encoding UTF8
	Write-Host $line
}

function Assert-Admin {
	$id = [Security.Principal.WindowsIdentity]::GetCurrent()
	$p = New-Object Security.Principal.WindowsPrincipal($id)
	if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
		L "need admin — relaunching"
		Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
		exit 0
	}
}

function Find-Sshd {
	foreach ($c in @(
		"$env:ProgramFiles\OpenSSH-Win64\sshd.exe",
		"$env:ProgramFiles\OpenSSH\sshd.exe",
		"$env:WINDIR\System32\OpenSSH\sshd.exe"
	)) {
		if (Test-Path $c) { return $c }
	}
	return $null
}

function Install-PortableOpenSSH {
	$ver = "v9.5.0.0p1-Beta"
	$url = "https://github.com/PowerShell/Win32-OpenSSH/releases/download/$ver/OpenSSH-Win64.zip"
	$zip = "$env:TEMP\OpenSSH-Win64.zip"
	$dest = "$env:ProgramFiles\OpenSSH-Win64"
	L "download portable OpenSSH"
	curl.exe -fsSL -o $zip $url
	if (-not (Test-Path $zip)) { throw "download failed" }
	$stage = "$env:TEMP\OpenSSH-extract"
	Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
	Expand-Archive $zip -DestinationPath $stage -Force
	$inner = Get-ChildItem $stage -Directory | Select-Object -First 1
	New-Item -ItemType Directory -Path $dest -Force | Out-Null
	if ($inner -and (Test-Path "$($inner.FullName)\sshd.exe")) {
		Copy-Item "$($inner.FullName)\*" $dest -Recurse -Force
	} else {
		Copy-Item "$stage\*" $dest -Recurse -Force
	}
	& powershell -NoProfile -ExecutionPolicy Bypass -File "$dest\install-sshd.ps1"
}

function Ensure-KeyAndUser {
	New-Item -ItemType Directory -Path "C:\ProgramData\ssh" -Force | Out-Null
	Set-Content -Path "C:\ProgramData\ssh\administrators_authorized_keys" -Value $PubKey -Encoding ascii
	icacls "C:\ProgramData\ssh\administrators_authorized_keys" /inheritance:r | Out-Null
	icacls "C:\ProgramData\ssh\administrators_authorized_keys" /grant "SYSTEM:(F)" | Out-Null
	icacls "C:\ProgramData\ssh\administrators_authorized_keys" /grant "Administrators:(F)" | Out-Null

	net user linkvpn 1>$null 2>$null
	if ($LASTEXITCODE -ne 0) {
		net user linkvpn "LvTemp#48291" /add /y | Out-Null
	}
	net localgroup Administrators linkvpn /add 1>$null 2>$null
	try { Set-LocalUser -Name linkvpn -PasswordNeverExpires $true } catch {}

	New-Item -ItemType Directory -Path "C:\Users\linkvpn\.ssh" -Force -ErrorAction SilentlyContinue | Out-Null
	Set-Content -Path "C:\Users\linkvpn\.ssh\authorized_keys" -Value $PubKey -Encoding ascii
	icacls "C:\Users\linkvpn\.ssh" /inheritance:r /grant "linkvpn:(OI)(CI)F" /grant "SYSTEM:(OI)(CI)F" /grant "Administrators:(OI)(CI)F" | Out-Null
	icacls "C:\Users\linkvpn\.ssh\authorized_keys" /inheritance:r /grant "linkvpn:F" /grant "SYSTEM:F" /grant "Administrators:F" | Out-Null

	$cfgCandidates = @(
		"$env:ProgramFiles\OpenSSH-Win64\sshd_config",
		"$env:ProgramData\ssh\sshd_config"
	)
	foreach ($cfg in $cfgCandidates) {
		if (-not (Test-Path $cfg)) { continue }
		$c = Get-Content -LiteralPath $cfg -Raw -ErrorAction SilentlyContinue
		if (-not $c) { continue }
		if ($c -notmatch "Match Group administrators") {
			$c = $c.TrimEnd() + "`r`nMatch Group administrators`r`n       AuthorizedKeysFile .ssh/authorized_keys __PROGRAMDATA__/ssh/administrators_authorized_keys`r`n"
		} else {
			$c = [regex]::Replace(
				$c,
				"(?ms)^Match Group administrators.*?(?=^Match|\z)",
				"Match Group administrators`r`n       AuthorizedKeysFile .ssh/authorized_keys __PROGRAMDATA__/ssh/administrators_authorized_keys`r`n"
			)
		}
		Set-Content -LiteralPath $cfg -Value $c -Encoding ascii
		L "sshd_config patched: $cfg"
	}
}

function Ensure-Service {
	$sshd = Find-Sshd
	if (-not $sshd) {
		Install-PortableOpenSSH
		$sshd = Find-Sshd
	}
	if (-not $sshd) { throw "sshd.exe still missing" }
	L "sshd=$sshd"
	Set-Service -Name sshd -StartupType Automatic -ErrorAction SilentlyContinue
	Start-Service sshd -ErrorAction SilentlyContinue
	if (-not (Get-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue)) {
		New-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -DisplayName "OpenSSH Server (sshd)" `
			-Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
	} else {
		Enable-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue
	}
}

function Ensure-WatchTask {
	# Tiny watcher: if nothing listens on 22, start sshd. Survives reboot.
	$watcher = @"
`$ErrorActionPreference='SilentlyContinue'
`$listen = Get-NetTCPConnection -LocalPort 22 -State Listen
if (-not `$listen) {
  Start-Service sshd
  Start-Sleep 2
}
"@
	$watchPath = "$env:ProgramData\LinkRemoteSSH\watch.ps1"
	New-Item -ItemType Directory -Path (Split-Path $watchPath) -Force | Out-Null
	Set-Content -Path $watchPath -Value $watcher -Encoding UTF8

	$action = New-ScheduledTaskAction -Execute "powershell.exe" `
		-Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$watchPath`""
	$trigger1 = New-ScheduledTaskTrigger -AtStartup
	$trigger2 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration ([TimeSpan]::MaxValue)
	$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
	$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
		-ExecutionTimeLimit (New-TimeSpan -Minutes 2)
	Register-ScheduledTask -TaskName "LinkRemoteSSH" -Action $action -Trigger @($trigger1, $trigger2) `
		-Principal $principal -Settings $settings -Force | Out-Null
	Start-ScheduledTask -TaskName "LinkRemoteSSH" -ErrorAction SilentlyContinue
	L "task LinkRemoteSSH registered (startup + every 5 min)"
}

Assert-Admin
L "=== ensure start ==="
Ensure-KeyAndUser
Ensure-Service
Ensure-WatchTask
$listen = Get-NetTCPConnection -LocalPort 22 -State Listen -ErrorAction SilentlyContinue
L ("listen22=" + [bool]$listen)
L ("whoami=" + (whoami))
L ("hostname=" + $env:COMPUTERNAME)
L "=== DONE: SSH should stay up across reboots ==="
L "login: linkvpn@$($env:COMPUTERNAME) (or Tailscale IP)"
