# Emergency brake (Windows): stop everything autodpi started and show where
# traffic routes afterwards. Run in an elevated PowerShell, in the extracted
# folder (scripts\ in the source tree):
#   powershell -ExecutionPolicy Bypass -File .\restore-network.ps1
# Safe to run any time; touches only our own service and processes.
# Saved as UTF-8 with BOM so Windows PowerShell 5.1 reads the Turkish text.
$ErrorActionPreference = 'Continue'
# CommonApplicationData is C:\ProgramData from the shell, not from an environment variable a user could have set.
$support = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'DPIShield'

# Texts come in pairs, T 'Türkçe' 'English', in the language autodpi uses
# (AUTODPI_LANG, the settings, the display language). The settings file is only
# read: before the first install any user can make the folder it is in, so
# nothing in there may be run from here.
$script:TR = (Get-UICulture).TwoLetterISOLanguageName -eq 'tr'
$lang = "$env:AUTODPI_LANG"
if ($lang -notmatch '^\s*(tr|en)(?![a-z])') {
    try { $lang = "$((Get-Content -Raw -Encoding UTF8 (Join-Path $support 'config.json') -ErrorAction Stop | ConvertFrom-Json).language)" } catch { $lang = '' }
}
if ($lang -match '^\s*(tr|en)(?![a-z])') { $script:TR = $Matches[1] -eq 'tr' }
function T([string]$trText, [string]$enText) { if ($script:TR) { $trText } else { $enText } }

# Without administrator rights every command below fails without a word, and
# the lines at the end would still say that it is done.
# Not by the SystemRoot variable: the user can write it, and this is elevated.
$whoami = Join-Path ([Environment]::SystemDirectory) 'whoami.exe'
if (-not [bool](& $whoami /groups | Select-String -SimpleMatch 'S-1-16-12288')) {
    Write-Host (T 'Acil fren yönetici PowerShell ister: Başlat''a sağ tık > Terminal (Yönetici), sonra yeniden çalıştırın. Hiçbir şey değiştirilmedi.' 'The emergency brake needs an administrator PowerShell: right-click Start > Terminal (Admin), then run it again. Nothing was changed.') -ForegroundColor Red
    exit 1
}

# Service recovery restarts the service 10 s after any exit that is not a clean
# stop, so force-killing it below would just bring the capture back. Turn the
# recovery actions off first (no actions, failure flag off); the service sets
# them again the next time it is started (service.RefreshJob).
# (cmd /c: Windows PowerShell 5.1 drops the empty actions= argument otherwise.)
function Stop-Recovery {
    cmd.exe /c 'sc.exe failure DPIShield reset= 0 actions= ""' | Out-Null
    sc.exe failureflag DPIShield 0 | Out-Null
}
function Stop-DPIShield {
    Stop-Recovery
    # -NoWait: without it Stop-Service waits for as long as the service stays in
    # "stop pending", which for a stuck one is for ever, and nothing below would
    # run. Ten seconds for an orderly stop, then the process is ended.
    Stop-Service -Name DPIShield -Force -NoWait -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 20; $i++) {
        $svc = Get-Service -Name DPIShield -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -eq 'Stopped') { break }
        Start-Sleep -Milliseconds 500
    }
    # Still alive (stuck in STOP_PENDING)? End the service process itself.
    $q = sc.exe queryex DPIShield | Select-String 'PID\s*:\s*(\d+)'
    if ($q) {
        $svcPid = [int]$q.Matches[0].Groups[1].Value
        if ($svcPid -gt 0) { Stop-Process -Id $svcPid -Force -ErrorAction SilentlyContinue }
    }
    # A foreground "autodpi daemon" (trial) and helpers from the install dir.
    Get-CimInstance Win32_Process -Filter "Name='autodpi.exe'" |
        Where-Object { $_.CommandLine -match '\sdaemon(\s|$)' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Get-Process | Where-Object { $_.Path -and $_.Path.StartsWith("$support\bin\", 'OrdinalIgnoreCase') } |
        Stop-Process -Force -ErrorAction SilentlyContinue
}
# A service that is down because it crashed (its last exit code says so; 1077:
# not started since the boot) comes back within ten seconds all the same: that
# start was queued when it crashed, and what is switched off now does not take
# it back. So it is waited for, and stopped once more; it has switched the
# recovery on again by the time it runs.
$was = Get-CimInstance Win32_Service -Filter "Name='DPIShield'" -ErrorAction SilentlyContinue
Stop-DPIShield
if ($was -and $was.State -eq 'Stopped' -and $was.ExitCode -notin 0, 1077) {
    for ($i = 0; $i -lt 24; $i++) {
        Start-Sleep -Milliseconds 500
        Stop-Recovery
        if ((Get-Service -Name DPIShield -ErrorAction SilentlyContinue).Status -eq 'Running') { Stop-DPIShield; break }
    }
}
Start-Sleep -Seconds 1
# The wintun adapter, its routes and its DNS go away with sing-box; drop
# anything the TUN answered from the DNS client cache.
Clear-DnsClientCache
# The WinDivert driver sing-box loaded for tlsspoof stays loaded until the next
# boot otherwise. Only ours (sing-box's cache path), and not while another
# sing-box based program runs: that one may be using it.
$wd = Get-CimInstance Win32_SystemDriver -Filter "Name='WinDivert'" -ErrorAction SilentlyContinue
if ($wd -and $wd.PathName -like '*\sing-box\windivert\*' -and -not (Get-Process sing-box -ErrorAction SilentlyContinue)) {
    sc.exe stop WinDivert | Out-Null
}

# DPIShield keeps Cloudflare WARP's service stopped while no site needs it
# (internal/warp). Given back, or the WARP app would find no service.
if (Select-String -Path "$support\config.json" -Pattern '"warp_proxy_port"' -SimpleMatch -Quiet -ErrorAction SilentlyContinue) {
    Set-Service -Name CloudflareWARP -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name CloudflareWARP -ErrorAction SilentlyContinue
}

# The tray app (and its window) may stay: it does not touch the network, it
# only shows that the service is not running.
Write-Host (T 'kalan süreçler (boş olmalı; tepsi simgesi sayılmaz):' 'remaining processes (should be empty; the tray icon does not count):')
Get-Process | Where-Object { $_.Path -and $_.Path.StartsWith($support, 'OrdinalIgnoreCase') -and $_.ProcessName -ne 'autodpi-tray' } |
    Format-Table Id, Path
Write-Host (T 'servis kurtarma şimdi kapalı; servis yeniden başlatılınca geri açılır (servis açılışta yine başlar).' 'service recovery is now off; it comes back when the service is started again (the service still starts at boot).')
Write-Host (T '1.1.1.1 şu arayüzden çıkıyor:' '1.1.1.1 leaves through:')
Find-NetRoute -RemoteIPAddress 1.1.1.1 -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty InterfaceAlias
