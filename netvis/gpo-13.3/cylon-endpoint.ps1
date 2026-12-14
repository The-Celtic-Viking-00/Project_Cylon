# Cylon lab, Phase 13.3 (2026-12-14): computer startup script of the GPO "Fabrikam - Endpoint Logging".
# Lives in \\lab.local\NETLOGON\Cylon\ beside Sysmon64.exe, sysmonconfig.xml, forward.ps1 and install-forwarder.ps1
# (only Domain Admins can change that folder). Runs as SYSTEM at every boot of a server or workstation under
# OU=Fabrikam, so a new machine ships logs to Cylon from its first boot, and a changed config reaches every machine
# at its next boot.
#   - Sysmon: installed with the domain's config if missing; the config reloaded if the domain's copy changed.
#   - Cylon Event Forwarder: installed if missing (install-forwarder.ps1); forward.ps1 replaced if the domain's copy
#     changed. The forwarder's bookmarks are kept, so nothing is sent twice.
# Every step is logged to C:\ProgramData\Cylon\endpoint.log (no secrets: none are handled here).
$ErrorActionPreference = 'Stop'
$src = "\\$((Get-CimInstance Win32_ComputerSystem).Domain)\NETLOGON\Cylon"
$dir = 'C:\ProgramData\Cylon'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$log = Join-Path $dir 'endpoint.log'
function Write-Log([string]$text) { "$((Get-Date).ToUniversalTime().ToString('s'))Z $text" | Add-Content -Path $log }
function Get-Sha([string]$path) { if (Test-Path $path) { (Get-FileHash $path -Algorithm SHA256).Hash } else { '' } }

try {
    # Sysmon
    $localConfig = Join-Path $dir 'sysmonconfig.xml'
    if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
        Copy-Item "$src\sysmonconfig.xml" $localConfig -Force
        # Sysmon prints its banner on stderr; cmd keeps that from stopping the script.
        $out = cmd /c "`"$src\Sysmon64.exe`" -accepteula -i `"$localConfig`" 2>&1"
        Write-Log "sysmon installed: $(($out | Select-String 'installed|started|error' | ForEach-Object Line) -join ' / ')"
    } elseif ((Get-Sha "$src\sysmonconfig.xml") -ne (Get-Sha $localConfig)) {
        Copy-Item "$src\sysmonconfig.xml" $localConfig -Force
        $out = cmd /c "C:\Windows\Sysmon64.exe -c `"$localConfig`" 2>&1"
        # `Sysmon64 -c` also prints "Error: Sysmon is not installed" on a running install (seen on WS01): only the
        # result line counts.
        $result = if ($out -match 'Configuration updated') { 'Configuration updated' } else { ($out | Select-String 'error' | ForEach-Object Line) -join ' / ' }
        Write-Log "sysmon config reloaded: $result"
    }

    # Cylon Event Forwarder
    if (-not (Get-ScheduledTask -TaskName 'Cylon Event Forwarder' -ErrorAction SilentlyContinue)) {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$src\install-forwarder.ps1" 2>&1
        Write-Log "forwarder installed: $($out -join ' / ')"
    } elseif ((Get-Sha "$src\forward.ps1") -ne (Get-Sha (Join-Path $dir 'forward.ps1'))) {
        Copy-Item "$src\forward.ps1" (Join-Path $dir 'forward.ps1') -Force
        Write-Log 'forward.ps1 updated'
    }
} catch {
    Write-Log "error: $($_.Exception.Message)"
}
