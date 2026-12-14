# Cylon: network visibility on a lab Windows host (DC01, WS01). Audit-only: nothing is blocked.
$ErrorActionPreference = 'Continue'
$ts = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'); $D = 'C:\ProgramData\Cylon'
auditpol /backup /file:"$D\auditpol-bak-$ts.csv" | Out-Null
# Windows Filtering Platform: 5156 allowed / 5157 blocked connections, 5152 dropped packets; firewall rule changes
auditpol /set /subcategory:"Filtering Platform Connection" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable | Out-Null
auditpol /set /subcategory:"MPSSVC Rule-Level Policy Change" /success:enable /failure:enable | Out-Null
wevtutil sl Security /ms:1073741824
# Firewall's own drop log (local file, for forensics)
Set-NetFirewallProfile -All -LogBlocked True -LogMaxSizeKilobytes 32767
# Network operational channels
foreach ($c in 'Microsoft-Windows-DNS-Client/Operational','Microsoft-Windows-SMBClient/Security','Microsoft-Windows-SMBServer/Security',
  'Microsoft-Windows-WinRM/Operational','Microsoft-Windows-NTLM/Operational','Microsoft-Windows-Bits-Client/Operational',
  'Microsoft-Windows-WMI-Activity/Operational','Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
  'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall','Microsoft-Windows-DNSServer/Audit') {
  if (Get-WinEvent -ListLog $c -ErrorAction SilentlyContinue) { wevtutil sl "$c" /e:true 2>$null }
}
# NTLM auditing (audit only, no restriction)
$m = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
reg export 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' "$D\msv1_0-bak-$ts.reg" /y | Out-Null
Set-ItemProperty $m -Name AuditReceivingNTLMTraffic -Value 2 -Type DWord
Set-ItemProperty $m -Name RestrictSendingNTLMTraffic -Value 1 -Type DWord
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) {
  Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -Name AuditNTLMInDomain -Value 7 -Type DWord
}
# forward.ps1: read the new channels, and more events per minute
$f = "$D\forward.ps1"; Copy-Item $f "$f.bak-$ts"
$s = Get-Content $f -Raw
if ($s -notmatch 'DNS-Client/Operational') {
  $add = "'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',`r`n  'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall','Microsoft-Windows-DNS-Client/Operational','Microsoft-Windows-DNSServer/Audit',`r`n  'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational','Microsoft-Windows-SMBClient/Security','Microsoft-Windows-SMBServer/Security',`r`n  'Microsoft-Windows-WinRM/Operational','Microsoft-Windows-NTLM/Operational','Microsoft-Windows-Bits-Client/Operational','Microsoft-Windows-WMI-Activity/Operational')"
  $s = $s.Replace("'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational')", $add)
  $s = $s.Replace('-MaxEvents 5000', '-MaxEvents 20000')
  [IO.File]::WriteAllText($f, $s, (New-Object Text.UTF8Encoding($false)))
}
"host=$env:COMPUTERNAME"
auditpol /get /subcategory:"Filtering Platform Connection","Filtering Platform Packet Drop","MPSSVC Rule-Level Policy Change" | Select-String 'Filtering|MPSSVC'
"forward channels: " + ([regex]::Matches((Get-Content $f -Raw), "'Microsoft-Windows-[^']+'|'(Security|System|Application|DNS Server|Directory Service|Windows PowerShell)'").Count)
"parse: " + $(try { [ScriptBlock]::Create((Get-Content $f -Raw)) | Out-Null; 'ok' } catch { $_.Exception.Message })
Start-Sleep 5
"5156 last min: " + @(Get-WinEvent -FilterHashtable @{LogName='Security';Id=5156;StartTime=(Get-Date).AddMinutes(-1)} -ErrorAction SilentlyContinue).Count
