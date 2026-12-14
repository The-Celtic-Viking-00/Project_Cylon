# Cylon Event Forwarder: sends new Windows events to Cylon (CYLON01-SIEM, 10.0.2.60:5515) as one
# event XML per line. Runs every minute as SYSTEM. Bookmarks advance only after a successful send.
# Installed to C:\ProgramData\Cylon\forward.ps1 by install-forwarder.ps1.
$ErrorActionPreference = 'Stop'
$Server = '10.0.2.60'; $Port = 5515
$Dir = 'C:\ProgramData\Cylon'; $State = Join-Path $Dir 'bookmarks.json'
$Logs = @('Security','System','Application','Windows PowerShell','Microsoft-Windows-PowerShell/Operational',
  'Microsoft-Windows-Sysmon/Operational','Directory Service','DNS Server','Microsoft-Windows-Windows Defender/Operational',
  'Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-TerminalServices-LocalSessionManager/Operational')
$bm = @{}
if (Test-Path $State) { (Get-Content $State -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $bm[$_.Name] = [long]$_.Value } }
$lines = New-Object System.Collections.Generic.List[string]
$next = @{} + $bm
foreach ($log in $Logs) {
  try { $info = Get-WinEvent -ListLog $log -ErrorAction Stop } catch { continue }
  if (-not $info.IsEnabled) { continue }
  if ($bm.ContainsKey($log)) { $xp = "*[System[EventRecordID>$($bm[$log])]]" }
  else { $xp = '*[System[TimeCreated[timediff(@SystemTime) <= 86400000]]]' }
  try { $ev = @(Get-WinEvent -LogName $log -FilterXPath $xp -Oldest -MaxEvents 5000 -ErrorAction Stop) } catch { continue }
  foreach ($e in $ev) {
    $lines.Add(($e.ToXml() -replace "`r`n|`n|`r", '&#10;'))
    $next[$log] = [long]$e.RecordId
  }
}
if ($lines.Count -gt 0) {
  $client = New-Object System.Net.Sockets.TcpClient
  $client.Connect($Server, $Port)
  $w = New-Object System.IO.StreamWriter($client.GetStream(), (New-Object System.Text.UTF8Encoding($false)))
  $w.NewLine = "`n"
  foreach ($l in $lines) { $w.WriteLine($l) }
  $w.Flush(); $w.Close(); $client.Close()
}
$next | ConvertTo-Json | Set-Content -Path $State -Encoding UTF8
