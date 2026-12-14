# Cylon Event Forwarder: sends new Windows events to Cylon (CYLON01-SIEM, 10.0.2.60:5515) as one
# event XML per line, and new pfirewall.log lines (Phase 12) on the same connection. Runs every
# minute as SYSTEM. Bookmarks advance only after a successful send.
# Installed to C:\ProgramData\Cylon\forward.ps1 by install-forwarder.ps1.
$ErrorActionPreference = 'Stop'
$Server = '10.0.2.60'; $Port = 5515
$Dir = 'C:\ProgramData\Cylon'; $State = Join-Path $Dir 'bookmarks.json'
$Logs = @('Security','System','Application','Windows PowerShell','Microsoft-Windows-PowerShell/Operational',
  'Microsoft-Windows-Sysmon/Operational','Directory Service','DNS Server','Microsoft-Windows-Windows Defender/Operational',
  'Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
  # Phase 12 (Block 12.6): firewall, name lookups, NTLM, SMB, remote management, WMI and BITS.
  'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall',
  'Microsoft-Windows-DNS-Client/Operational','Microsoft-Windows-NTLM/Operational',
  'Microsoft-Windows-SmbClient/Security','Microsoft-Windows-SMBServer/Security',
  'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational','Microsoft-Windows-WinRM/Operational',
  'Microsoft-Windows-Bits-Client/Operational','Microsoft-Windows-WMI-Activity/Operational',
  'Microsoft-Windows-DNSServer/Audit')
# Extra filters: the DNS client logs every step of every lookup; only "started" and "finished" go.
# Security 5158 (a program bound a local port, Filtering Platform Connection) is left out (13.3, 2026-12-14): the
# domain audit GPO turns that subcategory on everywhere, and DC01 alone wrote 17,537 of them in 10 minutes. 5156/5157
# (connections allowed/blocked) and 5154 (listening) still go.
# Windows PowerShell 800 (pipeline execution details) is left out (noise tuning, Don's card 2026-12-14): it repeats
# what PowerShell/Operational 4103 already records for the same pipeline (28,799 rows a day). 400/403/600 still go.
$Only = @{
  'Microsoft-Windows-DNS-Client/Operational' = 'EventID=3006 or EventID=3008'
  'Security' = 'EventID!=5158'
  'Windows PowerShell' = 'EventID!=800'
}
# PowerShell/Operational 4103 (module logging, on by GPO) records every cmdlet this script runs: 58 a minute on DC01,
# about 83,000 a day of the forwarder watching itself (13.12, 2026-12-14). Those are skipped by the exact
# `Script Name` line of their ContextInfo. Any other script, and anything typed by hand, still goes.
$SelfScript = '(?m)^\s*Script Name = ' + [regex]::Escape($PSCommandPath) + '\s*$'
$FwLog = Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'
$FwKey = 'pfirewall.log'  # its bookmark: the byte offset already sent
$FwIdKey = 'pfirewall.log id'  # and which file that offset is in (P12-fix): its NTFS file ID, as text
$bm = @{}
if (Test-Path $State) {
  (Get-Content $State -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object {
    if ($_.Value -is [string]) { $bm[$_.Name] = $_.Value } else { $bm[$_.Name] = [long]$_.Value }
  }
}
$lines = New-Object System.Collections.Generic.List[string]
$next = @{} + $bm
foreach ($log in $Logs) {
  try { $info = Get-WinEvent -ListLog $log -ErrorAction Stop } catch { continue }
  if (-not $info.IsEnabled) { continue }
  if ($bm.ContainsKey($log)) { $when = "EventRecordID>$($bm[$log])" }
  else { $when = 'TimeCreated[timediff(@SystemTime) <= 86400000]' }
  if ($Only.ContainsKey($log)) { $xp = "*[System[$when and ($($Only[$log]))]]" } else { $xp = "*[System[$when]]" }
  try { $ev = @(Get-WinEvent -LogName $log -FilterXPath $xp -Oldest -MaxEvents 5000 -ErrorAction Stop) } catch { continue }
  foreach ($e in $ev) {
    $next[$log] = [long]$e.RecordId
    if ($e.Id -eq 4103 -and $log -eq 'Microsoft-Windows-PowerShell/Operational' -and
        $e.Properties.Count -gt 0 -and "$($e.Properties[0].Value)" -match $SelfScript) { continue }
    $lines.Add(($e.ToXml() -replace "`r`n|`n|`r", '&#10;'))
  }
}
# pfirewall.log (W3C text): the new lines since the bookmark, after our own `#Computer:` line and the
# file's newest `#Fields:` line, so Cylon's W3C reader knows the machine and the columns. The relay
# sends every line that is not event XML to staging/WINDOWS_FIREWALL (and writes the real sender's
# address before each one). When the log is full, Windows renames it pfirewall.log.old and starts a
# new one. P12-fix: the bookmark keeps the file's NTFS ID beside the offset; a rename keeps the ID
# and a new file gets a new one, so a new ID means "rotated": the rows written to the old file since
# the last run are sent from pfirewall.log.old first, then the new file from its start. (Creation
# time can't tell: NTFS "file tunneling" gives a file made under the same name within 15 seconds
# the old one's creation time.) With no ID (fsutil failed), a file shorter than the offset starts over.
function Get-FileId([string]$Path) {
  if (-not (Test-Path $Path)) { return $null }
  $out = (& fsutil file queryfileid $Path 2>$null) -join ' '
  if ($LASTEXITCODE -eq 0 -and $out -match '0x[0-9a-fA-F]+') { return $Matches[0].ToLowerInvariant() }
  return $null
}
# The whole lines of a W3C file from byte $From: its newest header `#Fields:` line, the new lines,
# where reading started and where the last whole line ends.
function Read-W3c([string]$Path, [long]$From) {
  $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')  # Windows keeps it open for writing
  try {
    if ($fs.Length -lt $From) { $From = 0L }
    $reader = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::ASCII)
    $fields = $null
    # The header at the top of the file names the columns of every row after it.
    while ($null -ne ($l = $reader.ReadLine())) {
      if ($l -notlike '#*') { break }
      if ($l.StartsWith('#Fields:')) { $fields = $l }
    }
    $fs.Position = $From; $reader.DiscardBufferedData()
    $new = New-Object System.Collections.Generic.List[string]; $end = $From
    $rest = $reader.ReadToEnd()
    $cut = $rest.LastIndexOf("`n")  # only whole lines: a line still being written waits a minute
    if ($cut -ge 0) {
      # TrimEnd: Windows ends lines with CR LF, and the cut stops at the last LF, so the last line
      # would keep its CR (rsyslog shows it as `#015`, and Cylon refused that row).
      foreach ($l in ($rest.Substring(0, $cut).TrimEnd("`r") -split "`r?`n")) { if ($l.Length -gt 0) { $new.Add($l) } }
      $end = $From + [System.Text.Encoding]::ASCII.GetByteCount($rest.Substring(0, $cut + 1))
    }
    return @{ Fields = $fields; New = $new; Start = $From; End = $end }
  } finally { $fs.Close() }
}
if (Test-Path $FwLog) {
  $from = 0L; if ($bm.ContainsKey($FwKey)) { $from = [long]$bm[$FwKey] }
  $was = $null; if ($bm.ContainsKey($FwIdKey)) { $was = [string]$bm[$FwIdKey] }
  $id = Get-FileId $FwLog
  $parts = New-Object System.Collections.Generic.List[object]
  if ($null -ne $id -and $null -ne $was -and $id -ne $was) {
    if ((Get-FileId "$FwLog.old") -eq $was) { $parts.Add((Read-W3c "$FwLog.old" $from)) }
    $from = 0L
  }
  $cur = Read-W3c $FwLog $from
  $parts.Add($cur)
  foreach ($p in $parts) {
    # No #Fields line yet (a file Windows has only just created): nothing is sent from it.
    if ($null -ne $p.Fields -and $p.New.Count -gt 0) {
      $lines.Add("#Computer: $env:COMPUTERNAME"); $lines.Add($p.Fields)
      foreach ($l in $p.New) { $lines.Add($l) }  # a #Fields line among them: the newest counts
    }
  }
  if ($null -ne $cur.Fields) { $next[$FwKey] = $cur.End } else { $next[$FwKey] = $cur.Start }
  if ($null -ne $id) { $next[$FwIdKey] = $id }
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
