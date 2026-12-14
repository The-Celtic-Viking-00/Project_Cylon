# Phase 13.4: run on DC01 (as SYSTEM via SSM). Pre-creates each new Windows host's computer account in its OU with an
# offline domain join (djoin /provision) and keeps the blob only in SSM Parameter Store as a SecureString at
# /cylon-lab/tmp/odj-<HOST>. The host reads it at first boot, joins, and deletes the parameter. Nothing is printed.
$ErrorActionPreference = 'Stop'
$hosts = @{ 'FS01' = 'OU=Servers'; 'SQL01' = 'OU=Servers'; 'WS02' = 'OU=Workstations' }
foreach ($h in $hosts.Keys) {
  $ou = "$($hosts[$h]),OU=Fabrikam,DC=lab,DC=local"
  $f = "C:\Windows\Temp\odj-$h.txt"
  if (Test-Path $f) { Remove-Item $f -Force }
  $out = & djoin.exe /provision /domain lab.local /machine $h /machineou $ou /savefile $f /reuse 2>&1
  if ($LASTEXITCODE -ne 0) { "djoin $h failed: $($out -join ' ')"; continue }
  $blob = [IO.File]::ReadAllText($f).Trim([char]0, ' ', "`r", "`n")
  Remove-Item $f -Force
  $tier = if ($blob.Length -gt 4000) { 'Advanced' } else { 'Standard' }
  Write-SSMParameter -Name "/cylon-lab/tmp/odj-$h" -Value $blob -Type SecureString -Tier $tier -Overwrite $true -Region us-east-2 | Out-Null
  "$h provisioned in $ou (blob $($blob.Length) chars, $tier)"
}
