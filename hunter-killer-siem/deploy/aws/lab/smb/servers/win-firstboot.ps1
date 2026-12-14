<powershell>
# Phase 13.4 first boot for a new Windows host (FS01, SQL01, WS02). HOSTNAME is replaced at launch.
# DNS → DC01 (as WS01), then offline domain join from the SSM blob, delete the blob, reboot.
$h = 'HOSTNAME'
$log = 'C:\ProgramData\Cylon\firstboot.log'; New-Item -ItemType Directory -Force C:\ProgramData\Cylon | Out-Null
Start-Transcript -Path $log -Append
Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses 10.0.2.10,10.0.0.2 }
if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { 'already joined'; Stop-Transcript; exit }
$blob = $null
for ($i = 0; $i -lt 30 -and -not $blob; $i++) {
  try { $blob = (Get-SSMParameter -Name "/cylon-lab/tmp/odj-$h" -WithDecryption $true -Region us-east-2).Value } catch { Start-Sleep 10 }
}
if (-not $blob) { 'no ODJ blob'; Stop-Transcript; exit 1 }
$f = "C:\Windows\Temp\odj.txt"
[IO.File]::WriteAllText($f, $blob, [Text.Encoding]::Unicode)
$blob = $null
& djoin.exe /requestODJ /loadfile $f /windowspath $env:windir /localos
$rc = $LASTEXITCODE
Remove-Item $f -Force
"djoin exit $rc"
if ($rc -eq 0) {
  Remove-SSMParameter -Name "/cylon-lab/tmp/odj-$h" -Force -Region us-east-2
  Stop-Transcript
  Restart-Computer -Force
}
Stop-Transcript
</powershell>
