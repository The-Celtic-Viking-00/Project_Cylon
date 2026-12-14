# Block 13.5 item 7 on SQL01: SMB signing off on the server side.
$ErrorActionPreference = 'Stop'
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
Set-ItemProperty $k RequireSecuritySignature 0 -Type DWord
Set-ItemProperty $k EnableSecuritySignature 0 -Type DWord
Set-SmbServerConfiguration -RequireSecuritySignature $false -EnableSecuritySignature $false -Force
Get-ItemProperty $k | Select-Object RequireSecuritySignature, EnableSecuritySignature | Format-List
"done"
