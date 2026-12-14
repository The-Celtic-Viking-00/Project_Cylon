# Block 13.5 item 6 on FS01: share "Scripts", readable by Everyone, with map-drives.ps1 that
# holds svc_backup's credentials. The password comes from SSM at run time, never from this file.
$ErrorActionPreference = 'Stop'; Import-Module AWSPowerShell
$pw = (Get-SSMParameter -Name /cylon-lab/weak/svc_backup -WithDecryption $true -Region us-east-2).Value
$dir = 'C:\Shares\Scripts'; New-Item -ItemType Directory -Force $dir | Out-Null
$body = @"
# Map department drives for the backup job (IT, 2024)
net use S: \\FS01\Public /user:LAB\svc_backup $pw /persistent:no
net use B: \\FS01\IT /user:LAB\svc_backup $pw /persistent:no
"@
Set-Content -Path "$dir\map-drives.ps1" -Value $body -Encoding ASCII; $body = $null; $pw = $null
icacls $dir /grant 'Everyone:(OI)(CI)RX' | Out-Null
if (-not (Get-SmbShare -Name Scripts -ErrorAction SilentlyContinue)) { New-SmbShare -Name Scripts -Path $dir -ReadAccess Everyone -Description 'Logon scripts' | Out-Null; "share created" } else { Grant-SmbShareAccess -Name Scripts -AccountName Everyone -AccessRight Read -Force | Out-Null; "share exists" }
Get-SmbShareAccess Scripts | ForEach-Object { "  $($_.AccountName) $($_.AccessRight)" }
"done"
