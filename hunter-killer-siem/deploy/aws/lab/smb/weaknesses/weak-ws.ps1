# Block 13.5 item 8 on WS01 and WS02: local admin "itsupport" with the same password on both.
# The password comes from SSM at run time. LAPS manages only the built-in admin and is left alone.
$ErrorActionPreference = 'Stop'; Import-Module AWSPowerShell
$sec = ConvertTo-SecureString (Get-SSMParameter -Name /cylon-lab/weak/itsupport -WithDecryption $true -Region us-east-2).Value -AsPlainText -Force
if (-not (Get-LocalUser -Name itsupport -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name itsupport -Password $sec -FullName 'IT Support' -Description 'IT support (local)' -PasswordNeverExpires | Out-Null; "created"
} else { Set-LocalUser -Name itsupport -Password $sec; Enable-LocalUser itsupport; "exists, password set" }
$sec = $null
if (-not (Get-LocalGroupMember Administrators | Where-Object Name -like '*\itsupport')) { Add-LocalGroupMember Administrators itsupport; "added to Administrators" } else { "already in Administrators" }
"done"
