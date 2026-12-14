# win-helpdesk-reset.ps1  (Block 13.7 - benign baseline activity)
# Runs on DC01 as SYSTEM (scheduled-task principal). Picks one random OU=Users account, resets its
# password to a fresh 20-char random value AS the Helpdesk user (-Credential, so EventID 4724 is
# attributed to the helpdesk account), then stores the new value in SSM so the user simulation can
# keep logging on as that account. Mirrors the everyday "helpdesk resets a forgotten password".
# The helpdesk credential and the new password live only in memory and are never printed.
param(
    [Parameter(Mandatory=$true)][string]$User,   # the Helpdesk-group member to act as
    [string]$Domain    = 'LAB',
    [string]$Region    = 'us-east-2',
    [string]$SsmPrefix = '/cylon-lab/ad',
    [switch]$Force      # skip the business-hours gate (used only for the proof run)
)
$ErrorActionPreference = 'Stop'

if (-not $Force) {
    $now = Get-Date
    if ($now.DayOfWeek -eq 'Saturday' -or $now.DayOfWeek -eq 'Sunday') { exit 0 }
    if ($now.Hour -lt 8 -or $now.Hour -ge 18) { exit 0 }
}

Import-Module ActiveDirectory -ErrorAction Stop
Import-Module AWSPowerShell -ErrorAction SilentlyContinue
if (-not (Get-Command Get-SSMParameter -ErrorAction SilentlyContinue)) {
    Import-Module AWS.Tools.SimpleSystemsManagement -ErrorAction SilentlyContinue
}

# Build the helpdesk user's credential from SSM (instance role).
$hpw = (Get-SSMParameter -Name "$SsmPrefix/$User" -WithDecryption $true -Region $Region).Value
if ([string]::IsNullOrWhiteSpace($hpw)) { throw "no SSM secret for helpdesk user $User" }
$hcred = New-Object System.Management.Automation.PSCredential("$Domain\$User", (ConvertTo-SecureString $hpw -AsPlainText -Force))
$hpw = $null

$dn      = (Get-ADDomain).DistinguishedName
$usersOu = "OU=Users,OU=Fabrikam,$dn"
$cands = @(Get-ADUser -SearchBase $usersOu -Filter * |
    Where-Object { $_.SamAccountName -notlike 'adm-*' -and $_.SamAccountName -notlike 'svc_*' -and $_.Enabled })
if ($cands.Count -eq 0) { Write-Output 'no candidate users'; exit 0 }
$target = ($cands | Get-Random).SamAccountName

# Fresh cryptographic 20-char password.
Add-Type -AssemblyName System.Web
$plain  = [System.Web.Security.Membership]::GeneratePassword(20, 5)
$secure = ConvertTo-SecureString $plain -AsPlainText -Force

# Store first (a user whose new password was lost would be unusable), then reset in AD as helpdesk.
Write-SSMParameter -Name "$SsmPrefix/$target" -Value $plain -Type SecureString -Overwrite $true -Region $Region | Out-Null
$plain = $null
Set-ADAccountPassword -Identity $target -Reset -NewPassword $secure -Credential $hcred -Confirm:$false
# (No ChangePasswordAtLogon write: the Helpdesk delegation grants Reset Password only, and a plain
#  -Reset does not force a change at next logon, so the simulation can keep using the account.)

Write-Output "helpdesk reset of $target by $User"
exit 0
