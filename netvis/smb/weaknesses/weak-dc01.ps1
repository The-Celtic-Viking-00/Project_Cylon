# Block 13.5 seeded weaknesses, AD part. Run on DC01 as SYSTEM (SSM). Idempotent.
# No password is in this file. Weak passwords are made here at run time and kept only in
# SSM SecureString /cylon-lab/weak/<account>; an existing parameter is reused, never rotated.
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory; Import-Module AWSPowerShell
$Region = 'us-east-2'; $Base = 'OU=Fabrikam,DC=lab,DC=local'
$Words = 'Spring','Summer','Autumn','Winter','January','February','March','April','August','September','October','November','December'

function Get-WeakSecret([string]$Name, [switch]$Strong) {
    # Returns @{Value; New}. Never prints the value.
    $p = "/cylon-lab/weak/$Name"
    try { $v = (Get-SSMParameter -Name $p -WithDecryption $true -Region $Region).Value; return @{ Value = $v; New = $false } } catch {}
    if ($Strong) {
        $set = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+=?@'
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $b = New-Object byte[] 28; $rng.GetBytes($b)
        $v = 'Aa9!' + (-join ($b | ForEach-Object { $set[$_ % $set.Length] }))
    } else {
        $v = '{0}{1}!' -f (Get-Random -InputObject $Words), (Get-Random -Minimum 2019 -Maximum 2026)
    }
    Write-SSMParameter -Name $p -Type SecureString -Value $v -Overwrite $true -Region $Region | Out-Null
    return @{ Value = $v; New = $true }
}
function Set-PwIfNew([string]$Sam, $Secret) {
    if ($Secret.New) {
        Set-ADAccountPassword -Identity $Sam -Reset -NewPassword (ConvertTo-SecureString $Secret.Value -AsPlainText -Force)
        "  $Sam password set (new SSM value)"
    } else { "  $Sam password left as is (SSM value already there)" }
}

"1. Kerberoastable svc_web"
$s = Get-WeakSecret 'svc_web'; Set-PwIfNew 'svc_web' $s
Set-ADUser svc_web -Replace @{ 'msDS-SupportedEncryptionTypes' = 4 }
"  msDS-SupportedEncryptionTypes=4 (RC4 only)"

"2. AS-REP roastable joseph.hill (Sales)"
$s = Get-WeakSecret 'joseph.hill'; Set-PwIfNew 'joseph.hill' $s
Set-ADAccountControl joseph.hill -DoesNotRequirePreAuth $true
"  DONT_REQ_PREAUTH on"

"3. Password in description: tmp.helpdesk"
$s = Get-WeakSecret 'tmp.helpdesk'
$desc = "Temp account - pw $($s.Value)"
if (-not (Get-ADUser -Filter 'SamAccountName -eq "tmp.helpdesk"')) {
    New-ADUser -Name 'tmp.helpdesk' -SamAccountName 'tmp.helpdesk' -UserPrincipalName 'tmp.helpdesk@lab.local' `
        -Path "OU=IT,OU=Users,$Base" -DisplayName 'Temp Helpdesk' -Title 'Temporary helpdesk' -Department 'IT' `
        -AccountPassword (ConvertTo-SecureString $s.Value -AsPlainText -Force) -Enabled $true -Description $desc
    "  created, enabled"
} else {
    if ($s.New) { Set-ADAccountPassword tmp.helpdesk -Reset -NewPassword (ConvertTo-SecureString $s.Value -AsPlainText -Force) }
    Set-ADUser tmp.helpdesk -Description $desc; Enable-ADAccount tmp.helpdesk; "  exists, description and enabled state checked"
}
$desc = $null

"4. Helpdesk GenericAll on IT-ServerAdmins"
$grp = Get-ADGroup 'IT-ServerAdmins'; $hd = Get-ADGroup 'Helpdesk'
$path = "AD:\$($grp.DistinguishedName)"; $acl = Get-Acl $path
$has = $acl.Access | Where-Object { $_.IdentityReference -like '*\Helpdesk' -and $_.ActiveDirectoryRights -eq 'GenericAll' -and $_.AccessControlType -eq 'Allow' }
if (-not $has) {
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule ($hd.SID, 'GenericAll', 'Allow')
    $acl.AddAccessRule($rule); Set-Acl -Path $path -AclObject $acl; "  ACE added"
} else { "  ACE already there" }

"5. Unconstrained delegation on FS01"
Set-ADAccountControl -Identity (Get-ADComputer FS01) -TrustedForDelegation $true
"  TrustedForDelegation=$((Get-ADComputer FS01 -Properties TrustedForDelegation).TrustedForDelegation)"

"6. svc_backup weak password (FS01 writes it into the Scripts share)"
$s = Get-WeakSecret 'svc_backup'; Set-PwIfNew 'svc_backup' $s

"8. itsupport local admin password (shared by WS01 and WS02)"
$s = Get-WeakSecret 'itsupport'; "  SSM value $(if($s.New){'made'}else{'already there'})"

"9. Stale admin adm-rkeller"
$s = Get-WeakSecret 'adm-rkeller' -Strong
if (-not (Get-ADUser -Filter 'SamAccountName -eq "adm-rkeller"')) {
    New-ADUser -Name 'adm-rkeller' -SamAccountName 'adm-rkeller' -UserPrincipalName 'adm-rkeller@lab.local' `
        -Path "OU=Admins,$Base" -DisplayName 'Rob Keller (admin)' -Description 'Former IT contractor' `
        -AccountPassword (ConvertTo-SecureString $s.Value -AsPlainText -Force) -Enabled $true -PasswordNeverExpires $true
    "  created"
} else { Set-ADUser adm-rkeller -PasswordNeverExpires $true -Description 'Former IT contractor'; Enable-ADAccount adm-rkeller; "  exists" }
if (-not (Get-ADGroupMember 'Domain Admins' | Where-Object SamAccountName -eq 'adm-rkeller')) { Add-ADGroupMember 'Domain Admins' adm-rkeller; "  added to Domain Admins" } else { "  already in Domain Admins" }
$s = $null
"done"
