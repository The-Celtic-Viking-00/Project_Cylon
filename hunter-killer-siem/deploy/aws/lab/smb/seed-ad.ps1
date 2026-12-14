# Cylon lab, Phase 13.2 (2026-12-13): fill lab.local with a believable small company, "Fabrikam" (Microsoft's own
# fictional sample company). Run on DC01 as a Domain Admin. Every person is made up: names are drawn from common first
# and last names, phone numbers from the fictional 555-01xx range.
#
# What it makes (and nothing else):
#   OU=Fabrikam          Users\<Department>, Groups, Admins, Service Accounts, Servers, Workstations, Disabled Users
#   80 people            title, department, manager, office, phone; department heads report to the CEO
#   groups               GG_<Department> (global), DL_Share_<Department>_RW (domain local, for FS01's shares),
#                        Helpdesk, IT-ServerAdmins, Workstation-Admins, SQL-Admins, Remote-Desktop-Users-Corp
#   admin tiers          a separate adm-<name> account for each IT admin: one Domain Admin, two server admins
#   service accounts     svc_sql (SPN MSSQLSvc/SQL01), svc_web (SPN HTTP/WEB01), svc_backup (Backup Operators)
#   3 former staff       disabled, in Disabled Users
#   helpdesk rights      reset passwords and unlock accounts on OU=Users only (the usual SMB delegation)
#
# Passwords: 20 random characters each (cryptographic random), never printed or written to a file. Each one is kept
# in SSM Parameter Store as a SecureString at <SsmPrefix>/<samAccountName>, so the user simulation (13.7) can log on
# as the users. DC01's instance role needs ssm:PutParameter on that path. Weak passwords are NOT set here: the
# deliberate weaknesses are a separate step (13.5, seed-weaknesses.ps1).
#
# Safe to run again: existing objects are left as they are (no password is changed on a second run).
# Undo:  .\seed-ad.ps1 -Remove   deletes OU=Fabrikam and everything under it, and the SSM parameters.
param(
    [string]$SsmPrefix = '/cylon-lab/ad',
    [string]$Region = 'us-east-2',
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$domain = Get-ADDomain
$dn = $domain.DistinguishedName          # DC=lab,DC=local
$dns = $domain.DNSRoot                   # lab.local
$root = "OU=Fabrikam,$dn"

function Get-SsmNames {
    # Every parameter under the prefix (paged by the AWS cmdlet).
    @(Get-SSMParametersByPath -Path $SsmPrefix -Region $Region | ForEach-Object Name)
}

if ($Remove) {
    if (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$root'" -ErrorAction SilentlyContinue) {
        Get-ADOrganizationalUnit -SearchBase $root -Filter * |
            Set-ADOrganizationalUnit -ProtectedFromAccidentalDeletion $false
        Remove-ADOrganizationalUnit -Identity $root -Recursive -Confirm:$false
        "removed $root"
    }
    foreach ($n in Get-SsmNames) { Remove-SSMParameter -Name $n -Region $Region -Force; "removed $n" }
    return
}

# ---- the company ---------------------------------------------------------------------------------------------
# Department, head count, titles (the first title is the department head).
$departments = [ordered]@{
    'Executive'   = @(4,  'Chief Executive Officer', 'Chief Financial Officer', 'Chief Operating Officer', 'Executive Assistant')
    'Finance'     = @(9,  'Finance Manager', 'Senior Accountant', 'Accountant', 'Accounts Payable Clerk', 'Payroll Specialist')
    'HR'          = @(6,  'HR Manager', 'HR Generalist', 'Recruiter', 'Benefits Coordinator')
    'IT'          = @(8,  'IT Manager', 'Systems Administrator', 'Network Administrator', 'Helpdesk Technician')
    'Sales'       = @(16, 'Sales Director', 'Account Executive', 'Sales Representative', 'Sales Coordinator')
    'Marketing'   = @(8,  'Marketing Manager', 'Marketing Specialist', 'Graphic Designer', 'Content Writer')
    'Operations'  = @(14, 'Operations Manager', 'Warehouse Supervisor', 'Logistics Coordinator', 'Purchasing Agent', 'Shipping Clerk')
    'Engineering' = @(15, 'Engineering Manager', 'Senior Engineer', 'Design Engineer', 'Quality Engineer', 'CAD Technician')
}
$offices = @('Chicago', 'Chicago', 'Chicago', 'Milwaukee', 'Remote')
$first = @('James','Mary','Robert','Patricia','John','Jennifer','Michael','Linda','David','Elizabeth','William',
    'Barbara','Richard','Susan','Joseph','Jessica','Thomas','Sarah','Christopher','Karen','Daniel','Lisa','Matthew',
    'Nancy','Anthony','Betty','Mark','Sandra','Donald','Ashley','Steven','Kimberly','Andrew','Emily','Paul','Donna',
    'Joshua','Michelle','Kenneth','Carol','Kevin','Amanda','Brian','Melissa','George','Deborah','Timothy','Stephanie')
$last = @('Smith','Johnson','Williams','Brown','Jones','Garcia','Miller','Davis','Rodriguez','Martinez','Hernandez',
    'Lopez','Gonzalez','Wilson','Anderson','Thomas','Taylor','Moore','Jackson','Martin','Lee','Perez','Thompson',
    'White','Harris','Sanchez','Clark','Ramirez','Lewis','Robinson','Walker','Young','Allen','King','Wright','Scott',
    'Torres','Nguyen','Hill','Flores','Green','Adams','Nelson','Baker','Hall','Rivera','Campbell','Mitchell')
# A fixed seed makes the same company every time (names only; passwords use the cryptographic generator below).
$rand = [System.Random]::new(1313)

$crypto = [System.Security.Cryptography.RandomNumberGenerator]::Create()   # works in Windows PowerShell 5.1 too

function Get-RandomBelow([int]$n) {
    # A uniform random number 0..n-1 from the cryptographic generator (bytes past the last whole multiple of n are
    # thrown away, so no value is more likely than another).
    $b = [byte[]]::new(1)
    do { $crypto.GetBytes($b) } while ($b[0] -ge (256 - (256 % $n)))
    $b[0] % $n
}

function New-Password {
    # 20 characters: 16 from every class, then one from each class so any complexity policy accepts it, then shuffled.
    $sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#$%*+-=?@^_'
    $all = -join $sets
    $chars = [System.Collections.Generic.List[char]]::new()
    for ($i = 0; $i -lt 16; $i++) { $chars.Add($all[(Get-RandomBelow $all.Length)]) }
    foreach ($set in $sets) { $chars.Add($set[(Get-RandomBelow $set.Length)]) }
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {          # Fisher-Yates shuffle
        $j = Get-RandomBelow ($i + 1)
        $t = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $t
    }
    -join $chars
}

function Save-Password([string]$sam, [string]$plain) {
    Write-SSMParameter -Name "$SsmPrefix/$sam" -Value $plain -Type SecureString -Overwrite $true -Region $Region | Out-Null
}

function Get-OrMakeOU([string]$name, [string]$parent) {
    $path = "OU=$name,$parent"
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$path'" -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name $name -Path $parent -ProtectedFromAccidentalDeletion $true
    }
    $path
}

function Get-OrMakeGroup([string]$name, [string]$scope, [string]$path, [string]$description) {
    $g = Get-ADGroup -Filter "SamAccountName -eq '$name'" -ErrorAction SilentlyContinue
    if (-not $g) {
        $g = New-ADGroup -Name $name -SamAccountName $name -GroupScope $scope -GroupCategory Security `
            -Path $path -Description $description -PassThru
    }
    $g
}

function Get-OrMakeUser([hashtable]$u) {
    $existing = Get-ADUser -Filter "SamAccountName -eq '$($u.Sam)'" -ErrorAction SilentlyContinue
    if ($existing) { return $existing }
    $plain = New-Password
    Save-Password $u.Sam $plain        # stored first: a user whose password was lost is never made
    $secure = ConvertTo-SecureString $plain -AsPlainText -Force
    $plain = $null
    $params = @{
        Name = $u.Display; SamAccountName = $u.Sam; UserPrincipalName = "$($u.Sam)@$dns"; DisplayName = $u.Display
        Path = $u.Path; AccountPassword = $secure; Enabled = $true; PasswordNeverExpires = $false
    }
    foreach ($k in 'GivenName', 'Surname', 'Title', 'Department', 'Office', 'OfficePhone', 'Description', 'Company') {
        if ($u[$k]) { $params[$k] = $u[$k] }
    }
    New-ADUser @params -PassThru
}

# ---- OUs ---------------------------------------------------------------------------------------------------------
if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$root'" -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Name 'Fabrikam' -Path $dn -ProtectedFromAccidentalDeletion $true
}
$ouUsers = Get-OrMakeOU 'Users' $root
$ouGroups = Get-OrMakeOU 'Groups' $root
$ouAdmins = Get-OrMakeOU 'Admins' $root
$ouSvc = Get-OrMakeOU 'Service Accounts' $root
$null = Get-OrMakeOU 'Servers' $root
$null = Get-OrMakeOU 'Workstations' $root
$ouDisabled = Get-OrMakeOU 'Disabled Users' $root

# ---- people (hashtables, so every filter below uses a script block: $_.Key) --------------------------------------------------------------------------------------------------
$used = @{}
$phone = 100
$people = [System.Collections.Generic.List[object]]::new()
foreach ($dept in $departments.Keys) {
    $count = $departments[$dept][0]
    $titles = $departments[$dept][1..($departments[$dept].Count - 1)]
    $ouDept = Get-OrMakeOU $dept $ouUsers
    $null = Get-OrMakeGroup "GG_$dept" Global $ouGroups "Everyone in $dept"
    $null = Get-OrMakeGroup "DL_Share_${dept}_RW" DomainLocal $ouGroups "Read and write on \\FS01\$dept"
    for ($i = 0; $i -lt $count; $i++) {
        do {
            $g = $first[$rand.Next($first.Count)]; $s = $last[$rand.Next($last.Count)]
        } while ($used.ContainsKey("$g $s"))
        $used["$g $s"] = $true
        $sam = ("$g.$s").ToLowerInvariant()
        if ($sam.Length -gt 20) { $sam = ("$($g[0]).$s").ToLowerInvariant() }   # sAMAccountName holds 20 characters
        $title = if ($i -eq 0) { $titles[0] } else { $titles[1 + (($i - 1) % ($titles.Count - 1))] }
        $person = @{
            Sam = $sam; Display = "$g $s"; GivenName = $g; Surname = $s; Title = $title; Department = $dept
            Company = 'Fabrikam'; Office = $offices[$rand.Next($offices.Count)]; OfficePhone = "312-555-0$phone"
            Path = $ouDept
        }
        $phone = if ($phone -ge 199) { 100 } else { $phone + 1 }
        $people.Add($person)
        $null = Get-OrMakeUser $person
        Add-ADGroupMember -Identity "GG_$dept" -Members $sam
    }
    Add-ADGroupMember -Identity "DL_Share_${dept}_RW" -Members "GG_$dept"
}

# Managers: the head of each department reports to the CEO; everyone else to their department head.
$ceo = $people | Where-Object { $_.Title -eq 'Chief Executive Officer' } | Select-Object -First 1
foreach ($dept in $departments.Keys) {
    $staff = @($people | Where-Object { $_.Department -eq $dept })
    $head = $staff[0]
    if ($head.Sam -ne $ceo.Sam) { Set-ADUser $head.Sam -Manager $ceo.Sam }
    foreach ($p in $staff | Select-Object -Skip 1) { Set-ADUser $p.Sam -Manager $head.Sam }
}

# ---- role groups and admin tiers ----------------------------------------------------------------------------
$null = Get-OrMakeGroup 'Helpdesk' Global $ouGroups 'Resets passwords and unlocks accounts'
$null = Get-OrMakeGroup 'IT-ServerAdmins' Global $ouGroups 'Local administrators on member servers (GPO, 13.3)'
$null = Get-OrMakeGroup 'Workstation-Admins' Global $ouGroups 'Local administrators on workstations (GPO, 13.3)'
$null = Get-OrMakeGroup 'SQL-Admins' Global $ouGroups 'sysadmin on SQL01'
$null = Get-OrMakeGroup 'Remote-Desktop-Users-Corp' Global $ouGroups 'May RDP to workstations (GPO, 13.3)'

$it = @($people | Where-Object { $_.Department -eq 'IT' })
$helpdesk = @($it | Where-Object { $_.Title -eq 'Helpdesk Technician' })
if ($helpdesk) { Add-ADGroupMember -Identity 'Helpdesk' -Members ($helpdesk | ForEach-Object { $_.Sam }) }
Add-ADGroupMember -Identity 'Workstation-Admins' -Members 'Helpdesk'
Add-ADGroupMember -Identity 'Remote-Desktop-Users-Corp' -Members 'GG_IT'

# Separate admin accounts (tier 0 and tier 1), as an SMB that follows Microsoft's advice would have.
$admins = @(
    @{ From = $it[0]; Groups = @('Domain Admins') },                              # IT Manager
    @{ From = ($it | Where-Object { $_.Title -eq 'Systems Administrator' } | Select-Object -First 1); Groups = @('IT-ServerAdmins', 'SQL-Admins') },
    @{ From = ($it | Where-Object { $_.Title -eq 'Network Administrator' } | Select-Object -First 1); Groups = @('IT-ServerAdmins') }
)
foreach ($a in $admins) {
    if (-not $a.From) { continue }
    $sam = "adm-$($a.From.Sam)"
    if ($sam.Length -gt 20) { $sam = $sam.Substring(0, 20) }   # sAMAccountName limit
    $null = Get-OrMakeUser @{
        Sam = $sam; Display = "$($a.From.Display) (admin)"; GivenName = $a.From.GivenName; Surname = $a.From.Surname
        Title = $a.From.Title; Department = 'IT'; Company = 'Fabrikam'; Path = $ouAdmins
        Description = "Admin account of $($a.From.Sam)"
    }
    foreach ($grp in $a.Groups) { Add-ADGroupMember -Identity $grp -Members $sam }
}

# ---- service accounts -----------------------------------------------------------------------------------------
$svc = @(
    @{ Sam = 'svc_sql'; Description = 'SQL Server service on SQL01'; Spn = @("MSSQLSvc/SQL01.${dns}:1433", 'MSSQLSvc/SQL01:1433') },
    @{ Sam = 'svc_web'; Description = 'Intranet application pool on WEB01'; Spn = @("HTTP/WEB01.$dns", 'HTTP/WEB01') },
    @{ Sam = 'svc_backup'; Description = 'Nightly backup jobs'; Spn = @() }
)
foreach ($s in $svc) {
    $null = Get-OrMakeUser @{ Sam = $s.Sam; Display = $s.Sam; Path = $ouSvc; Description = $s.Description; Company = 'Fabrikam' }
    Set-ADUser $s.Sam -PasswordNeverExpires $true -CannotChangePassword $true
    if ($s.Spn) { Set-ADUser $s.Sam -ServicePrincipalNames @{ Replace = $s.Spn } }
}
Add-ADGroupMember -Identity 'Backup Operators' -Members 'svc_backup'

# ---- former staff -----------------------------------------------------------------------------------------------
foreach ($n in @(@('Gary', 'Fischer', 'Sales'), @('Helen', 'Novak', 'Finance'), @('Victor', 'Huang', 'Engineering'))) {
    $sam = ("$($n[0]).$($n[1])").ToLowerInvariant()
    $null = Get-OrMakeUser @{
        Sam = $sam; Display = "$($n[0]) $($n[1])"; GivenName = $n[0]; Surname = $n[1]; Department = $n[2]
        Company = 'Fabrikam'; Path = $ouDisabled; Description = 'Left the company'
    }
    Disable-ADAccount $sam
}

# ---- helpdesk delegation: reset password and unlock (lockoutTime) on user objects under OU=Users ---------------
$sid = (Get-ADGroup 'Helpdesk').SID
$acl = Get-Acl "AD:$ouUsers"
$userClass = [guid]'bf967aba-0de6-11d0-a285-00aa003049e2'          # user
$resetPwd = [guid]'00299570-246d-11d0-a768-00aa006e0529'           # extended right: Reset Password
$lockout = [guid]'28630ebf-41d5-11d1-a9c1-0000f80367c1'            # attribute: lockoutTime
$inherit = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents
$rules = @(
    [System.DirectoryServices.ActiveDirectoryAccessRule]::new($sid, 'ExtendedRight', 'Allow', $resetPwd, $inherit, $userClass),
    [System.DirectoryServices.ActiveDirectoryAccessRule]::new($sid, 'ReadProperty,WriteProperty', 'Allow', $lockout, $inherit, $userClass)
)
$present = $acl.Access | Where-Object { $_.IdentityReference -like '*Helpdesk' }
if (-not $present) { foreach ($r in $rules) { $acl.AddAccessRule($r) }; Set-Acl "AD:$ouUsers" $acl }

# ---- report (no secrets) ---------------------------------------------------------------------------------------
$u = @(Get-ADUser -SearchBase $root -Filter *)
"users=$($u.Count) enabled=$(@($u | Where-Object Enabled).Count) groups=$(@(Get-ADGroup -SearchBase $root -Filter *).Count)"
"ous=$(@(Get-ADOrganizationalUnit -SearchBase $root -Filter *).Count) ssm_parameters=$(@(Get-SsmNames).Count)"
Get-ADGroupMember 'Domain Admins' | ForEach-Object SamAccountName
