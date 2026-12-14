# Cylon lab, Phase 13.3 (2026-12-14): the Group Policy a well-run small business would have. Run on DC01 as SYSTEM
# (SSM Run Command) or a Domain Admin, after seed-ad.ps1. Safe to run again: each run writes the same settings.
#
# GPOs and where they are linked:
#   Default Domain Policy (edited)         domain     passwords 10+ characters, 90 days, history 12; lockout after 10
#                                                     bad tries for 15 minutes (was: 7 characters, no lockout)
#   Fabrikam - Audit and Logging            domain     advanced audit policy (logons, Kerberos, account and group
#                                                     changes, process creation with command line, shares, firewall
#                                                     connections, policy changes, services, scheduled tasks),
#                                                     PowerShell script block logging, 1 GB Security log, firewall log
#   Fabrikam - Endpoint Logging             OU=Fabrikam  startup script cylon-endpoint.ps1: Sysmon and the Cylon
#                                                     forwarder on every server and workstation (DC01 has both already)
#   Fabrikam - Workstation Baseline         OU=Workstations  Workstation-Admins in local Administrators,
#                                                     Remote-Desktop-Users-Corp in Remote Desktop Users, logon banner,
#                                                     Windows LAPS (if the schema could be extended)
#   Fabrikam - Server Baseline              OU=Servers  IT-ServerAdmins in local Administrators, logon banner (no LAPS on
#                                                     servers yet: a gap many SMBs have)
#   Fabrikam - Drive Maps                   OU=Users   each department's share (S:) and the company share (P:) on FS01
# New computers join into OU=Workstations (redircmp).
#
# Group Policy is files plus a directory object: settings live in SYSVOL (\\lab.local\SYSVOL\...\Policies\{GUID}),
# the GPO object in AD lists which client-side extensions must read them (gPCMachineExtensionNames) and a version
# number that clients compare to decide whether to re-apply. Registry settings go through Set-GPRegistryValue, which
# keeps both up to date; the other files are written here, so this script adds the extension and raises the version.
# Undo: .\seed-gpo.ps1 -Remove   (deletes the five Fabrikam GPOs, puts the old password policy back, redircmp back)
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory, GroupPolicy
$domain = Get-ADDomain
$dn = $domain.DistinguishedName
$dns = $domain.DNSRoot
$sysvol = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters').SysVol   # C:\Windows\SYSVOL\sysvol
$root = "OU=Fabrikam,$dn"
$names = 'Fabrikam - Audit and Logging', 'Fabrikam - Endpoint Logging', 'Fabrikam - Workstation Baseline',
    'Fabrikam - Server Baseline', 'Fabrikam - Drive Maps'
$ddp = Get-GPO -Name 'Default Domain Policy'

# Client-side extension pairs: [{extension}{editor tool}]
$CSE_SECURITY = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
$CSE_AUDIT = '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]'
$CSE_SCRIPTS = '[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]'
$CSE_DRIVES = '[{5794DAFD-BE60-433F-88A2-1A31939AC01F}{2EA1A81B-48E5-45E9-8BB7-A6E3AC170006}]'
$CSE_PREF_TOOL = '[{00000000-0000-0000-0000-000000000000}{2EA1A81B-48E5-45E9-8BB7-A6E3AC170006}]'

function Get-GpoFolder($gpo) { "$sysvol\$dns\Policies\{$($gpo.Id)}" }
function Get-GpoAdPath($gpo) { "CN={$($gpo.Id)},CN=Policies,CN=System,$dn" }

function Add-Cse($gpo, [string]$pair, [switch]$User) {
    $attr = if ($User) { 'gPCUserExtensionNames' } else { 'gPCMachineExtensionNames' }
    $path = Get-GpoAdPath $gpo
    $cur = [string](Get-ADObject $path -Properties $attr).$attr
    $items = @([regex]::Matches($cur, '\[[^\]]*\]') | ForEach-Object Value)
    if ($items -notcontains $pair) {
        $items = @($items + $pair | Sort-Object)          # clients expect them sorted by extension GUID
        Set-ADObject $path -Replace @{ $attr = (-join $items) }
    }
}

function Step-Version($gpo, [switch]$User) {
    # The version number holds the user part in the high 16 bits and the computer part in the low 16 bits.
    $path = Get-GpoAdPath $gpo
    $v = [int](Get-ADObject $path -Properties versionNumber).versionNumber
    $v = if ($User) { $v + 65536 } else { $v + 1 }
    Set-ADObject $path -Replace @{ versionNumber = $v }
    $ini = Join-Path (Get-GpoFolder $gpo) 'GPT.INI'
    $text = if (Test-Path $ini) { [IO.File]::ReadAllText($ini) } else { "[General]`r`nVersion=0`r`n" }
    if ($text -match '(?m)^Version=\d+') { $text = $text -replace '(?m)^Version=\d+', "Version=$v" }
    else { $text = $text.TrimEnd() + "`r`nVersion=$v`r`n" }
    [IO.File]::WriteAllText($ini, $text, [Text.Encoding]::ASCII)
}

function Write-File([string]$path, [string]$text, $encoding) {
    New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
    [IO.File]::WriteAllText($path, $text, $encoding)
}

function Get-OrMakeGpo([string]$name, [string]$target) {
    $gpo = Get-GPO -Name $name -ErrorAction SilentlyContinue
    if (-not $gpo) { $gpo = New-GPO -Name $name -Comment 'Cylon lab, Phase 13.3 (seed-gpo.ps1)' }
    if (-not ((Get-GPInheritance -Target $target).GpoLinks | Where-Object DisplayName -eq $name)) {
        New-GPLink -Guid $gpo.Id -Target $target -LinkEnabled Yes | Out-Null
    }
    $gpo
}

function Set-Policy($gpo, [string]$key, [string]$value, [string]$type, $data) {
    Set-GPRegistryValue -Guid $gpo.Id -Key $key -ValueName $value -Type $type -Value $data | Out-Null
}

function Get-Sid([string]$group) { (Get-ADGroup $group).SID.Value }

# The password policy lives in the Default Domain Policy's security template ([System Access]).
$pwPolicy = [ordered]@{
    MinimumPasswordAge = 1; MaximumPasswordAge = 90; MinimumPasswordLength = 10; PasswordComplexity = 1
    PasswordHistorySize = 12; LockoutBadCount = 10; ResetLockoutCount = 15; LockoutDuration = 15
}
$ddpInf = Join-Path (Get-GpoFolder $ddp) 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'

if ($Remove) {
    foreach ($n in $names) { if (Get-GPO -Name $n -ErrorAction SilentlyContinue) { Remove-GPO -Name $n; "removed $n" } }
    $bak = Get-ChildItem "$ddpInf.bak-*" -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -First 1
    if ($bak) { Copy-Item $bak.FullName $ddpInf -Force; Step-Version $ddp; "Default Domain Policy restored from $($bak.Name)" }
    redircmp "CN=Computers,$dn" | Out-Null
    return
}

# ---- Default Domain Policy: passwords and lockout --------------------------------------------------------------
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
if (-not (Get-ChildItem "$ddpInf.bak-*" -ErrorAction SilentlyContinue)) { Copy-Item $ddpInf "$ddpInf.bak-$stamp" }
$inf = [IO.File]::ReadAllText($ddpInf, [Text.Encoding]::Unicode)
foreach ($k in $pwPolicy.Keys) {
    # [^\r\n]* stops before the line's CR, so the file keeps its CRLF line ends.
    if ($inf -match "(?m)^$k\s*=") { $inf = $inf -replace "(?m)^$k\s*=[^\r\n]*", "$k = $($pwPolicy[$k])" }
    else { $inf = $inf.Replace("[System Access]`r`n", "[System Access]`r`n$k = $($pwPolicy[$k])`r`n") }
}
Write-File $ddpInf $inf ([Text.UnicodeEncoding]::new($false, $true))
Step-Version $ddp

# ---- Fabrikam - Audit and Logging (domain) -----------------------------------------------------------------------
$audit = Get-OrMakeGpo 'Fabrikam - Audit and Logging' $dn
# Subcategory GUIDs are read from this DC's own auditpol, so no GUID is typed by hand.
$guids = @{}
foreach ($line in auditpol /list /subcategory:* /v) {
    if ($line -match '^\s{2}(\S.*?)\s+(\{[0-9A-Fa-f-]{36}\})\s*$') { $guids[$Matches[1]] = $Matches[2] }
}
$subcats = [ordered]@{   # name = 1 success, 2 failure, 3 both
    'Credential Validation' = 3; 'Kerberos Authentication Service' = 3; 'Kerberos Service Ticket Operations' = 3
    'Other Account Logon Events' = 3; 'User Account Management' = 3; 'Computer Account Management' = 3
    'Security Group Management' = 3; 'Other Account Management Events' = 3; 'Process Creation' = 1
    'Directory Service Access' = 1; 'Directory Service Changes' = 1; 'Logon' = 3; 'Logoff' = 1; 'Account Lockout' = 3
    'Special Logon' = 1; 'Other Logon/Logoff Events' = 3; 'File Share' = 3; 'Detailed File Share' = 2
    'Other Object Access Events' = 3; 'Filtering Platform Connection' = 3; 'Filtering Platform Packet Drop' = 3
    'Audit Policy Change' = 3; 'Authentication Policy Change' = 1; 'MPSSVC Rule-Level Policy Change' = 3
    'Security System Extension' = 3; 'Security State Change' = 1
}
$words = @{ 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }
$csv = 'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value' + "`r`n"
foreach ($name in $subcats.Keys) {
    if (-not $guids.ContainsKey($name)) { throw "auditpol has no subcategory named '$name'" }
    $csv += ",System,Audit $name,$($guids[$name]),$($words[$subcats[$name]]),,$($subcats[$name])`r`n"
}
Write-File (Join-Path (Get-GpoFolder $audit) 'Machine\Microsoft\Windows NT\Audit\audit.csv') $csv ([Text.UTF8Encoding]::new($false))
# Make the subcategory settings win over the old nine-category audit policy.
Set-Policy $audit 'HKLM\System\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' DWord 1
# 4688 with the command line, PowerShell 4104 script blocks, a 1 GB Security log.
Set-Policy $audit 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' DWord 1
Set-Policy $audit 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' DWord 1
Set-Policy $audit 'HKLM\Software\Policies\Microsoft\Windows\EventLog\Security' 'MaxSize' DWord 1048576
# Windows Firewall log on every profile (forward.ps1 already ships pfirewall.log).
foreach ($p in 'DomainProfile', 'PrivateProfile', 'PublicProfile') {
    $k = "HKLM\Software\Policies\Microsoft\WindowsFirewall\$p\Logging"
    Set-Policy $audit $k 'LogDroppedPackets' DWord 1
    Set-Policy $audit $k 'LogSuccessfulConnections' DWord 1
    Set-Policy $audit $k 'LogFileSize' DWord 16384
    Set-Policy $audit $k 'LogFilePath' String '%systemroot%\system32\LogFiles\Firewall\pfirewall.log'
}
Add-Cse $audit $CSE_AUDIT          # after the registry settings, which also edit the extension list
Step-Version $audit

# ---- Fabrikam - Endpoint Logging (OU=Fabrikam): Sysmon and the Cylon forwarder at startup --------------------
$netlogon = "$sysvol\$dns\scripts\Cylon"
New-Item -ItemType Directory -Force -Path $netlogon | Out-Null
$need = 'Sysmon64.exe', 'sysmonconfig.xml', 'forward.ps1', 'install-forwarder.ps1', 'cylon-endpoint.ps1'
$missing = @($need | Where-Object { -not (Test-Path (Join-Path $netlogon $_)) })
if ($missing) { throw "copy these into $netlogon first: $($missing -join ', ')" }
$endpoint = Get-OrMakeGpo 'Fabrikam - Endpoint Logging' $root
$ini = "[Startup]`r`n0CmdLine=powershell.exe`r`n0Parameters=-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \\$dns\NETLOGON\Cylon\cylon-endpoint.ps1`r`n"
$scriptsIni = Join-Path (Get-GpoFolder $endpoint) 'Machine\Scripts\scripts.ini'
Write-File $scriptsIni $ini ([Text.UnicodeEncoding]::new($false, $true))
(Get-Item $scriptsIni -Force).Attributes = 'Hidden'
New-Item -ItemType Directory -Force -Path (Join-Path (Get-GpoFolder $endpoint) 'Machine\Scripts\Startup') | Out-Null
Add-Cse $endpoint $CSE_SCRIPTS
Step-Version $endpoint

# ---- baselines (restricted groups by "Member of", so nobody already in a local group is removed) -------------
function Set-Baseline($gpo, [hashtable]$memberOf) {
    $lines = foreach ($g in $memberOf.Keys) { "*$(Get-Sid $g)__Memberof = *$($memberOf[$g])" }
    $text = "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Group Membership]`r`n" + ($lines -join "`r`n") + "`r`n"
    Write-File (Join-Path (Get-GpoFolder $gpo) 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf') $text ([Text.UnicodeEncoding]::new($false, $true))
    $k = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'
    Set-Policy $gpo $k 'legalnoticecaption' String 'Fabrikam - authorized use only'
    Set-Policy $gpo $k 'legalnoticetext' String 'This system belongs to Fabrikam. Use is monitored and logged. Disconnect now if you are not authorized.'
    Add-Cse $gpo $CSE_SECURITY
    Step-Version $gpo
}
$ws = Get-OrMakeGpo 'Fabrikam - Workstation Baseline' "OU=Workstations,$root"
Set-Baseline $ws @{ 'Workstation-Admins' = 'S-1-5-32-544'; 'Remote-Desktop-Users-Corp' = 'S-1-5-32-555' }
$srv = Get-OrMakeGpo 'Fabrikam - Server Baseline' "OU=Servers,$root"
Set-Baseline $srv @{ 'IT-ServerAdmins' = 'S-1-5-32-544' }

# Windows LAPS on workstations: extend the schema once, let computers write their own password, set the policy.
$laps = 'not set'
try {
    if (-not (Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -Filter "name -eq 'ms-LAPS-Password'")) {
        Update-LapsADSchema -Confirm:$false
    }
    Set-LapsADComputerSelfPermission -Identity "OU=Workstations,$root" | Out-Null
    $k = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'
    Set-Policy $ws $k 'BackupDirectory' DWord 2          # 2 = Active Directory
    Set-Policy $ws $k 'PasswordAgeDays' DWord 30
    Set-Policy $ws $k 'PasswordLength' DWord 16
    Set-Policy $ws $k 'PasswordComplexity' DWord 4
    $laps = 'on (workstations)'
} catch { $laps = "skipped: $($_.Exception.Message)" }

# ---- Fabrikam - Drive Maps (OU=Users, user settings): Group Policy Preferences, one drive per department -------
$maps = Get-OrMakeGpo 'Fabrikam - Drive Maps' "OU=Users,$root"
$now = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
function Get-DriveXml([string]$letter, [string]$share, [string]$label, [string]$group) {
    $filter = ''
    if ($group) {
        $filter = "<Filters><FilterGroup bool=`"AND`" not=`"0`" name=`"$($domain.NetBIOSName)\$group`" sid=`"$(Get-Sid $group)`" userContext=`"1`" primaryGroup=`"0`" localGroup=`"0`"/></Filters>"
    }
    "<Drive clsid=`"{935D1B74-9CB8-4e3c-9914-7DD559B7A417}`" name=`"${letter}:`" status=`"${letter}:`" image=`"2`" changed=`"$now`" uid=`"{$([guid]::NewGuid().ToString().ToUpper())}`" bypassErrors=`"1`"><Properties action=`"U`" thisDrive=`"NOCHANGE`" allDrives=`"NOCHANGE`" userName=`"`" path=`"\\FS01\$share`" label=`"$label`" persistent=`"1`" useLetter=`"1`" letter=`"$letter`"/>$filter</Drive>"
}
$drives = @(Get-DriveXml 'P' 'Public' 'Fabrikam Public' '')
foreach ($g in Get-ADGroup -SearchBase "OU=Groups,$root" -Filter "Name -like 'GG_*'") {
    $dept = $g.Name.Substring(3)
    $drives += Get-DriveXml 'S' $dept "$dept Shared" $g.Name
}
$xml = "<?xml version=`"1.0`" encoding=`"utf-8`"?>`r`n<Drives clsid=`"{8FDDCC1A-0C3C-43cd-A6B4-71A6DF20DA8C}`">" + ($drives -join '') + '</Drives>'
Write-File (Join-Path (Get-GpoFolder $maps) 'User\Preferences\Drives\Drives.xml') $xml ([Text.UTF8Encoding]::new($false))
Add-Cse $maps $CSE_PREF_TOOL -User
Add-Cse $maps $CSE_DRIVES -User
Step-Version $maps -User

# The extension lists once more (idempotent), in case a registry setting written after them replaced the list.
Add-Cse $audit $CSE_AUDIT; Add-Cse $endpoint $CSE_SCRIPTS; Add-Cse $ws $CSE_SECURITY; Add-Cse $srv $CSE_SECURITY

# ---- new computers land in OU=Workstations ------------------------------------------------------------------
redircmp "OU=Workstations,$root" | Out-Null

# ---- report ------------------------------------------------------------------------------------------------------
gpupdate /target:computer /force | Out-Null
foreach ($n in $names) {
    $g = Get-GPO -Name $n
    "$n  {$($g.Id)}  computer v$($g.Computer.DSVersion)  user v$($g.User.DSVersion)"
}
$p = Get-ADDefaultDomainPasswordPolicy
"password policy: min $($p.MinPasswordLength), max age $($p.MaxPasswordAge.Days) d, history $($p.PasswordHistoryCount), lockout $($p.LockoutThreshold) for $($p.LockoutDuration.TotalMinutes) min"
"laps: $laps"
"computers container: $((Get-ADDomain).ComputersContainer)"
auditpol /get /category:* | Select-String 'Success|Failure' | Select-Object -First 40 | ForEach-Object Line
