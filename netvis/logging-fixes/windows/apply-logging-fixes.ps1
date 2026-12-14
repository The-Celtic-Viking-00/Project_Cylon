# Cylon logging fixes on DC01 and WS01 (2026-12-13): audit policy for 4625/account changes/shares, Sysmon event 10 for LSASS.
# Backs up first: C:\ProgramData\Cylon\auditpol-bak-<ts>.csv and C:\lab\sysmonconfig.xml.bak-<ts>.
param([string]$PaB64)
$ErrorActionPreference = 'Stop'
$ts = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'); $D = 'C:\ProgramData\Cylon'
$dc = (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4
auditpol /backup /file:"$D\auditpol-bak-$ts.csv" | Out-Null
auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"User Account Management" /success:enable | Out-Null
auditpol /set /subcategory:"Security Group Management" /success:enable | Out-Null
auditpol /set /subcategory:"File Share" /success:enable /failure:enable | Out-Null
if ($dc) { auditpol /set /subcategory:"Detailed File Share" /success:disable /failure:enable | Out-Null }
else     { auditpol /set /subcategory:"Detailed File Share" /success:enable /failure:enable | Out-Null }
# Sysmon: replace the empty ProcessAccess include group with the LSASS rule and its exclusions.
$f = 'C:\lab\sysmonconfig.xml'; Copy-Item $f "$f.bak-$ts"
$x = [IO.File]::ReadAllText($f)
$new = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($PaB64))
$pat = '(?s)\t<RuleGroup name="" groupRelation="or">\s*<ProcessAccess onmatch="include">\s*<!--NOTE: Using "include" with no rules means nothing in this section will be logged-->\s*</ProcessAccess>\s*</RuleGroup>\r?\n'
if (([regex]::Matches($x, $pat)).Count -ne 1) { throw "ProcessAccess block not found exactly once" }
$x = [regex]::Replace($x, $pat, { param($m) $new })
[IO.File]::WriteAllText($f, $x, (New-Object Text.UTF8Encoding($false)))
# Sysmon writes its banner to stderr; under ErrorActionPreference Stop that ends the script, so run it through cmd.
cmd /c "C:\Windows\Sysmon64.exe -c `"$f`" 2>&1" | Select-String 'error|Error|updated|validated' | % Line
"--- host=$env:COMPUTERNAME ts=$ts dc=$dc"
auditpol /get /subcategory:"Logon","User Account Management","Security Group Management","File Share","Detailed File Share" | Select-String '  '
$o = (cmd /c "C:\Windows\Sysmon64.exe -c 2>&1") -join "`n"
$i = $o.IndexOf(' - ProcessAccess'); $o.Substring($i, [Math]::Min(900, $o.Length - $i))
