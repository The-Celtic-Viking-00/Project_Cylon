# install-activity-windows.ps1  (Block 13.7)
# Installs (or removes) a benign baseline-activity scheduled task on a Windows lab host.
# Run as SYSTEM via SSM AWS-RunPowerShellScript.
#   user mode     : WS01/WS02 - runs win-user-day.ps1       as SYSTEM, impersonating -Principal
#   helpdesk mode : DC01       - runs win-helpdesk-reset.ps1 as SYSTEM, acting as -Principal
#
# The task principal is SYSTEM, so NO user password is stored in the task. Each run reads the
# principal's password from SSM via the host's instance role (see win-impersonate.ps1 /
# win-helpdesk-reset.ps1) and never prints it. Triggers: at startup + every -IntervalMinutes from
# 08:00 for 10h daily; the scripts also self-gate to weekday 08:00-18:00, so a lab-up'd host acts
# and a stopped host is dormant.
param(
    [Parameter(Mandatory=$true)][ValidateSet('user','helpdesk')][string]$Mode,
    [Parameter(Mandatory=$true)][string]$Principal,   # sAMAccountName to impersonate / act as
    [Parameter(Mandatory=$true)][string]$SourceDir,   # dir on this host holding the .ps1 files
    [int]$IntervalMinutes = 30,
    [string]$Domain    = 'LAB',
    [string]$Region    = 'us-east-2',
    [string]$SsmPrefix = '/cylon-lab/ad',
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$dir  = 'C:\CylonActivity'
$task = "CylonActivity-$Mode"
$script = if ($Mode -eq 'user') { 'win-user-day.ps1' } else { 'win-helpdesk-reset.ps1' }

if ($Remove) {
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    Write-Output "removed $task"
    exit 0
}

if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
if ((Resolve-Path $SourceDir).Path -ne (Resolve-Path $dir).Path) {
    Copy-Item -Path (Join-Path $SourceDir '*.ps1') -Destination $dir -Force
}
$target = Join-Path $dir $script
if (-not (Test-Path $target)) { throw "missing $target after copy" }

$arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$target`" -User $Principal -Domain $Domain -Region $Region -SsmPrefix $SsmPrefix"
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg

$daily = New-ScheduledTaskTrigger -Daily -At 8:00am
$rep   = New-ScheduledTaskTrigger -Once -At 8:00am `
    -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes) `
    -RepetitionDuration (New-TimeSpan -Hours 10)
$daily.Repetition = $rep.Repetition
$boot  = New-ScheduledTaskTrigger -AtStartup

$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew

$principalSys = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask -TaskName $task -Action $action -Trigger @($daily,$boot) `
    -Settings $settings -Principal $principalSys -Force | Out-Null

Write-Output "registered $task (SYSTEM) running $script as $Domain\$Principal every $IntervalMinutes min, 08:00-18:00 weekdays"
exit 0
