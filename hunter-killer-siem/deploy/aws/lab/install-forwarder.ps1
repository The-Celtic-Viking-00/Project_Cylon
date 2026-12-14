# Installs the Cylon Event Forwarder on a Windows lab machine (DC01, WS01). Run as Administrator,
# from the folder that holds forward.ps1 (or through SSM Run Command with both files).
# The folder is readable only by SYSTEM and Administrators: the task runs this script as SYSTEM, so
# nobody else may be able to change it.
$ErrorActionPreference = 'Stop'
$Dir = 'C:\ProgramData\Cylon'
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
icacls $Dir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null
Copy-Item -Path (Join-Path $PSScriptRoot 'forward.ps1') -Destination (Join-Path $Dir 'forward.ps1') -Force

# The scheduled task: every minute, as SYSTEM, one run at a time, at most 10 minutes per run.
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ProgramData\Cylon\forward.ps1'
$t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
$s = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -StartWhenAvailable
Register-ScheduledTask -TaskName 'Cylon Event Forwarder' -Action $a -Trigger $t -Settings $s -User 'SYSTEM' -RunLevel Highest -Force | Out-Null

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Dir 'forward.ps1')
"first run exit: $LASTEXITCODE"
(Get-ScheduledTask 'Cylon Event Forwarder').State
