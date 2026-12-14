# win-user-day.ps1  (Block 13.7 - benign baseline activity)
# Runs as SYSTEM (scheduled-task principal). Logs the workstation's primary user on with a genuine
# interactive logon (4624 type 2) and, under that user's context, performs a normal workday:
# DNS lookups, open+save a document on an FS01 share, a read query to SQL01, an intranet GET to
# WEB01. Lab only; all targets are lab hosts; all data fictional; every step is best-effort.
param(
    [Parameter(Mandatory=$true)][string]$User,
    [string]$Domain    = 'LAB',
    [string]$Region    = 'us-east-2',
    [string]$SsmPrefix = '/cylon-lab/ad',
    [switch]$Force      # skip the business-hours gate (used only for the proof run)
)
$ErrorActionPreference = 'SilentlyContinue'

if (-not $Force) {
    $now = Get-Date
    if ($now.DayOfWeek -eq 'Saturday' -or $now.DayOfWeek -eq 'Sunday') { exit 0 }
    if ($now.Hour -lt 8 -or $now.Hour -ge 18) { exit 0 }
    Start-Sleep -Seconds (Get-Random -Minimum 0 -Maximum 90)   # jitter
}

. (Join-Path $PSScriptRoot 'win-impersonate.ps1')

$who = $User
Invoke-AsLabUser -User $User -Domain $Domain -Region $Region -SsmPrefix $SsmPrefix -Action {
    $fs  = 'FS01.lab.local'
    $sql = 'SQL01.lab.local'
    $web = 'http://WEB01.lab.local/'

    # 1) DNS name lookups
    foreach ($n in @($fs, $sql, 'WEB01.lab.local', 'DC01.lab.local')) {
        Resolve-DnsName -Name $n -Type A -ErrorAction SilentlyContinue | Out-Null
    }

    # 2) Open a document on an FS01 share (read a few files from any readable share)
    foreach ($s in @('Scripts','Finance','Sales','HR','IT','Engineering','Shared','Public','Company')) {
        $p = "\\$fs\$s"
        if (Test-Path $p) {
            Get-ChildItem $p -ErrorAction SilentlyContinue | Select-Object -First 3 | ForEach-Object {
                if (-not $_.PSIsContainer) { Get-Content $_.FullName -TotalCount 5 -ErrorAction SilentlyContinue | Out-Null }
            }
        }
    }
    # ...and save one to the first writable share
    foreach ($s in @('Finance','Sales','HR','IT','Engineering','Shared','Public','Company','Scripts')) {
        $p = "\\$fs\$s"
        if (Test-Path $p) {
            $doc = Join-Path $p ("worklog_{0}_{1}.txt" -f $who, (Get-Date -Format HHmmss))
            try {
                "Worklog for $who at $(Get-Date -Format o)" | Out-File -FilePath $doc -Encoding ascii -ErrorAction Stop
                Start-Sleep -Seconds 1
                Get-Content $doc -ErrorAction SilentlyContinue | Out-Null
                Remove-Item $doc -Force -ErrorAction SilentlyContinue
                break
            } catch { }
        }
    }

    # 3) A simple read query against SQL01 (integrated auth = this user's Kerberos context)
    try {
        $cn = New-Object System.Data.SqlClient.SqlConnection
        $cn.ConnectionString = "Server=$sql;Database=master;Integrated Security=SSPI;Connect Timeout=5;Encrypt=False"
        $cn.Open()
        $cmd = $cn.CreateCommand()
        $cmd.CommandText = 'SELECT TOP 1 name FROM sys.databases ORDER BY database_id'
        $cmd.ExecuteScalar() | Out-Null
        $cn.Close()
    } catch { }

    # 4) An intranet GET to WEB01
    try { Invoke-WebRequest -Uri $web -UseBasicParsing -TimeoutSec 8 | Out-Null } catch { }
}
exit 0
