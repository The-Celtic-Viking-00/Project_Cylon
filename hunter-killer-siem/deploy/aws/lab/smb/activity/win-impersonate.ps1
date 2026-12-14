# win-impersonate.ps1  (Block 13.7 helper)
# Invoke-AsLabUser: log a lab user on with a genuine interactive logon (EventID 4624 LogonType 2)
# and run a scriptblock under that user's security context, so SMB/SQL/etc. authenticate as the
# user (Kerberos). Runs as SYSTEM (the scheduled-task principal); SYSTEM may call LogonUser but
# NOT CreateProcessWithLogonW, which is why this impersonates in-process rather than spawning a
# child. The user's password is read from SSM via the host's instance role and never printed.
function Invoke-AsLabUser {
    param(
        [Parameter(Mandatory=$true)][string]$User,
        [Parameter(Mandatory=$true)][scriptblock]$Action,
        [string]$Domain    = 'LAB',
        [string]$Region    = 'us-east-2',
        [string]$SsmPrefix = '/cylon-lab/ad'
    )
    Import-Module AWSPowerShell -ErrorAction SilentlyContinue
    if (-not (Get-Command Get-SSMParameter -ErrorAction SilentlyContinue)) {
        Import-Module AWS.Tools.SimpleSystemsManagement -ErrorAction SilentlyContinue
    }
    $pw = (Get-SSMParameter -Name "$SsmPrefix/$User" -WithDecryption $true -Region $Region).Value
    if ([string]::IsNullOrWhiteSpace($pw)) { throw "no SSM secret for $User" }

    if (-not ([System.Management.Automation.PSTypeName]'Cylon.Native').Type) {
        Add-Type -Namespace Cylon -Name Native -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
public static extern bool LogonUser(string u, string d, string p, int lt, int lp, out System.IntPtr t);
[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool CloseHandle(System.IntPtr h);
'@
    }

    $tok = [IntPtr]::Zero
    # 2 = LOGON32_LOGON_INTERACTIVE, 0 = default provider -> produces a 4624 LogonType 2.
    $ok = [Cylon.Native]::LogonUser($User, $Domain, $pw, 2, 0, [ref]$tok)
    $pw = $null
    if (-not $ok) {
        $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw ("LogonUser failed for ${Domain}\${User}: " + [ComponentModel.Win32Exception]::new($code).Message)
    }
    try {
        $safe = New-Object Microsoft.Win32.SafeHandles.SafeAccessTokenHandle($tok)
        [System.Security.Principal.WindowsIdentity]::RunImpersonated($safe, [System.Action]$Action)
    } finally {
        [Cylon.Native]::CloseHandle($tok) | Out-Null
    }
}
