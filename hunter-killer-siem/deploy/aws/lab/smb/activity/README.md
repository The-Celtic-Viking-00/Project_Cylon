# Baseline activity (Block 13.7)

Benign, business-hours "normal day" activity for the lab, so attacks stand out against a realistic
baseline. Everything here is **lab only**, uses **fictional data**, logs on as **real lab accounts
whose passwords live in SSM** (`/cylon-lab/ad/<sam>`), and **never prints or stores a password**
anywhere but the SSM SecureString.

## Files

| File | Role |
|------|------|
| `win-impersonate.ps1` | Helper: `Invoke-AsLabUser` — `LogonUser(LOGON32_LOGON_INTERACTIVE)` (a genuine **4624 type 2**) + `WindowsIdentity.RunImpersonated`, so the workday runs in the user's Kerberos context. Password read from SSM via the host instance role; never printed. |
| `win-user-day.ps1` | WS01/WS02 workday (as SYSTEM, impersonating the primary user): DNS lookups, open+save a doc on an FS01 share, a read query to SQL01, an intranet GET to WEB01. |
| `win-helpdesk-reset.ps1` | DC01: a Helpdesk member resets one random OU=Users password (EventID **4724**) using `-Credential`, then writes the new password back to SSM. |
| `install-activity-windows.ps1` | Registers/removes the `CylonActivity-user` / `CylonActivity-helpdesk` scheduled task (principal **SYSTEM**, so no user password is stored in the task). |
| `linux-activity.sh` + `install-activity-linux.sh` | LNX01 cron: light curl to WEB01 (`10.0.4.10`) and a reach at VULN01 (`10.0.5.10`), plus an admin SSH to SIEM01 (`10.0.2.50`) with a generated ed25519 key. |

## What runs where (as proven 2026-12-14)

| Host | Task / principal | Primary identity |
|------|------------------|------------------|
| WS01 | `CylonActivity-user` (SYSTEM → impersonates) | `LAB\emily.rivera` |
| WS02 | `CylonActivity-user` (SYSTEM → impersonates) | `LAB\david.campbell` |
| DC01 | `CylonActivity-helpdesk` (SYSTEM, every 240 min) | acts as `LAB\richard.taylor` (Helpdesk group) |
| LNX01 | `cron.d/cylon-activity` (every 20 min) | root |

Why SYSTEM + impersonation (not a user-principal task): a task whose principal is the user yields a
type-4 (batch) logon, and `LocalSystem` cannot call `CreateProcessWithLogonW` (Access denied). So
the task runs as SYSTEM and uses `LogonUser` + `RunImpersonated`, which yields the real type-2
interactive logon and runs the resource access as the user — no password stored in the task.

## Scheduling (no 24/7 runtime)

Windows: at startup + every 30 min 08:00–18:00; Linux: cron every 20 min. All scripts self-gate to
**weekday 08:00–18:00 host-local**. Because the tasks live on the lab hosts, **`lab-down` (stops
hosts) makes them dormant** and **`lab-up` (starts hosts) brings activity back**. No extra wiring.

## Install / remove

Windows (SYSTEM via SSM; copy the `*.ps1` to a dir first, then):

```powershell
powershell -File install-activity-windows.ps1 -Mode user -Principal emily.rivera -SourceDir C:\CylonActivity
powershell -File install-activity-windows.ps1 -Mode helpdesk -Principal richard.taylor -SourceDir C:\CylonActivity -IntervalMinutes 240
powershell -File install-activity-windows.ps1 -Mode user -Principal x -SourceDir C:\CylonActivity -Remove
```

The scripts accept `-Force` to skip the business-hours gate (used only for a proof run).

Linux (root via SSM):

```bash
install-activity-linux.sh /tmp/linux-activity.sh    # prints PUBKEY: for SIEM01
install-activity-linux.sh --remove
```

Authorize the printed key on SIEM01 once: append it to `/home/ubuntu/.ssh/authorized_keys`.
NOTE: in the current lab the host→SIEM01 SSH is **blocked by the zone firewall** (Mgmt-SG does not
accept tcp/22 from Servers-SG); the curl web baseline works. Open 22 only if SSH telemetry is wanted.

## IAM

WS01/WS02/DC01 instance roles carry inline policy `CylonLab-ActivityReadADSecrets`
(`ssm:GetParameter[s]` on `arn:aws:ssm:us-east-2:ACCOUNT_ID:parameter/cylon-lab/ad/*`) so each
host can read its principal's password. DC01 also keeps its `ssm:PutParameter` (helpdesk writes the
new password back). Decryption uses the AWS-managed `alias/aws/ssm` key (implicit via SSM). No host
ever sees any password but its own principal's.
