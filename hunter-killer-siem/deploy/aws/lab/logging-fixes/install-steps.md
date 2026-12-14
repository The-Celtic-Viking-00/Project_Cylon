# Logging fixes (2026-12-13)

Turns on the Windows events and Linux audit records Cylon was missing for attack detection. Audit-only: nothing
here blocks or changes traffic. Every changed file is backed up first with a `.bak-<UTC time>` suffix.

| Host | What changes | Events it adds |
|---|---|---|
| DC01, WS01 | Audit policy (local `auditpol`, no GPO overrides it) | 4625 failed logon; 4720/4722/4726/4738 account changes; 4728/4729/4732/4733 group changes; 5140 share access; 5145 detailed share access (failures only on DC01, which is busy with SYSVOL reads) |
| DC01, WS01 | Sysmon `ProcessAccess` rule (`sysmon-processaccess.xml`) | Sysmon 10 when a process opens `lsass.exe` (T1003.001), minus the usual benign readers |
| SIEM01, CYLON01 | auditd + syslog plugin + `lab-exec.rules` | execve of every program; writes to `/etc/passwd`, `/etc/shadow`, `/etc/sudoers` |

`forward.ps1` needs no change: it already forwards the whole Security and Sysmon channels.

## Windows (DC01, WS01), as Administrator

```
$b = [Convert]::ToBase64String([IO.File]::ReadAllBytes('sysmon-processaccess.xml'))
.\apply-logging-fixes.ps1 -PaB64 $b
```

The script saves the audit policy to `C:\ProgramData\Cylon\auditpol-bak-<ts>.csv` and the Sysmon config to
`C:\lab\sysmonconfig.xml.bak-<ts>`, then replaces the config's empty `ProcessAccess` include group (it must be
found exactly once, or the script stops) and reloads Sysmon. It prints the new audit settings and Sysmon's
`ProcessAccess` rules to check.

Undo: `auditpol /restore /file:<backup.csv>` and `Sysmon64.exe -c <sysmonconfig.xml.bak-<ts>>`.

## Linux (SIEM01, CYLON01), as root

```
install-auditd.sh "$(base64 -w0 lab-exec.rules)" "$(base64 -w0 <conf>)"
```

`<conf>` is `../40-cylon-audit.conf` on SIEM01 (sends to 10.0.2.60:514, like ATK01, LNX01 and KALI01) and
`40-cylon-audit.conf.CYLON01` on CYLON01 (sends to its own listener at 127.0.0.1:5514). The audit rules watch
nothing under `/var/lib/cylon` or rsyslog's files, so Cylon's own writes do not loop back as audit records.
Records arrive as APP-NAME `audispd` and Cylon's auditd sub-parser reads them (Phase 10). As planned in Block
10.10, records are not joined: an `execve` gives `PROCESS_LAUNCH` (`SYSCALL`, `EXECVE`) and `PROCESS_UNCATEGORIZED`
(`PROCTITLE`), while its `CWD`, `PATH`, `BPRM_FCAPS` and `EOE` records, and cron's PAM records (`USER_ACCT`,
`CRED_*`, `USER_START`, `USER_END`, `LOGIN`), stay `GENERIC_EVENT` (about 60% of records, as on LNX01 and ATK01).
`additional.audit_event_id` finds the other records of one event.

Volume seen on 2026-12-13: SIEM01 about 7 records a minute, CYLON01 about 55 to 60 a minute (most from the
feeder timer's `aws s3 sync`).

Undo: `rm /etc/audit/rules.d/lab-exec.rules /etc/rsyslog.d/40-cylon-audit.conf`, restore
`/etc/audit/plugins.d/syslog.conf.bak-<ts>`, `augenrules --load`, `service auditd restart`,
`systemctl restart rsyslog`.

## Check

Harmless test events only (no LSASS dumping): a wrong password for a test account (4625), create, enable, change,
add to a group, remove and delete a throwaway account (4720 to 4733), open `\\DC01\SYSVOL` (5140, 5145), and on
Linux run any command (execve). WS01 is in WORKGROUP, not the domain, so its logons never reach DC01: test 4625 on
each host itself. The only Sysmon 10s seen on 2026-12-13 were Microsoft Edge Update reading LSASS with `0x1000`
(benign, not excluded). In Cylon (CYLON01's own records carry its host name `ip-10-0-2-60`):

```
metadata.event_type = "USER_LOGIN" AND security_result.action = "BLOCK"
metadata.event_type = "PROCESS_OPEN" AND target.process.file.full_path = /lsass\.exe$/ nocase
metadata.event_type = "USER_RESOURCE_ACCESS"
principal.hostname = "ip-10-0-2-60" AND metadata.event_type = "PROCESS_LAUNCH"
```
