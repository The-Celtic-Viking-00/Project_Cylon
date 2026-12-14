# Logging fixes, 2026-12-13 (Windows audit, Sysmon 10, auditd on SIEM01 and CYLON01)

These steps turn on the missing Windows events and add auditd to the two security servers. No new detection rules and no new open ports.

## What changed on each host

| Host | Change | Backup |
|---|---|---|
| DC01 (10.0.2.10) | Audit policy: Logon S+F, User Account Mgmt S, Security Group Mgmt S, File Share S+F, Detailed File Share **F only** | `C:\ProgramData\Cylon\auditpol-bak-20261213T231824Z.csv` |
| DC01 | Sysmon: ProcessAccess (event 10) include rule for `\lsass.exe`, plus exclusions | `C:\lab\sysmonconfig.xml.bak-20261213T231824Z` |
| WS01 (10.0.2.20) | Audit policy: the same, but Detailed File Share **S+F** | `C:\ProgramData\Cylon\auditpol-bak-20261213T231824Z.csv` |
| WS01 | Sysmon: same ProcessAccess rule | `C:\lab\sysmonconfig.xml.bak-20261213T231824Z` |
| SIEM01 (10.0.2.50) | auditd 1:3.0.7 + audispd-plugins; `lab-exec.rules`; syslog plugin on (local6); `/etc/rsyslog.d/40-cylon-audit.conf` → 10.0.2.60:514 TCP RFC5424 | `/etc/audit/plugins.d/syslog.conf.bak-20261213T232110Z` |
| CYLON01 (10.0.2.60) | auditd 1:3.1.2 + audispd-plugins; same rules; `40-cylon-audit.conf` → 127.0.0.1:5514 RFC5424 | `/etc/audit/plugins.d/syslog.conf.bak-20261213T232112Z` |

`C:\ProgramData\Cylon\forward.ps1` was **not changed**. It forwards the whole Security and Sysmon/Operational channels; the only ID filter it has is for DNS-Client, so 4625, 4720–4767, 5140, 5145 and Sysmon 10 already pass.

The Windows audit settings are local (`auditpol`). No GPO sets these subcategories, and `gpupdate /force` left them in place.

## Files here

- `windows/apply-logging-fixes.ps1`: run as Administrator on each host. It backs up the audit policy and Sysmon config, sets the subcategories, swaps the empty ProcessAccess block for `sysmon-processaccess.xml`, and loads it. Pass the block as base64: `-PaB64 ([Convert]::ToBase64String([IO.File]::ReadAllBytes('sysmon-processaccess.xml')))`. It picks Detailed File Share by DomainRole: failure only on a domain controller (DC01), success and failure elsewhere (WS01).
  - Fixed after the run: Sysmon writes its banner to stderr, and with `$ErrorActionPreference='Stop'` that ended the script right after `sysmon -c`. The config had already loaded. The saved copy now runs Sysmon through `cmd /c ... 2>&1`.
- `windows/sysmon-processaccess.xml`: the block that replaced the empty `<ProcessAccess onmatch="include">` group (and its NOTE comment) in SwiftOnSecurity config v74.
- `linux/install-auditd.sh`: run as root on SIEM01 or CYLON01 with the right `40-cylon-audit.conf.<HOST>` next to it.
- `linux/lab-exec.rules`: copied as-is from LNX01: execve b64/b32 (key `exec_cmd`), watches on `/etc/passwd`, `/etc/shadow` (key `identity`) and `/etc/sudoers` (key `priv_esc`).
- `linux/40-cylon-audit.conf.SIEM01`, `linux/40-cylon-audit.conf.CYLON01`.
- `check_logging_fixes.py`: the read-only checker (run on CYLON01 with `/opt/cylon/venv/bin/python check_logging_fixes.py 20261213T2318 /root/cylon-lf`).

Sysmon config hash after the change: `A467DE5178D0351A9E08316FB29AC59D16E6244E8869C358DBACDD740675B56E` (before: `055FEBC600E6…`).

## How to undo each change

### Windows (DC01 and WS01, elevated PowerShell)

Audit policy:

```powershell
auditpol /restore /file:C:\ProgramData\Cylon\auditpol-bak-20261213T231824Z.csv
```

Sysmon:

```powershell
Copy-Item C:\lab\sysmonconfig.xml.bak-20261213T231824Z C:\lab\sysmonconfig.xml -Force
cmd /c "C:\Windows\Sysmon64.exe -c C:\lab\sysmonconfig.xml 2>&1"
```

### SIEM01 and CYLON01 (root)

Stop sending audit records to Cylon:

```bash
rm /etc/rsyslog.d/40-cylon-audit.conf && systemctl restart rsyslog
```

Put the syslog plugin back (use the host's own stamp: SIEM01 `20261213T232110Z`, CYLON01 `20261213T232112Z`):

```bash
cp /etc/audit/plugins.d/syslog.conf.bak-<STAMP> /etc/audit/plugins.d/syslog.conf
```

Remove the rules and auditd:

```bash
rm /etc/audit/rules.d/lab-exec.rules && augenrules --load
```

```bash
apt-get remove -y auditd audispd-plugins
```

`systemctl restart auditd` is refused by the unit; use `service auditd restart` if you only want to reload.

## Volume

auditd records per minute reaching Cylon (from the archive):

| Minute (UTC) | SIEM01 | CYLON01 |
|---|---|---|
| 23:21 (install) | 275 | 547 |
| 23:22 | 7 | 59 |
| 23:23 | 7 | 59 |
| 23:24 | 7 | 52 |
| 23:25 | 79 | 1,027 |
| 23:26 | 14 | 74 |
| 23:27 | 70 | 207 |
| 23:28 | 7 | 140 |

The quiet baseline is about 7 a minute on SIEM01 and 55–60 a minute on CYLON01. On CYLON01 that is the feeder timer (one run a minute, each with a handful of execs and their PATH/CWD/EOE companions). The spikes at 23:25 and 23:27–23:28 are my own checker runs over SSM, which ran Python and tar on CYLON01 and SIEM01. Nothing was trimmed.
