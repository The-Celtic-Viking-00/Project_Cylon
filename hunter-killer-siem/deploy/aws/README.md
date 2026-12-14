# Cylon on AWS: the CYLON01-SIEM deployment kit

How Cylon runs in the ThreatHunt lab (us-east-2) and how every lab log source reaches it. None of this
changes the SIEM's code: Cylon still listens on 127.0.0.1 only (it has no login). The pieces below carry logs
to it and let you reach its pages through a tunnel.

```
 Linux lab VMs ── rsyslog, RFC 5424, TCP 514 ──┐
                                               ├─► CYLON01 rsyslog relay ─► 127.0.0.1:5514 Cylon listener ─► inbox/NIX_SYSTEM
 DC01, WS01 ──── event XML lines, TCP 5515 ────┘        ├─► staging/WINEVTLOG/<minute>-<ip>.xml ─► feeder ─► inbox/WINEVTLOG
                + pfirewall.log lines (Phase 12)       └─► staging/WINDOWS_FIREWALL/<minute>-<ip>.log ─► feeder ─► inbox/WINDOWS_FIREWALL
 S3: CloudTrail, VPC flow, Route 53 Resolver query logs ── aws s3 sync (feeder, every 5 min) ───────► inbox/AWS_*
 Your Mac ── cylon-tunnel.sh (SSM port forward) ─► 127.0.0.1:8000 on CYLON01
```

## The VM

| | |
|---|---|
| Instance | `CYLON01-SIEM`: t4g.small, Ubuntu 24.04 arm64, 20 GB encrypted gp3, IMDSv2 required |
| Network | `Private-Corp-Subnet` of `ThreatHunt-Lab-VPC`, 10.0.2.60, no public IP (outbound via the lab's NAT) |
| Security group | `CYLON01-SG`: TCP+UDP 514 and TCP 5515 from `Corp-Internal-SG` and `Attacker-SG` only. No web port. |
| Role | `CYLON01-Role`: `AmazonSSMManagedInstanceCore`, plus `s3:ListBucket` / `s3:GetObject` on the two log buckets (and on the bucket holding the code tarball while you deploy) |

## Files

### `vm/` (on CYLON01)

| File | Goes to | What it does |
|---|---|---|
| `setup.sh` | run as root | Installs Python 3.12, rsyslog and the AWS CLI, makes the `cylon` user and `/var/lib/cylon/...`, unpacks the code into `/opt/cylon/app`, makes the venv, fetches GeoIP with `scripts/get_geoip.py`, installs everything below and starts it. Safe to run again. Needs `CYLON_TARBALL=s3://.../cylon.tar.gz` (a `git archive` of this repo). |
| `cylon.env` | `/etc/cylon/cylon.env` | Cylon's settings (folders, rules, `HK_SYSLOG_TZ=UTC`). No secrets. GeoIP lines are added by `setup.sh`. |
| `cylon.service` | `/etc/systemd/system/` | `python -m hunter_killer serve` as `cylon`, sandboxed (`ProtectSystem=strict`, writes only `/var/lib/cylon`). |
| `10-cylon.conf` | `/etc/rsyslog.d/` | The relay. 514 (TCP/UDP) → Cylon's listener on 127.0.0.1:5514 as RFC 5424; 5515 (TCP) → one Windows file per sender per minute in `/var/lib/cylon/staging/WINEVTLOG/`, and every line that is not event XML (pfirewall.log text, Phase 12) to `/var/lib/cylon/staging/WINDOWS_FIREWALL/`, each after a `#Sender: <ip>` line with the address that really connected (P12-fix: Cylon maps it to `observer.ip`, so a row that claims DC01 but came from another machine shows it); a `#Sender:` line a machine sends itself is dropped. Octet-counted framing is off on 5515: a pfirewall row starts with its date, which rsyslog would otherwise read as a frame length and swallow what follows; this VM's own `auth`/`authpriv` → the listener too. |
| `rsyslog.conf.first-line` | top of `/etc/rsyslog.conf` | `global(maxMessageSize="64k")`, so large Windows events fit. |
| `apparmor-local-usr.sbin.rsyslogd` | `/etc/apparmor.d/local/usr.sbin.rsyslogd` | Lets rsyslog write the staging folder. |
| `feeder.sh` | `/opt/cylon/feeder.sh` | Every minute: moves finished Windows event and firewall files into the inbox. Every 5 minutes: `aws s3 sync` of today's and yesterday's CloudTrail, VPC flow and Route 53 Resolver query log files (Phase 11) into `/var/lib/cylon/mirror`, then hands new files to the inbox (remembered in `/var/lib/cylon/state/*.done`). `feeder.sh backfill N` fetches the last N days once. |
| `cylon-feeder.service`, `cylon-feeder.timer` | `/etc/systemd/system/` | Run the feeder every minute as `cylon`. |

### `lab/` (on the lab machines)

| File | Goes to | What it does |
|---|---|---|
| `90-cylon.conf` | `/etc/rsyslog.d/` on ATK01, KALI01, LNX01, SIEM01 | Forwards all syslog to 10.0.2.60:514 over TCP as RFC 5424, with a disk-backed queue. (Install `rsyslog` first where it is missing, as on Kali.) |
| `forward.ps1` | `C:\ProgramData\Cylon\` on DC01, WS01 | Sends new events from Security, System, Application, PowerShell, Sysmon, Defender, Directory Service, DNS Server, Task Scheduler and RDP session logs as one `ToXml()` per line to 10.0.2.60:5515. Phase 12 adds the Firewall, DNS Client (3006 and 3008 only), NTLM, SMB client and server security, RDP RemoteConnectionManager, WinRM, BITS, WMI-Activity and DNS Server audit channels, and the new lines of `pfirewall.log` (after a `#Computer:` line and the file's `#Fields:` line), bookmarked by byte offset and the file's NTFS ID (`fsutil file queryfileid`): when Windows rotates the log to `pfirewall.log.old`, the rows written to it since the last run are sent first, then the new file from its start (P12-fix). Bookmarks (`bookmarks.json`) advance only after a send succeeds; the first run sends the last 24 hours. Security 5158 (port bind) is left out since the domain audit GPO (13.3): DC01 wrote 17,537 in 10 minutes. Windows PowerShell 800 is left out since 13.12 (4103 records the same pipeline). On Fabrikam servers and workstations the GPO's startup script keeps it up to date from `\\lab.local\NETLOGON\Cylon\`. |
| `40-cylon-audit.conf` | `/etc/rsyslog.d/` on ATK01, KALI01, LNX01, SIEM01 | Sends audit records (facility local6) to Cylon only, with their own queue (Phase 10, 2026-12-13). Also set `/etc/audit/plugins.d/syslog.conf` to `active = yes` and `args = LOG_INFO LOG_LOCAL6` (package `audispd-plugins`), then `kill -HUP $(pidof auditd)`. They arrive as APP-NAME `audispd` |
| `40-cylon-wazuh.conf` | `/etc/rsyslog.d/` on SIEM01 | Reads Wazuh's `alerts.json` with imfile and sends each alert to Cylon as APP-NAME `wazuh-alerts` (Phase 10). Also: `global(maxMessageSize="64k")` as the first line of `/etc/rsyslog.conf`, and `usermod -aG wazuh syslog`. Not the manager's `syslog_output`: it sends only over UDP, and alerts reach about 12 KB |
| `install-forwarder.ps1` | run as Administrator | Locks `C:\ProgramData\Cylon` to SYSTEM and Administrators, copies `forward.ps1`, and registers the scheduled task `Cylon Event Forwarder` (every minute, as SYSTEM, one run at a time). |
| `cylon-fwlog.sh`, `cylon-fwlog.service` | `/usr/local/sbin/`, `/etc/systemd/system/` on ATK01, KALI01, LNX01, SIEM01 | Network visibility (2026-12-13): iptables `LOG` rules for every NEW inbound and outbound connection (and INVALID inbound), rate-capped at 20/s, never dropping anything. The kernel lines reach Cylon through `90-cylon.conf` as `kernel_firewall` NETWORK_CONNECTION events with prefix `[CYLON-FW NEW IN]`/`[CYLON-FW NEW OUT]`. `systemctl enable --now cylon-fwlog`; undo with `systemctl disable --now cylon-fwlog`. |
| `suricata-setup.sh` | run as root on LNX01 and ATK01 | Network visibility: installs Suricata from Ubuntu's archive with ET Open rules (`suricata-update`), sets the capture interface, `HOME_NET` = `10.0.2.0/24` (the attacker subnet counts as external), the `low` detect profile (about 600 MB RSS) and community-id. Ships `eve.json` (all but `stats`) to Cylon as APP-NAME `suricata-eve` (`/etc/rsyslog.d/41-cylon-suricata.conf`, 64 KB messages) and adds it to the Wazuh agent (alerts become Wazuh rule 86601). Backs up every file it changes with a `.bak-<time>` suffix. Cylon routes them to its Suricata parser (Phase 12). |
| `42-cylon-zeek.conf` | `/etc/rsyslog.d/` on LNX01 | Block 12.8: Zeek's JSON logs (`conn`, `dns`, `http`, `ssl`, `ssh`, `notice`, `weird`) to Cylon, one APP-NAME `zeek-<log>` per file, over TCP with a disk queue. With `zeek-local.zeek.cylon`, `zeek.service` and `cron.d-zeekctl`: see `install-zeek-velociraptor.md`. |
| `43-cylon-velociraptor.conf` | `/etc/rsyslog.d/` on SIEM01 | Block 12.9: the rows `Custom.Cylon.Rows.yaml` (server event artifact: process and socket lists every hour since 13.12, listening UDP sockets dropped) writes, to Cylon as APP-NAME `velociraptor-rows`; `logrotate-velociraptor-cylon` rotates the file. |
| `win-netvis.ps1` | run as Administrator on DC01, WS01 | Network visibility, audit only: Filtering Platform Connection (5156/5157, parsed as NETWORK_CONNECTION) and Packet Drop (5152) auditing, MPSSVC rule changes, Security log 1 GB, the firewall drop log file, NTLM auditing, and enables the DNS-Client, SMB, WinRM, NTLM, BITS, WMI-Activity, RDP RemoteConnectionManager and Firewall channels; adds them to an installed `forward.ps1` (backups beside each file). Copying the Phase 12 `forward.ps1` afterwards replaces that edit. |
| `logging-fixes/` | DC01, WS01, SIEM01, CYLON01 | Block 12.12 (2026-12-13): audit policy for 4625, account and group changes and share access, and Sysmon 10 for LSASS access on DC01 and WS01 (`apply-logging-fixes.ps1`, `sysmon-processaccess.xml`); auditd with the lab's rules on SIEM01 and CYLON01 (`install-auditd.sh`, `lab-exec.rules`, CYLON01's own `40-cylon-audit.conf.CYLON01`). Steps, checks and undo: `logging-fixes/install-steps.md`. |
| `firewall/` | the VPC's security groups | Block 13.1b (2026-12-14): each host in its zone's group (DC01, LNX01, FS01, SQL01 `Servers-SG`; WS01, WS02 `Workstations-SG`; SIEM01 `Mgmt-SG`; WEB01 `DMZ-SG`; VULN01 `Vuln-SG`), CYLON01-SG open to every zone group for 514 and 5515; `install-steps.md` (rules and proofs), `undo.sh` (read its caution first) |
| `smb/servers/` | DC01 and the five new hosts | Block 13.4 (2026-12-14): FS01, SQL01, WS02, WEB01, VULN01; `README.md` has every host, how it was built and how to undo |
| `smb/weaknesses/` | DC01, FS01, SQL01, WS01, WS02 | Block 13.5 (2026-12-14): nine seeded weaknesses, each with the Windows event it leaves; `README.md` lists them and their undo. No password in any file (SSM SecureString `/cylon-lab/weak/`) |
| `noise-tuning/` | CYLON01, SIEM01, the domain, the trail | Block 13.12 (2026-12-14, Don's card "Apply the recommended set"): drops PowerShell 800, empty auditd EOE markers, CYLON01's feeder helpers in auditd (`05-cylon-quiet.rules`), Sysmon 1 for Wazuh's auditpol/net and EC2Launch's route.exe (`sysmon-processcreate-exclude.xml`), CloudTrail S3 data events by CYLON01-Role (`cloudtrail-selectors.json`), and runs the Velociraptor lists hourly. Steps, checks and undo: `noise-tuning/install-steps.md`. |

### `cylon-tunnel.sh` (on your Mac)

Opens Cylon at http://127.0.0.1:8000 through an SSM port forward (starts the VM if it is stopped). Needs the
Session Manager plugin (`brew install --cask session-manager-plugin`) and `aws login --profile agent-toolkit`.
The local port must be 8000: Cylon's Host guard refuses any other port with 400, so the script refuses too.

## Route 53 Resolver query logging (Phase 11)

Every DNS lookup made inside `ThreatHunt-Lab-VPC` (Kali included) goes to the VPC flow bucket, which the feeder
already reads. Cost: AWS charges only for the destination; S3 storage of a lab's lookups is cents a month.

```
aws route53resolver create-resolver-query-log-config --name cylon-dns-queries \
  --destination-arn arn:aws:s3:::threathunt-vpcflow-ACCOUNT_ID \
  --creator-request-id cylon-dns-queries-1 --region us-east-2
aws route53resolver associate-resolver-query-log-config \
  --resolver-query-log-config-id <rqlc-id from above> --resource-id <ThreatHunt-Lab-VPC id> --region us-east-2
```

AWS adds the log delivery statement to the bucket policy itself (as for the flow logs). Files arrive under
`AWSLogs/ACCOUNT_ID/vpcdnsquerylogs/<vpc-id>/YYYY/MM/DD/` as gzipped JSON lines, a few minutes after the
lookups; check that `CYLON01-Role`'s `s3:GetObject` covers that prefix (it is granted per bucket). On the VM, `install -d -o cylon -g cylon -m 0750
/var/lib/cylon/inbox/AWS_ROUTE_53` once (new installs get it from `setup.sh`). Undo:
`disassociate-resolver-query-log-config`, then `delete-resolver-query-log-config`.

## GuardDuty findings (Phase 13, Block 13.10)

GuardDuty (detector in us-east-2) exports each finding to `cylon-guardduty-findings-ACCOUNT_ID` (SSE-KMS with
`alias/cylon-guardduty`) under `AWSLogs/ACCOUNT_ID/GuardDuty/us-east-2/YYYY/MM/DD/<uuid>.jsonl.gz`, one gzipped
JSON line per finding. `CYLON01-Role` lists and reads the bucket (through the S3 gateway endpoint only, by the bucket
policy) and may `kms:Decrypt` with that key; CloudTrail skips its reads (noise tuning, 13.12). `feeder.sh` syncs
today's and yesterday's prefix into `inbox/GUARDDUTY/`, parsed by `parsers/guardduty.py`. On the VM, `install -d -o
cylon -g cylon -m 0750 /var/lib/cylon/inbox/GUARDDUTY` once (new installs get it from `setup.sh`). GuardDuty's test
findings carry `service.additionalInfo.sample = true`; archive them in GuardDuty after a test.

## Network detail (Phase 12)

Free sources, turned on from the Mac session on 2026-12-13 (the scripts it ran are in `lab/`: `cylon-fwlog.sh` and
`cylon-fwlog.service`, `suricata-setup.sh`, `win-netvis.ps1`, as listed in the table above):

- Windows (DC01, WS01): `auditpol` turns on Filtering Platform Packet Drop and Connection auditing (Security
  5152, 5156, 5157), firewall logging of dropped and allowed packets to `pfirewall.log`, and the channels above.
- Linux (ATK01, KALI01, LNX01, SIEM01): iptables rules that only LOG (nothing is dropped), kept by the
  `cylon-fwlog` systemd unit; Cylon reads them as kernel firewall lines.
- Suricata with the ET Open rules on LNX01 and ATK01: rsyslog `imfile` reads `eve.json` and sends each record
  (not `stats`) as APP-NAME `suricata-eve`; Cylon routes those lines to its Suricata parser.
- A second VPC flow log with every version 5 field, at 1-minute aggregation (`fl-REDACTED`).
  The original 10-minute S3 flow log (`fl-REDACTED`) still runs, so each flow is stored twice until one
  of them is deleted.
- Zeek on LNX01 and Velociraptor's `Custom.Cylon.Rows` (both 2026-12-13, `lab/install-zeek-velociraptor.md`).

To deploy the Phase 12 kit: copy `forward.ps1` to DC01 and WS01 (or run `install-forwarder.ps1` again), and on
CYLON01 install `10-cylon.conf` and `feeder.sh`, `install -d -o syslog -g cylon -m 2770
/var/lib/cylon/staging/WINDOWS_FIREWALL`, `install -d -o cylon -g cylon -m 0750 /var/lib/cylon/inbox/{WINDOWS_FIREWALL,SURICATA_EVE}`,
then `rsyslogd -N1` and `systemctl restart rsyslog`.

Zeek and Velociraptor (Blocks 12.8 to 12.11): **deployed 2026-12-13** on Don's "deploy bro and velociraptor".
Zeek runs on LNX01 and Velociraptor's server event artifact `Custom.Cylon.Rows` on SIEM01; every step, and how to
undo it, is in `lab/install-zeek-velociraptor.md`. The files: `lab/zeek-local.zeek.cylon`, `lab/zeek.service`,
`lab/cron.d-zeekctl`, `lab/42-cylon-zeek.conf` (one `zeek-<log>` tag per log), `lab/Custom.Cylon.Rows.yaml`,
`lab/logrotate-velociraptor-cylon` and `lab/43-cylon-velociraptor.conf` (tag `velociraptor-rows`), as installed. Files can also be dropped in
`/var/lib/cylon/inbox/BRO_JSON` (named after the log: `conn.log`, `dns.log`) or `inbox/VELOCIRAPTOR`; on an
existing VM make them once with `install -d -o cylon -g cylon -m 0750 /var/lib/cylon/inbox/{BRO_JSON,VELOCIRAPTOR}`.
The first real lines may need parser fixes.

## Notes

- Program names: rsyslog's `RSYSLOG_ForwardFormat` writes the tag as `%syslogtag:1:32%`, which cut
  `amazon-ssm-agent.amazon-ssm-agent` (33 characters) and its colon, so Cylon could not read those lines. Both
  hops use `RSYSLOG_SyslogProtocol23Format` (RFC 5424, APP-NAME up to 48 characters) since 2026-12-13.
- Stopping CYLON01 loses nothing from Linux (the queues hold it) or Windows (bookmarks); S3 files are fetched
  on the next run for today and yesterday (use `feeder.sh backfill N` after a longer stop).
- Undo the Phase 10 shipping: restore each `*.bak-20261213T081248Z`, delete the two `40-cylon-*.conf`, run
  `gpasswd -d syslog wazuh` on SIEM01, restart rsyslog and `kill -HUP $(pidof auditd)`.
- Volume while the lab runs: auditd about 155k records a day on ATK01 and 97k on LNX01 (the `exec_cmd` rule),
  Wazuh about 5k alerts a day.
- Retention: Cylon's defaults (30 days of events, 90 days of raw files) on a 20 GB disk.
