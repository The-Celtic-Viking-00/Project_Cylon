# Cylon SMB lab (Phase 13)

A small-business network in AWS (us-east-2), built so Cylon has realistic logs to hunt through. It
is a Windows Active Directory domain (`lab.local`) with workstations, servers, a DMZ web server, a
deliberately vulnerable box, packet sensors, and simulated day-to-day user activity. Nothing
vulnerable is reachable from the internet, and no real credentials live in any file — every lab
password is kept in AWS SSM Parameter Store as a SecureString under `/cylon-lab/`.

> Costs money while running. Bring the lab up only when you are using it (see **On/off** below). A
> `$100/month` AWS Budget (`cylon-lab-monthly-100`) emails Don at 80% and 100%.

## Zones (one subnet each, VPC `10.0.0.0/16`)

| Zone | CIDR | What lives there |
|------|------|------------------|
| Public-Attacker | 10.0.1.0/24 | Red-team boxes (ATK01, KALI01). Has the internet gateway + NAT. |
| Private-Corp (servers) | 10.0.2.0/24 | DC, file/SQL servers, the SIEMs. |
| Corp-Workstations | 10.0.3.0/24 | End-user workstations. |
| Corp-DMZ | 10.0.4.0/24 | The intranet web server. |
| Corp-Vuln | 10.0.5.0/24 | The vulnerable box. **Its NAT route is removed**, so it cannot reach the internet (or be reached through it). |
| Corp-Mgmt | 10.0.6.0/24 | The network sensor. |

Each zone has its own security group; the zone firewall (Block 13.1b) only allows the flows a real
SMB network needs, and denied flows are logged (VPC flow logs show them as `BLOCK`).

## Hosts

| Host | IP | Zone | Role |
|------|----|------|------|
| ATK01 | 10.0.1.10 | Attacker | Red-team box |
| KALI01 | 10.0.1.20 | Attacker | Kali Linux |
| DC01 (`EC2AMAZ-VAFPAEE`) | 10.0.2.10 | Servers | Domain controller + DNS for `lab.local` |
| WS01 | 10.0.2.20 | Servers | Domain-joined workstation |
| LNX01 | 10.0.2.30 | Servers | Linux target; host Zeek + Suricata |
| FS01 | 10.0.2.40 | Servers | File server (department shares) |
| SQL01 | 10.0.2.41 | Servers | SQL Server Express |
| SIEM01 | 10.0.2.50 | Servers | Wazuh + Velociraptor server |
| CYLON01 | 10.0.2.60 | Servers | **Cylon itself** (always on) |
| WS02 | 10.0.3.20 | Workstations | Workstation |
| WEB01 | 10.0.4.10 | DMZ | Intranet web server (nginx) |
| VULN01 | 10.0.5.10 | Vuln | Known-CVE containers (vulhub) |
| NSM01 | 10.0.6.10 | Mgmt | Packet sensor (Zeek + Suricata) |

`asset-labels.csv` (next to this file) lists every host for Cylon's Phase 8 asset enrichment; point
`HK_ASSETS_CSV` at it on CYLON01.

## Active Directory (`lab.local`)

About 89 users across department OUs (Executive, Finance, HR, IT, Sales, Marketing, Operations,
Engineering) plus Servers, Workstations, Service Accounts and Admins. Admin tiers: a few Domain
Admins, IT server admins, a helpdesk group with password-reset rights, and separate `adm-` accounts.
Service accounts for SQL, backup and web. GPOs push the audit policy, Sysmon and the Cylon forwarder,
so a new host ships logs from first boot.

## Seeded weaknesses (Block 13.5)

Nine deliberate weaknesses, each a known SMB attack path, and each leaving a log Cylon can hunt. The
configuration is in `weaknesses/`; the passwords are only in SSM (`/cylon-lab/weak/`).

| Weakness | What it is | The log it leaves |
|----------|-----------|-------------------|
| Kerberoastable `svc_web` | A service account with an SPN and a weak password; RC4 allowed | 4769 with `TicketEncryptionType` 0x17 |
| AS-REP roastable `joseph.hill` | Pre-auth not required | 4768 with pre-auth type 0 (needs a roasting client to fire live) |
| Password in a description | `tmp.helpdesk` had its password in the account description | 4720 / account attributes |
| Helpdesk over-reach | Helpdesk has `GenericAll` on the IT server-admins group | 5136 (directory object changed) |
| Unconstrained delegation | FS01 trusted for delegation | 4742 (computer account changed, UAC `0x2080`) |
| Open share with creds | FS01 `\\*\Scripts` readable by everyone, holds `map-drives.ps1` with `svc_backup`'s password | 5140 (a share was accessed) |
| SMB signing off | SQL01 does not require SMB signing | configuration; relay/traffic |
| Local-admin reuse | `itsupport` is a local admin with the same password on WS01 and WS02 | 4624 type 3 across both |
| Stale Domain Admin | `adm-rkeller` is an unused Domain Admin | membership (5136) / logons |

## Packet sensors (Block 13.6)

Windows hosts have no host-based packet sensor, so NSM01 in the management zone receives a **mirror**
of the traffic from DC01, WS01, WS02, FS01, SQL01 and WEB01 (AWS traffic mirroring; the sensor
decodes the VXLAN that carries it). Zeek and Suricata on NSM01 ship their JSON to Cylon over syslog
(`zeek-<log>`, `suricata-eve`). The mirror sessions bill while they exist, so `lab-up` creates them
and `lab-down` deletes them (see `../lab-onoff/`).

## Seed activity (Block 13.7)

So that an attack stands out from the quiet, the lab runs a simulated workday during weekday business
hours while the hosts are up: workstations log on and open files on FS01, query SQL01, browse the
WEB01 intranet and look up names; the helpdesk resets a user's password now and then. Linux cron adds
light web and SSH traffic. Scripts in `activity/`.

## On/off and undo

- **Up:** `../lab-onoff/lab-up.sh` — starts the core hosts and creates the six mirror sessions.
- **Down:** `../lab-onoff/lab-down.sh` — deletes the mirror sessions and stops every host except
  CYLON01.
- CYLON01 stays running so it keeps receiving its own and AWS-side logs; its feeder backfills the lab
  logs for the days the lab was off.
- **Undo (tear the lab down for good):** stop and terminate the instances, delete the mirror target
  and filter, delete the lab subnets/zone security groups, and delete the `/cylon-lab/` SSM
  parameters. Nothing here is managed by Terraform, so this is done by hand or with the AWS CLI.

## How Cylon sees it all

Every host ships to CYLON01 the same way: Windows events and Sysmon by the forwarder, Linux syslog
and auditd by rsyslog, Zeek/Suricata from the sensors, and the AWS-side logs (CloudTrail, VPC flow,
Route 53 DNS, GuardDuty) pulled from S3 by Cylon's feeder. All of it is normalized to UDM and
searchable with UDM Search. Hunt the weaknesses above by their event types and IDs — see
`docs/log-sources.md`.
