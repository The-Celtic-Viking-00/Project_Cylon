# Phase 13 Stage B: new servers (Block 13.4), 2026-12-14

Five new hosts for the made-up company Fabrikam (lab.local). No public IPs, IMDSv2 required, encrypted gp3 disks.
Every person, document and database row is fictional.

| Host | Instance | Type · OS | Subnet / zone | Group | IP | What it runs |
| --- | --- | --- | --- | --- | --- | --- |
| FS01 | i-REDACTED | t3.medium · Windows Server 2022 | Private-Corp (servers) | Servers-SG | 10.0.2.40 | 8 department shares + Public, NTFS rights from DL_Share_<Dept>_RW, 198 fictional docx/xlsx/txt |
| SQL01 | i-REDACTED | t3.medium · Windows Server 2022 | Private-Corp (servers) | Servers-SG | 10.0.2.41 | SQL Server Express (free; the 2022 bootstrapper link installed 2025 RTM 17.0.1000.7, as its 17069 event shows) as LAB\svc_sql on TCP 1433, Windows auth only, login audit on, Fabrikam_Ops (200 customers, 80 payroll rows) |
| WS02 | i-REDACTED | t3.medium · Windows Server 2022 Desktop | Corp-Workstations | Workstations-SG | 10.0.3.20 | second "workstation" |
| WEB01 | i-REDACTED | t3.small · Ubuntu 24.04 | Corp-DMZ | DMZ-SG | 10.0.4.10 | nginx intranet + staff directory app (/directory/, /directory/api) |
| VULN01 | i-REDACTED | t3.medium · Ubuntu 24.04 | Corp-Vuln | Vuln-SG | 10.0.5.10 | Docker: httpd 2.4.49 (CVE-2021-41773) :8081, Solr 8.11.0 Log4Shell :8983, Jenkins 2.441 (CVE-2024-23897) :8082, Tomcat 8.0 manager tomcat/tomcat :8083 |

## How each was built (files here)

Kit copied into the repo 2026-12-14 from the Mac's `netvis/smb/`; `linux-logging.sh` is `linux-logging.tmpl.sh` with
the repo's `90-cylon.conf`, `40-cylon-audit.conf`, `cylon-fwlog.sh`/`.service` and `files/lab-exec.rules` filled in
as base64 (not kept here: it only repeats those files).

- `odj-provision.ps1` (DC01): offline domain join. Pre-creates FS01 and SQL01 in OU=Servers and WS02 in OU=Workstations
  under OU=Fabrikam; each join blob goes only to SSM SecureString `/cylon-lab/tmp/odj-<HOST>`.
- `win-firstboot.ps1` (user data, HOSTNAME replaced): DNS to DC01 (10.0.2.10, then VPC DNS), reads its own blob,
  `djoin /requestODJ`, deletes the parameter. The reboot from user data did not happen under EC2Launch v2, so the
  three hosts were rebooted with `reboot-instances`; all three joined (nltest: secure channel to DC01).
- Roles: CylonLab-FS01/SQL01/WS02-Role (SSM core + read/delete of their own join blob; SQL01 also reads
  `/cylon-lab/ad/svc_sql`). The Linux hosts reuse ThreatHunt-EC2-SSM-Profile (SSM core only).
- Windows logging comes from the domain GPOs (Fabrikam - Endpoint Logging, Audit and Logging): Sysmon and the
  Cylon forwarder were running on all three after the join reboot, and their events reach CYLON01 on 5515.
- `linux-logging.sh` (WEB01, VULN01): the same kit as LNX01, built from the repo files in `files/`
  (90-cylon.conf, 40-cylon-audit.conf, cylon-fwlog), auditd execve + identity watches to local6.
- `web01-setup.sh`: nginx, the directory app (Python stdlib, DynamicUser), access/error logs via imfile
  (`nginx-access`, `nginx-error`, local5).
- `vuln01-setup.sh`: docker.io, logs to syslog (`docker-<container>`, local4), the four vulhub images.
  After the pulls the Corp-Vuln-Subnet route table (rtb-REDACTED) lost its 0.0.0.0/0 → NAT route (09:17:38Z);
  the S3 prefix route stays. VULN01 can no longer reach the internet, and so SSM no longer reaches it either
  (no SSM interface endpoints: those cost about $22 a month for three). Its logs still reach CYLON01 inside the VPC.
  To manage it again for a while: `aws ec2 create-route --route-table-id rtb-REDACTED
  --destination-cidr-block 0.0.0.0/0 --nat-gateway-id nat-REDACTED`, then delete the route again.
- `fs01-setup.ps1`, `sql01-setup.ps1`: shares and documents; SQL Server install (bootstrapper and package
  signature checked: Microsoft), static port 1433, AuditLevel 3, database and logins (GG_Finance reads all,
  GG_Sales reads Customers).

## Undo

Terminate the five instances (their disks go with them), delete the three CylonLab-*-Role roles and profiles,
remove the computer objects FS01, SQL01, WS02 from AD, and put the Vuln route back (above).

## Cost

Running per hour, on-demand us-east-2: see the Phase 13 report (full lab about $0.89 an hour with the NAT gateway).
Stopped, the five new disks (210 GB gp3) cost about $17 a month.
