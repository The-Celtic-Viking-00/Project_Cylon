# Zeek and Velociraptor in the lab: install steps (2026-12-13)

Done on Don's message "deploy bro and velociraptor" (22:08Z). Everything is free: no instance was resized,
no paid AWS service is used, no security group was changed and no port was opened to the internet.
Every changed file has a `.bak-<UTC time>` copy beside it.

## Zeek on LNX01 (i-REDACTED, 10.0.2.30, t3.small, 1.9 GB RAM)

LNX01 is the target, so it sees the attacks. Before: 678 MB available, no swap, Suricata, the Wazuh agent and
the Velociraptor client running. ATK01 had the memory but its disk was 95% full (464 MB free); SIEM01 sees only
its own traffic.

1. Swap, 1.5 GB (free; disk had 4.3 GB): `fallocate -l 1536M /swapfile`, `chmod 600`, `mkswap`, `swapon`,
   and `/swapfile none swap sw 0 0` in `/etc/fstab` (backup `fstab.bak-<time>`).
2. Zeek 9.0.2 from the openSUSE OBS repo (Ubuntu 22.04 has no zeek package):
   `deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /` in
   `/etc/apt/sources.list.d/security:zeek.list`, key from `.../xUbuntu_22.04/Release.key` (dearmored to
   `/etc/apt/trusted.gpg.d/security_zeek.gpg`), then
   `apt-get install --no-install-recommends zeek-core zeekctl` (installs under `/opt/zeek`).
   `apt-get update` needs `|| true`: the Wazuh 4.9 repo answers 403.
3. Configuration (backups `*.bak-<time>` beside each):
   - `/opt/zeek/etc/node.cfg`: `interface=ens5` (standalone).
   - `/opt/zeek/etc/networks.cfg`: `10.0.0.0/16  ThreatHunt-Lab-VPC`.
   - `/opt/zeek/etc/zeekctl.cfg`: `LogExpireInterval = 3 day` (the disk is small).
   - `/opt/zeek/share/zeek/site/local.zeek`: the lines in `zeek/local.zeek.cylon-additions` (JSON logs with
     epoch `ts`, community ID with seed 0 as Suricata, `ignore_checksums = T`).
     The last one matters on AWS: the ENA card offloads checksums, so Zeek's reporter.log warned and Zeek
     dropped the host's own packets as `bad_TCP_checksum` until it was set.
4. `zeekctl install`, `zeekctl check` ("zeek scripts are ok").
5. Start at boot: `zeek/zeek.service` to `/etc/systemd/system/` (`systemctl enable --now zeek`, runs
   `zeekctl deploy`), and `zeek/cron.d-zeekctl` to `/etc/cron.d/zeekctl` (`zeekctl cron` every 5 minutes:
   hourly rotation, restarts a crashed Zeek, expires old logs).
6. Shipping: `zeek/42-cylon-zeek.conf` to `/etc/rsyslog.d/` (the kit file with its `module(load="imfile")`
   line dropped, since `41-cylon-suricata.conf` loads imfile; paths unchanged: `/opt/zeek/logs/current` is a
   link to `/opt/zeek/spool/zeek`). `rsyslogd -N1`, `systemctl restart rsyslog`.
7. rsyslog runs as `syslog`, and zeekctl makes `/opt/zeek/spool` and `/opt/zeek/logs` `root:zeek 2770`, so
   `usermod -aG zeek syslog` and restart rsyslog (undo: `gpasswd -d syslog zeek`).

Memory after: Zeek about 265 MB RSS; 410 MB available, swap 137 MB used of 1.5 GB (with Suricata running).

Undo: `systemctl disable --now zeek`, `rm /etc/cron.d/zeekctl /etc/rsyslog.d/42-cylon-zeek.conf`,
`gpasswd -d syslog zeek`, restart rsyslog, `apt-get remove zeek-core zeekctl`, remove the repo list and key,
`swapoff /swapfile`, restore `fstab.bak-<time>`, `rm /swapfile`.

## Velociraptor (server on SIEM01, i-REDACTED, 10.0.2.50; version 0.77.3)

Already in place before today: the server (`/opt/velociraptor/server.config.yaml`, frontend on 0.0.0.0:8000,
GUI and API on 127.0.0.1) and clients enrolled and talking to it on all five lab hosts: DC01
(C.fc68533221003c09), WS01 (C.6bc2fc9d7fa0da00), LNX01 (C.6eb63705dbf3edfe), ATK01 (C.e57b94818695b662) and
KALI01 (C.521b719385ec6874). No security group change was needed: Corp-Internal-SG (SIEM01's group) already
allows all traffic from 10.0.0.0/16, which covers both lab subnets.

1. Output file: `install -d -o root -g syslog -m 0750 /var/lib/velociraptor-cylon`, and
   `rows.json` pre-created `root:syslog 0640` (write_jsonl keeps an existing file's mode; rsyslog runs as
   `syslog`). Checked: still 0640 after the server appended to it.
2. `velociraptor/Custom.Cylon.Rows.yaml` to `/opt/velociraptor/`. VQL checked against this server
   (`help()`): `clock`, `collect_client`, `watch_monitoring`, `source`, `client_info`, `write_jsonl` (has
   `append`), `artifact_set`.
3. Installed with the server stopped (no API identity was created):
   `systemctl stop velociraptor-server`;
   `velociraptor --config /opt/velociraptor/server.config.yaml query "SELECT artifact_set(definition=read_file(filename='/opt/velociraptor/Custom.Cylon.Rows.yaml')) FROM scope()"`
   (it lands in `/var/tmp/velociraptor/artifact_definitions/Custom/Cylon/Rows.yaml`);
   then `Custom.Cylon.Rows` appended to the `artifacts` list in
   `/var/tmp/velociraptor/config/server_monitoring.json.db` (backup beside it):
   `add_server_monitoring()` returned null and changed nothing when run outside the server.
   `systemctl start velociraptor-server`; its log shows "Loaded custom artifact ... Custom/Cylon/Rows.yaml"
   and "Collecting Custom.Cylon.Rows/Schedule" and ".../Rows".
4. `velociraptor/logrotate-velociraptor-cylon` to `/etc/logrotate.d/velociraptor-cylon` (daily, 14,
   copytruncate).
5. Shipping: `velociraptor/43-cylon-velociraptor.conf` to `/etc/rsyslog.d/` (kit file, module line dropped
   since `40-cylon-wazuh.conf` loads imfile, plus `reopenOnTruncate="on"` so imfile follows copytruncate).
   `rsyslogd -N1`, restart rsyslog. `maxMessageSize` is already 64k there.

Two fixes to the artifact while installing (both found on the first real rows):
- The row's own columns shadowed the artifact's variables: a process row has a `Name`, so
  `Name AS Artifact` wrote the process name. The variables are now `Cylon*`.
- `Flow.create_time` is not set in System.Flow.Completion rows, so `_ts` came out 0 (1970). `_ts` is now the
  completion event's own `_ts`.

Undo: stop the server, remove `Custom.Cylon.Rows` from `server_monitoring.json.db` (or restore its backup),
start it; `rm /etc/rsyslog.d/43-cylon-velociraptor.conf /etc/logrotate.d/velociraptor-cylon`, restart rsyslog.

## Checking on CYLON01

`check_real_lines.py` (run with `/opt/cylon/venv/bin/python check_real_lines.py 20261213T2216 OUTDIR`) reads
the archived listener files, keeps the `zeek-*` and `velociraptor-rows` lines and runs each through Cylon's own
`parse_nix_system`. Its output is in `real-samples/`.

## LNX01 upsize (not done)

Don allowed upsizing (22:31Z). `ModifyInstanceAttribute` (t3.small to t3.medium) was refused by AWS with
`FreeTierRestrictionError`: changing an instance type is not available on the free plan. LNX01 stays a t3.small
with the 1.5 GB swap file. Upgrading the project to the paid plan (AWS Settings) would allow it.

## Velociraptor: listening UDP sockets dropped (Don's card "Do both", 2026-12-13)

Custom.Cylon.Rows now drops socket rows that are UDP (Type UDP/UDP6, or a /UDP source) with no remote end
(remote address empty, 0.0.0.0, :: or *, or remote port 0). TCP rows (LISTEN too) and UDP rows with a remote
end are kept. Installed on SIEM01 at 22:54Z: artifact_set with the server stopped, then started.
Backups: /opt/velociraptor/Custom.Cylon.Rows.yaml.bak-<ts>,
/var/tmp/velociraptor/artifact_definitions/Custom/Cylon/Rows.yaml.bak-<ts>,
/var/tmp/velociraptor/config/server_monitoring.json.db.bak-<ts> (unchanged; it still lists Custom.Cylon.Rows).
Script: /root/cylon-velo-step6.sh. Local backup of the previous YAML: velociraptor/Custom.Cylon.Rows.yaml.bak-*.
Undo: copy the .bak YAML back, stop the server, artifact_set it, start the server.
Result, DC01, one round: NetstatEnriched/Netstat 5,112 rows -> 79 (24 TCP ESTAB, 55 TCP LISTEN); Pslist unchanged (78 -> 87).
