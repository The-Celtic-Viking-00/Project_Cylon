# Zeek and Velociraptor in the lab: install steps (2026-12-13)

Done from the Mac session on Don's message "deploy bro and velociraptor" (22:08Z). Everything is free: no instance
was resized (Don allowed it, but AWS's free plan refuses instance-type changes: `FreeTierRestrictionError`), no paid
AWS service is used, no security group was changed and no port was opened to the internet. Every changed file on a
VM has a `.bak-<UTC time>` copy beside it. Files from this folder: `zeek-local.zeek.cylon`, `zeek.service`,
`cron.d-zeekctl`, `42-cylon-zeek.conf`, `Custom.Cylon.Rows.yaml`, `logrotate-velociraptor-cylon`,
`43-cylon-velociraptor.conf`.

## Zeek on LNX01 (10.0.2.30, t3.small, 1.9 GB RAM)

LNX01 is the target, so it sees the attacks. Before: 678 MB available, no swap, with Suricata, the Wazuh agent and
the Velociraptor client running. ATK01 had the memory but its disk was 95% full; SIEM01 sees only its own traffic.

1. Swap, 1.5 GB: `fallocate -l 1536M /swapfile`, `chmod 600`, `mkswap`, `swapon`, and
   `/swapfile none swap sw 0 0` in `/etc/fstab`.
2. Zeek 9.0.2 from the openSUSE OBS repo (Ubuntu 22.04 has no zeek package):
   `deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /` in
   `/etc/apt/sources.list.d/security:zeek.list`, its `Release.key` dearmored to
   `/etc/apt/trusted.gpg.d/security_zeek.gpg`, then `apt-get install --no-install-recommends zeek-core zeekctl`
   (under `/opt/zeek`). `apt-get update` needs `|| true`: the Wazuh 4.9 repo answers 403.
3. `/opt/zeek/etc/node.cfg`: `interface=ens5` (standalone). `networks.cfg`: `10.0.0.0/16  ThreatHunt-Lab-VPC`.
   `zeekctl.cfg`: `LogExpireInterval = 3 day`. `local.zeek`: append `zeek-local.zeek.cylon` (JSON logs with epoch
   `ts`, community ID seed 0 as Suricata, `ignore_checksums = T`: the ENA card offloads checksums, and without it
   Zeek dropped the host's own packets as `bad_TCP_checksum`).
4. `zeekctl install`, `zeekctl check`.
5. `zeek.service` to `/etc/systemd/system/` (`systemctl enable --now zeek`), `cron.d-zeekctl` to
   `/etc/cron.d/zeekctl`.
6. `42-cylon-zeek.conf` to `/etc/rsyslog.d/`; `usermod -aG zeek syslog` (zeekctl's folders are `root:zeek 2770`);
   `rsyslogd -N1`, `systemctl restart rsyslog`.

Memory after: Zeek about 265 MB; 410 MB available, 137 MB of swap used, with Suricata running.

Undo: `systemctl disable --now zeek`, `rm /etc/cron.d/zeekctl /etc/rsyslog.d/42-cylon-zeek.conf`,
`gpasswd -d syslog zeek`, restart rsyslog, `apt-get remove zeek-core zeekctl`, remove the repo list and key,
`swapoff /swapfile`, restore `fstab.bak-<time>`, `rm /swapfile`.

## Velociraptor (server 0.77.3 on SIEM01, 10.0.2.50)

Already in place: the server (frontend 0.0.0.0:8000, GUI and API on 127.0.0.1) and clients on DC01, WS01, LNX01,
ATK01 and KALI01. Corp-Internal-SG already allows 10.0.0.0/16, so no security group changed.

1. `install -d -o root -g syslog -m 0750 /var/lib/velociraptor-cylon`; pre-create `rows.json` `root:syslog 0640`
   (write_jsonl keeps an existing file's mode).
2. `Custom.Cylon.Rows.yaml` to `/opt/velociraptor/`. VQL checked against this server with `help()`: `clock`,
   `collect_client`, `watch_monitoring`, `source`, `client_info`, `write_jsonl` (has `append`), `artifact_set`.
3. With the server stopped (no API identity created):
   `velociraptor --config /opt/velociraptor/server.config.yaml query "SELECT artifact_set(definition=read_file(filename='/opt/velociraptor/Custom.Cylon.Rows.yaml')) FROM scope()"`,
   then add `Custom.Cylon.Rows` to the `artifacts` list in `/var/tmp/velociraptor/config/server_monitoring.json.db`
   (`add_server_monitoring()` does nothing outside the server). Start the server; its log shows
   "Collecting Custom.Cylon.Rows/Schedule" and ".../Rows".
4. `logrotate-velociraptor-cylon` to `/etc/logrotate.d/velociraptor-cylon`.
5. `43-cylon-velociraptor.conf` to `/etc/rsyslog.d/`, `rsyslogd -N1`, restart rsyslog.

The artifact's first rows had two bugs, fixed while installing: the row's own `Name` shadowed the artifact name
(variables are now `Cylon*`), and `Flow.create_time` is empty in completion events, so `_ts` was 0 (now the
completion event's `_ts`). Those 11,418 rows are in Cylon dated 1970 and age out with retention.

Don's card "Do both" (22:48Z): listening UDP sockets (UDP, no remote end) are dropped in the artifact. DC01's
socket rows went from 5,112 to 79 a round. Cylon reads a `_ts` of 0 as no time (Block 12.11a).

Undo: stop the server, remove `Custom.Cylon.Rows` from `server_monitoring.json.db` (or restore its backup), start
it; `rm /etc/rsyslog.d/43-cylon-velociraptor.conf /etc/logrotate.d/velociraptor-cylon`, restart rsyslog.
