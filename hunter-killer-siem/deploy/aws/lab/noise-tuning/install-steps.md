# Noise tuning (Phase 13, Block 13.12; Don's card "Apply the recommended set", 2026-12-14)

A 24-hour count of Cylon's database (922,777 rows, 3.1 GB, from 2-3 hours of lab machines running) found these
repeaters. Each change drops data that is either Cylon watching itself, an empty marker, or a copy of something
another event already records. Nothing an attacker does by hand is hidden. Kept on purpose: VPC flow logs (the only
record of traffic between zones until the packet sensor exists) and PowerShell 4103 and 4104.

| Change | Where | File | Rows a day before |
|---|---|---|---|
| Windows PowerShell 800 left out (4103 records the same pipeline) | DC01, WS01, every Fabrikam machine | `../forward.ps1` (`$Only`), via `\\lab.local\NETLOGON\Cylon\` and `C:\ProgramData\Cylon\` | 28,799 |
| auditd lines that are only the empty EOE end marker dropped | CYLON01 relay, for every Linux machine | `../../vm/10-cylon.conf` (`cylon_syslog`), `../logging-fixes/40-cylon-audit.conf.CYLON01` | about 28,000 |
| CYLON01 stops auditing its feeder's helper programs | CYLON01 | `05-cylon-quiet.rules` | about 34,000 |
| PowerShell 4103 from the forwarder's own cmdlets left out (exact `Script Name` line of its ContextInfo) | every Windows machine | `../forward.ps1` (`$SelfScript`) | about 83,000 (found after the first rollout) |
| Velociraptor process and socket lists every hour, not every 15 minutes | SIEM01 (server artifact) | `../Custom.Cylon.Rows.yaml` (`Interval` 3600) | about 20,000 |
| Sysmon skips Wazuh's auditpol and net checks and EC2Launch's route.exe | domain Sysmon config | `sysmon-processcreate-exclude.xml` | about 1,500 |
| CloudTrail skips CYLON01-Role's own S3 reads of the log buckets | trail `threathunt-lab-trail` | `cloudtrail-selectors.json` | about 4,000 (forecast) |

## Steps

1. **Before:** back up every file replaced (`<file>.bak-<UTC ts>`) and the trail's current selectors
   (`aws cloudtrail get-event-selectors --trail-name threathunt-lab-trail`).
2. **CYLON01 relay:** install `10-cylon.conf` and the CYLON01 `40-cylon-audit.conf`, `rsyslogd -N1`, restart
   rsyslog. Check: `logger -p local6.info 'type=EOE msg=audit(1.000:1): '` does not reach Cylon, and
   `logger -p local6.info 'type=EOE msg=audit(1.000:1): x'` does.
3. **CYLON01 auditd:** replace `AWS_EXE` with `readlink -f "$(command -v aws)"`, check each path exists, install as
   `/etc/audit/rules.d/05-cylon-quiet.rules` (0640), `augenrules --load`, `auditctl -l` shows the never rules
   first. Check: after the next feeder run, no execve rows for those programs with uid cylon; a test
   `sudo -u cylon /bin/sh -c id` still logs.
4. **Windows:** copy `forward.ps1` to `\\lab.local\NETLOGON\Cylon\` and DC01's `C:\ProgramData\Cylon\`. Add the
   Sysmon rules to the domain `sysmonconfig.xml` (inside ProcessCreate `onmatch="exclude"`), after checking the
   three parent and image paths against real Sysmon 1 events; the endpoint startup script reloads it on each
   machine. Validate the config with `Sysmon64 -c <file>` on DC01 first.
5. **SIEM01:** set the server artifact's `Interval` to 3600 (update `Custom.Cylon.Rows` and restart the server
   event), then stop SIEM01 again.
6. **CloudTrail:** `aws cloudtrail put-event-selectors --trail-name threathunt-lab-trail --advanced-event-selectors
   file://cloudtrail-selectors.json`. If `userIdentity.arn` is refused, keep the old selectors and report it.

## Undo

Put back each `.bak-<ts>` file and reload (rsyslog restart, `augenrules --load`, `Sysmon64 -c`), set `Interval`
back to 900, and `put-event-selectors` with the saved selectors.
