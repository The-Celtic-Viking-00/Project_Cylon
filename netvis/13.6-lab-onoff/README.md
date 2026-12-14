# Lab on/off (Block 13.6)

Operator scripts for the Mac session (AWS CLI, profile `agent-toolkit`, us-east-2).

- `lab-up.sh` — starts the core lab hosts (NSM01, DC01, WS01, WS02, FS01, SQL01, WEB01, LNX01, SIEM01)
  and (re)creates the six VXLAN traffic-mirror sessions that feed the NSM01 packet sensor. Idempotent.
- `lab-down.sh` — deletes the six mirror sessions (they bill while they exist) and stops the core hosts.
  **CYLON01 is left running.** The mirror target and filter are free and persist between runs.
- `lab-common.sh` — shared IDs (instances, mirror target `tmt-REDACTED`, filter
  `tmf-REDACTED`, source ENIs). Edit here to add/remove hosts or sources.

Attacker hosts (KALI01, ATK01) and VULN01 are intentionally **not** in the core set; start them on
demand for an exercise. NSM01 decodes the mirrored VXLAN (udp/4789) with Zeek 9.0.2 and Suricata and
ships `zeek-<log>` / `suricata-eve` to CYLON01 over syslog.
