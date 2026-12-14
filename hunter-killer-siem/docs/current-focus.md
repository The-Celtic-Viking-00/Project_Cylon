# Current focus

> Rewrite this file at the end of every session. Keep only what is true now.

**Phase:** 12, free firewall, network sensor and EDR sources (Don, 2026-12-13: "what other logs are available? There
should be firewall and EDR logs", then "deploy and fix everything that can be gotten free to create the most detailed
network architecture"). Blocks 12.0-12.7 + P12-fix **PUSHED** (last pushed a8ac0cd) and **DEPLOYED** on Don's
"deploy" (2026-12-13, Mac session): CYLON01 runs a8ac0cd, `forward.ps1` on DC01 and WS01, today's 5,455 archived
files re-read (383,530 events, 0 failed). Old VPC flow log and its CloudWatch copy deleted (Don's card); only
`fl-REDACTED` (every field, 1 minute) is left.

**Added after the push, local commits (Don's card "Build both parsers now"):** 12.8 Zeek (`BRO_JSON`,
`parsers/zeek.py`), 12.9 Velociraptor (`VELOCIRAPTOR`, `parsers/velociraptor.py`), both from hand-written samples
(neither runs in the lab; the first real lines may need fixes); 12.10 closing (23 hunts, `community_id` joins
Suricata and Zeek); review addendum in the Phase 12 review doc and P12b-fix (F1 forgeable Velociraptor time mark, F2
Zeek notice lost to a bad `src`/`dst`, and the lab-found `forward.ps1` CR bug that made the last pfirewall row of each
batch a parse error). 5,244 tests.

**Pushed and deployed** 12.8-12.10 + P12b-fix (645a576) on Don's card. **Then Don: "deploy bro and
velociraptor"** (Mac session): Zeek 9.0.2 on LNX01 (1.5 GB swap; the free plan refused the upsize Don allowed),
Velociraptor's `Custom.Cylon.Rows` on SIEM01 (clients on all 5 hosts). Real lines: 0 parse errors; 1,377 of 1,412
Zeek conn IDs match Suricata. Card "Do both": listening UDP sockets dropped in the artifact, `_ts` 0 = no time
(12.11a). Block 12.11 fixed the 4 gaps the real rows showed and added real samples; kit files in `deploy/aws/lab/`.
**Pushed and deployed** on Don's card "Push and deploy" (0bdf3b2): CYLON01 runs 0bdf3b2. 5,265 tests.

**Then Don asked whether the network is fully covered (no), and picked "Logging fixes only"** (Block 12.12, lab
only, Mac session): 4625, account and group changes, share access (5140/5145) and Sysmon 10 for LSASS on DC01 and
WS01; auditd on SIEM01 and CYLON01. Every new Windows event parsed to a real type; the auditd records that stay
generic are generic by 10.10's plan, so no code change. Kit in `deploy/aws/lab/logging-fixes/`. Local, not pushed.

**Next:** ask Don to push the 12.12 kit (nothing to deploy: no code changed). Open gaps from his coverage question:
detection rules (only 2), WS01 not joined to the domain, no packet sensor for DC01/WS01 (Traffic Mirroring is paid),
Velociraptor only every 15 minutes, no GuardDuty or CloudTrail data events.

**Leftover ideas:** sender line for event XML; `EventID@Qualifiers` for classic events; a bucket per protocol in the
listener; listener counts on the health page; the ::ffff: rule for all sources; a `hunter-killer restore` command;
a reprocess that batches itself on a small VM.
