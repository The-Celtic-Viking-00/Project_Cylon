# Session log

> Keep only the **last 5** entries. Delete the oldest when adding a new one. Newest at the top. Two to four lines each.

## 2026-12-13 (Block 12.12 logging fixes in the lab; no code change; not pushed)
- Don: "is the network completely covered...?" (no), card "Logging fixes only". Mac session: audit policy and Sysmon
  10 (LSASS) on DC01/WS01, auditd on SIEM01/CYLON01. All new Windows events parsed to real types; generic auditd
  records are by 10.10's plan. Kit `deploy/aws/lab/logging-fixes/`. WS01 found outside the domain.

## 2026-12-13 (Zeek and Velociraptor live in the lab; Block 12.11 real lines; not pushed)
- Don: "deploy bro and velociraptor". Mac session: Zeek on LNX01, Velociraptor rows artifact on SIEM01, 0 parse
  errors on real lines. Card "Do both": UDP listeners dropped, time 0 = no time. Real rows showed 4 mapping gaps
  (Linux pid text, ProcessInfo, 0.0.0.0 ends, protocol from source), fixed with real samples. 5,265 tests.

## 2026-12-13 (Phase 12 deployed; Zeek and Velociraptor parsers 12.8-12.10, P12b-fix; not pushed)
- Don: "deploy" (Mac session: CYLON01 a8ac0cd, forward.ps1 on DC01/WS01, 5,455 files re-read) and two cards:
  old VPC flow log off, "Build both parsers now". Zeek and Velociraptor parsers from hand-written samples, closing
  hunts across Suricata and Zeek. Review: 2 Medium + the lab's CR bug in forward.ps1, fixed. 5,244 tests.

## 2026-12-13 (Phase 12: firewall, Suricata, VPC v5 and Windows channel sources; review, P12-fix; pushed aefd421)
- Don: firewall and EDR logs, "deploy and fix everything that can be gotten free". Lab side by the Mac session.
  Blocks 12.0 to 12.7: Windows firewall events, `pfirewall.log` (W3C reader), VPC v5, UDM HTTP/TLS fields, Suricata
  eve, DNS Client/NTLM/WMI/BITS channels, kit, closing check. Review: 2 Medium (forged firewall rows, rotation loss),
  fixed in P12-fix. 5,075 tests. Pushed on Don's "push it"; deploy waits for his go.

## 2026-12-13 (Phase 10: parsers for every lab source, review, P10-fix; pushed 845a46c)
- Don: "create the parsers for all the log sources that I have available there" + "Yes, both" (auditd, Wazuh).
  Blocks 10.0 to 10.12 from real lab samples: Sysmon, PowerShell, Security, tasks, Defender, RDP, Linux programs,
  auditd, Wazuh; listener waits instead of dropping TCP. Review: 2 Medium (forged sender, Wazuh clash), fixed.
- 4,340 tests. Pushed on Don's "push and update"; the VM update and reprocess wait for aws-mcp.
- Then Phase 11 ("1": Route 53 Resolver query logs): DNS types in UDM, number lists in search, strict JSON
  lines, `parsers/route53.py`, feeder kit, closing check; review F1 Medium (unsearchable `#2` and spaced keys)
  fixed in P11-fix. 4,649 tests. Pushed on Don's card; AWS side waits for aws-mcp.
