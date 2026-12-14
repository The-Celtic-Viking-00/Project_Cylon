# Phase 13 Stage A: zone firewall on (Block 13.1b), 2026-12-14

The firewall is the five zone security groups from Block 13.1 (no appliance). Hosts keep their 10.0.2.x addresses;
only their security group changed. Backup: `backup-20261214T0817Z/` (all groups, each instance's groups, route tables).
Undo: `./undo.sh` (puts every host back in Corp-Internal-SG and removes the rules below). Nothing was deleted;
Corp-Internal-SG is detached, kept for undo.

## What changed (in this order)

1. CYLON01-SG (sg-REDACTED): added tcp 514, udp 514, tcp 5515 from Servers-SG, Workstations-SG, Mgmt-SG,
   DMZ-SG and Vuln-SG (beside the existing Attacker-SG and Corp-Internal-SG sources).
2. Mgmt-SG: no change. It already allows tcp 514/udp 514, 1514-1515 (Wazuh), 8000 (Velociraptor frontend, checked:
   `velociraptor` listens on *:8000; GUI on 127.0.0.1:8889), 5515 and udp 4789 from 10.0.0.0/16.
3. Servers-SG (sg-REDACTED): added udp 123 from Workstations-SG (Windows time from WS01 to DC01; the group
   had no NTP rule, and Kerberos fails once clocks drift past 5 minutes).
4. Groups swapped (`modify-instance-attribute --groups`, replaces Corp-Internal-SG):
   DC01 and LNX01 → Servers-SG; WS01 → Workstations-SG; SIEM01 → Mgmt-SG. CYLON01, ATK01, KALI01 unchanged.
5. Started DC01, WS01, LNX01, SIEM01, CYLON01 and ran the proofs (below).
6. After the proofs passed: removed the Corp-Internal-SG sources from CYLON01-SG (no network interface uses
   Corp-Internal-SG any more).

## Proofs (08:18Z to 08:32Z)

- SSM reaches all five hosts.
- WS01 → DC01 tcp 389 and 445: open. WS01 → CYLON01 tcp 5515: open.
- WS01 → LNX01 tcp 22 and WS01 → SIEM01 tcp 22: refused. VPC flow shows both as REJECT (ingress, 08:23Z):
  `10.0.2.20 10.0.2.30 49769 22 6 ... REJECT` on LNX01's interface and `10.0.2.20 10.0.2.50 49771 22 6 ... REJECT` on SIEM01's.
- Wazuh agents active on SIEM01: DC01 (EC2AMAZ-VAFPAEE), EC2AMAZ-MHT49LP, LNX01 (ip-10-0-2-30).
- Cylon, events ingested since the swap (copy of the DB): WINEVTLOG from WS01 (5,928) and DC01 (4,716);
  WINDOWS_FIREWALL from 10.0.2.10 and 10.0.2.20; NIX_SYSTEM from LNX01 (16,463), SIEM01 (14,925, with Wazuh alerts),
  CYLON01; AWS_VPC_FLOW 6,650, AWS_CLOUDTRAIL 467, AWS_ROUTE_53 226.

## Rules now (inbound)

| Group | Hosts | Inbound |
| --- | --- | --- |
| Servers-SG | DC01, LNX01 | AD/DNS/Kerberos/LDAP/SMB/RPC/RDP/WinRM/SQL/web from Workstations-SG; DNS, Kerberos, LDAP, SQL from DMZ-SG; udp 123 from Workstations-SG; all from itself, Mgmt-SG, Attacker-SG |
| Workstations-SG | WS01 | all from itself, Mgmt-SG, Attacker-SG; 445, 3389, 5985-5986 from Servers-SG |
| Mgmt-SG | SIEM01 | 514, 1514-1515, 5515, 8000, udp 514, udp 4789 from 10.0.0.0/16 |
| CYLON01-SG | CYLON01 | tcp/udp 514, tcp 5515 from Attacker, Servers, Workstations, Mgmt, DMZ, Vuln groups |
| Attacker-SG | ATK01, KALI01 | none |
| DMZ-SG, Vuln-SG | none yet | as built in 13.1 |
| Corp-Internal-SG | none (kept for undo) | all from 10.0.0.0/16 |

Attacker-SG is allowed everything into the Servers and Workstations zones by design (the attack paths), and nothing
into SIEM01 except the Mgmt-SG ports.
