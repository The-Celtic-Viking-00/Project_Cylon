# Project Cylon

**A lightweight, working SIEM — built from scratch, modeled on Google Security Operations (SecOps / Chronicle) — and the realistic AWS detection lab that feeds it.**

Logs come in, get normalized into a single Unified Data Model (UDM), land in a columnar store, and are hunted with a UDM search language and matched by YARA-L–style detection rules. Everything here is written in Python, from the parsers up.

> This is a sanitized public snapshot of a private build. Every cloud account identifier (AWS account ID, instance / VPC / subnet / security-group / etc. IDs) has been replaced with a placeholder. The lab's private `10.0.x` addressing and hostnames are kept so the configuration still reads sensibly.

---

## What it is

Cylon is a from-scratch **Security Information and Event Management** platform, written to learn how a real one works by building one. It deliberately mirrors the shape of Google SecOps:

- **Ingest** — raw logs arrive as files (an inbox watcher) and over syslog.
- **Parse & normalize** — every source is mapped into one schema, the **Unified Data Model (UDM)**, so a Windows event, a Linux audit record, a firewall log and an AWS CloudTrail entry all become the same kind of typed object.
- **Store** — normalized events go into **DuckDB**, a columnar analytics database.
- **Hunt** — a **UDM Search** query language (fielded search, regex, boolean logic, time windows) over the stored events.
- **Detect** — a subset of **YARA-L 2.0** raises alerts from single- and multi-event rules.
- **Serve** — a search UI and an ingest-health dashboard (FastAPI).

There is deliberately **no SOAR / automated response**: the project is for learning pentesting, blue-team work, detection engineering and threat hunting by hand.

---

## Highlights

- **~30 log sources** normalized to UDM: Windows Event Log & Sysmon, Linux syslog & auditd, Zeek, Suricata, Wazuh, Velociraptor, Windows Firewall, nginx / Apache access logs, SQL Server logins, and the AWS set — VPC Flow Logs, Route 53 DNS, CloudTrail and GuardDuty.
- **Security-minded parsing** — attacker-controlled text is treated as hostile input: size and depth limits, strict JSON (a duplicate key with a conflicting value is refused, never silently dropped), and never losing a field on the floor.
- **Tested hard** — thousands of `pytest` cases, property-based fuzzing with Hypothesis, coverage-guided fuzzing, and a repeatable OWASP Top 10 security review run against each phase of the build.
- **A full detection lab** — a Windows Active Directory domain on a segmented AWS network, with a zone firewall, deliberately vulnerable hosts, network packet sensors, nine seeded attack-path weaknesses, and a simulated weekday workday so real attacks stand out from the normal noise.

---

## Architecture

```
          files (inbox)  ┐
                         ├──►  parsers  ──►  UDM events  ──►  DuckDB  ──►  UDM Search  ──►  search UI
          syslog 5514    ┘      (per source)   (one schema)   (columnar)      │
                                                                               └──►  YARA-L-style rules  ──►  alerts
```

- **Language:** Python 3.11+, fully typed; `pydantic` v2 models are the UDM contract and validate every event at the boundary.
- **Storage / query:** DuckDB.
- **Serving:** FastAPI + Jinja (search page and ingest-health dashboard).
- **Testing:** `pytest`, Hypothesis.

---

## The lab

A reproducible AWS "small business" network (built with the kits in this repo, by hand rather than Terraform) that produces realistic telemetry for Cylon to hunt:

- **Zones** — one subnet each inside `10.0.0.0/16`: Attacker, Servers, Workstations, DMZ, Vuln (its internet route removed) and Management. A zone firewall (security groups) allows only the flows a real SMB network needs; everything else is logged as blocked.
- **Hosts** — a Windows domain controller and workstations, file and SQL servers, a DMZ web server, a deliberately vulnerable box (Apache path traversal, Log4Shell, an old Jenkins, Tomcat with default logins), Linux sensors, a Wazuh + Velociraptor server, and a dedicated network sensor running Zeek and Suricata on traffic mirrored from the Windows hosts.
- **Seeded weaknesses** — nine classic AD / SMB attack paths, each leaving a log you can hunt: a Kerberoastable service account, an AS-REP-roastable user, unconstrained delegation, an open share holding a credential script, SMB signing off, local-admin password reuse, a stale Domain Admin, and helpdesk over-reach.
- **Seed activity** — a business-hours simulated workday (logons, file access, database reads, intranet browsing, DNS, a helpdesk password reset) so the lab is never eerily quiet.

---

## Repo layout

| Path | What's inside |
|------|---------------|
| `hunter-killer-siem/` | The SIEM itself. Source in `src/hunter_killer/` (`udm/` the schema, `ingest/` + `parsers/` normalization, `storage/` DuckDB, `search/` the query language, `detect/` the rules, `enrich/` asset labels & GeoIP, `api/` the server), plus `tests/` and `docs/`. |
| `hunter-killer-siem/docs/` | Design docs: `architecture.md`, `build-plan.md`, `log-sources.md` (every source's UDM mapping), `udm-subset.md`. |
| `aws-deploy/`, `aws-deploy-13.12/` | Kits to run Cylon on its own AWS VM and ship logs from the lab machines. |
| `netvis/` | The lab-build kits — network zones & firewall, AD seed, GPOs, servers, the packet sensor, lab up/down, seed activity — plus redacted real sample captures. |
| `inventory/` | Redacted real captured lab events, as evidence the pipeline parses live data. |
| `build-plan.md` | The block-by-block build plan for the whole project. |
| `SETUP.md` | Setup notes. |

---

## Where to start reading

1. `hunter-killer-siem/docs/architecture.md` — the design and the module boundaries.
2. `hunter-killer-siem/docs/build-plan.md` — how it was built, block by block, with the reasoning behind each choice.
3. `hunter-killer-siem/src/hunter_killer/udm/` then `parsers/` — the schema, then how raw logs become it.
4. `hunter-killer-siem/docs/log-sources.md` — what every source maps to, and example hunts.

---

## Status

A personal learning project, built slowly and deliberately — design before code, one block at a time, each with tests and a security review. The SIEM and the lab are both functional.
