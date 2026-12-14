# Phase 0: Requirements & Scope

_Lead: secops-engineer · Support: python-architect_

## 1. Goals
- What should the SIEM let me do? (search logs, alert on suspicious activity, learn Google SecOps skills)

## 2. Home-lab environment
- Host machine for the SIEM (OS, CPU, RAM, disk):
- Devices and services that will send logs:

## 3. Log sources in scope (v1)
| Source | Transport (syslog UDP/TCP, file, API) | Approx. events/day | Priority |
|---|---|---|---|

## 4. Functional requirements
- Ingestion:
- Normalization to UDM:
- UDM Search (which syntax features):
- Detections (YARA-L style), alerts:
- UI / API:
- Retention (how many days):

## 5. Non-functional requirements
- Performance, resource limits, security of the SIEM itself, backup.

## 6. Out of scope for v1

## 7. Success criteria
- e.g. "I can search `metadata.event_type = "USER_LOGIN" AND security_result.action = "BLOCK"` and get results in under 2 seconds over 7 days of data."

## 8. Open questions
