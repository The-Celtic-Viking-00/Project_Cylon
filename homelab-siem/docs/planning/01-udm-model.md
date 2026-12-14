# Phase 1: UDM Data Model & Log Sources

_Lead: secops-engineer · Support: python-expert_

## 1. UDM subset we support
Which top-level nouns and fields (metadata, principal, target, src, observer, network, security_result, additional) and why.

## 2. Event types in v1
| UDM event_type | Produced by which source | Required fields |
|---|---|---|

## 3. Mapping per log source
For each source: a sample raw log, a field-by-field mapping table (raw field -> UDM field -> explanation), and the expected UDM output as JSON.

## 4. UDM Search syntax supported in v1
Grammar summary, operators, examples with expected matches, and what is NOT supported yet.

## 5. Test fixtures
List of sample raw logs and expected UDM JSON files to create under `tests/fixtures/`.

## 6. Open questions
