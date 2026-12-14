"""storage: write and read UDM events in DuckDB.

Contract: write(con, records) takes an open connection (from connect()) and StoredEvent
records (a UdmEvent plus its source file and record index) and stores them in one `events`
table, skipping any whose repeatable metadata.id is already stored. It returns a WriteResult
whose inserted + skipped always equals the number of records passed in (a repeat inside one
batch counts as skipped; the first copy is stored). A failed write rolls back and raises
StorageError. Parse failures go to a `parse_errors` table, keyed on (source_file,
record_index) so a file read twice cannot store them twice, and per-file counts go to
`ingest_runs`. A file's events, parse errors and run row commit in one transaction or not
at all. replace_file(con, run, events, errors), for `reprocess`, deletes one file's events and
parse errors and saves the new read of it in one transaction; ingest_runs rows are never
deleted. query(con, sql, params) runs exactly one parameterized SELECT and returns rows as dicts.

Common fields are columns; the full event is kept as JSON (model_dump_json). List columns
(principal_ip, target_ip, action) are never NULL: [] when empty. IPs are stored as str(ip).
`action` holds every action from every security_result entry, repeats removed.

Phase 5 (`storage/detections.py`): record(con, detections, now=, mark=) stores each detection
once (key: rule, match values, window start), folds it into an open alert of the same rule and
match values whose span it overlaps or opens a new one, and saves the rule's marker, all in one
transaction; list_alerts, get_alert, alert_detections, close_alert (final), rule_runs, save_mark.

Status: built in Phase 2 (done 2026-12-08). Phase 3's ingest and reprocess are its first users.
This docstring is the module contract: change docs/architecture.md first, then here.
"""
