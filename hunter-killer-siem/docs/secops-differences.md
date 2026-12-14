# How Hunter-Killer differs from Google SecOps

Owner: `secops-engineer`. One section per pipeline stage: what the real platform does, then what we do.
Google SecOps changes often. Where a line says **check the SecOps docs**, verify it in the docs or release notes.

## Collect
- **SecOps:** logs arrive through forwarders, the Bindplane agent, feeds (SecOps pulls from places such as S3, via SQS
  notifications or polling) or the ingestion API (you push). The **log type** is chosen when the feed or forwarder
  is set up, or sent with each ingestion API call.
- **Hunter-Killer:** files dropped in `data/inbox/<LOG_TYPE>/`; the folder name is the log type. The Phase 7 syslog
  listener (UDP and TCP, this machine only) writes what it hears into `inbox/NIX_SYSTEM/`, so the label comes from the
  listener, as SecOps's forwarder syslog collector sets `NIX_SYSTEM` for what it receives. One listener carries one
  log type; SecOps routes auditd over syslog with its own collector (a second port here, if ever needed).

## Parse
- **SecOps:** each log type has a default parser written in a config language (Logstash-style filters such as `grok`,
  `json`, `kv` and `mutate`). Google maintains and updates them. You can add a **parser extension** or a custom parser.
  Logs that fail to parse are still kept as raw logs, and raw logs are searchable.
- **Hunter-Killer:** one Python parser per log type. Failures go to the `parse_errors` table. Raw files are kept gzipped
  in `data/archive/` for 90 days so a fixed parser can re-read them, but they are not searchable.
- **Login mechanism (checked 2026-12-05):** Google's `NIX_SYSTEM` parser sets `extensions.auth.mechanism` =
  `USERNAME_PASSWORD` on every auth.log line, even `Accepted publickey`. Its `AWS_CLOUDTRAIL` parser sets no mechanism.
  We record the real method (`MECHANISM_OTHER` for keys and federated logins). `extensions.auth.type` matches Google.
- **CloudTrail `errorCode` (2026-12-10):** Google's public CloudTrail docs and change log do not say how `errorCode`
  maps to `security_result.action`. We set `BLOCK` only for denials (`AccessDenied`, `Unauthorized`, `Forbidden`, a
  failed `ConsoleLogin`) and `FAIL` for other errors, so a search for `BLOCK` finds only real denials.
- **Failed sshd logins (checked 2026-12-05):** Google's `NIX_SYSTEM` parser has no pattern for `Failed password` or
  `Invalid user`, so they become `USER_UNCATEGORIZED`. We make them `USER_LOGIN` with `security_result.action` = `BLOCK`,
  the shape our brute-force rule looks for.
- **IAM roles in CloudTrail (checked 2026-12-08):** Google's `AWS_CLOUDTRAIL` field map puts role names in
  `principal.user.attribute.roles.name` / `target.user.attribute.roles.name` and sets no `resource_type` for a
  role. We put `requestParameters.roleName` in `target.resource.name` with `resource_type` = `SERVICE_ACCOUNT`, so a
  role change can be searched like any other resource. Our UDM subset has no `user.attribute.roles` and no
  `resource_subtype`.

- **VPC Flow bytes (2026-12-11):** Google's `AWS_VPC_FLOW` change log (2025-02-05, 2026-05-18) says ingress records
  now fill `network.received_bytes`/`received_packets` and egress records `sent_*`. We always use `sent_bytes` and
  `sent_packets`: each record is one direction, sent by its source (`principal`), which is what UDM's `sent_bytes`
  means, and it works without the version 5 `flow-direction` field. Google's mapping page could not be read
  (2026-12-11), so `product_name` = `AWS VPC Flow` is our choice; **check the SecOps docs**.
- **VPC Flow NAT addresses:** Google puts `pkt-srcaddr`/`pkt-dstaddr` in `intermediary`; since Phase 12 (Block
  12.3) we do too, and only when they differ from `srcaddr`/`dstaddr` (an equal one adds nothing new).
- **Syslog facility and severity:** kept in `additional["syslog_facility"]` and `["syslog_severity"]`, never in
  `security_result.severity`, which is a security verdict.

## Normalize (UDM)
- **SecOps:** the full UDM. The platform assigns `metadata.id` itself, and does **not** remove duplicates:
  send the same log twice and you get two events.
- **Hunter-Killer:** a subset of UDM (`docs/udm-subset.md`). `security_result` is a list as in UDM, but our parsers fill in one entry. `metadata.id` is a
  repeatable hash, so re-reading a file never creates duplicates. That is our own design, not SecOps behavior.

## Enrich
- **SecOps:** builds an **entity graph** from context logs (directory, asset and HR data), so a user or host is
  described by more than one event. **Aliasing** links IPs to hosts and user IDs to emails. It also adds prevalence
  (how many machines have seen something), first and last seen, GeoIP and threat intelligence. Some of this lands after
  ingestion. Check the SecOps docs for the current list.
- **Hunter-Killer:** from Phase 8, GeoIP (a local `.mmdb` file: country, state, city, ASN, organization) on every
  public address of `principal`, `src` and `target`, and a hand-kept asset CSV (owner, role, criticality), added once
  as events come in, into the same UDM fields SecOps uses (`ip_geo_artifact`, `asset`). Events stored before Phase 8
  are not enriched later. No entity graph, aliasing, prevalence or threat intelligence; no user context (the CSV
  describes machines only).
- **Search syntax:** `<noun>.asset.attribute.labels["key"]` follows YARA-L's map syntax for labels; we have not
  confirmed that UDM Search accepts it. In SecOps, check it before relying on it.

## Store
- **SecOps:** keeps UDM events for about 12 months by default and can export to BigQuery. Retention depends on the
  contract: check the SecOps docs.
- **Hunter-Killer:** one DuckDB file. Events are kept 30 days and raw files 90 days (Phase 8), counted from when
  the SIEM **ingested** them, so a forged event time can't change how long an event stays. Backups are Parquet
  folders from `EXPORT DATABASE`, newest 7 kept.

## Search
- **SecOps:** UDM Search, with statistics and aggregations, grouped fields that search several fields at once,
  raw log search and entity search.
- **Hunter-Killer:** the UDM Search subset in `docs/udm-subset.md`, turned into SQL. No aggregations or raw log search at first.
- **Stricter than SecOps on purpose (settled 2026-12-10):** `nocase` after a plain string, mixing `AND` and `OR` without brackets, a quoted number
  (`port = "22"`), an unknown field or a misspelled fixed value are errors here. Copied from SecOps (Don's call): list
  fields match if any value matches, `!=` included, and `.seconds` can be compared in search. **Check the SecOps
  docs:** Google's search-syntax page could not be read in full on 2026-12-10; confirm quoting, `AND`/`OR` order and
  regex flags there when it can.

## Windows event logs (`WINEVTLOG`, Phase 7)
- **SecOps:** the WINEVTLOG parser reads JSON (NXLog), XML and syslog-wrapped forms, and maps hundreds of event IDs;
  `Hostname` usually becomes `principal.hostname`.
- **Hunter-Killer:** NXLog JSON lines and the native event XML (both in `inbox/WINEVTLOG/`, the form found per
  file; XML is flattened to the JSON-lines field names, so both map the same way; no syslog-wrapped form), ten event types (logons, processes, accounts, groups, log clears,
  services); every other event is a `GENERIC_EVENT` with its fields in `additional`. For logins the machine logged
  into is `target.hostname` and the source is `principal` (`IpAddress`, `WorkstationName`), the same as our sshd
  mapping, so one hunt (`principal.ip = ... AND metadata.event_type = "USER_LOGIN"`) covers Linux and Windows.
  `SubjectUserName` (mostly the machine account) is kept in `additional` for logins. `LogonType` gives
  `extensions.auth.mechanism` and also stays in `additional["LogonType"]` (SecOps hunters filter
  `extensions.auth.auth_details`, which we don't have).

## Detect
- **SecOps:** full YARA-L 2.0. Each rule has its own **run frequency** (single-event rules run close to real time;
  multi-event rules run every 10 minutes, hourly or daily; check the SecOps docs). Rules are re-run for late data and late
  enrichment. **Retrohunts** run a rule over past data. Google also ships **curated detections**.
- **Hunter-Killer:** a YARA-L 2.0 subset (Phase 5, removed 2026-12-11 and restored by Don 2026-12-12; the supported
  and refused parts are in `udm-subset.md`). Every rule runs every `HK_RULE_INTERVAL_SECONDS` (60) in `serve`, or once
  with `hunter-killer detect`. New events are found by **ingest time**, so a late event is still checked once; SecOps
  re-runs multi-event rules over late data on its own schedule instead. **Hop windows** start on every whole minute:
  SecOps documents hop windows as the default but not their hop size, so 1 minute is ours. Retrohunts:
  `detect --rule NAME --start --end`. No curated detections. `meta` must hold `author`, `description` and `severity`
  (SecOps requires none of them).

## Alert
- **SecOps:** a rule produces **detections**. They become **alerts** only if alerting is turned on for that rule.
  Alerts then become cases in SOAR.
- **Hunter-Killer:** every detection is an alert candidate (there is no per-rule alerting switch). Detections of the
  same rule and match values whose windows overlap fold into one open alert; an alert is `open` or `closed`, shown by
  `hunter-killer alerts` and the `/alerts` page. No SOAR, no cases, no notifications.

## Health
- **SecOps:** the Data Ingestion and Health dashboard shows volume, parser errors and last-seen time for each log type.
  Ingestion metrics can go to Cloud Monitoring to alert when a source goes **silent**. The rules dashboard shows rule errors.
- **Hunter-Killer:** a health endpoint with ingest counts, parse error counts, the newest event time and newest ingest time for each log type
  (see `docs/build-plan.md`, Phase 6). No silent-source alerts.
