# Architecture

Owner: `python-architect`. Status: **agreed 2026-12-05; revised the same day after the completeness check.**

## The big picture

The Hunter-Killer SIEM follows the same pipeline as Google SecOps, shrunk to fit one small machine:

```
 data/inbox/<LOG_TYPE>/       hunter_killer (one Python process)
 ──────────────────────       ───────────────────────────────────────────────────────────────
 CloudTrail JSON   ─┐
 syslog files      ─┼─► ingest ─► parsers ─► udm (validate) ─► enrich ─► storage (DuckDB)
 VPC Flow text     ─┘     │          │                                    │
 (listener → inbox)       ▼          ▼                                    ▼
              data/archive (90 d)  parse_errors table          search (UDM Search) ──► api (Phase 6)
              data/rejected                                     │
                                                         detect (YARA-L subset) ──► alerts ──► api
```

Finding things is done by hunting with UDM Search and by **detection rules** in a YARA-L 2.0 subset, whose detections
fold into alerts (Phase 5, removed 2026-12-11 and restored by Don 2026-12-12). There is **no SOAR**: an alert is
listed by the command line and the pages, and the pipeline stops there.

## Modules (`src/hunter_killer/`)

| Module | Job | Input | Output |
|--------|-----|-------|--------|
| `config` | Load `HK_` settings from environment variables and `.env` | env | `Settings` object |
| `udm` | The UDM data model (pydantic classes) and the ID helpers `make_event_id` and `canonical_json` | dicts | validated `UdmEvent` |
| `ingest` | Read inbox files and split them into records; archive or reject the file; the syslog listener writes inbox files (Phase 7) | files | `RawLog` (text, log type, source file, record index, occurrence, received time) |
| `parsers` | One parser per log type; turn one record into UDM | `RawLog` | `list[UdmEvent]`, or raises `ParseError` |
| `enrich` | Add context: GeoIP, asset and user lookups (Phase 8) | `UdmEvent` | `UdmEvent` with extra fields |
| `storage` | DuckDB tables `events`, `parse_errors`, `ingest_runs`; `rule_runs`, `detections`, `alerts` (Phase 5) | `StoredEvent` (a `UdmEvent` plus source file and record index) | rows; query results |
| `search` | Parse UDM Search text and turn it into safe, parameterized SQL | connection, query string, time range | `SearchResult(events, capped, unreadable)`: `UdmEvent`s, newest first |
| `detect` | Load `.yaral` rules (a YARA-L 2.0 subset) and run them over stored events (Phase 5) | rules, stored events | `Detection`s |
| `api` | FastAPI app (Phase 6): search, one event, ingestion health; alerts and rules (Phase 5). JSON first, then a few pages | HTTP | JSON (HTML later) |
| `cli` | The command line and the runner: wires ingest → parsers → enrich → storage | commands | text output |

Each module's `__init__.py` docstring is its contract. Change the contract here first, then in code.

## The command line and the runner (`cli`)

- `src/hunter_killer/cli.py` holds the commands (stdlib `argparse`, no extra library). `src/hunter_killer/__main__.py`
  calls it, so `python -m hunter_killer` works, and `[project.scripts]` in `pyproject.toml` adds a `hunter-killer` command.
- Commands arrive in their phase:

| Phase | Command | What it does |
|-------|---------|--------------|
| 3 | `ingest` | One pass over the inbox, then exit |
| 3 | `watch` | Keep checking the inbox every `HK_INBOX_POLL_SECONDS` |
| 3 | `reprocess <archived file>` | Delete that file's events and errors, then read it again (see below) |
| 4 | `search "<query>" --start … --end …` | Run a UDM Search and print the events |
| 6 | `serve` | One process, asyncio tasks: the inbox watcher and the web pages + API (and the syslog listener, Phase 7), until Ctrl-C |
| 7 | `listen` | The syslog listener alone, writing inbox files, until Ctrl-C (use with `watch`) |
| 8 | `prune` | Delete what is older than the retention settings, print one line (see "Retention (Phase 8)") |
| 8 | `backup` | Write a backup to `HK_BACKUP_DIR`, keep the newest `HK_BACKUP_KEEP` (see "Backups (Phase 8)") |
| 5 | `detect [--rule NAME --start … --end …]` | Run every rule once and print new detections; with `--rule`, a retrohunt over a past range (see "Detection") |
| 5 | `rules` | Load every rule file and list it, or its error with line and column |
| 5 | `alerts [--status open\|closed]`, `alerts close ID` | List alerts; close one |

- DuckDB allows one writer. A writing command (`ingest`, `reprocess`, `prune`, `backup`, `detect`, `alerts close`) run while `serve` is running stops with
  a clear "the server is using the database" message instead of a stack trace.
- Exit codes (Don, 2026-12-10): `0` worked, `1` a record hit a parser bug (that record became a parse error and the
  rest of the file was stored, P3-fix) or a file hit a splitter bug (that file was rejected, P7X-fix), `2` the command could not run (locked database, storage error, bad `HK_` setting). Errors are one plain line on stderr.

### The `search` command (Phase 4, Block 4.9)

`hunter-killer search 'principal.ip = "203.0.113.5"' --start 2026-12-10T00:00:00Z --end 2026-12-11T00:00:00Z`

- `--start` and `--end` are **required** (Don, 2026-12-11): ISO 8601 times with a time zone (`Z` or `+05:00`).
  Start is in, end is out, as in `search()`.
- **Text output** (the default): one line per event, newest first, then a total (`2 events`). Each line is the event
  time in UTC, the event type, then only the summary fields that event has, as `UDM.path=value`:
  `principal.hostname`, `principal.ip`, `principal.user.userid`, `target.hostname`, `target.ip`,
  `target.user.userid`, `target.application`, `security_result.action`. A list is joined with commas. An empty value, or one
  with a space, a comma or a `"`, is written in double quotes.
  `2026-12-10T08:15:02Z USER_LOGIN principal.ip=203.0.113.5 target.user.userid=alice security_result.action=BLOCK`
- A capped search ends with `10000 events shown; more matched. Narrow the time range or the query.`
- **`--json`** (Don, 2026-12-11): one document, `{"capped": false, "events": [...], "unreadable": [...]}`, the same
  shape as `SearchResult` and the Phase 6 API. Each event is the JSON the database stores; each unreadable row is
  `{"event_id", "source_file", "record_index"}` (P4-fix).
- **A stored row that can't be read** (P4-fix, Don 2026-12-11: choice A) doesn't stop the search. The other events are
  shown, then one line per archived file on stderr:
  `hunter-killer: 1 stored event from 50edefb5728e43ad_auth.log.gz can't be read by this version; run: hunter-killer reprocess 50edefb5728e43ad_auth.log.gz`.
  This happens when the model got stricter after the row was stored (the code pushed before P1-fix stored scoped
  IPv6 such as `fe80::1%eth0`). `reprocess` reads the archived file again with today's parsers.
- **Hostile text stays harmless on screen.** A stored value can hide terminal control codes (an ESC sequence in a
  user name can recolor or rewrite the screen; a right-to-left mark can reorder what you read). Text output writes
  every character Python calls unprintable as a visible escape (`\x1b`, `\u202e`) and a backslash as `\\`, so the
  line shows exactly what was stored. JSON output escapes every non-ASCII character (`\u001b`, `\u0085`).
- Exit codes: `0` worked (zero results and a capped search included); `1` it worked, but some stored rows could not
  be read (above); `2` the search could not run (a bad query, with its line and column; a time that is not ISO 8601,
  has no time zone, or an end not after the start; a bad `HK_` setting; a locked database; a storage error). One
  plain, printable line on stderr; no SQL runs.

## How data moves (details)

- **Inbox.** Each log type has an inbox folder, `data/inbox/<LOG_TYPE>/`; the folder name is the log type. Files in an
  unknown folder are left alone and a warning is logged.
  **Walking the inbox** (Block 9b, Don 2026-12-10): `ingest_once` makes the inbox folder of every readable log type,
  walks each one and its subfolders in sorted order, with one received time for the whole pass. Names starting with
  `.` are skipped silently (our own `.tmp-` files, editor swap files, `.DS_Store`). Symbolic links are skipped with a
  warning and never followed, so a link to `/etc/shadow` can't be read in. Loose files in `inbox/`, unknown folders
  and log types without a reader yet are left alone; each warning is logged once per process, not every pass.
  **Only regular files are read** (P3-fix, Don 2026-12-11): a named pipe, socket or device is left alone with a
  warning (a pipe would make the read wait forever), and the file is opened without waiting and checked again once
  open. **One file can't stop the pass** (P3-fix): a file that vanishes before it is read (a log rotator moved it) is
  skipped quietly; any other operating-system error on one file (no permission, name too long) is logged with its
  traceback and the file is remembered by size and modified time: skipped while unchanged, tried again once it
  changes, forgotten on restart. A storage error still stops the pass.
  **A parser bug costs one record, not the file** (P3-fix, Don 2026-12-11, choice C; it replaces the Block 9 rule
  that kept the whole file in the inbox): when a parser raises anything other than `ParseError`, that record is saved
  as a parse error with the reason `parser bug: <error type> (see the log)`, the traceback is logged at ERROR, the
  rest of the file is stored and archived, and the command exits 1. Once the parser is fixed, `reprocess` on the
  archived file brings the record back. (Before, one hostile syslog line could hide a whole `auth.log` this way.)
  **A splitter bug costs that file, not the pass** (P7X-fix, 2026-12-12): when a splitter raises anything at all,
  the file moves to `rejected/` with a `rejected` run row whose reason is `splitter bug: <error type> (see the log)`,
  the traceback is logged at ERROR, the pass goes on with the next file, and the command exits 1. Once the bug is
  fixed, moving the file back into the inbox reads it. (Before, a 7 KB Windows XML file nested 1,000 deep crashed
  every pass, so no Windows file after it was ever read.)
- **Half-written files.** A file is read only once it has not changed for `HK_INBOX_SETTLE_SECONDS`, so a copy still in
  progress is never read halfway.
- **Splitting into records.** Ingest only splits a file into records; it never interprets fields.
  - Line files (syslog): one record per line; the record index is the line number (counting from 1).
  - VPC Flow (Phase 7, `ingest/vpcflow.py`): the first line is the header; each other line becomes
    `canonical_json({name: value})`, so columns are matched by name; `NODATA`/`SKIPDATA` rows are skipped and counted
    (`log-sources.md`, "AWS_VPC_FLOW"). Lines are cut as in a line file (on `\n` before decoding, trailing `\r`
    dropped, a BOM dropped, blank lines skipped, a line over the record cap an error), and `record_index` is still
    the line number an editor shows, so the first record is index 2. Values are split on runs of spaces and tabs.
    A header over the record cap is a file error. `SKIPDATA` rows log one warning per file, with their count.
  - CloudTrail: the `{"Records": [...]}` file is opened and each entry becomes its own `RawLog`; the record index is its
    position in `Records` (from 1). A file whose outer shape is unreadable gives one `parse_errors` row (record index 0).
  - The size cap (`HK_MAX_RECORD_BYTES`) and `ParseError` apply **per record**, so a file can partly succeed.
  - **Text** (Don, 2026-12-08): files are read as UTF-8 and any invalid byte becomes `\ufffd` (`errors="replace"`),
    so odd bytes never crash a read. `\r\n` counts as a line end. The record cap is measured on the raw bytes, before
    decoding.
  - **Line files in detail** (Phase 3 Block 4): the bytes are split on `\n` only, before decoding (never
    `str.splitlines()`, which also breaks on `\x0b`, `\x1c`, `\u2028` and more). Every trailing `\r` is dropped.
    A **blank line** is empty or holds only spaces and tabs (Don, 2026-12-08): it is skipped and counted in
    `skipped`, and line numbers still count it. Any other invisible character goes to the parser, so it can't vanish
    unseen. A UTF-8 **BOM** (`EF BB BF`) at the very start of a file is dropped (Don, 2026-12-08); anywhere else it is
    kept as text. Occurrences are counted on the decoded text, because that is what the event ID is made of.
  - **CloudTrail in detail** (Phase 3 Block 5): the text is decoded and a starting BOM dropped, as for line files.
    **Strict JSON** (Don, 2026-12-08): duplicate keys and `NaN`/`Infinity` are refused, because Python would
    otherwise keep the last duplicate silently and AWS never writes either. Any `json.loads` failure (including
    `RecursionError` from very deep nesting, which is not a `ValueError`) or a top level that is not an object with
    a `Records` list gives one error at record index 0; extra top-level keys are ignored. Each entry must be an
    object; its text is `canonical_json(entry)`, and the record cap is measured on that text's UTF-8 bytes. An
    entry holding a lone surrogate escape (such as `\ud800`) is an error at its own index: it can't be encoded
    as UTF-8, and DuckDB would refuse it and fail the whole file. **Numbers JSON can't keep** (P3-fix): an integer
    longer than Python allows (4,300 digits) or a number too large for a float (`1e400`, which Python would read as
    infinity) is an error at its own index too, `record holds a number too large to read`; the other records are
    kept. Before, the first case made the whole file one error, and the second let infinity in. Digest files are spotted by `CloudTrail-Digest`
    in the path below the log-type inbox folder, never in the absolute path.
- **Gzip** (Don, 2026-12-08) is spotted by the file's first two bytes (`1f 8b`), never by a `.gz` name: a name is only
  a claim. The `HK_MAX_FILE_MB` cap is checked while unzipping, so reading stops as soon as it is passed.
- **Archive.** After a file is read and its results are saved, it is moved, gzipped again from its unzipped content with the gzip timestamp set to 0 (Don, 2026-12-10:
  the same log always gives the same archive bytes, whether it arrived plain or gzipped), to
  `data/archive/<LOG_TYPE>/<first 16 hex of the SHA-256 of the unzipped content>_<original name>.gz` (a name already
  ending in `.gz` gets no second one) (Don, 2026-12-10,
  `build-plan.md`). The name comes from the content, so two different files cannot collide, and one log always gets
  one name whether it arrived plain or gzipped (a gzip header holds a timestamp, so hashing the dropped bytes would
  not). Files sent to `rejected/` use the hash of the bytes on disk, because a broken gzip has no unzipped content. CloudTrail digest files are
  archived unread. **File names that are not UTF-8** (P3-fix): Linux allows any bytes in a name; each byte that
  is not valid UTF-8 is written as the text `\xff` in the archive or rejected name and in `ingest_runs.original_name`,
  because the database stores only valid text (before, such a name crashed the whole pass).
- **Rejected files.** A file over `HK_MAX_FILE_MB` (measured *after* unzipping, because a tiny gzip can unpack to
  gigabytes) or with broken gzip goes to `data/rejected/<LOG_TYPE>/`, with the reason in `ingest_runs`. For a rejected
  file the move comes *before* the run row (Block 9a): its name holds the hash of the bytes on disk, known only once
  they are copied. A crash in between leaves the file safe in `rejected/` without its row.
- **Crash safety.** A file's events, errors and `ingest_runs` row are written in one transaction; only then is the file
  moved. If the SIEM stops between the two, the file is read again and every event is skipped as a duplicate.

### Hand-off between ingest and parsers (Don, 2026-12-08)

- `RawLog` lives in `ingest/raw.py` (ingest makes it). `ParseError` lives in `parsers/errors.py`. Parsers import
  `RawLog` from `ingest`; `ingest` never imports from `parsers`.
- `parse(raw: RawLog) -> list[UdmEvent]`: 0 or 1 events in Phase 3.
- `ParseError(reason)` is a plain `Exception`, not a `ValueError`, so a parser bug is never mistaken for an unreadable
  record. The reason must be non-empty text and is cut to its first 1,024 characters, the same limit as `raw_excerpt`,
  because a parser may quote hostile input in it (Don, 2026-12-08).
- `UdmEvent` requires `metadata.id`, so it is set when the event is built. One shared parser helper fills
  `metadata.id` (`make_event_id(raw.log_type, raw.text, raw.occurrence)`), `metadata.log_type` and
  `metadata.ingested_timestamp` from the `RawLog`. Every parser uses it; no parser sets them another way.
- **JSON lines** (`split_json_lines`, Phase 7, for `WINEVTLOG`; Phase 11 also `AWS_ROUTE_53`, Phase 13 `GUARDDUTY`): one strict-JSON object per line, read with the
  same hooks as CloudTrail (moved to `ingest/strict_json.py` so both use one copy); each record's text is its
  `canonical_json`. Parsers of JSON records (`parse_winevtlog`, like `parse_vpc_flow`) read only canonical text.
- **W3C extended logs** (`split_w3c`, Phase 12, for `WINDOWS_FIREWALL`): `#Fields:` names the columns of the rows after it (the newest one counts), `#Computer:` (ours, written by the forwarder) names the machine, other `#` lines are skipped; a row with the wrong number of values, or before any good `#Fields`, is an error for that row.
- **Windows event XML** (`split_event_xml`, `ingest/eventxml.py`, Phase 7, Don 2026-12-12): read with `defusedxml`
  (DTDs forbidden); one event per line, or a whole document of `Event` elements; each event becomes the same flat
  object as an NXLog JSON line, and its record text is that object's `canonical_json`, so one parser reads both
  forms (the VPC splitter does the same with header-named columns). `split_winevtlog` picks the form per file: `<`
  first (after a BOM and spaces) means XML. Rules: `log-sources.md`, "Event XML".
- Parsers whose times can lack a zone take `tz` (the `HK_SYSLOG_TZ` zone) as a keyword: `parse_nix_system` and,
  from Phase 7, `parse_winevtlog` (NXLog's default `EventTime` has no zone).
- **Sub-parsers (Phase 10, Don 2026-12-13).** A log type's parser hands a record to a sub-parser by what wrote it:
  `parse_winevtlog` by channel and provider (`parsers/sysmon.py`, `powershell.py`, `defender.py`, ... ), and
  `parse_nix_system` by program (Sysmon for Linux, auditd, Wazuh, Suricata, cron, systemd ...). A sub-parser takes a flat
  field dict (plus the header facts it needs) and returns the UDM field dict; the log type's parser still builds the
  event with `to_event`, so `metadata.id` and `log_type` never change. `parsers/auditd.py`, `parsers/wazuh.py` and
  `parsers/suricata.py` (Phase 12) are also registered for their own log types, `AUDITD`, `WAZUH` and
  `SURICATA_EVE`, for files dropped in their inbox folders. `parsers/zeek.py` (`BRO_JSON`, Block 12.8) and
  `parsers/velociraptor.py` (`VELOCIRAPTOR`, Block 12.9) work the same way: their own inbox, plus the `NIX_SYSTEM`
  programs `zeek`/`zeek-<log>` and `velociraptor-rows`. Both are built from hand-written samples (Don's card,
  2026-12-13) until the lab runs them. Zeek's `read_json_object` is shared with Velociraptor; an inbox file's name
  names the Zeek log once the archive's `<16 hex>_` is taken off (ingest and reprocess pass the archive name).
  Sysmon for Linux's XML is read with `ingest/eventxml.py` (parsers may import from `ingest`, never the reverse).
  The helpers that read a flat Windows field dict (`text`, `whole`, `put`, `use`, `unmapped`, `leftover`,
  `hex_pid`, `decimal_pid`, `user`) live in
  `parsers/winfields.py`, so `winevtlog.py` and its sub-parsers share them without importing each other in a circle.
- `RawLog`'s received time is **one time per file**: the run's `started_at`. It becomes `ingested_timestamp`, and it is
  the "now" for the syslog year rule, so reading the same file gives the same events every time.

### Repeatable event IDs

`metadata.id` is **required** (no random default). It is built by `udm.make_event_id(log_type, raw, occurrence)`:

```
SHA-256 hex of:  log_type + "\x1f" + canonical raw + "\x1f" + occurrence
```

- **Canonical raw.** CloudTrail record: `json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
  Syslog: the line without its newline. Sorting the keys means the same record always gives the same text.
  The CloudTrail text is built by `udm.canonical_json(record)`, which ingest calls when it splits the file; the
  result is the `RawLog` text and is what ingest compares to count occurrences. `make_event_id` takes text only.
  It rejects an unknown log type, an occurrence below 1, empty text and text ending in a newline.
- **Occurrence** is 1 the first time that exact raw record appears in the file, 2 the second time, and so on.
  Ingest counts it. So two identical syslog lines in the same second are both kept, and reading the same file twice
  gives the same IDs, which storage skips. Dropping a longer copy of a log file stores only the new lines.
- `"\x1f"` is the "unit separator" character, which never appears in normal text, so the three parts cannot blur together.
- The source's own ID, such as CloudTrail's `eventID`, goes in `metadata.product_log_id`.

### Reprocessing after a parser fix

Every stored event records its source file (the archived name) and record index. These are storage columns, not UDM
fields. `reprocess <archived file>` deletes that file's rows from `events` and `parse_errors`, reads the archived copy
again and writes a new `ingest_runs` row. Without the delete, the fixed parser's output would be skipped as duplicates.

Storage side (Phase 2 Block 7): `replace_file(con, run, events, errors)` runs `save_file`'s checks, then in **one
transaction** deletes the file's `events` and `parse_errors` rows and saves the new read. It returns
`ReplaceResult(deleted_events, deleted_errors, saved)`. `ingest_runs` rows are history and are never deleted. An
`event_id` stored by a different file is not touched and counts as a duplicate. Any failure undoes the deletes too.
Only an `ok` run may replace a file (Don, 2026-12-08): a `rejected` or `skipped` re-read carries no rows, so it would
wipe the old ones and store nothing. It raises `ValueError` and the old rows stay.

The command (Phase 3 Block 10b, Don 2026-12-10): `reprocess_file` in `runner.py` reads the archived copy with the same
split and parse code as `ingest`, then calls `replace_file`; the archived file stays where it is. The argument is a path
or a bare archive name (looked up in each readable `archive/<LOG_TYPE>/`; two matches is an error). A file outside
`archive/<LOG_TYPE>/` is refused. **Tamper check:** the 16 hex at the front of the name must equal the start of the
SHA-256 of the unzipped content, or the file was changed after archiving and is refused. A CloudTrail digest is refused:
it holds no events. A parser bug leaves the old rows in place (exit 1); anything that can't run exits 2.
DuckDB 2.0.1 allows deleting and re-inserting the same `event_id` in one transaction (checked for 3, 1,201 and 10,000
rows, and twice in one transaction), so no early commit is needed.

### The syslog listener (Phase 7)

Owner: `ingest` (`ingest/spool.py`, `ingest/listener.py`). The rules are in `build-plan.md`, Phase 7; in short:

- **Where it runs.** Inside `serve`, as a third task beside the watcher and the web server, and alone as
  `hunter-killer listen` (for use with `watch`). It never touches DuckDB: it only writes inbox files, so the
  one-writer rule doesn't bind it, and every message takes the normal path (archive, `reprocess`, event IDs).
- **Where it listens.** UDP and TCP on `HK_SYSLOG_HOST:HK_SYSLOG_PORT` (`127.0.0.1:5514`). Loopback only, like the
  web server: it has no login. A local rsyslog relays the lab's machines to it. Both ports are opened first, so a port
  in use is one plain line and exit 2. Only then are hidden spool files left by a crash released (`recover_spools`):
  holding the port shows no other listener on it is still writing them, and a file whose name holds the process id of
  a program still running is left alone (another listener on another port may share the inbox; block 7.1e review). `listen` never opens the database, so it runs
  beside `watch`, which holds it.
- **Wiring (Block 7.1e).** `runner.bind_listener(settings)` builds the spool and the `Listener`, binds both sockets
  (`ListenError` with the one-line message if it can't) and releases leftovers; `runner.run_listener(listener, stop)`
  serves until the `stop` event is set, ticking each second, then closes the sockets and releases the spool file.
  `serve` binds the web port, then the syslog ports, before anything starts; `listen` sets `stop` on Ctrl-C or
  SIGTERM. **If the listener fails while `serve` runs** (P7-fix), the error is logged at once and `serve` stops
  cleanly (the watcher's pass ends, the database closes) with one line and exit 2: a SIEM that looks healthy while
  it receives nothing would lose every message unseen. `listen` stops the same way (one line, exit 2). A listener
  whose once-a-second tick fails ends at once (it no longer waits for Ctrl-C), and its sockets are always closed.
- **Framing.** UDP: one datagram is one message. TCP (RFC 6587), decided per frame: a frame starting with a digit is
  *octet counting* (`LEN SP MSG`, LEN at most 10 digits); anything else is *non-transparent framing*, ending at LF. A
  frame longer than `HK_MAX_RECORD_BYTES` is cut to it and counted; the rest is read and thrown away in pieces of at
  most 64 KiB, so a sender can't fill memory. Digits not followed by a space within 10 digits (`2024-...`) make the
  frame a line after all, as rsyslog does. A line's LF is dropped, and a CR just before it. The framing is a plain
  class with no sockets (`Framer`: bytes in, messages out), so it is tested byte by byte. At most
  `HK_SYSLOG_MAX_CONNECTIONS` TCP connections (more are closed at once and counted); a connection idle for 120
  seconds is closed.
- **Rate cap.** A token bucket allows `HK_SYSLOG_RATE` messages a second over UDP and TCP together (with a burst of
  the same size). Over it, **TCP waits** (Block 10.1b, 2026-12-13): the connection stops being read until the
  bucket has a token, so the sender's own queue holds the rest (rsyslog keeps its queue and retries; nothing is
  lost). **UDP drops** and counts, because a datagram can't be told to wait. Before 10.1b TCP dropped too: a lab
  boot lost 2,033 messages and Wazuh's first backfill 382, which rsyslog had counted as delivered. Once a minute, if any count is not zero, one log line
  gives the counts: received, cut, dropped, connections refused, and failed (a spool write that raised an `OSError`,
  such as a full disk: that message is lost). The line is at ERROR when a write failed, at WARNING when something was
  cut, dropped or refused, else at INFO.
- **Spool files.** Messages are appended, one line each, to a hidden file
  `inbox/NIX_SYSTEM/.spool-<minute>Z-<pid>-<n>.log`, created new (a name already taken is skipped), mode 0600, never
  through a link (the inbox walk skips names starting with `.`). The file is renamed with `os.replace` to the visible
  `inbox/NIX_SYSTEM/listener-<YYYYMMDDTHHMM>Z-<n>.log` (`<n>` keeps names unique) when the UTC minute ends (a timer
  checks each second, so a quiet minute is released too), before a write would take it past `HK_MAX_FILE_MB`, at
  shutdown, and, for a hidden file left by a crash, at start-up. The settle check then waits as for any file.
- **What a line holds.** The message bytes as received, with one trailing LF (and a CR before it, or a NUL) dropped.
  Every other control byte (below 0x20 except tab, and 0x7F) is written as `#` and three octal digits, as rsyslog
  does: LF is `#012`, CR `#015`, NUL `#000`. So one message is always one line, and a sender can't forge a second log
  line. The cap is checked after escaping. Bytes are kept as they are; the splitter decodes them as UTF-8 with bad
  bytes replaced, as for every file.
- **Known limits.** The sender's address isn't kept (on loopback it is always this machine). Over TCP a line that
  starts with digits and a space (`12 x`) is read as octet counting (RFC 6587 can't tell them apart); senders put
  `<PRI>` first, so real syslog never does this. UDP has no delivery check: datagrams that arrive faster than the
  listener reads them are lost in the operating system's buffer, where nothing can count them (block 7.1d review:
  20,000 sent at full speed, about 15,600 lost that way). Relay over TCP for anything that must not be lost. Two identical messages
  in two different spool files get the same event ID, because the occurrence count restarts per file; with times to
  the second this needs the same line in the same second across a file change.

### Other rules

- **Two timestamps.** `metadata.event_timestamp` is when it happened. `metadata.ingested_timestamp` is when the SIEM read it.
- **Syslog files have no year or timezone.** The timezone comes from `HK_SYSLOG_TZ` (default `UTC`). The year is the year
  of the received time **as seen in `HK_SYSLOG_TZ`**, or the year before if that would put the event more than a day
  after the received time (exactly one day is still this year). A date that doesn't exist (Feb 29 in 2027, `24:00:00`)
  is a `ParseError`. ISO lines carry their own year and offset, so neither rule applies to them (Block 8a).
- **Parse failures never crash anything.** A parser raises `ParseError` with a plain-language reason; the runner saves it
  as a `parse_errors` row. A syslog line whose header parses but whose message is unknown is **not** an error: it becomes
  a `GENERIC_EVENT`. Only a record that cannot be read at all is a `ParseError`.
- **Size limits**, because logs are hostile input: `HK_MAX_RECORD_BYTES`, `HK_MAX_FILE_MB`, `HK_MAX_SEARCH_RESULTS`.
- **One writer.** DuckDB allows only one process to write. Database calls run in a worker thread so the API stays responsive.

## Storage (DuckDB)

All times are `TIMESTAMPTZ` stored in UTC (the connection's time zone is set to UTC). All SQL uses `?` placeholders.

- **Opening it:** `storage.connection.connect()` is the only place that opens the database. It makes the parent
  folder if missing, sets UTC, and raises `DatabaseLockedError` (another process holds the file) or `StorageError`
  (a folder, a path with a NUL character in it, or any other open failure), each naming the path. (DuckDB would cut
  a path at a NUL and open a different file; P2-fix.)
- **DuckDB 2.x** (2.0.1 installed). It returns `TIMESTAMPTZ` values with Python's own `zoneinfo`, so `pytz` is
  **not** needed (checked in Block 1). Relations from `con.sql(...)` no longer have `fetchone()`; read results
  with `con.execute(sql, params).fetchone()` or `.fetchall()`.

**`events`**: common fields as real columns (fast filters), plus the full event as JSON (nothing lost).

| Column | Type | From |
|--------|------|------|
| `event_id` | `VARCHAR PRIMARY KEY` | `metadata.id` |
| `event_timestamp`, `ingested_timestamp` | `TIMESTAMPTZ` | `metadata.*` |
| `log_type`, `event_type`, `product_event_type` | `VARCHAR` | `metadata.*` |
| `principal_hostname`, `target_hostname` | `VARCHAR` | `*.hostname` |
| `principal_ip`, `target_ip` | `VARCHAR[]` | `*.ip` (a DuckDB list, so "any value matches" works with `list_contains`) |
| `principal_userid`, `target_userid` | `VARCHAR` | `*.user.userid` |
| `action` | `VARCHAR[]` | every `action` from every `security_result` entry, in order, repeats removed |
| `source_file`, `record_index` | `VARCHAR`, `INTEGER` | storage only, for `reprocess` |
| `event` | `JSON` | the whole `UdmEvent` |

How values are stored (settled in Phase 2, Block 0):

- **List columns are never NULL.** `principal_ip`, `target_ip` and `action` hold `[]` when there is nothing. In SQL,
  `NOT list_contains(NULL, x)` is NULL ("unknown"), so a NULL list would make `NOT field = "x"` drop events that lack
  the field. With `[]` the answer is a clear "no", and those events still match. Plain text columns stay NULL when empty.
- **IP text form:** `str(ip)` of pydantic's address type: IPv4 as dotted digits, IPv6 lowercase and shortened
  (`2001:db8::1`). One form only, so Phase 4 searches compare like with like.
- **JSON column:** always `UdmEvent.model_dump_json()`. Reading it back with `UdmEvent.model_validate_json()` must give
  an identical event (tested).
- **`ingested_timestamp`** is stored exactly as the pipeline set it. Storage never fills in or changes it.

Writing:

- **`write(con, records)`** takes an open connection (from `connect()`) and a list of `StoredEvent` records. Each one holds the `UdmEvent` plus its `source_file` and
  `record_index` (the event model has no place for them, because they are not UDM fields). `StoredEvent` and
  `event_row()` live in `storage/rows.py` (Block 3): only a real `UdmEvent` is accepted (`InstanceOf`, never a dict),
  `source_file` is never empty, `record_index` is a strict whole number from 1 to 2,147,483,647, and a record cannot
  be changed. An event holding a lone surrogate anywhere (a key or a value) is refused here, before any write starts
  (P2-fix): UTF-8 can't hold one, so it would break the write half-way or be changed silently.
- **Duplicates:** `INSERT … ON CONFLICT DO NOTHING RETURNING event_id` on the primary key. `RETURNING` gives back
  only the rows really inserted, so `inserted` is exact and `skipped = len(records) - inserted`. Repeats inside one
  batch are removed in Python first (the first one wins), so which copy is stored is our rule, not DuckDB's.
  (DuckDB 2.0.1 also keeps the first copy inside one `INSERT`, in 20 shuffled trials, but does not document it.)
- **Speed:** rows go in 500 per `INSERT` (many `VALUES (…)` groups). Measured in Block 4: 10k rows took 12.5 s one at
  a time with `executemany`, and 0.66 s in chunks of 500.
- **Errors:** an item that is not a `StoredEvent` gives `TypeError` before anything is written. Any DuckDB error rolls
  the transaction back and raises `StorageError`. (After an error DuckDB refuses every statement until `ROLLBACK`.)
  `write()` runs its own transaction; Block 5's whole-file save reuses the same insert step inside one larger one.
- `write` returns a `WriteResult` with `inserted` and `skipped` counts, and `inserted + skipped` always equals the
  number of records passed in. If one batch holds the same `event_id` twice, the first is inserted and the second
  counts as skipped.
- **One transaction per file.** A file's events, its `parse_errors` rows and its `ingest_runs` row commit together or
  not at all. A failed write rolls back and leaves the database as it was.

**`parse_errors`**: `log_type`, `source_file`, `record_index`, `received_at` (`TIMESTAMPTZ`), `reason`, and
`raw_excerpt` (the first 1,024 characters of the record, never the whole thing). The primary key is
`(source_file, record_index)` with `ON CONFLICT DO NOTHING`, so a file read twice (for example after a crash between the
commit and the move to `archive/`) cannot store its errors twice.

**`ingest_runs`**: one row per file read: `run_id`, `source_file`, `original_name`, `log_type`, `started_at`,
`finished_at`, `records_read`, `stored`, `duplicates`, `failed`, `skipped` (records ignored on purpose, such as blank
lines), `status` (`ok`, `rejected`, `skipped`), `reason`. `run_id` is the primary key, numbered 1, 2, 3 … by a DuckDB
sequence (`source_file` cannot be the key, because `reprocess` writes a second row for the same file).

**Saving a file** (Block 5, split into 5a and 5b):

- **Input records** (`storage/runs.py`, 5a). `StoredParseError` holds one `parse_errors` row; it is not called
  `ParseError` because the parsers raise an exception with that name. `IngestRun` holds what the caller knows about a
  run: `source_file`, `original_name`, `log_type`, `started_at`, `finished_at`, `records_read`, `skipped`, `status`,
  `reason`. Both refuse wrong values (log type outside the six, empty text, negative or non-whole counts, times without
  a time zone) and cannot be changed after they are made. Times are turned into UTC.
  - `raw_excerpt` is cut to its first 1,024 characters by the record itself, so every path keeps the promise. A lone
    surrogate in it (half of a two-part Unicode character, which UTF-8 can't hold) is kept as a visible escape
    (`\ud800`) (P2-fix). `reason` (in both records) is cut at 1,024 characters too.
  - Counts and positions are at most 2,147,483,647, the most an `INTEGER` column holds (P2-fix).
  - A time at the calendar's edge (`0001-01-01T00:00:00+05:00`) is a validation error, never `OverflowError`.
  - `record_index` is from 0 (0 = the whole file was unreadable).
  - `finished_at` may not be before `started_at`.
  - **Status and reason:** `rejected` and `skipped` need a reason; `ok` must have none.
- **`save_file(con, run, events, errors)`** (5b) saves the events, the parse errors and the run row in one
  transaction. It counts `stored` and `duplicates` itself from the write result and `failed` from the error list, so
  the run row matches what the database did, and it checks `records_read = stored + duplicates + failed + skipped`
  before writing anything. It returns `SaveResult(run_id, stored, duplicates, failed)`.
  - Also refused before writing: an event or error whose `source_file` or `log_type` is not the run's (so one file's
    rows can never be filed under another, which matters because `reprocess` deletes by `source_file`), and a
    `rejected` or `skipped` run that carries events or errors.
  - **A file whose outer shape is unreadable** (one `parse_errors` row, record index 0) counts as **1 record read**:
    `records_read=1, failed=1`, so the sum still holds.
  - A file saved twice (a crash between the commit and the move) gives a second run row with `stored=0` and every
    event counted in `duplicates`; its parse errors are not stored twice.
  - `write()` and `save_file()` share one transaction helper, `_transaction(con)`: `BEGIN`, then `COMMIT`, or
    `ROLLBACK` on any error (a DuckDB error becomes `StorageError`).

**Table rules** (`storage.schema.create_schema`, Phase 2 Block 2):

- Created with `CREATE TABLE IF NOT EXISTS`, all three in one transaction, so running it again changes nothing and a
  failure never leaves only some of them. It does not compare an existing table's columns with the code: changing a
  column later needs a migration.
- `NOT NULL` on every column except: in `events`, the hostnames, user IDs and `product_event_type`; in `parse_errors`,
  `raw_excerpt`; in `ingest_runs`, `reason`. So the database itself refuses a NULL list (the "`[]` not NULL" rule).
- `JSON` columns refuse text that is not JSON. `ingest_runs.status` has a `CHECK` for its three values.
- No extra indexes: DuckDB skips data by keeping min and max values per chunk, and indexes slow every insert. Only the
  primary keys get one.

**Reading** (`storage/reader.py`, Phase 2 Block 6): `query(con, sql, params)` returns a list of rows, each a dict of
column name to value. Values go in only through `?` placeholders. Before anything runs, DuckDB's own parser
(`con.extract_statements`) must find **exactly one `SELECT`**: several statements (`SELECT 1; DROP TABLE events`),
any other kind (`DROP`, `INSERT`, `DELETE`, `UPDATE`, `COPY`, `ATTACH`, `PRAGMA` …) and empty text are refused with
`ValueError`. **Every query also runs inside a transaction that is always rolled back** (Block P2-fix): a SELECT can
hide a change (`WITH x AS (DELETE FROM events RETURNING *) SELECT ...` is a SELECT to DuckDB), and the rollback undoes
it, so `query()` can never change data. Because of that it must not be called inside an open transaction: it
raises `StorageError`, and DuckDB marks that transaction as failed (the caller must roll it back). `params`
must be a list or tuple, never text (a string would be read one character per `?`). A DuckDB error (such as an
unknown column) becomes `StorageError`.
No result cap yet: `HK_MAX_SEARCH_RESULTS` arrives with Phase 4.

**Health** (Phase 6, Block 6.2) shows, per log type: the newest `ingested_timestamp` and its age, events ingested in the
last 24 hours, parse errors in the last 24 hours, the share of `GENERIC_EVENT`, the newest `event_timestamp` and its
lag behind ingest, events dated more than 5 minutes in the future, and files waiting in the inbox; plus the last 20
ingest runs. The ingest time shows a source that has gone quiet; the event time shows a source whose events arrive
late. No alerts (Don, 2026-12-11): the page states what it sees in words. Inbox files are counted (up to 10,000)
only in a folder named after a known log type, skipping hidden names and links as the runner does: a log type name
read from the database never becomes a path (Block 6.2 review). Every time in the report is UTC.

**To check while building, not settled yet:**

- Phase 4: events store `additional` as plain keys, but UDM Search writes `additional.fields["key"]`. **Settled in
  Block 4.1:** the field map turns it into the JSON path `$.additional."key"`. A key is 1 to 128 characters,
  any but `"`, `\` and control characters (P11-fix, 2026-12-13; it was letters, digits and `_ . : - @`), so a quote can
  never end the path early; the path goes to DuckDB as a `?` value, and inside the quotes every other character is
  plain (checked for all printable ASCII, accented letters, emoji and CJK). Every key in every sample fits.

### The search field map (`search/fields.py`, Phase 4 Block 4.1)

- Built once, at import, by walking `UdmEvent`: one entry per leaf field, 139 in all since Block 8.1a (91 before
  Phase 8, plus 12 GeoIP and asset leaves under each of the 4 nouns), plus the two `.seconds` numbers
  (`metadata.event_timestamp.seconds`, `metadata.ingested_timestamp.seconds`) and `additional.fields["key"]`.
- `<noun>.asset.attribute.labels["key"]` (Block 8.1a): `label_field` gives a list-of-text entry; the SQL reads the
  label list as JSON objects, keeps those whose `key` is the key (a `?` value) and takes their `value`s, so key and
  value always come from the same label. Then the usual list rules apply (any value matches, `!=` included).
  A field type the walk does not know stops the import, so a new model field can't be silently unsearchable.
- Each entry has: the UDM path, a kind (text, IP, number, timestamp, fixed list with its values), whether it sits in a
  list at any level (the "any value" rule), the JSON path into `event` (`[*]` at each list level, such as
  `$.security_result[*].action[*]`), and the promoted column when there is one (13 of them, such as
  `principal.ip` -> `principal_ip`, `security_result.action` -> `action`).
- Field names reach SQL only from this map; a JSON path is always passed as a `?` value.
- An unknown path is an error that suggests the closest known one.

### Reading search text (`search/grammar.lark`, `search/parse.py`, Phase 4 Block 4.2)

- `parse_query(text)` returns a small tree: `Comparison(path, key, op, value)` with a `Text`, `Number` or `Regex`
  value, inside `And`, `Or` and `Not`. It checks only the shape of the text; fields and types are Block 4.3.
- lark's LALR parser builds the tree while it reads (linear time; 2,000 nested brackets are fine).
- `QuerySyntaxError` says "line L, column C: why", or "the query ended early; expected ..." or "the query is empty".
  A query that is one bare word (`mimikatz`, `principal.ip`) gets a hint instead: a search compares a field with a
  value, such as `principal.hostname = "mimikatz"` (P4-fix; it used to crash with `IndexError`).
- The nesting limit (32, Don 2026-12-11) is checked in 4.3 with a loop, so the recursive steps after it stay
  far from Python's stack limit.

### Checking a query (`search/check.py`, Phase 4 Block 4.3)

- `check_query(text)`: length (at most 10,000 characters), then broken characters (a lone surrogate, which a
  non-UTF-8 terminal makes from a bad byte, is refused with its line and column; P4-fix), then `parse_query`, then
  depth (at most 32), then the number of regexes (at most 20; P4-fix, Don 2026-12-11: building a heavy pattern such
  as `\pL{400}` takes a third of a second, and 454 of them took 152 seconds), then each comparison against the field
  map. Result: `Compare(field, op, value)` (the value is `str`, `int` or `Regex`)
  inside `And`, `Or`, `Not`. Every mistake is a `QueryError` with line and column, before any SQL exists.
- `QuerySyntaxError`, `UnknownField` and `QueryError` share one base, `SearchError`, so callers catch one type.

### Turning a checked query into SQL (`search/sql.py`, Phase 4 Blocks 4.4 to 4.7)

- `to_where(checked)` returns `Where(sql, params)`: the text after `WHERE`, and the values for its `?` slots.
- A promoted column is used by name (only names from the field map that are real `events` columns); any other
  field reads `json_extract_string(event, ?)` with the JSON path as a value. No user text ever becomes SQL text.
- **Every comparison is wrapped as `coalesce(..., false)`** (Block 4.4): SQL says NULL ("unknown") when a field is
  missing; the wrapper makes that a plain no, so `=` and `!=` both skip events without the field (the 4.0 rule),
  and `NOT` (4.7) can simply be SQL `NOT`.
- Built in steps: 4.4 single-value text and fixed-list `=`/`!=`, `AND`, `OR`; 4.5 list fields and numbers; 4.6
  regex; 4.7 `NOT`. While a part was not built yet it raised a `SearchError` naming its block; since 4.7 every
  checked query becomes SQL.
- **`NOT`** (Block 4.7) is plain SQL `(NOT ...)` around the part it covers. Because every comparison underneath is
  already a plain yes or no (`coalesce(..., false)`), `NOT field = "x"` matches events **without** the field, and
  `NOT principal.ip = "x"` means "no IP is x" (an empty list included), the 2026-12-10 rules. Without the
  `coalesce`, SQL's "unknown" would make `NOT` skip those events.
- **List fields** (Block 4.5) match if **any** value matches, `!=` included (Don, 2026-12-10). A promoted list
  column (`principal_ip`, `target_ip`, `action`) and a JSON list (path with `[*]`, which DuckDB reads as a list) go
  through the same helper: `=` is `list_contains(list, ?)`; `!=` is
  `len(list_filter(list, lambda v: v IS NOT NULL AND v != ?)) > 0`. Blank (JSON null) entries never count, and an
  empty list matches neither `=` nor `!=`, like a missing field. DuckDB 2.0 accepts only the `lambda v:` form.
  **A list of numbers** (Phase 11, Block 11.1: `network.dns.questions.type`, `network.dns.answers.type`) takes every
  number operator, and again any value matches: `len(list_filter(list, lambda v: TRY_CAST(v AS BIGINT) <op> ?)) > 0`.
  A value that is not a whole number never matches, as for a single number field.
- **Number fields** (Block 4.5) take `=`, `!=`, `<`, `<=`, `>`, `>=`, the operator written from a fixed set of six.
  A JSON number reads `TRY_CAST(json_extract_string(event, ?) AS BIGINT)`, so anything that is not a whole number is
  NULL and matches nothing. `.seconds` on a time column is `floor(epoch(column))`: whole seconds since 1970, as
  SecOps's `.seconds` (a fraction of a second never rounds up).
- **Regex** (Block 4.6): `regexp_matches(read, ?)`, RE2, unanchored; `nocase` adds DuckDB's fixed `'i'` option
  (chosen by a yes/no flag, never by typed text). `= /x/` is "matches"; `!= /x/` is "has the field and does not
  match"; on a list field each is "some value", through the same `list_filter` helper as 4.5. The pattern is
  checked before any SQL exists: `check_query` test-runs it once on a small in-memory DuckDB, so a pattern RE2
  refuses (an unclosed bracket, a lookahead `(?=`, a back-reference `\1`, a repeat over 1,000) is a `QueryError`
  with RE2's reason and the regex's line and column. DuckDB, not Python's `re`, because the two regex languages
  differ and only DuckDB's answer is the one the search gets (Don, 2026-12-11). Each distinct pattern is checked
  once and the answer kept (a cache of 256 patterns; P4-fix).
- For Phase 4: an IPv4 address written as IPv6 (`::ffff:10.0.0.5`) is stored in that form, so a search for `10.0.0.5`
  does not match it. None of our sample logs write addresses this way; convert only if one does.

## Time in searches

- UDM Search filters on event time (`event_timestamp`); the time range is given separately from the query.
- `search(con, query, start, end)` (Block 4.8): `start` is included and `end` is not (`start <= event_timestamp <
  end`), so back-to-back ranges never count an event twice. Both must carry a time zone and `end` must be after
  `start`, or a `SearchError` says so. Results come **newest first** (ties by `event_id`, so the order never
  changes between runs), capped at `HK_MAX_SEARCH_RESULTS`: one extra row is fetched, and if it comes back it is
  dropped and `capped` is True (Don, 2026-12-11: newest first; a capped search returns what fits, not an error).
  Each stored `event` JSON becomes a `UdmEvent` again through pydantic, **one row at a time** (P4-fix): a row that
  fails is left out of `events`, listed in `unreadable` as `UnreadableRow(event_id, source_file, record_index)`, and
  logged as a warning with pydantic's first reason (where and why, never the stored value). It still counts toward
  the cap. `max_results` must be 1 to 100,000 (`ValueError` otherwise: a programming mistake, not a query one).

## Enrichment (Phase 8)

The block-by-block plan, with alternatives, is in `build-plan.md`, "Phase 8". In short:

- **Contract:** `enrich(event, context) -> UdmEvent` only adds fields; it never changes or removes a value a parser
  wrote. It runs in `runner._parse_all` right after each parse, so `ingest`, `watch`, `serve` and `reprocess` all
  enrich the same way. Events stored before Phase 8 stay as they were.
- **GeoIP** (`enrich/geoip.py`): `HK_GEOIP_DB` (a city `.mmdb`) and `HK_ASN_DB` (an ASN `.mmdb`), both optional, read
  with `maxminddb`, each file read into memory once (at most 512 MB), never memory-mapped: a mapped file that is
  overwritten in place kills the process (SIGBUS). A missing file, a folder, a pipe or device, an oversized or a
  damaged file is a `GeoIpError` naming the file; a lookup never raises (a failure is one warning, then no entry).
  Database values are checked one by one: names must be text (cut to 256 characters), the AS number a whole number
  from 0 to 4,294,967,295; anything else is left out. Every public address in `principal.ip`, `src.ip` and `target.ip` gets one `ip_geo_artifact` entry
  on the same noun: `ip`, `location.country_or_region`, `location.state`, `location.city` (English names) and
  `network.asn` (digits as text) and `network.organization_name`. An IPv4-mapped address (`::ffff:a.b.c.d`) is looked
  up as IPv4. Private and special ranges are skipped from an explicit list (RFC 1918, loopback, link-local, CGNAT
  `100.64.0.0/10`, ULA `fc00::/7`, multicast, unspecified, broadcast), not with `is_global`, which also skips the
  documentation ranges our samples use. An address with no answer gets no entry.
- **Assets** (`enrich/assets.py`, Blocks 8.2a and 8.2b): `HK_ASSETS_CSV`, a hand-kept UTF-8 CSV (a byte-order mark is
  fine) whose header names `ip,hostname,owner,role,criticality` in any order and letter case. Each row needs `ip` or
  `hostname`; blank lines and lines whose first cell starts with `#` are skipped. A bad row (wrong number of
  values, an IP that is not one or is scoped, a hostname with other characters than letters, digits, `- _ .`, a
  value over 256 characters, an IP or hostname already used: the first row wins) is skipped and logged with its
  line (the first 20, then a count). A bad file (not UTF-8, a NUL, a broken quote, a wrong header, more than 10,000
  rows or 1 MB) is refused whole. A noun (all four: the list describes our own machines, the observer included)
  whose hostname (any letter case, final dot ignored) or IP (an IPv4-mapped address matches its IPv4 row) matches,
  hostname first, gets `asset.hostname` (the CSV's spelling), `asset.category` (the role) and the labels `owner`
  and `criticality`; empty cells add nothing. The CSV never fills `hostname`, `ip` or `user`, and a noun that
  already has an `asset` keeps it.
- **Reloading** (`enrich/context.py`, Block 8.1c): `InboxState.context` (a `ContextFiles`) keeps each file open
  between passes; `ingest_once` calls `refresh` once per pass, which opens a file again only when its device, inode,
  size or modified time changed (one `stat` per file per pass). A missing or broken file is one warning, repeated
  only when the problem changes, and a broken file is not read again until it changes. The events go on without that
  context, or with the last good copy of the same file (half a download copied over last month's file must not
  switch GeoIP off). A changed setting starts over: it never keeps another file's copy. `reprocess` opens the files
  once for its run.
- **A bug in enrichment** costs no event: that file's events are stored as parsed from that point on, and the error
  is logged once per file with its traceback.
- **Getting the files** (`scripts/get_geoip.py`, Block 8.6, Don 2026-12-12): a separate script, run by hand, downloads
  this month's DB-IP Lite city and ASN files (the month before if this month's is not out yet), HTTPS only, capped
  at 256 MB zipped and 512 MB unzipped, checks each with `open_database` and its `database_type` (`DBIP-City...`,
  `DBIP-ASN...`), and renames it over `dbip-city-lite.mmdb` / `dbip-asn-lite.mmdb` in `data/geoip/`, so the
  settings never change and the reload above picks up the new month. The `hunter_killer` package never imports it:
  the SIEM makes no network calls.
- **Credit:** every page shows the line the GeoIP licence asks for, picked from the open database's own
  `database_type` ("DBIP..." gives "IP Geolocation by DB-IP" linked to db-ip.com; "GeoLite2..." gives MaxMind's
  sentence and link; any other type, none). `serve` gives the watcher and the pages one `InboxState`, and the pages
  read its credits fresh for each page.

## Retention (Phase 8)

- `storage/retention.py`, run by `hunter-killer prune` and by `serve` once at start and then every 24 hours (under the
  writer lock): deletes `events` and `parse_errors` rows whose **ingest time** (`ingested_timestamp`, `received_at`)
  is older than `HK_RETENTION_DAYS` (30), and `ingest_runs` rows (`started_at`, the moment their events were received) and archived and rejected raw files
  (modified time, set when the SIEM wrote them) older than `HK_RAW_RETENTION_DAYS` (90). Ingest time, not event
  time: a forged time can't make an event vanish early or stay forever.
- A run row lives as long as its file: `reprocess` reads both (the original name, and the skipped mark that stops a
  CloudTrail digest being parsed again). A successful `reprocess` sets the file's modified time to the re-read time
  (never earlier), so its newly stored events can't outlive it.
- Raw days must be at least event days, so `reprocess` can re-read the file of any event still stored.
- The three row deletes are one transaction; files go afterwards, one by one. Only regular, non-hidden files
  directly in `<archive or rejected>/<LOG_TYPE>/` are deleted; links are never followed. A file that can't be
  deleted is logged and counted (`prune` exits 1), and the rest go on.
- It prints and logs what it deleted (rows per table, files). Until Phase 8 nothing is deleted.
- Phase 5: `detections` and `alerts` rows made (`created_at`, `first_seen`) before the raw cutoff go with the ingest
  runs, in the same transaction. An alert whose events were already pruned says so on its page.

## Backups (Phase 8)

- `storage/backup.py`, run by `hunter-killer backup` and by `serve` after each retention pass: `EXPORT DATABASE` in
  Parquet to `HK_BACKUP_DIR/.tmp-hk-<YYYYMMDDTHHMMSSZ>` (UTC), renamed to `hk-<...>` only once complete, so an
  `hk-` folder is always a whole backup. Then all but the newest `HK_BACKUP_KEEP` (7) such folders are deleted,
  and only after a new backup succeeded. Only real folders (never links) with that exact name are ever deleted;
  a `.tmp-hk-` folder left by a crash is cleaned up at the next backup.
- `serve` backs up only when one is due: no `hk-` backup yet, or the newest (by the time in its name) is a day old
  or more (P8-fix: restarting `serve` must not push a week of daily backups out). `hunter-killer backup` always
  writes one.
- The backup folder holds every stored log. A folder `backup` creates is made owner-only (`700`). A folder that
  already exists is never changed (P8-fix: `HK_BACKUP_DIR=/tmp` must not lock everyone else out); if others can
  read it, each backup logs a warning saying `chmod 700 <folder>`.
- Exit codes: 0; 1 if an older backup could not be deleted (or the folder listed); 2 if no backup was written.
- `connect(..., backup_dir=)` sets DuckDB's `allowed_directories` to the backup folder's full path **before**
  `enable_external_access = false` (DuckDB refuses the change afterwards). Every other file stays out of SQL's
  reach (DuckDB also always allows its own spill folder, `<db>.tmp/`).
- Restore, with the SIEM stopped: `storage.backup.restore(folder, new_db)` imports into a **new** file (it refuses
  one that exists), with SQL limited to the backup folder, because `IMPORT DATABASE` runs the folder's
  `schema.sql` and `load.sql` and a tampered copy could hold any SQL (P8-fix). Then point `HK_DB_PATH` at the new
  file. From the project folder: `python -c "from pathlib import Path; from hunter_killer.storage.backup import
  restore; print(restore(Path('data/backups/hk-...'), Path('data/restored.duckdb')))"`. The folder can be moved
  first; the run numbers carry on where they stopped.
- Backups outlive retention: an event deleted at 30 days can still be in a backup for up to `HK_BACKUP_KEEP` days.

## Detection (Phase 5, restored by Don 2026-12-12)

The rule language is in `udm-subset.md`, "YARA-L rules this SIEM runs"; the block plan is in `build-plan.md`, Phase 5.

- **Loading** (`detect/rules.py`, `detect/grammar.lark`): every `*.yaral` file directly in `HK_RULES_DIR` (no links,
  at most 64 KiB) becomes a checked `Rule`. A broken file is skipped and reported with its line and column; the other
  rules still run. Two files with one rule name are both refused. A rule's version is the SHA-256 of its file.
- **SQL selects, Python correlates** (`detect/engine.py`): each event variable's filter lines are joined with `AND`
  into one UDM Search text, checked by the search checker and turned into SQL by `search/sql.py`. Python then reads
  the placeholder values from each stored `UdmEvent`, groups by the `match` placeholders, tries the hop windows,
  checks the two-variable comparisons and the condition, and computes the outcomes.
- **What is new:** `rule_runs` keeps, per rule, the newest `ingested_timestamp` it has read and the `event_id` of the
  last event read at that time (events are read in `(ingested_timestamp, event_id)` order). A run reads events
  ingested after that marker and up to the run's start, **in batches** of at most `HK_MAX_RULE_EVENTS` events that
  match one of the rule's filters; each batch stores its detections and moves the marker before the next (P5-fix,
  so a flood of events is worked through instead of failing the rule on every run). A single-event rule checks exactly those events. A multi-event rule
  reads every event whose **event time** is within one window of a new event, and tries only windows that hold a new
  event. Those events around a batch are capped at `HK_MAX_RULE_EVENTS` per variable too (the batch's own
  events and the newest older ones, read separately so none is held twice): past it the run records
  `partial: ...` as its error while the marker still moves. A rule seen for the first time
  starts 24 hours back (Don, 2026-12-12), so ingesting sample files and then running `detect` finds them; older
  history is a retrohunt.
- **Hop windows** (Don, 2026-12-10): windows of the match length starting on whole minutes (Unix time). Only the starts
  where a window's events change are tried, two per event. A window whose kept events are all in the group's
  last detection gives no new detection (so a 48-hour window doesn't give one per minute as events leave it). At
  most 100 new detections per match group per batch; past that the run records `partial: ...` (P5-fix). Time sums
  near year 1 or year 9999 are clamped, so a forged event date can't crash a run.
- **Detections and alerts** (`storage/detections.py`): a detection's key is the SHA-256 of (rule name, match values,
  window start); a second insert is skipped (`ON CONFLICT DO NOTHING`). Each new detection joins an open alert with
  the same rule and match values whose span it overlaps, or opens a new one. Closing an alert is final: a later
  detection opens a new alert. The detections, the alerts and the marker move in one transaction, so a crash can't
  record a detection twice or skip one.
- **When rules run:** `hunter-killer detect` (one pass), `detect --rule NAME --start --end` (a retrohunt by event time;
  it doesn't move the marker), and `serve` every `HK_RULE_INTERVAL_SECONDS` (60) under the writer lock. A rule that
  fails (a retrohunt over too many candidates, a bad stored row, or any unexpected error, recorded as
  `internal error: ...`) records its error in `rule_runs`, and the other rules go on.
- **Exit codes:** `detect` and `rules` exit 1 when a rule file is broken or a rule failed, 2 when nothing could run.
- **Tables:** `rule_runs` (`rule_name` key, `rule_version`, `last_ingested`, `last_event_id`, `last_run_at`,
  `last_error`);
  `detections` (`detection_id` key, `rule_name`, `rule_version`, `severity`, `match_values` JSON, `window_start`,
  `window_end`, `outcomes` JSON, `event_ids` list of at most 1,000, `event_count`, `created_at`, `alert_id`);
  `alerts` (`alert_id` key, a sequence number, `rule_name`, `severity`, `match_values` JSON, `first_start`,
  `last_end`, `status` `open`/`closed`, `first_seen`, `last_seen`, `detection_count`, `closed_at`).

## API (Phase 6)

The block-by-block plan, with alternatives, is in `build-plan.md`, "Phase 6". In short:

- **`hunter-killer serve`** (Block 6.5) is one program: the inbox watcher and the web server, sharing the one database
  through `api/db.py`'s `Database` (Block 6.1). Each read runs on its own cursor in a worker thread; at most 2 run at
  once (a third gets HTTP 503); a read past `HK_SEARCH_TIMEOUT_SECONDS` is interrupted (HTTP 504). A read's slot is
  given back only when its thread has really finished, and a late answer is never sent: `cursor.interrupt()` stops a
  DuckDB query but not Python work after it, so past the limit it is always a 504. Only the watcher writes, under a
  thread lock. `memory_limit` is set from `HK_DB_MEMORY_MB`. A cursor is a new connection and does not inherit
  `SET TimeZone = 'UTC'`, so `Database` sets it on every cursor (Block 6.2 review).
- **JSON API** (Block 6.3): `POST /api/search` (`{"query", "start", "end"}` in, the `--json` document out),
  `GET /api/events/{event_id}`, `GET /api/health`. A query mistake is 400 with `{"error", "line", "column"}`.
  Every error is `{"error": ...}`: 400 bad body or time, 404 unknown event, 409 stored event this version can't read
  (names its file for `reprocess`, quoted as one shell word by `shlex.quote`, as on the command line;
  Block P6-fix), 413 body over 64 KiB, 415 search not sent as JSON, 503 busy (`Retry-After: 1`)
  or shutting down, 504 past the time limit, 500 database error (details only in the server log). A bad body never
  echoes the values it held. JSON replies escape every non-ASCII character (`\u202e`). `search --json` and the API
  share `SearchResult.document()` and `read_time()` (moved from `cli.py` to `search/run.py`).
- **Alerts and rules** (Phase 5, Block 5.9): `GET /api/alerts?status=open|closed`, `GET /api/alerts/{alert_id}`
  (the alert, its detections and the IDs of their events; IDs whose events retention has removed are listed in
  each detection's `missing_event_ids`, and the page shows them without a link, P5-fix), `POST /api/alerts/{alert_id}/close`, `GET /api/rules`
  (each rule, its last run and error, and the files that failed to load). Pages `/alerts`, `/alerts/{alert_id}`
  (with a close button: a same-site form POST to `/alerts/{alert_id}/close`) and `/rules`. The same guards as every
  other request.
- **Pages** (Block 6.4, Jinja + HTMX from a local file): `/` (search), `/events/{event_id}` (one event, every value
  under its UDM path, grouped by noun), `/health`. `POST /search` takes the page's form
  (`query`, `range` = `1h`/`24h`/`7d`/`30d`/`custom`, `start`, `end`; a time with no zone is UTC) and answers with
  the whole page, or only the results when HTMX sends `HX-Request: true`. Errors keep their status codes; HTMX is set
  to swap them in. Templates live in `api/templates/`, the style sheet in `api/static/style.css` (no inline styles:
  the CSP refuses them). `display.py` (`printable`, `visible`, `summary`, `flatten`) is shared with the command line.
- **`serve` in practice** (Block 6.5, `api/serve.py`): the port is opened first, so a port in use is one line and
  exit 2. Ctrl-C or SIGTERM: the web server finishes its requests, the watcher finishes its pass (never cut), then
  `Database.close()` waits for running reads (up to the time limit plus 5 seconds) and closes. A failed pass is
  logged and tried again next poll. `uvicorn` runs with `limit_concurrency` 32 (more get 503), keep-alive 5 s, no
  `Server` header, no proxy headers, no WebSockets, and a 10-second deadline for each request's headers (an idle
  or dribbling connection is closed, so 32 of them can't lock the pages out; Block 6.5 review). uvicorn's own
  Ctrl-C handling is off: `serve` handles the signals itself.
- **Guards on every request:** listens on `HK_API_HOST` (a loopback address only, `127.0.0.1` by default), with no login
  in the first version. The `Host` header must name this machine (`127.0.0.1`, `localhost`, `[::1]`), which stops a
  web page from reaching the server through DNS rebinding; the configured `HK_API_HOST` is accepted too, and the port
  must be `HK_API_PORT`. A POST (any method but GET, HEAD, OPTIONS) from another site's page is refused: a foreign
  `Origin`, or a `Sec-Fetch-Site` other than `same-origin` or `none`. Replies also carry `Cache-Control: no-store`.
  Bodies are capped at 64 KiB. Every reply carries a `Content-Security-Policy` that allows scripts, styles and requests
  from this server only. Stored log text is HTML-escaped **and** unprintable characters are shown as escapes.
  FastAPI's `/docs` page is off, because it loads its code from a CDN.

## Pages: the Cylon look (Phase 9)

The block-by-block plan is in `build-plan.md`, "Phase 9". The mockup is `design/mockup/`. In short:

- **Same rules as Phase 6.** Loopback only, the same Content-Security-Policy, HTMX with no inline script, autoescape
  plus `printable`/`visible`, plain forms that work without JavaScript. No `style="..."` attribute anywhere (the
  policy would drop it): every look is a class in `static/style.css`; positions from data are SVG attributes.
- **Banner** (`base.html`): black, CYLON in `static/cylon.woff2` (Roboto Flex, OFL 1.1, five letters), the scanner
  orb in CSS (`@keyframes`), still when `prefers-reduced-motion` asks. Under it one bar: the page name, Search,
  Alerts (open count), Rules, Health, and the server address.
- **Search page:** time ranges as pill radio buttons; results grouped as Time, Event type, Principal, Target, Action,
  Log type (no field lost); facet counts over the events shown, each value a button that adds
  `AND <path> = "<value>"` (form field `add`); pivots start a new search (form field `pivot`). Paths for both come
  from a fixed list; values are quoted with the grammar's escapes (`\"`, `\\`).
  Built in Block 9.2 as `api/view.py` (rows, facets, `narrow`): the `add` field is `<path>=<value>` (split at the
  first `=`); a value with any unprintable character gets no button and is refused (it could not be read back);
  the old query is bracketed unless it is one comparison or an AND list; a query with a mistake is left as it is,
  so its error points at the right column. An HTMX reply carries the new query box `hx-swap-oob`.
- **Event panel:** `GET /events/{id}/panel` (an HTMX partial) beside the results; the full `/events/{id}` page
  stays. Alerts that hold the event are linked.
  Built in Block 9.3: one reader (`event_view` in `pages.py`) feeds both views, so the panel never shows less
  than the page. `view.split_context` puts a noun's `ip_geo_artifact` and `asset` rows first (each row still
  shown once); `storage.detections.alerts_with_event` lists at most 20 alerts, newest first. Pivot buttons
  (`pivot=<path>=<value>`, paths `principal.ip`, `principal.hostname`, `target.user.userid`) replace the query;
  in the panel they go with the search form (its range), on the full page each is a small form with the 24
  hours around the event. The panel's Close button swaps in the empty `static/blank.html`.
- **Alert page:** open alerts listed beside it; match values and outcomes as cards; an SVG timeline of the stored
  events; at most 50 events read; the rule's description and source from `rules/` when it still loads.
  Built in Block 9.4 (`api/alert_view.py`): the side list is the newest 50 open alerts; events are read
  newest first, 50 at most, with the stored count and the unreadable ones counted; timeline dots are placed in a
  1000-unit SVG box (clamped to the window, colour class by the first ALLOW or BLOCK action); `Rule.text` keeps
  the loaded file's text, shown with line breaks kept and other unprintables escaped; a note says when the rule
  file changed since a detection (its version differs). DuckDB errors on this page become StorageError (500).
- **Alerts list, rules, health** (Block 9.5): statuses and severities as chips, from fixed tables
  (`view.STATUS_CHIPS`, `alert_view.SEVERITY_CHIPS`; an unknown word gets the plain chip); the alerts filter as
  pill links marked `aria-current`. Nothing new is read.

## Settings

All settings start with `HK_`. **Each one is added to `config.py` and `.env.example` in the phase that first needs it.**
In Phase 1, `config.py` and `.env.example` are trimmed to the Phase 1 settings.

| Setting | Default | Phase |
|---------|---------|-------|
| `HK_DB_PATH` | `data/hunter_killer.duckdb` | 1 (used by storage from Phase 2) |
| `HK_INBOX_DIR` | `data/inbox` | 3 |
| `HK_ARCHIVE_DIR` | `data/archive` | 3 |
| `HK_REJECTED_DIR` | `data/rejected` | 3 |
| `HK_INBOX_POLL_SECONDS` | `10` | 3 |
| `HK_INBOX_SETTLE_SECONDS` | `5` | 3 |
| `HK_SYSLOG_TZ` | `UTC` | 3 |
| `HK_MAX_RECORD_BYTES` | `262144` (256 KiB) | 3 |
| `HK_MAX_FILE_MB` | `100` (after unzipping) | 3 |
| `HK_MAX_SEARCH_RESULTS` | `10000` (at most 100,000, P4-fix) | 4 |
| `HK_API_HOST` | `127.0.0.1` (a loopback address only) | 6 |
| `HK_API_PORT` | `8000` (1024 to 65535) | 6 |
| `HK_SEARCH_TIMEOUT_SECONDS` | `30` (1 to 300) | 6 |
| `HK_DB_MEMORY_MB` | `1024` (64 to 65536): DuckDB's memory limit while `serve` runs | 6 |
| `HK_SYSLOG_HOST` | `127.0.0.1` (a loopback address only) | 7 |
| `HK_SYSLOG_PORT` | `5514` (1024 to 65535, not `HK_API_PORT`) | 7 |
| `HK_SYSLOG_RATE` | `1000` messages a second (1 to 100,000) | 7 |
| `HK_SYSLOG_MAX_CONNECTIONS` | `32` TCP connections (1 to 256) | 7 |
| `HK_GEOIP_DB` | unset (off): a city `.mmdb` file | 8 |
| `HK_ASN_DB` | unset (off): an ASN `.mmdb` file | 8 |
| `HK_ASSETS_CSV` | unset (off): the asset CSV | 8 |
| `HK_RETENTION_DAYS` | `30` (1 to 3,650): events, parse errors and runs, by ingest time | 8 |
| `HK_RAW_RETENTION_DAYS` | `90` (1 to 3,650, at least `HK_RETENTION_DAYS`): archived and rejected files | 8 |
| `HK_BACKUP_DIR` | `data/backups` | 8 |
| `HK_BACKUP_KEEP` | `7` (1 to 365) backups kept | 8 |
| `HK_RULES_DIR` | `rules` | 5 |
| `HK_RULE_INTERVAL_SECONDS` | `60` (10 to 3,600): how often `serve` runs the rules | 5 |
| `HK_MAX_RULE_EVENTS` | `25000` (1 to 1,000,000): events per batch of a live run, and candidate events per event variable (P5-fix lowered it from 100,000) | 5 |

Values refused at start-up (Phase 3 Block 1), each with a message naming the setting:

- An empty or blank path (`HK_DB_PATH` and the three folders): `Path("")` would quietly mean the current folder.
- Numbers that are not whole; a poll interval, record cap or file cap of 0 or less; a negative settle time (0 is allowed).
- `HK_SYSLOG_TZ` not exactly in Python's time-zone list. `utc` is refused: it works on a Mac (its disk ignores case)
  but not on Linux.
- Two of the three folders the same, or one inside another (an archive inside the inbox would be read forever).
- `HK_MAX_RECORD_BYTES` larger than `HK_MAX_FILE_MB` in bytes.
- `HK_MAX_SEARCH_RESULTS` above 100,000 (P4-fix, Don 2026-12-11): a huge cap loads every match into memory, and from
  2^63-1 up DuckDB's `LIMIT` can't hold it, so every search failed.
- Phase 8 (Block 8.0): a blank `HK_GEOIP_DB`, `HK_ASN_DB`, `HK_ASSETS_CSV` or `HK_BACKUP_DIR` (leave the optional
  files out to turn them off); a NUL character in any of the folder or file paths (a `.env` file can hold one);
  `HK_BACKUP_DIR` equal to, inside, or holding the inbox, archive or rejected folder; retention days outside 1 to
  3,650, `HK_RAW_RETENTION_DAYS` below `HK_RETENTION_DAYS`; `HK_BACKUP_KEEP` outside 1 to 365.

## Failure modes and tests, per module

| Module | What goes wrong, and what happens | Tests |
|--------|-----------------------------------|-------|
| `config` | A bad value (`HK_MAX_FILE_MB=abc`) stops startup with a clear message | Defaults load; an env var overrides; a bad value is rejected |
| `udm` | Invalid data raises a validation error (parsers turn it into `ParseError`) | Valid events load; typos, unknown fields, bad IPs, times without a zone and values outside the fixed lists are rejected; same input gives the same ID, a different occurrence or log type gives a different one |
| `storage` | Duplicate skipped and counted; a failed write rolls back and the file stays in the inbox; database locked gives a clear message | 10k inserts; duplicates skipped (also twice in one batch); a parse error stored once when a file is read twice; empty lists stored as `[]`; JSON reads back to an identical event; query by time, host and user; `reprocess` delete; a value like `'; DROP TABLE events` is stored as plain text |
| `ingest` | Half-written file waits; oversize or broken gzip goes to `rejected/`; oversize record or unreadable CloudTrail shape gives a `parse_errors` row | Samples split correctly; a small gzip that unpacks past the cap is rejected; identical lines get occurrences 1 and 2; archive names are stable |
| `parsers` | Anything wrong raises `ParseError`, never crashes; unknown syslog message becomes `GENERIC_EVENT` | Each sample matches its expected `.udm.json`; malformed and hostile samples (huge lines, odd Unicode) fail fast and cleanly |
| `search` | Bad syntax gives an error and no SQL runs; results stop at the cap; a stored row that no longer reads is listed, not fatal | Example queries from `udm-subset.md`; injection attempts are treated as values; regexes run in DuckDB's RE2 engine, which cannot backtrack forever |
| `api` | Bad requests get a JSON 4xx error; a busy database gets 503 | FastAPI `TestClient` per endpoint |
| `enrich` | A failed lookup or missing database leaves the event as it was, with a warning | Known IP gets a country; unknown IP unchanged; nothing is ever removed |
| `cli` | A writing command while `serve` runs stops with a clear message | Each command against a temporary database and inbox |

## Key decisions (short, informal)

- **DuckDB** for storage: a single file, columnar and fast at analytic queries, nothing to run.
- **UDM stored two ways**: common fields as columns plus the full event as JSON.
- **No detection rules** (Don, 2026-12-11): hunting is done with UDM Search, whose parser is built with `lark`.
- **One process, two asyncio tasks** (inbox watcher, web API). Deploying it is out of scope; it runs wherever Python runs.
- **At 100 times the volume** we would: write daily Parquet files and query them with DuckDB, read CloudTrail files as a
  stream instead of loading each file whole.

## Phase 0 decisions (Don, 2026-12-05)

Build CloudTrail first, then Linux syslog files; VPC Flow Logs later. No syslog listener
until Phase 7. Keep events 30 days and raw files 90 days. JSON first, pages in Phase 6. (The rule engine planned then was removed on 2026-12-11.)
Follow real UDM closely (see `docs/udm-subset.md`).

## Completeness-check decisions (Don, 2026-12-05)

Identical lines are kept, using an occurrence counter in the event ID. A `reprocess` command replaces a file's events
after a parser fix. Later-phase details are settled at the start of each phase, from the list below.

## Settle before building

- **Phase 4:** settled in Block 4.0 (2026-12-10). `search` returns `SearchResult(events, capped)`, fetching
  `HK_MAX_SEARCH_RESULTS + 1` rows so the extra row proves there were more. `connect()` sets
  `enable_external_access = false`, so no SQL can read or write files. The field map (Block 4.1) maps every searchable
  UDM path to a promoted column or a JSON path on `event`; `additional.fields["key"]` becomes a JSON path built from a
  checked key passed as a `?` value. `!=`, `NOT`, list and missing-field rules: `udm-subset.md`.
- **Phase 5:** removed (Don, 2026-12-11).
- **Phase 6:** settled in Block 6.0 (2026-12-11): `fastapi`, `uvicorn`, `jinja2` in the main dependencies, `httpx` in
  dev; HTMX 2.0.11 from a local file; the four settings above; the health rows (Block 6.2); POST for searches; `/docs`
  off. See `build-plan.md`, Phase 6.
- **Phase 7:** settled in Block 7.0 (2026-12-11): the message cap is `HK_MAX_RECORD_BYTES`, the rate cap
  `HK_SYSLOG_RATE`, the bind address `127.0.0.1` (loopback only); see "The syslog listener" and `build-plan.md`, Phase 7.
- **Phase 8:** settled in Block 8.0 (2026-12-12): `maxminddb` reads any `.mmdb` file (DB-IP Lite recommended, Don's
  call on the card); the asset CSV above; events stored before Phase 8 are not enriched; retention by ingest time;
  backups with `EXPORT DATABASE`. See "Enrichment", "Retention", "Backups" and `build-plan.md`, Phase 8.
