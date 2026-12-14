# Build plan: every remaining step, module by module

Owner: all. Status: **plan for Don's approval, 2026-12-10.** Detection windows decided by Don on 2026-12-10:
**SecOps-style hop windows.** Living copy (with comments): https://claude.ai/artifact/8BP8x3KGDueoJXUW3XTRoH

> **Agents: read this file before every turn and before any coding decision.**
> It says what each remaining block builds, the choice made, the alternatives and why. If a block's code would
> differ from this plan, **stop** and ask Don, then fix this file (and the owning doc) first.
> Agreed choices move into the owning doc (`architecture.md`, `udm-subset.md`, `log-sources.md`, `roadmap.md`)
> in Block 0 of their phase; those docs stay the source of truth. This file is the map between them.
>
> **At the start of every round, also invoke all three persona skills** (Don, 2026-12-10):
> `anthropic-skills:python-security-platform-architect`, `anthropic-skills:google-secops-engineer`,
> `anthropic-skills:udm-yaral-language-expert`.

## How to read this plan

This plan maps every remaining block of the build, from Phase 3 Block 5 to the end of Phase 8, and justifies each
one. No code is written until Don approves it.

Each step answers three questions:

- **Decision:** what we will build, and how.
- **Alternatives:** the other reasonable ways to do it.
- **Why:** the reason for the choice, in plain words: usually what it protects against, or what it teaches about
  Google SecOps.

The repo already settles many choices (DuckDB, pydantic, the event ID recipe, the inbox folders). This plan follows
those and doesn't reopen them. Choices only Don can make are marked **Your call** and gathered in the last section.

## The overall course

**Decision:** keep the roadmap's order: finish Phase 3 (ingest and parsers), then Phase 4 (UDM Search), 5 (detection),
6 (alerts and API), 7 (more sources) and 8 (enrichment and hardening). Each phase starts with its "Settle before
building" list, then moves one block at a time.

1. **Phase 3, Blocks 4b to 11:** get real CloudTrail and syslog files from the inbox into the database as UDM events.
2. **Phase 4:** search those events with UDM Search text, turned into safe SQL.
3. **Phase 5:** run YARA-L rules over the events on a timer and record each detection once.
4. **Phase 6:** show alerts and search in a small web API and a few pages.
5. **Phase 7:** add the syslog listener and VPC Flow Logs, then other sources if wanted.
6. **Phase 8:** add GeoIP and asset context, retention and backups.

**Alternatives:** building search and detection on fake events before the parsers exist, or building the web page
first so there is something to look at.

**Why:** each phase consumes what the one before it produces. Search needs real parsed events to be tested honestly.
Rules are searches plus grouping, so they come after search and share its expression parser. The API only shows what
search and alerts already do. Every test uses real data from the layer below, never a made-up stand-in that could
hide a mismatch.

**Guardrails at every step** (from `docs/grounding.md`, unchanged): a written block plan first, one block at a time,
red tests first, break each check on purpose (mutation check), run `pytest -W error`, `ruff` and `mypy`, explain the
block, then wait for Don's go-ahead. A phase is done only when its roadmap "done when" line passes as a test.

## Recommendations on the five open items

### 1. Archive name: hash the unzipped content (Block 6)

**Decision:** name each archived file `<first 16 hex of SHA-256 of the unzipped bytes>_<original name>.gz`. Files that
go to `rejected/` use the hash of the bytes on disk instead, because a broken gzip has no unzipped content.

**Alternative:** hash the file exactly as it was dropped in.

**Why:**

- Every event is built from the unzipped bytes. Naming the archive after those same bytes means one log always gets
  one name, whether it arrived plain or gzipped.
- A gzip file stores a timestamp and file name in its header. The same log zipped twice gives different bytes, so a
  hash of the dropped file would give two names for one log.
- `read_file` already holds the unzipped bytes in memory, so hashing them costs one line and no second read.
- The name must be known *before* splitting, because every `RawLog` carries it as `source_file`. The content hash is
  ready at exactly that moment.
- If an archive file with that name already exists, its content is identical by definition. The inbox copy can
  simply be deleted, with no overwrite.

### 2. DuckDB version: pin `duckdb>=2.0,<3`

**Decision:** change `pyproject.toml` from `duckdb>=1.0` to `duckdb>=2.0,<3`, as its own small block (4b) before
Block 5.

**Alternatives:** leave `>=1.0`, or pin exactly `==2.0.1`.

**Why:** the code and tests were checked against DuckDB 2.0.1 (also what installs today). The docs rely on 2.x
behavior: time zones without `pytz`, results read with `con.execute(...).fetchone()`, and deleting then re-inserting
an `event_id` inside one transaction. A fresh install that picked up 1.x could quietly behave differently. The `<3`
cap stops a future major version from changing behavior under us; an exact pin would also block bug-fix releases.

### 3. Sample logs: written by hand, inside each parser block

**Decision:** create the sample files listed in `log-sources.md` (18 CloudTrail, 13 NIX_SYSTEM) in the parser blocks
that use them (7a to 7c, 8a to 8c). Write each `.udm.json` by hand from the mapping tables *before* the parser exists,
so the sample test starts red. One shared sample-test helper comes first, in Block 7a.

**Alternatives:** write all samples up front in one block, or generate the expected `.udm.json` by running the parser.

**Why:** generating expectations from the parser copies its bugs into the "right answer", breaking the lesson in
`current-focus.md`: expected values never come from the code under test. Samples next to the block that needs them
keep each block small, and each mapping row becomes one test. Samples use documentation examples, documentation IP
ranges and account `111122223333`, so nothing real is published.

### 4. `cli.py`: a thin command layer over a runner you can test (Blocks 9 and 10)

**Decision:** Block 9 builds `ingest_file()` and `ingest_once()` in `src/hunter_killer/runner.py` as plain functions.
Block 10 adds `cli.py` with stdlib `argparse`, `__main__.py`, and
`[project.scripts] hunter-killer = "hunter_killer.cli:main"`.

**Alternatives:** `click` or `typer` (extra libraries), or putting the pipeline logic inside the command functions.

**Why:** the command line only reads arguments and prints. All the logic lives in functions tests can call directly
with a temporary folder and database. `argparse` ships with Python, matches `architecture.md`, and is enough for five
commands. Phase 6's `serve` calls the same runner.

### 5. SSH double counting: keep both events, filter in the rule

**Decision:** the parser keeps making two `BLOCK` events for one bad attempt on an unknown user (`Invalid user X`,
then `Failed password for invalid user X`), because that is what sshd logged. Rules that count failures add one line:
`$fail.metadata.product_event_type != "sshd_invalid_user"`.

**Alternatives:** drop or downgrade the `Invalid user` event in the parser, or count distinct source ports.

**Why:**

- The parser records what happened faithfully. Hiding an event there would also hide it from searches.
- Counting ports undercounts: sshd allows several password tries on one connection (one port).
- The current brute-force rule is mostly immune: it needs a *success* for the same user, and an invalid user can never
  log in. The filter still matters for later rules, such as password spraying, so it goes in as a habit.

## Phase 3: finish ingest and the first two parsers (Blocks 4b to 11)

Done when every sample's output matches its `.udm.json`, bad records land in `parse_errors`, and `reprocess` replaces
a file's events. Order: pin, split, name, parse, run, command.

### Block 4b: DuckDB pin (new, tiny)

- **Decision:** `duckdb>=2.0,<3` in `pyproject.toml`, plus a test that fails if the installed major version is not 2.
- **Why:** open item 2. It comes first so every later block is tested on the version the docs describe.

### Block 5: CloudTrail splitter (`ingest/cloudtrail.py`, plan already agreed)

- **Decision:** `split_cloudtrail(data, ...) -> SplitResult` and `is_cloudtrail_digest(relative_path)`. Strict JSON
  uses two standard `json.loads` hooks: `object_pairs_hook` refuses a duplicate key, `parse_constant` refuses `NaN`
  and `Infinity`. Any `ValueError`, any `RecursionError`, or a top level that isn't `{"Records": [...]}` gives **one**
  file-level error at record index 0. Each entry becomes `canonical_json(entry)`. A non-object entry, an entry over
  the record cap, or one holding a lone surrogate is an error at its own index. Occurrences count on the canonical text.
- **Alternatives:** a streaming JSON library such as `ijson`, or Python's default lenient `json.loads`.
- **Why:** files are capped at 100 MB, so the standard library is enough and adds no dependency (streaming is on the
  "100 times the volume" list). Lenient parsing silently keeps the last of two duplicate keys, so an attacker could
  hide a field. DuckDB refuses lone-surrogate text, which would fail the whole file's transaction.

### Block 6: archive and reject moves (`ingest/archive.py`)

- **Decision:** `archive_name(content, original_name)` builds the content-hash name (open item 1). `archive_file()`
  writes the gzip to a temporary name in the archive folder, renames it into place with `os.replace`, then deletes the
  inbox file. `reject_file()` does the same into `rejected/` without gzipping. The original name is cut to keep the
  full name under 255 bytes; only the base name is used, never the folders above it.
- **Alternatives:** `shutil.move` straight into place, or keeping the inbox folder structure under the archive.
- **Why:** a rename inside one folder is atomic, so a crash never leaves a half-written archive under the real name.
  CloudTrail's deep S3 layout doesn't need copying because the hash already makes names unique. Keeping only the base
  name stops a hostile name like `../../x` from escaping the archive folder.

### Blocks 7a to 7c: CloudTrail parser (`parsers/cloudtrail.py`)

- **7a, the frame:** `parsers/common.py` with `base_metadata(raw)` (fills `metadata.id`, `log_type`,
  `ingested_timestamp` from the `RawLog`) and a registry `PARSERS: dict[LogType, Callable]`. Then metadata,
  `eventTime`, and the five event-type rules in order. The shared sample-test helper and first samples come here too.
- **7b, who did it:** `userIdentity` by type, `ConsoleLogin` to `target.user`, login details,
  `HIDDEN_DUE_TO_SECURITY_REASONS` kept as is.
- **7c, the rest:** `sourceIPAddress` (IP, service name or `AWS Internal`), resource rules, `requestParameters` (first
  1,024 characters), `additional`, and the gzip `mixed_file` sample.
- **Decisions inside:** times read with `datetime.fromisoformat` (Python 3.11+ accepts `Z`). A missing or unreadable
  `eventTime` raises `ParseError`. A pydantic `ValidationError` while building the event becomes a `ParseError` with a
  short reason. Event-type rules are small named functions tried in order, not one big regex.
- **Alternatives:** one parser class per log type, or a table-driven mapping engine like Google's parsers.
- **Why:** a plain function per log type is the simplest thing that works; the registry lets the runner pick a parser
  by inbox folder name. A mapping engine would hide the logic being learned. Named rule functions read like the table
  in `log-sources.md`, row for row.

### Blocks 8a to 8c: NIX_SYSTEM parser (`parsers/nix_system.py`)

- **8a, the header:** two anchored regexes (classic and ISO). The year rule and `HK_SYSLOG_TZ`. A line with no
  `program:` part raises `ParseError`.
- **8b, sshd:** failed password and publickey, invalid user, accepted, IPv4 or IPv6 `from <ip> port <n>`, login
  mechanisms as tabled.
- **8c, the rest:** pam sessions, sudo (`PROCESS_LAUNCH`, sudo as the parent), `message repeated N times`, `generic`.
- **Decisions inside:** every regex anchored with `^` and `$`, no nested repeats such as `(a+)+`. `message repeated`
  unwrapped one level only. Header goes to `target` for logins and logouts, `principal` for everything else.
- **Alternatives:** a general syslog library, or one large regex per line.
- **Why:** syslog libraries target wire format (RFC 5424), not the file lines read in Phase 3. Small separate patterns
  are easy to test and explain, each matching one row of the message table.

### Block 9: the runner (`src/hunter_killer/runner.py`)

- **Decision:** `ingest_file(path, log_type, settings, con)` runs: settled check, `read_file`, hash, split, parse each
  `RawLog`, `save_file` in one transaction, then the archive move. `ingest_once(settings, con)` walks every known
  log-type folder. `received_at` is one time per file (the run's start). `FileRejected` gives a rejected run row and a
  move to `rejected/`. A digest file gives a `skipped` run and is archived unread.
- **Placement:** the runner calls the parsers, and the agreed rule says `ingest` never imports `parsers`, so it lives
  in `runner.py` next to `cli.py` (`architecture.md` gives the runner to the `cli` layer), not inside `ingest/`.
- **Your call, a parser bug:** if a parser raises anything other than `ParseError`, leave the file in the inbox, log
  the full error, and skip that file until it changes or the SIEM restarts. Alternative: store it as a parse error.
- **Why:** `ParseError` exists so bugs are never mistaken for bad records. Storing a bug as a parse error would hide it
  and archive the file as if it were fine. Remembering the failure stops `watch` logging it every 10 seconds.
- **Settled check:** a file is read only if its modified time is at least `HK_INBOX_SETTLE_SECONDS` old: simpler than
  comparing sizes between polls, and a copy in progress keeps updating the modified time.

### Block 10: commands (`cli.py`, `__main__.py`)

- **Decision:** `argparse` subcommands `ingest`, `watch`, `reprocess <archived file>`. `watch` loops on `ingest_once`
  with `time.sleep(HK_INBOX_POLL_SECONDS)` and exits cleanly on Ctrl-C. `reprocess` reads the archived copy and calls
  `replace_file`. Exit code 0 means it worked; anything else prints one plain-language line.
- **Why:** open item 4. A sleep loop is enough for a home lab; `watchdog` adds a dependency and misses events on some
  network drives.

### Block 11: closing check

- **Decision:** one end-to-end test drops every sample into a temporary inbox, runs `ingest`, compares the database
  with every `.udm.json`, checks the `parse_errors` rows, then runs `reprocess` on one file after a simulated fix.
- **Why:** the roadmap's "done when" line written as a test, as Phases 1 and 2 closed.

## Phase 4: UDM Search (`search` module)

Search turns text such as `principal.ip = "203.0.113.5" AND target.application = "sshd"` into one parameterized SQL
query over `events`: text, then parse tree, then checked expression, then SQL, then events. Done when the example
queries in `udm-subset.md` return the right events.

### Settle first (Block 4.0, docs only)

The SecOps docs pages could not be loaded on 2026-12-10. Lines marked *confirm* are checked against Google's
"Understand search syntax" page in this block, before any code.

| Question | Recommendation | Why |
| --- | --- | --- |
| Quotes | Double quotes only; `\"` and `\\` are the only escapes | One way to write a string; SecOps writes strings in double quotes |
| `target.port = "22"` | Error: "port is a number, write 22" | Teaches the field's type, avoids silent zero results |
| Unquoted words, `<` on a text field | Error | A mistake should be loud |
| Regex engine | DuckDB `regexp_matches` (RE2), unanchored ("contains"); `nocase` adds `(?i)`; `\/` writes a slash | SecOps also uses RE2 (*confirm*); RE2 can't hang on crafted patterns |
| `AND` mixed with `OR`, no brackets | Error asking for brackets | A refusal can't be misread; a hidden precedence rule can (*confirm* SecOps) |
| Keyword case | Accept `AND`/`and`, `OR`/`or`, `NOT`/`not` in search and rules | One shared grammar serves both languages |
| Unknown field, bad fixed-list value | Error naming the closest valid value | Zero results would look like "nothing happened" |
| Missing field in search | Never equals anything; `NOT field = "x"` matches events without it; `!=` means `NOT ... =` | Already agreed in `udm-subset.md`; one meaning is easier to learn |
| List fields | `=` matches if any value matches; `NOT ip = "x"` means no value equals x | UDM's repeated-field rule |
| `.seconds` in search | Not allowed | Time is the separate range, as in SecOps |
| Results cap | Fetch `HK_MAX_SEARCH_RESULTS + 1` rows, return `SearchResult(events, capped)` | The extra row proves there were more |
| File access from SQL | `SET enable_external_access = false` in `connect()` | Search is the first place outside text shapes SQL |

### Blocks

1. **4.1, field map** (`search/fields.py`): every searchable UDM path maps to a column or JSON path plus its kind. The
   13 promoted columns are used directly; the rest read `json_extract` on `event`. `additional.fields["key"]` becomes a
   JSON path from a checked key, passed as a `?` value. A test checks the map against `UdmEvent`.
2. **4.2, grammar** (`search/grammar.lark`): `lark` LALR parser (already chosen). Reads like the doc's syntax rules,
   reused by Phase 5; errors give line and column. *Alternatives:* hand-written parser, regex tricks.
3. **4.3, checked expression:** typed objects (`Compare`, `And`, `Or`, `Not`) checked against the field map. Every
   error is raised here, before any SQL exists.
4. **4.4, SQL for text and fixed-list `=`/`!=`:** values only through `?`, column names only from the field map. The
   injection guarantee is structural.
5. **4.5, lists, numbers and comparisons:** `list_contains`, JSON list reads, `<` `<=` `>` `>=` on number fields only.
6. **4.6, regex and `nocase`.**
7. **4.7, `NOT` and missing fields:** the agreed logic, with `COALESCE` so a missing value gives a clear "no".
8. **4.8, `search(query, start, end)`:** time range on `event_timestamp`, the cap, rows back into `UdmEvent`s.
9. **4.9, `search` command:** one line per event, or JSON with `--json`.
10. **4.10, closing check:** example queries 1 to 3 on Phase 3 sample data, query 4 with a pre-filled country, and
    injection attempts stored and found as plain text.

## Phase 5: detection engine (`detect`, plus `alerts.record`)

The engine reads each `.yaral` file, selects candidate events with the Phase 4 compiler, then does in Python what SQL
handles poorly: joins on placeholders, grouping by match values, windows, conditions and outcomes. Each detection is
recorded once. Done when the rules in `rules/` fire on "should fire" samples and stay quiet on the others.

### The main design decision: SQL selects, Python correlates

- **Decision:** each event variable's filter lines compile to one SQL query (the search compiler) over the rule's time
  range. Python then does the joins, grouping and counting.
- **Alternative:** the whole rule as one large SQL query with self-joins and window functions.
- **Why:** a home lab produces thousands of candidate events per window, not millions. Each step can be printed and
  tested on its own. A one-query engine is noted for "100 times the volume".

### Settle first (Block 5.0, docs only)

| Question | Recommendation | Why |
| --- | --- | --- |
| **Decided (Don, 2026-12-10):** window type | SecOps-style hop windows: overlapping windows of the match length, a new one starting every hop (proposed hop: 1 minute, starts aligned to whole minutes). Each match group is checked in every window its events fall in | Closest to real SecOps, so rules and results carry over. Overlapping windows catch an attack that crosses a clock boundary. Starts on whole minutes give the same keys on every rerun. Hop size checked against the SecOps docs in 5.0 (*confirm*) and recorded in `secops-differences.md` |
| Window alternatives (not chosen) | Fixed (tumbling) blocks; event-anchored windows | Fixed blocks miss an attack across a block boundary. Event-anchored windows behave unlike SecOps |
| Units and longest window | `m`, `h`, `d`; at most 48 hours | The YARA-L limit as understood (*confirm*); long windows are the main cost |
| Placeholder on a list field | Each value binds separately | How UDM repeated fields join in YARA-L (*confirm*) |
| Missing match value | Dropped | YARA-L drops zero values by default, `allow_zero_values` keeps them (*confirm*); `options:` stays out of v1 |
| Missing field in a rule filter | Treated as `""` or 0 (YARA-L meaning) | Each language keeps its real meaning; one compiler switch |
| `#fail >= 5 and $ok`, `$fail` before `$ok` | Count `$fail` events before at least one `$ok` in the same window | What the join plus the condition means |
| `Detection` fields | Rule name, rule version (SHA-256 of the file), severity, match values, window start and end, outcome values, up to 1,000 event IDs | Enough to explain an alert; the cap stops huge rows |
| Dedupe | Detections: (rule name, match values, window start). Alerts: overlapping detections with the same rule and match values fold into one alert, whose end moves forward | One attack falls in several overlapping hop windows; folding stops a dozen alerts. Detection key already agreed in `architecture.md` |
| Two or more event variables | Must have `match:` | Already agreed |

### Blocks

1. **5.1, rule loader:** `lark` grammar for the five sections in order, building a `Rule`. Required `meta` keys,
   `severity` from the fixed list, a clear "not supported in this engine" error for `!$e`, `options:`,
   `before`/`after`. A broken file is skipped and reported. Replaces the pattern check in `test_rules_values.py`.
2. **5.2, single-event rules:** filters, the `$e` condition, selection by ingest time since the last run. Adds a
   `rule_runs` table (last-run marker per rule).
3. **5.3, `Detection` model and `alerts.record()`:** an `alerts` table keyed on the dedupe key,
   `INSERT ... ON CONFLICT DO NOTHING`; overlapping hop-window detections fold into one alert. Dedupe must exist before
   multi-event rules do.
4. **5.4, placeholders and match grouping:** joins, list values binding separately, empty values dropped.
5. **5.5, windows:** hop windows (Don, 2026-12-10), selection by event time over the window plus
   `HK_LATE_MARGIN_MINUTES`.
6. **5.6, order and conditions:** `.seconds` comparisons, `#e >= N`, `$e`, `and`, `or`.
7. **5.7, outcomes:** `count`, `count_distinct`, `max`, `min`, `sum`, `array_distinct`.
8. **5.8, `detect` command:** runs every rule once, prints new detections.
9. **5.9, closing check:** `brute_force_then_success.log` gives one alert; rerunning adds nothing; 4 failures or a
   success from another IP stay quiet. The rule gets the `sshd_invalid_user` filter and its own samples.

## Phase 6: alerts, API and pages (`alerts`, `api`, `serve`)

One `serve` process owns the database and runs the inbox watcher, the rule loop and the web API. Done when an alert
from a test rule shows in the browser.

| Step | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 6.0 settle | `Alert` = stored `Detection` plus `status` (`open`/`closed`) and `first_seen`; no notifications in v1; `httpx` in dev tools; HTMX as a local file | Email or Slack notifications now | No SOAR, by design |
| 6.1 `list_alerts()`, `close_alert()` | Filter by status, rule, severity, time | No status | Without a status every alert stays loud forever |
| 6.2 one database owner | One connection; each read uses `con.cursor()` in a worker thread (`asyncio.to_thread`); writes take one lock | Connection per request; a database server | DuckDB allows one writing process; threads keep pages responsive |
| 6.3 `serve` loop | `asyncio` tasks: watcher (Phase 3 runner), rule loop (Phase 5 engine every `HK_RULE_INTERVAL_SECONDS`), API (`uvicorn`) | Three programs; a scheduler library | Three programs would fight over the writer lock |
| 6.4 JSON API (FastAPI) | `GET /search`, `GET /alerts`, `POST /alerts/{id}/close`, `GET /rules`, `GET /health`; pydantic replies; 4xx JSON errors; 503 when busy | Flask; GraphQL | Builds on pydantic; free `/docs` page |
| 6.5 health | Per log type: events in 24 h, parse errors, newest event and ingest time; per rule: last run, last error | Logs only | Shows a source that went quiet, like SecOps ingestion health |
| 6.6 pages | Jinja + HTMX: search box, alert list, alert detail with events, health | React app | No JavaScript build step |
| 6.7 safety | `127.0.0.1` only; no login in v1; Jinja autoescape on all log text | Login now | Log text is hostile; escaping stops script running in the browser |
| 6.8 closing check | `TestClient`: brute-force sample, one watcher pass, one rule pass, alert found in `GET /alerts` and the page | | The roadmap line as a test |

Writing commands run while `serve` is up stop with "the server is using the database" (`DatabaseLockedError`).

## Phases 7 and 8: more sources, then enrichment and hardening

### Phase 7: more sources

- **7.1, syslog listener feeds the inbox:** UDP and TCP on `127.0.0.1:5514`; each message is appended as one line to a
  per-minute spool file in `data/inbox/NIX_SYSTEM/`, read by the normal file pipeline.
  - **Alternative:** write listener messages straight into the database.
  - **Why:** one path into storage keeps one transaction per file, the archive, `reprocess`, occurrences and event IDs.
  - **Limits:** messages over `HK_MAX_RECORD_BYTES` cut and counted; a per-source rate cap; a third header pattern
    for wire format (`<PRI>`, RFC 3164 or 5424).
- **7.2, `AWS_VPC_FLOW`:** map columns by header names, not position; skip and count `NODATA`/`SKIPDATA`; confirm
  `NETWORK_CONNECTION` vs `NETWORK_FLOW` against Google's parser first.
- **7.3+, optional:** `WINEVTLOG` (pick one JSON shape first), `AUDITD` (join records by `msg=audit(...:id)`),
  `AWS_ROUTE_53`. Only if the lab produces those logs.

### Phase 8: enrichment and hardening

- **8.1, GeoIP:** a local `.mmdb` read with `maxminddb`, filling `principal.ip_geo_artifact[].location.country_or_region`.
  Alternative: an online service. Why: no network calls or rate limits. Which database (GeoLite2 or DB-IP Lite) and
  its licence is **Don's call**.
- **8.2, asset and user context:** a hand-edited CSV (IP or hostname, owner, role, criticality) read with `csv`.
  Enrichment only adds fields and runs once as events come in; older events stay unenriched.
- **8.3, retention:** a daily job deletes events older than `HK_RETENTION_DAYS` (30) and raw files older than
  `HK_RAW_RETENTION_DAYS` (90), so `reprocess` stays possible while events exist.
- **8.4, backups:** `EXPORT DATABASE` to a dated folder (Parquet), newest 7 kept. Copying an open `.duckdb` file can
  capture a half-written state.
- **8.5, closing check:** a known test IP gets its country, an unknown one stays unchanged; a fake clock shows
  retention deleting exactly the old rows.

## Cross-cutting choices

| Topic | Decision | Why |
| --- | --- | --- |
| Logging | Stdlib `logging` to stderr, one plain line per message, set up once in `cli.main`; log text cut to 1,024 characters | No extra library; logs can quote hostile input |
| Tests | Red first, place-and-kind checks, mutation checks, `pytest -W error`, expected values from plain Python | They caught real bugs in every phase |
| mypy on `tests/` | Turn on at the start of Phase 4 (`py.typed` + three small fixes) | Catches wrong test data early |
| Dependencies | Added in the phase that needs them: `lark` (4), `fastapi`, `uvicorn`, `jinja2`, `httpx` (6), `maxminddb` (8) | Nothing installed before it is understood |
| Docs | Agreed decisions move into the owning doc in Block 0 of each phase; `current-focus.md` and `session-log.md` at session end | Repo docs stay the one truth |
| Git | Commit at each agreed block on a working branch; push only after Don says so; private repo only | `CLAUDE.md` rule |
| Secrets | None through Phase 7; a Phase 8 GeoIP key lives in an environment variable | Existing rule |

## Decisions waiting for Don

Each row has a recommendation. Approving the plan approves every recommendation Don doesn't change.

| # | Decision | Recommendation | When needed |
| --- | --- | --- | --- |
| 1 | Archive name hash | Unzipped content; rejected files use the bytes on disk | Block 6 |
| 2 | DuckDB version | `duckdb>=2.0,<3`, as new Block 4b | Before Block 5 |
| 3 | Sample logs | Hand-written inside parser blocks, expected files before the parser | Blocks 7a to 8c |
| 4 | `cli.py` | Thin `argparse` layer; logic in `runner.py` | Blocks 9 and 10 |
| 5 | SSH double count | Keep both events; failure-counting rules exclude `sshd_invalid_user` | Phase 5 |
| 6 | Parser bug during ingest | Leave the file in the inbox, log it, skip until it changes | Block 9 |
| 7 | Search strictness | Errors for type mismatches, unknown fields, bad fixed values, `AND`+`OR` without brackets | Phase 4 |
| 8 | Detection windows | **Decided: SecOps-style hop windows (Don, 2026-12-10)** | Phase 5 |
| 9 | Notifications | None in v1 | Phase 6 |
| 10 | GeoIP database | GeoLite2 or DB-IP Lite, chosen at Phase 8 | Phase 8 |

Next step after approval: Block 4b (the DuckDB pin), then "Build Block 5", whose plan is already agreed.
