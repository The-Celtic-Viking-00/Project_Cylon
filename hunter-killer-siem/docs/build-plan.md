# Build plan: every remaining step, module by module

Owner: all. Status: **approved by Don, 2026-12-10.** Living copy (with comments):
https://claude.ai/artifact/8BP8x3KGDueoJXUW3XTRoH

**Scope change (Don, 2026-12-11): no detection rules**, then **back (Don, 2026-12-12): "build phase 5 and add the
detection and yaral".** Phase 5 (the YARA-L detection engine, detections and alerts) is in the plan again, built after
Phases 6 to 8, and adds its rule loop and alert pages to them. Still no SOAR.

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

**Decision:** keep the roadmap's order: finish Phase 3 (ingest and parsers), then Phase 4 (UDM Search), 6 (search
page, health and `serve`), 7 (more sources) and 8 (enrichment and hardening). Phase 5 (detection) was removed
2026-12-11 and restored by Don 2026-12-12; it is built last, after Phase 8. Each phase starts with its "Settle before building" list, then moves one block at a time.

1. **Phase 3, Blocks 4b to 11:** get real CloudTrail and syslog files from the inbox into the database as UDM events.
2. **Phase 4:** search those events with UDM Search text, turned into safe SQL.
3. **Phase 5:** detection rules in a YARA-L subset, detections and alerts (removed 2026-12-11, restored by Don
   2026-12-12 and built after Phase 8).
4. **Phase 6:** search and ingestion health in a small web API and a few pages, run by one `serve` process.
5. **Phase 7:** add the syslog listener and VPC Flow Logs (planned 2026-12-11); other sources when the lab produces them.
6. **Phase 8:** add GeoIP and asset context, retention and backups.

**Alternatives:** building search on fake events before the parsers exist, or building the web page
first so there is something to look at.

**Why:** each phase consumes what the one before it produces. Search needs real parsed events to be tested honestly.
The API only shows what search and the ingest health counts already do. Every test uses real data from the layer below, never a made-up stand-in that could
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

### 5. SSH double counting: keep both events, filter in the search

**Decision:** the parser keeps making two `BLOCK` events for one bad attempt on an unknown user (`Invalid user X`,
then `Failed password for invalid user X`), because that is what sshd logged. A hunt that counts failures adds one
line: `AND NOT metadata.product_event_type = "sshd_invalid_user"`.

**Alternatives:** drop or downgrade the `Invalid user` event in the parser, or count distinct source ports.

**Why:**

- The parser records what happened faithfully. Hiding an event there would also hide it from searches.
- Counting ports undercounts: sshd allows several password tries on one connection (one port).
- The filter matters when hunting for brute force or password spraying, so it goes in as a habit.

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

- **Decision:** `archive_name(content, original_name)` builds the content-hash name (open item 1); a name already
  ending in `.gz` gets no second one. `archive_file()` always gzips the unzipped content again, with the gzip
  timestamp set to 0, so one log gives the same archive bytes however it arrived (Don, 2026-12-10). It
  writes the gzip to a temporary name in the archive folder, renames it into place with `os.replace`, then deletes the
  inbox file. `reject_file()` does the same into `rejected/` without gzipping. The original name is cut to keep the
  full name under 255 bytes; only the base name is used, never the folders above it.
- **Alternatives:** `shutil.move` straight into place, or keeping the inbox folder structure under the archive.
- **Why:** a rename inside one folder is atomic, so a crash never leaves a half-written archive under the real name.
  CloudTrail's deep S3 layout doesn't need copying because the hash already makes names unique. Keeping only the base
  name stops a hostile name like `../../x` from escaping the archive folder.

### Blocks 7a to 7c: CloudTrail parser (`parsers/cloudtrail.py`)

- **7a, the frame** (split in two, Don 2026-12-10, one function group per block): **7a.1** is `parsers/common.py`
  with `base_metadata(raw)`, `to_event(raw, fields)` (a pydantic refusal becomes `ParseError`) and the `PARSERS`
  registry; **7a.2** is the rest of this bullet. In full: `parsers/common.py` with `base_metadata(raw)` (fills `metadata.id`, `log_type`,
  `ingested_timestamp` from the `RawLog`) and a registry `PARSERS: dict[LogType, Callable]`. Then metadata,
  `eventTime`, and the five event-type rules in order. The shared sample-test helper and first samples come here too.
- **7b, who did it:** `userIdentity` by type, `ConsoleLogin` to `target.user`, login details,
  `HIDDEN_DUE_TO_SECURITY_REASONS` kept as is.
- **7c, the rest** (split in three, Don 2026-12-10): **7c.1** `eventSource`, `userAgent`, `awsRegion`, the outcome
  (`errorCode`) and `sourceIPAddress`; **7c.2** resource rules, `requestParameters` and the other `additional` keys;
  **7c.3** the file-level samples (`mixed_file`, empty, not JSON, digest). In full: `eventSource` → `target.application`, `userAgent` → `network.http.user_agent`, `awsRegion` →
  `target.location.name`, `errorCode` → `security_result` (Don, 2026-12-10; settle first which error codes are a
  real `BLOCK`), `sourceIPAddress` (IP, service name or `AWS Internal`), resource rules, `requestParameters` (first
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
  The time zone reaches the parser as a keyword, `parse_nix_system(raw, *, tz=UTC)` (Don, 2026-12-10); CloudTrail
  is untouched, and in Block 9 the runner passes `HK_SYSLOG_TZ` to the syslog parser only.
- **8b, sshd:** failed password and publickey, invalid user, accepted, IPv4 or IPv6 `from <ip> port <n>`, login
  mechanisms as tabled.
- **8c, the rest:** pam sessions, sudo (`PROCESS_LAUNCH`, sudo as the parent), `message repeated N times`, `generic`.
- **Decisions inside:** every regex anchored to the whole line (`fullmatch`, stricter than `^`/`$`, built 8a), no nested repeats such as `(a+)+`. `message repeated`
  unwrapped one level only. Header goes to `target` for logins and logouts, `principal` for everything else.
- **Alternatives:** a general syslog library, or one large regex per line.
- **Why:** syslog libraries target wire format (RFC 5424), not the file lines read in Phase 3. Small separate patterns
  are easy to test and explain, each matching one row of the message table.

### Block 9: the runner (`src/hunter_killer/runner.py`)

- **Split (Don, 2026-12-10):** 9a `ingest_file` (one file, start to finish); 9b `ingest_once` (walking the inbox,
  unknown folders, remembering parser bugs).
- **9a as built:** `ingest_file(path, log_type, *, settings, con, started_at) -> FileResult`; a rejected file moves
  before its run row is saved (its name needs the bytes copied first); `ParserBug` carries the original error.

- **Decision:** `ingest_file(path, log_type, settings, con)` runs: settled check, `read_file`, hash, split, parse each
  `RawLog`, `save_file` in one transaction, then the archive move. `ingest_once(settings, con)` walks every known
  log-type folder. `received_at` is one time per file (the run's start). `FileRejected` gives a rejected run row and a
  move to `rejected/`. A digest file gives a `skipped` run and is archived unread.
- **Placement:** the runner calls the parsers, and the agreed rule says `ingest` never imports `parsers`, so it lives
  in `runner.py` next to `cli.py` (`architecture.md` gives the runner to the `cli` layer), not inside `ingest/`.
- **Your call, a parser bug:** if a parser raises anything other than `ParseError`, leave the file in the inbox, log
  the full error, and skip that file until it changes or the SIEM restarts. Alternative: store it as a parse error.
  **Changed by P3-fix (Don, 2026-12-11):** the record is now stored as a parse error and the rest of the file is kept
  (see "Security fixes from the Phase 3 review").
- **Why:** `ParseError` exists so bugs are never mistaken for bad records. Storing a bug as a parse error would hide it
  and archive the file as if it were fine. Remembering the failure stops `watch` logging it every 10 seconds.
- **Settled check:** a file is read only if its modified time is at least `HK_INBOX_SETTLE_SECONDS` old: simpler than
  comparing sizes between polls, and a copy in progress keeps updating the modified time.

### Block 10: commands (`cli.py`, `__main__.py`)

- **Split (Don, 2026-12-10):** 10a `ingest` and `watch` (+ `__main__.py`, `[project.scripts]`); 10b `reprocess`
  (a runner function that re-reads an archived file, then the command).
- **Exit codes (Don, 2026-12-10):** 0 = worked (rejected files and parse errors are normal outcomes); 1 = a file hit a
  parser bug; 2 = could not run (locked database, storage error, bad `HK_` setting), one plain line, no stack trace.

- **Decision:** `argparse` subcommands `ingest`, `watch`, `reprocess <archived file>`. `watch` loops on `ingest_once`
  with `time.sleep(HK_INBOX_POLL_SECONDS)` and exits cleanly on Ctrl-C. `reprocess` reads the archived copy and calls
  `replace_file`. Exit code 0 means it worked; anything else prints one plain-language line.
- **Why:** open item 4. A sleep loop is enough for a home lab; `watchdog` adds a dependency and misses events on some
  network drives.

### Block 11: closing check

- **Decision:** one end-to-end test drops every sample into a temporary inbox, runs `ingest`, compares the database
  with every `.udm.json`, checks the `parse_errors` rows, then runs `reprocess` on one file after a simulated fix.
- **Why:** the roadmap's "done when" line written as a test, as Phases 1 and 2 closed.
- **As built (2026-12-10):** `tests/test_phase3_closing.py`, through the real `ingest` and `reprocess` commands, with
  the clock frozen at the samples' T (the syslog year depends on the read time). Phase 3 done, 944 tests.

## Security fixes from the Phase 1 review (Block P1-fix, Don, 2026-12-11)

`/security-review phase 1` found four problems (report: https://claude.ai/artifact/Pf1zBUPJvL39vvvhUQ6ojs).
Don said "build it" on 2026-12-11. One block, `udm` plus one check in `search/check.py`:

1. **A time at the calendar's edge** (`0001-01-01T00:00:00+05:00`) crashed the UTC conversion with `OverflowError`,
   which pydantic does not catch, so one poison line held back a whole file. Now a normal validation error: that
   line becomes a parse error and the rest of the file is stored.
2. **Scoped IPv6** (`fe80::1%eth0`) let any text, even HTML, into `ip` fields. **Don: reject** (not strip), in the
   models and in search values. *Alternative:* strip the scope and keep the address.
3. **Unix numbers as times** (`1700000000`, `"1700000000"`) were quietly accepted. Now refused: only `datetime`
   objects and ISO text. *Alternative:* `strict=True`, which would also refuse ISO text that tests and storage use.
4. **`make_event_id` raw type:** a number or bytes gave a confusing error. Now a plain `TypeError`.

## Security fixes from the Phase 2 review (Block P2-fix, Don, 2026-12-11)

`/security-review phase 2` (report: https://claude.ai/artifact/XhN8H9rva4HDhodT7ak3m8) found one Medium gap and
small hardening items. Don said "build it" on 2026-12-11, taking the three recommended choices. One block, `storage`:

1. **`query()` could change data.** `WITH x AS (DELETE FROM events RETURNING *) SELECT ...` is a SELECT to DuckDB's
   parser, so the one-SELECT check let it through, and it emptied `events`. Now every `query()` runs inside a
   transaction that is **always rolled back**: whatever a statement did is undone. The one-SELECT check stays as the
   first wall. *Alternative:* DuckDB's `json_serialize_sql` as a check (tried: it does not catch it).
2. **Calendar-edge times** in `IngestRun` and `StoredParseError` raised `OverflowError`; now validation errors (as
   P1-fix did for UDM times).
3. **Lone surrogates.** A `StoredEvent` whose event holds one (in any key or value) is refused, so `write()` and
   `save_file()` never fail half-way. In `raw_excerpt` it is kept as a visible escape such as `\ud800` (**Don:
   escape**, so the evidence stays). *Alternative:* drop the excerpt.
4. **Limits that match the tables:** `record_index`, `records_read` and `skipped` at most 2,147,483,647 (`INTEGER`);
   `reason` in both records **cut** at 1,024 characters, like the excerpt (**Don: cut**; *alternative:* refuse).
5. **Small guards:** `query()` refuses text (`str`, `bytes`) as `params`; `_delete_file_rows` takes only the two
   table names; `connect()` refuses a NUL character in the path; the reader docstring is brought up to date; tests
   reach the untested rollback and folder-error lines.
6. **Not built here (Don: Phase 6):** memory and time limits on queries. See Phase 6 Block 6.1 (`memory_limit`, a timeout with `cursor.interrupt()`).

## Security fixes from the Phase 3 review (Block P3-fix, Don, 2026-12-11)

`/security-review phase 3` (report: https://claude.ai/artifact/2JiQCrRWTnDjG3WH56DGws) found one High, three Medium
and two Low findings, all of which hid or lost log data. Don said "build it" on 2026-12-11, taking the three
recommended choices. One block, in `parsers`, `ingest` and `runner.py`:

1. **High: one syslog line hid a whole file.** `message repeated <4,301+ digits> times` made `int()` raise
   `ValueError`, a parser bug, so the file stayed in the inbox. Now N must be 1 to 10 digits (**Don: choice A**); a
   longer count is not unwrapped and the line is a `generic` event. *Alternative:* a parse error.
2. **A parser bug costs one record** (**Don: choice C**): it becomes a parse error with the reason `parser bug: <type>
   (see the log)`, the rest is stored and archived, exit 1. `reprocess` restores it after the fix. `reprocess` itself
   still refuses on a parser bug and keeps the old rows. *Alternative:* keep the whole file in the inbox (Block 9).
3. **File names that are not UTF-8** crashed the whole pass. Bad bytes are now written as `\xff` text in archive and
   rejected names and in `original_name`.
4. **One huge number lost a CloudTrail file.** Integers over 4,300 digits and floats past their range are now a parse
   error for their own record; the rest is kept. This also stops `1e400` slipping in as infinity.
5. **Link-local IPv6 logins** were parse errors. The parsers split the zone off: the address goes to `principal.ip`,
   the zone to `additional["principal_ip_zone"]` (**Don: choice B**). *Alternatives:* whole text in
   `principal.hostname`; keep it a parse error.
6. **Named pipes** in the inbox hung the read: only regular files are read, opened without waiting.
7. **A file that vanished or could not be opened** crashed the pass: now skipped (vanished) or logged and remembered
   (other OS errors), and the pass goes on.
8. **Small items:** `RawLog` turns a calendar-edge `OverflowError` into a validation error; `find_archived` turns an
   OS error (a name too long) into a one-line refusal; tests reach the untested branches the review listed.

## Security fixes from the Phase 4 review (Block P4-fix, Don, 2026-12-11)

`/security-review phase 4` (report: https://claude.ai/artifact/CAyUaf64GQuJTnCWHjegh8) found no injection, one Medium
and four Low findings. Don said "build it" on 2026-12-11, taking the three recommended choices. One block, in
`search`, `config.py` and `cli.py`:

1. **Medium: one unreadable row hid a whole search.** A stored row that fails today's model (the pushed code stored
   scoped IPv6 such as `fe80::1%eth0`, which P1-fix now refuses) raised `ValidationError` and crashed every search
   over it. Rows are now read one at a time (**Don: choice A**): a row that fails is left out of `events`, listed in
   `SearchResult.unreadable` (event ID, archived file, record number) and logged with pydantic's first reason; the
   command shows the other events, then one line per file naming the `reprocess` command, and exits 1.
   *Alternative:* stop with one clean error naming the file.
2. **A bare word crashed the parser.** `mimikatz` or `principal.ip` alone raised `IndexError` (the operator was
   missing from the list of things that may come next). Now "expected an operator such as =", and a lone word gets
   a hint: compare a field with a value.
3. **Heavy regexes had no limit.** 454 copies of `/\pL{400}/` took 152 seconds to check. Now at most **20 regexes per
   query** (**Don: choice B**), and each distinct pattern is checked once (a cache). *Alternative:* cache only.
4. **A broken character** (a lone surrogate, from a non-UTF-8 terminal) reached DuckDB and came back as "query
   failed". `check_query` now refuses it first, with its line and column.
5. **`HK_MAX_SEARCH_RESULTS` had no upper limit**, and 2^63-1 made every search fail. Now at most **100,000** (**Don:
   choice C**, ten times the default); `search(max_results=...)` takes 1 to 100,000. Storage errors in the command
   are printed as one printable line, like search errors. *Alternative:* 1,000,000.

## Security fixes from the Phase 6 review (Block P6-fix, 2026-12-11)

`/security-review phase 6` (report: https://claude.ai/artifact/9DW7TxbAsAaBxwt4MqomVx) found no injection into HTML,
SQL or the shell's own commands, and one Low finding. Don's Phase 6 mandate ("fix all findings and then push") covers
this block. One block, in `api/pages.py` and its tests:

1. **Low (P6-1): the pages' `reprocess` hint was not one shell word.** The search page's list of unreadable files and
   the event page's 409 message printed `hunter-killer reprocess <file>` without quoting, unlike the command line
   (`shlex.quote`, P4-fix). A stored name such as `x.log; touch /tmp/pwned`, pasted into a terminal, would run a
   second command. Now both use `shell_word(name)` = `shlex.quote(printable(name))` (a Jinja filter, `shell`), the
   same text the command line prints. *Alternative:* show the name only, no command.
2. **Note N3: untested error paths now have tests** (`tests/test_p6fix.py`): a second Ctrl-C sets `force_exit`;
   `_signals_call` off the main thread; the guard's lifespan pass-through and its replay after the held body; a cursor
   whose setup fails is closed, and a read or write whose cursor fails gives its slot or lock back; the `\U` escape
   for characters past U+FFFF.
3. **Notes N1 and N2 stay as notes:** a big answer is built in memory (capped by `HK_MAX_SEARCH_RESULTS`), and
   uvicorn's own 400 reply for a malformed request carries no CSP (it has no body a browser would run).

## Phase 4: UDM Search (`search` module)

Search turns text such as `principal.ip = "203.0.113.5" AND target.application = "sshd"` into one parameterized SQL
query over `events`: text, then parse tree, then checked expression, then SQL, then events. Done when the example
queries in `udm-subset.md` return the right events.

### Settle first (Block 4.0, docs only): settled 2026-12-10

All rows are settled; the rules are written in `udm-subset.md` ("UDM Search grammar this SIEM implements") and
`architecture.md` ("Settle before building", Phase 4). Google's search-syntax pages could not be read in full on
2026-12-10 (the page text was cut off before the article); SecOps behaviour below comes from a third-party SecOps
search guide and the YARA-L docs, and is marked *(SecOps)* in `udm-subset.md`.

| Question | Settled | Why |
| --- | --- | --- |
| Quotes | Double quotes only; `\"` and `\\` are the only escapes | One way to write a string |
| `target.port = "22"` | Error: "port is a number, write 22" | Teaches the field's type, avoids silent zero results |
| Unquoted words, `<` on a text field | Error | A mistake should be loud |
| Regex engine | RE2 via DuckDB `regexp_matches`, unanchored; `nocase` only after a regex; no regex on fixed-list fields; `\/` writes a slash | As SecOps; RE2 can't hang on crafted patterns |
| `AND` mixed with `OR`, no brackets | Error asking for brackets | SecOps's order not confirmed; a refusal can't be misread |
| Keyword case | `AND`/`and`, `OR`/`or`, `NOT`/`not` all accepted | Forgiving, and SecOps writes both |
| Unknown field, bad fixed-list value | Error naming the closest valid value | Zero results would look like "nothing happened" |
| List fields, `!=` | **Don, 2026-12-10: copy SecOps.** Each comparison matches if **any** value matches, `!=` included: `principal.ip != "x"` still matches an event with IPs x and y. "No IP is x" is `NOT principal.ip = "x"` | The project teaches SecOps habits |
| Missing field | `=` and `!=` both skip it; `NOT field = "x"` matches it | Follows from the list rule; `!=` needs the field to be there |
| `.seconds` in search | **Don, 2026-12-10: copy SecOps.** Allowed, as a number: `metadata.event_timestamp.seconds >= 1704067200`; the bare timestamp can't be compared | As SecOps |
| Results cap | Fetch `HK_MAX_SEARCH_RESULTS + 1` rows, return `SearchResult(events, capped)` | The extra row proves there were more |
| File access from SQL | `SET enable_external_access = false` in `connect()` (Block 4.1 or 4.4) | Search is the first place outside text shapes SQL |

### Blocks

1. **4.1, field map** (`search/fields.py`): every searchable UDM path maps to a column or JSON path plus its kind. The
   13 promoted columns are used directly; the rest read `json_extract` on `event`. `additional.fields["key"]` becomes a
   JSON path from a checked key, passed as a `?` value. A test checks the map against `UdmEvent`.
2. **4.2, grammar** (`search/grammar.lark`): `lark` LALR parser (already chosen). Reads like the doc's syntax rules;
   errors give line and column. *Alternatives:* hand-written parser, regex tricks.
3. **4.3, checked expression:** typed objects (`Compare`, `And`, `Or`, `Not`) checked against the field map. Every
   error is raised here, before any SQL exists. **As settled (Don, 2026-12-11):** a query may be at most 10,000 characters
   and nest at most 32 levels (AND, OR, NOT), both checked before any recursive walk. Numbers: ports 0 to 65535,
   others 0 to 2^63-1. IP values must be one real address (CIDR ranges refused for now) and are turned into the one
   form storage keeps. Whether a regex is valid RE2 is checked in 4.6, where DuckDB runs it.
4. **4.4, SQL for text and fixed-list `=`/`!=`:** values only through `?`, column names only from the field map. The
   injection guarantee is structural.
5. **4.5, lists, numbers and comparisons:** `list_contains`, JSON list reads, `<` `<=` `>` `>=` on number fields only.
6. **4.6, regex and `nocase`:** RE2 via `regexp_matches`, `nocase` as the fixed `'i'` option; lists use the 4.5
   helper. The pattern is checked by DuckDB itself in `check_query` (Don, 2026-12-11), not by Python's `re`.
7. **4.7, `NOT` and missing fields:** the agreed logic, with `COALESCE` so a missing value gives a clear "no".
8. **4.8, `search(query, start, end)`:** time range on `event_timestamp`, the cap, rows back into `UdmEvent`s.
   Newest first; a capped search keeps the newest and says `capped` (Don, 2026-12-11).
9. **4.9, `search` command:** one line per event, or JSON with `--json`. `--start` and `--end` required; `--json` is
   one document `{"capped", "events"}` (Don, 2026-12-11). Unprintable stored characters are escaped on screen.
10. **4.10, closing check:** example queries 1 to 3 on Phase 3 sample data, query 4 with a pre-filled country, and
    injection attempts stored and found as plain text. Built 2026-12-11: Phase 4 is built. Reviewed the same day;
    its fixes are Block P4-fix (above).

## Phase 5: detection engine and YARA-L rules (`detect`, alerts) (restored, Don 2026-12-12)

**Scope change back (Don, 2026-12-12): "build phase 5 and add the detection and yaral".** The 2026-12-11 removal is
undone: rules in a YARA-L 2.0 subset run over the stored events, each detection is recorded once, and overlapping
detections fold into one alert that shows in the command line and the web pages. Still **no SOAR**: no cases, no
playbooks, no notifications (decision 9). Phases 6 to 8 are already built, so Phase 5 now also adds its parts to
them: the rule loop in `serve`, alert and rule pages, and alerts in retention. Read as the Phase 6 to 8 cadence
(plan, build every block, `/security-review` and fix after each, then the whole phase); **the push waits for Don's
OK**, since this message did not pre-approve one.

Phase 5 is done when (roadmap): **the rules in `rules/` fire on their "should fire" samples, stay quiet on the
others, and a second run adds nothing; the alert shows in the API and the alerts page.**

### The main design decision: SQL selects, Python correlates (unchanged from 2026-12-10)

- **Decision:** each event variable's filter lines become one Phase 4 query (the same checker and SQL, so a filter
  means the same in a hunt and in a rule), run over the rule's time range. Python then does the joins, grouping,
  windows, conditions and outcomes.
- **Alternative:** the whole rule as one large SQL query with self-joins and window functions.
- **Why:** a home lab produces thousands of candidate events per window, not millions. Each step can be printed and
  tested on its own. A one-query engine is noted for "100 times the volume".

### Settled (checked against the SecOps docs, 2026-12-12)

| Question | Decision | Why |
| --- | --- | --- |
| Window type | **SecOps-style hop windows (Don, 2026-12-10)**: windows of the match length starting on every whole minute (hop 1 minute, aligned to Unix minutes). Only starts where the window's events change are tried (two per event), so a 48-hour window costs no more than a 1-minute one | SecOps documents hop windows as the default but not their hop size: 1 minute is ours, recorded in `secops-differences.md`. Aligned starts give the same detection key on every rerun |
| Units and limits | `m`, `h`, `d`; 1 minute to 48 hours | The SecOps match range is 1 minute to 48 hours |
| Not supported in v1 (a clear "not supported in this engine" error naming it) | sliding windows (`before`/`after`), `tumbling`, `!$e` and `not` in `condition`, outcome variables in `condition`, the `options:` section, functions (`re.`, `strings.`, `net.`...), `if()` and arithmetic in outcomes, reference lists (`%name`), `graph.` entity joins, composite rules | Each is real YARA-L; leaving it out with a named error is better than guessing its meaning |
| `meta` | `author`, `description` and `severity` required; `severity` is a UDM value (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `INFORMATIONAL`); other keys kept as text | SecOps requires none, but an alert needs a severity to be sorted by; the UDM values match `security_result.severity` |
| Filter lines | Every line in `events` that names one event variable and no placeholder is turned back into UDM Search text and checked by the Phase 4 checker; `and`, `or`, `not` and brackets work inside a line as in search | One meaning for a filter everywhere; the Phase 4 limits (length, depth, regex count, RE2) apply to rules too |
| Placeholders | `$e.path = $p` binds; a list field binds each value separately; an empty or missing value binds nothing (the event is dropped for that placeholder, YARA-L's zero-value rule) | How UDM repeated fields and zero values behave in YARA-L |
| Joins | A placeholder used by two or more event variables joins them; a placeholder in `match` groups them | The YARA-L meaning |
| Two-variable comparisons | `$a.path OP $b.path` (numbers, `.seconds`, text `=`/`!=`): an event counts only if events of the other variable in the same group and window make every such comparison true (checked pairwise until nothing changes) | Gives `#fail >= 5 and $ok` with `$fail` before `$ok` its YARA-L meaning: five failures, each before a success |
| `condition` | `$e`, `#e OP N` (`>`, `>=`, `=`, `<`, `<=`, `!=`), `and`, `or` (one event variable only, as in SecOps) | The SecOps rule |
| `outcome` | Literal number or text; with `match`: `count`, `count_distinct`, `sum`, `min`, `max`, `array`, `array_distinct` of one `$e.path`; without `match`: a plain `$e.path`. `$risk_score` must be a whole number | The aggregations SecOps rules use most |
| Single-event rules | No `match`, one event variable: selected by **ingest time** since the rule's last run; one detection per event | A late event is still checked once |
| Multi-event rules | Selected by **event time**, from the earliest new event's time minus the window to the latest plus the window; windows tried only where they hold a new event | The ingest-time marker says what is new; event time says what belongs together |
| Run marker | `rule_runs`: per rule, the newest `ingested_timestamp` read **and the `event_id` of the last event read at that time** (P5-fix: events are read in `(ingested_timestamp, event_id)` order, so a run can stop between two events of one ingest), the run's time and error. A rule seen for the first time starts 24 hours back (Don, 2026-12-12); a changed rule keeps its marker | SecOps starts a new rule at "now", but we test with sample files: ingest, then `detect`, must find them. Older history is a retrohunt (`detect --rule ... --start ... --end`) |
| `Detection` | Rule name, rule version (SHA-256 of the file), severity, match values, window start and end, outcome values, up to 1,000 event IDs (and the true count) | Enough to explain an alert; the cap stops huge rows |
| Dedupe | Detection key = SHA-256 of (rule name, match values, window start); `INSERT ... ON CONFLICT DO NOTHING`. A window whose kept events are all in the group's previous detection gives no new detection (refined 2026-12-12 from "the same as": a 48-hour window would otherwise give one detection per minute as events leave it) | A rerun or an overlap adds nothing |
| Alerts | A detection joins an **open** alert of the same rule and match values whose time span it overlaps (the span grows); otherwise it opens a new alert. Status `open`/`closed`; a closed alert is never reopened (a new one opens) | One attack falls in many overlapping hop windows; folding stops a dozen alerts |
| Retention | Detections and alerts older than `HK_RAW_RETENTION_DAYS` (by when they were made) go with the ingest runs; an alert whose events were pruned says so | Alerts outlive the events they point to, as raw files do |
| Limits | A rule file at most 64 KiB; at most 10 event variables, 50 filter lines, 20 outcome variables per rule. **Batches (P5-fix, Don's card "work through it in batches"):** a live run reads new events in batches of at most `HK_MAX_RULE_EVENTS` (25,000) events that match one of the rule's filters, in `(ingested_timestamp, event_id)` order, storing each batch's detections and moving the marker after each, until none are left. A multi-event rule's events around a batch are capped the same way, at most the cap per variable in all: the batch's own events plus the newest older ones; past it the run records `partial: ...` in its error column (the marker still moves). At most 100 new detections per match group per batch (then `partial: ...`). A retrohunt over more than the cap stops with an error. Time sums are clamped to year 1 and year 9999, and any other failure in one rule is recorded as `internal error: ...` while the other rules go on | Rules are trusted (Don writes them) but a broken one, or a flood of events, must not stall `serve` or leave a rule failing on every run (review F1 to F4) |

**New settings (5.0):** `HK_RULES_DIR` (`rules`), `HK_RULE_INTERVAL_SECONDS` (60, 10 to 3,600),
`HK_MAX_RULE_EVENTS` (25,000, 1 to 1,000,000; lowered from 100,000 by P5-fix, Don's card: about 160 MB per variable at the cap). The late margin (`HK_LATE_MARGIN_MINUTES`) is not needed: new events
are found by ingest time.

### Blocks

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 5.0 settle | This section; the YARA-L subset in `udm-subset.md`; "Detection loop", tables and commands in `architecture.md`; `secops-differences.md`; the three settings; `rules/` with its README and the first rule; scope lines in `CLAUDE.md`, `README.md`, the agents and `roadmap.md` | Settle per block | One agreed plan before code, as in Phases 4, 6, 7 and 8 |
| 5.1 rule loader (`detect/grammar.lark`, `detect/rules.py`) | `lark` grammar for the five sections in order, building a checked `Rule`: meta, event variables with their filters (Phase 4 checker), bindings, two-variable comparisons, match, outcomes, condition. Every unsupported feature named; a broken file is skipped and reported, the rest load; two rules with one name both refused | A hand-written parser | Same tool as search; errors give line and column |
| 5.2 detections and alerts store (`storage/detections.py`) | Tables `rule_runs`, `detections`, `alerts`; `record(con, detections)` with the dedupe key and the alert folding; `list_alerts`, `get_alert`, `close_alert` | Alerts as a view over detections | A status needs a row of its own |
| 5.3 single-event rules (`detect/engine.py`) | Candidates by ingest time since the marker, filters as SQL, one detection per event, outcomes from the event, the marker moved forward after the detections are stored (one transaction) | Event time | A late event is checked once |
| 5.4 placeholders and match grouping | Values read from the stored `UdmEvent` by the field map's path; list values bind separately; zero values dropped; groups keyed on the match placeholders; joins on shared placeholders | Join in SQL | Python keeps each step testable |
| 5.5 hop windows | Starts on whole minutes; tried only where the window's events change; new-event windows only; detection key from the window start | Every minute of every window | The same answer for a 1-minute or a 48-hour window, at the cost of two windows per event |
| 5.6 conditions and order | Two-variable comparisons pruned pairwise until nothing changes, then `$e`, `#e OP N`, `and`, `or` | All combinations | Pairwise pruning is linear in practice; all combinations explode with counts |
| 5.7 outcomes | The seven aggregations; `$risk_score` whole number; arrays sorted and capped at 1,000 values | `if()` now | The common ones first |
| 5.8 commands | `hunter-killer detect` (one pass of every rule, new detections printed, exit 1 if a rule failed), `detect --rule NAME --start --end` (retrohunt: the rule over a past range, by event time), `hunter-killer rules` (load and list, errors shown, exit 1 on a broken file), `hunter-killer alerts [--status open]` and `alerts close ID` | One command with flags | Each does one thing, like `prune` and `backup` |
| 5.9 serve and pages | `serve` runs the rule loop every `HK_RULE_INTERVAL_SECONDS` under the writer lock; API `GET /api/alerts`, `GET /api/alerts/{id}`, `POST /api/alerts/{id}/close`, `GET /api/rules`; pages `/alerts`, `/alerts/{id}` (detections and their events), `/rules` (last run and error); the same guards as Phase 6 | A separate detector process | DuckDB allows one writer |
| 5.10 closing check | `tests/test_phase5_closing.py`: the samples through the inbox, one `detect` pass: the SSH brute force gives one alert, a second pass adds nothing, four failures or a success for another user stay quiet; the single-event Windows log-wipe rule fires once; the alert shows in `GET /api/alerts` and on the page, and closes | - | The roadmap line as a test |
| P5-fix (review fixes) | F1: clamped time sums, and `run_rules` records any other failure per rule as `internal error`. F2: batches with `rule_runs.last_event_id`, and a capped around-read: the batch's own events plus the newest older ones, at most the cap per variable (`partial`). F3: at most 100 new detections per match group per batch. F4: `HK_MAX_RULE_EVENTS` 25,000. F5: `printable()` on the serve log lines. F6: the alert page and API mark event IDs that are no longer stored. N3 comment, tests for the uncovered loader branches | Stop the rule with an error (as built) | A flood of failed logins is exactly when the brute-force rule must keep running |

**Phase 5 status (2026-12-12):** Blocks 5.0 to 5.10 and P5-fix built; whole-phase review done; 3,249 tests. Pushed 2026-12-12 (Don's OK).

## Phase 6: search page, ingestion health and `serve` (`api`, `serve`)

One `serve` process owns the database and runs the inbox watcher and the web API. Done when an event from a sample
dropped in the inbox is found through the search page, and the health view counts it.

**Planned 2026-12-11** (Don: "plan phase 6 ... work your way to completion. After every block run the
/security-review and fix all failures and findings", then a review of the whole phase, its fixes, and the push). The
three personas' briefs shaped the order: the database owner comes first because it is the riskiest part, and `serve`
comes after the API it runs. Every block gets its own `/security-review block 6.N` and the fixes are built inside the
block, before its commit. The choices below are recommendations Don can change; each names its alternative.

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 6.0 settle (docs, libraries, settings) | `fastapi`, `uvicorn`, `jinja2` move into the main dependencies; `httpx` into dev (for FastAPI's `TestClient`). HTMX 2.0.11 is a local file, `api/static/htmx.min.js`, checked against npm's SHA-512 when copied, with its 0BSD license beside it. New settings: `HK_API_HOST` (`127.0.0.1`; only a loopback address is accepted), `HK_API_PORT` (`8000`, 1024 to 65535), `HK_SEARCH_TIMEOUT_SECONDS` (`30`, 1 to 300), `HK_DB_MEMORY_MB` (`1024`, 64 to 65536) | HTMX from a CDN; a login now | Nothing loaded from outside; Don's lab binds to this machine only |
| 6.1 one database owner (`api/db.py`) | `Database` holds the one connection. Each read runs on its own `con.cursor()` in a worker thread (`asyncio.to_thread`); at most **2 reads at once** (a third gets `Busy`, HTTP 503); a read past `HK_SEARCH_TIMEOUT_SECONDS` is stopped with `cursor.interrupt()` (`ReadTimeout`, HTTP 504). Writes (only the watcher) take a `threading.Lock` on their own cursor. `SET memory_limit` from `HK_DB_MEMORY_MB` for the whole database | Connection per request; a database server; `asyncio.Lock` | DuckDB allows one writing process, and a cursor is a second connection to the same database. An `asyncio.Lock` can't guard work done in threads; `wait_for` alone leaves the query running |
| 6.2 ingestion health (`api/health.py`) | `ingestion_health(con, inbox_dir, now)` gives one row per log type with no alerts: newest ingest time and its age, events ingested in the last 24 hours, parse errors in the last 24 hours, the share of `GENERIC_EVENT` among them (what the parser did not recognise), the newest event time and the lag behind ingest, events dated more than 5 minutes in the future, and files waiting in the inbox. Plus the last 20 ingest runs. A row states "no data yet", "receiving" or "quiet (nothing ingested for 24 hours)" | Alerts on silence (removed with Phase 5) | Like SecOps ingestion health: a quiet source and a late source look different. Words, not alarms |
| 6.3 JSON API (`api/app.py`, `create_app`) | `POST /api/search` with `{"query", "start", "end"}` gives `{"capped", "events", "unreadable"}` (the `--json` shape); a query mistake is 400 `{"error", "line", "column"}`. `GET /api/events/{event_id}` (64 hex characters) or 404. `GET /api/health`. Guards on every request: the `Host` header must be `127.0.0.1`, `localhost` or `[::1]` (stops DNS rebinding); a POST whose `Origin` is another site is refused (403); bodies over 64 KiB are refused (413); security headers (`Content-Security-Policy` allowing only this server, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`). FastAPI's `/docs` page is **off**: it loads Swagger from a CDN, which the policy forbids; `/openapi.json` stays. Built with a few stricter details: the Host must carry the configured port too (`127.0.0.1:8000`), and `HK_API_HOST` is accepted as well; `Sec-Fetch-Site` other than `same-origin`/`none` is refused like a foreign `Origin`; the search body must be `application/json` (415), so a plain form on another site can't send it; an unreadable stored event is 409 naming its file; busy 503 with `Retry-After`, time limit 504, database error 500 with no details; `Cache-Control: no-store` on every reply | `GET /search?q=...`; `/docs` on | POST keeps a 10,000-character query out of URLs, server logs and browser history, and under URL length limits |
| 6.4 pages (Jinja + HTMX) | `/` search page: a query box, quick ranges (1 h, 24 h, 7 d, 30 d) or a custom start and end in UTC, results as the CLI's summary columns, notices for capped and unreadable rows, errors with line and column. `/events/{event_id}`: the whole event, every value under its UDM path, grouped by noun (`metadata`, `principal`, `target`, `src`, `observer`, `network`, `security_result`, `extensions`, `additional`). `/health`: the 6.2 report. Autoescape on, **and** every unprintable character shown as a visible escape (`\x1b`, `\u202e`), as on the command line. HTMX set to run no inline script (`allowEval` and `allowScriptTags` off, `selfRequestsOnly` on). Built with: `historyCacheSize: 0` (no copies of result pages in the browser's storage); errors keep their status codes (400, 503, 504) and HTMX is told to swap them in; a custom time with no zone is read as UTC (the page says UTC; a `datetime-local` box sends none); the form is read with `urllib.parse.parse_qs` (4 fields at most, each once); `display.py` holds the escaping and summary helpers, shared with the command line; a plain form POST without JavaScript returns the whole page | A React app; click-to-pivot (later) | No JavaScript build step; escaping alone doesn't stop a right-to-left mark from reordering what you read |
| 6.5 `serve` (`api/serve.py`, `hunter-killer serve`) | One `asyncio` program: the watcher (the Phase 3 runner, one pass every `HK_INBOX_POLL_SECONDS` through `Database.write`) and `uvicorn` on `HK_API_HOST:HK_API_PORT`. Ctrl-C stops the server, then lets the watcher finish its current pass before the database closes. `uvicorn` gets `limit_concurrency` (extra connections get 503) and a short `timeout_keep_alive` (Block 6.3 review, N1), and `server_header` off. Built with: a 10-second deadline for each request's headers (Block 6.5 review: 32 idle connections filled the limit); proxy headers off and WebSockets off; the port opened first (in use = exit 2); uvicorn's own Ctrl-C handling replaced by ours; `Database.close()` waits for running reads; a failed pass is logged and retried | Two programs; a scheduler library | Two programs would fight over DuckDB's one-writer lock; a pass cut in half could leave a file neither archived nor stored |
| 6.6 closing check | `TestClient`: a sample dropped in the inbox, one watcher pass, the event found through `POST /api/search` and the search page, counted in `GET /api/health` and the health page | | The roadmap line as a test |

Then `/security-review phase 6`, its fixes, and the push (Don, 2026-12-11).

Writing commands run while `serve` is up stop with DuckDB's lock message (`DatabaseLockedError`). So does
`hunter-killer search`: while `serve` runs, search through the page or the API.

## Phase 9: the Cylon look (pages from the mockup, Don 2026-12-12)

Don: "build this mockup" (the design canvas https://claude.ai/artifact/PcBBZVdJcf5MpBXMkCY1z8, copied to
`design/mockup/`). The pages keep every rule from Phase 6 (loopback only, the Content-Security-Policy, HTMX with no
inline script, every value escaped and shown printable, a plain form works without JavaScript). Read as the Phase 6
to 8 cadence: build every block with its review and fixes, then the whole-phase review and fixes; **the push waits
for Don's OK**.

What the policy changes in the mockup: it allows styles **only from this server's files** (`style-src 'self'`), so
every inline `style="..."` from the mockup becomes a class in `static/style.css`; positions that come from data (the
timeline dots) are SVG attributes, which the policy does not block. Fonts are not loaded from Google: the body text
uses the system's own fonts (`system-ui`, `ui-monospace`), and only the word CYLON uses a font file served by us.

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 9.0 settle (docs, font) | This plan, `architecture.md` "Pages (Phase 9)", the roadmap row. `static/cylon.woff2`: Roboto Flex (SIL Open Font License 1.1) cut down with `fontTools` to the five letters C Y L O N, keeping the width and weight axes; `static/cylon.OFL.txt` beside it; its SHA-256 pinned in `tests/test_api_static.py`, like HTMX | Google Fonts link; the whole font (about 1.7 MB) | Nothing loaded from outside (policy, and the SIEM stays offline); five letters are a few KB |
| 9.1 theme, banner, nav | `base.html`: a black banner with CYLON (dark red `#B3121B`, width axis 151, stretched 1.4 times, slanted 24 degrees) and the scanner orb (CSS only: a 26 px red orb with a 192 px trail fading to black, sweeping edge to edge every 3.2 s and flipping its trail at each end; stopped in the middle when the system asks for reduced motion); under it one bar with the page's name (UDM Search, Alerts, ...), the four buttons Search, Alerts (open count), Rules, Health, and the server's address on the right. Dark theme for every page. A test renders every page and finds no `style=` attribute | Nav in the banner (the mockup's first version) | Don's changes to the mockup; inline styles would be blocked by the policy and silently lost |
| 9.2 search page | The query box, the time ranges as pill-shaped radio buttons (still real radio inputs), Search. Results regrouped without losing a field: Time, Event type, **Principal** (hostname, IP with "country · AS number" from `ip_geo_artifact`, user), **Target** (hostname, IP, user, application), Action as a colored chip, Log type. A side column counts `security_result.action`, `principal.ip_geo_artifact.location.country_or_region` and `target.user.userid` over the events shown (no extra query); each value is a button that adds `AND <path> = "<value>"` to the query (form field `add`, the path from a fixed list, the value quoted with the grammar's two escapes, the old query kept in brackets; a result over 10,000 characters is the usual error) | A second query for exact counts | The page already holds those events; counting them costs nothing and is honest about what it counts ("in these N events") |
| 9.3 event panel and pivots | Clicking a result's time opens the event in a side panel (`GET /events/{id}/panel`, an HTMX partial; the link still opens the full page without JavaScript). The panel and the event page show the summary line, the GeoIP and asset fields first, then every field by noun; an alert that holds this event is linked ("Alert #3 · rule"). Pivot buttons start a new search for this event's `principal.ip`, `target.user.userid` or `principal.hostname` (form field `pivot`, same quoting) over the same time range (the full event page has no search range, so its pivots search 12 hours either side of the event) | Pivot by URL (`?q=`) | Queries stay out of URLs and logs (Phase 6 rule) |
| 9.4 alert page | The open alerts as a side list; the alert's severity chip, status and times; the rule's description (from `rules/` when the rule still loads); the match values and the latest detection's outcomes as cards; the match window as an SVG timeline (one dot per stored event, failures and successes colored by `security_result.action`); the events table (at most 50 read, the rest counted); the rule's source text; Close stays a plain form | A chart library | No JavaScript added; SVG positions are attributes |
| 9.5 alerts list, rules, health | The same dark cards and tables; statuses as chips; nothing new read | | One look everywhere |
| 9.6 closing check | `tests/test_phase9_closing.py`: through `TestClient`, every page has the banner and the bar, no `style=` attribute and the unchanged policy; a facet button narrows a real search; the panel shows an event's GeoIP country; an alert page shows its timeline dots and rule text. A Playwright screenshot of the search and alert pages for Don | | The roadmap line as a test |

Then `/security-review phase 9`, its fixes, and Don's OK before the push (given 2026-12-12: pushed at fc59153).

**Phase 9 review done (2026-12-12), fixed in Block P9-fix:** F1 (Low) a damaged alerts table raised a raw DuckDB
error on the badge, the alerts list and the rules page (the generic 500 JSON was swapped into the nav bar):
those reads now turn it into StorageError (badge left out, pages a plain 500). F2 (Low) an event naming 2,000
addresses made 2,000 pivot buttons: at most 10 `principal.ip` pivots, the rest counted. N1 `narrow` trims only
the grammar's spaces (space, tab, CR, LF), so a query the search refuses is never quietly changed.

**Block 9.7 (Don, 2026-12-12), the banner touches, pushed on Don's "push it" (code f380a46):**
- Don: "remove the background [of this image]. Place it on the left-hand side of the CYLON text. Reverse the image
  and place another on the right-hand side." `static/centurion.png` is his photo with the background cut away (the
  Mac's own subject cutout), 210 x 248 px RGBA, shown 124 px tall. The right head is the same file mirrored by the
  style sheet (`.centurion.mirror`, `scaleX(-1)`), so one file serves both. `alt=""`: decoration, skipped by
  screen readers. Hidden on windows under 900 px so the word is not crowded. Served from this server
  (`img-src 'self'`, the policy unchanged); its SHA-256 is pinned in `tests/test_api_static.py`, like the font.
  Keep in mind: it shows a copyrighted character, fine while the repo stays private.
- Don: "at the top and bottom of the banner make a thin cyan blue line that stays in place with a very small whitish
  glowing rectangle that travels the opposite way the red orb does (kinda like KITT)." Two 2 px cyan rails
  (`.rail.top`, `.rail.bottom`) with a 22 x 6 px white glint each. The glints play the orb's own `sweep` animation
  in `alternate-reverse`, so they can never drift out of step; reduced motion stops them in the middle with the orb.
  CSS only, no script.

## Phases 7 and 8: more sources, then enrichment and hardening

### Phase 7: more sources

One path into storage stays: the listener only writes inbox files, and the normal file pipeline reads them. Done when
a syslog message sent over UDP and TCP to the listener (RFC 3164 and RFC 5424) is found by UDM Search with its own
fields, and the VPC Flow samples (default and custom column order, gzipped) are found the same way, including
example query 5.

**Planned 2026-12-11** (Don: "/cylon-start phase 7 with the same directions as 6 had": build every block to the end,
`/security-review block 7.N` after each one with its fixes inside the block, then `/security-review phase 7`, its
fixes, and the push). The three personas' briefs shaped the order: the parser learns the wire formats first, so the
listener's output can be read from the day it lands; the spool writer comes before the sockets that feed it.
**Scope:** the listener and `AWS_VPC_FLOW` (recommended 2026-12-11), plus `WINEVTLOG` (Don chose "Also add WINEVTLOG", 2026-12-12; see below).
`AUDITD` and `AWS_ROUTE_53` wait until the lab produces those logs.

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 7.0 settle (docs, settings) | This table; the wire-format, spool and listener rules in `architecture.md` and `log-sources.md`; the VPC mapping in `log-sources.md`. New settings: `HK_SYSLOG_HOST` (`127.0.0.1`, loopback only, like `HK_API_HOST`), `HK_SYSLOG_PORT` (`5514`, 1024 to 65535, not the API port), `HK_SYSLOG_RATE` (`1000` messages a second, 1 to 100,000), `HK_SYSLOG_MAX_CONNECTIONS` (`32` TCP connections, 1 to 256). The message cap stays `HK_MAX_RECORD_BYTES` | A per-source rate cap; a bind on all cards | On loopback every sender is 127.0.0.1, so a per-source cap is one cap; the listener has no login, so it hears this machine only (a local rsyslog relays the lab's machines) |
| 7.1a `<PRI>` on file headers (`parsers/nix_system.py`) | An optional `<PRI>` (1 to 3 digits, 0 to 191) before the classic and the ISO header: what rsyslog sends with its traditional and its RFC 3339 forward formats. The facility and severity go to `additional["syslog_facility"]` and `["syslog_severity"]` as names (`auth`, `warning`) | `security_result.severity` | Syslog's severity is the message's priority, not a security verdict; a `security_result` on every line would blur `BLOCK`/`ALLOW` hunts |
| 7.1b RFC 5424 header | `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD [MSG]`. `-` (the NILVALUE) leaves that field out; a `-` time is a `ParseError` (like a missing `eventTime`). APP-NAME is the program the message rules use, PROCID goes to `process.pid` (text in UDM), MSGID to `additional["syslog_msgid"]`, the structured data as text to `additional["syslog_structured_data"]`. A BOM before MSG is dropped. The structured data is read by a small scanner in plain Python, not a regex | One big regex | Structured data can hold escaped `]` and quotes; a scanner reads it in one pass and can't backtrack (no ReDoS) |
| 7.1c spool writer (`ingest/spool.py`) | Messages go to a hidden file `inbox/NIX_SYSTEM/.spool-...` (the inbox walk skips dot names), one line each. At the end of each UTC minute, before it would pass `HK_MAX_FILE_MB`, at shutdown, and for leftovers at start-up, it is renamed with `os.replace` to a visible `listener-<YYYYMMDDTHHMM>Z-<n>.log`. Control characters inside a message (CR, LF, NUL, every byte below 0x20 but tab, and 0x7F) are written as `#ooo` octal escapes, as rsyslog does; one trailing line end is dropped. A message longer than `HK_MAX_RECORD_BYTES` after escaping is cut and counted | Append to a visible file and rely on the settle check | A quiet spell mid-minute would let the watcher archive and delete a file still being written; the later lines would be lost. An unescaped LF inside a message would forge a second, fake log line |
| 7.1d receivers (`ingest/listener.py`) | asyncio. UDP: one datagram is one message. TCP: RFC 6587 framing, decided per frame (a digit starts octet counting `LEN SP MSG`, anything else is a line ending in LF); a frame longer than the cap is cut and the rest read and thrown away in bounded pieces; at most `HK_SYSLOG_MAX_CONNECTIONS`, an idle connection closed after 120 s. Digits with no space after them within 10 digits make the frame a line (as rsyslog does). A token bucket caps all messages at `HK_SYSLOG_RATE` a second; the received, cut, dropped, refused-connection and failed-write counts are logged once a minute when not zero | A thread per connection; `socketserver` | One event loop, like `serve`; bounded reads keep a hostile sender from filling memory |
| 7.1e wiring | `serve` runs the listener as a third task (its port opened first: in use is one line and exit 2); `hunter-killer listen` runs it alone, beside `watch`. Ctrl-C closes the sockets, then the spool file is renamed into the inbox | A separate listener program only | `serve` is the one program to run; `listen` + `watch` keeps working without the web side |
| 7.2a `split_vpc_flow` (`ingest/vpcflow.py`) | The first line is the header: unique names of `a-z`, `0-9` and `-`, else one file error at record 0. Each row needs the header's column count, else an error for that row. Each record's text is `canonical_json({name: value})`, so its event ID doesn't depend on column order. Rows whose `log-status` is `NODATA` or `SKIPDATA` are skipped and counted (with the blank lines); `SKIPDATA` also logs a warning (AWS dropped records). A Parquet file (`PAR1` first) is one file error | Map by position; Parquet support | AWS lets each flow log choose its own fields and order; only the header names them |
| 7.2b `parse_vpc_flow` (`parsers/vpc_flow.py`) | The mapping table in `log-sources.md`: `NETWORK_CONNECTION` (`GENERIC_EVENT` when both addresses are missing), `start` (epoch seconds, read by the parser) to `event_timestamp`, addresses and ports to `principal`/`target` (ICMP leaves the ports out), `bytes`/`packets` to `network.sent_*`, `action` to `security_result.action`, `flow-direction` to `network.direction`, every other column with a value to `additional` under its own name. `-` is a missing field, never 0 | `NETWORK_FLOW`; Google's direction split for bytes | Google's parser uses `NETWORK_CONNECTION` (its change log; the mapping page could not be read). UDM's `sent_bytes` is what the principal sent, true for every record |
| 7.2c wiring and samples | `AWS_VPC_FLOW` added to the runner's readable log types with its own splitter branch (no default to CloudTrail), the parser registered, the samples listed in `log-sources.md` | | A new log type must never fall through to another format's splitter |
| 7.3 closing check | One test (`tests/test_phase7_closing.py`): syslog over UDP and TCP (3164 and 5424, both TCP framings) through the listener, the spool, one inbox pass (`ingest_once`, what the watcher runs each pass, with its start time fixed so a line without a year reads the same on any day), then search through the API; every VPC sample through the inbox, then example query 5 and a `BLOCK` hunt, compared with the hand-written files. **Done 2026-12-12** | `watch_inbox` with today's clock | The roadmap line as a test; a fixed clock keeps the year rule from making the test fail next December |

Then `/security-review phase 7`, its fixes, and the push (Don, 2026-12-11).

### Security fixes from the Phase 7 review (Block P7-fix, 2026-12-12)

`/security-review phase 7` (report: https://claude.ai/artifact/LPeTrMmBgcRRumxJB5VjMP) found two Medium findings and
no crash in 7.1 million fuzz runs. Don's Phase 7 mandate ("fix all findings and then push") covers this block:

1. **Medium (P7-1): a VPC count too big for search was stored but could never be found by a number hunt.** The
   parser took up to 19 digits; search compares numbers as DuckDB `BIGINT` (at most 2^63 - 1), so a value between
   that and 10^19 made every `network.sent_bytes` comparison false for that event. Now the UDM model caps
   `sent_bytes`, `received_bytes` and `sent_packets` at 2^63 - 1, and the VPC parser gives its own reason
   (`bytes is larger than 9223372036854775807`), so the row is listed as a parse error. *Alternative:* keep the event
   and move the number to `additional` (rejected: AWS writes 64-bit counts, so such a row is broken, like `+5`).
2. **Medium (P7-2): a listener that failed inside `serve` was silent until shutdown**, while TCP still accepted
   connections and every message was lost. Now `serve` watches the listener task: an error is logged at once and
   `serve` stops cleanly, exit 2, one line; `listen` the same. Two gaps found while fixing it: a failed tick never
   ended `run_listener` (it waited for Ctrl-C), and a failure in `open` left both sockets bound. Both fixed. *Alternative (Don's call):* keep the pages up and only log the error.
3. **Notes N1 to N7 stay as notes** (asserts for mypy, UDP kernel loss, listener counts not on the health page,
   literal `#012`, `localhost`, VPC splitter memory, `target.port` not on the result line).

**Known limits:** identical messages in two different spool files get the same event ID (the occurrence count
restarts per file), so only one is stored; a classic line carries its time to the second, so this needs the same
line, the same second, split across a file change. The sender's address is not kept (on loopback it is always this
machine).

### Phase 7 addition: Windows event logs (Don, 2026-12-12)

Don answered the scope card with **"Also add WINEVTLOG"**, under the same directions as the rest of Phase 7 (build
every block, review each one, review the whole phase again, fix, push). Format: **NXLog JSON lines** (recommended on
a second card: Google's WINEVTLOG sample shape, and it reuses the hardened JSON reader; XML would need a new library
and a hardened XML reader). The mapping is in `log-sources.md`, "WINEVTLOG".

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 7.4 settle (docs, enums) | The WINEVTLOG section in `log-sources.md`; five new event types (`USER_CREATION`, `USER_DELETION`, `GROUP_MODIFICATION`, `SYSTEM_AUDIT_LOG_WIPE`, `SERVICE_CREATION`, all real UDM values) in `udm-subset.md` and `udm/enums.py`; the JSON-lines and `tz` notes in `architecture.md`; the differences in `secops-differences.md` | Map 4672 and 4740 too | Ten event IDs cover the Windows hunts a home lab runs (logons and brute force, process launches, new admins, log clears, new services); the rest stay searchable as `GENERIC_EVENT` |
| 7.5a `split_json_lines` (`ingest/jsonlines.py`) | One strict-JSON object per line; record text `canonical_json`; the CloudTrail hooks move to `ingest/strict_json.py`, shared | Parse the JSON in the parser | Strict reading belongs in ingest (CloudTrail and VPC do it there); the parser then reads only clean, canonical text |
| 7.5b `parse_winevtlog`: every record, logins | `EventID`, `EventTime` (zone or `HK_SYSLOG_TZ`), fixed values, `additional`; 4624, 4625, 4634, 4647, 4648 with `LogonType` to `extensions.auth.mechanism` | `principal.hostname` = `Hostname` for logins (Google) | The same login shape as sshd: one hunt covers Linux and Windows |
| 7.5c `parse_winevtlog`: the rest | 4688 (hex process IDs to decimal text), 4720, 4726, 4728/4732/4756, 1102, 7045; the channel decides (`Security`, `System` for 7045), so a mapped ID from another channel stays `GENERIC_EVENT` | Keep process IDs as Windows writes them (`0x1a4`); read a plain number as a process ID | UDM stores `pid` as decimal text, so one hunt (`target.process.pid = "420"`) works for Linux and Windows; a plain number would be read the wrong way round, so it is a `ParseError` |
| 7.5d wiring and samples | `WINEVTLOG` readable through the JSON-lines splitter; `tz` passed to the parser; seven samples | | A new log type must never fall through to another format's splitter |
| 7.6 closing check | `tests/test_phase7_closing.py` gains the WINEVTLOG samples through the inbox and the three check queries from `log-sources.md` | | The roadmap line as a test |

Then `/security-review phase 7` again (the whole phase), its fixes, and the push.

### Phase 7 addition: Windows event XML (Don, 2026-12-12, "Both" on the format card)

Don chose **"Both"**: JSON lines first (built above), then the native event XML as extra blocks in this phase, under
the same directions (build every block, review each, review the whole phase again, fix, push). Rules: `log-sources.md`,
"Event XML".

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 7.7 settle (docs, dependency) | The "Event XML" rules in `log-sources.md`; notes in `architecture.md` and `secops-differences.md`; `defusedxml` added to the runtime dependencies (`types-defusedxml` to dev) | The standard library's XML reader alone; `lxml` | The standard reader expands entities (a "billion laughs" file eats memory); `defusedxml` refuses DTDs first. `lxml` is a large C library for features we don't need |
| 7.8a `split_event_xml` (`ingest/eventxml.py`) | One event per line or a whole document; each event flattened to the JSON-lines field names; `canonical_json` record text; a name given twice is an error; a broken document is one file error | Keep the XML as the record text and parse it in the parser | The parser then reads one shape for both forms (as VPC rows become header-named objects), and ingest keeps the strict reading, as for JSON |
| 7.8b wiring and samples | `split_winevtlog` picks XML or JSON lines per file (`<` first); the runner and the sample test call it; four XML samples | A second folder or log type for XML | SecOps uses one log type, `WINEVTLOG`, for every Windows form; a file says which form it is in its first character |
| 7.9 closing check | `tests/test_phase7_closing.py` reads the XML samples in the same pass; the brute-force hunt finds the XML logons too | | The roadmap line as a test |

Then `/security-review phase 7` again (the whole phase), its fixes, and the push.

### Security fixes from the second Phase 7 review (Block P7W-fix, 2026-12-12)

The second review (whole phase, WINEVTLOG included; report: https://claude.ai/artifact/UzWCHSmJfES4JyTvHwSCir) found
one Medium finding and no crash in 3.2 million fuzz runs. Don's Phase 7 directions cover building it and the push.

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| P7W-fix (P7W-1, Medium) | `parse_winevtlog` stores an IPv4-mapped `IpAddress` (`::ffff:203.0.113.50`) as its IPv4 address; one `logons.log` failure is written that way | Keep it as written (an IPv4 hunt finds 0); convert in the UDM model for every source | Windows writes IPv4 clients this way on dual-stack ports; the same machine must be one address for a hunt. Only Windows is known to write it, so the rule stays in its parser (note N-W5) |

### Security fixes from the third Phase 7 review (Block P7X-fix, 2026-12-12)

The third review (whole phase, Windows event XML included; report: https://claude.ai/artifact/Swcywi1u2JismrKQgWb3xs) found one High finding (a 7 KB XML
file crashed every inbox pass) and two Medium findings (log data the XML reader lost). Don's Phase 7 directions
cover building the fixes and the push.

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| P7X-fix (P7X-1, Medium) | Nested values (`ComplexData`, deeper `UserData`, unnamed parts such as `ProcessingErrorData`) kept under dotted path names (`y.a`, `Outer.Inner`), attributes as `path@attr`; deeper than 8 levels is an error for that event; the walk is a loop, not recursion | Keep dropping them; keep the inner XML as text | A hunting tool must not lose values without a trace; dotted names stay searchable through `additional.fields["..."]` |
| P7X-fix (P7X-3, High) | A document event nested more than 12 levels deep is an error for that event, found while `iterparse` reads it, before `tostring` (which recurses once per level and crashed at 1,000); and the runner rejects a file whose splitter raises anything (`rejected/`, reason `splitter bug: <type> (see the log)`, exit 1), so one file can never stop the pass | Raise Python's recursion limit; serialize without `tostring` | A higher limit only moves the crash (and can crash the interpreter itself); the runner rule is the same "costs one file, not the pass" rule P3-fix gave parser bugs |
| P7X-fix (P7X-2, Medium) | `System` fields and `Message` are read first and keep their names; a data value with a clashing name is kept as `EventData.<Name>` / `UserData.<Name>` (5156/5157 `ProcessID`); other repeats stay errors | Data wins (a log could then rewrite `EventID`); `System` wins and data is dropped (NXLog's way) | Today every 5156/5157 firewall event is refused. Both values are real (the kernel's PID and the app's), so both are kept, and data can never take a `System` name |

### Block 7.10: a syslog tag cut at 32 characters (Don, 2026-12-13, "Both" on the syslog card)

Found on the AWS lab VM (CYLON01-SIEM): 78 of 2,469 forwarded NIX_SYSTEM lines were refused, all from
`amazon-ssm-agent`. Its tag `amazon-ssm-agent.amazon-ssm-agent:` is 34 characters, and rsyslog's forward templates
(`RSYSLOG_ForwardFormat`, `RSYSLOG_TraditionalForwardFormat`) write `%syslogtag:1:32%`: the first 32 characters,
so the colon is lost and the header no longer has `program:`. Don chose both fixes: the lab's rsyslog moves to RFC
5424 (`RSYSLOG_SyslogProtocol23Format`, outside the repo, in `deploy/aws/`), and the parser reads a cut tag.

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 7.10 cut tag | In the classic and ISO headers, a tag of **exactly 32** non-space, non-colon characters followed by a space is read as a tag rsyslog cut: the program is the part before any `[` (a pid cut in the middle is dropped, a whole `[pid]` is kept), and `additional["syslog_tag_cut"] = "true"` says so, so a hunter knows the program name may be short. Any other line without `program:` is still a `ParseError` (`-- MARK --`, garbage) | Accept any tag with no colon; only fix the lab | Exactly 32 is the one shape rsyslog's cut makes, so nothing else slips in; other senders (any rsyslog with default forwarding) hit the same cut |

### Later sources (when the lab produces them)

- `AUDITD` (join records by `msg=audit(...:id)`; Google's guide sends it
  over syslog, so the listener would need a second port or a routing rule), `AWS_ROUTE_53`.

### Phase 8: enrichment and hardening (planned 2026-12-12)

Don typed `/cylon-start continue at the same cadence` (2026-12-12), read as: plan Phase 8, build every block, run
`/security-review block 8.N` after each one and fix every finding, then review the whole phase, fix, and push (the
push is pre-approved, as in Phases 6 and 7). Phase 8 is done when (roadmap): **enriched fields are searchable and
retention is verified.**

**The rule for every enrichment:** enrichment only *adds* fields and never changes or removes a parser's value. A
missing or broken database or CSV leaves the event as the parser made it, with one warning per pass, never a lost
event. Events stored before Phase 8 are not enriched later (`reprocess` re-reads a file, but the event ID is the
same, so the stored copy stays). Enrichment runs in Python, on each event, before the event is stored.

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 8.0 settle | Docs first (this table, `architecture.md`, `udm-subset.md`, `secops-differences.md`, `roadmap.md`); `maxminddb>=3.3,<4` in the main dependencies, `mmdb-writer` in dev (tiny test databases); the seven settings below; `@` allowed in `additional.fields["key"]` (P7X names such as `Outer@Attr` could not be searched); `memory.md` drift fixed | Add each setting in its own block | One settle block, as in Phases 4, 6 and 7: every later block then reads one agreed plan |
| 8.1a UDM fields | `ip_geo_artifact[]` gains `ip`, `location.city`, `location.state`, `network.asn` (text digits, as UDM) and `network.organization_name` (UDM's `Network` shape cut to the two fields enrichment fills; the top-level `network` is unchanged); each noun gains `asset` (`hostname`, `asset_id`, `category`, `attribute.labels[]` of `key`/`value`); search takes `<noun>.asset.attribute.labels["key"]` like `additional.fields["key"]` | A separate `geo` field; owner in `principal.user` | UDM names only, so a hunt written here reads the same in SecOps; the owner of a machine is not the user who acted (udm-yaral-expert). The labels `["key"]` form follows YARA-L's map syntax and is **not confirmed for UDM Search**: noted in `secops-differences.md` |
| 8.1b GeoIP lookup | `enrich/geoip.py`: opens `HK_GEOIP_DB` (city) and `HK_ASN_DB` (ASN), each optional, with `maxminddb`, each file read into memory once (at most 512 MB; not memory-mapped, because a mapped file overwritten in place kills the process with SIGBUS; opened without waiting, so a named pipe can't hang the start; changed in Block 8.1b); looks up every public address in `principal.ip`, `src.ip` and `target.ip` (IPv4-mapped `::ffff:` read as IPv4); English names only; skips an explicit list of private and special ranges (RFC 1918, loopback, link-local, CGNAT 100.64/10, ULA fc00::/7, multicast, unspecified, broadcast) | An online service; Python's `is_global` | No network calls or rate limits; `is_global` also skips the documentation ranges (203.0.113.0/24) that our samples and tests use (secops-engineer) |
| 8.1c wiring and credit | `enrich(event, context) -> UdmEvent` called in `runner._parse_all` after each parse (so ingest, the listener's spool and `reprocess` share it); the databases are reopened when their file changes; the search page shows the credit line the database's licence asks for (DB-IP Lite: CC BY 4.0, "IP Geolocation by DB-IP"), chosen from the file's own `database_type` | Enrich at search time | Stored once, searched many times; search stays a pure read |
| 8.2a asset CSV | `enrich/assets.py` reads `HK_ASSETS_CSV`: columns `ip`, `hostname`, `owner`, `role`, `criticality` (`ip` or `hostname` required per row; a bad row is skipped with a warning naming the line); reread when the file changes; at most 10,000 rows and 1 MB | YAML; a DuckDB table | A spreadsheet-editable file that Don can keep by hand; `csv` is in the standard library |
| 8.2b asset enrichment | A noun (all four, the observer included: the list describes our own machines) whose hostname (case-insensitive, tried first) or IP is in the CSV gets `asset.hostname`, `asset.category` = role, `asset.attribute.labels` `owner` and `criticality` | Fill `principal.hostname` from the CSV | Never overwrite what the log said; the CSV fills only the `asset` group |
| 8.3 retention | `storage/retention.py` and `hunter-killer prune`: deletes events and parse errors whose **ingest time** is older than `HK_RETENTION_DAYS` (30), and ingest runs (by `started_at`) plus archived and rejected raw files older than `HK_RAW_RETENTION_DAYS` (90, never less than the event days; a run lives as long as its file because `reprocess` reads both, decision 11); `serve` runs it once at start and then every 24 hours, under the writer lock | By event time | A forged or wrong event time (1970, 2099) can't make an event vanish early or stay forever; ingest time is ours (secops-engineer) |
| 8.4 backups | `storage/backup.py` and `hunter-killer backup`: `EXPORT DATABASE` (Parquet) to `HK_BACKUP_DIR/.tmp-hk-<UTC time>`, renamed to `hk-<UTC time>` when whole, newest `HK_BACKUP_KEEP` (7) kept; `serve` runs it after each retention pass when one is due (the newest a day old or more, P8-fix); restore through `restore()`, SQL limited to the backup folder (P8-fix). The connection allows only the backup folder (`allowed_directories`, set **before** external access is switched off, which DuckDB requires) | Copy the `.duckdb` file | Copying an open file can capture a half-written state; EXPORT reads one consistent snapshot. Search SQL is still built from fixed text only, so the one allowed folder is not a way in |
| 8.5 closing check | `tests/test_phase8_closing.py`: a known public test IP gets its country, city and ASN and is found with `principal.ip_geo_artifact.location.country_or_region`; a private IP stays bare; an asset row is found with `labels["criticality"]`; a fake clock shows retention deleting exactly the old rows; a backup restores with `IMPORT DATABASE` | - | The roadmap's "done when" line, as a test |

**New settings (8.0):** `HK_GEOIP_DB` and `HK_ASN_DB` (optional `.mmdb` paths, off when unset), `HK_ASSETS_CSV`
(optional), `HK_RETENTION_DAYS` (30, 1 to 3,650), `HK_RAW_RETENTION_DAYS` (90, 1 to 3,650, at least the event days),
`HK_BACKUP_DIR` (`data/backups`, not inside or equal to the inbox, archive or rejected folders), `HK_BACKUP_KEEP` (7,
1 to 365). No GeoIP key is needed: DB-IP Lite needs no account, and the SIEM itself never downloads anything
(`scripts/get_geoip.py`, Block 8.6, run by hand, fetches the files).

**Which GeoIP database (Your call, decision 10):** the code reads any `.mmdb` file. Recommended: **DB-IP Lite**
(CC BY 4.0, no account, monthly, needs the credit line); the other choice is MaxMind GeoLite2 (account and licence
key; its licence asks for old copies to be deleted within 30 days). **Don chose DB-IP Lite, 2026-12-12** (Block 8.6).

**Phase 8 status (2026-12-12):** Blocks 8.0 to 8.5 built, each with its block review; then the whole-phase review
and P8-fix below; pushed 2026-12-12.

#### Security fixes from the Phase 8 review (Block P8-fix, 2026-12-12)

Report: Claude Doc "Phase 8 security review (OWASP Top 10)". No crash in 2,335,094 fuzz runs; three design findings,
each proven in a lab and fixed:

| Finding | Fix |
| --- | --- |
| F1 (Medium, A06/A10): every `serve` start wrote a backup, so 7 restarts pushed out a week of daily backups | `backup.due()`: `serve` backs up only when the newest backup is a day old or more; `hunter-killer backup` always writes one |
| F2 (Medium, A01/A02): a backup set an existing folder to `700` (`HK_BACKUP_DIR=/tmp` locked everyone else out) | Only a folder `backup` creates is made `700`; an existing one is never changed, and a warning says when others can read it |
| F3 (Low, A08): restoring with plain DuckDB ran any SQL planted in a backup's `schema.sql` | `backup.restore(folder, new_db)`: a new file only, SQL limited to the backup folder, no half file left on failure |

#### Phase 8 addition: getting the GeoIP database (Block 8.6, Don 2026-12-12)

Don asked to "build the geoip database" and chose "A helper script you run" on the delivery card. The SIEM itself
still makes no network calls: a separate script, run by hand on the lab machine (about once a month), fetches the
free DB-IP Lite files that `HK_GEOIP_DB` and `HK_ASN_DB` point at. This settles decision 10 as DB-IP Lite.

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 8.6 GeoIP helper | `scripts/get_geoip.py` (run `python scripts/get_geoip.py`; options `--dest`, default `data/geoip`, and `--month YYYY-MM`): downloads `https://download.db-ip.com/free/dbip-city-lite-YYYY-MM.mmdb.gz` and `dbip-asn-lite-YYYY-MM.mmdb.gz` for this UTC month, and the month before when this month's file is not out yet (HTTP 404; not with `--month`). HTTPS only, redirects only to HTTPS, TLS checked, 60-second timeout, at most 256 MB downloaded and 512 MB unzipped (`MAX_DB_BYTES`). Each file is checked with the SIEM's own `open_database` and must say it is DB-IP's (`database_type` starting `DBIP-City` or `DBIP-ASN`). It is written to a temporary file in the same folder and renamed over `dbip-city-lite.mmdb` / `dbip-asn-lite.mmdb`, so `serve` never reads half a file, picks up the new month by itself (the file changed), and last month's copy is gone (the licence's old-copy rule). Prints the two `HK_...` lines and the credit reminder. Exit 0 both done, 1 a file failed (its old copy left as it was), 2 bad usage | A `hunter-killer geoip` command; README steps only | Keeps the SIEM offline (Don's card); fixed file names mean the settings never change month to month |
| 8.6 tests | `tests/test_get_geoip.py` loads the script by its path and fakes the network (an `opener` argument), with the hand-written test databases from `tests/geoip_test_db.py`: right URLs, the month-before fallback, a 404 with `--month`, http refused, too big (zipped and unzipped), not gzip, not an `.mmdb`, the wrong `database_type`, a failed file leaving the old one, the printed lines | Hit the real site | The cloud machine can't reach db-ip.com, and tests must not depend on the internet |

**Block 8.6 status (2026-12-12):** built with its block review (56 tests, 30 of 30 mutation breaks caught); committed
and pushed 2026-12-12 (Don's OK on a card, 595da27).

## Phase 10: parsers for every lab source (Don, 2026-12-13)

Don: "create the parsers for all the log sources that I have available there. There should be several." Then **"Yes,
both"** on the shipping card: auditd (ATK01, LNX01, KALI01) and Wazuh's alerts (SIEM01) are forwarded to Cylon too,
under the AWS exception in `CLAUDE.md` (log shipping from the lab machines). Read as the Phase 6 to 8 cadence: build
every block with its review and fixes, then the whole-phase review and fixes; **the push waits for Don's OK**.

**What the lab sends (inventory of CYLON01-SIEM's archives, 2026-12-13; real samples in project files
`siem_build/phase10/`):** 9,466 Windows events in 189 (channel, provider, ID) kinds, 87% stored as `GENERIC_EVENT`
(PowerShell 5,344, Security 1,607, Sysmon 1,420, Task Scheduler 460, System 437, Application 103, Defender 61,
Directory Service 26, DNS Server 6, RDP sessions 2); 13,674 Linux syslog lines from 55 programs, almost all
`GENERIC_EVENT` (Sysmon for Linux on ATK01, LNX01 and KALI01 is 7,421 of them). Not reaching Cylon before this phase:
auditd and Wazuh alerts.

### The main decision: keep two log types, route inside them

Windows events stay `WINEVTLOG` and syslog stays `NIX_SYSTEM`; each parser hands an event to a sub-parser by its
**channel and provider** (Windows) or its **program** (Linux). `metadata.product_name` says which product wrote it
(`Microsoft-Windows-Sysmon`, `PowerShell`, `Sysmon for Linux`, `auditd`, `Wazuh`), so a hunt narrows by that.
auditd and Wazuh also get their own log types, `AUDITD` and `WAZUH` (both real SecOps labels), for files dropped in
`inbox/AUDITD/` and `inbox/WAZUH/` (an `audit.log`, an `alerts.json`): the same sub-parser reads them.

- **Alternatives:** SecOps' separate labels for everything (`WINDOWS_SYSMON`, `LINUX_SYSMON`, `POWERSHELL`,
  `WINDOWS_DEFENDER_AV`): every label needs its own inbox folder or listener port, and the forwarder and the relay
  would have to split one stream into several. A second syslog port for auditd and Wazuh: one more listener and one
  more open port on the relay.
- **Why:** one Windows collector and one syslog relay is how the lab ships today; SecOps' own `WINEVTLOG` parser also
  maps Sysmon, PowerShell and Defender events that arrive through the one Windows collector, and its guide sends
  auditd over syslog. Nothing changes on the forwarders, and every stored archive can be read again (`reprocess`)
  with the new parsers.

### New UDM fields and event types (Block 10.1)

Every name is real UDM; the model still refuses any other (`extra="forbid"`). Search finds the new fields with no
grammar change (`search/fields.py` walks the model). Stored events keep their JSON; old events simply lack the new
fields until their file is read again. No table changes.

- **Fields:** `<noun>.file` (`full_path`, `md5`, `sha1`, `sha256`), `<noun>.registry` (`registry_key`,
  `registry_value_name`, `registry_value_data`), `<noun>.administrative_domain`, `<noun>.user.windows_sid`,
  `<noun>.process.parent_process` (pid, command_line, file, product_specific_process_id: one level only, a class of
  its own so the model can't nest forever), `<noun>.process.product_specific_process_id` (Sysmon's `ProcessGuid` as
  `SYSMON:{guid}`, SecOps' form), `process.file` gets `md5` and `sha1`, `network.dns.answers[].data`,
  `network.dns.response_code` (a whole number), `security_result.rule_name`, `rule_id`, `category_details` (a list),
  `threat_name`, `description`.
- **Event types:** `PROCESS_TERMINATION`, `PROCESS_MODULE_LOAD`, `PROCESS_INJECTION`, `PROCESS_OPEN`,
  `PROCESS_UNCATEGORIZED`, `FILE_CREATION`, `FILE_MODIFICATION`, `FILE_DELETION`, `REGISTRY_CREATION`,
  `REGISTRY_MODIFICATION`, `REGISTRY_DELETION`, `SCHEDULED_TASK_CREATION`, `SCHEDULED_TASK_MODIFICATION`,
  `SCHEDULED_TASK_DELETION`, `SCHEDULED_TASK_ENABLE`, `SCHEDULED_TASK_DISABLE`, `SCHEDULED_TASK_UNCATEGORIZED`,
  `SERVICE_START`, `SERVICE_STOP`, `SERVICE_MODIFICATION`, `SERVICE_UNSPECIFIED`, `SCAN_FILE`, `SCAN_HOST`,
  `SETTING_MODIFICATION`, `STATUS_STARTUP`, `STATUS_SHUTDOWN`, `STATUS_HEARTBEAT`, `USER_UNCATEGORIZED`,
  `USER_CHANGE_PASSWORD`, `USER_CHANGE_PERMISSIONS`, `GROUP_CREATION`, `GROUP_DELETION`. **Log types:** `WAZUH`.

### Blocks

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 10.0 settle (docs) | This plan; `udm-subset.md` the new fields and types (event types checked against SecOps' EventType reference, 2026-12-13); `architecture.md` the parser routing; the roadmap row. Each block then writes its own `log-sources.md` section (mapping table) before its tests. Samples written from the real lines in `siem_build/phase10/` (names and addresses kept: they are the lab's own, private repo; Kerberos ticket values were redacted at the source) | Documentation-range names in every sample | Real lines prove the parser reads what the lab really sends; the lab's private addresses aren't secrets |
| 10.1 UDM model | The fields and types above, with their tests (`test_udm_*`, the field count in `udm-subset.md`), search finds `target.registry.registry_key` and `network.dns.answers.data` | A free-form `extensions` blob | Real UDM names carry over to SecOps hunts |
| 10.1b listener backpressure (found while shipping, 2026-12-13) | Over the rate cap, a TCP connection **waits** for the bucket (it stops reading the socket, so TCP's own flow control slows the sender, whose rsyslog queue keeps the messages); UDP still drops and counts. `TokenBucket.delay()` says how long until the next token | Raise `HK_SYSLOG_RATE`; a bigger burst | The cap was dropping TCP messages that rsyslog had counted as delivered (2,033 at a lab boot, 382 of Wazuh's backfill): silent loss, the worst failure for a hunting tool. Waiting keeps the cap's protection (memory stays bounded: unread data stays in the kernel) without losing anything |
| 10.2 Sysmon (Windows) | `parsers/sysmon.py`: one table of Sysmon event IDs read from a flat field dict, used for Windows and Linux. 1 `PROCESS_LAUNCH` (parent in `principal.process` with `parent_process` left for the grandparent only if given, new program in `target.process`, `Hashes` → `target.process.file` md5/sha1/sha256, IMPHASH to `additional`), 2 `FILE_MODIFICATION`, 3 `NETWORK_CONNECTION` (`principal.ip`/`port` = source, `target.ip`/`port`/`hostname` = destination, `network.ip_protocol`), 4 `STATUS_UPDATE`, 5 `PROCESS_TERMINATION`, 6 `PROCESS_MODULE_LOAD` (driver), 7 `PROCESS_MODULE_LOAD`, 8 `PROCESS_INJECTION`, 10 `PROCESS_OPEN`, 11 and 15 `FILE_CREATION`, 12 `REGISTRY_CREATION` or `REGISTRY_DELETION` by its `EventType`, 13 and 14 `REGISTRY_MODIFICATION` (key = path before the last `\`, value name = after it, data = `Details`), 16 `SETTING_MODIFICATION`, 17 and 18 (pipes) and 24, 25 `PROCESS_UNCATEGORIZED`, 22 `NETWORK_DNS` (`QueryName`, `QueryStatus` as `response_code`, `QueryResults` split on `;` into answers), 23 and 26 `FILE_DELETION`; any other ID `GENERIC_EVENT`. `User` `DOMAIN\name` → `principal.user.userid` = name and `principal.administrative_domain` = DOMAIN. `RuleName` (ATT&CK tags on DC01) → `security_result.rule_name`. `ProcessGuid` → `product_specific_process_id`. The readers of the flat Windows field dict move to `parsers/winfields.py`, so `winevtlog.py` and its sub-parsers share them with no import circle. **Built 2026-12-13** (19-event real-line sample, 3,739 tests) | Separate Windows and Linux mappers | The two Sysmons write the same field names; one table, one set of tests |
| 10.3 Sysmon for Linux | `NIX_SYSTEM`, program `sysmon`: the message is one `<Event>` XML element, read with the same `defusedxml` reader as Windows event XML (`ingest/eventxml.py`, its depth and size limits), then handed to 10.2. The syslog header's host stays `principal.hostname` when the XML has no `Computer`. Only a message starting with `<Event` is read as XML (plain-text `sysmon` lines stay generic); from the flat object on it is read by `parse_winevtlog`'s own `windows_fields`, so it reads the same as a Windows event; header time and pid kept in `additional`; Linux's `Security@UserId` read as `UserID`; an all-zero `ProcessGuid` is no value. **Built 2026-12-13** (6 real lines + 4 edge lines) | A regex over the XML | One hardened XML reader for the whole SIEM |
| 10.4 PowerShell | Channels `Microsoft-Windows-PowerShell/Operational` (4103, 4104, 4105, 4106, 4100) and `Windows PowerShell` (400, 403, 600, 800). `HostApplication` (from `ContextInfo` or the classic events' `key=value` text) → `principal.process.command_line`, `User`/`UserId` → `principal.user.userid`, 4104 `Path` → `target.file.full_path` and `ScriptBlockText` kept whole in `additional`. 4103/4104/4105/4106/800 `PROCESS_UNCATEGORIZED`, 4100 the same with severity `ERROR`, 400 `STATUS_STARTUP`, 403 `STATUS_SHUTDOWN`, 600 `STATUS_UPDATE`. **Cylon's own forwarder** (`C:\ProgramData\Cylon\forward.ps1`, about 4,700 of these events) is **labeled, not dropped**: `additional["cylon_forwarder"] = "true"`, so a hunt adds `NOT additional.fields["cylon_forwarder"] = "true"`. Built 2026-12-13 with two reading rules found on the real lines: the classic `key=value` text is read only from its template place in the unnamed `Data` list (800's first item is the command itself, which anyone can fill with a fake `HostApplication=` line), and the first line of a name wins; the event's `UserID` (the session's SID) also goes to `principal.user.windows_sid`, as 10.8 does for every other event | Drop the forwarder's events; leave them unlabeled | Dropping means an attacker who names a script `forward.ps1` hides; a label hides nothing and still lets a hunt skip the noise |
| 10.5 Security, more IDs | 4672 `USER_UNCATEGORIZED` (special privileges, the list in `additional`); 4768, 4769, 4771, 4776 `USER_LOGIN` with `ALLOW` when `Status` is `0x0` else `BLOCK` (Kerberos TGT and service tickets, NTLM), `target.user`, `principal.ip`, `ServiceName` → `target.application`, ticket encryption type kept (RC4 `0x17` is the Kerberoasting tell); 4798, 4799 `USER_RESOURCE_ACCESS` (who listed a user's or group's members, the caller process in `principal.process`); 4662 and 5379 `USER_RESOURCE_ACCESS`; 4689 `PROCESS_TERMINATION`; 4697 `SERVICE_CREATION`; 4698, 4699, 4700, 4701, 4702 the `SCHEDULED_TASK_*` types; 4719 `SETTING_MODIFICATION`; 4722 to 4725, 4738, 4740, 4767 `USER_CHANGE_PERMISSIONS` or `USER_CHANGE_PASSWORD` (4723, 4724); 4729, 4733, 4757 `GROUP_MODIFICATION` (removed); 5140, 5145 `USER_RESOURCE_ACCESS` (share in `target.resource.name`); 5156, 5157 `NETWORK_CONNECTION` (`ALLOW`, `BLOCK`); 4608 `STATUS_STARTUP`, 4826, 4902, 5024, 5033, 6417 `STATUS_UPDATE`; 5058, 5059, 5061 `USER_RESOURCE_ACCESS`; 4696 `PROCESS_UNCATEGORIZED`. Every Security event: `SubjectUserSid`/`TargetUserSid` → `windows_sid`, `SubjectDomainName`/`TargetDomainName` → `administrative_domain`. **Built 2026-12-13** (`parsers/security.py`): a SID and a domain go with the user name beside them, and only where that name has a UDM field (4624's machine-account subject stays in `additional`, SID too); 4740's `TargetDomainName` is the caller's computer, kept in `additional`; Kerberos and NTLM logins get `extensions.auth.mechanism` `NETWORK`, `Status` stays in `additional`. Found and fixed on the way: an event's own `ProviderName` data was dropped (it was taken for NXLog's provider name) | Only the IDs seen in the lab | The unseen ones (4625, 4720, 4740, 4698, 5145 ...) are what an attack in the lab will write; their layouts are Microsoft's published ones |
| 10.6 tasks, services, boot | Task Scheduler Operational: 106 `SCHEDULED_TASK_CREATION`, 140 `..._MODIFICATION`, 141 `..._DELETION`, 142 `..._DISABLE`, 129 `PROCESS_LAUNCH` (`Path`, `ProcessID` in `target.process`), others `SCHEDULED_TASK_UNCATEGORIZED`; `TaskName` → `target.resource.name`, `UserContext`/`UserName` → `principal.user.userid`, `ResultCode` other than 0 → `FAIL`. Service Control Manager: 7036 `SERVICE_START`/`SERVICE_STOP` by its state word (other words `SERVICE_UNSPECIFIED`), 7040 `SERVICE_MODIFICATION`, 7034 and 7026 `SERVICE_UNSPECIFIED`, service name in `target.application`. EventLog 6005 and Kernel-General 12 `STATUS_STARTUP`, 6006, 6008, 1074 (User32) and Kernel-General 13 `STATUS_SHUTDOWN`. **Built 2026-12-13** (`parsers/system_events.py`): the System rows are keyed by provider and ID (Kernel-General 12 is a boot, UserModePowerService 12 is not); the task user is split at the last `\` as for Sysmon (domain → `principal.administrative_domain`); `ResultCode` must be 1 to 10 digits, at most 2**32 - 1, and stays in `additional`; the header `UserID` is the Task Scheduler service, not the task user, so it is not mapped; `param1` loses its spaces and line ends (7026's real `\ndam`), a blank one stays in `additional`; 1074's who and why stay in `additional`. `user()` and `decimal_pid()` moved to `winfields.py` for every sub-parser | Leave them generic | Scheduled tasks and services are the two most common persistence tricks |
| 10.7 Defender | `Microsoft-Windows-Windows Defender/Operational`: 1116, 1117 `SCAN_FILE` with `security_result.threat_name`, `severity`, `category_details`, `action` (1117: `QUARANTINE` or `BLOCK` from `Action Name`), the file in `target.file.full_path`, `Process Name` in `principal.process`; 1000, 1001, 1002 `SCAN_HOST`; 1150, 1151, 1152 `STATUS_HEARTBEAT`; 2000, 2002, 2010 `STATUS_UPDATE`; 5001, 5004, 5007, 5010, 5012 `SETTING_MODIFICATION` (`Old Value`, `New Value` kept; turning protection off is the tell); 5017 `STATUS_UPDATE`. Field names with spaces stay as they are in `additional`. **Built 2026-12-13** (`parsers/defender.py`): no 1116/1117 in the lab yet, so the detection sample is hand-written from Microsoft's field list; severity words Low, Moderate, High, Severe → `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`; `Action Name` Quarantine → `QUARANTINE`, Remove, Clean, Block → `BLOCK`, Allow → `ALLOW`, others none; the file is the first `file:_` resource in `Path` (it can list `containerfile:_`, `webfile:_`, `amsi:_` too); `Process Name` `Unknown` is no value; `Detection User` → `principal.user` (split at the last `\`); 1000-1002 `User`, `SID`, `Domain` → `principal.user` (SID and domain only with a name). The finding's words stay in `additional` beside their IDs | | Defender's detections are the lab's only AV signal |
| 10.8 RDP sessions and the rest | TerminalServices-LocalSessionManager 21, 25 `USER_LOGIN`, 23, 24 `USER_LOGOUT`, 22, 32, 39, 40, 41 `USER_UNCATEGORIZED` (UserData `User`, `SessionID`, `Address` → `principal.ip`); RemoteConnectionManager 1149 `USER_LOGIN`; DNS-Client 1014 `NETWORK_DNS` (`QueryName`, no answer). Every other event stays `GENERIC_EVENT`, now with `principal.user.windows_sid` from the event's `UserID`. **Built 2026-12-13** (`parsers/rdp.py`; 1014 in `parsers/system_events.py`): the mapped RDP IDs have the 4624 login shape (`target.hostname`, `target.user` split at the last `\`, `principal.ip`); 21, 25 and 1149 also get `ALLOW` and mechanism `REMOTE_INTERACTIVE`; `Address` becomes `principal.ip` only when it is an IP (`LOCAL` stays in `additional`, `::ffff:` mapped, zone kept); 1149 `Param1`/`Param2`/`Param3`; other RDP IDs stay generic; 1014 keeps `QueryName` as written (final dot). The header SID goes on every generic event, sub-parsers' too, never replacing one already found, and stays in `additional` | Map DNS Server and Directory Service events too | Those are status messages with no hunting value; the generic event keeps every field |
| 10.9 Linux programs | `NIX_SYSTEM` rules by program: `CRON` `(user) CMD (command)` → `PROCESS_LAUNCH`; `systemd-logind` new and removed session → `USER_LOGIN`/`USER_LOGOUT`; `systemd` `Started`/`Stopped` `<unit>` → `SERVICE_START`/`SERVICE_STOP`; `su`, `useradd`, `userdel`, `groupadd`, `groupdel`, `usermod`, `passwd`, `chpasswd` (Debian's standard lines) → `USER_LOGIN`, `USER_CREATION`, `USER_DELETION`, `GROUP_CREATION`, `GROUP_DELETION`, `GROUP_MODIFICATION`, `USER_CHANGE_PASSWORD`; kernel `[UFW BLOCK]`/`[UFW ALLOW]` and iptables `LOG` lines (`SRC=` `DST=` `PROTO=` `SPT=` `DPT=`) → `NETWORK_CONNECTION` with `BLOCK`/`ALLOW`; `velociraptor` `[LEVEL] time text`, `amazon-ssm-agent` `date time LEVEL [component] text`, `dockerd`/`containerd` logfmt (`time= level= msg=`), `opensearch-dashboards` JSON → their level, component and message in `additional` (still `GENERIC_EVENT`, except SSM `Session ... started` lines → `USER_LOGIN` with `REMOTE` mechanism). **Built 2026-12-13** (`parsers/linux_programs.py`, asked by `nix_system._rules_for`): every pattern is a `fullmatch`; logind sessions put the user in `target` with `ALLOW` and `additional["session_id"]`; `su` is `USER_LOGIN` with mechanism `LOCAL` (`FAILED SU` → `BLOCK`); the shadow-utils lines keep group names, GIDs and files in `additional`; password changes are read from `pam_unix(...:chauthtok)` for any program (covers `passwd` and `chpasswd`); a firewall line's host goes to `observer` (it only saw the packet), the words before `IN=` are the prefix (only the three UFW prefixes set an action), the first value of a key wins, ports over 65535 are dropped, other protocols stay in `additional["protocol"]`; logfmt is read in one pass with no regex. **SSM session lines stay generic** (Don's card, 2026-12-13): no real one in the lab archive. Two fixes found on the lab's real lines: rules read the message without the leading space that rsyslog's RFC 5424 output keeps (lab `sshd` logins had been stored generic), and `sudo` with no terminal (no `TTY=`, list starts at `PWD=`) is now `sudo_command` | Leave them generic | Login, account, service and firewall lines are hunted on every Linux host |
| 10.10 auditd | `parsers/auditd.py`: one audit record per line (`type=X msg=audit(seconds.millis:serial): key=value ...`, with or without `node=`, the enriched part after the `\x1d` separator giving names such as `AUID="don"`); the record's own time (not the syslog header's); hex-encoded values decoded (`proctitle`, `cmd`, `a0`...); a user-space record's `msg='...'` read as its own key=values. `SYSCALL` for `execve`/`execveat` and `EXECVE` → `PROCESS_LAUNCH` (`a0..aN` joined into `target.process.command_line`, `exe`, `pid`, `ppid`, `auid` → `principal.user.userid`, `success` → `ALLOW`/`BLOCK`); `USER_CMD` → `PROCESS_LAUNCH` (sudo); `USER_AUTH`, `USER_LOGIN` → `USER_LOGIN` (`res`); `ADD_USER`, `DEL_USER`, `ADD_GROUP`, `DEL_GROUP`, `USER_CHAUTHTOK` → their user types; `SERVICE_START`/`STOP` → service types; `CONFIG_CHANGE` → `SETTING_MODIFICATION`; `DAEMON_START`/`END` → `STATUS_STARTUP`/`SHUTDOWN`; `PROCTITLE` → `PROCESS_UNCATEGORIZED` with the decoded command line; anything else `GENERIC_EVENT`. Records are **not joined**: `additional["audit_event_id"]` (`seconds.millis:serial`) is the pivot that finds an event's other records. Reached from `NIX_SYSTEM` (programs `audispd`, the tag the lab's audit syslog plugin really writes, plus `audisp-syslog`, `auditd`, `audit`) and from `inbox/AUDITD/`. **Built 2026-12-13** (`parsers/auditd.py`; `nix_system` hands it a message that starts with a record head; `AUDITD` is a line log type in the runner): the key=value reader is one pass of plain Python (no regex on the body); hex is decoded only for the fields auditd encodes, unquoted and in capital hex pairs; `principal.user.userid` is the login user (`AUID`, name first), else `UID`; a `SYSCALL` launch puts `pid`/`exe` in `target.process` and `ppid` in `principal.process`; the two login types put the program in `target.process`, `addr` in `principal.ip` (a link-local zone in `additional`, as for sshd) and have no `principal.user`; `node=` names the host, the syslog header's host only fills a gap; the record's own time wins (header time in `additional["syslog_time"]`); every value not mapped stays in `additional`; a time past year 9999 is a parse error. The old tests that used `AUDITD` as "a log type with no reader" now use `AWS_ROUTE_53` | Join a `SYSCALL` with its `EXECVE`, `CWD` and `PATH` records into one event | A parser sees one record at a time, and records of one event can arrive in different files; a join would need state across files. SecOps' auditd parser also maps records one by one |
| 10.11 Wazuh alerts | `parsers/wazuh.py`: one alert (Wazuh's `alerts.json` line) → `timestamp` → event time, `agent.name`/`agent.ip` → `principal` (the watched host; `manager.name` → `observer.hostname`), `rule.description` → `security_result.summary`, `rule.id` → `rule_id`, `rule.level` → `severity` (0-3 `INFORMATIONAL`, 4-6 `LOW`, 7-11 `MEDIUM`, 12-14 `HIGH`, 15 `CRITICAL`), `rule.groups` → `category_details`, `rule.mitre.id` kept, `data.srcip`/`srcport`/`srcuser`/`dstuser` → `principal.ip`/`port`, `target.user`, `full_log` → `metadata.description`. Type: groups `authentication_success` → `USER_LOGIN` `ALLOW`, `authentication_failed`/`invalid_login` → `USER_LOGIN` `BLOCK`, `syscheck` added/modified/deleted → `FILE_CREATION`/`MODIFICATION`/`DELETION` (`syscheck.path`, hashes after), else `GENERIC_EVENT`. Nested JSON kept by dotted path in `additional` (the depth and size limits of event XML). Reached from `NIX_SYSTEM` (the program Wazuh's syslog output or the imfile tag uses) and from `inbox/WAZUH/`. **Built 2026-12-13** (`parsers/wazuh.py`; `nix_system` hands it a `wazuh-alerts` message that starts with `{`, the lab's imfile tag (Wazuh's own syslog output tag was not seen in the lab, so it is not read); `WAZUH` is a line log type in the runner): the JSON is read strictly (duplicate keys, `NaN`, lone surrogates are parse errors, and no reason quotes the alert); `rule.id` is also `metadata.product_event_type`; the watched host (`agent`) is the `principal`, except for a login or an alert with a source address, where it is the `target` (so `data.srcip` alone is `principal.ip`); `dstuser` → `target.user`, `srcuser` → `principal.user`, or `target.user` for a login with no `dstuser` (sshd's decoder); a missing or zone-less `timestamp` is a parse error; flattening is a loop, not recursion, and a first key wins over a later one with the same dotted name (P10-fix: the later one is kept as `NAME#2`) | Store the alert whole as one text field | Alerts become hunts by host, user, address and rule |
| 10.12 closing check | `tests/test_phase10_closing.py`: one real sample of every mapped kind through the real `ingest` matches its `.udm.json`; hunts find Sysmon `PROCESS_LAUNCH` by `target.process.file.sha256`, a registry Run key, a DNS answer, a Kerberos RC4 ticket, a `SCHEDULED_TASK_CREATION`, a Defender `SCAN_FILE`, an auditd `EXECVE` by command line, a Wazuh SSH failure by `principal.ip`; forwarder events found and skipped by their label. **Built 2026-12-13**: the 12 Phase 10 samples go into an inbox, one real `ingest` runs with the clock frozen, and all 229 events come back from `search --json` field for field; ten hunts (the eight above, the forwarder label, and PowerShell without the forwarder) each match the events plain Python picks from the `.udm.json` files. The sample had no Run key, so one hand-written Sysmon 13 event (`...\CurrentVersion\Run\Updater`) was added to `sysmon.xml` | | The roadmap line as a test |
| P10-fix (Phase 10 review, F1 + F2, both Medium) | **F1:** the three syslog sub-parser routes (Sysmon for Linux, auditd, Wazuh) always keep the syslog header's host in `additional["syslog_host"]`; the payload's own host (`Computer`, `node=`, `agent`/`manager`) stays where 10.3, 10.10 and 10.11 put it. **F2:** a Wazuh value whose dotted name is already taken is kept as `NAME#2`, `#3`... instead of dropped (this replaces 10.11's "a first key wins"); a counter per name keeps it linear. **Built 2026-12-13**: on those routes every `syslog_*` name in `additional` belongs to the header, so a value the record itself gives under one (`syslog_host=...` in an audit record) is kept as `NAME#2`; two hand-written sample lines (a forged Wazuh alert from LNX01, a clashing alert) and a closing hunt for alerts the manager did not send (the closing check now has 231 events and eleven hunts) | Trust the payload's host; put the header host in `intermediary.hostname`; refuse a clashing alert | A low-privilege user can `logger -t wazuh-alerts` on any lab box: the sender is the only thing that tells a forged alert from a real one. A hunting tool must not hide a value, and refusing would lose the whole alert. `syslog_host` sits beside `syslog_time` and `syslog_pid` |

Then `/security-review phase 10`, its fixes, and Don's OK before the push. **After the push** (Don's OK covers it): the
VM is updated the usual way (`deploy/aws/`, previous code kept in `/opt/cylon/app.old`), `serve` stopped, every archived
`WINEVTLOG` and `NIX_SYSTEM` file read again with `reprocess` so stored events get their new types, `serve` started.

## Phase 11: Route 53 Resolver DNS query logs (Don, 2026-12-13)

Don asked which other log sources the lab could send, then picked **"1"**: Route 53 Resolver query logs, every DNS
lookup made inside ThreatHunt-Lab-VPC. This is the last label in `LogType` with no reader (`AWS_ROUTE_53`). Read as
the Phase 6 to 8 cadence: build every block with its review and fixes, then the whole-phase review and fixes; **the
push waits for Don's OK** (given 2026-12-13: pushed). Turning on query logging in AWS (Block 11.4) is the log shipping that `CLAUDE.md`'s AWS
exception covers, for this one source.

**The format (AWS "Values that appear in Resolver query logs", version 1.1, read 2026-12-13):** one JSON object per
query: `version`, `account_id`, `region`, `vpc_id`, `query_timestamp` (ISO 8601, UTC), `query_name` (ends with a
dot), `query_type` (`A`, `AAAA`, `TXT`...), `query_class` (`IN`), `rcode` (`NOERROR`, `NXDOMAIN`...), `answers` (a
list of `{Rdata, Type, Class}`), `srcaddr`, `srcport` (text), `transport` (`UDP`, `TCP`), `srcids` (`instance`,
`resolver_endpoint`, `resolver_network_interface`), and when DNS Firewall acted, `firewall_rule_group_id`,
`firewall_rule_action` (`BLOCK`, `ALERT`, `ALLOW`), `firewall_domain_list_id`. Delivered to S3 as gzipped files of
these lines, under `AWSLogs/<account>/vpcdnsquerylogs/<vpc-id>/YYYY/MM/DD/` (to be confirmed on the real bucket in
11.4). Google's AWS_ROUTE_53 mapping page could not be read (as for VPC Flow in 7.2b), so the mapping below is ours,
with real UDM names only.

### The main decision: one lookup, one `NETWORK_DNS` event

Each line is one lookup and becomes one `NETWORK_DNS` event: the asking machine is the `principal`, the question and
its answers go in `network.dns`, and a DNS Firewall verdict goes in `security_result`. Files are dropped in
`inbox/AWS_ROUTE_53/` by the feeder (as for CloudTrail and VPC Flow) and read with the strict JSON-lines splitter that
WINEVTLOG already uses (`split_json_lines`); gzip is undone by the inbox reader, as for every file.

- **Alternatives:** query logging to CloudWatch Logs and a subscription to the VM (more AWS parts, a cost per GB);
  the VPC's own Sysmon 22 events only (Windows hosts only, no Linux, no DNS Firewall verdict).
- **Why:** the S3 path is the one the feeder already walks for CloudTrail and VPC Flow, and Resolver logs see every
  lookup in the VPC, from every host, Kali included: the place a hunt for DNS tunnelling, beaconing to a fresh domain
  or a blocked domain begins.

### Mapping (Block 11.3, written into `log-sources.md` in 11.0)

| Field | UDM | Rule |
| --- | --- | --- |
| `query_timestamp` | `metadata.event_timestamp` | Missing, unreadable or without a zone is a parse error (an event with no time can't be found) |
| (fixed) | `metadata.event_type` `NETWORK_DNS`, `vendor_name` `AMAZON`, `product_name` `AWS Route 53 Resolver` | `GENERIC_EVENT` when `query_name` is missing, as VPC Flow does with no addresses |
| `query_name` | `network.dns.questions[0].name` | Kept as written, with its final dot, as Block 10.8 keeps DNS-Client's `QueryName`; a hunt uses `/evil\.com\.?$/` to match both |
| `query_type` | `network.dns.questions[0].type` | The number from the type table (A 1, NS 2, CNAME 5, SOA 6, PTR 12, MX 15, TXT 16, AAAA 28, SRV 33, NAPTR 35, DS 43, RRSIG 46, DNSKEY 48, SVCB 64, HTTPS 65, ANY 255, CAA 257); `TYPE<n>` gives `n`; any other word stays in `additional["query_type"]` |
| `rcode` | `network.dns.response_code` | NOERROR 0, FORMERR 1, SERVFAIL 2, NXDOMAIN 3, NOTIMP 4, REFUSED 5, YXDOMAIN 6, YXRRSET 7, NXRRSET 8, NOTAUTH 9, NOTZONE 10; another word stays in `additional["rcode"]` |
| `answers[]` | `network.dns.answers[]` `data`, `type` | `Rdata` → `data`, `Type` by the same table; an answer that isn't an object with text `Rdata` is a parse error; a `Class` other than `IN` is kept in `additional` |
| `srcaddr`, `srcport` | `principal.ip`, `principal.port` | The `::ffff:` rule (P7W-fix); the port is 1 to 5 plain digits, at most 65535, else a parse error |
| `srcids.instance` | `principal.resource` `{name, resource_type VIRTUAL_MACHINE}` | The CloudTrail parser's form for an instance ID |
| `transport` | `network.ip_protocol` | `UDP`, `TCP`; another word stays in `additional`; `network.application_protocol` is always `DNS` |
| `firewall_rule_action` | `security_result.action` | `BLOCK` → `BLOCK`, `ALLOW` and `ALERT` → `ALLOW`; the word itself stays in `additional` so a hunt can find `ALERT`; another word: no action, word kept |
| `firewall_rule_group_id` | `security_result.rule_id` | `firewall_domain_list_id` stays in `additional` |
| everything else | `additional`, by dotted path | `version`, `account_id`, `region`, `vpc_id`, `query_class`, `srcids.resolver_endpoint`, `additional_properties.is_delayed`...; the Wazuh flattener (loop, depth limit, `NAME#2` on a clash) moves to a shared module so both parsers use one hardened copy |

The JSON is read strictly (duplicate keys, `NaN`, lone surrogates are parse errors) and no reason quotes the value.

### Blocks

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 11.0 settle (docs) | This plan; `log-sources.md` gets an `AWS_ROUTE_53` section (the mapping table, `inbox/AWS_ROUTE_53/`, row 7 of the source list instead of "later"); `udm-subset.md` gets `Question.type` and `Answer.type` and the two tables (types, response codes); `architecture.md` the splitter row; the roadmap row | | Docs first, as every phase |
| 11.1 UDM model | `network.dns.questions[].type` and `network.dns.answers[].type`: whole numbers 0 to 65535, strict (UDM's are `uint32`; a DNS type is 16 bits), with their tests and the field count in `udm-subset.md`; search finds `network.dns.questions.type = 16`. These are the first **lists of numbers** in the field map, so search learns them: every number operator, any value matches (`list_filter` with `TRY_CAST(v AS BIGINT)`); detection already reads values in Python. **Built 2026-12-13** (4,462 tests; 7/7 mutants caught): a number list is read from the JSON only (a promoted column of numbers is refused as a map bug), and a blank type never matches | Text types (`"TXT"`) | UDM stores the number; the number is what SecOps hunts compare |
| 11.2 runner | `AWS_ROUTE_53` joins `INGESTIBLE`, read by `split_json_lines`; `reprocess` reads its archives. The tests that used it as "a log type with no reader" patch the runner's list instead (every label now has a reader). **Built 2026-12-13**: a `JSON_LINE_FILES` set beside `LINE_FILES`; the health page lists it; the "no branch in `_split`" test uses a made-up label | Its own splitter | The JSON-lines splitter is already strict, capped and fuzzed |
| 11.3 parser | `parsers/route53.py`, the mapping above; samples hand-written from AWS's field list and its published example line (documentation addresses) until 11.4 brings real ones, every `.udm.json` written by hand from the table. **Built 2026-12-13** (`tests/samples/AWS_ROUTE_53/queries.log.gz`: 6 events, 5 errors; 22/23 mutants caught, the last one equivalent): the Wazuh flattener moved to `parsers/flatten.py`; mapped values are taken out of the record before the rest is flattened, so a mapped value never also sits in `additional` and a clash can't swap which value was mapped; every other part of an answer (`TTL`, a non-text `Type`) is kept as `answers.N.<key>`; `TYPE<n>` takes 1 to 5 digits without leading zeros; a `null` field is no value | | One parser, one table, one test file |
| 11.4 shipping (AWS, needs aws-mcp back) | A Resolver query logging config for ThreatHunt-Lab-VPC into the existing VPC Flow bucket (its own prefix), associated with the VPC; `feeder.sh` syncs `vpcdnsquerylogs/` into `inbox/AWS_ROUTE_53/`; CYLON01-Role's read on that prefix checked; kit files in `deploy/aws/`. Real lines from a lab boot replace the hand-written sample where they cover the same kind. **Kit built 2026-12-13** (`feeder.sh` syncs `*/<day>/*` under the prefix, `setup.sh` makes the inbox folder, README has the two `route53resolver` commands and their undo); the AWS side waits for aws-mcp | CloudWatch Logs destination | No new bucket, no new role, cents a day |
| 11.5 closing check | `tests/test_phase11_closing.py`: the sample as a `.log.gz` through the real `ingest` matches its `.udm.json`; hunts find a TXT lookup (`network.dns.questions.type = 16`), an NXDOMAIN burst by `principal.ip`, a DNS Firewall `BLOCK`, and an instance's lookups by `principal.resource.name`. **Built 2026-12-13**: all 6 events come back from `search --json` field for field, the 5 bad lines are in `parse_errors`, and seven hunts (the four above, DNS Firewall `ALERT` by its kept word, a name with or without its final dot, and a CNAME answer by `network.dns.answers.type = 5`) each match what plain Python picks from the `.udm.json` | | The roadmap line as a test |
| P11-fix (Phase 11 review, F1 Medium + N1) | `additional.fields["key"]` takes any key of 1 to 128 characters except `"`, `\` and control characters, so `NAME#2` clash values (Route 53, Wazuh) and Defender's spaced names (`Threat Name`) can be hunted; label keys keep their rule; a test reads every `additional` key of every sample back through DuckDB; a Route 53 record with every field mapped (no `additional`). **Built 2026-12-13** (4,649 tests; 8/8 mutants caught): two Phase 10 closing hunts added (`additional.fields["Threat Name"]`, `additional.fields["data.a.b#2"]`); the lab line from F1 is now found | Rename stored keys (`NAME_2`, `Threat_Name`) | Renaming changes what the log said and clashes again (`Threat_Name` can be a real key); the name never reaches SQL, so the only unsafe characters are the ones that end the quoted path |

Then `/security-review phase 11`, its fixes, and Don's OK before the push. After the push, the VM is updated the usual
way and `serve` reads the new folder on its next pass (no reprocess: there are no old Route 53 files).

## Phase 12: firewall, network sensor and EDR sources (Don, 2026-12-13)

Don asked for firewall and EDR logs. A read-only AWS and host check (2026-12-13) found no firewall product and no
commercial EDR: AWS Network Firewall, GuardDuty and Security Hub are refused by the account's service control
policy; there is no WAF, DNS Firewall or firewall appliance. Don then said: **"deploy and fix everything that can be
gotten free to create the most detailed network architecture"**. Read as: every free (open-source or built-in)
source of network and endpoint detail in the lab, shipped and parsed; the Phase 6 to 8 cadence (every block with its
review and fixes, then the whole-phase review and fixes); **the push waits for Don's OK**; lab-side changes are the
log shipping that `CLAUDE.md`'s AWS exception covers, done from the Mac session. Paid services stay off.

**Already in Cylon:** VPC Flow (ACCEPT/REJECT for every flow, the security groups' record), Route 53 Resolver,
Sysmon (Windows and Linux), Wazuh alerts (its file integrity alerts included, when one fires), auditd, Defender
Antivirus, Security 5156/5157 (mapped in 7.5c, never sent: the audit subcategory is off), and kernel `[UFW ...]`
lines (mapped in 10.9, never sent: ufw logs nothing).

### Sources and labels

| Source (free) | Where it runs | Label (SecOps' own) | How it reaches Cylon |
| --- | --- | --- | --- |
| Windows Filtering Platform audits 5152 (packet dropped), 5156/5157 (connection allowed/blocked), 5154/5155/5158/5159 (listen/bind) | DC01, WS01 (`auditpol`) | `WINEVTLOG` (Security) | `forward.ps1`, as today |
| Windows Defender Firewall channel (`Microsoft-Windows-Windows Firewall With Advanced Security/Firewall`): rule added, changed, deleted; profile and setting changes | DC01, WS01 | `WINEVTLOG` | `forward.ps1` reads one more channel |
| `pfirewall.log` (dropped and allowed packets, W3C text with a `#Fields:` header) | DC01, WS01 | `WINDOWS_FIREWALL` | new lines sent by `forward.ps1` to a staging folder, as event XML is |
| ufw logging (`[UFW BLOCK]`, `[UFW ALLOW]` with `logging medium`) | Ubuntu hosts | `NIX_SYSTEM` (kernel) | rsyslog, as today |
| Zeek (`conn`, `dns`, `http`, `ssl`, `ssh`, `files`, `notice`, `weird`... as JSON) on each Linux host's own interface | Linux hosts | `BRO_JSON` | rsyslog `imfile`, as Wazuh's `alerts.json` |
| Suricata with ET Open rules (`eve.json`: `alert`, `flow`, `dns`, `http`, `tls`, `anomaly`) | LNX01, ATK01 | `SURICATA_EVE` | rsyslog `imfile` tag `suricata-eve`, over syslog (`NIX_SYSTEM`, routed by program), or `inbox/SURICATA_EVE/` |
| Velociraptor client monitoring and hunt results (JSON rows per artifact) | SIEM01 (server) | `VELOCIRAPTOR` (ours: SecOps has no default parser) | server writes JSON lines; rsyslog `imfile` |
| VPC Flow Logs version 5 fields (`tcp-flags`, `flow-direction`, `pkt-srcaddr`, `pkt-dstaddr`, `instance-id`, `subnet-id`, `traffic-path`, `pkt-src-aws-service`...) | AWS | `AWS_VPC_FLOW` | the same bucket; the header names the columns (7.2a) |

- **Alternatives:** VPC Traffic Mirroring to one sensor (sees every host, but costs per mirrored ENI each hour: not
  free); Zeek or Suricata on Windows (not mature); GuardDuty and Network Firewall (refused by policy and paid).
- **Why:** each sensor sees its own host's traffic, which in this lab covers the attacker, the targets and the
  servers; Zeek gives the network metadata a hunter pivots on (every connection, DNS answer, TLS name, HTTP request,
  SSH session), Suricata gives signature alerts, and the firewalls give allow/block decisions.

### Mapping rules (written into `log-sources.md` in 12.0, block by block)

Real UDM names only, following Google's `BRO_JSON`, `SURICATA_EVE` and `WINDOWS_FIREWALL` parser pages where they
can be read; any field not mapped goes to `additional` by dotted path (the shared `parsers/flatten.py`). Zeek `conn`
and Suricata `flow` → `NETWORK_CONNECTION`; `dns` → `NETWORK_DNS`; `http` → `NETWORK_HTTP`; `ssl`/`tls`,
`ssh` → `NETWORK_CONNECTION` with `network.tls` / `application_protocol`; Suricata `alert` → `NETWORK_CONNECTION`
with `security_result` (`rule_id` = signature id, `rule_name` = signature, `severity`, `category`); Zeek `notice`
→ `GENERIC_EVENT` with `security_result`. `uid` / `flow_id` / `community_id` are kept so one connection's events can
be joined. pfirewall.log `DROP` → `BLOCK`, `ALLOW` → `ALLOW`. Velociraptor rows: the artifact name decides the type
for the few process and network artifacts; every other row is a `GENERIC_EVENT` with its columns in `additional`.

### Blocks

| Block | Decision |
| --- | --- |
| 12.0 settle (docs) | This plan; `log-sources.md` sections; new labels in `udm-subset.md`/`architecture.md`; roadmap row |
| 12.1 Windows firewall events | Security 5152, 5154, 5155, 5158, 5159 beside 5156/5157; the Firewall channel's rule and setting events (2002-2010, 2033, 2052, 2059, 2097...) as `SETTING_MODIFICATION` / `STATUS_UPDATE` with the rule name and its fields. **Built 2026-12-13**: three new UDM event types (`SETTING_CREATION`, `SETTING_DELETION`, `NETWORK_UNCATEGORIZED`, 51 in all); `parsers/firewall.py` (rule added/changed/deleted under both the Windows 10 and Windows 11 numbers; `RuleName` → `target.resource` `FIREWALL_RULE`, `ModifyingUser` SID, `ModifyingApplication`; the rule's own `Action`/`Direction`/ports stay in `additional`); 5152/5153 as blocked connections, 5154/5155/5158/5159 as `NETWORK_UNCATEGORIZED` with the local end only; hand-written `firewall.xml` (5 events); 28 tests; 7/7 mutants caught |
| 12.2 `WINDOWS_FIREWALL` | `pfirewall.log`: a W3C splitter (the `#Fields:` line names the columns, as VPC Flow's header does) and a parser. **Built 2026-12-13**: `ingest/w3c.py` (`#Fields:` may repeat, the newest counts; `#Computer:` is ours, written by the forwarder, → `observer.hostname`); `parsers/windows_firewall.py` (local times read in `HK_SYSLOG_TZ`; `DROP` → `BLOCK`; `pid` goes to the local side by `path`; `INFO-EVENTS-LOST` kept as a generic event); `WINDOWS_FIREWALL` label and inbox; hand-written sample (5 events, 3 errors); 39 tests; 10/10 mutants caught |
| 12.3 VPC Flow v5 | Every v5 field mapped or kept: `pkt-srcaddr`/`pkt-dstaddr` (the real ends behind a NAT), `tcp-flags`, `flow-direction`, `instance-id` → `principal.resource`... **Built 2026-12-13**: the model gets a fifth noun, `intermediary` (Google's place for the NAT addresses; 48 more search paths, 274 in all); `pkt-srcaddr`/`pkt-dstaddr` go there only when they differ from `srcaddr`/`dstaddr`; `instance-id` → `principal.resource` on `egress`, `target.resource` on `ingress`; the other v5 fields stay in `additional`. The lab's new all-fields flow log (`fl-REDACTED`, 1-minute) parsed with 0 errors |
| 12.4a UDM fields | What Suricata needs and the model lacked: `principal/target...url`, `network.http.method`/`referral_url`/`response_code`, `network.tls` (`version`, `client.server_name`, `client.ja3`, `server.ja3s`, `server.certificate.subject`/`issuer`), `network.session_id`, `network.community_id`, `network.received_packets`. **Built 2026-12-13** (17 more search paths, 291 in all) |
| 12.4 `SURICATA_EVE` | eve.json lines, by `event_type`. **The lab (Mac session, 2026-12-13) sends them over syslog**: rsyslog `imfile` tags them `suricata-eve` (stats left out), so they arrive as `NIX_SYSTEM` and are routed by program to `parsers/suricata.py`, as Wazuh's alerts are (10.11); `inbox/SURICATA_EVE/` reads whole eve.json files. Mapping ours (Google's `SURICATA_EVE` page could not be read): `log-sources.md` "SURICATA_EVE". **Built 2026-12-13**: `parsers/suricata.py` (alert → `security_result`, flow counters, DNS versions 2 and 3, HTTP → `NETWORK_HTTP`, a 52nd event type, TLS/JA3; `flow_id`/`community_id` kept for joins); the `suricata-eve` syslog route with the header-facts rule (P10-fix); hand-written `eve.json` (9 records, 5 errors) and `suricata.log` (4 lines); 107 tests; 10/10 mutants caught; 5,000 Hypothesis cases, no crash. `setup.sh`'s inbox list waits for 12.6 |
| 12.5 new Windows channels | The lab's `forward.ps1` now also sends DNS Client 3006/3008, SMB client/server security, NTLM (8001-8004, 4023), RDP RemoteConnectionManager, WinRM, BITS, WMI-Activity and DNS Server Audit (generic until parsed): sub-parsers by channel, as Phase 10. **Built 2026-12-13**: `parsers/windows_channels.py` maps the IDs whose fields Microsoft documents: DNS Client 3006/3008 (`NETWORK_DNS`, Sysmon 22's reader shared), NTLM 8001-8004 and 4020-4021 (`USER_UNCATEGORIZED`) and 4022/4023 (`USER_LOGIN`, `Status` → action), WMI 5857/5858/5860/5861 (5861 `SETTING_CREATION`), BITS 3/59/60 (59/60 `NETWORK_HTTP` with `target.url`); SMB, WinRM, DNS Server audit and every other ID stay generic until a real line (Don's Phase 10 rule). RDP RCM was already read (10.8). Bad values stay in `additional`, never an error; a scoped `ClientIP` splits as logons do. Hand-written `channels.xml` (13 events); 69 tests; 11/11 mutants caught |
| 12.6 lab kit | The Mac session's `netvis` files (`cylon-fwlog.sh`/`.service` iptables LOG-only rules, `suricata-setup.sh`, `win-netvis.ps1`) into `deploy/aws/lab/`; `pfirewall.log` shipping in `forward.ps1` with the `#Computer:` header; real lines replace hand-written samples where they cover the same kind. **Built 2026-12-13**: `forward.ps1` sends the nine new channels (DNS Client filtered to 3006/3008) and `pfirewall.log` lines on the same TCP 5515 connection; the relay sends every line that is not event XML to `staging/WINDOWS_FIREWALL/` (octet-counted framing off: a row starting with its date was read as a frame length and swallowed the next lines, found by a local rsyslog run), the feeder hands those files over, `setup.sh` makes the new inboxes; relay → W3C reader → parser checked end to end locally. The Mac's `netvis` scripts came in later from the Mac session (d13e054, merged fb4da75): `cylon-fwlog.sh`/`.service`, `suricata-setup.sh` (survives the Wazuh repo's 403, HOME_NET 10.0.2.0/24), `win-netvis.ps1`; the merge kept the P12-fix `forward.ps1` |
| 12.7 closing check | `tests/test_phase12_closing.py`: every new sample through the real `ingest`, and hunts that join one connection across sources (Suricata `community_id`/`flow_id`, VPC Flow addresses, Windows 5156); then `/security-review phase 12` and its fix block. **Closing check built 2026-12-13**: 6 sample files through the real `ingest` (every event as written, 8 parse errors kept), 15 hunts, five of them across sources (the attacker's address in Suricata, both firewalls and NTLM; one name looked up on the wire and by the Windows DNS client); 19 tests |
| P12-fix | From `/security-review phase 12` (Claude Doc "Phase 12 security review (OWASP Top 10)"). **F1 (Medium):** any lab machine that reaches TCP 5515 could send firewall rows with `#Computer: DC01` and they were stored as DC01's. The relay now writes `#Sender: %fromhost-ip%` before every non-XML line and drops a `#Sender:` line a client sends; `split_w3c` reads it (one IP address, else an error line) and the parser maps it to `observer.ip`. **F2 (Medium):** `forward.ps1` lost the rows written just before Windows rotated `pfirewall.log` to `pfirewall.log.old`, and could read a fast-growing new file from the middle; the bookmark now holds the file's NTFS ID (`fsutil file queryfileid`) beside the offset, and on a new ID the rest of `.old` is sent first (creation time is not used: NTFS file tunneling can copy it to the new file). Event XML on the same port trusts `<Computer>` the same way since Phase 7: left for a later block (recommended in the review; Don can pick it up). **Built 2026-12-13**: red tests first; `#Sender` in `split_w3c` and the parser; hand-written `forged.log` sample (ATK01's rows claiming DC01, stamped by the relay); a 16th closing hunt; relay checked with a local rsyslog (a client's own `#Sender:` line dropped); `forward.ps1` run in PowerShell 7.7 with a stand-in `fsutil` through 7 rotation cases (the old script lost rows 6-7 and 9-10, the new one none); 7/7 mutants caught; 5,075 tests. **Phase 12 PUSHED** on Don's "push it" (2026-12-13, 4db47ae..aefd421) |
| 12.8 `BRO_JSON` (Zeek) | **Don's card "Build both parsers now" (2026-12-13):** Zeek is not installed (LNX01's memory), so the parser is built from hand-written samples and waits for an install; the first real lines may need fixes. Zeek's JSON logs (one object per line, flat dotted keys such as `id.orig_h`) read from `inbox/BRO_JSON/` and over syslog as `NIX_SYSTEM` with a program `zeek` or `zeek-<log>` (rsyslog `imfile` tags, as `suricata-eve`). The log's name (`conn`, `dns`...) comes from the record's `_path`, else the `zeek-<log>` tag, else the inbox file name (`conn.log`). `conn`, `ssl`, `ssh` and other two-ended logs → `NETWORK_CONNECTION`, `dns` → `NETWORK_DNS`, `http` → `NETWORK_HTTP`, `notice` → `GENERIC_EVENT` with `security_result`, `weird`, `files`, `x509` and unknown logs → `GENERIC_EVENT`; `uid` → `network.session_id`, `community_id` (the package) → `network.community_id`, so a hunt joins Zeek and Suricata. Mapping ours: Google's `BRO_JSON` page could not be read (nav only). Rules: `log-sources.md` "BRO_JSON". Lab kit: an `imfile` file for when Zeek is installed (not deployed) **Built 2026-12-13** (da2548a): `parsers/zeek.py`, routes in `nix_system.py`, hand-written `conn.log`, `streaming.log` and NIX `zeek.log`; the full suite found that ingest hands the parser the archive name (`<16 hex>_conn.log.gz`), so the prefix is taken off before the file names the log; `lab/42-cylon-zeek.conf` (not deployed) |
| 12.9 `VELOCIRAPTOR` | **Same card.** No Velociraptor clients run, so built from hand-written rows. The format is ours (SecOps has no default parser): one JSON object per line with `Artifact` (the artifact's name), `ClientId`, `Fqdn`, `FlowId` and `_ts` beside the row's own columns, read from `inbox/VELOCIRAPTOR/` and over syslog as `NIX_SYSTEM` program `velociraptor-rows` (the server's own log stays program `velociraptor`, 10.9). The artifact decides the type for two families: process lists (`Windows.System.Pslist`, `Linux.Sys.Pslist`) → `PROCESS_UNCATEGORIZED` (a process seen, not launched) and socket lists (`Windows.Network.Netstat`, `Windows.Network.NetstatEnriched`, `Linux.Network.Netstat`) → `NETWORK_CONNECTION`, or `NETWORK_UNCATEGORIZED` for a listening socket; every other row is `GENERIC_EVENT` with its columns in `additional`. Time: `_ts`, else `Timestamp`, else the time Cylon received the line (marked in `additional`): a hunt result has no time of its own. **Don's card "Do both" (2026-12-13, after the first real rows):** a `_ts` or `Timestamp` of the number 0 counts as no time (the lab's first rows came with `_ts` 0 and were dated 1970); the 0 stays in `additional`. Rules: `log-sources.md` "VELOCIRAPTOR" **Built 2026-12-13** (da2548a): `parsers/velociraptor.py`, hand-written `rows.json` and NIX `velociraptor_rows.log`; `lab/43-cylon-velociraptor.conf` (not deployed) |
| 12.10 closing (Zeek, Velociraptor) | The new samples through the real `ingest` in the Phase 12 closing check, with hunts that join Zeek and Suricata by `community_id`; `/security-review` of 12.8 and 12.9 and its fixes; then ask Don to push **Built 2026-12-13**: 5 more samples and 7 more hunts in `test_phase12_closing.py` (23 hunts; `community_id` now joins Suricata and Zeek, `target.ip` the attacker across Zeek and Velociraptor sockets); Phase 4 closing 415 events |
| P12b-fix | From the `/security-review` of 12.8 and 12.9 (addendum in the Phase 12 review doc): static checks clean, 4 Hypothesis targets x 3,000 cases, Atheris 3 x 5 min (about 50M runs), no crash. **F1 (Medium):** a Velociraptor row could write its own `cylon_time_source` (fake the mark, or lose its value under Cylon's) → the name is Cylon's, a row's own value is kept as `cylon_time_source#2`. **F2 (Medium):** a Zeek notice whose `src`/`dst` was not an address cost the whole record → `soft_ip`: a bad one stays in `additional`. **Lab bug (Mac deploy, 2026-12-13):** `forward.ps1` `Read-W3c` kept the CR of the batch's last line (rsyslog shows `#015`), so one pfirewall row per host per minute was a parse error (7 stored) → `TrimEnd("`r")` before the split. **Built 2026-12-13** (07ec029 + forward.ps1 fix): red tests, hand-written sample lines, row-immutability test, 10/10 hand mutants; PowerShell 7.7 run shows the old script kept the CR and the new one doesn't. Push: ask Don |
| 12.11 real lines (Zeek, Velociraptor) | **Don: "deploy bro and velociraptor" (2026-12-13).** The Mac session installed Zeek 9.0.2 on LNX01 (JSON, community ID seed 0, `ignore_checksums`, 1.5 GB swap; the free plan refused the upsize Don allowed) and `Custom.Cylon.Rows` on the Velociraptor server (SIEM01, 15 min, clients on all 5 hosts); every real line parsed (0 errors). Don's card "Do both": listening UDP sockets dropped in the artifact (DC01: 5,112 → 79 rows a round), and a `_ts`/`Timestamp` of 0 is no time (12.11a). The real rows showed four gaps, fixed here: Linux `Pid` as text, `ProcessInfo.Pid`/`CommandLine` (NUL-separated) on Linux sockets, unspecified addresses and port 0 kept out of `ip`/`port`, protocol from the `/TCP4` source. Real lines become samples (`NIX_SYSTEM/zeek_real.log`, `velociraptor_real.log`, expected UDM by hand); the installed kit files go to `deploy/aws/lab/`. Rules: `log-sources.md` "VELOCIRAPTOR" **Built 2026-12-13** (12.11a cbf82fd, 12.11): 14 real lines with hand-written UDM, a 24th closing hunt (who listens for ssh), `install-zeek-velociraptor.md` and the installed files in the kit; Hypothesis 9,000 cases, Atheris 6.5M runs, no crash; 8 of 9 hand mutants caught (the 9th is equivalent: 10 digits never pass `MAX_COUNT`); 5,265 tests. Push: ask Don |
| 12.12 logging fixes (lab only) | **Don: "is the network completely covered...?", then card "Logging fixes only" (2026-12-13):** turn on the missing events, no new rules. DC01 and WS01: audit policy for 4625, account and group changes (4720-4738, 4728-4733), share access (5140; 5145 failures only on DC01); Sysmon 10 for any process opening `lsass.exe`, minus the benign readers. SIEM01 and CYLON01: auditd with the lab's rules (execve, `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`), CYLON01 to its own listener. No parser change unless a real line shows a gap. **Done 2026-12-13 (Mac session):** every new Windows event parsed to a real type (4625 `USER_LOGIN`, account and group types, 5140/5145 `USER_RESOURCE_ACCESS`, Sysmon 10 `PROCESS_OPEN`), 0 parse errors; the auditd records that stay `GENERIC_EVENT` (`CWD`, `PATH`, `EOE`, `BPRM_FCAPS`, `SOCKADDR`, non-execve `SYSCALL`, PAM records) are generic by 10.10's plan (records not joined), as on LNX01 and ATK01, so **no code change**. Kit: `deploy/aws/lab/logging-fixes/` (`apply-logging-fixes.ps1`, `sysmon-processaccess.xml`, `install-auditd.sh`, `lab-exec.rules`, CYLON01's `40-cylon-audit.conf`, `install-steps.md`). Found: WS01 is not joined to the domain (its logons never reach DC01); the only Sysmon 10s were Edge Update (benign, not excluded). Push: ask Don |

## Phase 13: a realistic small-business network (lab only, Don 2026-12-13)

Don: **"no detection rules. Join WS01 to the domain and add the packet sensors and move off the free tier. Deploy
50-100 seed users and add GPO's, Admins, segmented networks and seed data that will simulate how a real network would
look. Spin up servers that have known vulnerabilities and create as close to a real SMB network as possible."**
Read as: a lab build, done from the Mac session under Don's go (his message is the go for the account upgrade and
for this AWS work beyond `CLAUDE.md`'s exception); kit files in `deploy/aws/lab/smb/`; Cylon code changes only where a
new host's real lines show a parser gap (those follow the usual review, and the push asks Don). No detection rules.

**Ground rules for the build**
- **Nothing vulnerable faces the internet.** No public IPs, no inbound from outside the VPC; the vulnerable zone loses
  its NAT route once its software is installed, so a compromised box cannot reach out. Attacks come only from ATK01
  and KALI01.
- **No real people.** Seed users, documents and database rows are generated, fictitious (common first and last names,
  a made-up company). Passwords are generated on the DC at run time and kept in SSM Parameter Store (SecureString),
  never in a file or the repo; the few deliberately weak ones are part of the documented weaknesses.
- **Cost under control.** Every change is backed up or scripted to undo; a `lab-up`/`lab-down` script starts and stops
  the lab and creates and deletes the mirror sessions (AWS bills a mirror session every hour until it is deleted, even
  when its instance is stopped). An AWS Budgets alarm watches the month. **Run mode (Don's card, 2026-12-13): on demand**: the lab
  runs only while Don uses it (`lab-up`/`lab-down`), about $90 a month base plus about $0.85 an hour running; budget
  alarm at $150 a month.
- **Windows "workstations" are Windows Server with the desktop**: EC2 has no license-included Windows 10/11.

### Blocks

| Block | Decision | Alternatives | Why |
| --- | --- | --- | --- |
| 13.0 plan, account, inventory | This section; read-only inventory of the VPC, hosts and AD; account moved to the paid plan (`freetier upgrade-account-plan`, or the console if the API needs the root user); a budget alarm | Stay on the free plan | The free plan refuses instance-type changes and the services this build needs (Traffic Mirroring needs bigger hosts and paid hours) |
| 13.1 segmented network | New subnets as zones: servers, workstations, DMZ, vulnerable (legacy) and management (Cylon, Wazuh, sensor), plus the existing attacker subnet; one security group per zone acting as the internal firewall (workstations reach servers on AD, DNS, SMB, RDP, SQL and web only; the DMZ reaches nothing inside but its database; the vulnerable zone reaches nothing); VPC flow logs already cover every subnet | One flat subnet with host firewalls; a firewall appliance (pfSense) routing between subnets | Security groups are free, logged by VPC flow, and give the "allowed/denied between zones" a hunter checks; an appliance costs an instance and complicates routing |
| 13.1b firewall on | **Don (2026-12-14): "build out the firewall and start phase 13".** The zone groups go on: an EC2 host cannot change subnet without a rebuild (new IP, every log path re-pointed), so today's hosts keep their 10.0.2.x addresses and take their zone's group instead of `Corp-Internal-SG`: DC01 and LNX01 `Servers-SG` (10.0.2.0/24 is the server zone), WS01 `Workstations-SG`, SIEM01 `Mgmt-SG`; CYLON01 keeps `CYLON01-SG`, whose 514/5515 sources become every zone group plus `Attacker-SG`; `Mgmt-SG` gains the Velociraptor client port and Wazuh agent ports from the zone groups if missing. New hosts (13.4) launch in their zone subnets with their group. `Corp-Internal-SG` stays (detached) for the undo. Each change is backed up first (`describe-security-groups` and each instance's groups to JSON). Proof: every log path still arrives in Cylon (counts per host), an allowed path works and a blocked one is refused and shows as `REJECT` in VPC flow (for example WS01 to LNX01 on SSH 22), and SSM still reaches every host. **Built (2026-12-14, Mac session, AWS CLI on Don's "use cli"):** all proofs passed (WS01 to LNX01 and SIEM01 on 22 refused, `REJECT` in VPC flow, `BLOCK` in Cylon); one rule added beyond this row: udp 123 from Workstations-SG to Servers-SG (Windows time; Kerberos fails past 5 minutes of drift); kit `deploy/aws/lab/firewall/` | A firewall appliance (pfSense) routing between subnets; rebuilding the old hosts in the new subnets | Security groups are free and logged by VPC flow; rebuilding would change IPs baked into the forwarder, rsyslog and AD DNS, for no gain in what a hunter can see |
| 13.2 Active Directory | WS01 joined (DNS pointed at DC01); OUs by department (Executive, Finance, HR, IT, Sales, Marketing, Operations, Engineering) plus Servers, Workstations, Service Accounts and Admins; about 80 users with titles, departments, managers and phone numbers; department and role groups; admin tiers (Domain Admins few, IT server admins, helpdesk with password-reset rights, separate `adm-` accounts); service accounts for SQL, backup and web | BadBlood (thousands of random objects); GOAD (its own forest, not ours) | A believable org chart makes hunts realistic (who should log on where), and keeps DC01 and its logs |
| 13.3 GPOs | Default domain password and lockout policy; audit policy, Sysmon and the Cylon forwarder by GPO (replaces per-host setup); drive maps and a logon banner per department; Windows Firewall logging; WinRM for IT; Windows LAPS where the OS has it; a few deliberately weak ones (see 13.5) | Local policy per host (today) | GPO is how an SMB runs Windows; it also makes new hosts ship logs from their first boot |
| 13.4 servers | FS01 file server (department shares, seed documents), SQL01 (SQL Server Express, a made-up customer and payroll database), WS02 (a second workstation), WEB01 in the DMZ (intranet and a public-facing web app), VULN01 in the vulnerable zone (Docker with known-CVE images from vulhub, such as Apache 2.4.49 path traversal, Log4Shell, an old Jenkins and Tomcat with default credentials); every new host ships logs to Cylon like the old ones **Built (2026-12-14):** FS01 10.0.2.40 and SQL01 10.0.2.41 (server zone = Private-Corp-Subnet, Servers-SG), WS02 10.0.3.20, WEB01 10.0.4.10, VULN01 10.0.5.10 (its subnet's NAT route removed, so SSM cannot reach it until the route is put back); Windows hosts joined by offline domain join (blob only in SSM, deleted after use) and got Sysmon and the forwarder from the GPOs; SQL Server Express with login auditing; kit `deploy/aws/lab/smb/servers/`. No Wazuh agents on the new hosts. CYLON01 (2 GB) ran out of memory on the first catch-up; nothing lost (backlog fed back in 2 MB pieces); a move to t4g.medium waits on Don's approval on the Mac | Metasploitable images (VM import, old kernels); building vulnerable software by hand | Known-CVE containers are reproducible, documented and can be reset; Windows weaknesses come from configuration, as in real SMBs |
| 13.5 seeded weaknesses | Documented, each with the log that should show its abuse: Kerberoastable service account with a weak password, AS-REP roastable user, password in a user's description, helpdesk with excess rights over an admin group, unconstrained delegation on one server, an open share with a script holding credentials, SMB signing off on one server, local admin password reuse on two hosts, a stale admin account | Random misconfigurations | Each one is a known attack path from real SMB breaches, and the list doubles as Don's hunting exercise list | **Built and proven (2026-12-14):** all nine in place via `deploy/aws/lab/smb/weaknesses/` (svc_web Kerberoastable with RC4; joseph.hill AS-REP; tmp.helpdesk password in description; Helpdesk GenericAll on IT-ServerAdmins; FS01 unconstrained delegation; FS01 open `Scripts` share with `map-drives.ps1` holding svc_backup creds; SQL01 SMB signing off; `itsupport` local admin reused on WS01/WS02; stale Domain Admin `adm-rkeller`). No password in any file (SSM SecureString `/cylon-lab/weak/`). Proof: RC4 service ticket seen (4769, `TicketEncryptionType` 0x17); account changes typed (4720/4722/4724/4728/4732/4738); Scripts read (5140). Two events that reveal weaknesses stay `GENERIC_EVENT` -> Block 13.15: 4742 (delegation) and 5136 (object changes). Live 4768 PreAuthType 0 not forced (needs a roasting client); 5145 off (Detailed File Share audit subcat).
| 13.6 packet sensors | NSM01 in the management zone (Zeek and Suricata as on LNX01, listening for VXLAN from mirror sessions); mirror sessions from DC01, WS01, WS02, FS01, SQL01 and WEB01, created by `lab-up` and deleted by `lab-down`; its JSON shipped as today (`zeek-<log>`, `suricata-eve`) **Built and proven (2026-12-14):** NSM01 (i-REDACTED, 10.0.6.10, Corp-Mgmt, t3.medium) runs Zeek 9.0.2 + Suricata, both decoding the mirrored VXLAN (udp/4789); mirror target + filter persist (free), the six sessions are made by `lab-up` and deleted by `lab-down` (they bill while up). Kit `deploy/aws/lab/lab-onoff/`. Proven: the sensor saw Windows-host flows the Linux sensor can't (WS01→WEB01 HTTP, WS02→SQL01, FS01→DC01 LDAP) and Cylon received ~4,078 Zeek + 5,475 Suricata events, typed. The Windows-protocol Zeek logs (`smb_mapping`, `ntlm`, `kerberos`, `ldap_search`) map to `NETWORK_CONNECTION` already. A real Suricata SMB line showed one parser gap → Block 13.16. As planned, syslog-delivered Zeek/Suricata stay `log_type=NIX_SYSTEM` with the right `event_type` (hunt by event type, not log type) | Zeek on each host (Linux only); one session per subnet (not possible: sessions are per network interface) | Windows hosts have no packet sensor today; mirroring is the only AWS way to see their traffic |
| 13.7 seed activity | Scheduled user simulation: users log on to workstations, open and save files on FS01, query SQL01, browse the intranet, look up names, and the helpdesk resets passwords, on a business-hours schedule; Linux cron jobs for web and SSH traffic. **Built and proven (2026-12-14):** scheduled tasks on WS01/WS02 run a workday as each workstation's primary user (DNS lookups, FS01 file open/save, SQL01 reads, WEB01 GETs); DC01's helpdesk resets a random user's password (benign, new password to SSM); Linux cron on LNX01 adds light web and SSH traffic. All gated to weekday business hours and only while hosts are up (`lab-up`/`lab-down`). Each host reads the password it needs to register its own task from SSM at deploy time and never prints it. Proven in Cylon: a workstation interactive logon (WINEVTLOG 4624 type 2), SMB file access on FS01 (5140 / Zeek smb), a SQL01 read (`:1433`), a WEB01 intranet GET (`NETWORK_HTTP`) and a DNS lookup (`NETWORK_DNS`) all appeared. Kit `deploy/aws/lab/smb/activity/` | None (an idle network) | Hunting needs normal behavior to stand out from; an idle lab makes every attack obvious |
| 13.8 Cylon check | Every new host and source arrives and parses (counts by source and type, as in 12.12); real samples where a source is new; asset labels CSV (Phase 8) for every host with its zone and role; parser fixes only if a real line shows a gap (usual review; push asks Don). **Built and proven (2026-12-14):** the coverage check showed every source arriving *and* parsing with a sane `event_type`; the real-line gaps that did turn up each became their own block (13.13 web/SQL, 13.14 INFO-EVENTS-LOST, 13.15 4742/5136, 13.16 Suricata SMB), so 13.8 itself needed **no** further Cylon parser change. One thing that *looks* like a gap but is by design: auditd arriving over syslog stays `log_type=NIX_SYSTEM` (the dedicated `AUDITD` log type is for inbox files only, per Phase 10), and only a chosen subset of auditd record types is given a specific `event_type` — PATH, CWD, non-exec SYSCALL, AVC, CRED_*, USER_ACCT/START/END and the like stay `GENERIC_EVENT` on purpose — so `AUDITD`=0 over syslog and those generic records are expected, not a defect. Asset labels: `deploy/aws/lab/smb/asset-labels.csv` (all 13 hosts, keyed by IP, hostnames as Cylon sees them; point `HK_ASSETS_CSV` at it). Remaining open items are lab-side, not Cylon: Wazuh alerts not yet shipping from SIEM01, no Wazuh agent on the newer hosts, and auditd verbosity to tune | — | The point of the lab is that Cylon sees it all |
| 13.10 GuardDuty and lockdown | **Don (2026-12-14, after moving to the paid plan): "Deploy guardduty and cloudtrail. Ensure that this project is completely locked down and secured by being able to access the bucket from this computer only"; card: "Also pin to your home IP".** Lab: one multi-region trail with log file validation and S3 data events on the log buckets (not the trail's own); GuardDuty in us-east-2 (foundational, S3 Protection, Malware Protection for EC2) exporting findings to a KMS-encrypted bucket; an S3 gateway endpoint; every log bucket denies non-TLS and any principal except AWS's log writers, the account root (repair path), Don's Mac role (the public-IP pin was removed on Don's word, 2026-12-14: "don't pin the ip since I'm moving in 3 months"), and CYLON01's role through the endpoint; account Block Public Access, EBS encryption by default, IMDSv2, Access Analyzer. Cylon: a `GUARDDUTY` parser (SecOps' label) for the exported findings (JSON lines): one finding = one event; `NETWORK_CONNECTION` for a network connection or port probe action, `NETWORK_DNS` for a DNS request action, `USER_RESOURCE_ACCESS` for an AWS API call action, else `GENERIC_EVENT`; `type` → `security_result.rule_name`, `id` → `rule_id`, `title` → `summary`, `description`, numeric severity → `security_result.severity` (7+ HIGH, 4+ MEDIUM, else LOW, the number kept); the instance → `target.resource` with its private IP and name; the remote IP → `principal` for inbound and `target` for outbound; the rest flattened into `additional`; the feeder syncs the findings prefix into `inbox/GUARDDUTY/`. Built from GuardDuty's own exported sample findings; push asks Don. **Built (2026-12-14):** one deviation in reading, not in intent: the resource is `principal` when it acted (a DNS question, an outbound connection), so the remote end can be `target` as this row says; an access key's user is `principal.user`. Tested on 11 of GuardDuty's own exported sample findings (two real sample files); a Kubernetes API call stays `GENERIC_EVENT` and an S3 finding's key user stays in `additional`, as this row says (see log-sources.md) | Security Hub (aggregates GuardDuty plus checks, more cost); GuardDuty to EventBridge then to Cylon (a push path Cylon lacks) | GuardDuty is AWS's managed detector for the lab's own account, VPC and DNS; its findings in Cylon give the hunter AWS's view beside the host logs; the bucket rules make the log store readable only from Don's Mac and Cylon |
| 13.11 Windows IDs from the GPO audit | **The 13.3 check found Security IDs the domain audit GPO now writes, stored `GENERIC_EVENT`:** map 1100 (event log stopped, `STATUS_SHUTDOWN`), 4616 (time changed) and 4739 (domain password or lockout policy changed) as `SETTING_MODIFICATION`, the MPSSVC firewall rule events 4944-4957 as the Firewall channel's rule types or `STATUS_UPDATE`, and 5142-5144 (share added, changed, deleted) as `USER_RESOURCE_*`; boot-time package notices (4610, 4611, 4614, 4622, 4793), PowerShell console notices and Sysmon 255 stay generic. Rules: `log-sources.md` "Security, more event IDs". Real lines become `tests/samples/WINEVTLOG/gpo_audit_real.xml` (expected UDM by hand). The forwarder also leaves out 5158 (bind flood) | Leave them generic | Time changes, policy changes, stopped logging, new firewall rules and new shares are what an intruder does to hide or open a path; hunts need them typed |
| 13.12 noise tuning | **Don (2026-12-14): "does anything need tuned to drop anything producing unwanted noise"; card: "Apply the recommended set".** A 24-hour count (922,777 rows, 3.1 GB) found the repeaters. Dropped at the source, kit in `deploy/aws/lab/noise-tuning/`: Windows PowerShell 800 (4103 records the same pipeline); auditd lines that are exactly an empty EOE marker (relay filter); CYLON01's own feeder helpers (`date`, `seq`, `find`, `mv`, the AWS CLI, user cylon only; shells and interpreters still logged); Velociraptor lists hourly instead of every 15 minutes; Sysmon 1 for Wazuh's auditpol and net checks and EC2Launch's route.exe, by full parent and image path; CloudTrail S3 data events by CYLON01-Role; after the first rollout, PowerShell 4103 for the forwarder's own cmdlets (exact `Script Name` of forward.ps1, 83,000 a day) and the feeder's small text tools. Kept: VPC flow, PowerShell 4103/4104. No Cylon code change | Drop in Cylon at ingest (a filter list); merge auditd records into one event (parser change, planned separately) | Dropping at the source saves the network, the relay and the disk; each drop is a copy, a marker or Cylon watching itself, so no hands-on attacker action is lost |
| 13.13 parser gaps from the 13.4 servers | **Found in the 13.4 check (Block 13.8 allows a parser fix when a real line shows a gap):** WEB01's nginx access lines, VULN01's Apache access lines (from Docker, program `docker-<container>`) and SQL01's SQL Server logins were all `GENERIC_EVENT`. Web access lines in the Common or Combined Log Format, from `nginx-access`, `nginx`, `httpd`, `apache2`, `apache-access` or any `docker-` program, become `NETWORK_HTTP` (label `http_access`) with the header's host as `target` (the server), the client as `principal.ip`, method, status, referrer and user agent in `network.http`, the URL in `target.url` and the body size in `network.received_bytes`; other lines of those programs stay generic. SQL Server 18453, 18454 and 18456 (channel Application, provider `MSSQLSERVER` or `MSSQL$<instance>`) become `USER_LOGIN` (`ALLOW`, `ALLOW`, `BLOCK`) in a new `parsers/mssql.py`: the login name to `target.user`, `[CLIENT: x]` to `principal.ip`, the failure reason to `security_result.description`, the server to `target.hostname` and `target.application`. Rules: `log-sources.md` "Web access logs and SQL Server logins". Real lines become `tests/samples/NIX_SYSTEM/web_access_real.log` and `tests/samples/WINEVTLOG/mssql_real.xml` (expected UDM by hand); usual review; push asks Don | Leave them generic; a separate log type per web server (SecOps has `NGINX` and `APACHE`, but the lines arrive over syslog like the rest) | Web requests to the DMZ and the vulnerable servers and failed database logins are what the lab's attacks will produce first (path traversal, Log4Shell, Tomcat manager guessing, `sa` password spraying); generic events hide them from typed hunts |
| 13.14 firewall rows the health page refused | **Don (2026-12-14): "check parser errors and start next block".** CYLON01's health page held 10 `WINDOWS_FIREWALL` errors. 8 were rows whose `pid` ended in `#015` (a carriage return rsyslog escaped), from DC01 and WS01 on 2026-12-13 21:26 to 22:03Z: the forwarder fix of Block 12.10 (645a576) cured them at the source, none since, so the parser stays strict (a `pid` that is not digits is still refused, and those 8 old rows stay errors). 2 were real `INFO-EVENTS-LOST` lines from DC01: Windows writes one value fewer than `#Fields` names (`pid` is left out, not `-`), so the splitter refused the row. Fix in `ingest/w3c.py`: a row whose `action` value is `INFO-EVENTS-LOST` and that is exactly one value short gets a `-` for the last column; every other short row is still an error. The parser already maps it (Block 12.2: `GENERIC_EVENT`, the count in `additional["info"]`). Real lines become `tests/samples/WINDOWS_FIREWALL/events_lost_real.log` (expected UDM by hand); usual review; push asks Don | Make it a `STATUS_UPDATE` (a type change for a row already planned as generic); pad any short row (would hide a broken row) | A host losing firewall rows is what a flood to hide an attack looks like; the hunt for it (`product_event_type = "INFO-EVENTS-LOST"`) found nothing while the real rows were refused |
| 13.15 account-change events that reveal the weaknesses | **The 13.5 proof found two Security IDs the attack paths depend on, stored `GENERIC_EVENT`:** 4742 (a computer account was changed: the FS01 unconstrained-delegation flag) and 5136 (a directory service object was changed: a service account's SPN or `msDS-SupportedEncryptionTypes`, a user's `description`, a group's membership, an ACL). **Built (2026-12-14):** 4742 is mapped like 4738 in `security.py` — `USER_CHANGE_PERMISSIONS`, Subject as `principal.user`, the `Target*` computer account as `target.user` (it is a security principal, so it has a user noun), and the UAC values (`OldUacValue`, `NewUacValue`, the decoded `UserAccountControl` flags) kept raw in `additional`. 5136 is `SETTING_MODIFICATION` with Subject as `principal.user`, `ObjectDN` as `target.resource.name`, and `ObjectClass`, the changed attribute (`AttributeLDAPDisplayName`, `AttributeValue`), the `OperationType` and the rest all kept in `additional` so a hunt can find an SPN add, a member add or a delegation change — the Resource model has no subtype field, and `%%`-coded values are kept raw rather than decoded (the raw code is enough to hunt on). Rules: `log-sources.md` "Security, more event IDs". Real lines become `tests/samples/WINEVTLOG/gpo_weakness_real.xml` (expected UDM by hand); usual review; push asks Don | Leave them generic | Delegation changes and directory-object edits (SPNs, group membership, ACLs) are the AD attack paths the 13.5 weaknesses teach; generic events hide them |
| 13.16 Suricata SMB duplicate key | **Found in the 13.6 proof (Block 13.8 allows a parser fix when a real line shows a gap):** Suricata's SMB eve records write a key twice with the SAME value (`"tree_id":1,"tree_id":1`) in `SMB2_COMMAND_TREE_CONNECT`, and Cylon's strict JSON reader refused the whole record, losing every SMB tree-connect flow (a lateral-movement signal). Fix in `ingest/strict_json.py`: a duplicate key whose value is the **same** both times is kept once (it hides nothing); a duplicate key with a **different** value is still refused (the real danger — Python keeps the last silently, so an attacker could hide a field). Rules: `ingest/strict_json.py` docstring. Shared by every JSON source (CloudTrail, Route 53, GuardDuty, Wazuh, Zeek, Suricata); usual review; push asks Don | Clean the `tree_id` in the Suricata parser only (Suricata-specific, hacky); leave the records dropped (loses SMB visibility) | SMB tree-connects show which shares and pipes a host reaches (IPC$, lateral movement); the security property that an attacker can't hide a *different* value is kept |
| 13.9 map and close | `deploy/aws/lab/smb/README.md` (zones, hosts, users, weaknesses, `lab-up`/`lab-down`, undo, costs) and a network diagram for Don. **Built (2026-12-14):** `deploy/aws/lab/smb/README.md` written (zones, hosts, AD, the nine weaknesses and the log each leaves, packet sensors, seed activity, on/off + undo, costs); the network-map artifact updated to add NSM01 and the traffic mirroring | — | One place to see what the network is |

## Cross-cutting choices

| Topic | Decision | Why |
| --- | --- | --- |
| Logging | Stdlib `logging` to stderr, one plain line per message, set up once in `cli.main`; log text cut to 1,024 characters | No extra library; logs can quote hostile input |
| Tests | Red first, place-and-kind checks, mutation checks, `pytest -W error`, expected values from plain Python | They caught real bugs in every phase |
| mypy on `tests/` | Turn on at the start of Phase 4 (`py.typed` + three small fixes) | Catches wrong test data early |
| Dependencies | Added in the phase that needs them: `lark` (4), `fastapi`, `uvicorn`, `jinja2`, `httpx` (6), `maxminddb` (8) | Nothing installed before it is understood |
| Docs | Agreed decisions move into the owning doc in Block 0 of each phase; `current-focus.md` and `session-log.md` at session end | Repo docs stay the one truth |
| Git | Commit each block locally on a working branch. **Push only at the end of a phase**, after `/security-review phase N` and its fixes, with Don's OK (Don, 2026-12-11); private repo only | One reviewed push per phase |
| Secrets | None: DB-IP Lite needs no key; a GeoLite2 key, if Don picks it, stays outside the SIEM (it only reads the downloaded file) | Existing rule |

## Decisions waiting for Don

Each row has a recommendation. Approving the plan approves every recommendation Don doesn't change.

| # | Decision | Recommendation | When needed |
| --- | --- | --- | --- |
| 1 | Archive name hash | Unzipped content; rejected files use the bytes on disk | Block 6 |
| 2 | DuckDB version | `duckdb>=2.0,<3`, as new Block 4b | Before Block 5 |
| 3 | Sample logs | Hand-written inside parser blocks, expected files before the parser | Blocks 7a to 8c |
| 4 | `cli.py` | Thin `argparse` layer; logic in `runner.py` | Blocks 9 and 10 |
| 5 | SSH double count | Keep both events; failure-counting hunts exclude `sshd_invalid_user` | Phase 4 |
| 6 | Parser bug during ingest | That record becomes a parse error, the rest is stored, exit 1 (P3-fix, Don 2026-12-11; was: leave the file in the inbox) | Block 9 |
| 7 | Search strictness | Errors for type mismatches, unknown fields, bad fixed values, `AND`+`OR` without brackets | Phase 4 |
| 8 | Detection windows | **SecOps-style hop windows (Don, 2026-12-10)**, hop 1 minute (ours: SecOps doesn't publish it) | Phase 5 |
| 9 | Notifications | None: alerts show in the command line and the pages; no SOAR | Phase 5 |
| 10 | GeoIP database | DB-IP Lite, fetched by `scripts/get_geoip.py` (any `.mmdb` works). **Don chose this, 2026-12-12** ("A helper script you run") | Phase 8 |
| 11 | Ingest-run history | Kept 90 days with its raw file, by `started_at` (`reprocess` reads both). **Don chose this, 2026-12-12** | Block 8.3 |

Next step after approval: Block 4b (the DuckDB pin), then "Build Block 5", whose plan is already agreed.
