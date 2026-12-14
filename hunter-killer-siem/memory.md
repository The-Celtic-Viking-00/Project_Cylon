# memory.md: Hunter-Killer SIEM project memory

> **This is the index. Read it first, every session.**
> It does not hold the knowledge itself. It points to the files that do.
> Every file under "Read in full" must be read completely before any work starts.
> **At every code junction, re-read `docs/grounding.md`** (before each block of code, after it, and before the next).
> **Read `docs/build-plan.md` before every turn and before any coding decision.** It is the agreed map of every
> remaining block; if code would differ from it, stop and ask Don.
> **At the start of every round, invoke all three persona skills** (Don, 2026-12-10), each with the Skill tool:
> `anthropic-skills:python-security-platform-architect`, `anthropic-skills:google-secops-engineer`,
> `anthropic-skills:udm-yaral-language-expert`.

Last updated: 2026-12-12

---

## Project brief (what Don asked for)

From the founding claude.ai chat "Google SecOps SIEM project" (2026-12-05):

- A **lightweight but fully functional SIEM** modeled on Google SecOps, running in Don's **AWS home lab**. **No SOAR.**
- **Scope:** detection rules were removed 2026-12-11 and **restored by Don 2026-12-12** ("build phase 5 and add the
  detection and yaral"): Phase 5 (YARA-L subset, detections, alerts) is built after Phase 8. Still no SOAR.
- **Scope (Don, 2026-12-05): we only program the SIEM.** No building, configuring or checking AWS lab infrastructure
  (trails, buckets, budgets, EC2). The SIEM must *read* AWS log formats, and we test it with sample logs.
- Written in **Python**, built **modularly** in **VS Code**. Home project: **no ADRs, nothing formal**.
- `/cylon-start` brings in all three experts. Each one reads this file, then every file it points to.
- `/security-review [phase N | block X]` (Don, 2026-12-11): read-only security review (ruff, bandit, mypy,
  pip-audit, coverage, hostile-input probes, Hypothesis + Atheris fuzzing, end-to-end proof), mapped to the OWASP Top 10; ends with a fix block plan.
- **Memory stays lean:** only current files are listed; replaced files are **deleted**, so the agents aren't overloaded.
- "Reg2" in Don's original request means **YARA-L 2.0**. UDM is the schema, UDM Search is the query syntax, YARA-L is SecOps's rule language (a subset runs here, Phase 5).
- Personas are experts *at the level of* SecOps's builders, never "the creator". They never invent Google-internal facts.

**Where we are:** Phase 0 (Plan) and Phase 1 (UDM core) finished 2026-12-05; Phase 2 (Storage) finished 2026-12-08.
Then **Phase 3 (First parsers + ingest)**: Blocks 0-4 and 4b (DuckDB pin) done; Block 5 (CloudTrail splitter) done 2026-12-10;
Block 6 (archive and reject moves) done 2026-12-10;
Block 7a.1 (`parsers/common.py`) done 2026-12-10;
Block 7a.2 (CloudTrail metadata, time, event types) done 2026-12-10;
Block 7b (CloudTrail: who did it) done 2026-12-10;
CloudTrail `errorCode` settled (denials `BLOCK`, other errors `FAIL`); Block 7c.1 done 2026-12-10; Block 7c.2 (resources, `additional`) done 2026-12-10;
Block 7c.3 (file-level CloudTrail samples) done 2026-12-10;
Block 8a (NIX_SYSTEM header) done 2026-12-10;
Block 8b (sshd messages) done 2026-12-10;
Block 8c (pam, sudo, repeats, sshd-session) done 2026-12-10;
Block 9 split in 9a/9b; 9a (`ingest_file`) done 2026-12-10; 9b (`ingest_once`) done 2026-12-10; Block 10 split in 10a/10b; 10a (`ingest`, `watch`) done 2026-12-10; 10b (`reprocess`) done 2026-12-10; Block 11 (closing check) done and agreed by Don 2026-12-10: **Phase 3 finished 2026-12-10.**
Now: **Phase 4 (UDM Search)**: Block 4.0 (settle search rules, docs only) done and agreed 2026-12-10; Block 4.1 (field map, `search/fields.py`) done and agreed 2026-12-10; Block 4.2 (grammar, `search/parse.py`) done and agreed 2026-12-10; Block 4.3 (checked query, `search/check.py`) done 2026-12-11; Block 4.4 (first SQL, `search/sql.py`) done 2026-12-11; Block P1-fix (Phase 1 security fixes) done 2026-12-11; Block 4.5 (lists, numbers) done 2026-12-11; Block 4.6 (regex) done 2026-12-11; Block 4.7 (NOT) done 2026-12-11; Block 4.8 (`search()`) done 2026-12-11; Block 4.9 (`search` command) done 2026-12-11; Block 4.10 (closing check) done 2026-12-11: **Phase 4 built**. Phase 2 security review + Block P2-fix done 2026-12-11. Phase 3 security review + Block P3-fix done 2026-12-11. Phase 4 security review + Block P4-fix done 2026-12-11; **Phase 4 pushed 2026-12-11**. **Phase 6** (search page, health, `serve`): Blocks 6.0 to 6.6 built 2026-12-11, each with its block review; Phase 6 security review + Block P6-fix done 2026-12-11; **Phase 6 pushed 2026-12-11**. Now: **Phase 7** (syslog listener, `AWS_VPC_FLOW`): Block 7.0 (settle, settings) done 2026-12-11; Blocks 7.1a (`<PRI>`), 7.1b (RFC 5424), 7.1c (spool), 7.1d (receivers), 7.1e (wiring), 7.2a (VPC splitter), 7.2b (VPC parser), 7.2c (VPC wiring, samples) done 2026-12-11/12; Block 7.3 (closing check) done 2026-12-12: **Phase 7 built**. WINEVTLOG addition (Don, 2026-12-12): Block 7.4 (settle) done; Block 7.5a (`split_json_lines`, `ingest/strict_json.py`) done; Block 7.5b (`parse_winevtlog`: every record, logins) done; Block 7.5c (processes, accounts, groups, log wipe, services) done; Block 7.5d (runner wiring, seven samples) done; Block 7.6 (closing check with Windows hunts) done: **WINEVTLOG built**. Phase 7 security review + Block P7-fix done 2026-12-12; second review (WINEVTLOG included) + Block P7W-fix done 2026-12-12; **Phase 7 pushed 2026-12-12**. Event XML addition (Don chose "Both", 2026-12-12): Block 7.7 (settle, `defusedxml`) done; Block 7.8a (`split_event_xml`, `ingest/eventxml.py`) done; Block 7.8b (runner wiring, four XML samples) done; Block 7.9 (closing check, XML hunt) done: **event XML built**. Third Phase 7 review + Block P7X-fix (deep-nesting crash, nested values, name clashes, splitter-bug backstop in the runner) done 2026-12-12; **Phase 7 pushed 2026-12-12**. Now: **Phase 8** (enrich and harden, planned 2026-12-12, same cadence as Phases 6 and 7): Block 8.0 (settle, settings) done; Blocks 8.1a (geo and asset fields), 8.1b (GeoIP lookup), 8.1c (runner wiring, credit line), 8.2 (asset CSV), 8.3 (retention, `prune`), 8.4 (backups) done, each with its block review; Block 8.5 (closing check) done 2026-12-12: **Phase 8 built**. Phase 8 security review + Block P8-fix done 2026-12-12; **Phase 8 pushed 2026-12-12**. Then **Phase 5 restored** (Don, 2026-12-12: "build phase 5 and add the detection and yaral"): Blocks 5.0 (settle, YARA-L subset, `rules/`), 5.1 (rule loader), 5.2 (detections and alerts store), 5.3-5.7 (engine), 5.8 (`detect`, `rules`, `alerts` commands), 5.9 (rule loop in `serve`, alert and rule pages), 5.10 (closing check) built; Phase 5 security review + Block P5-fix (calendar-edge clamp, batches with `rule_runs.last_event_id`, 100 detections per group per batch, cap 25,000, printable log lines, missing events marked on alerts) done 2026-12-12: **Phase 5 built and pushed 2026-12-12** (Don's OK on a card). Then Block 8.6 (Don, 2026-12-12, "A helper script you run"): `scripts/get_geoip.py` downloads DB-IP Lite; decision 10 settled as DB-IP Lite; pushed 2026-12-12 (Don's OK). See `docs/current-focus.md`.

## Read in full (active files)

| # | File | What it holds | Owner |
|---|------|---------------|-------|
| 0 | `docs/build-plan.md` | **Every remaining step, module by module, with decision, alternatives and why. Read before every turn and any coding decision** | all |
| 1 | `CLAUDE.md` | Project rules, team, how we work | all |
| 2 | `docs/grounding.md` | **The slow, block-by-block build loop. Re-read at every code junction** | all |
| 3 | `docs/current-focus.md` | **What we are doing right now** and the next step | all |
| 4 | `docs/architecture.md` | How the SIEM is built, module by module | python-architect |
| 5 | `docs/roadmap.md` | Phases, and what "done" means for each one | all |
| 6 | `docs/conventions.md` | Coding style and how to explain things to Don | python-architect |
| 7 | `docs/udm-subset.md` | The UDM fields and event types this SIEM supports | udm-yaral-expert |
| 8 | `docs/log-sources.md` | Log formats the SIEM reads, their labels and samples | secops-engineer |
| 9 | `docs/session-log.md` | The last 5 sessions (short) | all |

## Read only when the task needs it (reference files)

| File | When to read it |
|------|-----------------|
| `docs/secops-differences.md` | Learning how real Google SecOps differs from this SIEM, stage by stage |
| `src/hunter_killer/<module>/__init__.py` | Working on that module: its docstring is the module's contract |
| `src/hunter_killer/udm/` (`enums.py`, `event_id.py`, `models.py`) | The UDM core from Phase 1: fixed lists, the event ID recipe, the event model |
| `src/hunter_killer/ingest/raw.py`, `src/hunter_killer/parsers/errors.py` | Phase 3 hand-off types: `RawLog` (one record) and `ParseError` (an unreadable record) |
| `src/hunter_killer/ingest/files.py` | `read_file`: one inbox file as bytes (gzip by its first two bytes, size cap while unzipping); `FileRejected` for oversize or broken gzip; `NotRegularFile` for pipes and devices (P3-fix) |
| `src/hunter_killer/parsers/cloudtrail.py` | CloudTrail parser: `event_type_for` (5 rules), `parse_cloudtrail` (metadata and time in 7a.2; who and login details in 7b; rest in 7c) |
| `src/hunter_killer/parsers/nix_system.py` | Syslog parser: `read_header` (classic + ISO, year rule), `parse_nix_system(raw, *, tz=UTC)` (header 8a; sshd rules 8b; pam, sudo, repeats, sshd-session 8c) |
| `src/hunter_killer/parsers/vpc_flow.py` | VPC Flow parser: `parse_vpc_flow` (7.2b: `NETWORK_CONNECTION` or `GENERIC_EVENT`, `start` epoch, ports left out for ICMP, `sent_*`, ACCEPT/REJECT, flow-direction, the rest to `additional`) |
| `src/hunter_killer/runner.py` | The runner: `ingest_file` (9a: one file, settle, read, digest, split, parse, save, archive); `ingest_once` + `InboxState` (9b: walk the inbox, warnings once, regular files only, unreadable-file memory; a parser bug costs one record, P3-fix); `reprocess_file`, `find_archived` (10b); `bind_listener`, `run_listener`, `ListenError` (7.1e); `_split` has one branch per readable log type (7.2c: + `AWS_VPC_FLOW`) |
| `src/hunter_killer/search/fields.py` | The search field map (4.1): `FIELDS` (every searchable path, built from the model: kind, list flag, JSON path, promoted column), `additional_field`, `find_field` |
| `src/hunter_killer/search/grammar.lark`, `search/parse.py` | The search grammar (4.2): `parse_query` -> `Comparison`/`And`/`Or`/`Not` tree, `QuerySyntaxError` with line and column |
| `src/hunter_killer/search/check.py`, `search/errors.py` | Checking a query (4.3): `check_query` -> `Compare`/`And`/`Or`/`Not` with field-map entries; limits 10,000 chars / 32 levels / 20 regexes, lone surrogates refused (P4-fix); `SearchError` base for every search error |
| `src/hunter_killer/search/sql.py` | Checked query to SQL (4.4-4.7): `to_where` -> `Where(sql, params)`; `coalesce(..., false)` per comparison; lists, numbers, regex, NOT |
| `src/hunter_killer/search/run.py` | Running a search (4.8): `search(con, text, start, end)` -> `SearchResult(events, capped, unreadable)`, newest first, start in / end out, cap from `HK_MAX_SEARCH_RESULTS` (at most 100,000); rows that no longer read become `UnreadableRow`s (P4-fix); `TimeRangeError` |
| `src/hunter_killer/cli.py`, `__main__.py` | Command line: `main(argv)`; `ingest`, `watch` (10a), `reprocess` (10b), `search` (4.9: lines or `--json`, unprintables escaped), `serve` (6.5), `listen` (7.1e: no database); exit codes 0/1/2 |
| `tests/samples/<LOG_TYPE>/`, `tests/test_parsers_samples.py` | Raw samples with hand-written `.udm.json` (and `.errors.json` when errors are expected); the shared sample test |
| `src/hunter_killer/parsers/common.py` | `base_metadata(raw)` (id, log_type, ingested time from the `RawLog`), `to_event(raw, fields)` (pydantic refusal -> `ParseError`), `PARSERS` registry |
| `src/hunter_killer/ingest/archive.py` | `archive_name`, `archive_file` (re-gzip into `archive/`, content-hash name), `reject_file` (bytes as they are into `rejected/`); temp file + `os.replace`, inbox deleted last; `readable_name` writes non-UTF-8 name bytes as `\xff` (P3-fix) |
| `src/hunter_killer/ingest/cloudtrail.py` | `split_cloudtrail`: a CloudTrail file's bytes into one `RawLog` per `Records` entry (canonical JSON, strict); `is_cloudtrail_digest` for digest paths |
| `src/hunter_killer/ingest/spool.py` | Phase 7: `Spool` (listener messages into a hidden `.spool-` inbox file, renamed in as `listener-<minute>Z-<n>.log`), `escape` (control bytes as `#ooo`), `recover_spools` |
| `src/hunter_killer/ingest/listener.py` | Phase 7: `Framer` (RFC 6587 framing, bytes in, messages out), `TokenBucket` (rate cap), `Listener` (UDP and TCP sockets into the spool; counts logged once a minute) |
| `src/hunter_killer/ingest/vpcflow.py` | Phase 7: `split_vpc_flow` (VPC Flow text file: header names the columns, one canonical-JSON record per row, NODATA/SKIPDATA skipped, Parquet refused) |
| `src/hunter_killer/ingest/jsonlines.py`, `ingest/strict_json.py` | Phase 7 (WINEVTLOG): `split_json_lines` (one NXLog JSON object per line, canonical JSON); `strict_json` (duplicate keys, NaN and huge numbers refused) |
| `src/hunter_killer/ingest/eventxml.py` | Phase 7 (event XML): `split_event_xml` / `split_winevtlog` (picks JSON lines or XML per file); defusedxml, DTDs refused; nested values as dotted names, attributes as `path@attr`; depth guards (P7X-fix) |
| `src/hunter_killer/parsers/winevtlog.py` | Phase 7: `parse_winevtlog` (logins, processes, accounts, groups, log wipe, services; the rest `GENERIC_EVENT`) |
| `src/hunter_killer/ingest/lines.py` | `split_lines`: a line file's bytes into `RawLog`s, `RecordError`s for oversize lines, and a count of skipped blank lines |
| `design/mockup/` | UI mockup (2026-12-12, not built): CYLON banner with scanner orb, UDM Search and alert screens; living copy https://claude.ai/artifact/PcBBZVdJcf5MpBXMkCY1z8 |
| `scripts/get_geoip.py` | Block 8.6: downloads this month's DB-IP Lite city and ASN `.mmdb` files into `data/geoip/` (HTTPS only, capped, checked with `open_database`, renamed into place) and prints the two `HK_` lines; run by hand, never imported by the SIEM |
| `src/hunter_killer/config.py` | Settings: `HK_DB_PATH` (Phase 1), the eight Phase 3 settings, `HK_MAX_SEARCH_RESULTS` (4.8) and the four Phase 6 server settings (6.0) and the four Phase 7 listener settings (7.0) and the seven Phase 8 settings (8.0: GeoIP, ASN, assets, retention, backups), with start-up checks |
| `src/hunter_killer/api/` | Phase 6: the web side. `static/htmx.min.js` (HTMX 2.0.11, pinned SHA-256 in `tests/test_api_static.py`) |
| `src/hunter_killer/api/db.py`, `api/health.py` | `Database` (6.1: the one owner of the connection while `serve` runs; reads on their own cursor, 2 at once, time limit; one writer) and `ingestion_health` (6.2) |
| `src/hunter_killer/api/app.py`, `api/pages.py`, `api/templates/` | `create_app` (6.3: JSON API and the request guards) and the search, event and health pages (6.4) |
| `src/hunter_killer/api/serve.py`, `src/hunter_killer/display.py` | `serve` (6.5: watcher + uvicorn, signals, header deadline; 7.1e: + the syslog listener); `printable`, `visible`, `summary`, `flatten` shared by the pages and the command line |
| `src/hunter_killer/detect/` (`grammar.lark`, `rules.py`, `values.py`, `engine.py`, `report.py`), `storage/detections.py`, `api/alerts.py` | Phase 5: `load_rule`/`load_rules` (5.1: YARA-L subset to a checked `Rule`); `read_values`; `correlate`, `run_rule` (batches, P5-fix), `run_rules`, `retrohunt`; `record`, alerts, `rule_runs` marker (ingest time + event ID); the alert and rule API and pages |
| `src/hunter_killer/storage/` (`connection.py`, `schema.py`, `rows.py`, `writer.py`, `runs.py`, `reader.py`) | Phase 2 storage (done): `connect()` opens DuckDB in UTC with clear errors; `create_schema()` makes the three tables; `event_row()` turns a `StoredEvent` into a row; `write()` stores events and counts inserted/skipped; `save_file()` saves a whole file in one transaction; `replace_file()` deletes and re-saves one file for `reprocess`; `query()` runs one parameterized SELECT, always rolled back (P2-fix); `runs.py` has the parse-error and run records |
| `tests/` | One test file per area (`test_udm_*.py`, `test_config.py`, `test_storage_*.py`,
`test_ingest_*.py`, `test_parsers_*.py`, `test_runner*.py`, `test_cli.py`, `test_cli_prune.py`, `test_cli_backup.py`, `test_reprocess.py`, `test_phase3_closing.py`, `test_search_*.py`, `test_cli_search.py`, `test_phase4_closing.py`, `test_api_*.py`, `test_phase6_closing.py`, `test_phase7_closing.py`, `test_storage_p2fix.py`, `test_p3fix.py`, `test_p4fix.py`, `test_p6fix.py`, `test_p7fix.py`, `test_phase8_closing.py`, `test_p8fix.py`); read the one for the code you change |

## The team

- Project agents (`.claude/agents/`): `python-architect`, `secops-engineer`, `udm-yaral-expert`.
- They are trimmed, project-specific versions of Don's global skills `python-security-platform-architect`,
  `google-secops-engineer` and `udm-yaral-language-expert`. Use those for deeper questions outside this project.

## Memory health (open items, clear each one when fixed)

None open. (Tests: see `docs/current-focus.md`, checked after every block; ruff and mypy on `src` clean.)

Git: the project has its own repo (`main`), pushed to the **private** GitHub repo
`https://github.com/REDACTED-OWNER/hunter-killer-siem` (`origin`, created 2026-12-08). **Push only at the end of a phase** (Don, 2026-12-11): blocks are committed
locally; when the phase is complete and `/security-review phase N` is done, ask Don, then push everything.

---

## Memory hygiene rules (keep the agents from overload)

1. **This file stays short:** under about 120 lines. It is an index, not a notebook.
2. **One truth per topic.** When a document is replaced, **delete the old file** and update its row here. No `v2`, `old`, `backup` or `archive` copies; git history keeps the past.
3. **`docs/current-focus.md` is rewritten, not appended.** It always shows only the current phase, the current task and the next step.
4. **`docs/session-log.md` keeps the last 5 entries only.** Delete the oldest when adding a new one.
5. **Every file listed above must still exist.** If a pointer is dead, fix the pointer or remove the row in the same session.
6. **New file?** Add a row here in the same change, or it does not exist for the team.
7. **Update "Last updated"** at the top whenever this file changes.

## Retired files

None yet. (When a file is deleted, do not list it here; just remove its row above.)
