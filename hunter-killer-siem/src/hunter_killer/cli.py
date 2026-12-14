"""The command line: `ingest`, `watch`, `reprocess`, `search`, `serve`, `listen`, `prune`,
`backup`, `detect`, `rules` and `alerts`.

Blocks 10a, 10b, 4.9, 6.5, 7.1e, 8.3, 8.4 and 5.8.

Rules (docs/architecture.md, "The command line and the runner"; build-plan.md, Block 10,
Don 2026-12-10):

- Built on `argparse` from the standard library: no extra dependency.
- `ingest` makes one pass over the inbox and prints one line per file, then a total.
- `watch` repeats that pass every `HK_INBOX_POLL_SECONDS` with ONE `InboxState`, so a file whose
  parser crashed is tried once, not every pass. A quiet pass prints nothing. Ctrl-C prints
  "stopped" and exits 0.
- `reprocess FILE` (10b) re-reads one archived file (a path, or a bare archive name) and replaces
  what was stored from it; it prints one line with what it deleted and what it saved.
- **Exit codes:** 0 = it worked (rejected files and parse errors are normal outcomes);
  1 = it worked, but something needs a look: a record hit a parser bug (ingest, P3-fix) or a
  stored row can't be read (search, P4-fix); 2 = the command could not run (a bad
  `HK_` setting, a locked database, a storage error). Errors are ONE plain line on stderr,
  never a stack trace. Parser bugs keep their full traceback in the log.
- Warnings and parser bugs reach the screen through `logging`, set up here (only the command
  line decides where log messages go; the modules just write to their loggers).
- `search QUERY --start T --end T [--json]` (Phase 4, Block 4.9; docs/architecture.md, "The
  `search` command"): one line per event, newest first, then a total; or one JSON document.
  Stored text is hostile, so nothing unprintable reaches the terminal: text output writes it as a
  visible escape, JSON escapes every non-ASCII character. A search that can't run exits 2. A stored
  row this version can't read is named on stderr with the `reprocess` command, and exits 1 (P4-fix).
- `serve` (Phase 6, Block 6.5; `api/serve.py`): the watcher and the web pages in one program, on
  `HK_API_HOST:HK_API_PORT`, and (Phase 7) the syslog listener on `HK_SYSLOG_HOST:HK_SYSLOG_PORT`.
  Ctrl-C prints "stopped" and exits 0; a port in use exits 2.
- `listen` (Phase 7, Block 7.1e): the syslog listener alone, writing inbox files, for use beside
  `watch`. It never opens the database (`watch` holds it). Ctrl-C or SIGTERM prints "stopped" and
  exits 0; a port in use exits 2.
- `prune` (Phase 8, Block 8.3; `storage/retention.py`): deletes what is older than
  `HK_RETENTION_DAYS` / `HK_RAW_RETENTION_DAYS` and prints one line saying what went. Exit 1 if a
  raw file could not be deleted (the log names it). `serve` runs the same thing once a day.
- `backup` (Phase 8, Block 8.4; `storage/backup.py`): writes `HK_BACKUP_DIR/hk-<UTC time>` and
  keeps the newest `HK_BACKUP_KEEP`. Exit 1 if an older backup could not be deleted; a backup that
  could not be written exits 2 and deletes nothing. `serve` runs it after each retention pass.
- `detect` (Phase 5, Block 5.8; `detect/engine.py`): one live run of every rule in `HK_RULES_DIR`.
  One line per rule, a line per new detection under it, then a total. `detect --rule NAME --start
  T --end T` is a retrohunt: that rule over the events whose event time is in the range; it never
  moves the rule's marker. Exit 1 if a rule file is broken or a rule failed.
- `rules`: loads every rule file and lists each rule with its last run, or the file's error with
  its line and column. Exit 1 if a file is broken.
- `alerts [--status open|closed]` lists alerts, newest activity first; `alerts close ID` closes one
  (closing is final). An unknown ID exits 2.
"""

import argparse
import asyncio
import contextlib
import json
import logging
import shlex
import signal
import sys
import time
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime

import duckdb
from pydantic import ValidationError

from hunter_killer.config import Settings, get_settings
from hunter_killer.detect import load_rules
from hunter_killer.detect import report as text
from hunter_killer.detect.engine import RuleOutcome, retrohunt, run_rules
from hunter_killer.display import SUMMARY, printable, summary
from hunter_killer.enrich.context import ContextFiles
from hunter_killer.ingest import Listener, readable_name
from hunter_killer.runner import (
    InboxState,
    ListenError,
    ParserBug,
    PassResult,
    ReprocessRefused,
    bind_listener,
    find_archived,
    ingest_once,
    reprocess_file,
    run_listener,
)
from hunter_killer.search import SearchError, UnreadableRow, read_time, search
from hunter_killer.storage import backup as backups
from hunter_killer.storage import retention
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.detections import close_alert, list_alerts, rule_runs
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import UdmEvent

PROG = "hunter-killer"
# A name for time.sleep that the tests can swap for a fake one, so `watch` runs in milliseconds.
_sleep = time.sleep


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command and return its exit code. `argv` None means the real command line."""
    args = _parser().parse_args(argv)  # bad usage: argparse prints it and exits with code 2
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        settings = get_settings()
    except ValidationError as error:
        return _fail(f"bad setting: {_first_problem(error)}")
    if args.command == "listen":  # before connect: listen never opens the database
        return _listen(settings)
    try:
        # backup_dir: the one folder SQL may write to, for `backup` and serve's daily backup.
        con = connect(settings.db_path, backup_dir=settings.backup_dir)
    except StorageError as error:  # DatabaseLockedError is a kind of StorageError
        return _fail(str(error))
    # try/finally: the `finally` part runs however the `try` part ends, so the database is
    # always closed cleanly, even after an error or Ctrl-C.
    try:
        create_schema(con)
        if args.command == "ingest":
            return _ingest(settings, con)
        if args.command == "reprocess":
            return _reprocess(settings, con, args.file)
        if args.command == "search":
            return _search(con, args)
        if args.command == "serve":
            return _serve(settings, con)
        if args.command == "prune":
            return _prune(settings, con)
        if args.command == "backup":
            return _backup(settings, con)
        if args.command == "detect":
            return _detect(settings, con, args)
        if args.command == "rules":
            return _rules(settings, con)
        if args.command == "alerts":
            return _alerts(con, args)
        return _watch(settings, con)
    except ReprocessRefused as error:
        return _fail(str(error))
    except SearchError as error:  # QueryError, QuerySyntaxError, TimeRangeError ...
        # The message can echo the query, so it is made printable and kept to one line.
        return _fail(printable(str(error)))
    except StorageError as error:
        # P4-fix: DuckDB's messages can run over several lines (LINE 1: ... and a ^ under the
        # place), so only the first line is printed, made printable like a search error.
        return _fail(printable(str(error).partition("\n")[0]))
    finally:
        con.close()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROG, description="Hunter-Killer home-lab SIEM")
    # Subcommands: the first word picks one, as in `git commit`. required=True: one is needed.
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")
    commands.add_parser("ingest", help="read every file in the inbox once, then exit")
    commands.add_parser("watch", help="keep reading the inbox every HK_INBOX_POLL_SECONDS")
    again = commands.add_parser("reprocess", help="read one archived file again, after a fix")
    again.add_argument("file", help="the archived file: a path, or just its name")
    hunt = commands.add_parser("search", help="run a UDM Search over the stored events")
    hunt.add_argument("query", help="""UDM Search text, such as 'principal.ip = "203.0.113.5"'""")
    # required=True turns an option into one that must be given; argparse names it if missing.
    hunt.add_argument("--start", required=True, help="first moment searched (included), ISO 8601")
    hunt.add_argument("--end", required=True, help="end of the range (not included), ISO 8601")
    # store_true: a flag with no value. Given, args.json is True; left out, False.
    hunt.add_argument("--json", action="store_true", help="print one JSON document")
    commands.add_parser(
        "serve", help="watch the inbox, serve the search pages and receive syslog, until Ctrl-C"
    )
    commands.add_parser("listen", help="receive syslog into the inbox (use beside watch)")
    commands.add_parser(
        "prune", help="delete events and raw files older than the retention settings"
    )
    commands.add_parser("backup", help="write a backup of the database to HK_BACKUP_DIR")
    detect = commands.add_parser(
        "detect", help="run every rule once; with --rule, run one rule over a past time range"
    )
    detect.add_argument("--rule", help="retrohunt: the rule's name (needs --start and --end)")
    detect.add_argument("--start", help="retrohunt: first event time read (included), ISO 8601")
    detect.add_argument("--end", help="retrohunt: end of the range (not included), ISO 8601")
    commands.add_parser("rules", help="load every rule file and list the rules or their errors")
    alerts = commands.add_parser("alerts", help="list alerts, or close one: alerts close ID")
    # choices: argparse refuses any other value and names the ones it takes.
    alerts.add_argument("--status", choices=("open", "closed"), help="only alerts with it")
    # A second level of subcommands, not required: `alerts` alone lists, `alerts close 3` closes.
    actions = alerts.add_subparsers(dest="action", metavar="action")
    close = actions.add_parser("close", help="close one alert (final)")
    # type=int: argparse turns the text into a whole number, or stops with a usage error.
    close.add_argument("alert_id", type=int, help="the alert's number, as alerts lists it")
    return parser


def _ingest(settings: Settings, con: duckdb.DuckDBPyConnection) -> int:
    result = ingest_once(settings, con, state=InboxState())
    _report(result, settings)
    # any() is True if at least one file in the pass hit a parser or splitter bug (P7X-fix).
    return 1 if any(file.parser_bugs or file.splitter_bug for _, file in result.files) else 0


def _prune(settings: Settings, con: duckdb.DuckDBPyConnection) -> int:
    # datetime.now(UTC): the clock read in UTC, so a cut-off never depends on the local time zone.
    result = retention.prune(con, settings, now=datetime.now(UTC))
    print(retention.describe(result))
    return 1 if result.file_failures else 0


def _backup(settings: Settings, con: duckdb.DuckDBPyConnection) -> int:
    # A backup that can't be written raises BackupError, a StorageError: main() prints it, exit 2.
    result = backups.backup(con, settings, now=datetime.now(UTC))
    print(backups.describe(result))
    return 1 if result.failures else 0


def _detect(settings: Settings, con: duckdb.DuckDBPyConnection, args: argparse.Namespace) -> int:
    hunt = (args.rule, args.start, args.end)
    if any(part is not None for part in hunt) and None in hunt:
        return _fail("detect: --rule, --start and --end go together (a retrohunt)")
    rules = load_rules(settings.rules_dir)
    for error in rules.errors:
        print(text.load_error_line(error))
    now = datetime.now(UTC)
    if args.rule is not None:
        found = [rule for rule in rules.rules if rule.name == args.rule]
        if not found:
            shown = printable(args.rule)
            return _fail(f"detect: no rule named {shown} loaded from {settings.rules_dir}")
        start, end = read_time("start", args.start), read_time("end", args.end)
        try:
            outcome = retrohunt(con, found[0], settings, start=start, end=end, now=now)
        except ValueError as error:  # no time zone, or the end not after the start
            return _fail(f"detect: {error}")
        _report_rule(outcome)
        return 1 if outcome.error or rules.errors else 0
    if rules.folder_missing:
        print(f"no rules: {settings.rules_dir} does not exist (HK_RULES_DIR)")
        return 0
    outcomes = run_rules(con, rules, settings, now=now)
    for outcome in outcomes:
        _report_rule(outcome)
    stored = sum(o.stored.detections for o in outcomes if o.stored is not None)
    opened = sum(o.stored.new_alerts for o in outcomes if o.stored is not None)
    failed = sum(1 for o in outcomes if o.error is not None)
    print(
        f"{text.plural(len(outcomes), 'rule')} run, {text.plural(stored, 'new detection')}, "
        f"{text.plural(opened, 'new alert')}, {failed} failed"
    )
    return 1 if failed or rules.errors else 0


def _report_rule(outcome: RuleOutcome) -> None:
    """One line for a rule's run, then one line for each detection it stored."""
    if outcome.error is not None:
        print(f"{outcome.rule}: failed: {printable(outcome.error)}")
    elif outcome.stored is None or not outcome.stored.detections:
        print(f"{outcome.rule}: nothing new")
    else:
        print(
            f"{outcome.rule}: {text.plural(outcome.stored.detections, 'new detection')} "
            f"({text.plural(outcome.stored.new_alerts, 'new alert')})"
        )
    if outcome.note is not None:  # a limit cut the run short; what it found still counts
        print(f"  {printable(outcome.note)}")
    if outcome.stored is None:
        return
    # A failed live run can still have stored its earlier batches: they are listed too.
    alert_of = dict(outcome.stored.stored)
    for detection in outcome.detections:
        if detection.detection_id in alert_of:
            print("  " + text.detection_line(detection, alert_of[detection.detection_id]))


def _rules(settings: Settings, con: duckdb.DuckDBPyConnection) -> int:
    rules = load_rules(settings.rules_dir)
    if rules.folder_missing:
        print(f"no rules: {settings.rules_dir} does not exist (HK_RULES_DIR)")
        return 0
    runs = rule_runs(con)
    for rule in sorted(rules.rules, key=lambda r: r.name):
        print(text.rule_line(rule, runs.get(rule.name)))
    for error in rules.errors:
        print(text.load_error_line(error))
    print(
        f"{text.plural(len(rules.rules), 'rule')} loaded, "
        f"{text.plural(len(rules.errors), 'file')} with errors"
    )
    return 1 if rules.errors else 0


def _alerts(con: duckdb.DuckDBPyConnection, args: argparse.Namespace) -> int:
    if args.action == "close":
        result = close_alert(con, args.alert_id, now=datetime.now(UTC))
        if result == "unknown":
            return _fail(f"alerts: no alert #{args.alert_id}")
        print(f"alert #{args.alert_id} {result}")
        return 0
    found = list_alerts(con, status=args.status)
    for alert in found:
        print(text.alert_line(alert))
    print(text.plural(len(found), "alert"))
    return 0


def _watch(settings: Settings, con: duckdb.DuckDBPyConnection) -> int:
    seconds = settings.inbox_poll_seconds
    print(f"watching {settings.inbox_dir} every {seconds} seconds; Ctrl-C stops")
    state = InboxState()  # one memory for the whole watch
    try:
        while True:
            result = ingest_once(settings, con, state=state)
            if result.files:  # a quiet pass prints nothing
                _report(result, settings)
            _sleep(seconds)
    except KeyboardInterrupt:  # Ctrl-C raises KeyboardInterrupt in the running code
        print("stopped")
        return 0


def _serve(settings: Settings, con: duckdb.DuckDBPyConnection) -> int:
    url_host = f"[{settings.api_host}]" if ":" in settings.api_host else settings.api_host

    def started() -> None:  # called once the server is listening
        web = f"http://{url_host}:{settings.api_port}/"
        print(
            f"serving {web}, syslog on {_syslog_address(settings)} and watching "
            f"{settings.inbox_dir} every {settings.inbox_poll_seconds} seconds; Ctrl-C stops",
            flush=True,
        )

    def report(result: PassResult) -> None:
        if result.files:  # a quiet pass prints nothing, as in `watch`
            _report(result, settings)

    # Imported here, not at the top: the web libraries load only for `serve`, so the other
    # commands start as fast as before.
    from hunter_killer.api.serve import ServeError, serve

    try:
        # asyncio.run starts an event loop, runs serve() until it ends, then closes the loop.
        asyncio.run(serve(con, settings, report=report, started=started))
    except ServeError as error:
        return _fail(str(error))
    print("stopped")
    return 0


def _listen(settings: Settings) -> int:
    try:
        listener = bind_listener(settings)  # the ports first: in use is one line and exit 2
    except ListenError as error:
        return _fail(str(error))
    folder = settings.inbox_dir / "NIX_SYSTEM"
    print(
        f"listening for syslog on {_syslog_address(settings)} (UDP and TCP), writing {folder}; "
        "Ctrl-C stops",
        flush=True,
    )
    try:
        asyncio.run(_listen_until_stopped(listener))
    except Exception as error:  # noqa: BLE001 - one line on screen; the traceback goes to the log
        # P7-fix: the listener was closed on the way out; say so plainly and exit 2, like serve.
        logging.getLogger(__name__).exception("the syslog listener failed")
        return _fail(f"the syslog listener stopped ({error}); listen stopped too")
    print("stopped")
    return 0


async def _listen_until_stopped(listener: Listener) -> None:
    """Run the listener until Ctrl-C (SIGINT) or SIGTERM; both close it cleanly."""
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    wanted = (signal.SIGINT, signal.SIGTERM)
    for sig in wanted:
        # add_signal_handler: the signal sets `stop` on the event loop instead of raising
        # KeyboardInterrupt in whatever code runs. Not on Windows (NotImplementedError).
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop.set)
    try:
        await run_listener(listener, stop)
    finally:
        for sig in wanted:
            with contextlib.suppress(NotImplementedError, RuntimeError):
                loop.remove_signal_handler(sig)


def _syslog_address(settings: Settings) -> str:
    host = settings.syslog_host
    return f"[{host}]:{settings.syslog_port}" if ":" in host else f"{host}:{settings.syslog_port}"


def _reprocess(settings: Settings, con: duckdb.DuckDBPyConnection, file: str) -> int:
    path = find_archived(file, settings)
    try:
        result = reprocess_file(
            path,
            settings=settings,
            con=con,
            started_at=datetime.now(UTC),
            enrichment=ContextFiles().refresh(settings),  # Phase 8: as a pass would enrich it
        )
    except ParserBug as bug:
        # The old rows stay. The full traceback goes to the log; the screen gets one line.
        logging.getLogger(__name__).exception("%s", bug)
        print(f"{PROG}: {bug}; the stored rows were not changed", file=sys.stderr)
        return 1
    saved = result.saved
    print(
        f"{path.name}: replaced {_plural(result.deleted_events, 'event')} and "
        f"{_plural(result.deleted_errors, 'parse error')}; now {saved.stored} stored, "
        f"{saved.duplicates} duplicates, {saved.failed} failed"
    )
    return 0


def _search(con: duckdb.DuckDBPyConnection, args: argparse.Namespace) -> int:
    start, end = read_time("start", args.start), read_time("end", args.end)
    result = search(con, args.query, start, end)
    if args.json:
        # ensure_ascii=True writes every non-ASCII character as a \u escape, so even control
        # characters pydantic leaves as they are can't reach the terminal.
        print(json.dumps(result.document(), ensure_ascii=True, allow_nan=False, indent=2))
    else:
        for event in result.events:
            print(_line(event))
        total = _plural(len(result.events), "event")
        if result.capped:
            print(f"{total} shown; more matched. Narrow the time range or the query.")
        else:
            print(total)
    _report_unreadable(result.unreadable)
    # Exit 1, as for ingest's parser bugs: the search worked, but something needs Don's attention.
    return 1 if result.unreadable else 0


def _report_unreadable(rows: tuple[UnreadableRow, ...]) -> None:
    """One line per archived file on stderr, naming the `reprocess` command that repairs it."""
    # Counter counts how many rows came from each file; sorted() gives a fixed order by name.
    for name, count in sorted(Counter(row.source_file for row in rows).items()):
        # The name is stored text: make it printable, then quote it (shlex.quote) if the shell
        # would split it, so the command can be copied as it is.
        shown = shlex.quote(printable(name))
        events = "1 stored event" if count == 1 else f"{count} stored events"
        print(
            f"{PROG}: {events} from {shown} can't be read by this version; "
            f"run: {PROG} reprocess {shown}",
            file=sys.stderr,
        )


def _line(event: UdmEvent) -> str:
    """One search result: time, event type, then `path=value` for each summary field it has."""
    moment = event.metadata.event_timestamp.astimezone(UTC).isoformat().removesuffix("+00:00")
    parts = [moment + "Z", event.metadata.event_type.value]
    for path, values in zip(SUMMARY, summary(event), strict=True):
        if values:  # an empty list means the event doesn't have this field: leave it out
            parts.append(path + "=" + ",".join(_show(value) for value in values))
    return " ".join(parts)


def _show(value: str) -> str:
    """One stored value as it appears on a search line: escaped, and quoted if it needs it."""
    # Backslashes are doubled FIRST, so a stored \x1b (four characters) can't look like an
    # escaped ESC.
    shown = printable(value.replace("\\", "\\\\"))
    # Quote a value that would blur the line: a space or comma (the separators), a quote, or
    # nothing at all.
    if value == "" or any(ch in value for ch in ' ",'):
        return '"' + shown.replace('"', '\\"') + '"'
    return shown


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def _report(result: PassResult, settings: Settings) -> None:
    """One line per file, then a total."""
    counts = {"read": 0, "rejected": 0, "later": 0}
    for path, file in result.files:
        # readable_name: a byte that is not UTF-8 is printed as `\xff` text, never a crash (P3-fix).
        shown = readable_name(path.relative_to(settings.inbox_dir).as_posix())
        if file.status == "ok":
            counts["read"] += 1
            bugs = f", {_plural(file.parser_bugs, 'parser bug')} (see the log)"
            print(
                f"{shown}: ok, {file.stored} stored, {file.duplicates} duplicates, "
                f"{file.failed} failed{bugs if file.parser_bugs else ''}"
            )
        elif file.status == "skipped":
            counts["read"] += 1
            print(f"{shown}: skipped (CloudTrail digest), archived unread")
        elif file.status == "rejected":
            counts["rejected"] += 1
            if file.splitter_bug:
                print(f"{shown}: rejected (splitter bug, see the log)")
            else:
                print(f"{shown}: rejected, see ingest_runs for the reason")
        elif file.status == "not_settled":
            counts["later"] += 1
            print(f"{shown}: still changing, left for the next pass")
        else:  # unreadable (P3-fix): no permission or another OS error, remembered until it changes
            counts["later"] += 1
            print(f"{shown}: can't be read, left in the inbox (see the log)")
    files = "file" if counts["read"] == 1 else "files"
    read, rejected, later = counts["read"], counts["rejected"], counts["later"]
    print(f"{read} {files} read, {rejected} rejected, {later} left for later")


def _first_problem(error: ValidationError) -> str:
    """The first problem pydantic found, as one line. Our validators name the HK_ variable."""
    problem = error.errors()[0]
    message = str(problem["msg"]).removeprefix("Value error, ")
    if problem["loc"]:  # loc is where the problem is, such as ("max_file_mb",)
        name = f"HK_{str(problem['loc'][0]).upper()}"
        if name not in message:
            message = f"{name}: {message}"
    return message


def _fail(message: str) -> int:
    print(f"{PROG}: {message}", file=sys.stderr)  # file=sys.stderr: the error stream
    return 2
