"""The runner: one inbox file in, events and parse errors saved, the file archived. Block 9a.

Rules (docs/architecture.md, "How data moves" and "Hand-off between ingest and parsers";
build-plan.md, Block 9, split into 9a and 9b by Don 2026-12-10):

- The runner lives here, beside the command line, because it calls both `ingest` and `parsers`,
  and `ingest` must never import `parsers`.
- `ingest_file` reads ONE file, in this order:
  1. **Settled?** The file's modified time must be at least `HK_INBOX_SETTLE_SECONDS` before the
     run started, or the file is left alone for now (a copy may still be in progress).
  2. **Read** with the `HK_MAX_FILE_MB` cap. An unreadable file (`FileRejected`) moves to
     `rejected/` and gets a `rejected` run row with the reason. The move comes first here: the
     rejected name holds the hash of the bytes on disk, known only once they are copied.
  3. **Digest?** A CloudTrail digest (spotted on the path below the log-type inbox folder) is an
     integrity file, not events: a `skipped` run row, then it is archived unread.
  4. **Split, then parse** every record. Splitter errors and `ParseError`s become parse-error
     rows with the record's text as the excerpt. The syslog parser gets `tz=HK_SYSLOG_TZ`
     (Don, 2026-12-10), and so does the Windows event parser, for NXLog's zone-less times.
  5. **Save, then archive.** Events, parse errors and the run row are saved in one transaction;
     only then does the file move to `archive/`. A crash in between leaves the file in the inbox,
     and reading it again skips every event as a duplicate.
- Every row carries the **archive name** as `source_file`, so `reprocess` can find them later.
- `received_at` is the run's start time, one time per file, so reading the same file twice gives
  equal events.
- **A parser bug** (anything a parser raises other than `ParseError`) costs that one record, not
  the file (P3-fix, Don 2026-12-11, choice C; until then the whole file stayed in the inbox, and
  one hostile syslog line could hide a whole `auth.log`). The record is saved as a parse error
  with the reason `parser bug: <error type> (see the log)`, the traceback is logged at ERROR, the
  rest of the file is saved and archived, and `FileResult.parser_bugs` counts them (the command
  exits 1). Once the parser is fixed, `reprocess` brings the record back.
- **A splitter bug** (anything a splitter raises) costs that file, not the pass (P7X-fix): the
  file moves to `rejected/` with the reason `splitter bug: <error type> (see the log)`, the
  traceback is logged at ERROR, `FileResult.splitter_bug` is set (the command exits 1), and the
  pass goes on. Before, one bad file crashed every pass and no file after it was ever read.
- `ingest_once` (Block 9b, Don 2026-12-10) walks the whole inbox once, with one start time for the
  pass. It makes the folders of the readable log types, walks each with its subfolders in sorted
  order, and calls `ingest_file` per file. Names starting with "." are skipped silently; symbolic
  links are skipped with a warning and never followed; loose files, unknown folders and log types
  without a reader yet are left alone with a warning, and so is anything that is not a regular
  file (a named pipe would make the read wait forever; P3-fix). Each warning is logged once per
  `InboxState` (once per process for `watch`). One file can't stop the pass (P3-fix): a file that
  vanished before it was read is skipped quietly, and any other `OSError` on one file is logged
  with its traceback, and the file is remembered by size and modified time: skipped while
  unchanged (status `unreadable`). A storage error still stops the pass.
- `reprocess_file` (Block 10b, Don 2026-12-10) re-reads one ARCHIVED file with the same split and
  parse code and calls `replace_file`; the archived file stays. It refuses (`ReprocessRefused`) a
  file outside `archive/<LOG_TYPE>/`, a log type without a reader, a name without its hash, a file
  whose content no longer matches the hash in its name (changed after archiving), and a CloudTrail
  digest (by name, or by its `skipped` run row). `find_archived` turns a bare name into a path.
  Unlike `ingest`, reprocess still stops on a parser bug (`ParserBug`) and keeps the old rows:
  replacing good rows with a new bug's parse errors would lose data that is already stored.
- **Enrichment** (Phase 8, Block 8.1c; docs/architecture.md, "Enrichment"): `ingest_once` refreshes
  the context files once per pass (`InboxState.context`, kept open between passes) and hands the
  `Enrichment` to `ingest_file`, which adds context to each event right after it is parsed;
  `reprocess_file` takes one too. Without one (a bare `ingest_file` call), events are stored as
  parsed. A failure in enrichment costs no event: the rest of that file is stored as parsed, and
  the error is logged once per file with its traceback.
- `original_name` is stored as valid text: a byte that is not UTF-8 is written as `\\xff` (P3-fix).
- **The syslog listener** (Phase 7, Block 7.1e; docs/architecture.md, "The syslog listener"):
  `bind_listener` builds the spool (`inbox/NIX_SYSTEM`, the record and file caps) and the
  `Listener`, binds its UDP and TCP sockets (a port in use is `ListenError`, one plain line), and
  only then releases hidden spool files left by a crash: holding the port shows no other listener
  on it is still writing them. `run_listener` reads the sockets until `stop` is set, ticking each
  second, then closes them and renames the spool file into the inbox. It never touches DuckDB.
"""

import asyncio
import contextlib
import hashlib
import logging
import os
import re
import stat
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from zoneinfo import ZoneInfo

import duckdb

from hunter_killer.config import Settings
from hunter_killer.enrich import Enrichment, enrich
from hunter_killer.enrich.context import ContextFiles
from hunter_killer.ingest import (
    HASH_HEX,
    FileRejected,
    Listener,
    RawLog,
    SplitResult,
    Spool,
    archive_file,
    archive_name,
    is_cloudtrail_digest,
    read_file,
    readable_name,
    recover_spools,
    reject_file,
    split_cloudtrail,
    split_json_lines,
    split_lines,
    split_vpc_flow,
    split_w3c,
    split_winevtlog,
)
from hunter_killer.parsers import PARSERS, ParseError
from hunter_killer.parsers.nix_system import parse_nix_system
from hunter_killer.parsers.windows_firewall import parse_windows_firewall
from hunter_killer.parsers.winevtlog import parse_winevtlog
from hunter_killer.storage.reader import query
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.runs import IngestRun, StoredParseError
from hunter_killer.storage.writer import ReplaceResult, replace_file, save_file
from hunter_killer.udm import LogType, UdmEvent

# One logger per module, named after it ("hunter_killer.runner"), so its messages can be found
# and turned up or down on their own.
log = logging.getLogger(__name__)

BYTES_PER_MB = 1024 * 1024
DIGEST_REASON = "CloudTrail digest file: an integrity check, not events"
# The log types the runner can read: each needs a branch in `_split` and a parser. A log type
# without its own branch is a bug there, never a fall-through to another format (Block 7.2c).
# AUDITD (Block 10.10), WAZUH (Block 10.11), SURICATA_EVE (Block 12.4), BRO_JSON (12.8) and
# VELOCIRAPTOR (12.9): one record per line, read by their parsers.
LINE_FILES = frozenset(
    {
        LogType.NIX_SYSTEM,
        LogType.AUDITD,
        LogType.WAZUH,
        LogType.SURICATA_EVE,
        LogType.BRO_JSON,
        LogType.VELOCIRAPTOR,
    }
)
# Phase 11: Route 53 Resolver query logs are JSON lines, read strictly like NXLog's; so are
# GuardDuty's exported findings (Phase 13, Block 13.10).
JSON_LINE_FILES = frozenset({LogType.AWS_ROUTE_53, LogType.GUARDDUTY})
# Phase 12: W3C extended logs (`#Fields:` names the columns), such as Windows' pfirewall.log.
W3C_FILES = frozenset({LogType.WINDOWS_FIREWALL})
INGESTIBLE = (
    frozenset({LogType.AWS_CLOUDTRAIL, LogType.AWS_VPC_FLOW, LogType.WINEVTLOG})
    | LINE_FILES
    | JSON_LINE_FILES
    | W3C_FILES
)

Status = Literal["ok", "rejected", "skipped", "not_settled", "unreadable"]


class ParserBug(Exception):
    """A parser raised something other than `ParseError`: a bug in our code, not a bad record.

    Raised by `reprocess_file` only; `ingest_file` saves the record as a parse error instead.

    The original error is kept as `__cause__` (from `raise ... from error`), so its full
    traceback can be logged.
    """


# frozen=True: the result can't be changed after it is made. slots=True: a smaller object.
@dataclass(frozen=True, slots=True)
class FileResult:
    """What `ingest_file` did with one file."""

    status: Status
    moved_to: Path | None = None  # where the file went; None when it stayed in the inbox
    run_id: int | None = None  # the ingest_runs row; None when nothing was saved
    stored: int = 0
    duplicates: int = 0
    failed: int = 0
    parser_bugs: int = 0  # records a parser bug turned into parse errors (counted in `failed`)
    splitter_bug: bool = False  # the splitter raised: the file was rejected (P7X-fix)


def ingest_file(
    path: Path,
    log_type: LogType,
    *,  # the rest must be passed by name
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    started_at: datetime,
    enrichment: Enrichment | None = None,
) -> FileResult:
    """Read one inbox file into storage and archive it; see the module docstring for the order."""
    if log_type not in INGESTIBLE or log_type not in PARSERS:
        raise ValueError(f"the runner can't read {log_type.value} files yet")
    # The path below the log-type inbox folder, as the digest check needs it. relative_to raises
    # ValueError if the file is not in that folder at all: a bug in the caller.
    relative = path.relative_to(settings.inbox_dir / log_type.value)
    if not _settled(path, started_at, settings.inbox_settle_seconds):
        return FileResult(status="not_settled")

    try:
        content = read_file(path, settings.max_file_mb * BYTES_PER_MB).data
    except FileRejected as rejected:
        moved = reject_file(path, rejected_dir=settings.rejected_dir, log_type=log_type)
        run = _run(
            moved.name, path, log_type, started_at, status="rejected", reason=rejected.reason
        )
        saved = save_file(con, run, [], [])
        return FileResult(status="rejected", moved_to=moved, run_id=saved.run_id)

    source_file = archive_name(content, path.name)
    if log_type is LogType.AWS_CLOUDTRAIL and is_cloudtrail_digest(relative):
        run = _run(source_file, path, log_type, started_at, status="skipped", reason=DIGEST_REASON)
        saved = save_file(con, run, [], [])
        moved = archive_file(path, content, archive_dir=settings.archive_dir, log_type=log_type)
        return FileResult(status="skipped", moved_to=moved, run_id=saved.run_id)

    try:
        split = _split(log_type, content, source_file, started_at, settings)
    except Exception as error:  # noqa: BLE001 - anything: our bug, never a reason to stop the pass
        return _splitter_bug(path, log_type, started_at, error, settings=settings, con=con)
    events, errors, bugs = _parse_all(
        split,
        log_type,
        path,
        settings,
        source_file=source_file,
        received_at=started_at,
        keep_going=True,
        enrichment=enrichment,
    )
    run = _run(
        source_file,
        path,
        log_type,
        started_at,
        status="ok",
        records_read=split.records_read,
        skipped=split.skipped,
    )
    saved = save_file(con, run, events, errors)  # one transaction, or nothing at all
    moved = archive_file(path, content, archive_dir=settings.archive_dir, log_type=log_type)
    return FileResult(
        status="ok",
        moved_to=moved,
        run_id=saved.run_id,
        stored=saved.stored,
        duplicates=saved.duplicates,
        failed=saved.failed,
        parser_bugs=bugs,
    )


def _splitter_bug(
    path: Path,
    log_type: LogType,
    started_at: datetime,
    error: Exception,
    *,
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
) -> FileResult:
    """A splitter raised: reject this one file with the reason, log the traceback (P7X-fix)."""
    shown = readable_name(path.name)
    # log.exception logs at ERROR and adds the traceback of the error being handled.
    log.exception("splitter bug on %s: %s; the file is rejected", shown, type(error).__name__)
    moved = reject_file(path, rejected_dir=settings.rejected_dir, log_type=log_type)
    reason = f"splitter bug: {type(error).__name__} (see the log)"
    run = _run(moved.name, path, log_type, started_at, status="rejected", reason=reason)
    saved = save_file(con, run, [], [])
    return FileResult(status="rejected", moved_to=moved, run_id=saved.run_id, splitter_bug=True)


def _settled(path: Path, started_at: datetime, settle_seconds: int) -> bool:
    """True when the file has not changed for at least `settle_seconds` before `started_at`."""
    # st_mtime is the last-modified time in seconds since 1970; fromtimestamp turns it into a
    # datetime in the same timezone as started_at, so the two can be compared.
    modified = datetime.fromtimestamp(path.stat().st_mtime, tz=started_at.tzinfo)
    return started_at - modified >= timedelta(seconds=settle_seconds)


def _split(
    log_type: LogType, content: bytes, source_file: str, started_at: datetime, settings: Settings
) -> SplitResult:
    cap = settings.max_record_bytes
    if log_type in LINE_FILES:
        return split_lines(
            content,
            log_type=log_type,
            source_file=source_file,
            received_at=started_at,
            max_record_bytes=cap,
        )
    if log_type in JSON_LINE_FILES:
        return split_json_lines(
            content,
            log_type=log_type,
            source_file=source_file,
            received_at=started_at,
            max_record_bytes=cap,
        )
    if log_type in W3C_FILES:
        return split_w3c(
            content,
            log_type=log_type,
            source_file=source_file,
            received_at=started_at,
            max_record_bytes=cap,
        )
    if log_type is LogType.AWS_CLOUDTRAIL:
        return split_cloudtrail(
            content, source_file=source_file, received_at=started_at, max_record_bytes=cap
        )
    if log_type is LogType.AWS_VPC_FLOW:
        return split_vpc_flow(
            content, source_file=source_file, received_at=started_at, max_record_bytes=cap
        )
    if log_type is LogType.WINEVTLOG:  # event XML or NXLog JSON lines, found per file (7.8b)
        return split_winevtlog(
            content, source_file=source_file, received_at=started_at, max_record_bytes=cap
        )
    # A readable log type with no branch here is a bug: never guess another format's splitter.
    raise ValueError(f"no splitter for {log_type.value}")


def _parse_all(
    split: SplitResult,
    log_type: LogType,
    path: Path,
    settings: Settings,
    *,
    source_file: str,
    received_at: datetime,
    keep_going: bool,
    enrichment: Enrichment | None = None,
) -> tuple[list[StoredEvent], list[StoredParseError], int]:
    """Parse every record; collect events, parse errors and the number of parser bugs.

    A parser bug becomes that record's parse error when `keep_going` is True (ingest), and raises
    `ParserBug` when it is False (reprocess). Each event is enriched right after its parse, until
    enrichment fails once: then the rest of the file is stored as parsed (Phase 8).
    """
    errors = [
        StoredParseError(
            log_type=log_type,
            source_file=source_file,
            record_index=error.record_index,
            received_at=received_at,
            reason=error.reason,
            raw_excerpt=error.excerpt,
        )
        for error in split.errors
    ]
    events: list[StoredEvent] = []
    bugs = 0
    tz = ZoneInfo(settings.syslog_tz)
    for raw in split.records:
        try:
            parsed = _parse(raw, log_type, tz)
        except ParseError as error:
            errors.append(
                StoredParseError(
                    log_type=log_type,
                    source_file=raw.source_file,
                    record_index=raw.record_index,
                    received_at=raw.received_at,
                    reason=error.reason,
                    raw_excerpt=raw.text,  # StoredParseError keeps only the start
                )
            )
            continue
        except Exception as error:  # anything else is our bug, never the log's fault
            kind = type(error).__name__
            message = (
                f"{log_type.value} parser failed on {path.name}, record {raw.record_index}: {kind}"
            )
            if not keep_going:
                raise ParserBug(message) from error
            # log.exception logs at ERROR and adds the traceback of the error being handled.
            log.exception("%s", message)
            bugs += 1
            errors.append(
                StoredParseError(
                    log_type=log_type,
                    source_file=raw.source_file,
                    record_index=raw.record_index,
                    received_at=raw.received_at,
                    reason=f"parser bug: {kind} (see the log)",
                    raw_excerpt=raw.text,
                )
            )
            continue
        if enrichment is not None:
            enriched = _enriched(parsed, enrichment, log_type, path)
            if enriched is None:
                enrichment = None  # logged once; the rest of the file is stored as parsed
            else:
                parsed = enriched
        events.extend(
            StoredEvent(event=event, source_file=raw.source_file, record_index=raw.record_index)
            for event in parsed
        )
    return events, errors, bugs


def _enriched(
    parsed: list[UdmEvent], enrichment: Enrichment, log_type: LogType, path: Path
) -> list[UdmEvent] | None:
    """The events with their context added, or None (logged) if enrichment raised."""
    try:
        return [enrich(event, enrichment) for event in parsed]
    except Exception as error:  # noqa: BLE001 - our bug: never a reason to lose the event
        log.exception(
            "enrichment failed on %s (%s): %s; its events are stored without context",
            path.name,
            log_type.value,
            type(error).__name__,
        )
        return None


def _parse(raw: RawLog, log_type: LogType, tz: ZoneInfo) -> list[UdmEvent]:
    if log_type is LogType.NIX_SYSTEM:
        # The syslog parser takes the timezone of classic lines as a keyword (Don, 2026-12-10).
        return parse_nix_system(raw, tz=tz)
    if log_type is LogType.WINEVTLOG:
        # NXLog's default EventTime has no zone: read it in the same lab zone (Block 7.5d).
        return parse_winevtlog(raw, tz=tz)
    if log_type is LogType.WINDOWS_FIREWALL:
        # pfirewall.log writes the machine's local time with no zone: the same lab zone (12.2).
        return parse_windows_firewall(raw, tz=tz)
    return PARSERS[log_type](raw)


def _run(
    source_file: str,
    path: Path,
    log_type: LogType,
    started_at: datetime,
    *,
    status: Literal["ok", "rejected", "skipped"],
    reason: str | None = None,
    records_read: int = 0,
    skipped: int = 0,
) -> IngestRun:
    """The ingest_runs row for one file. save_file adds the counts it wrote."""
    return IngestRun(
        source_file=source_file,
        original_name=readable_name(path.name),  # a byte that is not UTF-8 becomes `\xff` text
        log_type=log_type,
        started_at=started_at,
        # max(): the clock can step back (a time sync), but a run can't end before it started.
        finished_at=max(datetime.now(UTC), started_at),
        records_read=records_read,
        skipped=skipped,
        status=status,
        reason=reason,
    )


# --- 9b: one pass over the whole inbox ----------------------------------------------------------


# A plain (not frozen) dataclass: `watch` keeps one InboxState and it changes between passes.
# field(default_factory=dict) gives every new InboxState its OWN empty dict; a plain `= {}` would
# share one dict between all of them.
@dataclass(slots=True)
class InboxState:
    """What one process remembers between passes; a restart starts with a fresh one."""

    # A file that could not be read -> its (size, modified time in nanoseconds) at that moment.
    unreadable: dict[Path, tuple[int, int]] = field(default_factory=dict)
    # Folders and files already warned about, so each warning is logged once.
    warned: set[Path] = field(default_factory=set)
    # Phase 8: the GeoIP (and asset) files, kept open between passes; refreshed once per pass.
    context: ContextFiles = field(default_factory=ContextFiles)


@dataclass(frozen=True, slots=True)
class PassResult:
    """What one `ingest_once` pass did: its start time and each file it looked at, in order."""

    started_at: datetime
    files: tuple[tuple[Path, FileResult], ...]


def ingest_once(
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    *,
    state: InboxState,
    started_at: datetime | None = None,
) -> PassResult:
    """Read every settled file in the inbox once; see the module docstring for the rules."""
    started = started_at if started_at is not None else datetime.now(UTC)
    for readable in sorted(INGESTIBLE):  # sorted: the same order on every pass
        (settings.inbox_dir / readable.value).mkdir(parents=True, exist_ok=True)
    enrichment = state.context.refresh(settings)  # once per pass: one stat per context file
    results: list[tuple[Path, FileResult]] = []
    for folder in sorted(settings.inbox_dir.iterdir()):
        if folder.name.startswith("."):
            continue
        if folder.is_symlink():
            _warn_once(
                state, folder, f"{folder.name} is a symbolic link; it is never followed or read"
            )
            continue
        if not folder.is_dir():
            _warn_once(
                state, folder, f"{folder.name!r} is not in a log-type folder; it is left alone"
            )
            continue
        log_type = _log_type(folder.name)
        if log_type is None:
            _warn_once(
                state,
                folder,
                f"inbox folder {folder.name!r} is not a log type; its files are left alone",
            )
            continue
        if log_type not in INGESTIBLE:
            _warn_once(
                state, folder, f"{log_type.value} files can't be read yet; they are left alone"
            )
            continue
        for path in _files_below(folder, settings.inbox_dir, state):  # regular files only
            result = _ingest_or_remember(path, log_type, settings, con, state, started, enrichment)
            if result is not None:
                results.append((path, result))
    return PassResult(started_at=started, files=tuple(results))


def _log_type(name: str) -> LogType | None:
    try:
        return LogType(name)  # the folder name is the log type label
    except ValueError:
        return None


def _files_below(folder: Path, inbox: Path, state: InboxState) -> list[Path]:
    """Every regular file under `folder`, sorted, skipping hidden names, links and pipes."""
    found: list[Path] = []
    # os.walk visits a folder, then its subfolders. With followlinks=False it never goes INTO a
    # linked folder, but it still lists one in `dirs`, so it can be warned about below.
    for here, dirs, files in os.walk(folder, followlinks=False):
        base = Path(here)
        # Changing `dirs` in place (dirs[:] = ...) tells os.walk which subfolders to visit next.
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in [*dirs, *files]:
            path = base / name
            if path.is_symlink():
                shown = path.relative_to(inbox).as_posix()
                _warn_once(state, path, f"{shown} is a symbolic link; it is never followed or read")
        for name in sorted(files):
            path = base / name
            if name.startswith(".") or path.is_symlink():
                continue
            if _is_regular(path):
                found.append(path)
            elif path.exists():  # a pipe, socket or device; a vanished file is just gone
                shown = path.relative_to(inbox).as_posix()
                _warn_once(state, path, f"{shown} is not a regular file; it is left alone")
    return sorted(found)


def _is_regular(path: Path) -> bool:
    """True for a regular file. `lstat` looks at the name itself and never opens it, so a named
    pipe can't make this wait. A file that vanished, or can't be looked at, counts as False."""
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False


def _ingest_or_remember(
    path: Path,
    log_type: LogType,
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    state: InboxState,
    started: datetime,
    enrichment: Enrichment,
) -> FileResult | None:
    """Ingest one file, unless it could not be read before and has not changed since.

    Returns None for a file skipped quietly: remembered as unreadable, or vanished (P3-fix).
    """
    try:
        info = path.stat()
    except FileNotFoundError:
        return None  # gone since the listing (a log rotator moved it): nothing to read
    stamp = (info.st_size, info.st_mtime_ns)
    if state.unreadable.get(path) == stamp:
        return None  # same file as last time: skip it quietly
    state.unreadable.pop(path, None)  # changed (or new): forget the old failure and try again
    try:
        return ingest_file(
            path, log_type, settings=settings, con=con, started_at=started, enrichment=enrichment
        )
    except FileNotFoundError:
        return None  # vanished while it was being read
    except OSError as error:
        # No permission, a name too long, a pipe swapped in: this file only, never the pass.
        # duckdb's own errors are not OSErrors, so a storage problem still stops the pass.
        shown = path.relative_to(settings.inbox_dir).as_posix()
        log.exception("%s can't be read: %s", shown, type(error).__name__)
        state.unreadable[path] = stamp
        return FileResult(status="unreadable")


def _warn_once(state: InboxState, key: Path, message: str) -> None:
    if key not in state.warned:
        state.warned.add(key)
        log.warning("%s", message)


# --- 10b: reprocess one archived file -----------------------------------------------------------


class ReprocessRefused(Exception):
    """This file can't be reprocessed; the message says why, in one line."""


# An archive name starts with 16 lowercase hex characters and "_" (ingest/archive.py).
_ARCHIVE_NAME = re.compile(rf"(?P<hash>[0-9a-f]{{{HASH_HEX}}})_.+", re.ASCII | re.DOTALL)
_DIGEST_WORD = "CloudTrail-Digest"


def find_archived(name_or_path: str, settings: Settings) -> Path:
    """A path is kept as it is; a bare name is looked up in each readable archive folder."""
    given = Path(name_or_path)
    if given.name != name_or_path:  # it has a folder part: a path
        return given
    matches = [
        settings.archive_dir / log_type.value / name_or_path
        for log_type in sorted(INGESTIBLE)
        if _is_archived(settings.archive_dir / log_type.value / name_or_path)
    ]
    if not matches:
        raise ReprocessRefused(f"no archived file named {name_or_path!r}")
    if len(matches) > 1:
        raise ReprocessRefused(
            f"{name_or_path!r} is in more than one archive folder; give its path"
        )
    return matches[0]


def _is_archived(path: Path) -> bool:
    """`path.is_file()`, but a name the system refuses (too long, P3-fix) is simply not there."""
    try:
        return path.is_file()
    except OSError:
        return False


def reprocess_file(
    path: Path,
    *,
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    started_at: datetime,
    enrichment: Enrichment | None = None,
) -> ReplaceResult:
    """Read one archived file again and replace everything stored from it (one transaction)."""
    if not path.is_file():
        raise ReprocessRefused(f"{path} does not exist")
    log_type = _archive_log_type(path, settings)
    name = path.name
    if not (match := _ARCHIVE_NAME.fullmatch(name)):
        raise ReprocessRefused(f"{name} is not an archive name (16 hex, then _, then the name)")
    try:
        content = read_file(path, settings.max_file_mb * BYTES_PER_MB).data
    except FileRejected as rejected:
        raise ReprocessRefused(f"can't read {name}: {rejected.reason}") from None
    if hashlib.sha256(content).hexdigest()[:HASH_HEX] != match["hash"]:
        raise ReprocessRefused(
            f"{name} was changed after archiving: its content no longer matches its name"
        )
    last = _last_run(con, name)
    was_skipped = last is not None and last["status"] == "skipped"
    if log_type is LogType.AWS_CLOUDTRAIL and (_DIGEST_WORD in name or was_skipped):
        raise ReprocessRefused(f"{name} was skipped as a CloudTrail digest: it holds no events")

    split = _split(log_type, content, name, started_at, settings)
    events, errors, _ = _parse_all(
        split,
        log_type,
        path,
        settings,
        source_file=name,
        received_at=started_at,
        keep_going=False,  # a bug raises ParserBug: the old rows stay
        enrichment=enrichment,
    )
    run = IngestRun(
        source_file=name,
        # The name it arrived under, from its first read; without one, the name minus "<16 hex>_".
        original_name=last["original_name"] if last is not None else name[HASH_HEX + 1 :],
        log_type=log_type,
        started_at=started_at,
        finished_at=max(datetime.now(UTC), started_at),
        records_read=split.records_read,
        skipped=split.skipped,
        status="ok",
    )
    result = replace_file(con, run, events, errors)
    _renew_retention_clock(path, started_at)
    return result


def _renew_retention_clock(path: Path, read_at: datetime) -> None:
    """Set the archived file's modified time to `read_at`, never earlier than it already is.

    Block 8.3: retention deletes a raw file HK_RAW_RETENTION_DAYS after its modified time. The
    events just stored count their age from `read_at`, so the file must too, or retention could
    delete the raw file of events still stored. The content (and so its name) is untouched.
    """
    stamp = read_at.timestamp()
    try:
        if path.stat().st_mtime >= stamp:
            return  # already as new or newer: a clock is never turned back
        os.utime(path, (stamp, stamp))  # (access time, modified time)
    except OSError as error:
        log.warning(
            "can't renew the retention clock of %s (%s); retention may delete it "
            "HK_RAW_RETENTION_DAYS after it was first archived",
            path,
            error.strerror or error,
        )


def _archive_log_type(path: Path, settings: Settings) -> LogType:
    """The log type of the archive folder `path` sits in, directly; refuse anything else."""
    # resolve() writes both paths out in full, so "data/./archive" and "data/archive" compare equal.
    folder = path.resolve().parent
    if folder.parent != settings.archive_dir.resolve():
        raise ReprocessRefused(f"{path} is not in an archive/LOG_TYPE/ folder")
    log_type = _log_type(folder.name)
    if log_type is None:
        raise ReprocessRefused(f"{path} is not in an archive/LOG_TYPE/ folder")
    if log_type not in INGESTIBLE:
        raise ReprocessRefused(f"can't reprocess {log_type.value} files yet")
    return log_type


def _last_run(con: duckdb.DuckDBPyConnection, source_file: str) -> dict[str, Any] | None:
    """The latest ingest_runs row for this archive name, or None if it was never read here."""
    rows = query(
        con,
        "SELECT status, original_name FROM ingest_runs WHERE source_file = ? "
        "ORDER BY run_id DESC LIMIT 1",
        [source_file],
    )
    return rows[0] if rows else None


# --- The syslog listener (Phase 7, Block 7.1e) ----------------------------------------------------


class ListenError(Exception):
    """The listener could not start, such as when its port is already in use."""


def bind_listener(settings: Settings) -> Listener:
    """Build the listener and bind its ports; then release spool files left by a crash."""
    folder = settings.inbox_dir / LogType.NIX_SYSTEM.value
    spool = Spool(
        folder,
        max_record_bytes=settings.max_record_bytes,
        max_file_bytes=settings.max_file_mb * BYTES_PER_MB,
    )
    listener = Listener(
        spool,
        rate=settings.syslog_rate,
        max_connections=settings.syslog_max_connections,
        max_record_bytes=settings.max_record_bytes,
    )
    where = f"{settings.syslog_host}:{settings.syslog_port}"
    try:
        listener.bind(settings.syslog_host, settings.syslog_port)
    except OSError as error:
        raise ListenError(
            f"can't listen for syslog on {where} ({error.strerror}); "
            "is serve or listen already running, or is the port used by another program? "
            "Set HK_SYSLOG_PORT to use another one."
        ) from None
    # Only now: with the port held, no other listener on it can still be writing these files.
    try:
        released = recover_spools(folder)
    except OSError as error:
        listener.unbind()
        raise ListenError(
            f"can't release the spool files left in {folder} ({error.strerror or error})"
        ) from None
    for path in released:
        log.warning("released a spool file left by an earlier listener as %s", path.name)
    return listener


async def run_listener(listener: Listener, stop: asyncio.Event) -> None:
    """Read the bound sockets until `stop` is set; then close them and release the spool file."""
    await listener.open()  # if it fails, it closes both sockets itself (P7-fix)
    ticking = asyncio.create_task(listener.run())
    stopping = asyncio.create_task(stop.wait())
    try:
        # Until stop is set, or the ticking task ends with an error (P7-fix): a dead ticker must
        # end the listener at once, so `serve` can say so, not later at shutdown.
        await asyncio.wait({ticking, stopping}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        # Ctrl-C under `listen` cancels this task: the finally part still closes everything.
        stopping.cancel()
        ticking.cancel()
        try:
            with contextlib.suppress(asyncio.CancelledError):
                await stopping
            with contextlib.suppress(asyncio.CancelledError):
                await ticking  # raises the ticker's own error, if it had one
        finally:
            await listener.close()  # always: sockets closed, spool file renamed in
