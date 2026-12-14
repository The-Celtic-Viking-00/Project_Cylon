"""Retention: delete what is older than the SIEM keeps. Phase 8, Block 8.3.

Rules: docs/architecture.md, "Retention (Phase 8)".

Two ages, both counted from when the SIEM itself received the data, never from the time a log
claims (a forged 1970 or 2099 must not make an event vanish early or stay forever):

- `HK_RETENTION_DAYS` (30): events (`ingested_timestamp`) and parse errors (`received_at`).
- `HK_RAW_RETENTION_DAYS` (90, never less): detections and alerts (Phase 5: `created_at`, and an
  alert's `last_seen`), ingest runs (`started_at`, the same moment as their
  events' `ingested_timestamp`) and the raw files in the
  archive and rejected folders (their modified time, set when the SIEM wrote them there). A run
  describes a file, and `reprocess` reads both, so they live and go together.

The database deletes run in one transaction: all of them, or none. Files are deleted after
the database, one by one: a file that can't be deleted, or a folder that can't be listed, is logged
and counted, and the rest go on.
Only regular, non-hidden files directly inside `<folder>/<LOG_TYPE>/` are ever deleted, the files
the runner writes there; links are never followed, and nothing else is touched.
"""

from __future__ import annotations

import logging
import os
import stat
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb

from hunter_killer.config import Settings
from hunter_killer.storage.writer import _transaction
from hunter_killer.udm import LogType

log = logging.getLogger(__name__)

# (table, the DELETE for it). Fixed text: the only value, the cut-off time, goes in as `?`.
# Which cut-off each one uses is in `prune`.
_DELETES: tuple[tuple[str, str], ...] = (
    ("events", "DELETE FROM events WHERE ingested_timestamp < ?"),
    ("parse_errors", "DELETE FROM parse_errors WHERE received_at < ?"),
    ("ingest_runs", "DELETE FROM ingest_runs WHERE started_at < ?"),
    # Phase 5: detections and alerts outlive the events they point to, as the raw files do. An
    # alert goes once its newest detection is older than the cut-off.
    ("detections", "DELETE FROM detections WHERE created_at < ?"),
    ("alerts", "DELETE FROM alerts WHERE last_seen < ?"),
)
# Kept for HK_RAW_RETENTION_DAYS, like the files.
_RAW_TABLES = frozenset({"ingest_runs", "detections", "alerts"})
_LOG_TYPES = frozenset(log_type.value for log_type in LogType)


@dataclass(frozen=True, slots=True)
class PruneResult:
    """What one `prune` deleted, and the two cut-off times it used."""

    events: int
    parse_errors: int
    runs: int
    files: int  # raw files deleted
    file_failures: int  # raw files that could not be deleted, plus folders that couldn't be listed
    events_before: datetime  # events and parse errors received before this were deleted
    files_before: datetime  # runs and raw files from before this were deleted
    detections: int = 0  # Phase 5
    alerts: int = 0


def prune(con: duckdb.DuckDBPyConnection, settings: Settings, *, now: datetime) -> PruneResult:
    """Delete everything older than the retention settings allow; see the module docstring."""
    if now.tzinfo is None:
        raise ValueError("now must carry a time zone")
    events_before = now - timedelta(days=settings.retention_days)
    files_before = now - timedelta(days=settings.raw_retention_days)
    deleted: dict[str, int] = {}
    with _transaction(con):
        for table, sql in _DELETES:
            cutoff = files_before if table in _RAW_TABLES else events_before
            row = con.execute(sql, [cutoff]).fetchone()
            # DuckDB answers a DELETE with one row: how many rows it deleted.
            deleted[table] = int(row[0]) if row is not None else 0
    files, failures = _delete_raw_files(settings, files_before)
    return PruneResult(
        events=deleted["events"],
        parse_errors=deleted["parse_errors"],
        runs=deleted["ingest_runs"],
        files=files,
        file_failures=failures,
        events_before=events_before,
        files_before=files_before,
        detections=deleted["detections"],
        alerts=deleted["alerts"],
    )


def _delete_raw_files(settings: Settings, before: datetime) -> tuple[int, int]:
    """Delete the old raw files; return (deleted, could not be deleted or listed)."""
    cutoff = before.timestamp()
    deleted = failures = 0
    for folder in (settings.archive_dir, settings.rejected_dir):
        paths, unlisted = _raw_files(folder)
        failures += unlisted
        for path in paths:
            try:
                info = path.lstat()  # lstat: the entry itself, never what a link points to
                if not stat.S_ISREG(info.st_mode) or info.st_mtime >= cutoff:
                    continue
                path.unlink()
            except FileNotFoundError:
                continue  # gone meanwhile (a reprocess or another prune): nothing to do
            except OSError as exc:
                failures += 1
                log.warning("retention: %s can't be deleted: %s", path, exc.strerror or exc)
                continue
            deleted += 1
    return deleted, failures


def _raw_files(folder: Path) -> tuple[list[Path], int]:
    """Every non-hidden file directly inside `folder/<LOG_TYPE>/`, links left out.

    Also returns how many folders could not be listed (Block 8.3 review): one is logged and
    counted, never raised, because the database part of `prune` has already committed by now.
    """
    found: list[Path] = []
    failures = 0
    try:
        types = list(os.scandir(folder))
    except FileNotFoundError:
        return found, failures  # nothing archived or rejected yet
    except OSError as exc:
        log.warning("retention: the folder %s can't be listed: %s", folder, exc.strerror or exc)
        return found, 1
    for entry in types:
        # follow_symlinks=False: a link named like a log type is never walked into.
        if entry.name not in _LOG_TYPES or not entry.is_dir(follow_symlinks=False):
            continue
        try:
            with os.scandir(entry.path) as files:
                for item in files:
                    if item.name.startswith("."):
                        continue  # a temporary file being written (".tmp-..."), not an archive
                    if item.is_file(follow_symlinks=False):
                        found.append(Path(item.path))
        except FileNotFoundError:
            continue  # removed meanwhile
        except OSError as exc:
            failures += 1
            log.warning(
                "retention: the folder %s can't be listed: %s", entry.path, exc.strerror or exc
            )
    return found, failures


def describe(result: PruneResult) -> str:
    """The one line `prune` prints and `serve` logs: what went, and the two cut-off times."""
    line = (
        f"retention: deleted {result.events} events and {result.parse_errors} parse errors "
        f"received before {_utc(result.events_before)}; {result.runs} ingest runs and "
        f"{result.files} raw files from before {_utc(result.files_before)}"
    )
    if result.detections or result.alerts:
        line += f"; {result.detections} detections and {result.alerts} alerts from before then"
    if result.file_failures:
        line += (
            f"; {result.file_failures} raw files or folders could not be deleted or listed "
            "(the log names them)"
        )
    return line


def _utc(moment: datetime) -> str:
    """`moment` in UTC, to the second, with a Z: 2026-11-12T12:00:00Z."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
