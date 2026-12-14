"""Tests for retention: Phase 8, Block 8.3 (`storage/retention.py`, `hunter-killer prune`).

Rules: docs/architecture.md, "Retention (Phase 8)":

- Events and parse errors whose INGEST time (`ingested_timestamp`, `received_at`) is older than
  `HK_RETENTION_DAYS` are deleted; event time never counts, so a forged time can't make an event
  vanish early or stay forever.
- Ingest runs (one per file read) and the archived and rejected raw files are kept for
  `HK_RAW_RETENTION_DAYS`: a run describes a file, and `reprocess` reads both.
- Only regular, non-hidden files directly inside `<archive or rejected>/<LOG_TYPE>/` are deleted,
  by their modified time (when the SIEM wrote them); links are never followed.
- The database deletes are one transaction. A file that can't be deleted is counted and logged;
  the rest go on.

Every expected count is worked out by hand from the rows and files each test makes.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer.config import Settings
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.retention import PruneResult, describe, prune
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.runs import IngestRun, StoredParseError
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import save_file
from hunter_killer.udm import EventType, LogType, UdmEvent, make_event_id

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
DAY = timedelta(days=1)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",
        retention_days=30,
        raw_retention_days=90,
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path)
    create_schema(c)
    yield c
    c.close()


def _event(n: int, ingested: datetime, happened: datetime) -> StoredEvent:
    event = UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, f"retention {n}", 1),
                "event_type": EventType.GENERIC_EVENT,
                "event_timestamp": happened,
                "ingested_timestamp": ingested,
                "log_type": LogType.NIX_SYSTEM,
            }
        }
    )
    return StoredEvent(event=event, source_file=f"f{n}.log", record_index=1)


def _save(
    con: duckdb.DuckDBPyConnection,
    n: int,
    read_at: datetime,
    events: list[StoredEvent] | None = None,
    errors: int = 0,
) -> None:
    """One file read at `read_at`: its run row, its events and `errors` parse errors."""
    # Every event and error of one file carries that file's name and its own record number.
    stored = [
        StoredEvent(event=e.event, source_file=f"f{n}.log", record_index=i + 1)
        for i, e in enumerate(events or [])
    ]
    run = IngestRun(
        source_file=f"f{n}.log",
        original_name=f"f{n}.log",
        log_type=LogType.NIX_SYSTEM,
        started_at=read_at,
        finished_at=read_at,
        records_read=len(stored) + errors,
        skipped=0,
        status="ok",
    )
    parse_errors = [
        StoredParseError(
            log_type=LogType.NIX_SYSTEM,
            source_file=f"f{n}.log",
            record_index=100 + i,
            received_at=read_at,
            reason="bad",
            raw_excerpt="x",
        )
        for i in range(errors)
    ]
    save_file(con, run, stored, parse_errors)


def _count(con: duckdb.DuckDBPyConnection, table: str) -> int:
    row = con.execute(f"SELECT count(*) FROM {table}").fetchone()  # noqa: S608 - fixed names
    assert row is not None
    return int(row[0])


def _file(folder: Path, name: str, age: timedelta) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes(b"raw")
    stamp = (NOW - age).timestamp()
    os.utime(path, (stamp, stamp))
    return path


# --- the database ------------------------------------------------------------------------------


def test_events_go_by_ingest_time_never_by_event_time(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    old, new = NOW - 31 * DAY, NOW - 29 * DAY
    _save(
        con,
        1,
        old,
        [
            _event(1, ingested=old, happened=old),  # old in both ways: deleted
            # Claims to have happened today, but came in 31 days ago: deleted all the same.
            _event(2, ingested=old, happened=NOW),
        ],
    )
    _save(
        con,
        2,
        new,
        [
            _event(3, ingested=new, happened=new),  # kept
            # Forged as 1970, but came in 29 days ago: kept all the same.
            _event(4, ingested=new, happened=datetime(1970, 1, 1, tzinfo=UTC)),
        ],
    )
    result = prune(con, settings, now=NOW)
    assert result.events == 2
    kept = sorted(row[0] for row in con.execute("SELECT event_id FROM events").fetchall())
    assert kept == sorted(make_event_id(LogType.NIX_SYSTEM, f"retention {n}", 1) for n in (3, 4))


def test_the_edge_is_exact(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    # Exactly 30 days old stays; one microsecond older goes.
    edge = NOW - 30 * DAY
    _save(con, 1, edge, [_event(1, ingested=edge, happened=edge)])
    tick = edge - timedelta(microseconds=1)
    _save(con, 2, tick, [_event(2, ingested=tick, happened=tick)])
    assert prune(con, settings, now=NOW).events == 1
    kept = [row[0] for row in con.execute("SELECT source_file FROM events").fetchall()]
    assert kept == ["f1.log"]


def test_parse_errors_go_with_the_event_age(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    _save(con, 1, NOW - 40 * DAY, errors=3)
    _save(con, 2, NOW - 10 * DAY, errors=2)
    result = prune(con, settings, now=NOW)
    assert result.parse_errors == 3
    assert _count(con, "parse_errors") == 2


def test_ingest_runs_stay_as_long_as_the_raw_files(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    _save(con, 1, NOW - 91 * DAY)  # older than 90 days: deleted
    _save(con, 2, NOW - 60 * DAY)  # events would be gone, but the file is kept: so is its run
    _save(con, 3, NOW - DAY)
    result = prune(con, settings, now=NOW)
    assert result.runs == 1
    kept = sorted(row[0] for row in con.execute("SELECT source_file FROM ingest_runs").fetchall())
    assert kept == ["f2.log", "f3.log"]


def test_a_run_goes_by_when_it_started(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    # Block 8.5: a run's start is its events' ingest time; its end is only when the read ended.
    run = IngestRun(
        source_file="slow.log",
        original_name="slow.log",
        log_type=LogType.NIX_SYSTEM,
        started_at=NOW - 91 * DAY,
        finished_at=NOW - 89 * DAY,  # a read can't take two days, but the start must decide
        records_read=0,
        skipped=0,
        status="ok",
    )
    save_file(con, run, [], [])
    assert prune(con, settings, now=NOW).runs == 1


def test_nothing_old_means_nothing_deleted(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    _save(con, 1, NOW - DAY, [_event(1, ingested=NOW - DAY, happened=NOW - DAY)], errors=1)
    result = prune(con, settings, now=NOW)
    assert (result.events, result.parse_errors, result.runs, result.files) == (0, 0, 0, 0)
    assert (_count(con, "events"), _count(con, "parse_errors"), _count(con, "ingest_runs")) == (
        1,
        1,
        1,
    )


def test_the_result_names_both_cutoffs(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    result = prune(con, settings, now=NOW)
    assert result.events_before == NOW - 30 * DAY
    assert result.files_before == NOW - 90 * DAY


def test_now_must_carry_a_time_zone(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    with pytest.raises(ValueError, match="time zone"):
        prune(con, settings, now=datetime(2026, 12, 12))  # noqa: DTZ001 - the point of the test


def test_a_failed_delete_changes_nothing(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = NOW - 40 * DAY
    _save(con, 1, old, [_event(1, ingested=old, happened=old)], errors=1)
    from hunter_killer.storage import retention

    real = retention._DELETES  # noqa: SLF001

    broken = (*real[:-1], ("parse_errors", "SELECT no_such_column FROM nowhere"))
    monkeypatch.setattr(retention, "_DELETES", broken)
    with pytest.raises(StorageError, match="nothing was stored"):
        prune(con, settings, now=NOW)
    # The events delete ran first, inside the transaction: rolled back with the rest.
    assert (_count(con, "events"), _count(con, "parse_errors")) == (1, 1)


# --- the raw files -----------------------------------------------------------------------------


def test_old_archived_and_rejected_files_are_deleted(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    archive = settings.archive_dir / "NIX_SYSTEM"
    rejected = settings.rejected_dir / "AWS_CLOUDTRAIL"
    gone = [
        _file(archive, "0123456789abcdef_old.log.gz", 91 * DAY),
        _file(rejected, "0123456789abcdef_bad.json.gz", 100 * DAY),
    ]
    kept = [
        _file(archive, "0123456789abcdef_new.log.gz", 89 * DAY),
        _file(rejected, "0123456789abcdef_recent.json", DAY),
    ]
    result = prune(con, settings, now=NOW)
    assert result.files == 2
    assert [path.exists() for path in gone] == [False, False]
    assert [path.exists() for path in kept] == [True, True]


def test_only_files_the_siem_wrote_are_touched(
    con: duckdb.DuckDBPyConnection, settings: Settings, tmp_path: Path
) -> None:
    old = 200 * DAY
    archive = settings.archive_dir / "NIX_SYSTEM"
    outside = _file(tmp_path / "elsewhere", "precious.txt", old)
    keep = [
        _file(archive, ".tmp-half-written", old),  # hidden: not an archive file
        _file(settings.archive_dir, "loose.log.gz", old),  # not in a log-type folder
        _file(settings.archive_dir / "NOT_A_TYPE", "x.log.gz", old),  # not a log type
        _file(archive / "deeper", "x.log.gz", old),  # below the log-type folder
        _file(settings.inbox_dir / "NIX_SYSTEM", "waiting.log", old),  # the inbox: never
        outside,
    ]
    # A link inside the archive to a file outside: never followed, never deleted.
    link = archive / "0123456789abcdef_link.log.gz"
    link.symlink_to(outside)
    os.utime(link, ((NOW - old).timestamp(),) * 2, follow_symlinks=False)
    result = prune(con, settings, now=NOW)
    assert result.files == 0
    assert all(path.exists() for path in keep)
    assert link.is_symlink() and outside.exists()


def test_a_linked_log_type_folder_is_never_walked_into(
    con: duckdb.DuckDBPyConnection, settings: Settings, tmp_path: Path
) -> None:
    # archive/AWS_CLOUDTRAIL is a link to a folder elsewhere: its files are not the SIEM's.
    elsewhere = tmp_path / "elsewhere"
    precious = _file(elsewhere, "0123456789abcdef_x.json.gz", 200 * DAY)
    settings.archive_dir.mkdir(parents=True)
    (settings.archive_dir / "AWS_CLOUDTRAIL").symlink_to(elsewhere, target_is_directory=True)
    assert prune(con, settings, now=NOW).files == 0
    assert precious.exists()


def test_missing_folders_are_fine(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    assert not settings.archive_dir.exists()
    assert prune(con, settings, now=NOW).files == 0


def test_a_file_that_can_t_be_deleted_is_counted_and_the_rest_go_on(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    archive = settings.archive_dir / "NIX_SYSTEM"
    stuck = _file(archive, "0123456789abcdef_a.log.gz", 100 * DAY)
    free = _file(archive, "0123456789abcdef_b.log.gz", 100 * DAY)
    real_unlink = Path.unlink

    def unlink(self: Path, missing_ok: bool = False) -> None:
        if self.name == stuck.name:
            raise PermissionError(13, "Permission denied")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", unlink)
    with caplog.at_level(logging.WARNING):
        result = prune(con, settings, now=NOW)
    assert (result.files, result.file_failures) == (1, 1)
    assert stuck.exists() and not free.exists()
    assert any("0123456789abcdef_a.log.gz" in r.getMessage() for r in caplog.records)


def test_a_folder_that_is_not_a_folder_is_counted_not_raised(
    con: duckdb.DuckDBPyConnection, settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    # Block 8.3 review: HK_ARCHIVE_DIR names a file. The rows are already deleted by then, so
    # raising would hide what went; it is logged and counted instead.
    settings.archive_dir.write_bytes(b"not a folder")
    _save(con, 1, NOW - 40 * DAY, [_event(1, NOW - 40 * DAY, NOW)])
    with caplog.at_level(logging.WARNING):
        result = prune(con, settings, now=NOW)
    assert (result.events, result.file_failures) == (1, 1)
    assert f"the folder {settings.archive_dir} can't be listed" in caplog.text


def test_a_log_type_folder_that_can_t_be_listed_is_counted_and_the_rest_go_on(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    locked = settings.archive_dir / "NIX_SYSTEM"
    _file(locked, "0123456789abcdef_a.log.gz", 100 * DAY)
    free = _file(settings.rejected_dir / "NIX_SYSTEM", "0123456789abcdef_b.log", 100 * DAY)
    real_scandir = os.scandir

    def scandir(path: Any) -> Any:
        if str(path) == str(locked):
            raise PermissionError(13, "Permission denied")
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)
    with caplog.at_level(logging.WARNING):
        result = prune(con, settings, now=NOW)
    assert (result.files, result.file_failures) == (1, 1)
    assert not free.exists()
    assert f"the folder {locked} can't be listed: Permission denied" in caplog.text


def test_a_file_that_vanished_meanwhile_is_not_a_failure(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = settings.archive_dir / "NIX_SYSTEM"
    _file(archive, "0123456789abcdef_a.log.gz", 100 * DAY)

    def unlink(self: Path, missing_ok: bool = False) -> None:
        raise FileNotFoundError(2, "No such file or directory")

    monkeypatch.setattr(Path, "unlink", unlink)
    result = prune(con, settings, now=NOW)
    assert (result.files, result.file_failures) == (0, 0)


def test_the_result_is_a_plain_record() -> None:
    fields: dict[str, Any] = {
        "events": 1,
        "parse_errors": 2,
        "runs": 3,
        "files": 4,
        "file_failures": 0,
        "events_before": NOW,
        "files_before": NOW,
    }
    assert PruneResult(**fields).files == 4


# --- the one line that `prune` and `serve` print -----------------------------------------------


def test_describe_says_what_went_and_both_cutoffs() -> None:
    result = PruneResult(
        events=7,
        parse_errors=2,
        runs=1,
        files=3,
        file_failures=0,
        events_before=datetime(2026, 11, 12, 12, 0, 0, 999, tzinfo=UTC),
        files_before=datetime(2026, 9, 13, 12, 0, tzinfo=UTC),
    )
    assert describe(result) == (
        "retention: deleted 7 events and 2 parse errors received before 2026-11-12T12:00:00Z; "
        "1 ingest runs and 3 raw files from before 2026-09-13T12:00:00Z"
    )


def test_describe_writes_the_cutoffs_in_utc() -> None:
    plus5 = timezone(timedelta(hours=5))
    result = PruneResult(0, 0, 0, 0, 0, datetime(2026, 11, 12, 17, 0, tzinfo=plus5), NOW)
    assert "received before 2026-11-12T12:00:00Z;" in describe(result)


def test_describe_names_files_that_could_not_be_deleted() -> None:
    result = PruneResult(
        events=0,
        parse_errors=0,
        runs=0,
        files=1,
        file_failures=2,
        events_before=NOW,
        files_before=NOW,
    )
    assert describe(result).endswith(
        "; 2 raw files or folders could not be deleted or listed (the log names them)"
    )
