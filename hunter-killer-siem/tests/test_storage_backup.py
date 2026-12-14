"""Tests for backups: Phase 8, Block 8.4 (`storage/backup.py`, `hunter-killer backup`).

Rules: docs/architecture.md, "Backups (Phase 8)":

- `EXPORT DATABASE` (Parquet) writes one consistent snapshot to `.tmp-hk-<UTC time>` in
  HK_BACKUP_DIR, which is renamed to `hk-<UTC time>` only once it is complete: a folder named
  `hk-...` is always a whole backup.
- Then only the newest HK_BACKUP_KEEP `hk-...` folders are kept. Nothing else in the folder is ever
  deleted: other names, files, links. Old backups are deleted only after a new one succeeded.
- `connect(..., backup_dir=...)` lets SQL reach that folder and nothing else
  (`allowed_directories`, set before `enable_external_access = false`).
- A backup restores with `IMPORT DATABASE` into a new database: same rows, same next run number.
"""

from __future__ import annotations

import logging
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer.config import Settings
from hunter_killer.storage.backup import BackupError, BackupResult, backup, describe
from hunter_killer.storage.connection import connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.runs import IngestRun
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import save_file
from hunter_killer.udm import EventType, LogType, UdmEvent, make_event_id

NOW = datetime(2026, 12, 12, 3, 4, 5, tzinfo=UTC)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",
        backup_keep=3,
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path, backup_dir=settings.backup_dir)
    create_schema(c)
    yield c
    c.close()


def _store(con: duckdb.DuckDBPyConnection, n: int) -> None:
    """One file read with one event, so each call adds one run row and one event."""
    event = UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, f"backup {n}", 1),
                "event_type": EventType.GENERIC_EVENT,
                "event_timestamp": NOW,
                "ingested_timestamp": NOW,
                "log_type": LogType.NIX_SYSTEM,
            },
            "principal": {"hostname": f"host{n}"},
        }
    )
    run = IngestRun(
        source_file=f"f{n}.log",
        original_name=f"f{n}.log",
        log_type=LogType.NIX_SYSTEM,
        started_at=NOW,
        finished_at=NOW,
        records_read=1,
        skipped=0,
        status="ok",
    )
    save_file(con, run, [StoredEvent(event=event, source_file=f"f{n}.log", record_index=1)], [])


def _names(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir())


def _restore(folder: Path, into: Path) -> duckdb.DuckDBPyConnection:
    restored = duckdb.connect(str(into))
    restored.execute("SET TimeZone = 'UTC'")
    restored.execute(f"IMPORT DATABASE '{folder}'")
    return restored


# --- one backup -----------------------------------------------------------------------------------


def test_a_backup_is_a_dated_folder_that_restores(
    con: duckdb.DuckDBPyConnection, settings: Settings, tmp_path: Path
) -> None:
    for n in range(3):
        _store(con, n)
    result = backup(con, settings, now=NOW)
    assert result.folder == settings.backup_dir.resolve() / "hk-20261212T030405Z"
    assert result.events == 3
    assert _names(settings.backup_dir) == ["hk-20261212T030405Z"]
    restored = _restore(result.folder, tmp_path / "restored.duckdb")
    try:
        hosts = restored.execute(
            "SELECT json_extract_string(event, '$.principal.hostname') FROM events ORDER BY 1"
        ).fetchall()
        assert hosts == [("host0",), ("host1",), ("host2",)]
        assert restored.execute("SELECT count(*) FROM ingest_runs").fetchone() == (3,)
        # The run numbers go on where they stopped: no new run can reuse an old number.
        assert restored.execute("SELECT nextval('ingest_runs_run_id')").fetchone() == (4,)
        # The restored database is a working SIEM database: the writer accepts a new file.
        _store(restored, 9)
        assert restored.execute("SELECT count(*) FROM events").fetchone() == (4,)
    finally:
        restored.close()


def test_a_backup_folder_moved_elsewhere_still_restores(
    con: duckdb.DuckDBPyConnection, settings: Settings, tmp_path: Path
) -> None:
    _store(con, 1)
    result = backup(con, settings, now=NOW)
    moved = tmp_path / "usb-stick" / result.folder.name
    shutil.move(result.folder, moved)
    restored = _restore(moved, tmp_path / "restored.duckdb")
    try:
        assert restored.execute("SELECT count(*) FROM events").fetchone() == (1,)
    finally:
        restored.close()


def test_an_empty_database_backs_up_and_restores(
    con: duckdb.DuckDBPyConnection, settings: Settings, tmp_path: Path
) -> None:
    result = backup(con, settings, now=NOW)
    assert result.events == 0
    restored = _restore(result.folder, tmp_path / "restored.duckdb")
    try:
        assert restored.execute("SELECT count(*) FROM events").fetchone() == (0,)
    finally:
        restored.close()


def test_the_name_is_the_utc_time(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    plus5 = datetime(2026, 12, 12, 8, 4, 5, tzinfo=timezone(timedelta(hours=5)))
    assert backup(con, settings, now=plus5).folder.name == "hk-20261212T030405Z"


def test_now_must_carry_a_time_zone(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    with pytest.raises(ValueError, match="time zone"):
        backup(con, settings, now=datetime(2026, 12, 12))  # noqa: DTZ001 - the point of the test


def test_the_backup_folder_is_made_private(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    # It holds every log the SIEM stored: only the user that runs the SIEM may read it.
    backup(con, settings, now=NOW)
    assert settings.backup_dir.stat().st_mode & 0o777 == 0o700


def test_a_backup_folder_reached_through_a_link_works(tmp_path: Path) -> None:
    # HK_BACKUP_DIR names a link (as to another disk): connect and backup use the same real path.
    real = tmp_path / "disk2" / "backups"
    real.mkdir(parents=True)
    link = tmp_path / "backups-link"
    link.symlink_to(real, target_is_directory=True)
    settings = Settings(
        db_path=tmp_path / "l.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=link,
    )
    c = connect(settings.db_path, backup_dir=link)
    try:
        create_schema(c)
        assert backup(c, settings, now=NOW).folder.parent == real
    finally:
        c.close()
    assert [p.name for p in real.iterdir()] == ["hk-20261212T030405Z"]


def test_a_second_backup_in_the_same_second_is_refused(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    backup(con, settings, now=NOW)
    with pytest.raises(BackupError, match="hk-20261212T030405Z already exists"):
        backup(con, settings, now=NOW)
    assert _names(settings.backup_dir) == ["hk-20261212T030405Z"]


def test_a_failed_export_leaves_no_folder_and_deletes_no_old_backup(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    for day in range(3):
        backup(con, settings, now=NOW - timedelta(days=3 - day))
    before = _names(settings.backup_dir)

    class Failing:
        """The connection, but EXPORT fails half way (as on a full disk)."""

        def __init__(self, real: duckdb.DuckDBPyConnection) -> None:
            self.real = real

        def execute(self, sql: str, *args: Any) -> Any:
            if sql.startswith("EXPORT"):
                folder = Path(sql.split("'")[1])
                folder.mkdir()
                (folder / "events.parquet").write_bytes(b"half")
                raise duckdb.IOException("No space left on device")
            return self.real.execute(sql, *args)

    with pytest.raises(BackupError, match="No space left on device"):
        backup(Failing(con), settings, now=NOW)  # type: ignore[arg-type]
    assert _names(settings.backup_dir) == before  # no half folder, nothing old deleted


def test_a_half_folder_left_by_a_crash_is_cleaned_up(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    stale = settings.backup_dir / ".tmp-hk-20261201T000000Z"
    stale.mkdir(parents=True)
    (stale / "events.parquet").write_bytes(b"half")
    backup(con, settings, now=NOW)
    assert _names(settings.backup_dir) == ["hk-20261212T030405Z"]


def test_a_path_with_a_quote_works(con: duckdb.DuckDBPyConnection, tmp_path: Path) -> None:
    # The folder goes into the EXPORT text (DuckDB takes no ? there), so a ' must be doubled.
    odd = tmp_path / "it's backups"
    settings = Settings(
        db_path=tmp_path / "q.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=odd,
    )
    c = connect(settings.db_path, backup_dir=odd)
    try:
        create_schema(c)
        assert backup(c, settings, now=NOW).folder.parent == odd.resolve()
    finally:
        c.close()


# --- keeping the newest ---------------------------------------------------------------------------


def test_only_the_newest_are_kept(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    for day in range(5):
        result = backup(con, settings, now=NOW + timedelta(days=day))
    assert _names(settings.backup_dir) == [
        "hk-20261214T030405Z",
        "hk-20261215T030405Z",
        "hk-20261216T030405Z",
    ]
    assert [p.name for p in result.removed] == ["hk-20261213T030405Z"]


def test_nothing_else_in_the_folder_is_ever_deleted(
    con: duckdb.DuckDBPyConnection, settings: Settings, tmp_path: Path
) -> None:
    folder = settings.backup_dir
    folder.mkdir()
    precious = tmp_path / "precious"
    precious.mkdir()
    (precious / "keep.txt").write_text("mine")
    others = [
        folder / "hk-2020",  # not the full pattern
        folder / "hk-20200101T000000Z.old",  # a longer name
        folder / "HK-20200101T000000Z",  # another case
        folder / "notes.txt",
    ]
    for path in others[:3]:
        path.mkdir()
    others[3].write_text("notes")
    # A link that looks like an old backup, pointing at a folder elsewhere: never followed.
    link = folder / "hk-20000101T000000Z"
    link.symlink_to(precious, target_is_directory=True)
    # A file with a backup's name: not a folder, so not a backup.
    fake = folder / "hk-20000102T000000Z"
    fake.write_text("x")
    for day in range(4):
        result = backup(con, settings, now=NOW + timedelta(days=day))
    # Only the oldest real backup went; the link and the file were never even tried.
    assert [p.name for p in result.removed] == ["hk-20261212T030405Z"]
    assert result.failures == 0
    assert all(path.exists() for path in others)
    assert link.is_symlink() and (precious / "keep.txt").read_text() == "mine"
    assert fake.exists()


def test_an_old_backup_that_can_t_be_deleted_is_counted(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    for day in range(3):
        backup(con, settings, now=NOW + timedelta(days=day))
    real = shutil.rmtree

    def stuck(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path).name == "hk-20261212T030405Z":
            raise PermissionError(13, "Permission denied")
        real(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", stuck)
    with caplog.at_level(logging.WARNING):
        result = backup(con, settings, now=NOW + timedelta(days=3))
    assert (result.removed, result.failures) == ((), 1)
    assert "hk-20261212T030405Z can't be deleted: Permission denied" in caplog.text


def test_a_folder_that_can_t_be_listed_counts_as_a_failure(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Block 8.4 review: the backup is written, but old ones can't be found to delete. Saying
    # nothing would let them pile up unseen until the disk is full.
    real = Path.iterdir

    def iterdir(self: Path) -> Any:
        if self == settings.backup_dir.resolve():
            raise PermissionError(13, "Permission denied")
        return real(self)

    monkeypatch.setattr(Path, "iterdir", iterdir)
    with caplog.at_level(logging.WARNING):
        result = backup(con, settings, now=NOW)
    assert (result.removed, result.failures) == ((), 1)
    assert "can't be listed: Permission denied" in caplog.text
    monkeypatch.undo()
    assert _names(settings.backup_dir) == ["hk-20261212T030405Z"]


# --- the connection -------------------------------------------------------------------------------


def test_sql_reaches_the_backup_folder_and_nothing_else(
    con: duckdb.DuckDBPyConnection, settings: Settings, tmp_path: Path
) -> None:
    beside = tmp_path / "backups-evil"  # shares the start of the name
    beside.mkdir()
    for sql in (
        f"COPY ingest_runs TO '{beside / 'x.csv'}'",
        f"COPY ingest_runs TO '{settings.backup_dir / '..' / 'x.csv'}'",
        "SELECT * FROM read_csv('/etc/hostname')",
    ):
        with pytest.raises(duckdb.PermissionException):
            con.execute(sql)
    with pytest.raises(duckdb.InvalidInputException):
        con.execute("SET allowed_directories = ['/']")  # can't be widened once open


def test_without_a_backup_folder_sql_reaches_no_file(tmp_path: Path) -> None:
    c = connect(tmp_path / "plain.duckdb")
    try:
        with pytest.raises(duckdb.PermissionException):
            c.execute(f"COPY (SELECT 1) TO '{tmp_path / 'x.csv'}'")
    finally:
        c.close()


def test_a_relative_backup_folder_is_allowed_by_its_full_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    c = connect(tmp_path / "rel.duckdb", backup_dir=Path("data/backups"))
    try:
        create_schema(c)
        (tmp_path / "data" / "backups").mkdir(parents=True)
        c.execute(f"EXPORT DATABASE '{tmp_path / 'data' / 'backups' / 'x'}' (FORMAT parquet)")
    finally:
        c.close()


# --- the line `backup` prints ---------------------------------------------------------------------


def test_describe() -> None:
    result = BackupResult(
        folder=Path("/b/hk-20261212T030405Z"),
        events=7,
        removed=(Path("/b/hk-20261205T030405Z"),),
        failures=0,
    )
    assert describe(result) == (
        "backup: wrote /b/hk-20261212T030405Z (7 events); deleted 1 older backups"
    )


def test_describe_names_failures() -> None:
    result = BackupResult(folder=Path("/b/hk-1"), events=0, removed=(), failures=2)
    assert describe(result).endswith(
        "; 2 older backups could not be deleted or listed (the log names them)"
    )
