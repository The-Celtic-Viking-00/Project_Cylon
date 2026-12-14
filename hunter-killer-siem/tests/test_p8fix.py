"""Tests for Block P8-fix: the Phase 8 security review's findings.

Report: "Phase 8 security review (OWASP Top 10)". Rules: docs/architecture.md, "Backups (Phase 8)".

- F1: `serve` backs up only when one is due (no backup, or the newest a day old or more), so
  restarts can't push a week of daily backups out. `hunter-killer backup` always writes one.
- F2: a folder `backup` creates is made owner-only; one that already exists is never changed, and
  a warning says when others can read it.
- F3: `restore(folder, new_db)` imports into a new file only, with SQL limited to the backup
  folder, so SQL planted in a backup's `schema.sql` can't touch any other file.
- Coverage gaps the review listed: a backup folder that can't be made, a log-type folder removed
  during a prune, a GeoIP record whose `names` is not a map, read errors in `read_capped`.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest

import hunter_killer.api.serve as serve_module
from hunter_killer.api.db import Database
from hunter_killer.config import Settings
from hunter_killer.enrich import files as files_module
from hunter_killer.enrich.files import ContextFileError, read_capped
from hunter_killer.enrich.geoip import _english
from hunter_killer.storage.backup import BackupError, backup, due, restore
from hunter_killer.storage.connection import connect
from hunter_killer.storage.retention import prune
from hunter_killer.storage.schema import create_schema

NOW = datetime(2026, 12, 12, 3, 4, 5, tzinfo=UTC)
DAY = timedelta(days=1)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path, backup_dir=settings.backup_dir)
    create_schema(c)
    yield c
    c.close()


def _names(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir())


# --- F1: a backup only when one is due ---------------------------------------------------------


def test_due_with_no_backup_yet(settings: Settings, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        assert due(settings, now=NOW, every=DAY)  # not even a folder
    assert caplog.text == ""  # no folder yet is normal, not a warning
    settings.backup_dir.mkdir()
    assert due(settings, now=NOW, every=DAY)  # an empty folder


def test_due_goes_by_the_newest_backup(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    backup(con, settings, now=NOW - 3 * DAY)
    backup(con, settings, now=NOW - DAY + timedelta(seconds=1))  # a second short of a day
    assert not due(settings, now=NOW, every=DAY)
    assert due(settings, now=NOW + timedelta(seconds=1), every=DAY)  # exactly a day: due


def test_only_real_backups_count(settings: Settings, tmp_path: Path) -> None:
    folder = settings.backup_dir
    folder.mkdir()
    (folder / "hk-20261212T000000Z").write_text("a file, not a backup")
    (folder / ".tmp-hk-20261212T000000Z").mkdir()  # half done
    (folder / "hk-20261212T000000Z.old").mkdir()
    (tmp_path / "elsewhere").mkdir()
    (folder / "hk-20261212T010000Z").symlink_to(tmp_path / "elsewhere")
    (folder / "hk-20261399T000000Z").mkdir()  # the right shape, but month 13
    assert due(settings, now=NOW, every=DAY)


def test_a_backup_dated_after_now_is_not_due(settings: Settings) -> None:
    # The clock went back. A new backup would sort before the existing one and be the first to
    # go; wait until the clock passes it instead.
    (settings.backup_dir / "hk-20261220T000000Z").mkdir(parents=True)
    assert not due(settings, now=NOW, every=DAY)


def test_due_needs_a_time_zone(settings: Settings) -> None:
    with pytest.raises(ValueError, match="time zone"):
        due(settings, now=datetime(2026, 12, 12), every=DAY)  # noqa: DTZ001 - the point


def test_restarting_serve_keeps_the_older_backups(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    # The review's lab: six daily backups, then seven restarts of serve.
    for day in range(1, 7):
        (settings.backup_dir / f"hk-202612{day:02d}T000000Z").mkdir(parents=True)
    db = Database(con, timeout_seconds=5, memory_mb=256)

    async def restart() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(serve_module.maintain(db, settings, stop))
        await asyncio.sleep(0.3)  # the start-up run
        stop.set()
        await asyncio.wait_for(task, timeout=10)

    for _ in range(7):
        asyncio.run(restart())
    names = _names(settings.backup_dir)
    assert names[:6] == [f"hk-202612{day:02d}T000000Z" for day in range(1, 7)]
    assert len(names) == 7  # today's one backup, written once


def test_serve_says_when_a_backup_is_not_due(
    con: duckdb.DuckDBPyConnection, settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    backup(con, settings, now=datetime.now(UTC))
    db = Database(con, timeout_seconds=5, memory_mb=256)

    async def main() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(serve_module.maintain(db, settings, stop))
        await asyncio.sleep(0.3)
        stop.set()
        await asyncio.wait_for(task, timeout=10)

    with caplog.at_level(logging.INFO):
        asyncio.run(main())
    assert "backup: not due; the newest is hk-" in caplog.text
    assert len(_names(settings.backup_dir)) == 1


# --- F2: never change a folder backup did not make ---------------------------------------------


def test_a_new_folder_is_made_private(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    backup(con, settings, now=NOW)
    assert settings.backup_dir.stat().st_mode & 0o777 == 0o700


def test_a_new_folder_is_exactly_owner_only_whatever_the_umask(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    # A umask that also takes the owner's write bit away: mkdir alone would give 500.
    old = os.umask(0o277)
    try:
        backup(con, settings, now=NOW)
    finally:
        os.umask(old)
    assert settings.backup_dir.stat().st_mode & 0o777 == 0o700


def test_a_shared_folder_is_left_as_it_is_with_a_warning(
    con: duckdb.DuckDBPyConnection, settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    settings.backup_dir.mkdir()
    settings.backup_dir.chmod(0o1777)  # like /tmp
    with caplog.at_level(logging.WARNING):
        backup(con, settings, now=NOW)
    assert settings.backup_dir.stat().st_mode & 0o7777 == 0o1777
    folder = settings.backup_dir.resolve()
    assert f"{folder} can be read by other users; run chmod 700 {folder}" in caplog.text


def test_a_private_existing_folder_gets_no_warning(
    con: duckdb.DuckDBPyConnection, settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    settings.backup_dir.mkdir(mode=0o700)
    settings.backup_dir.chmod(0o700)
    with caplog.at_level(logging.WARNING):
        backup(con, settings, now=NOW)
    assert "other users" not in caplog.text


def test_a_backup_folder_that_can_t_be_made_is_one_clear_error(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    settings.backup_dir.write_text("a file where the folder should be")
    with pytest.raises(BackupError, match="can't prepare the backup folder"):
        backup(con, settings, now=NOW)


# --- F3: a confined restore ----------------------------------------------------------------------


def test_restore_makes_a_working_copy(
    con: duckdb.DuckDBPyConnection, settings: Settings, tmp_path: Path
) -> None:
    con.execute(
        "INSERT INTO ingest_runs (source_file, original_name, log_type, started_at, finished_at,"
        " records_read, skipped, stored, duplicates, failed, status)"
        " VALUES ('a', 'a', 'NIX_SYSTEM', ?, ?, 0, 0, 0, 0, 0, 'ok')",
        [NOW, NOW],
    )
    written = backup(con, settings, now=NOW)
    moved = tmp_path / "usb" / "it's here"  # moved, with a quote in the path
    shutil.move(written.folder, moved)
    assert restore(moved, tmp_path / "restored.duckdb") == 0  # events in it
    again = connect(tmp_path / "restored.duckdb")
    try:
        assert again.execute("SELECT count(*) FROM ingest_runs").fetchone() == (1,)
        assert again.execute("SELECT nextval('ingest_runs_run_id')").fetchone() == (2,)
    finally:
        again.close()


def test_planted_sql_in_a_backup_can_t_touch_other_files(
    con: duckdb.DuckDBPyConnection, settings: Settings, tmp_path: Path
) -> None:
    written = backup(con, settings, now=NOW)
    target = tmp_path / "pwned.txt"
    with (written.folder / "schema.sql").open("a", encoding="utf-8") as sql:
        sql.write(f"COPY (SELECT 'pwned') TO '{target}';\n")
    restored = tmp_path / "restored.duckdb"
    with pytest.raises(BackupError, match="restore from .* failed"):
        restore(written.folder, restored)
    assert not target.exists()
    assert not restored.exists()  # no half-restored database left behind


def test_restore_never_overwrites(
    con: duckdb.DuckDBPyConnection, settings: Settings, tmp_path: Path
) -> None:
    written = backup(con, settings, now=NOW)
    with pytest.raises(BackupError, match="already exists; restore into a new file"):
        restore(written.folder, settings.db_path)  # the live database
    assert settings.db_path.exists()


def test_restore_needs_a_backup_folder(tmp_path: Path) -> None:
    with pytest.raises(BackupError, match="is not a backup folder"):
        restore(tmp_path / "nope", tmp_path / "r.duckdb")
    (tmp_path / "link").symlink_to(tmp_path)
    with pytest.raises(BackupError, match="is not a backup folder"):
        restore(tmp_path / "link", tmp_path / "r.duckdb")


# --- coverage gaps from the review ---------------------------------------------------------------


def test_a_log_type_folder_removed_during_a_prune_is_not_a_failure(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    gone = settings.archive_dir / "NIX_SYSTEM"
    gone.mkdir(parents=True)
    real = os.scandir

    def scandir(path: Any) -> Any:
        if str(path) == str(gone):
            raise FileNotFoundError(2, "No such file or directory")
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    assert prune(con, settings, now=NOW).file_failures == 0


def test_a_geoip_name_that_is_not_a_map_is_skipped() -> None:
    assert _english({"names": "Australia"}) is None
    assert _english({"names": {"en": "Australia"}}) == "Australia"


def test_a_read_error_is_one_clear_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "a.csv"
    path.write_text("x")

    real_fdopen = files_module.os.fdopen

    class Broken:
        """The open file, but reading it fails, as on a failing disk."""

        def __init__(self, handle: Any) -> None:
            self.handle = handle

        def __enter__(self) -> Broken:
            return self

        def __exit__(self, *args: object) -> None:
            self.handle.close()

        def fileno(self) -> int:
            return int(self.handle.fileno())

        def read(self, size: int) -> bytes:
            raise OSError(5, "Input/output error")

    monkeypatch.setattr(files_module.os, "fdopen", lambda fd, mode: Broken(real_fdopen(fd, mode)))
    with pytest.raises(ContextFileError, match="can't be read: Input/output error"):
        read_capped(path, 100, ContextFileError)


def test_a_file_that_grows_while_read_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "a.csv"
    path.write_text("x" * 10)
    real = files_module.os.fstat

    class Small:
        """fstat's answer from before the file grew."""

        def __init__(self, info: os.stat_result) -> None:
            self.st_mode, self.st_size = info.st_mode, 5

    monkeypatch.setattr(files_module.os, "fstat", lambda fd: Small(real(fd)))
    with pytest.raises(ContextFileError, match="grew larger than 9 bytes while it was read"):
        read_capped(path, 9, ContextFileError)
