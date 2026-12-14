"""Tests for `storage.connection.connect()`: Phase 2, Block 1.

`connect()` opens the one DuckDB file, makes its folder if needed, sets the time zone to UTC,
and turns DuckDB's raw errors into clear ones. It creates no tables (that is Block 2).
"""

import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb
import pytest

from hunter_killer.storage.connection import DatabaseLockedError, StorageError, connect


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No HK_DB_PATH from your shell, and an empty temporary current folder (so no real `.env`
    and no real `data/` folder can change a result)."""
    monkeypatch.delenv("HK_DB_PATH", raising=False)
    monkeypatch.chdir(tmp_path)


def _one(con: duckdb.DuckDBPyConnection, sql: str) -> object:
    """Run a fixed SQL text (no outside values) and return the first column of the first row."""
    row = con.execute(sql).fetchone()
    assert row is not None
    return row[0]


def test_creates_the_file_and_sets_utc(tmp_path: Path) -> None:
    db = tmp_path / "hk.duckdb"
    con = connect(db)
    try:
        assert db.is_file()
        assert _one(con, "SELECT current_setting('TimeZone')") == "UTC"
    finally:
        con.close()


def test_time_with_an_offset_reads_back_as_the_same_moment_in_utc(tmp_path: Path) -> None:
    # 08:00:01 at UTC-6 (this Mac's CST) is 14:00:01 UTC. The value must come back as that
    # exact moment, carrying a zero UTC offset, not in the machine's local time zone.
    con = connect(tmp_path / "hk.duckdb")
    try:
        value = _one(con, "SELECT TIMESTAMPTZ '2026-12-05 08:00:01-06'")
    finally:
        con.close()
    assert isinstance(value, datetime)
    assert value == datetime(2026, 12, 5, 14, 0, 1, tzinfo=UTC)
    assert value.utcoffset() == timedelta(0)


def test_creates_a_missing_parent_folder(tmp_path: Path) -> None:
    db = tmp_path / "not" / "there" / "hk.duckdb"
    connect(db).close()
    assert db.is_file()


def test_no_argument_uses_hk_db_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    db = tmp_path / "from_env.duckdb"
    monkeypatch.setenv("HK_DB_PATH", str(db))
    connect().close()
    assert db.is_file()


def test_no_argument_and_no_setting_uses_the_default_path(tmp_path: Path) -> None:
    # The current folder is tmp_path (see the fixture), so the default lands there.
    connect().close()
    assert (tmp_path / "data" / "hunter_killer.duckdb").is_file()


def test_a_folder_is_rejected_with_its_path(tmp_path: Path) -> None:
    # Check the exact phrase, not just the word "folder": the message echoes the path, and on macOS
    # pytest's temporary path (/private/var/folders/...) and this test's name both contain
    # "folder". An earlier version checked only the word and passed with the folder check deleted.
    folder = tmp_path / "events_dir"
    folder.mkdir()
    with pytest.raises(StorageError) as caught:
        connect(folder)
    assert not isinstance(caught.value, DatabaseLockedError)
    assert str(folder) in str(caught.value)
    assert "is a folder; HK_DB_PATH must name a database file" in str(caught.value)


# A second Python process opens the file and holds it. One process may open the same file
# twice (both connections share one database), so only a real second process shows the lock.
_HOLDER = """
import sys, time, duckdb
con = duckdb.connect(sys.argv[1])
print("held", flush=True)
time.sleep(30)
"""


def test_a_file_held_by_another_process_gives_a_clear_error(tmp_path: Path) -> None:
    db = tmp_path / "hk.duckdb"
    # `with Popen(...)` closes the output pipe and waits for the process when the block ends.
    # (A first version only killed it, which left the pipe open: a ResourceWarning under -W error.)
    with subprocess.Popen(  # noqa: S603 (fixed script, our own interpreter, no shell)
        [sys.executable, "-c", _HOLDER, str(db)],
        stdout=subprocess.PIPE,
        text=True,
    ) as holder:
        try:
            assert holder.stdout is not None
            assert holder.stdout.readline().strip() == "held"
            with pytest.raises(DatabaseLockedError) as caught:
                connect(db)
        finally:
            holder.kill()
    message = str(caught.value)
    assert str(db) in message
    assert "another Hunter-Killer process" in message
    # The original DuckDB error is kept as the cause, for debugging.
    assert isinstance(caught.value.__cause__, duckdb.IOException)
