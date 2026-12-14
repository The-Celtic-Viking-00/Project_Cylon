"""Tests for the runner's `ingest_once`: Phase 3, Block 9b (walking the inbox).

Rules: docs/architecture.md, "Walking the inbox" (Don, 2026-12-10), and build-plan.md, Block 9.
"""

import logging
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer import runner
from hunter_killer.config import Settings
from hunter_killer.runner import FileResult, InboxState, PassResult, ingest_once
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.schema import create_schema

SAMPLES = Path(__file__).parent / "samples"
START = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
LINE = b"Dec  9 08:00:00 web1 CRON[1]: (root) CMD (true)\n"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        inbox_settle_seconds=5,
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path)
    create_schema(c)
    yield c
    c.close()


def _put(settings: Settings, relative: str, data: bytes = LINE, age: float = 60) -> Path:
    """Write `data` at inbox/<relative>, last changed `age` seconds before START."""
    path = settings.inbox_dir / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    stamp = (START - timedelta(seconds=age)).timestamp()
    os.utime(path, (stamp, stamp))
    return path


def _pass(settings: Settings, con: duckdb.DuckDBPyConnection, state: InboxState) -> PassResult:
    return ingest_once(settings, con, state=state, started_at=START)


def _statuses(result: PassResult, settings: Settings) -> dict[str, str]:
    return {
        path.relative_to(settings.inbox_dir).as_posix(): file.status for path, file in result.files
    }


def _count(con: duckdb.DuckDBPyConnection, table: str) -> Any:
    return con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]  # noqa: S608 (fixed names)


# --- the walk -----------------------------------------------------------------------------------


def test_makes_the_inbox_folders(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    result = _pass(settings, con, InboxState())
    assert (settings.inbox_dir / "AWS_CLOUDTRAIL").is_dir()
    assert (settings.inbox_dir / "NIX_SYSTEM").is_dir()
    assert result == PassResult(started_at=START, files=())


def test_reads_every_file_in_sorted_order_with_one_received_time(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    _put(settings, "NIX_SYSTEM/b.log")
    _put(settings, "NIX_SYSTEM/a.log", LINE + LINE)
    trail = (SAMPLES / "AWS_CLOUDTRAIL" / "access_denied.json").read_bytes()
    _put(settings, "AWS_CLOUDTRAIL/AWSLogs/111122223333/CloudTrail/us-east-1/x.json", trail)
    result = _pass(settings, con, InboxState())
    assert [p.relative_to(settings.inbox_dir).as_posix() for p, _ in result.files] == [
        "AWS_CLOUDTRAIL/AWSLogs/111122223333/CloudTrail/us-east-1/x.json",
        "NIX_SYSTEM/a.log",
        "NIX_SYSTEM/b.log",
    ]
    assert all(file.status == "ok" for _, file in result.files)
    assert _count(con, "events") == 3  # 1 CloudTrail + 2 identical lines (2 IDs); b.log repeats a
    times = con.execute("SELECT DISTINCT started_at FROM ingest_runs").fetchall()
    assert times == [(START,)]


def test_default_start_time_is_now(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    before = datetime.now(UTC)
    result = ingest_once(settings, con, state=InboxState())
    assert before <= result.started_at <= datetime.now(UTC)


def test_unsettled_file_is_listed_and_left(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = _put(settings, "NIX_SYSTEM/new.log", age=1)
    result = _pass(settings, con, InboxState())
    assert result.files == ((path, FileResult(status="not_settled")),)
    assert path.exists()


def test_hidden_files_and_folders_are_skipped_silently(
    settings: Settings, con: duckdb.DuckDBPyConnection, caplog: pytest.LogCaptureFixture
) -> None:
    _put(settings, "NIX_SYSTEM/.tmp-abc")
    _put(settings, "NIX_SYSTEM/.DS_Store")
    _put(settings, "NIX_SYSTEM/.git/x.log")
    _put(settings, ".DS_Store")  # hidden names directly in the inbox, too
    _put(settings, ".Trash/x.log")
    with caplog.at_level(logging.WARNING):
        result = _pass(settings, con, InboxState())
    assert result.files == ()
    assert caplog.records == []


# --- left alone, with one warning ---------------------------------------------------------------


def test_unknown_folder_is_left_alone_with_one_warning(
    settings: Settings, con: duckdb.DuckDBPyConnection, caplog: pytest.LogCaptureFixture
) -> None:
    path = _put(settings, "SYSLOGS/x.log")
    state = InboxState()
    with caplog.at_level(logging.WARNING, logger="hunter_killer.runner"):
        _pass(settings, con, state)
        _pass(settings, con, state)  # a second pass: no second warning
    assert path.exists()
    assert [r.getMessage() for r in caplog.records] == [
        "inbox folder 'SYSLOGS' is not a log type; its files are left alone"
    ]


def test_log_type_without_a_reader_is_left_alone(
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Every label has a reader since Phase 11; take one away to see the rule still holds.
    monkeypatch.setattr(runner, "INGESTIBLE", runner.INGESTIBLE - {runner.LogType.AWS_ROUTE_53})
    path = _put(settings, "AWS_ROUTE_53/queries.log")
    with caplog.at_level(logging.WARNING, logger="hunter_killer.runner"):
        result = _pass(settings, con, InboxState())
    assert result.files == ()
    assert path.exists()
    assert [r.getMessage() for r in caplog.records] == [
        "AWS_ROUTE_53 files can't be read yet; they are left alone"
    ]


def test_loose_file_in_the_inbox_is_left_alone(
    settings: Settings, con: duckdb.DuckDBPyConnection, caplog: pytest.LogCaptureFixture
) -> None:
    path = _put(settings, "auth.log")
    with caplog.at_level(logging.WARNING, logger="hunter_killer.runner"):
        _pass(settings, con, InboxState())
    assert path.exists()
    assert [r.getMessage() for r in caplog.records] == [
        "'auth.log' is not in a log-type folder; it is left alone"
    ]


def test_symbolic_links_are_never_followed(
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
) -> None:
    secret = tmp_path / "secret.log"
    secret.write_bytes(LINE)
    folder = settings.inbox_dir / "NIX_SYSTEM"
    folder.mkdir(parents=True)
    (folder / "link.log").symlink_to(secret)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.log").write_bytes(LINE)
    (folder / "linked_dir").symlink_to(outside, target_is_directory=True)
    state = InboxState()
    with caplog.at_level(logging.WARNING, logger="hunter_killer.runner"):
        result = _pass(settings, con, state)
        _pass(settings, con, state)
    assert result.files == ()
    assert _count(con, "events") == 0
    assert (folder / "link.log").is_symlink() and secret.exists()
    assert sorted(r.getMessage() for r in caplog.records) == [
        "NIX_SYSTEM/link.log is a symbolic link; it is never followed or read",
        "NIX_SYSTEM/linked_dir is a symbolic link; it is never followed or read",
    ]


def test_linked_log_type_folder_is_never_followed(
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.log").write_bytes(LINE)
    settings.inbox_dir.mkdir()
    (settings.inbox_dir / "NIX_SYSTEM").symlink_to(outside, target_is_directory=True)
    with caplog.at_level(logging.WARNING, logger="hunter_killer.runner"):
        result = _pass(settings, con, InboxState())
    assert result.files == ()
    assert [r.getMessage() for r in caplog.records] == [
        "NIX_SYSTEM is a symbolic link; it is never followed or read"
    ]


# --- parser bugs --------------------------------------------------------------------------------


def _break_syslog_parser(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    calls: list[int] = []

    def broken(*args: object, **kwargs: object) -> list[object]:
        calls.append(1)
        raise KeyError("oops")

    monkeypatch.setattr(runner, "parse_nix_system", broken)
    return calls


def test_parser_bug_is_logged_and_the_pass_goes_on(
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # P3-fix (Don, 2026-12-11): the record becomes a parse error; the file is read and archived.
    _break_syslog_parser(monkeypatch)
    bad = _put(settings, "NIX_SYSTEM/auth.log")
    trail = (SAMPLES / "AWS_CLOUDTRAIL" / "access_denied.json").read_bytes()
    _put(settings, "AWS_CLOUDTRAIL/x.json", trail)
    with caplog.at_level(logging.ERROR, logger="hunter_killer.runner"):
        result = _pass(settings, con, InboxState())
    assert _statuses(result, settings) == {
        "AWS_CLOUDTRAIL/x.json": "ok",
        "NIX_SYSTEM/auth.log": "ok",
    }
    assert [file.parser_bugs for _, file in result.files] == [0, 1]
    assert not bad.exists()
    [record] = caplog.records
    assert record.getMessage().startswith(
        "NIX_SYSTEM parser failed on auth.log, record 1: KeyError"
    )
    assert record.exc_info is not None  # the full traceback goes to the log


# --- storage errors stop the pass ---------------------------------------------------------------


def test_storage_error_stops_the_pass(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_save(*args: object) -> None:
        raise StorageError("disk full")

    monkeypatch.setattr(runner, "save_file", failing_save)
    a = _put(settings, "NIX_SYSTEM/a.log")
    b = _put(settings, "NIX_SYSTEM/b.log")
    with pytest.raises(StorageError):
        _pass(settings, con, InboxState())
    assert a.exists() and b.exists()
