"""Tests for `storage.writer.save_file()`: Phase 2, Block 5b.

`save_file(con, run, events, errors)` saves one file's events, parse errors and run row in one
transaction. It counts `stored`, `duplicates` and `failed` itself, checks the counts and that every
row belongs to this run before writing anything, and stores nothing if any step fails.
"""

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest
from test_udm_models import _ssh_failed_login

from hunter_killer.storage import writer
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.runs import IngestRun, StoredParseError
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import SaveResult, save_file
from hunter_killer.udm import UdmEvent, make_event_id

FILE = "3f9a_auth.log.gz"
T = datetime(2026, 12, 5, 14, 0, 1, tzinfo=UTC)


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(tmp_path / "hk.duckdb")
    create_schema(c)
    yield c
    c.close()


def _event(i: int, source_file: str = FILE, log_type: str = "NIX_SYSTEM") -> StoredEvent:
    data = _ssh_failed_login()
    data["metadata"]["id"] = make_event_id("NIX_SYSTEM", f"line {i}", 1)
    data["metadata"]["log_type"] = log_type
    event = UdmEvent.model_validate(data)
    return StoredEvent(event=event, source_file=source_file, record_index=i)


def _error(i: int, source_file: str = FILE, log_type: str = "NIX_SYSTEM") -> StoredParseError:
    return StoredParseError(
        log_type=log_type,
        source_file=source_file,
        record_index=i,
        received_at=T,
        reason="no syslog header",
        raw_excerpt=f"garbage {i}",
    )


def _run(**changes: Any) -> IngestRun:
    fields: dict[str, Any] = {
        "source_file": FILE,
        "original_name": "auth.log",
        "log_type": "NIX_SYSTEM",
        "started_at": T,
        "finished_at": T + timedelta(seconds=2),
        "records_read": 6,
        "skipped": 1,
        "status": "ok",
    }
    fields.update(changes)
    return IngestRun(**fields)


# The 6-record file from the plan: records 1-3 parse, 4-5 fail, 6 is a blank line (skipped).
def _events() -> list[StoredEvent]:
    return [_event(1), _event(2), _event(3)]


def _errors() -> list[StoredParseError]:
    return [_error(4), _error(5)]


def _counts(con: duckdb.DuckDBPyConnection) -> tuple[int, int, int]:
    """Rows in (events, parse_errors, ingest_runs)."""
    counts = []
    for table in ("events", "parse_errors", "ingest_runs"):  # fixed names, no outside text
        row = con.execute(f"SELECT count(*) FROM {table}").fetchone()  # noqa: S608
        assert row is not None
        counts.append(int(row[0]))
    return (counts[0], counts[1], counts[2])


def _run_rows(con: duckdb.DuckDBPyConnection) -> list[tuple[Any, ...]]:
    return con.execute(
        "SELECT run_id, source_file, original_name, log_type, started_at, finished_at, "
        "records_read, stored, duplicates, failed, skipped, status, reason "
        "FROM ingest_runs ORDER BY run_id"
    ).fetchall()


# --- Saving ----------------------------------------------------------------------------------


def test_a_whole_file_is_saved_with_exact_counts(con: duckdb.DuckDBPyConnection) -> None:
    result = save_file(con, _run(), _events(), _errors())
    assert result == SaveResult(run_id=1, stored=3, duplicates=0, failed=2)
    assert _counts(con) == (3, 2, 1)
    assert _run_rows(con) == [
        (1, FILE, "auth.log", "NIX_SYSTEM", T, T + timedelta(seconds=2), 6, 3, 0, 2, 1, "ok", None)
    ]
    errors = con.execute(
        "SELECT log_type, source_file, record_index, received_at, reason, raw_excerpt "
        "FROM parse_errors ORDER BY record_index"
    ).fetchall()
    assert errors == [
        ("NIX_SYSTEM", FILE, 4, T, "no syslog header", "garbage 4"),
        ("NIX_SYSTEM", FILE, 5, T, "no syslog header", "garbage 5"),
    ]


def test_the_same_file_saved_twice_counts_duplicates_and_keeps_one_copy_of_errors(
    con: duckdb.DuckDBPyConnection,
) -> None:
    # A crash after the commit but before the file was moved: ingest reads it again.
    save_file(con, _run(), _events(), _errors())
    result = save_file(con, _run(), _events(), _errors())
    assert result == SaveResult(run_id=2, stored=0, duplicates=3, failed=2)
    assert _counts(con) == (3, 2, 2)  # events and errors not doubled; two run rows
    assert [row[7:10] for row in _run_rows(con)] == [(3, 0, 2), (0, 3, 2)]


def test_a_rejected_file_stores_only_its_run_row(con: duckdb.DuckDBPyConnection) -> None:
    run = _run(status="rejected", reason="file over HK_MAX_FILE_MB", records_read=0, skipped=0)
    assert save_file(con, run, [], []) == SaveResult(run_id=1, stored=0, duplicates=0, failed=0)
    assert _counts(con) == (0, 0, 1)
    assert _run_rows(con)[0][11:] == ("rejected", "file over HK_MAX_FILE_MB")


def test_an_unreadable_file_is_one_record_read_and_one_failed(
    con: duckdb.DuckDBPyConnection,
) -> None:
    run = _run(records_read=1, skipped=0)
    result = save_file(con, run, [], [_error(0)])
    assert result == SaveResult(run_id=1, stored=0, duplicates=0, failed=1)


def test_many_errors_go_in_more_than_one_chunk(con: duckdb.DuckDBPyConnection) -> None:
    errors = [_error(i) for i in range(1, 1202)]  # 1,201: a garbage file can be all errors
    result = save_file(con, _run(records_read=1201, skipped=0), [], errors)
    assert result.failed == 1201
    assert _counts(con) == (0, 1201, 1)


# --- Refused before anything is written ------------------------------------------------------


@pytest.mark.parametrize(
    ("run", "events", "errors", "message"),
    [
        (
            _run(records_read=7),
            _events(),
            _errors(),
            "records_read is 7, but events (3) + errors (2) + skipped (1) = 6",
        ),
        (
            _run(),
            [_event(1), _event(2, source_file="other.gz"), _event(3)],
            _errors(),
            "events: position 1 is from other.gz, not this run's 3f9a_auth.log.gz",
        ),
        (
            _run(),
            _events(),
            [_error(4), _error(5, source_file="other.gz")],
            "errors: position 1 is from other.gz, not this run's 3f9a_auth.log.gz",
        ),
        (
            _run(),
            [_event(1, log_type="AWS_CLOUDTRAIL"), _event(2), _event(3)],
            _errors(),
            "events: position 0 is AWS_CLOUDTRAIL, not this run's NIX_SYSTEM",
        ),
        (
            _run(),
            _events(),
            [_error(4, log_type="AUDITD"), _error(5)],
            "errors: position 0 is AUDITD, not this run's NIX_SYSTEM",
        ),
        (
            _run(status="rejected", reason="broken gzip"),
            _events(),
            _errors(),
            "a rejected run cannot carry events or errors",
        ),
        (
            _run(status="skipped", reason="CloudTrail digest", records_read=1, skipped=0),
            [],
            [_error(0)],
            "a skipped run cannot carry events or errors",
        ),
    ],
)
def test_a_wrong_file_is_refused_and_nothing_is_written(
    con: duckdb.DuckDBPyConnection,
    run: IngestRun,
    events: list[StoredEvent],
    errors: list[StoredParseError],
    message: str,
) -> None:
    # re.escape: the message has ( ) and +, which mean something special in a regex.
    with pytest.raises(ValueError, match=re.escape(message)):
        save_file(con, run, events, errors)
    assert _counts(con) == (0, 0, 0)


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ((_run().model_dump(), _events(), _errors()), "run is a dict, not an IngestRun"),
        ((_run(), [_event(1), {}, _event(3)], _errors()), "events: position 1 is a dict"),
        ((_run(), _events(), [{}, _error(5)]), "errors: position 0 is a dict"),
    ],
)
def test_a_wrong_type_is_refused_and_nothing_is_written(
    con: duckdb.DuckDBPyConnection, args: tuple[Any, ...], message: str
) -> None:
    with pytest.raises(TypeError, match=message):
        save_file(con, *args)
    assert _counts(con) == (0, 0, 0)


# --- A failure stores nothing ----------------------------------------------------------------


def test_a_failure_at_the_last_step_undoes_everything(
    con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken_run_insert(c: duckdb.DuckDBPyConnection, *args: Any, **kwargs: Any) -> int:
        c.execute("INSERT INTO ingest_runs (status) VALUES ('ok')")  # NOT NULL columns missing
        return 0

    monkeypatch.setattr(writer, "_insert_run", broken_run_insert)
    with pytest.raises(StorageError, match="nothing was stored") as caught:
        save_file(con, _run(), _events(), _errors())
    assert isinstance(caught.value.__cause__, duckdb.ConstraintException)
    assert _counts(con) == (0, 0, 0)  # the events and errors that went in first are undone

    monkeypatch.undo()
    assert save_file(con, _run(), _events(), _errors()).stored == 3
