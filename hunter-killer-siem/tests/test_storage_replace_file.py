"""Tests for `storage.writer.replace_file()`: Phase 2, Block 7.

`replace_file(con, run, events, errors)` is what `reprocess` uses after a parser fix: it deletes
one file's `events` and `parse_errors` rows, then saves the new read of that file, all in one
transaction. `ingest_runs` rows are history and are never deleted.

The key case: the fixed parser gives the SAME event_id (the ID comes from the raw line, not the
parsed fields), so the old row must be deleted and the new one inserted inside one transaction.
"""

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import duckdb
import pytest
from test_storage_save_file import FILE, _counts, _error, _errors, _event, _events, _run

from hunter_killer.storage import writer
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import ReplaceResult, SaveResult, replace_file, save_file

OTHER = "7c21_auth.log.1.gz"


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(tmp_path / "hk.duckdb")
    create_schema(c)
    yield c
    c.close()


def _fixed(i: int, source_file: str = FILE) -> StoredEvent:
    """Event i as a fixed parser would make it: same event_id as `_event(i)`, new hostname."""
    old = _event(i, source_file=source_file)
    data = old.event.model_dump()
    data["target"]["hostname"] = "lab-web01-fixed"
    event = type(old.event).model_validate(data)
    return StoredEvent(event=event, source_file=source_file, record_index=i)


def _hosts(con: duckdb.DuckDBPyConnection, source_file: str = FILE) -> list[tuple[Any, ...]]:
    """(record_index, target_hostname, hostname inside the JSON) for one file's events."""
    return con.execute(
        "SELECT record_index, target_hostname, json_extract_string(event, '$.target.hostname') "
        "FROM events WHERE source_file = ? ORDER BY record_index",
        [source_file],
    ).fetchall()


def _owners(con: duckdb.DuckDBPyConnection) -> list[tuple[Any, ...]]:
    return con.execute(
        "SELECT source_file, record_index FROM events ORDER BY source_file, record_index"
    ).fetchall()


# --- Replacing -------------------------------------------------------------------------------


def test_a_fixed_parser_replaces_the_files_rows_with_the_same_event_ids(
    con: duckdb.DuckDBPyConnection,
) -> None:
    save_file(con, _run(), _events(), _errors())  # 3 events, errors at 4 and 5, 1 skipped
    old_ids = {row[0] for row in con.execute("SELECT event_id FROM events").fetchall()}

    # The fixed parser now reads record 4 as an event too; only record 5 still fails.
    events = [_fixed(1), _fixed(2), _fixed(3), _fixed(4)]
    result = replace_file(con, _run(), events, [_error(5)])

    assert result == ReplaceResult(
        deleted_events=3,
        deleted_errors=2,
        saved=SaveResult(run_id=2, stored=4, duplicates=0, failed=1),
    )
    new_ids = {row[0] for row in con.execute("SELECT event_id FROM events").fetchall()}
    assert old_ids < new_ids  # the 3 old IDs came back, plus record 4's
    # Both the column and the JSON hold the fixed value: the rows really were replaced.
    assert _hosts(con) == [(i, "lab-web01-fixed", "lab-web01-fixed") for i in (1, 2, 3, 4)]
    errors = con.execute("SELECT record_index FROM parse_errors").fetchall()
    assert errors == [(5,)]
    assert _counts(con) == (4, 1, 2)  # two run rows: the first read is kept as history


def test_rows_the_new_read_no_longer_makes_are_gone(con: duckdb.DuckDBPyConnection) -> None:
    save_file(con, _run(), _events(), _errors())
    # Now every record parses, and record 3 turns out to be a blank line.
    events = [_fixed(1), _fixed(2), _fixed(4), _fixed(5)]
    result = replace_file(con, _run(skipped=2), events, [])
    assert (result.deleted_events, result.deleted_errors) == (3, 2)
    assert [row[0] for row in _hosts(con)] == [1, 2, 4, 5]
    assert _counts(con) == (4, 0, 2)


def test_the_run_rows_are_history_and_stay(con: duckdb.DuckDBPyConnection) -> None:
    save_file(con, _run(), _events(), _errors())
    replace_file(con, _run(), _events(), _errors())
    replace_file(con, _run(), _events(), _errors())
    rows = con.execute(
        "SELECT run_id, stored, duplicates, failed FROM ingest_runs ORDER BY run_id"
    ).fetchall()
    assert rows == [(1, 3, 0, 2), (2, 3, 0, 2), (3, 3, 0, 2)]  # each replace stored afresh
    assert _counts(con) == (3, 2, 3)


def test_a_file_never_stored_deletes_nothing_and_is_saved(con: duckdb.DuckDBPyConnection) -> None:
    result = replace_file(con, _run(), _events(), _errors())
    assert result == ReplaceResult(
        deleted_events=0,
        deleted_errors=0,
        saved=SaveResult(run_id=1, stored=3, duplicates=0, failed=2),
    )
    assert _counts(con) == (3, 2, 1)


def test_many_rows_are_deleted_and_put_back(con: duckdb.DuckDBPyConnection) -> None:
    # 1,201 crosses the 500-row chunks on the way back in.
    run = _run(records_read=1201, skipped=0)
    save_file(con, run, [_event(i) for i in range(1, 1202)], [])
    result = replace_file(con, run, [_fixed(i) for i in range(1, 1202)], [])
    assert (result.deleted_events, result.saved.stored, result.saved.duplicates) == (1201, 1201, 0)
    row = con.execute("SELECT count(*) FROM events WHERE target_hostname = 'lab-web01-fixed'")
    assert row.fetchone() == (1201,)


# --- Other files are never touched -----------------------------------------------------------


def test_another_files_rows_are_not_deleted(con: duckdb.DuckDBPyConnection) -> None:
    save_file(con, _run(), _events(), _errors())
    other_run = _run(source_file=OTHER, records_read=3, skipped=0)
    save_file(con, other_run, [_event(i, source_file=OTHER) for i in (7, 8)], [_error(9, OTHER)])

    result = replace_file(con, _run(), _events(), _errors())
    assert (result.deleted_events, result.deleted_errors) == (3, 2)  # FILE's rows only
    assert _owners(con) == [(FILE, 1), (FILE, 2), (FILE, 3), (OTHER, 7), (OTHER, 8)]
    errors = con.execute("SELECT source_file, record_index FROM parse_errors ORDER BY 1, 2")
    assert errors.fetchall() == [(FILE, 4), (FILE, 5), (OTHER, 9)]


def test_an_event_id_owned_by_another_file_stays_there_and_counts_as_a_duplicate(
    con: duckdb.DuckDBPyConnection,
) -> None:
    # OTHER already stored the event with record 3's ID (the same line in a rotated copy).
    other_run = _run(source_file=OTHER, records_read=1, skipped=0)
    save_file(
        con, other_run, [StoredEvent(event=_event(3).event, source_file=OTHER, record_index=3)], []
    )
    save_file(con, _run(), _events(), _errors())  # record 3 is a duplicate here

    result = replace_file(con, _run(), [_fixed(1), _fixed(2), _fixed(3)], _errors())
    assert result.deleted_events == 2  # FILE only ever owned records 1 and 2
    assert result.saved == SaveResult(run_id=3, stored=2, duplicates=1, failed=2)
    assert _owners(con) == [(FILE, 1), (FILE, 2), (OTHER, 3)]
    assert _hosts(con, OTHER) == [(3, "lab-web01", "lab-web01")]  # not overwritten


# --- Refused or failed: nothing deleted ------------------------------------------------------


def test_a_wrong_file_is_refused_before_anything_is_deleted(
    con: duckdb.DuckDBPyConnection,
) -> None:
    save_file(con, _run(), _events(), _errors())
    message = "records_read is 7, but events (3) + errors (2) + skipped (1) = 6"
    with pytest.raises(ValueError, match=re.escape(message)):
        replace_file(con, _run(records_read=7), _events(), _errors())
    with pytest.raises(TypeError, match="events: position 0 is a dict"):
        replace_file(con, _run(), [{}, _event(2), _event(3)], _errors())  # type: ignore[list-item]
    assert _counts(con) == (3, 2, 1)


@pytest.mark.parametrize(
    ("status", "reason"),
    [("rejected", "file over HK_MAX_FILE_MB"), ("skipped", "CloudTrail digest")],
)
def test_a_rejected_or_skipped_reread_is_refused_and_the_old_rows_stay(
    con: duckdb.DuckDBPyConnection, status: str, reason: str
) -> None:
    # Such a run carries no rows, so letting it through would wipe the file and store nothing.
    save_file(con, _run(), _events(), _errors())
    run = _run(status=status, reason=reason, records_read=0, skipped=0)
    message = (
        f"a {status} run cannot replace a file's stored rows ({reason}); the old rows are kept"
    )
    with pytest.raises(ValueError, match=re.escape(message)):
        replace_file(con, run, [], [])
    assert _counts(con) == (3, 2, 1)  # no rows deleted, and no run row added
    assert _hosts(con) == [(i, "lab-web01", "lab-web01") for i in (1, 2, 3)]


def test_a_failure_after_the_deletes_puts_everything_back(
    con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    save_file(con, _run(), _events(), _errors())

    def broken_run_insert(c: duckdb.DuckDBPyConnection, *args: Any, **kwargs: Any) -> int:
        c.execute("INSERT INTO ingest_runs (status) VALUES ('ok')")  # NOT NULL columns missing
        return 0

    monkeypatch.setattr(writer, "_insert_run", broken_run_insert)
    with pytest.raises(StorageError, match="nothing was stored") as caught:
        replace_file(con, _run(skipped=3), [_fixed(1), _fixed(2), _fixed(3)], [])
    assert isinstance(caught.value.__cause__, duckdb.ConstraintException)
    # The deletes and the new inserts are both undone: the old rows are back, unchanged.
    assert _counts(con) == (3, 2, 1)
    assert _hosts(con) == [(i, "lab-web01", "lab-web01") for i in (1, 2, 3)]

    monkeypatch.undo()
    assert replace_file(con, _run(), _events(), _errors()).deleted_events == 3
