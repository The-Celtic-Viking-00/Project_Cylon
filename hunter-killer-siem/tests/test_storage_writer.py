"""Tests for `storage.writer.write()`: Phase 2, Block 4.

`write(con, records)` stores events, skips any already stored, and reports exactly how many were
inserted and skipped. A failure stores nothing and leaves the connection ready for the next write.
"""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import duckdb
import pytest
from test_udm_models import _ssh_failed_login

from hunter_killer.storage import writer
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.rows import EVENT_COLUMNS, StoredEvent, event_row
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import WriteResult, write
from hunter_killer.udm import UdmEvent, make_event_id


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(tmp_path / "hk.duckdb")
    create_schema(c)
    yield c
    c.close()


def _record(i: int, record_index: int | None = None) -> StoredEvent:
    """Record number i: its own event ID (from the text "line i"), stored at position i."""
    data = _ssh_failed_login()
    data["metadata"]["id"] = make_event_id("NIX_SYSTEM", f"line {i}", 1)
    event = UdmEvent.model_validate(data)
    return StoredEvent(event=event, source_file="abc_auth.log.gz", record_index=record_index or i)


def _records(first: int, last: int) -> list[StoredEvent]:
    return [_record(i) for i in range(first, last + 1)]


def _count(con: duckdb.DuckDBPyConnection) -> int:
    row = con.execute("SELECT count(*) FROM events").fetchone()
    assert row is not None
    return int(row[0])


# --- Counting --------------------------------------------------------------------------------


def test_new_records_are_all_inserted(con: duckdb.DuckDBPyConnection) -> None:
    assert write(con, _records(1, 3)) == WriteResult(inserted=3, skipped=0)
    assert _count(con) == 3


def test_the_same_records_again_are_all_skipped(con: duckdb.DuckDBPyConnection) -> None:
    write(con, _records(1, 3))
    assert write(con, _records(1, 3)) == WriteResult(inserted=0, skipped=3)
    assert _count(con) == 3


def test_old_and_new_together_are_counted_apart(con: duckdb.DuckDBPyConnection) -> None:
    write(con, _records(1, 2))
    assert write(con, _records(1, 4)) == WriteResult(inserted=2, skipped=2)
    assert _count(con) == 4


def test_the_same_id_twice_in_one_batch_keeps_the_first(con: duckdb.DuckDBPyConnection) -> None:
    first, second = _record(1, record_index=1), _record(1, record_index=2)
    assert write(con, [first, second]) == WriteResult(inserted=1, skipped=1)
    assert con.execute("SELECT record_index FROM events").fetchall() == [(1,)]


def test_repeats_are_removed_before_duckdb_sees_them() -> None:
    # DuckDB 2.0.1 also keeps the first copy inside one INSERT (20 shuffled trials in Block 4),
    # so the test above passes without our own step. That DuckDB behavior is not documented,
    # so our rule is tested directly here: first copy kept, order kept.
    a1, b, a2, c, b2 = _record(1, 1), _record(2), _record(1, 5), _record(3), _record(2, 9)
    kept = writer._first_of_each_id([a1, b, a2, c, b2])
    assert [r.record_index for r in kept] == [1, 2, 3]


def test_write_uses_that_step(
    con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    # If write() removes repeats first, a repeat is never even turned into a row.
    made: list[int] = []
    real_event_row = writer.event_row

    def counting(record: StoredEvent) -> tuple[Any, ...]:
        made.append(record.record_index)
        return real_event_row(record)

    monkeypatch.setattr(writer, "event_row", counting)
    write(con, [_record(1, 1), _record(2), _record(1, 5)])
    assert made == [1, 2]


def test_an_empty_list_writes_nothing(con: duckdb.DuckDBPyConnection) -> None:
    assert write(con, []) == WriteResult(inserted=0, skipped=0)
    assert _count(con) == 0


def test_more_than_one_chunk_is_all_stored_and_counted(con: duckdb.DuckDBPyConnection) -> None:
    # 1,201 = two full chunks of 500 plus a last chunk of 201, so the last partial chunk counts.
    assert write(con, _records(1, 1201)) == WriteResult(inserted=1201, skipped=0)
    assert _count(con) == 1201


def test_stored_rows_are_exactly_what_event_row_made(con: duckdb.DuckDBPyConnection) -> None:
    record = _record(7)
    write(con, [record])
    names = ", ".join(EVENT_COLUMNS)  # fixed names from rows.py, no outside text
    stored = con.execute(f"SELECT {names} FROM events").fetchone()  # noqa: S608
    assert stored is not None
    expected = event_row(record)
    # The JSON column comes back as text, identical to what was written.
    assert dict(zip(EVENT_COLUMNS, stored, strict=True)) == dict(
        zip(EVENT_COLUMNS, expected, strict=True)
    )


# --- Failures --------------------------------------------------------------------------------


def test_a_failure_stores_nothing_and_the_next_write_works(
    con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(con, _records(1, 1))  # one row already stored before the failing write

    real_event_row = writer.event_row

    def broken(record: StoredEvent) -> tuple[Any, ...]:
        # Record 700 is in the second chunk, so the first chunk has already gone in when it fails.
        row = list(real_event_row(record))
        if record.record_index == 700:
            row[EVENT_COLUMNS.index("action")] = None  # the schema refuses a NULL list
        return tuple(row)

    monkeypatch.setattr(writer, "event_row", broken)
    with pytest.raises(StorageError, match="nothing was stored") as caught:
        write(con, _records(2, 1001))
    assert isinstance(caught.value.__cause__, duckdb.ConstraintException)
    assert _count(con) == 1  # the first chunk was undone too

    monkeypatch.undo()
    assert write(con, _records(2, 3)) == WriteResult(inserted=2, skipped=0)


def test_an_item_that_is_not_a_stored_event_is_refused_first(
    con: duckdb.DuckDBPyConnection,
) -> None:
    with pytest.raises(TypeError, match="position 1 is a dict, not a StoredEvent"):
        write(con, [_record(1), {"event_id": "x"}])  # type: ignore[list-item]
    assert _count(con) == 0
