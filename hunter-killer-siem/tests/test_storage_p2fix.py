"""Tests for Block P2-fix: the fixes from the Phase 2 security review (2026-12-11).

Report: https://claude.ai/artifact/XhN8H9rva4HDhodT7ak3m8. Rules: docs/build-plan.md,
"Security fixes from the Phase 2 review"; docs/architecture.md, storage.

1. `query()` can never change data: every query runs in a transaction that is always rolled back,
   because `WITH x AS (DELETE ... RETURNING *) SELECT ...` is a SELECT to DuckDB.
2. Calendar-edge times in run and parse-error records are validation errors, not OverflowError.
3. A lone surrogate in an event is refused before any write; in `raw_excerpt` it becomes a visible
   escape (Don: escape).
4. Counts and positions fit the INTEGER columns; `reason` texts are cut at 1,024 (Don: cut).
5. Small guards: text as params, the table name, a NUL in the database path; untested lines.

Lone surrogates and other odd characters are built with chr(): the editing tools turn typed
backslash-u escapes into real characters.
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import duckdb
import pytest
from pydantic import ValidationError

from hunter_killer.storage import writer
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.reader import query
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.runs import EXCERPT_CHARS, IngestRun, StoredParseError
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import save_file, write
from hunter_killer.udm import LogType, UdmEvent, make_event_id

SURROGATE = chr(0xD800)  # half of a two-part character: not valid Unicode on its own
LOW_SURROGATE = chr(0xDFFF)
INT_MAX = 2_147_483_647  # the most an INTEGER column holds
NOW = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)


def _event(n: int, **fields: Any) -> UdmEvent:
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, f"p2fix {n}", 1),
                "event_type": "GENERIC_EVENT",
                "event_timestamp": datetime(2026, 12, 10, 8, n, tzinfo=UTC),
                "log_type": "NIX_SYSTEM",
            },
            **fields,
        }
    )


def _run(source: str = "f.log", **over: Any) -> IngestRun:
    values: dict[str, Any] = {
        "source_file": source,
        "original_name": "f.log",
        "log_type": LogType.NIX_SYSTEM,
        "started_at": NOW,
        "finished_at": NOW,
        "records_read": 1,
        "skipped": 0,
        "status": "ok",
        "reason": None,
    }
    values.update(over)
    return IngestRun(**values)


def _error(source: str = "f.log", **over: Any) -> StoredParseError:
    values: dict[str, Any] = {
        "log_type": LogType.NIX_SYSTEM,
        "source_file": source,
        "record_index": 1,
        "received_at": NOW,
        "reason": "no syslog header",
        "raw_excerpt": "garbage",
    }
    values.update(over)
    return StoredParseError(**values)


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(tmp_path / "hk.duckdb")
    create_schema(c)
    write(
        c, [StoredEvent(event=_event(i), source_file="a.log", record_index=i + 1) for i in range(3)]
    )
    save_file(c, _run("b.log"), [], [_error("b.log")])
    yield c
    c.close()


def _snapshot(con: duckdb.DuckDBPyConnection) -> dict[str, list[tuple[Any, ...]]]:
    """Every row of every table, so a test can tell that nothing at all changed."""
    return {
        table: con.execute(f"SELECT * FROM {table} ORDER BY ALL").fetchall()  # noqa: S608
        for table in ("events", "parse_errors", "ingest_runs")
    }


# --- 1. query() can never change data -----------------------------------------------------------

HIDDEN_CHANGES = [
    pytest.param(
        "WITH d AS (DELETE FROM events RETURNING *) SELECT count(*) AS n FROM d", id="delete"
    ),
    pytest.param(
        "WITH u AS (UPDATE events SET log_type = 'X' RETURNING *) SELECT count(*) AS n FROM u",
        id="update",
    ),
    pytest.param(
        "WITH i AS (INSERT INTO parse_errors VALUES ('NIX_SYSTEM', 'x', 9, now(), 'r', NULL) "
        "RETURNING *) SELECT count(*) AS n FROM i",
        id="insert",
    ),
    pytest.param(
        "WITH d AS (DELETE FROM ingest_runs RETURNING *) SELECT count(*) AS n FROM d", id="runs"
    ),
    pytest.param(
        "WITH a AS (SELECT 1), d AS (DELETE FROM parse_errors RETURNING *) "
        "SELECT count(*) AS n FROM d",
        id="second CTE",
    ),
]


@pytest.mark.parametrize("sql", HIDDEN_CHANGES)
def test_a_change_hidden_in_a_select_is_undone(con: duckdb.DuckDBPyConnection, sql: str) -> None:
    before = _snapshot(con)
    query(con, sql)  # DuckDB calls it a SELECT, so it may run, but nothing it did may stay
    assert _snapshot(con) == before


def test_reads_still_read(con: duckdb.DuckDBPyConnection) -> None:
    rows = query(con, "SELECT source_file, count(*) AS n FROM events GROUP BY ALL")
    assert rows == [{"source_file": "a.log", "n": 3}]


def test_the_connection_works_after_a_query_and_after_a_failed_one(
    con: duckdb.DuckDBPyConnection,
) -> None:
    query(con, "SELECT 1 AS one")
    with pytest.raises(StorageError):
        query(con, "SELECT no_such_column FROM events")
    # No transaction is left open: a write can start its own, and it stays.
    write(con, [StoredEvent(event=_event(10), source_file="c.log", record_index=1)])
    assert query(con, "SELECT count(*) AS n FROM events") == [{"n": 4}]


def test_query_refuses_to_run_inside_an_open_transaction(con: duckdb.DuckDBPyConnection) -> None:
    con.execute("BEGIN TRANSACTION")
    with pytest.raises(StorageError, match="inside an open transaction"):
        query(con, "SELECT 1 AS one")
    # DuckDB marks the caller's transaction as failed after the refused BEGIN (it has no way to ask
    # "is one open?" first), so the caller rolls back, and the connection works again.
    con.execute("ROLLBACK")
    assert query(con, "SELECT count(*) AS n FROM events") == [{"n": 3}]


@pytest.mark.parametrize("params", ["abc", b"abc"])
def test_text_is_refused_as_params(con: duckdb.DuckDBPyConnection, params: Any) -> None:
    with pytest.raises(TypeError, match="params must be a list or tuple"):
        query(con, "SELECT ? AS a, ? AS b, ? AS c", params)


# --- 2. calendar-edge times are validation errors -----------------------------------------------

EDGE_TIMES = [
    pytest.param(datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=5))), id="before year 1"),
    pytest.param(
        datetime(9999, 12, 31, 23, 30, tzinfo=timezone(timedelta(hours=-5))), id="after 9999"
    ),
]


@pytest.mark.parametrize("moment", EDGE_TIMES)
@pytest.mark.parametrize("field", ["started_at", "finished_at"])
def test_an_edge_time_in_a_run_is_a_validation_error(field: str, moment: datetime) -> None:
    times = {"started_at": NOW, "finished_at": NOW, field: moment}
    with pytest.raises(ValidationError, match="outside the years 1 to 9999 once moved to UTC"):
        _run(**times)


@pytest.mark.parametrize("moment", EDGE_TIMES)
def test_an_edge_time_in_a_parse_error_is_a_validation_error(moment: datetime) -> None:
    with pytest.raises(ValidationError, match="outside the years 1 to 9999 once moved to UTC"):
        _error(received_at=moment)


def test_the_last_moments_that_fit_are_still_accepted() -> None:
    first = datetime(1, 1, 1, tzinfo=UTC)
    last = datetime(9999, 12, 31, 23, 59, 59, 999999, tzinfo=UTC)
    assert _run(started_at=first, finished_at=last).started_at == first
    assert _error(received_at=last).received_at == last


# --- 3. lone surrogates --------------------------------------------------------------------------

SURROGATE_EVENTS = [
    pytest.param({"principal": {"hostname": "a" + SURROGATE}}, id="hostname"),
    pytest.param({"target": {"user": {"userid": LOW_SURROGATE}}}, id="userid"),
    pytest.param({"additional": {"k": "v" + SURROGATE}}, id="additional value"),
    pytest.param({"additional": {"k" + LOW_SURROGATE: "v"}}, id="additional key"),
    pytest.param({"metadata_description": "x" + SURROGATE}, id="description"),
    pytest.param(
        {"security_result": [{"action": ["BLOCK"]}, {"summary": "s" + SURROGATE}]},
        id="inside a list",
    ),
]


@pytest.mark.parametrize("fields", SURROGATE_EVENTS)
def test_an_event_with_a_lone_surrogate_is_refused(fields: dict[str, Any]) -> None:
    description = fields.pop("metadata_description", None)
    event = _event(20, **fields)
    if description is not None:
        event = event.model_copy(
            update={"metadata": event.metadata.model_copy(update={"description": description})}
        )
    with pytest.raises(ValidationError, match="lone surrogate"):
        StoredEvent(event=event, source_file="s.log", record_index=1)


def test_other_unusual_text_is_still_stored_exactly(con: duckdb.DuckDBPyConnection) -> None:
    # NUL, ESC, a right-to-left mark, a C1 control, an emoji (a real two-part character): all valid.
    odd = "a" + chr(0) + chr(0x1B) + "[31m" + chr(0x202E) + chr(0x85) + chr(0x1F600)
    event = _event(21, principal={"hostname": odd}, additional={odd: odd})
    write(con, [StoredEvent(event=event, source_file="o.log", record_index=1)])
    row = con.execute("SELECT event FROM events WHERE event_id = ?", [event.metadata.id]).fetchone()
    assert row is not None and UdmEvent.model_validate_json(row[0]) == event


def test_a_surrogate_in_an_excerpt_is_kept_as_a_visible_escape(
    con: duckdb.DuckDBPyConnection,
) -> None:
    error = _error("e.log", raw_excerpt="ab" + SURROGATE + "cd")
    assert error.raw_excerpt == "ab\\ud800cd"
    save_file(con, _run("e.log"), [], [error])  # the whole file saves; nothing is held back
    stored = con.execute("SELECT raw_excerpt FROM parse_errors WHERE source_file = 'e.log'")
    assert stored.fetchone() == ("ab\\ud800cd",)


def test_an_excerpt_is_cut_before_it_is_escaped() -> None:
    # The cut keeps 1,024 characters of the record; an escape inside them may add a few more.
    error = _error(raw_excerpt=SURROGATE * 2000)
    assert error.raw_excerpt == "\\ud800" * EXCERPT_CHARS


# --- 4. limits that match the tables -------------------------------------------------------------


def test_positions_and_counts_fit_an_integer_column() -> None:
    assert (
        StoredEvent(event=_event(30), source_file="f", record_index=INT_MAX).record_index == INT_MAX
    )
    assert _error(record_index=INT_MAX).record_index == INT_MAX
    assert _run(records_read=INT_MAX, skipped=INT_MAX).records_read == INT_MAX


@pytest.mark.parametrize(
    "make",
    [
        pytest.param(
            lambda: StoredEvent(event=_event(31), source_file="f", record_index=INT_MAX + 1),
            id="event record_index",
        ),
        pytest.param(lambda: _error(record_index=INT_MAX + 1), id="error record_index"),
        pytest.param(lambda: _run(records_read=INT_MAX + 1), id="records_read"),
        pytest.param(lambda: _run(skipped=INT_MAX + 1), id="skipped"),
    ],
)
def test_one_more_than_an_integer_column_holds_is_refused(make: Any) -> None:
    with pytest.raises(ValidationError, match="less than or equal to 2147483647"):
        make()


def test_reason_texts_are_cut_at_1024() -> None:
    assert _error(reason="R" * 5000).reason == "R" * 1024
    run = _run(status="rejected", reason="R" * 5000, records_read=0)
    assert run.reason == "R" * 1024
    assert _error(reason="short").reason == "short"


# --- 5. small guards and the untested lines -----------------------------------------------------


@pytest.mark.parametrize("table", ["ingest_runs", "events; DROP TABLE events", ""])
def test_delete_takes_only_the_two_table_names(con: duckdb.DuckDBPyConnection, table: str) -> None:
    with pytest.raises(ValueError, match="not a table reprocess may delete from"):
        writer._delete_file_rows(con, table, "a.log")  # type: ignore[arg-type]


def test_a_nul_in_the_database_path_is_refused(tmp_path: Path) -> None:
    with pytest.raises(StorageError, match="NUL"):
        connect(tmp_path / ("a" + chr(0) + "b.duckdb"))
    assert list(tmp_path.iterdir()) == []  # DuckDB would have opened "a" instead


def test_a_folder_that_cannot_be_made_is_a_storage_error(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("x")
    with pytest.raises(StorageError, match="cannot create the folder"):
        connect(tmp_path / "file" / "hk.duckdb")


def test_a_file_that_is_not_a_database_is_a_storage_error(tmp_path: Path) -> None:
    junk = tmp_path / "junk.duckdb"
    junk.write_bytes(b"not a database" * 100)
    with pytest.raises(StorageError, match="cannot open"):
        connect(junk)


def test_a_non_duckdb_error_mid_save_still_rolls_back(
    con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = _snapshot(con)

    def broken(con: duckdb.DuckDBPyConnection, errors: list[StoredParseError]) -> None:
        raise RuntimeError("a bug after the events were inserted")

    monkeypatch.setattr(writer, "_insert_parse_errors", broken)
    event = StoredEvent(event=_event(40), source_file="g.log", record_index=1)
    with pytest.raises(RuntimeError, match="a bug after"):
        save_file(con, _run("g.log", records_read=2), [event], [_error("g.log", record_index=2)])
    assert _snapshot(con) == before  # the event inserted first was undone too


def test_a_run_insert_that_returns_nothing_is_a_storage_error() -> None:
    class NoRow:
        def fetchone(self) -> None:
            return None

    class FakeCon:
        def execute(self, sql: str, params: list[object]) -> NoRow:
            return NoRow()

    with pytest.raises(StorageError, match="returned no run_id"):
        writer._insert_run(FakeCon(), _run(), writer.WriteResult(0, 0), failed=0)  # type: ignore[arg-type]
