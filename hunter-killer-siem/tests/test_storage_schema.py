"""Tests for `storage.schema.create_schema()`: Phase 2, Block 2.

The three tables must match `docs/architecture.md` ("Storage (DuckDB)" and "Table rules") column for
column, and the database itself must refuse the bad values those rules forbid.
"""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer.storage import schema
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema

TSTZ = "TIMESTAMP WITH TIME ZONE"  # how DuckDB's information_schema names TIMESTAMPTZ

# (column, type, nullable?) in table order, written out by hand from architecture.md.
EVENTS = [
    ("event_id", "VARCHAR", "NO"),
    ("event_timestamp", TSTZ, "NO"),
    ("ingested_timestamp", TSTZ, "NO"),
    ("log_type", "VARCHAR", "NO"),
    ("event_type", "VARCHAR", "NO"),
    ("product_event_type", "VARCHAR", "YES"),
    ("principal_hostname", "VARCHAR", "YES"),
    ("target_hostname", "VARCHAR", "YES"),
    ("principal_ip", "VARCHAR[]", "NO"),
    ("target_ip", "VARCHAR[]", "NO"),
    ("principal_userid", "VARCHAR", "YES"),
    ("target_userid", "VARCHAR", "YES"),
    ("action", "VARCHAR[]", "NO"),
    ("source_file", "VARCHAR", "NO"),
    ("record_index", "INTEGER", "NO"),
    ("event", "JSON", "NO"),
]
PARSE_ERRORS = [
    ("log_type", "VARCHAR", "NO"),
    ("source_file", "VARCHAR", "NO"),
    ("record_index", "INTEGER", "NO"),
    ("received_at", TSTZ, "NO"),
    ("reason", "VARCHAR", "NO"),
    ("raw_excerpt", "VARCHAR", "YES"),
]
INGEST_RUNS = [
    ("run_id", "BIGINT", "NO"),
    ("source_file", "VARCHAR", "NO"),
    ("original_name", "VARCHAR", "NO"),
    ("log_type", "VARCHAR", "NO"),
    ("started_at", TSTZ, "NO"),
    ("finished_at", TSTZ, "NO"),
    ("records_read", "INTEGER", "NO"),
    ("stored", "INTEGER", "NO"),
    ("duplicates", "INTEGER", "NO"),
    ("failed", "INTEGER", "NO"),
    ("skipped", "INTEGER", "NO"),
    ("status", "VARCHAR", "NO"),
    ("reason", "VARCHAR", "YES"),
]

T = datetime(2026, 12, 5, 14, 0, 1, tzinfo=UTC)


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    """A new database file with the schema created. `yield` hands it to the test, then closes it."""
    c = connect(tmp_path / "hk.duckdb")
    create_schema(c)
    yield c
    c.close()


def _columns(con: duckdb.DuckDBPyConnection, table: str) -> list[tuple[Any, ...]]:
    return con.execute(
        "SELECT column_name, data_type, is_nullable FROM information_schema.columns "
        "WHERE table_name = ? ORDER BY ordinal_position",
        [table],
    ).fetchall()


def _insert(con: duckdb.DuckDBPyConnection, table: str, row: dict[str, Any]) -> None:
    """Insert one row. Column names come from the test's own dicts below, never from outside
    text; the values all go through `?` placeholders."""
    names = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    con.execute(f"INSERT INTO {table} ({names}) VALUES ({marks})", list(row.values()))  # noqa: S608


def _event_row(**changes: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "event_id": "a" * 64,
        "event_timestamp": T,
        "ingested_timestamp": T,
        "log_type": "NIX_SYSTEM",
        "event_type": "USER_LOGIN",
        "principal_ip": [],
        "target_ip": [],
        "action": [],
        "source_file": "abc_auth.log.gz",
        "record_index": 1,
        "event": '{"metadata": {}}',
    }
    row.update(changes)
    return row


def _run_row(**changes: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "source_file": "abc_auth.log.gz",
        "original_name": "auth.log",
        "log_type": "NIX_SYSTEM",
        "started_at": T,
        "finished_at": T,
        "records_read": 0,
        "stored": 0,
        "duplicates": 0,
        "failed": 0,
        "skipped": 0,
        "status": "ok",
    }
    row.update(changes)
    return row


def _not_null(table: str, column: str) -> str:
    """The regex for DuckDB's NOT NULL message. DuckDB quotes names that are SQL keywords
    (`events."action"`, `events."event"`), so the quotes are optional. `\\.` is a real dot; a bare
    `.` in a regex matches any character."""
    return rf'NOT NULL constraint failed: {table}\."?{column}"?$'


# --- The shape of the tables ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("table", "expected"),
    [("events", EVENTS), ("parse_errors", PARSE_ERRORS), ("ingest_runs", INGEST_RUNS)],
)
def test_columns_match_the_doc(
    con: duckdb.DuckDBPyConnection, table: str, expected: list[tuple[str, str, str]]
) -> None:
    assert _columns(con, table) == expected


def test_primary_keys(con: duckdb.DuckDBPyConnection) -> None:
    keys = con.execute(
        "SELECT table_name, constraint_column_names FROM duckdb_constraints() "
        "WHERE constraint_type = 'PRIMARY KEY' ORDER BY table_name"
    ).fetchall()
    assert keys == [
        ("alerts", ["alert_id"]),  # Phase 5
        ("detections", ["detection_id"]),  # Phase 5
        ("events", ["event_id"]),
        ("ingest_runs", ["run_id"]),
        ("parse_errors", ["source_file", "record_index"]),
        ("rule_runs", ["rule_name"]),  # Phase 5
    ]


def test_run_id_is_numbered_by_the_database(con: duckdb.DuckDBPyConnection) -> None:
    _insert(con, "ingest_runs", _run_row())
    _insert(con, "ingest_runs", _run_row())  # same file again, as `reprocess` does
    assert con.execute("SELECT run_id FROM ingest_runs ORDER BY run_id").fetchall() == [(1,), (2,)]


# --- Running it again -------------------------------------------------------------------------


def test_running_it_twice_keeps_stored_rows(con: duckdb.DuckDBPyConnection) -> None:
    _insert(con, "events", _event_row())
    create_schema(con)
    assert con.execute("SELECT count(*) FROM events").fetchone() == (1,)


def test_a_failure_leaves_no_table_behind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Add a statement that must fail after the real ones. Because all of them run in one
    # transaction, the tables created before it must be gone too.
    # (A first version put a view named `ingest_runs` in the way, but CREATE TABLE IF NOT EXISTS
    # skips ANY object with that name, so nothing failed: IF NOT EXISTS checks names, not shapes.)
    broken = [*schema._STATEMENTS, "CREATE TABLE broken (x NOT_A_TYPE)"]
    monkeypatch.setattr(schema, "_STATEMENTS", broken)
    c = connect(tmp_path / "hk.duckdb")
    try:
        with pytest.raises(duckdb.CatalogException, match="NOT_A_TYPE"):
            create_schema(c)
        tables = c.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_type = 'BASE TABLE'"
        ).fetchall()
        assert tables == []
        # And no transaction is left open: a new one can start.
        c.execute("BEGIN")
        c.execute("ROLLBACK")
    finally:
        c.close()


# --- Values the database itself must refuse ---------------------------------------------------


def test_empty_lists_are_accepted(con: duckdb.DuckDBPyConnection) -> None:
    _insert(con, "events", _event_row())
    row = con.execute("SELECT principal_ip, target_ip, action FROM events").fetchone()
    assert row == ([], [], [])


@pytest.mark.parametrize("column", ["principal_ip", "target_ip", "action"])
def test_a_null_list_is_refused(con: duckdb.DuckDBPyConnection, column: str) -> None:
    with pytest.raises(duckdb.ConstraintException, match=_not_null("events", column)):
        _insert(con, "events", _event_row(**{column: None}))


@pytest.mark.parametrize(
    ("table", "column"),
    [
        ("events", "event_timestamp"),
        ("events", "ingested_timestamp"),
        ("events", "log_type"),
        ("events", "event_type"),
        ("events", "source_file"),
        ("events", "record_index"),
        ("events", "event"),
        ("ingest_runs", "started_at"),
        ("ingest_runs", "status"),
    ],
)
def test_a_required_column_refuses_null(
    con: duckdb.DuckDBPyConnection, table: str, column: str
) -> None:
    row = _event_row(**{column: None}) if table == "events" else _run_row(**{column: None})
    with pytest.raises(duckdb.ConstraintException, match=_not_null(table, column)):
        _insert(con, table, row)


def test_text_that_is_not_json_is_refused(con: duckdb.DuckDBPyConnection) -> None:
    with pytest.raises(duckdb.ConversionException, match="Malformed JSON"):
        _insert(con, "events", _event_row(event="not json"))


def test_an_unknown_status_is_refused(con: duckdb.DuckDBPyConnection) -> None:
    with pytest.raises(
        duckdb.ConstraintException, match='CHECK constraint failed on table "ingest_runs"'
    ):
        _insert(con, "ingest_runs", _run_row(status="finished"))


def test_the_same_parse_error_twice_is_refused(con: duckdb.DuckDBPyConnection) -> None:
    error = {
        "log_type": "NIX_SYSTEM",
        "source_file": "abc_auth.log.gz",
        "record_index": 7,
        "received_at": T,
        "reason": "no syslog header",
    }
    _insert(con, "parse_errors", error)
    with pytest.raises(duckdb.ConstraintException, match="Duplicate key"):
        _insert(con, "parse_errors", error)


def test_the_same_event_id_twice_is_refused(con: duckdb.DuckDBPyConnection) -> None:
    _insert(con, "events", _event_row())
    with pytest.raises(duckdb.ConstraintException, match="Duplicate key"):
        _insert(con, "events", _event_row(record_index=2))


# --- Phase 5 tables (Block 5.2; docs/architecture.md, "Detection (Phase 5)") ----------------------


@pytest.mark.parametrize(
    ("table", "names"),
    [
        (
            "rule_runs",
            [
                "rule_name",
                "rule_version",
                "last_ingested",
                "last_event_id",  # P5-fix: the marker's second part
                "last_run_at",
                "last_error",
            ],
        ),
        (
            "detections",
            [
                "detection_id",
                "rule_name",
                "rule_version",
                "severity",
                "match_values",
                "window_start",
                "window_end",
                "outcomes",
                "event_ids",
                "event_count",
                "created_at",
                "alert_id",
            ],
        ),
        (
            "alerts",
            [
                "alert_id",
                "rule_name",
                "severity",
                "match_values",
                "first_start",
                "last_end",
                "status",
                "first_seen",
                "last_seen",
                "detection_count",
                "closed_at",
            ],
        ),
    ],
)
def test_phase_5_columns_match_the_doc(
    con: duckdb.DuckDBPyConnection, table: str, names: list[str]
) -> None:
    assert [name for name, _, _ in _columns(con, table)] == names


def test_an_unknown_alert_status_is_refused(con: duckdb.DuckDBPyConnection) -> None:
    with pytest.raises(duckdb.ConstraintException, match="CHECK constraint failed"):
        con.execute(
            "INSERT INTO alerts (rule_name, severity, match_values, first_start, last_end, status, "
            "first_seen, last_seen, detection_count) VALUES ('r', 'LOW', '[]', ?, ?, 'snoozed', "
            "?, ?, 1)",
            [T, T, T, T],
        )
