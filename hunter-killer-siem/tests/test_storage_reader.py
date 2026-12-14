"""Tests for `storage.reader.query()`, plus the Phase 2 closing tests: Phase 2, Block 6.

Phase 2 is done when we can "insert 10k sample events; duplicates skipped (write reports inserted
and skipped); query by time, host and user". The closing tests below do exactly that, on one
10k-event database built once for this file. Every expected count is worked out from how the
events were made (plain Python over the same numbers), never copied from what query() returned.
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest
from test_udm_models import _ssh_failed_login

from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.reader import query
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import WriteResult, write
from hunter_killer.udm import UdmEvent, make_event_id

N = 10_000
START = datetime(2026, 12, 1, tzinfo=UTC)
HOSTS = 10  # lab-web00 … lab-web09
USERS = 7  # user0 … user6
IPS = 250  # 203.0.113.0 … 203.0.113.249


# Event i: one per minute from START, host i % 10, user i % 7, source IP 203.0.113.(i % 250).
def _time(i: int) -> datetime:
    return START + timedelta(minutes=i)


def _host(i: int) -> str:
    return f"lab-web{i % HOSTS:02d}"


def _user(i: int) -> str:
    return f"user{i % USERS}"


def _ip(i: int) -> str:
    return f"203.0.113.{i % IPS}"


def _record(i: int, **target: Any) -> StoredEvent:
    data = _ssh_failed_login()
    data["metadata"]["id"] = make_event_id("NIX_SYSTEM", f"line {i}", 1)
    data["metadata"]["event_timestamp"] = _time(i)
    data["target"]["hostname"] = _host(i)
    data["target"]["user"] = {"userid": _user(i)}
    data["target"].update(target)
    data["principal"]["ip"] = [_ip(i)]
    event = UdmEvent.model_validate(data)
    return StoredEvent(event=event, source_file="lab_auth.log.gz", record_index=i + 1)


def _records() -> list[StoredEvent]:
    return [_record(i) for i in range(N)]


def _count(con: duckdb.DuckDBPyConnection, where: str, params: list[Any]) -> int:
    rows = query(con, f"SELECT count(*) AS n FROM events WHERE {where}", params)  # noqa: S608
    return int(rows[0]["n"])


# --- The 10k-event database, built once -------------------------------------------------------


@pytest.fixture(scope="module")
def big(tmp_path_factory: pytest.TempPathFactory) -> Iterator[duckdb.DuckDBPyConnection]:
    """scope="module": built once and shared by every test in this file. Safe, because query()
    cannot change data; the tests that try to change data use their own small database."""
    con = connect(tmp_path_factory.mktemp("big") / "hk.duckdb")
    create_schema(con)
    first = write(con, _records())
    again = write(con, _records())
    con.execute("CREATE TEMP TABLE write_results (pass VARCHAR, inserted INT, skipped INT)")
    con.execute(
        "INSERT INTO write_results VALUES ('first', ?, ?), ('again', ?, ?)",
        [first.inserted, first.skipped, again.inserted, again.skipped],
    )
    yield con
    con.close()


@pytest.fixture
def small(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[duckdb.DuckDBPyConnection]:
    # Work inside the temporary folder: if a refused COPY or ATTACH ever did run (a bug, or a
    # mutation check), its file lands here and not in the project folder.
    monkeypatch.chdir(tmp_path)
    con = connect(tmp_path / "hk.duckdb")
    create_schema(con)
    write(con, [_record(0), _record(1)])
    yield con
    con.close()


# --- Phase 2 "done when" -----------------------------------------------------------------------


def test_10k_inserted_then_all_skipped_as_duplicates(big: duckdb.DuckDBPyConnection) -> None:
    results = query(big, "SELECT pass, inserted, skipped FROM write_results ORDER BY pass DESC")
    assert [WriteResult(r["inserted"], r["skipped"]) for r in results] == [
        WriteResult(inserted=N, skipped=0),  # first
        WriteResult(inserted=0, skipped=N),  # again
    ]
    assert _count(big, "true", []) == N


def test_query_by_time(big: duckdb.DuckDBPyConnection) -> None:
    day_start, day_end = START, START + timedelta(days=1)
    expected = sum(1 for i in range(N) if day_start <= _time(i) < day_end)
    assert expected == 1440  # one per minute for one day
    where = "event_timestamp >= ? AND event_timestamp < ?"
    assert _count(big, where, [day_start, day_end]) == expected


def test_query_by_host(big: duckdb.DuckDBPyConnection) -> None:
    expected = sum(1 for i in range(N) if _host(i) == "lab-web03")
    assert expected == 1000
    assert _count(big, "target_hostname = ?", ["lab-web03"]) == expected


def test_query_by_user(big: duckdb.DuckDBPyConnection) -> None:
    expected = sum(1 for i in range(N) if _user(i) == "user3")
    assert expected == 1429
    assert _count(big, "target_userid = ?", ["user3"]) == expected


def test_query_by_time_host_and_user_together(big: duckdb.DuckDBPyConnection) -> None:
    day_start, day_end = START + timedelta(days=2), START + timedelta(days=3)
    expected = sum(
        1
        for i in range(N)
        if day_start <= _time(i) < day_end and _host(i) == "lab-web05" and _user(i) == "user2"
    )
    where = (
        "event_timestamp >= ? AND event_timestamp < ? AND target_hostname = ? AND target_userid = ?"
    )
    assert _count(big, where, [day_start, day_end, "lab-web05", "user2"]) == expected
    assert expected > 0  # the test means something only if some events match


def test_query_by_ip_in_a_list_column(big: duckdb.DuckDBPyConnection) -> None:
    expected = sum(1 for i in range(N) if _ip(i) == "203.0.113.7")
    assert expected == 40
    assert _count(big, "list_contains(principal_ip, ?)", ["203.0.113.7"]) == expected


def test_rows_come_back_as_dicts_with_real_values(big: duckdb.DuckDBPyConnection) -> None:
    rows = query(
        big,
        "SELECT event_timestamp, target_hostname, principal_ip FROM events "
        "WHERE event_timestamp = ?",
        [_time(42)],
    )
    assert rows == [
        {"event_timestamp": _time(42), "target_hostname": _host(42), "principal_ip": [_ip(42)]}
    ]


def test_no_params_and_no_rows(big: duckdb.DuckDBPyConnection) -> None:
    assert query(big, "SELECT event_id FROM events WHERE false") == []


# --- Hostile input is only ever data ------------------------------------------------------------


def test_an_injection_attempt_is_stored_and_found_as_plain_text(
    small: duckdb.DuckDBPyConnection,
) -> None:
    evil = "'; DROP TABLE events; --"
    write(small, [_record(99, hostname=evil)])
    rows = query(small, "SELECT target_hostname FROM events WHERE target_hostname = ?", [evil])
    assert rows == [{"target_hostname": evil}]
    assert _count(small, "true", []) == 3  # the table is still there, with every row


# --- Refused before anything runs --------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "message"),
    [
        ("SELECT 1; DROP TABLE events", "exactly one statement, got 2"),
        ("DROP TABLE events", "only SELECT is allowed, got DROP"),
        ("DELETE FROM events", "only SELECT is allowed, got DELETE"),
        ("UPDATE events SET target_hostname = 'x'", "only SELECT is allowed, got UPDATE"),
        (
            "INSERT INTO events SELECT * FROM events",
            "only SELECT is allowed, got INSERT",
        ),
        ("COPY events TO 'stolen.csv'", "only SELECT is allowed, got COPY"),
        ("ATTACH 'other.duckdb'", "only SELECT is allowed, got ATTACH"),
        ("PRAGMA database_list", "only SELECT is allowed, got PRAGMA"),
        ("   ", "exactly one statement, got 0"),
    ],
)
def test_anything_but_one_select_is_refused(
    small: duckdb.DuckDBPyConnection, sql: str, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        query(small, sql)
    assert _count(small, "true", []) == 2  # nothing ran
    assert not Path("stolen.csv").exists()


def test_a_database_error_becomes_a_storage_error(small: duckdb.DuckDBPyConnection) -> None:
    with pytest.raises(StorageError, match="no_such_column") as caught:
        query(small, "SELECT no_such_column FROM events")
    assert isinstance(caught.value.__cause__, duckdb.Error)


def test_sql_that_cannot_be_parsed_becomes_a_storage_error(
    small: duckdb.DuckDBPyConnection,
) -> None:
    with pytest.raises(StorageError) as caught:
        query(small, "SELECT")
    assert isinstance(caught.value.__cause__, duckdb.ParserException)
