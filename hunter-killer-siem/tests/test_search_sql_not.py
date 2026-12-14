"""Tests for `NOT` in search: Phase 4, Block 4.7 (`search/sql.py`).

Rules: docs/udm-subset.md, "UDM Search grammar this SIEM implements" (Don, 2026-12-10):

- `NOT field = "x"` matches every event where the field is not x, **including events without the
  field**. That is how it differs from `field != "x"`, which needs the field to be there.
- On a list, `NOT principal.ip = "x"` means "no IP is x"; an empty list matches.
- `NOT` works around anything: lists, numbers, regex, map keys, AND, OR, and another NOT.

Each query runs for real on DuckDB over hand-made events; the expected matches are worked out in
plain Python as "every event the inner query does not match".
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer.search.check import check_query
from hunter_killer.search.sql import Where, to_where
from hunter_killer.storage.connection import connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import LogType, UdmEvent, make_event_id

T0 = datetime(2026, 12, 9, 8, 0, tzinfo=UTC)

EVENTS: list[dict[str, Any]] = [
    {
        "principal": {"hostname": "web1", "ip": ["10.0.0.1", "10.0.0.2"]},
        "target": {"application": "sshd", "port": 22},
        "additional": {"uid": "0"},
    },
    {
        "principal": {"hostname": "web2", "ip": ["10.0.0.2"]},
        "target": {"application": "sudo", "port": 443},
    },
    {
        "principal": {"ip": []},  # an empty list, and no hostname
        "target": {"application": "SSHD"},
        "additional": {"uid": "1000"},
    },
    {},  # nothing at all
]
ALL = set(range(len(EVENTS)))


def _event(index: int, fields: dict[str, Any]) -> UdmEvent:
    metadata = {
        "id": make_event_id(LogType.NIX_SYSTEM, f"event {index}", 1),
        "event_type": "GENERIC_EVENT",
        "event_timestamp": T0 + timedelta(minutes=index),
        "log_type": "NIX_SYSTEM",
    }
    return UdmEvent.model_validate({**fields, "metadata": metadata})


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(tmp_path / "hk.duckdb")
    create_schema(c)
    records = [
        StoredEvent(event=_event(i, fields), source_file="x_test.log", record_index=i + 1)
        for i, fields in enumerate(EVENTS)
    ]
    write(c, records)
    yield c
    c.close()


def _matches(con: duckdb.DuckDBPyConnection, query: str) -> set[int]:
    where = to_where(check_query(query))
    rows = con.execute(
        f"SELECT record_index FROM events WHERE {where.sql}",  # noqa: S608 (fixed pieces only)
        list(where.params),
    ).fetchall()
    return {row[0] - 1 for row in rows}


# Each inner query, and the events it matches, worked out by hand from EVENTS above.
INNER: list[tuple[str, set[int]]] = [
    ('target.application = "sshd"', {0}),  # 2 is "SSHD", 3 has none
    ('target.application != "sshd"', {1, 2}),  # 3 has no application: skipped by !=
    ('principal.hostname = "web1"', {0}),  # a promoted column
    ('principal.ip = "10.0.0.1"', {0}),  # a list: some IP is 10.0.0.1
    ('principal.ip != "10.0.0.1"', {0, 1}),  # some IP is not 10.0.0.1; 2 is empty, 3 missing
    ("target.port >= 100", {1}),  # a number
    ("target.application = /ssh/ nocase", {0, 2}),  # a regex
    ('additional.fields["uid"] = "0"', {0}),  # a map key
    ('target.application = "sshd" OR target.port = 443', {0, 1}),
    ('target.application = "sshd" AND target.port = 22', {0}),
]


@pytest.mark.parametrize(("inner", "inner_hits"), INNER, ids=[q for q, _ in INNER])
def test_not_matches_every_event_the_inner_query_does_not(
    con: duckdb.DuckDBPyConnection, inner: str, inner_hits: set[int]
) -> None:
    assert _matches(con, inner) == inner_hits  # the hand-worked answer is right
    assert _matches(con, f"NOT ({inner})") == ALL - inner_hits


def test_not_on_a_missing_field_matches(con: duckdb.DuckDBPyConnection) -> None:
    """The rule that makes NOT different from !=: event 3 has no application at all."""
    assert 3 in _matches(con, 'NOT target.application = "sshd"')
    assert 3 not in _matches(con, 'target.application != "sshd"')


def test_not_on_a_list_means_no_value_matches(con: duckdb.DuckDBPyConnection) -> None:
    """Event 0 has IPs 10.0.0.1 and 10.0.0.2: some IP is 10.0.0.1, so "no IP is 10.0.0.1" is false.
    Event 2's list is empty: no IP is 10.0.0.1, so it matches."""
    found = _matches(con, 'NOT principal.ip = "10.0.0.1"')
    assert 0 not in found
    assert {1, 2, 3} <= found


def test_double_not_is_the_query_itself(con: duckdb.DuckDBPyConnection) -> None:
    assert _matches(con, 'NOT NOT target.application = "sshd"') == {0}


def test_not_inside_and(con: duckdb.DuckDBPyConnection) -> None:
    assert _matches(con, 'target.port >= 1 AND NOT target.application = "sshd"') == {1}


def test_the_sql_is_a_plain_not() -> None:
    assert to_where(check_query('NOT target.application = "sshd"')) == Where(
        "(NOT coalesce(json_extract_string(event, ?) = ?, false))",
        ("$.target.application", "sshd"),
    )


def test_not_keeps_params_in_order() -> None:
    where = to_where(check_query('NOT (principal.hostname = "a" OR NOT target.port = 22)'))
    assert where.sql == (
        "(NOT (coalesce(principal_hostname = ?, false) OR "
        "(NOT coalesce(TRY_CAST(json_extract_string(event, ?) AS BIGINT) = ?, false))))"
    )
    assert where.params == ("a", "$.target.port", 22)


def test_thirty_two_levels_of_not_still_run(con: duckdb.DuckDBPyConnection) -> None:
    # 31 NOTs plus the comparison is the 32-level limit (Don, 2026-12-11). Odd count: the opposite.
    query = "NOT " * 31 + 'target.application = "sshd"'
    assert _matches(con, query) == ALL - {0}
