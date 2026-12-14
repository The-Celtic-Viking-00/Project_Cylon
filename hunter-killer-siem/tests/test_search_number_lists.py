"""Tests for lists of numbers in search: Phase 11, Block 11.1 (`search/sql.py`).

Rules: docs/architecture.md, "List fields"; docs/udm-subset.md, "Numbers". A list of numbers
(`network.dns.questions.type`, `network.dns.answers.type`) takes `=`, `!=`, `<`, `<=`, `>`, `>=`,
and matches if **any** of its values does. An empty list, a missing field and a blank type never
match. Each query runs for real on DuckDB; the expected matches are worked out in plain Python.
"""

import operator
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer.search.check import check_query
from hunter_killer.search.errors import SearchError
from hunter_killer.search.fields import FIELDS, Kind
from hunter_killer.search.sql import to_where
from hunter_killer.storage.connection import connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import LogType, UdmEvent, make_event_id

T0 = datetime(2026, 12, 13, 8, 0, tzinfo=UTC)

# Each entry: the question types and answer types of one event (None = no dns at all; a None
# inside a list = a question or answer with no type).
EVENTS: list[tuple[list[int | None] | None, list[int | None] | None]] = [
    ([16], [16, 16]),  # TXT
    ([1], [5, 1]),  # A, answered by a CNAME then an A
    ([28], []),  # AAAA, no answer
    ([None], [None]),  # Sysmon 22 style: names only
    (None, None),  # not a DNS event
    ([0, 65535], [257]),  # the edges, two questions
]


def _event(
    index: int, qtypes: list[int | None] | None, atypes: list[int | None] | None
) -> UdmEvent:
    fields: dict[str, Any] = {
        "metadata": {
            "id": make_event_id(LogType.AWS_ROUTE_53, f"lookup {index}", 1),
            "event_type": "NETWORK_DNS",
            "event_timestamp": T0 + timedelta(minutes=index),
            "log_type": "AWS_ROUTE_53",
        }
    }
    if qtypes is not None and atypes is not None:
        fields["network"] = {
            "dns": {
                "questions": [{"name": f"q{index}", "type": t} for t in qtypes],
                "answers": [{"data": f"a{index}", "type": t} for t in atypes],
            }
        }
    return UdmEvent.model_validate(fields)


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(tmp_path / "hk.duckdb")
    create_schema(c)
    write(
        c,
        [
            StoredEvent(event=_event(i, q, a), source_file="x_dns.log", record_index=i + 1)
            for i, (q, a) in enumerate(EVENTS)
        ],
    )
    yield c
    c.close()


def _matches(con: duckdb.DuckDBPyConnection, query: str) -> set[int]:
    where = to_where(check_query(query))
    rows = con.execute(
        f"SELECT record_index FROM events WHERE {where.sql}",  # noqa: S608 (fixed pieces only)
        list(where.params),
    ).fetchall()
    return {row[0] - 1 for row in rows}


OPS: dict[str, Callable[[int, int], bool]] = {
    "=": operator.eq,
    "!=": operator.ne,
    "<": operator.lt,
    "<=": operator.le,
    ">": operator.gt,
    ">=": operator.ge,
}


def _expected(side: int, op: str, number: int) -> set[int]:
    """Plain Python: the events where some typed value compares true (blank types never count)."""
    return {
        i
        for i, sides in enumerate(EVENTS)
        if (values := sides[side]) is not None
        and any(v is not None and OPS[op](v, number) for v in values)
    }


def test_the_two_fields_are_lists_of_numbers() -> None:
    for path in ("network.dns.questions.type", "network.dns.answers.type"):
        assert (FIELDS[path].kind, FIELDS[path].in_list) == (Kind.NUMBER, True)


@pytest.mark.parametrize("op", sorted(OPS))
@pytest.mark.parametrize("number", [0, 1, 5, 16, 28, 257, 65535, 70000])
@pytest.mark.parametrize(("side", "path"), [(0, "questions"), (1, "answers")])
def test_any_value_matches(
    con: duckdb.DuckDBPyConnection, side: int, path: str, op: str, number: int
) -> None:
    got = _matches(con, f"network.dns.{path}.type {op} {number}")
    assert got == _expected(side, op, number)


def test_examples_by_hand(con: duckdb.DuckDBPyConnection) -> None:
    # Worked out by eye, as a check on _expected itself.
    assert _matches(con, "network.dns.questions.type = 16") == {0}
    assert _matches(con, "network.dns.answers.type = 1") == {1}
    assert _matches(con, "network.dns.answers.type != 16") == {1, 5}  # event 0 has only 16s
    assert _matches(con, "network.dns.questions.type > 255") == {5}
    assert _matches(con, "NOT network.dns.questions.type = 16") == {1, 2, 3, 4, 5}


@pytest.mark.parametrize(
    "query",
    [
        'network.dns.questions.type = "16"',
        "network.dns.questions.type = /16/",
        "network.dns.answers.type = -1",
    ],
)
def test_wrong_values_are_refused(query: str) -> None:
    # A syntax error (`-1`) and a value error both come from SearchError, the module's own type.
    with pytest.raises(SearchError):
        check_query(query)
