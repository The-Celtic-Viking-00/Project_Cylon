"""Tests for list fields and numbers in search: Phase 4, Block 4.5 (`search/sql.py`).

Rules: docs/architecture.md, "Turning a checked query into SQL"; docs/udm-subset.md, "UDM Search
grammar this SIEM implements":

- A list field matches if **any** of its values matches, `!=` included (Don, 2026-12-10): an event
  with IPs x and y matches `principal.ip != "x"`, because y is not x.
- An empty list, a blank (null) entry and a missing field never match, neither `=` nor `!=`.
- Number fields take `=`, `!=`, `<`, `<=`, `>`, `>=`. `.seconds` is whole seconds since 1970.

Each query runs for real on DuckDB over hand-made events. The expected matches are worked out in
plain Python from the events themselves, never by the code under test.
"""

import operator
import re
from collections.abc import Callable, Iterator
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

INJECTION = "x' OR 1=1; DROP TABLE events; --"
T0 = datetime(2026, 12, 9, 8, 0, tzinfo=UTC)

# Hand-made events. Lists with 0, 1 and 2 values, a security_result without a severity, numbers at
# their edges, and one event with nothing at all (the "missing" case).
EVENTS: list[dict[str, Any]] = [
    {
        "principal": {"ip": ["10.0.0.1", "10.0.0.2"], "mac": ["aa:bb"]},
        "target": {"port": 22},
        "network": {"sent_bytes": 100},
        "security_result": [{"action": ["BLOCK"], "severity": "HIGH"}],
    },
    {
        "principal": {"ip": ["10.0.0.1"]},
        "target": {"port": 1024},
        "network": {"sent_bytes": 0},
        "security_result": [{"action": ["ALLOW"]}],  # no severity: stored as null
    },
    {
        "principal": {"ip": []},  # an empty list: matches nothing
        "security_result": [
            {"action": ["ALLOW", "BLOCK"], "severity": "LOW"},
            {"severity": "HIGH"},
        ],
    },
    {},  # nothing at all
    {
        "principal": {"ip": ["2001:db8::1"]},
        "target": {"ip": ["10.0.0.1"], "port": 65535},
        "network": {"sent_bytes": 2**40},
        "security_result": [{"action": ["FAIL"], "severity": "LOW"}],
    },
    {
        "principal": {"ip": ["10.0.0.2"], "mac": ["aa:bb", "cc:dd"]},
        "target": {"port": 0},
        "security_result": [{"action": ["ALLOW"]}],
    },
]

# Event i happens at T0 + i minutes, plus a fraction of a second on the even ones, so `.seconds`
# must drop the fraction (never round it up).
TIMES = [T0 + timedelta(minutes=i, microseconds=900_000 if i % 2 == 0 else 0) for i in range(6)]


def _event(index: int, fields: dict[str, Any]) -> UdmEvent:
    metadata = {
        "id": make_event_id(LogType.NIX_SYSTEM, f"event {index}", 1),
        "event_type": "GENERIC_EVENT",
        "event_timestamp": TIMES[index],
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
    """Run the query; answer with the indexes (into EVENTS) of the events it matched."""
    where = to_where(check_query(query))
    rows = con.execute(
        f"SELECT record_index FROM events WHERE {where.sql}",  # noqa: S608 (fixed pieces only)
        list(where.params),
    ).fetchall()
    return {row[0] - 1 for row in rows}


def _values(fields: Any, path: str) -> list[Any]:
    """Every value at `path`, walking into lists at any level (what "any value" looks at).
    Missing parts and None are left out."""
    found = [fields]
    for part in path.split("."):
        step: list[Any] = []
        for item in found:
            value = item.get(part) if isinstance(item, dict) else None
            if isinstance(value, list):
                step.extend(value)
            elif value is not None:
                step.append(value)
        found = step
    return found


def _any_eq(path: str, value: str) -> Callable[[dict[str, Any]], bool]:
    return lambda f: any(v == value for v in _values(f, path))


def _any_ne(path: str, value: str) -> Callable[[dict[str, Any]], bool]:
    # The 2026-12-10 rule: "some value is not x", so an event with x and y matches.
    return lambda f: any(v != value for v in _values(f, path))


_OPS = {
    "=": operator.eq,
    "!=": operator.ne,
    "<": operator.lt,
    "<=": operator.le,
    ">": operator.gt,
    ">=": operator.ge,
}


def _num(path: str, op: str, value: int) -> Callable[[dict[str, Any]], bool]:
    return lambda f: any(_OPS[op](v, value) for v in _values(f, path))


def _seconds(op: str, value: int) -> Callable[[dict[str, Any]], bool]:
    def test(f: dict[str, Any]) -> bool:
        index = EVENTS.index(f)
        whole = int(TIMES[index].timestamp())  # int() drops the fraction (times are after 1970)
        return bool(_OPS[op](whole, value))

    return test


SECOND_2 = int((T0 + timedelta(minutes=2)).timestamp())  # event 2, without its 0.9 s

CASES: list[tuple[str, Callable[[dict[str, Any]], bool]]] = [
    # promoted list columns
    ('principal.ip = "10.0.0.1"', _any_eq("principal.ip", "10.0.0.1")),
    ('principal.ip != "10.0.0.1"', _any_ne("principal.ip", "10.0.0.1")),
    ('principal.ip = "2001:DB8::1"', _any_eq("principal.ip", "2001:db8::1")),  # stored form
    ('target.ip = "10.0.0.1"', _any_eq("target.ip", "10.0.0.1")),
    ('target.ip != "10.0.0.9"', _any_ne("target.ip", "10.0.0.9")),
    ('security_result.action = "BLOCK"', _any_eq("security_result.action", "BLOCK")),
    ('security_result.action != "BLOCK"', _any_ne("security_result.action", "BLOCK")),
    # JSON lists ([*] in the path)
    ('principal.mac = "aa:bb"', _any_eq("principal.mac", "aa:bb")),
    ('principal.mac != "aa:bb"', _any_ne("principal.mac", "aa:bb")),
    ('security_result.severity = "HIGH"', _any_eq("security_result.severity", "HIGH")),
    ('security_result.severity != "HIGH"', _any_ne("security_result.severity", "HIGH")),
    # JSON numbers
    ("target.port = 22", _num("target.port", "=", 22)),
    ("target.port != 22", _num("target.port", "!=", 22)),
    ("target.port < 1024", _num("target.port", "<", 1024)),
    ("target.port <= 1024", _num("target.port", "<=", 1024)),
    ("target.port > 1024", _num("target.port", ">", 1024)),
    ("target.port >= 1024", _num("target.port", ">=", 1024)),
    ("target.port = 0", _num("target.port", "=", 0)),
    ("network.sent_bytes > 100", _num("network.sent_bytes", ">", 100)),
    ("network.sent_bytes >= 1099511627776", _num("network.sent_bytes", ">=", 2**40)),
    # .seconds on a time column
    (f"metadata.event_timestamp.seconds = {SECOND_2}", _seconds("=", SECOND_2)),
    (f"metadata.event_timestamp.seconds != {SECOND_2}", _seconds("!=", SECOND_2)),
    (f"metadata.event_timestamp.seconds < {SECOND_2}", _seconds("<", SECOND_2)),
    (f"metadata.event_timestamp.seconds <= {SECOND_2}", _seconds("<=", SECOND_2)),
    (f"metadata.event_timestamp.seconds > {SECOND_2}", _seconds(">", SECOND_2)),
    (f"metadata.event_timestamp.seconds >= {SECOND_2}", _seconds(">=", SECOND_2)),
]


@pytest.mark.parametrize(("query", "test"), CASES, ids=[c[0] for c in CASES])
def test_a_list_or_number_comparison_matches_what_python_says(
    con: duckdb.DuckDBPyConnection, query: str, test: Callable[[dict[str, Any]], bool]
) -> None:
    assert _matches(con, query) == {i for i, f in enumerate(EVENTS) if test(f)}


def test_the_cases_are_not_trivial() -> None:
    # Guards the test above: every query matches some events and misses others.
    for query, test in CASES:
        found = {i for i, f in enumerate(EVENTS) if test(f)}
        assert found, query
        assert found != set(range(len(EVENTS))), query


# --- the rules that are easy to get wrong -----------------------------------------------------


def test_not_equal_on_a_list_means_some_value_differs(con: duckdb.DuckDBPyConnection) -> None:
    """Event 0 has IPs 10.0.0.1 and 10.0.0.2. "Some IP is not 10.0.0.1" is true for it. A wrong
    reading, "no IP is 10.0.0.1", would leave it out."""
    assert 0 in _matches(con, 'principal.ip != "10.0.0.1"')
    assert 1 not in _matches(con, 'principal.ip != "10.0.0.1"')  # its only IP is 10.0.0.1


def test_an_empty_list_and_a_missing_field_match_nothing(con: duckdb.DuckDBPyConnection) -> None:
    for query in ('principal.ip = "10.0.0.1"', 'principal.ip != "10.0.0.1"'):
        found = _matches(con, query)
        assert 2 not in found, query  # principal.ip is []
        assert 3 not in found, query  # no principal at all


def test_a_blank_list_entry_is_never_not_equal(con: duckdb.DuckDBPyConnection) -> None:
    """Event 1's only security_result has no severity: stored as null. Null is not "a value
    other than HIGH", so `!=` must skip it."""
    assert 1 not in _matches(con, 'security_result.severity != "HIGH"')


def test_a_missing_number_matches_nothing(con: duckdb.DuckDBPyConnection) -> None:
    for op in _OPS:
        assert 3 not in _matches(con, f"target.port {op} 22"), op


def test_seconds_drop_the_fraction(con: duckdb.DuckDBPyConnection) -> None:
    """Event 2 happened at SECOND_2 plus 0.9 s. Its whole seconds are SECOND_2, not SECOND_2 + 1."""
    assert _matches(con, f"metadata.event_timestamp.seconds = {SECOND_2}") == {2}


# --- the SQL text -----------------------------------------------------------------------------


def test_a_promoted_list_column_uses_list_contains() -> None:
    assert to_where(check_query('principal.ip = "10.0.0.1"')) == Where(
        "coalesce(list_contains(principal_ip, ?), false)", ("10.0.0.1",)
    )


def test_a_json_list_reads_the_path_as_a_value() -> None:
    assert to_where(check_query('principal.mac != "aa:bb"')) == Where(
        "coalesce(len(list_filter(json_extract_string(event, ?), "
        "lambda v: v IS NOT NULL AND v != ?)) > 0, false)",
        ("$.principal.mac[*]", "aa:bb"),
    )


def test_a_json_number_is_cast_safely() -> None:
    assert to_where(check_query("target.port >= 1024")) == Where(
        "coalesce(TRY_CAST(json_extract_string(event, ?) AS BIGINT) >= ?, false)",
        ("$.target.port", 1024),
    )


def test_seconds_use_the_time_column() -> None:
    assert to_where(check_query("metadata.ingested_timestamp.seconds < 5")) == Where(
        "coalesce(floor(epoch(ingested_timestamp)) < ?, false)", (5,)
    )


@pytest.mark.parametrize("query", [query for query, _ in CASES])
def test_user_text_never_reaches_the_sql_text(query: str) -> None:
    where = to_where(check_query(query))
    # Only names, ?, brackets, operators, a comma, a colon and SQL words; no quotes, and no digit
    # except the fixed 0 of "> 0" (is any value left?). Numbers from the query travel as values.
    assert re.fullmatch(r"[a-zA-Z_(), ?=!<>:0]+", where.sql), where.sql
    assert where.sql.count("0") == where.sql.count("> 0"), where.sql
    for value in where.params:
        if isinstance(value, str) and not value.startswith("$."):
            assert value not in where.sql


def test_sql_words_in_a_list_value_are_only_text(con: duckdb.DuckDBPyConnection) -> None:
    escaped = INJECTION.replace("\\", "\\\\").replace('"', '\\"')
    assert _matches(con, f'principal.mac = "{escaped}"') == set()
    assert _matches(con, f'principal.mac != "{escaped}"') == {0, 5}
    (count,) = con.execute("SELECT count(*) FROM events").fetchone() or (0,)
    assert count == len(EVENTS)  # the table is still there, with every row


# --- guards only a broken caller could reach -------------------------------------------------
# check_query never hands these over, so no query can test them; the tests build the checked
# comparison by hand, as test_search_sql.py does for the column whitelist.


@pytest.mark.parametrize(
    ("path", "op"),
    [("target.port", "LIKE"), ("target.application", "; DROP"), ("principal.ip", "<")],
)
def test_an_operator_outside_the_allowed_set_is_never_written(path: str, op: str) -> None:
    from hunter_killer.search.check import Compare
    from hunter_killer.search.fields import FIELDS

    with pytest.raises(AssertionError, match="unexpected operator"):
        to_where(Compare(FIELDS[path], op, "x"))


def test_a_list_of_numbers_with_a_column_is_never_written() -> None:
    # Phase 11 made lists of numbers searchable (test_search_number_lists.py), read from the JSON
    # only: a promoted column of numbers would need its own SQL, so a map entry like it is refused.
    from hunter_killer.search.check import Compare
    from hunter_killer.search.fields import FIELDS, Kind, SearchField

    real = FIELDS["principal.ip"]
    fake = SearchField(real.path, Kind.NUMBER, True, real.json_path, real.column)
    with pytest.raises(AssertionError, match="list of numbers"):
        to_where(Compare(fake, "=", 5))


def test_an_operator_outside_the_set_is_never_written_on_a_number_list() -> None:
    from hunter_killer.search.check import Compare
    from hunter_killer.search.fields import FIELDS

    with pytest.raises(AssertionError, match="unexpected operator"):
        to_where(Compare(FIELDS["network.dns.questions.type"], "; DROP", 5))
