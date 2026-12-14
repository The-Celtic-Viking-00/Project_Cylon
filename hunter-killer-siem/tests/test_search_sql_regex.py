"""Tests for regex and `nocase` in search: Phase 4, Block 4.6 (`search/sql.py`).

Rules: docs/architecture.md, "Turning a checked query into SQL"; docs/udm-subset.md, "Regex":

- `field = /x/` matches if the pattern is found anywhere in the value (unanchored, RE2).
- `field != /x/` matches if the field is there and does not match.
- On a list field both mean "some value": `= /x/` if any value matches, `!= /x/` if any value does
  not. Empty lists, blank entries and missing fields match nothing.
- `nocase` ignores letter case.

Each query runs for real on DuckDB over hand-made events. The expected matches come from Python's
`re` over the same events; every pattern here means the same in Python and in RE2.
"""

import re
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

INJECTION = "x' OR 1=1; DROP TABLE events; --"
T0 = datetime(2026, 12, 9, 8, 0, tzinfo=UTC)

EVENTS: list[dict[str, Any]] = [
    {
        "principal": {"user": {"userid": "Administrator"}, "mac": ["aa:bb:cc"]},
        "target": {"process": {"command_line": "powershell -enc AAA"}},
        "additional": {"arn": "arn:aws:iam::111122223333:root"},
    },
    {
        "principal": {"user": {"userid": "admin"}, "mac": ["AA:BB:CC", "dd:ee:ff"]},
        "target": {"process": {"command_line": "ls -la"}},
        "additional": {"arn": "arn:aws:iam::111122223333:user/alice"},
    },
    {
        "principal": {"user": {"userid": "bob"}, "mac": []},  # empty list
    },
    {},  # nothing at all
    {
        "principal": {"user": {"userid": "sysadmin"}, "ip": ["10.0.0.5", "192.168.1.1"]},
        "target": {"process": {"command_line": "POWERSHELL -ENC BBB"}},
    },
    {
        "principal": {"user": {"userid": INJECTION}, "ip": ["10.1.2.3"]},
    },
]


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


def _values(fields: Any, path: str) -> list[str]:
    """Every value at `path`, walking into lists (what "any value" looks at)."""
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


def _expected(path: str, op: str, pattern: str, nocase: bool) -> set[int]:
    flags = re.IGNORECASE if nocase else 0
    hits = set()
    for i, fields in enumerate(EVENTS):
        values = _values(fields, path)
        if op == "=" and any(re.search(pattern, v, flags) for v in values):
            hits.add(i)
        if op == "!=" and any(not re.search(pattern, v, flags) for v in values):
            hits.add(i)
    return hits


# (path in the query, path in EVENTS, op, pattern, nocase)
CASES: list[tuple[str, str, str, str, bool]] = [
    # a JSON text field
    ("principal.user.userid", "principal.user.userid", "=", "admin", False),
    ("principal.user.userid", "principal.user.userid", "=", "admin", True),
    ("principal.user.userid", "principal.user.userid", "!=", "admin", False),
    ("principal.user.userid", "principal.user.userid", "!=", "admin", True),
    ("principal.user.userid", "principal.user.userid", "=", "^admin$", False),  # anchored
    ("target.process.command_line", "target.process.command_line", "=", r"\s-enc\s", False),
    ("target.process.command_line", "target.process.command_line", "=", r"\s-enc\s", True),
    # a JSON list
    ("principal.mac", "principal.mac", "=", "^aa:", False),
    ("principal.mac", "principal.mac", "=", "^aa:", True),
    ("principal.mac", "principal.mac", "!=", "^aa:", False),
    ("principal.mac", "principal.mac", "!=", "^aa:", True),
    # a promoted list column (IPs)
    ("principal.ip", "principal.ip", "=", r"^10\.", False),
    ("principal.ip", "principal.ip", "!=", r"^10\.", False),
    # a map key
    ('additional.fields["arn"]', "additional.arn", "=", ":root$", False),
    ('additional.fields["arn"]', "additional.arn", "!=", ":root$", False),
]


def _query(path: str, op: str, pattern: str, nocase: bool) -> str:
    return f"{path} {op} /{pattern}/" + (" nocase" if nocase else "")


@pytest.mark.parametrize(
    ("path", "data_path", "op", "pattern", "nocase"),
    CASES,
    ids=[_query(c[0], c[2], c[3], c[4]) for c in CASES],
)
def test_a_regex_matches_what_python_says(
    con: duckdb.DuckDBPyConnection, path: str, data_path: str, op: str, pattern: str, nocase: bool
) -> None:
    expected = _expected(data_path, op, pattern, nocase)
    assert _matches(con, _query(path, op, pattern, nocase)) == expected


def test_the_cases_are_not_trivial() -> None:
    for _, data_path, op, pattern, nocase in CASES:
        found = _expected(data_path, op, pattern, nocase)
        assert found, (data_path, op, pattern)
        assert found != set(range(len(EVENTS))), (data_path, op, pattern)


# --- the rules that are easy to get wrong ----------------------------------------------------


def test_nocase_really_changes_the_answer(con: duckdb.DuckDBPyConnection) -> None:
    assert _matches(con, "target.process.command_line = /-enc/") == {0}
    assert _matches(con, "target.process.command_line = /-enc/ nocase") == {0, 4}


def test_not_equal_on_a_list_means_some_value_does_not_match(
    con: duckdb.DuckDBPyConnection,
) -> None:
    """Event 1 has MACs AA:BB:CC and dd:ee:ff. With nocase the first matches /^aa:/ and the
    second does not, so "some value does not match" is true. "No value matches" would be false."""
    assert 1 in _matches(con, "principal.mac != /^aa:/ nocase")


def test_empty_lists_and_missing_fields_match_nothing(con: duckdb.DuckDBPyConnection) -> None:
    for query in ("principal.mac = /./", "principal.mac != /zzz/"):
        found = _matches(con, query)
        assert 2 not in found, query  # principal.mac is []
        assert 3 not in found, query  # nothing at all
    assert 3 not in _matches(con, "principal.user.userid != /zzz/")


def test_sql_in_a_pattern_is_only_a_pattern(con: duckdb.DuckDBPyConnection) -> None:
    assert _matches(con, "principal.user.userid = /DROP TABLE/") == {5}
    assert _matches(con, r"principal.user.userid = /' OR 1=1; DROP TABLE events; --/") == {5}
    (count,) = con.execute("SELECT count(*) FROM events").fetchone() or (0,)
    assert count == len(EVENTS)


# --- the SQL text --------------------------------------------------------------------------------


def test_a_regex_on_a_json_field() -> None:
    assert to_where(check_query("target.process.command_line = /-enc/")) == Where(
        "coalesce(regexp_matches(json_extract_string(event, ?), ?), false)",
        ("$.target.process.command_line", "-enc"),
    )


def test_nocase_is_a_fixed_option() -> None:
    assert to_where(check_query("principal.hostname != /web/ nocase")) == Where(
        "coalesce(NOT regexp_matches(principal_hostname, ?, 'i'), false)", ("web",)
    )


def test_a_regex_on_a_list() -> None:
    assert to_where(check_query(r"principal.ip = /^10\./")) == Where(
        "coalesce(len(list_filter(principal_ip, "
        "lambda v: v IS NOT NULL AND regexp_matches(v, ?))) > 0, false)",
        (r"^10\.",),
    )


@pytest.mark.parametrize(
    "query", [_query(c[0], c[2], c[3], c[4]) for c in CASES] + ["principal.hostname = /'/"]
)
def test_the_pattern_never_reaches_the_sql_text(query: str) -> None:
    where = to_where(check_query(query))
    # Only names, ?, brackets, operators, a comma, a colon, the fixed 'i' and the 0 of "> 0".
    assert re.fullmatch(r"[a-zA-Z_(), ?=!<>:0']+", where.sql), where.sql
    assert where.sql.replace("'i'", "").count("'") == 0, where.sql


# --- guards only a broken caller could reach ------------------------------------------------
# check_query never hands these over; the tests build the checked comparison by hand.


@pytest.mark.parametrize("op", ["<", "LIKE"])
def test_a_regex_with_another_operator_is_never_written(op: str) -> None:
    from hunter_killer.search.check import Compare
    from hunter_killer.search.fields import FIELDS
    from hunter_killer.search.parse import Regex

    with pytest.raises(AssertionError, match="unexpected operator"):
        to_where(Compare(FIELDS["target.application"], op, Regex("x", nocase=False)))


@pytest.mark.parametrize("path", ["target.port", "metadata.event_type"])
def test_a_regex_on_a_number_or_fixed_list_is_never_written(path: str) -> None:
    from hunter_killer.search.check import Compare
    from hunter_killer.search.fields import FIELDS
    from hunter_killer.search.parse import Regex

    with pytest.raises(AssertionError, match="can't take a regex"):
        to_where(Compare(FIELDS[path], "=", Regex("x", nocase=False)))
