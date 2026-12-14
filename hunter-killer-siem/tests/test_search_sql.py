"""Tests for turning a checked query into SQL: Phase 4, Block 4.4 (`search/sql.py`).

Rules: docs/architecture.md, "Turning a checked query into SQL"; docs/udm-subset.md, "UDM Search
grammar this SIEM implements" (missing fields: `=` and `!=` both skip an event without the field).
Each query runs for real on DuckDB over a few hand-made events. The expected matches are worked out
in plain Python from the events themselves, never by the code under test.
"""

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

# Hand-made events. Each one leaves some fields out on purpose, to test missing fields.
EVENTS: list[dict[str, Any]] = [
    {
        "metadata": {"event_type": "USER_LOGIN"},
        "principal": {"hostname": "web1"},
        "target": {"application": "sshd", "user": {"userid": "root"}},
        "additional": {"uid": "0", "auth_method": "password"},
    },
    {
        "metadata": {"event_type": "USER_LOGIN"},
        "principal": {"hostname": "web2"},
        "target": {"application": "sshd", "user": {"userid": "alice"}},
        "additional": {"uid": "1000"},
    },
    {
        "metadata": {"event_type": "PROCESS_LAUNCH"},
        "principal": {"hostname": "web1"},
        "target": {"application": "sudo"},
    },
    {
        # No hostname, no application, no additional: the "missing" case.
        "metadata": {"event_type": "GENERIC_EVENT"},
    },
    {
        "metadata": {"event_type": "USER_LOGIN"},
        "principal": {"hostname": "SSHD-box"},
        "target": {"application": "SSHD"},  # case differs from "sshd"
    },
    {
        "metadata": {"event_type": "STATUS_UPDATE"},
        "target": {"application": INJECTION},
        "additional": {"uid": ""},  # present but empty
    },
]


def _event(index: int, fields: dict[str, Any]) -> UdmEvent:
    raw = f"event {index}"
    metadata = {
        "id": make_event_id(LogType.NIX_SYSTEM, raw, 1),
        "event_timestamp": T0 + timedelta(minutes=index),
        "log_type": "NIX_SYSTEM",
        **fields["metadata"],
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
        # noqa S608: where.sql is built from fixed pieces, never from typed text.
        f"SELECT record_index FROM events WHERE {where.sql}",  # noqa: S608
        list(where.params),
    ).fetchall()
    return {row[0] - 1 for row in rows}


def _get(fields: dict[str, Any], path: str) -> Any:
    value: Any = fields
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _expected(test: Callable[[dict[str, Any]], bool]) -> set[int]:
    return {i for i, fields in enumerate(EVENTS) if test(fields)}


def _eq(path: str, value: str) -> Callable[[dict[str, Any]], bool]:
    return lambda f: _get(f, path) == value


def _ne(path: str, value: str) -> Callable[[dict[str, Any]], bool]:
    # The 4.0 rule: a missing field is never "not equal" either.
    return lambda f: _get(f, path) is not None and _get(f, path) != value


# --- single comparisons --------------------------------------------------------------------------

CASES = [
    ('target.application = "sshd"', _eq("target.application", "sshd")),
    ('target.application != "sshd"', _ne("target.application", "sshd")),
    ('target.application = "SSHD"', _eq("target.application", "SSHD")),
    ('target.application = "nothing"', _eq("target.application", "nothing")),
    ('principal.hostname = "web1"', _eq("principal.hostname", "web1")),  # promoted column
    ('principal.hostname != "web1"', _ne("principal.hostname", "web1")),
    ('target.user.userid = "root"', _eq("target.user.userid", "root")),  # promoted column
    ('metadata.event_type = "USER_LOGIN"', _eq("metadata.event_type", "USER_LOGIN")),
    ('metadata.event_type != "USER_LOGIN"', _ne("metadata.event_type", "USER_LOGIN")),
    ('additional.fields["uid"] = "0"', lambda f: f.get("additional", {}).get("uid") == "0"),
    (
        'additional.fields["uid"] != "0"',
        lambda f: "uid" in f.get("additional", {}) and f["additional"]["uid"] != "0",
    ),
    ('additional.fields["uid"] = ""', lambda f: f.get("additional", {}).get("uid") == ""),
    ('target.application != ""', _ne("target.application", "")),
]


@pytest.mark.parametrize(("query", "test"), CASES, ids=[c[0] for c in CASES])
def test_a_single_comparison_matches_what_python_says(
    con: duckdb.DuckDBPyConnection, query: str, test: Callable[[dict[str, Any]], bool]
) -> None:
    expected = _expected(test)
    assert _matches(con, query) == expected


def test_the_cases_are_not_trivial() -> None:
    # Guards the test above: every query must match some events and miss others, and the
    # missing-field cases must really include an event without the field.
    for query, test in CASES:
        found = _expected(test)
        if "nothing" not in query:
            assert found, query
        assert found != set(range(len(EVENTS))), query
    assert _get(EVENTS[3], "target.application") is None


# --- AND and OR ----------------------------------------------------------------------------------


def test_and(con: duckdb.DuckDBPyConnection) -> None:
    assert _matches(
        con, 'metadata.event_type = "USER_LOGIN" AND principal.hostname = "web1"'
    ) == _expected(
        lambda f: (
            _eq("metadata.event_type", "USER_LOGIN")(f) and _eq("principal.hostname", "web1")(f)
        )
    )


def test_or(con: duckdb.DuckDBPyConnection) -> None:
    assert _matches(
        con, 'target.application = "sudo" OR additional.fields["uid"] = "1000"'
    ) == _expected(
        lambda f: (
            _eq("target.application", "sudo")(f) or f.get("additional", {}).get("uid") == "1000"
        )
    )


def test_and_inside_or(con: duckdb.DuckDBPyConnection) -> None:
    query = (
        '(metadata.event_type = "USER_LOGIN" AND target.application = "sshd") '
        'OR (principal.hostname = "web1" AND target.application != "sshd")'
    )
    assert _matches(con, query) == {0, 1, 2}


# --- safety --------------------------------------------------------------------------------------


def test_sql_words_in_a_value_are_only_text(con: duckdb.DuckDBPyConnection) -> None:
    escaped = INJECTION.replace("\\", "\\\\").replace('"', '\\"')
    assert _matches(con, f'target.application = "{escaped}"') == {5}
    (count,) = con.execute("SELECT count(*) FROM events").fetchone() or (0,)
    assert count == len(EVENTS)  # the table is still there, with every row


@pytest.mark.parametrize(
    "query",
    [query for query, _ in CASES]
    + [
        f'target.application = "{INJECTION}"',
        '(metadata.event_type = "USER_LOGIN" AND target.application = "sshd") OR '
        'additional.fields["auth_method"] = "password"',
    ],
)
def test_user_text_never_reaches_the_sql_text(query: str) -> None:
    where = to_where(check_query(query))
    # The SQL is made only of names, ?, brackets, = and !=, and the words AND, OR, coalesce, false.
    assert re.fullmatch(r"[a-z_(), ?=!A-Z]+", where.sql), where.sql
    for value in where.params:
        assert isinstance(value, str)
        if value:
            assert value not in where.sql


def test_a_json_path_is_passed_as_a_value() -> None:
    assert to_where(check_query('target.application = "sshd"')) == Where(
        "coalesce(json_extract_string(event, ?) = ?, false)", ("$.target.application", "sshd")
    )


def test_a_promoted_column_is_used_by_name() -> None:
    assert to_where(check_query('metadata.event_type != "USER_LOGIN"')) == Where(
        "coalesce(event_type != ?, false)", ("USER_LOGIN",)
    )


def test_and_or_keep_params_in_order() -> None:
    where = to_where(
        check_query(
            'principal.hostname = "a" OR '
            '(target.application = "b" AND metadata.event_type = "USER_LOGIN")'
        )
    )
    assert where.sql == (
        "(coalesce(principal_hostname = ?, false) OR "
        "(coalesce(json_extract_string(event, ?) = ?, false) AND coalesce(event_type = ?, false)))"
    )
    assert where.params == ("a", "$.target.application", "b", "USER_LOGIN")


# Lists and numbers: tests/test_search_sql_lists.py (4.5). Regex: test_search_sql_regex.py (4.6).
# NOT: tests/test_search_sql_not.py (4.7). Nothing is "not built yet" any more.


def test_a_column_name_outside_the_events_table_is_never_written() -> None:
    # Only a broken field map could hand over such a name; the SQL step refuses it anyway.
    from hunter_killer.search.check import Compare
    from hunter_killer.search.fields import FIELDS, SearchField

    real = FIELDS["principal.hostname"]
    fake = SearchField(real.path, real.kind, False, real.json_path, column="x; DROP TABLE events")
    with pytest.raises(AssertionError, match="is not a column of events"):
        to_where(Compare(fake, "=", "web1"))
