"""Tests for `search(con, query, start, end)`: Phase 4, Block 4.8 (`search/run.py`).

Rules: docs/architecture.md, "Time in searches"; docs/udm-subset.md, "Results":

- `start <= event_timestamp < end`: start is in, end is out, so back-to-back ranges never count an
  event twice. Both need a time zone, and end must be after start.
- Newest first; ties by event_id, so the order never changes (Don, 2026-12-11).
- At most `HK_MAX_SEARCH_RESULTS` events. One extra row is fetched; if it comes back, `capped` is
  True and the extra row is dropped (Don, 2026-12-11: a capped search is not an error).
- The events that come back equal the events that were stored.
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import duckdb
import pytest

from hunter_killer.search import SearchError, SearchResult, search
from hunter_killer.search.check import QueryError
from hunter_killer.storage.connection import connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import LogType, UdmEvent, make_event_id

T0 = datetime(2026, 12, 9, 8, 0, tzinfo=UTC)
COUNT = 12  # events at T0, T0 + 1 min, ... T0 + 11 min


def _event(i: int, minute: int | None = None) -> UdmEvent:
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, f"event {i}", 1),
                "event_type": "USER_LOGIN",
                "event_timestamp": T0 + timedelta(minutes=i if minute is None else minute),
                "log_type": "NIX_SYSTEM",
            },
            "principal": {"hostname": "web1" if i % 2 == 0 else "web2", "ip": ["10.0.0.1"]},
            "target": {"port": 22, "user": {"userid": f"user{i}"}},
            "security_result": [{"action": ["BLOCK" if i % 3 == 0 else "ALLOW"]}],
        }
    )


EVENTS = [_event(i) for i in range(COUNT)]


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(tmp_path / "hk.duckdb")
    create_schema(c)
    write(
        c,
        [
            StoredEvent(event=e, source_file="auth.log", record_index=i + 1)
            for i, e in enumerate(EVENTS)
        ],
    )
    yield c
    c.close()


def _minutes(result: SearchResult) -> list[int]:
    """Each returned event as its minute after T0, in the order returned."""
    return [int((e.metadata.event_timestamp - T0).total_seconds() // 60) for e in result.events]


START, END = T0, T0 + timedelta(minutes=COUNT)


# --- the time range ------------------------------------------------------------------------------


def test_everything_in_range_comes_back_newest_first(con: duckdb.DuckDBPyConnection) -> None:
    result = search(con, 'principal.ip = "10.0.0.1"', START, END)
    assert _minutes(result) == list(range(COUNT - 1, -1, -1))
    assert result.capped is False


def test_start_is_in_and_end_is_out(con: duckdb.DuckDBPyConnection) -> None:
    result = search(
        con, 'principal.ip = "10.0.0.1"', T0 + timedelta(minutes=3), T0 + timedelta(minutes=6)
    )
    assert _minutes(result) == [5, 4, 3]


def test_back_to_back_ranges_never_count_an_event_twice(con: duckdb.DuckDBPyConnection) -> None:
    middle = T0 + timedelta(minutes=5)
    first = search(con, 'principal.ip = "10.0.0.1"', START, middle)
    second = search(con, 'principal.ip = "10.0.0.1"', middle, END)
    assert sorted(_minutes(first) + _minutes(second)) == list(range(COUNT))


def test_a_range_in_another_time_zone_means_the_same_moment(
    con: duckdb.DuckDBPyConnection,
) -> None:
    chicago = timezone(timedelta(hours=-6))  # 02:00 in Chicago is 08:00 UTC
    result = search(
        con,
        'principal.ip = "10.0.0.1"',
        T0.astimezone(chicago),
        (T0 + timedelta(minutes=2)).astimezone(chicago),
    )
    assert _minutes(result) == [1, 0]


def test_the_query_and_the_range_both_filter(con: duckdb.DuckDBPyConnection) -> None:
    result = search(
        con, 'principal.hostname = "web1" AND security_result.action = "BLOCK"', START, END
    )
    # even minutes (web1) that are multiples of 3 (BLOCK): 0 and 6, newest first
    assert _minutes(result) == [6, 0]


@pytest.mark.parametrize(
    ("start", "end", "words"),
    [
        (T0.replace(tzinfo=None), END, "time zone"),
        (START, END.replace(tzinfo=None), "time zone"),
        (END, START, "after"),
        (START, START, "after"),  # an empty range is a mistake, not "no results"
    ],
)
def test_a_bad_range_is_refused(
    con: duckdb.DuckDBPyConnection, start: datetime, end: datetime, words: str
) -> None:
    with pytest.raises(SearchError, match=words):
        search(con, 'principal.ip = "10.0.0.1"', start, end)


# --- the cap -------------------------------------------------------------------------------------


def test_exactly_the_cap_is_not_capped(con: duckdb.DuckDBPyConnection) -> None:
    result = search(con, 'principal.ip = "10.0.0.1"', START, END, max_results=COUNT)
    assert len(result.events) == COUNT
    assert result.capped is False


def test_one_more_than_the_cap_is_capped_and_keeps_the_newest(
    con: duckdb.DuckDBPyConnection,
) -> None:
    result = search(con, 'principal.ip = "10.0.0.1"', START, END, max_results=COUNT - 1)
    assert _minutes(result) == list(range(COUNT - 1, 0, -1))  # the oldest (minute 0) is dropped
    assert result.capped is True


def test_the_cap_comes_from_the_setting(
    con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HK_MAX_SEARCH_RESULTS", "3")
    result = search(con, 'principal.ip = "10.0.0.1"', START, END)
    assert _minutes(result) == [11, 10, 9]
    assert result.capped is True


@pytest.mark.parametrize("bad", [0, -1])
def test_a_cap_below_one_is_refused(con: duckdb.DuckDBPyConnection, bad: int) -> None:
    with pytest.raises(ValueError, match="max_results"):
        search(con, 'principal.ip = "10.0.0.1"', START, END, max_results=bad)


# --- order and round trip ------------------------------------------------------------------------


def test_events_at_the_same_moment_come_in_event_id_order(tmp_path: Path) -> None:
    c = connect(tmp_path / "same.duckdb")
    create_schema(c)
    same = [_event(i, minute=0) for i in range(5)]
    write(
        c,
        [StoredEvent(event=e, source_file="a.log", record_index=i + 1) for i, e in enumerate(same)],
    )
    first = search(c, 'principal.ip = "10.0.0.1"', START, END)
    assert [e.metadata.id for e in first.events] == sorted(e.metadata.id for e in same)
    c.close()


def test_events_come_back_exactly_as_stored(con: duckdb.DuckDBPyConnection) -> None:
    result = search(con, 'principal.ip = "10.0.0.1"', START, END)
    by_id = {e.metadata.id: e for e in EVENTS}
    assert len(result.events) == COUNT
    for event in result.events:
        assert isinstance(event, UdmEvent)
        assert event == by_id[event.metadata.id]


def test_nothing_found_is_an_empty_result(con: duckdb.DuckDBPyConnection) -> None:
    assert search(con, 'principal.ip = "10.9.9.9"', START, END) == SearchResult([], False)


# --- errors pass through -------------------------------------------------------------------------


def test_a_query_error_comes_out_unchanged(con: duckdb.DuckDBPyConnection) -> None:
    with pytest.raises(QueryError, match="not a pattern RE2 can run"):
        search(con, "target.application = /(a/", START, END)


def test_sql_words_in_a_query_change_nothing(con: duckdb.DuckDBPyConnection) -> None:
    query = 'principal.hostname = "x' + "'" + '; DROP TABLE events; --"'
    result = search(con, query, START, END)
    assert result == SearchResult([], False)
    (count,) = con.execute("SELECT count(*) FROM events").fetchone() or (0,)
    assert count == COUNT
