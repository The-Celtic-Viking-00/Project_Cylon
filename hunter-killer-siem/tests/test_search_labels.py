"""Tests for searching asset labels by key: Phase 8, Block 8.1a.

Rules: docs/udm-subset.md, "UDM Search grammar this SIEM implements" ("Map fields"):
`<noun>.asset.attribute.labels["key"]` reads the value of every label with that key. It is a list
field, so it matches if ANY of those values matches (`!=` included), and an event without such a
label matches neither `=` nor `!=`. The key and the value must come from the SAME label: that is
what the `["key"]` form adds over searching `labels.key` and `labels.value` apart.

Each query runs for real on DuckDB over hand-made events. The expected matches are worked out in
plain Python from the events themselves, never by the code under test.
"""

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer.search.check import check_query
from hunter_killer.search.errors import SearchError
from hunter_killer.search.fields import LABEL_LISTS, Kind, UnknownField, label_field
from hunter_killer.search.run import search
from hunter_killer.storage.connection import connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import EventType, LogType, UdmEvent, make_event_id

T0 = datetime(2026, 12, 12, 8, 0, tzinfo=UTC)
INJECTION = "x' OR 1=1; DROP TABLE events; --"


def _labels(*pairs: tuple[str, str]) -> dict[str, Any]:
    return {"asset": {"attribute": {"labels": [{"key": k, "value": v} for k, v in pairs]}}}


# principal labels per event. Event 1's "high" is a criticality, never an owner; event 3 has two
# owners; event 4 an asset without labels; event 5 nothing; event 6 the injection text as a value.
PRINCIPAL: list[dict[str, Any]] = [
    _labels(("owner", "don"), ("criticality", "high")),
    _labels(("owner", "eve"), ("criticality", "low")),
    _labels(("owner", "don"), ("owner", "eve")),
    {"asset": {"hostname": "bare"}},
    {},
    _labels(("owner", INJECTION), ("x:y-z.@", "odd key")),
]
# target labels on event 2 only, so a principal search must never see them.
TARGET: dict[int, dict[str, Any]] = {2: _labels(("owner", "don"))}


def _event(index: int) -> UdmEvent:
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, f"labels {index}", 1),
                "event_type": EventType.GENERIC_EVENT,
                "event_timestamp": T0 + timedelta(minutes=index),
                "log_type": LogType.NIX_SYSTEM,
            },
            "principal": PRINCIPAL[index - 1],
            "target": TARGET.get(index, {}),
        }
    )


@pytest.fixture(scope="module")
def con(tmp_path_factory: pytest.TempPathFactory) -> Iterator[duckdb.DuckDBPyConnection]:
    path: Path = tmp_path_factory.mktemp("labels") / "hk.duckdb"
    connection = connect(path)
    create_schema(connection)
    events = [_event(i) for i in range(1, len(PRINCIPAL) + 1)]
    write(connection, [StoredEvent(event=e, source_file="x.log", record_index=1) for e in events])
    yield connection
    connection.close()


def _found(con: duckdb.DuckDBPyConnection, text: str) -> list[int]:
    """The numbers (1 to 6) of the events the query finds, in order."""
    result = search(con, text, T0, T0 + timedelta(hours=1))
    minutes = sorted(
        int((e.metadata.event_timestamp - T0).total_seconds() // 60) for e in result.events
    )
    return minutes


def _values(index: int, noun: dict[str, Any], key: str) -> list[str]:
    labels = noun.get("asset", {}).get("attribute", {}).get("labels", [])
    return [label["value"] for label in labels if label["key"] == key]


def _expect(key: str, test: Any, noun: str = "principal") -> list[int]:
    """Worked out by hand: the events with a `key` label whose value passes `test`."""
    found = []
    for i in range(1, len(PRINCIPAL) + 1):
        source = PRINCIPAL[i - 1] if noun == "principal" else TARGET.get(i, {})
        if any(test(v) for v in _values(i, source, key)):
            found.append(i)
    return found


def test_the_check_gives_a_text_list_field_named_by_its_key() -> None:
    checked = check_query('principal.asset.attribute.labels["owner"] = "don"')
    field = checked.field  # type: ignore[union-attr]
    assert field.path == 'principal.asset.attribute.labels["owner"]'
    assert (field.kind, field.in_list, field.column) == (Kind.TEXT, True, None)
    assert field.label_key == "owner"


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        (
            'principal.asset.attribute.labels["owner"] = "don"',
            _expect("owner", lambda v: v == "don"),
        ),
        # The value "high" is a criticality, never an owner: the key and value must pair up.
        ('principal.asset.attribute.labels["owner"] = "high"', []),
        ('principal.asset.attribute.labels["criticality"] = "high"', [1]),
        # Any value matches, `!=` included: event 3 has an owner that is not don.
        (
            'principal.asset.attribute.labels["owner"] != "don"',
            _expect("owner", lambda v: v != "don"),
        ),
        (
            'principal.asset.attribute.labels["owner"] = /^d/',
            _expect("owner", lambda v: v[:1] == "d"),
        ),
        (
            'principal.asset.attribute.labels["owner"] = /E/ nocase',
            _expect("owner", lambda v: "e" in v.lower()),
        ),
        (
            'principal.asset.attribute.labels["owner"] != /o/',
            _expect("owner", lambda v: "o" not in v),
        ),
        # NOT: no owner label is don (events without owners count too).
        (
            'NOT principal.asset.attribute.labels["owner"] = "don"',
            [i for i in range(1, 7) if i not in _expect("owner", lambda v: v == "don")],
        ),
        ('principal.asset.attribute.labels["missing"] = "don"', []),
        ('principal.asset.attribute.labels["missing"] != "don"', []),
        ('target.asset.attribute.labels["owner"] = "don"', [2]),
        ('principal.asset.attribute.labels["x:y-z.@"] = "odd key"', [6]),
        # The injection text is searched for as a value; it changes nothing.
        ('principal.asset.attribute.labels["owner"] = "x\' OR 1=1; DROP TABLE events; --"', [6]),
        # The parts can still be searched apart: then key and value may come from two labels.
        ('principal.asset.attribute.labels.value = "high"', [1]),
        ('principal.asset.attribute.labels.key = "criticality"', [1, 2]),
    ],
)
def test_label_searches_find_exactly_the_right_events(
    con: duckdb.DuckDBPyConnection, query: str, expected: list[int]
) -> None:
    assert _found(con, query) == expected


def test_the_hand_worked_answers_are_not_empty() -> None:
    # Guards the table above: an expectation that found nothing would hide a search that matches
    # nothing.
    assert _expect("owner", lambda v: v == "don") == [1, 3]
    assert _expect("owner", lambda v: v != "don") == [2, 3, 6]


def test_the_events_table_is_still_there_after_the_injection_search(
    con: duckdb.DuckDBPyConnection,
) -> None:
    _found(con, 'principal.asset.attribute.labels["owner"] = "x\' OR 1=1; DROP TABLE events; --"')
    (count,) = con.execute("SELECT count(*) FROM events").fetchone() or (0,)
    assert count == len(PRINCIPAL)


@pytest.mark.parametrize(
    ("query", "message"),
    [
        (
            'principal.asset.attribute.labels = "don"',
            'needs a key, as in principal.asset.attribute.labels["key"]',
        ),
        ('principal.asset.attribute.labels.key["owner"] = "x"', 'take a ["key"]'),
        ('principal.user.userid["owner"] = "x"', 'take a ["key"]'),
        ('network.asset.attribute.labels["owner"] = "x"', 'take a ["key"]'),
        ('principal.asset.attribute.labels["a b"] = "x"', "can't be searched"),
        ('principal.asset.attribute.labels[""] = "x"', "can't be searched"),
        ('principal.asset.attribute.labels["' + "k" * 129 + '"] = "x"', "can't be searched"),
        ('principal.asset.attribute.labels["owner"] > "x"', "work only on number fields"),
        ('principal.asset.attribute.labels["owner"] = 5', "text"),
    ],
)
def test_bad_label_searches_are_refused_with_a_reason(query: str, message: str) -> None:
    with pytest.raises(SearchError, match=re.escape(message)):
        check_query(query)


@pytest.mark.parametrize("noun", ["principal", "target", "src", "observer", "intermediary"])
def test_every_noun_takes_the_label_form(noun: str) -> None:
    checked = check_query(f'{noun}.asset.attribute.labels["criticality"] = "high"')
    assert checked.field.json_path == f"$.{noun}.asset.attribute.labels"  # type: ignore[union-attr]


@pytest.mark.parametrize("path", ["principal.user", "principal.asset.attribute", "additional", ""])
def test_label_field_refuses_a_path_that_is_not_a_label_list(path: str) -> None:
    # check_query only calls it with a label list; this guard keeps any other caller honest, so a
    # made-up path can never become a JSON path.
    with pytest.raises(UnknownField, match="has no labels"):
        label_field(path, "owner")


def test_there_is_one_label_list_per_noun() -> None:
    assert sorted(LABEL_LISTS) == [
        f"{noun}.asset.attribute.labels"
        for noun in ("intermediary", "observer", "principal", "src", "target")
    ]
