"""Tests for the UDM fields Phase 11 adds (Block 11.1): `docs/udm-subset.md`, "Network".

`network.dns.questions[].type` and `network.dns.answers[].type` are the DNS record type as a number
(A is 1, TXT is 16, AAAA is 28), as UDM stores it. Route 53's parser fills them (Block 11.3).
"""

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from hunter_killer.udm import UdmEvent, make_event_id


def _event(dns: dict[str, Any]) -> dict[str, Any]:
    return {
        "metadata": {
            "id": make_event_id("AWS_ROUTE_53", "a lookup", 1),
            "event_type": "NETWORK_DNS",
            "event_timestamp": datetime(2026, 12, 13, 2, 14, tzinfo=UTC),
            "log_type": "AWS_ROUTE_53",
        },
        "network": {"dns": dns},
    }


def _error_places(data: dict[str, Any]) -> list[tuple[str | int, ...]]:
    with pytest.raises(ValidationError) as caught:
        UdmEvent.model_validate(data)
    return [error["loc"] for error in caught.value.errors()]


def test_question_and_answer_types_load() -> None:
    event = UdmEvent.model_validate(
        _event(
            {
                "questions": [{"name": "example.com.", "type": 16}],
                "answers": [{"data": "v=spf1 -all", "type": 16}, {"data": "x", "type": 65535}],
                "response_code": 0,
            }
        )
    )
    assert event.network is not None and event.network.dns is not None
    assert [q.type for q in event.network.dns.questions] == [16]
    assert [a.type for a in event.network.dns.answers] == [16, 65535]


def test_type_is_optional() -> None:
    # Sysmon 22 and DNS-Client 1014 give no type: their events must still load.
    event = UdmEvent.model_validate(
        _event({"questions": [{"name": "a"}], "answers": [{"data": "b"}]})
    )
    assert event.network is not None and event.network.dns is not None
    assert event.network.dns.questions[0].type is None
    assert event.network.dns.answers[0].type is None


@pytest.mark.parametrize("bad", ["16", "TXT", 16.0, True, -1, 65536])
def test_question_type_is_a_whole_number_from_0_to_65535(bad: Any) -> None:
    places = _error_places(_event({"questions": [{"name": "a", "type": bad}]}))
    assert places == [("network", "dns", "questions", 0, "type")]


@pytest.mark.parametrize("bad", ["28", 28.0, False, -1, 65536])
def test_answer_type_is_a_whole_number_from_0_to_65535(bad: Any) -> None:
    places = _error_places(_event({"answers": [{"data": "a"}, {"data": "b", "type": bad}]}))
    assert places == [("network", "dns", "answers", 1, "type")]


@pytest.mark.parametrize("edge", [0, 65535])
def test_type_edges_are_kept(edge: int) -> None:
    event = UdmEvent.model_validate(_event({"questions": [{"name": "a", "type": edge}]}))
    assert event.network is not None and event.network.dns is not None
    assert event.network.dns.questions[0].type == edge


def test_class_is_not_a_field_here() -> None:
    # UDM has `class` too; ours keeps it in `additional` (log-sources.md, AWS_ROUTE_53).
    places = _error_places(_event({"questions": [{"name": "a", "class": 1}]}))
    assert places == [("network", "dns", "questions", 0, "class")]
