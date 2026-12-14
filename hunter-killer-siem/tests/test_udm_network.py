"""Tests for the network fields in `docs/udm-subset.md`, "Network", and for strict number fields."""

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from hunter_killer.udm import UdmEvent, make_event_id


def _event(**sections: Any) -> dict[str, Any]:
    return {
        "metadata": {
            "id": make_event_id("AWS_VPC_FLOW", "2 111122223333 eni-REDACTED test", 1),
            "event_type": "NETWORK_CONNECTION",
            "event_timestamp": datetime(2026, 12, 5, 14, 0, tzinfo=UTC),
            "log_type": "AWS_VPC_FLOW",
        },
        **sections,
    }


def _errors(data: dict[str, Any]) -> list[tuple[tuple[str | int, ...], str]]:
    """Validate `data`, which must fail, and return each problem as (place, kind)."""
    with pytest.raises(ValidationError) as caught:
        UdmEvent.model_validate(data)
    return [(error["loc"], error["type"]) for error in caught.value.errors()]


def test_new_network_fields_load() -> None:
    event = UdmEvent.model_validate(
        _event(
            network={
                "sent_bytes": 840,
                "sent_packets": 0,  # zero is a real count, so it must be allowed
                "http": {"user_agent": "aws-cli/2.15.0"},
                "dns": {"questions": [{"name": "example.com"}, {"name": "example.org"}]},
            }
        )
    )
    assert event.network is not None
    assert event.network.sent_packets == 0
    assert event.network.http is not None
    assert event.network.http.user_agent == "aws-cli/2.15.0"
    assert event.network.dns is not None
    assert [q.name for q in event.network.dns.questions] == ["example.com", "example.org"]


def test_new_network_fields_are_empty_by_default() -> None:
    event = UdmEvent.model_validate(_event(network={}))
    assert event.network is not None
    assert event.network.sent_packets is None
    assert event.network.http is None
    assert event.network.dns is None


@pytest.mark.parametrize(
    ("network", "error_at", "kind"),
    [
        # a count can never be negative
        ({"sent_packets": -1}, ("sent_packets",), "greater_than_equal"),
        # one DNS message can ask several questions, so this must be a list
        ({"dns": {"questions": {"name": "example.com"}}}, ("dns", "questions"), "list_type"),
        # misspelled: the UDM name is `user_agent`
        ({"http": {"useragent": "curl/8.0"}}, ("http", "useragent"), "extra_forbidden"),
    ],
)
def test_bad_network_is_rejected(
    network: dict[str, Any], error_at: tuple[str | int, ...], kind: str
) -> None:
    assert (("network", *error_at), kind) in _errors(_event(network=network))


# ---- Strict whole numbers ----
# Without `strict`, pydantic quietly turns "10", " 10 " and 10.0 into 10, and True into 1.
# True -> 1 would store a parser bug as a real count, so every number field takes real
# whole numbers only. Parsers convert text with int() themselves, where a bad value
# becomes a clear parse error.

NUMBER_FIELDS = [
    ("target", "port"),
    ("network", "sent_bytes"),
    ("network", "received_bytes"),
    ("network", "sent_packets"),
]


@pytest.mark.parametrize(("section", "field"), NUMBER_FIELDS)
@pytest.mark.parametrize("bad", ["10", " 10 ", 10.0, True])
def test_number_fields_take_whole_numbers_only(section: str, field: str, bad: Any) -> None:
    assert ((section, field), "int_type") in _errors(_event(**{section: {field: bad}}))


@pytest.mark.parametrize(("section", "field"), NUMBER_FIELDS)
def test_number_fields_accept_a_real_whole_number(section: str, field: str) -> None:
    event = UdmEvent.model_validate(_event(**{section: {field: 22}}))
    assert getattr(getattr(event, section), field) == 22
