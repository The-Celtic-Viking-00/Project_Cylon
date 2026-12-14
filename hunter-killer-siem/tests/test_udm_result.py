"""Tests for `security_result` in `docs/udm-subset.md`, "Result".

In UDM, `security_result.action` is a list ("repeated field"): one result can carry more than
one action. Our parsers write one, as a one-item list such as ["BLOCK"].
"""

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from hunter_killer.udm import Action, UdmEvent, make_event_id


def _event(security_result: Any) -> dict[str, Any]:
    return {
        "metadata": {
            "id": make_event_id("NIX_SYSTEM", "sshd test line", 1),
            "event_type": "USER_LOGIN",
            "event_timestamp": datetime(2026, 12, 5, 14, 0, tzinfo=UTC),
            "log_type": "NIX_SYSTEM",
        },
        "security_result": security_result,
    }


def test_action_is_a_list() -> None:
    event = UdmEvent.model_validate(_event([{"action": ["BLOCK"]}]))
    assert event.security_result[0].action == [Action.BLOCK]


def test_action_can_hold_more_than_one_value() -> None:
    """UDM allows several actions on one result, so the model must too."""
    event = UdmEvent.model_validate(_event([{"action": ["ALLOW", "CHALLENGE"]}]))
    assert event.security_result[0].action == [Action.ALLOW, Action.CHALLENGE]


def test_action_is_empty_by_default() -> None:
    event = UdmEvent.model_validate(_event([{"summary": "no action recorded"}]))
    assert event.security_result[0].action == []


@pytest.mark.parametrize(
    ("action", "error_at", "kind"),
    [
        # plain text, not a list: rejected rather than quietly wrapped, so every event has one shape
        ("BLOCK", ("security_result", 0, "action"), "list_type"),
        # sounds right, but the UDM value is BLOCK
        (["DENY"], ("security_result", 0, "action", 0), "enum"),
    ],
)
def test_bad_action_is_rejected(action: Any, error_at: tuple[str | int, ...], kind: str) -> None:
    with pytest.raises(ValidationError) as caught:
        UdmEvent.model_validate(_event([{"action": action}]))
    found = [(error["loc"], error["type"]) for error in caught.value.errors()]
    assert (error_at, kind) in found, found
