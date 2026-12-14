"""Tests for the UDM models.

pytest finds every function whose name starts with `test_` and runs it.
If an `assert` is false, or an unexpected error happens, the test fails.
"""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from hunter_killer.udm.enums import (
    ApplicationProtocol,
    AuthType,
    Direction,
    IpProtocol,
    Mechanism,
    Severity,
)
from hunter_killer.udm.event_id import make_event_id
from hunter_killer.udm.models import Action, EventType, UdmEvent

# The raw syslog line this test event stands for. Its ID is built the real way.
RAW = (
    "Dec  5 14:00:01 lab-web01 sshd[1234]: "
    "Failed password for root from 203.0.113.7 port 52144 ssh2"
)


def _ssh_failed_login() -> dict:
    """The UDM event the NIX_SYSTEM parser must make from RAW, following docs/log-sources.md.

    Nothing here is made up: every value is either in the line or set by a doc rule.
    """
    return {
        "metadata": {
            "id": make_event_id("NIX_SYSTEM", RAW, 1),
            "event_type": "USER_LOGIN",
            "event_timestamp": datetime(2026, 12, 5, 14, 0, 1, tzinfo=UTC),
            "log_type": "NIX_SYSTEM",
            "vendor_name": "Linux",
            "product_name": "sshd",
            "product_event_type": "sshd_failed_password",
            "description": RAW,
        },
        "principal": {"ip": ["203.0.113.7"], "port": 52144},
        "target": {
            "hostname": "lab-web01",
            "application": "sshd",
            "process": {"pid": "1234"},
            "user": {"userid": "root"},
        },
        "security_result": [{"action": ["BLOCK"]}],
        "extensions": {
            "auth": {"type": "AUTHTYPE_UNSPECIFIED", "mechanism": ["USERNAME_PASSWORD"]}
        },
        "additional": {"auth_method": "password"},
    }


def test_valid_event_loads() -> None:
    event = UdmEvent.model_validate(_ssh_failed_login())
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert event.target.user is not None and event.target.user.userid == "root"
    assert event.security_result[0].action == [Action.BLOCK]
    assert event.metadata.id == make_event_id("NIX_SYSTEM", RAW, 1)  # the ID the parser gave


def test_event_matches_the_sshd_mapping_in_log_sources() -> None:
    """Field by field, what docs/log-sources.md says the NIX_SYSTEM parser makes from RAW.
    In Phase 3 the real parser's output for this line must equal this event."""
    event = UdmEvent.model_validate(_ssh_failed_login())
    m = event.metadata
    # Header "Dec  5 14:00:01": no year or zone in the line, so HK_SYSLOG_TZ (default UTC) applies.
    assert m.event_timestamp == datetime(2026, 12, 5, 14, 0, 1, tzinfo=UTC)
    assert (m.vendor_name, m.product_name) == ("Linux", "sshd")
    assert m.product_event_type == "sshd_failed_password"  # the label from the message table
    assert m.description == RAW  # the whole line
    # "from <ip> port <n>" goes to principal: the machine trying to log in.
    assert [str(ip) for ip in event.principal.ip] == ["203.0.113.7"]
    assert event.principal.port == 52144
    # For USER_LOGIN the header (host, program, pid) goes to target: the machine logged into.
    assert event.target.hostname == "lab-web01"
    assert event.target.application == "sshd"
    assert event.target.process is not None and event.target.process.pid == "1234"
    # The line names no server port, so target.port must stay empty (no made-up 22).
    assert event.target.port is None
    assert event.extensions is not None and event.extensions.auth is not None
    assert event.extensions.auth.type is AuthType.AUTHTYPE_UNSPECIFIED
    assert event.extensions.auth.mechanism == [Mechanism.USERNAME_PASSWORD]
    assert event.additional == {"auth_method": "password"}


def _errors(data: dict) -> list[tuple[tuple[str | int, ...], str]]:
    """Validate `data`, which must fail, and return each problem as (place, kind).

    Checking the place and kind, not just "an error happened", stops a test passing for the
    wrong reason (for example, because some other field is missing).
    """
    with pytest.raises(ValidationError) as caught:
        UdmEvent.model_validate(data)
    return [(error["loc"], error["type"]) for error in caught.value.errors()]


def test_unknown_event_type_is_rejected() -> None:
    data = _ssh_failed_login()
    data["metadata"]["event_type"] = "USER_LOGON"  # typo
    assert (("metadata", "event_type"), "enum") in _errors(data)


def test_misspelled_field_is_rejected() -> None:
    data = _ssh_failed_login()
    data["target"]["hostnme"] = "oops"
    assert (("target", "hostnme"), "extra_forbidden") in _errors(data)


def test_bad_ip_is_rejected() -> None:
    data = _ssh_failed_login()
    data["principal"]["ip"] = ["not-an-ip"]
    assert (("principal", "ip", 0), "ip_any_address") in _errors(data)


def test_fixed_list_values_load() -> None:
    """Exact UDM spellings are accepted and become the fixed-list members."""
    data = _ssh_failed_login()
    data["security_result"] = [{"action": ["BLOCK"], "severity": "HIGH"}]
    data["network"] = {"ip_protocol": "TCP", "application_protocol": "SSH", "direction": "INBOUND"}
    event = UdmEvent.model_validate(data)
    assert event.security_result[0].severity is Severity.HIGH
    assert event.network is not None
    assert event.network.ip_protocol is IpProtocol.TCP
    assert event.network.application_protocol is ApplicationProtocol.SSH
    assert event.network.direction is Direction.INBOUND


# `parametrize` runs the same test once per case, each reported on its own.
@pytest.mark.parametrize(
    ("section", "field", "bad", "error_at"),
    [
        # wrong case: the old rule file had this
        ("security_result", "severity", "High", ("security_result", 0, "severity")),
        # not a UDM value
        ("security_result", "severity", "SEVERE", ("security_result", 0, "severity")),
        # sounds right, but UDM says BLOCK
        ("security_result", "action", ["DENY"], ("security_result", 0, "action", 0)),
        # lowercase
        ("network", "ip_protocol", "tcp", ("network", "ip_protocol")),
        # a number as text: parsers must turn 6 into TCP first
        ("network", "ip_protocol", "6", ("network", "ip_protocol")),
        ("network", "application_protocol", "ssh", ("network", "application_protocol")),
        ("network", "direction", "IN", ("network", "direction")),
    ],
)
def test_value_outside_fixed_list_is_rejected(
    section: str, field: str, bad: str | list[str], error_at: tuple[str | int, ...]
) -> None:
    data = _ssh_failed_login()
    if section == "network":
        data["network"] = {field: bad}
    else:
        data["security_result"] = [{field: bad}]
    assert (error_at, "enum") in _errors(data)


def test_timestamp_without_timezone_is_rejected() -> None:
    data = _ssh_failed_login()
    data["metadata"]["event_timestamp"] = datetime(2026, 12, 5, 14, 0, 1)
    assert (("metadata", "event_timestamp"), "value_error") in _errors(data)
