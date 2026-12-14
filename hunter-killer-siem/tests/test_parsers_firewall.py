"""Tests for Windows firewall events: Phase 12, Block 12.1.

Rules: docs/log-sources.md, "Windows Defender Firewall" and the Security rows 5152 to 5159. The
sample file (tests/samples/WINEVTLOG/firewall.xml) proves whole events; these tests check the edges.
"""

from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.firewall import FIREWALL_CHANNEL, TYPES
from hunter_killer.parsers.winevtlog import parse_winevtlog
from hunter_killer.udm import Action, EventType, LogType, ResourceType, UdmEvent, canonical_json

T = datetime(2026, 12, 13, 16, 0, tzinfo=UTC)
RULE = {
    "EventTime": "2026-12-13T15:10:01Z",
    "Hostname": "WS01",
    "SourceName": "Microsoft-Windows-Windows Firewall With Advanced Security",
    "Channel": FIREWALL_CHANNEL,
    "RecordNumber": "501",
    "EventID": "2004",
    "RuleId": "{8736B31E-8792-452E-8D2D-C45621F236AF}",
    "RuleName": "Open SSH Port 22",
    "Action": "3",
    "ModifyingUser": "S-1-5-21-1-2-3-1001",
    "ModifyingApplication": "C:\\Windows\\System32\\netsh.exe",
}
DROP = {
    "EventTime": "2026-12-13T15:20:00Z",
    "Hostname": "WS01",
    "SourceName": "Microsoft-Windows-Security-Auditing",
    "Channel": "Security",
    "RecordNumber": "90001",
    "EventID": "5152",
    "ProcessId": "4556",
    "Application": "\\device\\harddiskvolume2\\x.exe",
    "Direction": "%%14593",
    "SourceAddress": "10.0.2.20",
    "SourcePort": "50000",
    "DestAddress": "203.0.113.9",
    "DestPort": "443",
    "Protocol": "6",
}
LISTEN = {
    **{k: DROP[k] for k in ("EventTime", "Hostname", "SourceName", "Channel", "RecordNumber")},
    "EventID": "5158",
    "ProcessId": "4152",
    "Application": "\\device\\harddiskvolume2\\listener.exe",
    "SourceAddress": "0.0.0.0",  # noqa: S104 (a log value, not a bind)
    "SourcePort": "4444",
    "Protocol": "17",
}


def _parse(base: dict[str, Any], **changes: Any) -> UdmEvent:  # noqa: ANN401
    """`base` with some fields changed; None removes one."""
    fields = {k: v for k, v in {**base, **changes}.items() if v is not None}
    raw = RawLog(
        text=canonical_json(fields),
        log_type=LogType.WINEVTLOG,
        source_file="firewall.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    [event] = parse_winevtlog(raw)
    return event


@pytest.mark.parametrize(("event_id", "event_type"), sorted(TYPES.items()))
def test_every_firewall_id_has_its_type(event_id: int, event_type: EventType) -> None:
    assert _parse(RULE, EventID=str(event_id)).metadata.event_type is event_type


def test_rule_added_names_the_rule_and_who_added_it() -> None:
    event = _parse(RULE)
    assert event.target.resource.name == "Open SSH Port 22"
    assert event.target.resource.resource_type is ResourceType.FIREWALL_RULE
    assert event.principal.user.windows_sid == "S-1-5-21-1-2-3-1001"
    assert event.principal.process.file.full_path == "C:\\Windows\\System32\\netsh.exe"
    # The rule's own settings describe the rule: they stay in additional, never an outcome.
    assert event.additional["RuleId"] == RULE["RuleId"]
    assert event.additional["Action"] == "3"
    assert event.security_result == []


def test_an_unknown_firewall_id_is_generic() -> None:
    event = _parse(RULE, EventID="2011")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.target.resource.name == "Open SSH Port 22"  # the fields are still read


def test_a_modifying_user_that_is_not_a_sid_stays_in_additional() -> None:
    event = _parse(RULE, ModifyingUser="LAB\\alice")
    assert event.principal.user is None
    assert event.additional["ModifyingUser"] == "LAB\\alice"


def test_no_rule_name_means_no_target_resource() -> None:
    event = _parse(RULE, RuleName=None, EventID="2002")
    assert event.target.resource is None
    assert event.additional["RuleId"] == RULE["RuleId"]


@pytest.mark.parametrize(("event_id", "action"), [("5152", Action.BLOCK), ("5153", Action.BLOCK)])
def test_dropped_packets_are_blocked_connections(event_id: str, action: Action) -> None:
    event = _parse(DROP, EventID=event_id)
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION
    assert [str(ip) for ip in event.principal.ip] == ["10.0.2.20"]
    assert event.principal.port == 50000  # noqa: PLR2004
    assert [str(ip) for ip in event.target.ip] == ["203.0.113.9"]
    assert event.target.port == 443  # noqa: PLR2004
    assert event.principal.process.pid == "4556"
    assert event.network.direction == "OUTBOUND"
    assert event.security_result[0].action == [action]
    assert "ProcessId" not in event.additional


@pytest.mark.parametrize(
    ("event_id", "action"),
    [
        ("5154", Action.ALLOW),
        ("5155", Action.BLOCK),
        ("5158", Action.ALLOW),
        ("5159", Action.BLOCK),
    ],
)
def test_listen_and_bind_have_only_the_local_end(event_id: str, action: Action) -> None:
    event = _parse(LISTEN, EventID=event_id)
    assert event.metadata.event_type is EventType.NETWORK_UNCATEGORIZED
    assert [str(ip) for ip in event.principal.ip] == ["0.0.0.0"]  # noqa: S104 (a log value)
    assert event.principal.port == 4444  # noqa: PLR2004
    assert event.network.ip_protocol == "UDP"
    assert event.target.ip == []
    assert event.security_result[0].action == [action]


def test_an_unknown_protocol_number_stays_in_additional() -> None:
    event = _parse(LISTEN, Protocol="47")
    assert event.network is None  # nothing else filled it
    assert event.additional["Protocol"] == "47"


def test_a_bad_process_id_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="ProcessId is not a process ID"):
        _parse(DROP, ProcessId="0x1a4")


def test_5156_still_reads_its_own_process_id_spelling() -> None:
    event = _parse(DROP, EventID="5156", ProcessId=None, **{"EventData.ProcessID": "77"})
    assert event.principal.process.pid == "77"
    assert event.security_result[0].action == [Action.ALLOW]
