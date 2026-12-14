"""Tests for Remote Desktop, the DNS client and the generic events' SID: Phase 10, Block 10.8.

Rules: docs/log-sources.md, "Remote Desktop, DNS client, and every other Windows event". The sample
file (tests/samples/WINEVTLOG/rdp_dns.xml) proves whole events; these tests check the edges.
"""

from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.winevtlog import _header_sid, parse_winevtlog
from hunter_killer.udm import Action, EventType, LogType, Mechanism, UdmEvent, canonical_json

T = datetime(2026, 12, 13, 5, 0, tzinfo=UTC)
LSM = {
    "EventTime": "2026-12-13T04:00:00Z",
    "Hostname": "WS01",
    "SourceName": "Microsoft-Windows-TerminalServices-LocalSessionManager",
    "Channel": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "RecordNumber": "3401",
    "UserID": "S-1-5-18",
    "EventID": "21",
    "User": "LAB\\jdoe",
    "SessionID": "2",
    "Address": "10.0.2.50",
}
RCM = {
    **{k: LSM[k] for k in ("EventTime", "Hostname", "RecordNumber", "UserID")},
    "SourceName": "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
    "Channel": "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
    "EventID": "1149",
    "Param1": "jdoe",
    "Param2": "LAB",
    "Param3": "10.0.2.50",
}
DNS = {
    **{k: LSM[k] for k in ("EventTime", "Hostname", "RecordNumber")},
    "UserID": "S-1-5-20",
    "SourceName": "Microsoft-Windows-DNS-Client",
    "Channel": "System",
    "EventID": "1014",
    "QueryName": "_ldap._tcp.dc._msdcs.lab.local.",
    "Address": "17000000",
}


def _raw(fields: dict[str, Any]) -> RawLog:
    return RawLog(
        text=canonical_json(fields),
        log_type=LogType.WINEVTLOG,
        source_file="rdp.xml",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _parse(base: dict[str, Any], **changes: Any) -> UdmEvent:  # noqa: ANN401
    """`base` with some fields changed; None removes the field."""
    fields = {k: v for k, v in {**base, **changes}.items() if v is not None}
    [event] = parse_winevtlog(_raw(fields))
    return event


def _ips(event: UdmEvent) -> list[str]:
    return [str(ip) for ip in event.principal.ip]


def _actions(event: UdmEvent) -> list[Action]:
    return [action for result in event.security_result for action in result.action]


# --- Remote Desktop sessions ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("event_id", "expected", "allowed"),
    [
        ("21", EventType.USER_LOGIN, True),
        ("25", EventType.USER_LOGIN, True),
        ("23", EventType.USER_LOGOUT, False),
        ("24", EventType.USER_LOGOUT, False),
        ("22", EventType.USER_UNCATEGORIZED, False),
        ("32", EventType.USER_UNCATEGORIZED, False),
        ("39", EventType.USER_UNCATEGORIZED, False),
        ("40", EventType.USER_UNCATEGORIZED, False),
        ("41", EventType.USER_UNCATEGORIZED, False),
    ],
)
def test_the_session_event_id_picks_the_type(
    event_id: str, expected: EventType, *, allowed: bool
) -> None:
    event = _parse(LSM, EventID=event_id)
    assert event.metadata.event_type is expected
    assert event.target.hostname == "WS01"  # the machine logged into
    assert event.principal.hostname is None
    assert _actions(event) == ([Action.ALLOW] if allowed else [])
    assert (event.extensions is not None) is allowed


def test_a_session_logon_has_the_login_shape() -> None:
    event = _parse(LSM)
    assert event.target.user is not None and event.target.user.userid == "jdoe"
    assert event.target.administrative_domain == "LAB"
    assert _ips(event) == ["10.0.2.50"]
    assert event.extensions is not None and event.extensions.auth is not None
    assert event.extensions.auth.mechanism == [Mechanism.REMOTE_INTERACTIVE]
    assert event.additional["SessionID"] == "2"
    assert event.additional["UserID"] == "S-1-5-18"  # not the user who logged on
    assert event.target.user.windows_sid is None
    for moved in ("User", "Address"):
        assert moved not in event.additional


def test_the_session_user_is_split_at_the_last_backslash() -> None:
    event = _parse(LSM, User="A\\B\\c")
    assert event.target.user is not None and event.target.user.userid == "c"
    assert event.target.administrative_domain == "A\\B"


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("::ffff:10.0.2.50", ["10.0.2.50"]),
        ("fe80::1", ["fe80::1"]),
    ],
)
def test_an_ip_address_is_the_source(address: str, expected: list[str]) -> None:
    assert _ips(_parse(LSM, Address=address)) == expected


def test_a_scoped_address_keeps_its_zone() -> None:
    event = _parse(LSM, Address="fe80::1%eth0")
    assert _ips(event) == ["fe80::1"]
    assert event.additional["principal_ip_zone"] == "eth0"


@pytest.mark.parametrize("address", ["LOCAL", "10.0.2.500", "%eth0", " 10.0.2.50", "KALI"])
def test_text_that_is_not_an_address_is_kept(address: str) -> None:
    event = _parse(LSM, Address=address)
    assert event.principal.ip == []
    assert event.additional["Address"] == address


def test_another_session_id_is_generic() -> None:
    event = _parse(LSM, EventID="42")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.target.user is None
    assert event.principal.hostname == "WS01"
    assert event.additional["User"] == "LAB\\jdoe"
    assert event.principal.user is not None
    assert event.principal.user.windows_sid == "S-1-5-18"


def test_session_fields_are_not_read_from_another_channel() -> None:
    event = _parse(LSM, Channel="Application")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.target.user is None
    assert event.principal.ip == []


# --- Remote Desktop authentication ----------------------------------------------------------------


def test_1149_is_an_allowed_login() -> None:
    event = _parse(RCM)
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert _actions(event) == [Action.ALLOW]
    assert event.target.user is not None and event.target.user.userid == "jdoe"
    assert event.target.administrative_domain == "LAB"
    assert event.target.hostname == "WS01"
    assert _ips(event) == ["10.0.2.50"]
    assert event.extensions is not None and event.extensions.auth is not None
    assert event.extensions.auth.mechanism == [Mechanism.REMOTE_INTERACTIVE]
    for moved in ("Param1", "Param2", "Param3"):
        assert moved not in event.additional


def test_1149_without_a_user_keeps_its_domain() -> None:
    event = _parse(RCM, Param1=None)
    assert event.target.user is None
    assert event.target.administrative_domain is None
    assert event.additional["Param2"] == "LAB"


def test_a_1149_address_that_is_not_an_ip_is_kept() -> None:
    event = _parse(RCM, Param3="KALI")
    assert event.principal.ip == []
    assert event.additional["Param3"] == "KALI"


def test_another_rcm_id_is_generic() -> None:
    event = _parse(RCM, EventID="261")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.target.user is None
    assert event.additional["Param1"] == "jdoe"


# --- DNS client -----------------------------------------------------------------------------------


def test_1014_is_a_dns_question() -> None:
    event = _parse(DNS)
    assert event.metadata.event_type is EventType.NETWORK_DNS
    assert event.network is not None and event.network.dns is not None
    assert [q.name for q in event.network.dns.questions] == ["_ldap._tcp.dc._msdcs.lab.local."]
    assert event.network.dns.answers == []
    assert event.principal.hostname == "WS01"
    assert event.additional["Address"] == "17000000"  # the server, as hex: kept, never an IP
    assert event.principal.ip == []
    assert "QueryName" not in event.additional
    assert event.principal.user is None  # mapped, so not given the header SID
    assert event.additional["UserID"] == "S-1-5-20"


def test_1014_without_a_name_has_no_question() -> None:
    event = _parse(DNS, QueryName=None)
    assert event.metadata.event_type is EventType.NETWORK_DNS
    assert event.network is None


@pytest.mark.parametrize(
    ("provider", "channel", "event_id"),
    [
        ("Microsoft-Windows-DNS-Client", "System", "1015"),
        ("Microsoft-Windows-DNS-Client", "Application", "1014"),
        ("Microsoft-Windows-DNS-Server-Service", "System", "1014"),
    ],
)
def test_only_the_dns_client_1014_in_system(provider: str, channel: str, event_id: str) -> None:
    event = _parse(DNS, SourceName=provider, Channel=channel, EventID=event_id)
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.network is None
    assert event.additional["QueryName"] == "_ldap._tcp.dc._msdcs.lab.local."


# --- every other event: the header SID ------------------------------------------------------------


def test_a_generic_event_gets_its_header_sid() -> None:
    event = _parse(DNS, EventID="1015")
    assert event.principal.user is not None
    assert event.principal.user.windows_sid == "S-1-5-20"
    assert event.principal.user.userid is None
    assert event.additional["UserID"] == "S-1-5-20"  # kept too


def test_a_generic_event_without_a_sid_has_no_user() -> None:
    event = _parse(DNS, EventID="1015", UserID=None)
    assert event.principal.user is None


def test_the_eventsystem_4625_is_not_a_logon() -> None:
    event = _parse(
        DNS,
        SourceName="Microsoft-Windows-EventSystem",
        Channel="Application",
        EventID="4625",
        UserID=None,
    )
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.security_result == []


@pytest.mark.parametrize(
    ("channel", "provider"),
    [
        ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon"),
        ("Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Windows Defender"),
        ("Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-TaskScheduler"),
        ("Security", "Microsoft-Windows-Security-Auditing"),
    ],
)
def test_sub_parsers_generic_events_get_it_too(channel: str, provider: str) -> None:
    event = _parse(DNS, Channel=channel, SourceName=provider, EventID="65000")
    if event.metadata.event_type is EventType.GENERIC_EVENT:
        assert event.principal.user is not None
        assert event.principal.user.windows_sid == "S-1-5-20"
    else:  # Task Scheduler: every ID is a task event, never generic
        assert event.metadata.event_type is EventType.SCHEDULED_TASK_UNCATEGORIZED
        assert event.principal.user is None


def test_the_header_sid_never_replaces_one_already_found() -> None:
    fields: dict[str, Any] = {"principal": {"user": {"windows_sid": "S-1-5-21-9"}}}
    _header_sid({"UserID": "S-1-5-18"}, fields)
    assert fields["principal"]["user"]["windows_sid"] == "S-1-5-21-9"
    empty: dict[str, Any] = {}
    _header_sid({"UserID": "S-1-5-18"}, empty)
    assert empty == {"principal": {"user": {"windows_sid": "S-1-5-18"}}}


def test_a_boot_event_does_not_read_a_query_name() -> None:
    event = _parse(DNS, SourceName="EventLog", EventID="6005")
    assert event.metadata.event_type is EventType.STATUS_STARTUP
    assert event.network is None
    assert event.additional["QueryName"] == "_ldap._tcp.dc._msdcs.lab.local."


def test_a_generic_event_keeps_a_sid_it_already_has() -> None:
    # PowerShell sets the SID itself; the rule never replaces a value.
    event = _parse(
        DNS,
        Channel="Microsoft-Windows-PowerShell/Operational",
        SourceName="Microsoft-Windows-PowerShell",
        EventID="53504",
        UserID="S-1-5-21-1-2-3-1001",
    )
    assert event.principal.user is not None
    assert event.principal.user.windows_sid == "S-1-5-21-1-2-3-1001"
