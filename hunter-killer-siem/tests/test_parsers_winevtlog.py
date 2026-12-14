"""Tests for the Windows event parser, every record and logins: Phase 7, Block 7.5b.

Rules: docs/log-sources.md, "WINEVTLOG"; docs/build-plan.md, Block 7.5b. Each test builds one
NXLog record as the splitter hands it over (`canonical_json` of the fields) and checks the UDM.
"""

import json
from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import PARSERS, ParseError
from hunter_killer.parsers.winevtlog import parse_winevtlog
from hunter_killer.udm import Action, EventType, LogType, Mechanism, UdmEvent, canonical_json

T = datetime(2026, 12, 10, 5, 0, tzinfo=UTC)
LOGON = {
    "EventTime": "2026-12-10T04:00:00Z",
    "Hostname": "WS1.lab.example",
    "EventID": 4624,
    "SourceName": "Microsoft-Windows-Security-Auditing",
    "Channel": "Security",
    "RecordNumber": 1201,
    "Message": "An account was successfully logged on.",
    "SubjectUserName": "WS1$",
    "SubjectDomainName": "LAB",
    "TargetUserName": "alice",
    "TargetDomainName": "LAB",
    "LogonType": "10",
    "WorkstationName": "ATTACKER-PC",
    "IpAddress": "203.0.113.50",
    "IpPort": "50412",
    "AuthenticationPackageName": "Negotiate",
}


def _raw(fields: dict[str, Any], log_type: LogType = LogType.WINEVTLOG) -> RawLog:
    return RawLog(
        text=canonical_json(fields),
        log_type=log_type,
        source_file="abc_events.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _parse(base: dict[str, Any] = LOGON, tz: Any = UTC, **changes: Any) -> UdmEvent:  # noqa: ANN401
    """`base` with some fields changed; None removes the field."""
    fields = {k: v for k, v in {**base, **changes}.items() if v is not None}
    [event] = parse_winevtlog(_raw(fields), tz=tz)
    return event


def _error(base: dict[str, Any] = LOGON, **changes: Any) -> str:  # noqa: ANN401
    fields = {k: v for k, v in {**base, **changes}.items() if v is not None}
    with pytest.raises(ParseError) as caught:
        parse_winevtlog(_raw(fields))
    return str(caught.value)


# --- the record as a whole ------------------------------------------------------------------------


def test_it_is_registered_for_winevtlog() -> None:
    assert PARSERS[LogType.WINEVTLOG] is parse_winevtlog


def test_another_log_type_is_a_bug_not_a_parse_error() -> None:
    with pytest.raises(ValueError, match="got a AWS_VPC_FLOW record"):
        parse_winevtlog(_raw(LOGON, LogType.AWS_VPC_FLOW))


@pytest.mark.parametrize("text", ["[1]", '"x"', "not json", "[" * 5000])
def test_a_record_that_is_not_an_object_is_a_parse_error(text: str) -> None:
    raw = RawLog(
        text=text,
        log_type=LogType.WINEVTLOG,
        source_file="f",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    with pytest.raises(ParseError, match=r"record is not a Windows event \(a JSON object\)"):
        parse_winevtlog(raw)


def test_the_fixed_metadata() -> None:
    m = _parse().metadata
    assert (m.vendor_name, m.product_name, m.product_event_type) == (
        "Microsoft",
        "Microsoft-Windows-Security-Auditing",
        "4624",
    )
    assert m.product_log_id == "1201"
    assert m.description == "An account was successfully logged on."
    assert m.log_type is LogType.WINEVTLOG


def test_provider_name_is_used_when_there_is_no_source_name() -> None:
    m = _parse(SourceName=None, ProviderName="Service Control Manager").metadata
    assert m.product_name == "Service Control Manager"


def test_missing_optional_metadata_is_left_out() -> None:
    m = _parse(SourceName=None, RecordNumber=None, Message="-").metadata
    assert (m.product_name, m.product_log_id, m.description) == (None, None, None)


# --- EventID --------------------------------------------------------------------------------------


@pytest.mark.parametrize("value", [4624, "4624"])
def test_event_id_as_a_number_or_digits(value: object) -> None:
    assert _parse(EventID=value).metadata.product_event_type == "4624"


def test_event_id_missing() -> None:
    assert _error(EventID=None) == "EventID is missing"


@pytest.mark.parametrize("value", [-1, 65536, "4624x", " 4624", "+5", True, 1.5, [4624], "٤٦٢٤"])
def test_event_id_of_the_wrong_kind(value: object) -> None:
    assert _error(EventID=value) == "EventID is not a whole number from 0 to 65535"


# --- EventTime ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-12-10T04:00:00Z", datetime(2026, 12, 10, 4, 0, tzinfo=UTC)),
        ("2026-12-10T05:00:00+01:00", datetime(2026, 12, 10, 4, 0, tzinfo=UTC)),
        ("2026-12-10T04:00:00.1234567Z", datetime(2026, 12, 10, 4, 0, 0, 123456, tzinfo=UTC)),
        ("2026-12-10T04:00:00.5-00:30", datetime(2026, 12, 10, 4, 30, 0, 500000, tzinfo=UTC)),
    ],
)
def test_an_iso_time_with_a_zone(text: str, expected: datetime) -> None:
    assert _parse(EventTime=text).metadata.event_timestamp == expected


def test_nxlogs_zone_less_time_is_read_in_the_configured_zone() -> None:
    event = _parse(EventTime="2026-12-09 23:00:00", tz=ZoneInfo("America/New_York"))
    assert event.metadata.event_timestamp == datetime(2026, 12, 10, 4, 0, tzinfo=UTC)


def test_event_time_missing() -> None:
    assert _error(EventTime=None) == "EventTime is missing"
    assert _error(EventTime="-") == "EventTime is missing"


@pytest.mark.parametrize(
    "text",
    [
        "2026-12-10",
        "2026-12-10T04:00:00",  # ISO without a zone: not NXLog's form either
        "2026-13-01 00:00:00",
        "2026-12-10 25:00:00",
        "2026-12-10T04:00:00+5",
        "2026-12-10T04:00:00+05:00:30",  # an offset with seconds: Python would take it
        "2026-12-10T04:00:00Z ",
        "1796878800",
        "2026-12-10 04:00:00 ",
        "٢٠٢٦-12-10 04:00:00",
    ],
)
def test_event_time_of_the_wrong_form(text: str) -> None:
    reason = "EventTime is not ISO 8601 with a zone or NXLog's YYYY-MM-DD HH:MM:SS"
    assert _error(EventTime=text) == reason


def test_an_event_time_number_is_the_wrong_form() -> None:
    assert _error(EventTime=1796878800).startswith("EventTime is not ISO 8601")


def test_an_event_time_past_the_calendar_is_a_parse_error() -> None:
    assert _error(EventTime="0001-01-01T00:00:00+05:00").startswith("event does not fit UDM")


# --- additional -----------------------------------------------------------------------------------


def test_unused_fields_go_to_additional_as_text() -> None:
    event = _parse(Keywords=-9214364837600034816, Retry=True, Ratio=1.5, List=[1, "a"], Null=None)
    a = event.additional
    assert a["Keywords"] == "-9214364837600034816"
    assert a["Retry"] == "true"
    assert a["Ratio"] == "1.5"
    assert a["List"] == '[1,"a"]'
    assert "Null" not in a


def test_a_nested_value_in_additional_has_its_keys_sorted() -> None:
    # The splitter's text is already canonical, but a parser trusts nothing: build the text by hand.
    text = '{"EventID":1,"EventTime":"2026-12-10T04:00:00Z","Data":{"b":1,"a":[2,{"d":3,"c":4}]}}'
    raw = _raw({}).model_copy(update={"text": text})
    [event] = parse_winevtlog(raw)
    assert event.additional["Data"] == '{"a":[2,{"c":4,"d":3}],"b":1}'


def test_no_value_fields_are_left_out_of_additional() -> None:
    a = _parse(Empty="", Dash="-", Null=None).additional
    assert {"Empty", "Dash", "Null"}.isdisjoint(a)


def test_common_fields_never_go_to_additional() -> None:
    a = _parse().additional
    assert {"EventID", "EventTime", "Hostname", "SourceName", "RecordNumber", "Message"}.isdisjoint(
        a
    )
    assert a["Channel"] == "Security"


# --- 4624: a successful logon ---------------------------------------------------------------------


def test_a_logon_has_the_sshd_shape() -> None:
    event = _parse()
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert event.target.hostname == "WS1.lab.example"  # the machine logged into
    assert event.target.user is not None and event.target.user.userid == "alice"
    assert [str(ip) for ip in event.principal.ip] == ["203.0.113.50"]
    assert event.principal.port == 50412
    assert event.principal.hostname == "ATTACKER-PC"
    assert event.principal.user is None  # the subject is the machine account: additional
    assert event.additional["SubjectUserName"] == "WS1$"
    # Block 10.5: the target user's domain goes with the user.
    assert event.target.administrative_domain == "LAB"
    assert "TargetDomainName" not in event.additional
    assert [r.action for r in event.security_result] == [[Action.ALLOW]]
    assert event.extensions is not None and event.extensions.auth is not None
    assert event.extensions.auth.type == "AUTHTYPE_UNSPECIFIED"
    assert event.extensions.auth.mechanism == [Mechanism.REMOTE_INTERACTIVE]
    assert event.additional["LogonType"] == "10"  # also kept as the number
    for used in ("TargetUserName", "IpAddress", "IpPort", "WorkstationName"):
        assert used not in event.additional


@pytest.mark.parametrize(
    ("logon_type", "mechanism"),
    [
        (2, Mechanism.INTERACTIVE),
        (3, Mechanism.NETWORK),
        (4, Mechanism.BATCH),
        (5, Mechanism.SERVICE),
        (7, Mechanism.UNLOCK),
        (8, Mechanism.NETWORK_CLEAR_TEXT),
        (9, Mechanism.NEW_CREDENTIALS),
        (10, Mechanism.REMOTE_INTERACTIVE),
        (11, Mechanism.CACHED_INTERACTIVE),
        (12, Mechanism.CACHED_REMOTE_INTERACTIVE),
        (13, Mechanism.CACHED_UNLOCK),
        (0, Mechanism.MECHANISM_OTHER),
        (6, Mechanism.MECHANISM_OTHER),
        (99, Mechanism.MECHANISM_OTHER),
        ("3", Mechanism.NETWORK),
        (None, Mechanism.MECHANISM_UNSPECIFIED),
        ("-", Mechanism.MECHANISM_UNSPECIFIED),
    ],
)
def test_logon_type_gives_the_mechanism(logon_type: object, mechanism: Mechanism) -> None:
    event = _parse(LogonType=logon_type)
    assert event.extensions is not None and event.extensions.auth is not None
    assert event.extensions.auth.mechanism == [mechanism]


@pytest.mark.parametrize("value", ["abc", "-3", True, 2.5, 2**31])
def test_logon_type_of_the_wrong_kind(value: object) -> None:
    assert _error(LogonType=value) == "LogonType is not a whole number from 0 to 2147483647"


# --- 4625, 4634, 4647, 4648 -----------------------------------------------------------------------


def test_a_failed_logon_is_blocked() -> None:
    event = _parse(EventID=4625, Status="0xc000006d", SubStatus="0xc000006a")
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert [r.action for r in event.security_result] == [[Action.BLOCK]]
    assert event.additional["SubStatus"] == "0xc000006a"


@pytest.mark.parametrize("event_id", [4634, 4647])
def test_a_logoff_has_no_action(event_id: int) -> None:
    event = _parse(EventID=event_id, IpAddress=None, IpPort=None, WorkstationName=None)
    assert event.metadata.event_type is EventType.USER_LOGOUT
    assert event.security_result == []
    assert event.target.user is not None and event.target.user.userid == "alice"
    assert event.principal.ip == []


def test_explicit_credentials_name_who_used_them_and_where() -> None:
    event = _parse(EventID=4648, TargetServerName="FILESRV.lab.example", SubjectUserName="bob")
    assert event.principal.user is not None and event.principal.user.userid == "bob"
    assert event.target.hostname == "FILESRV.lab.example"
    assert event.target.user is not None and event.target.user.userid == "alice"
    assert "SubjectUserName" not in event.additional
    assert [r.action for r in event.security_result] == [[Action.ALLOW]]


def test_explicit_credentials_without_a_server_use_the_hostname() -> None:
    assert _parse(EventID=4648, TargetServerName="-").target.hostname == "WS1.lab.example"


# --- addresses and ports --------------------------------------------------------------------------


@pytest.mark.parametrize("address", ["-", "", None])
def test_no_address(address: object) -> None:
    assert _parse(IpAddress=address).principal.ip == []


def test_an_ipv6_and_a_mapped_address() -> None:
    assert [str(ip) for ip in _parse(IpAddress="::1").principal.ip] == ["::1"]
    assert _parse(IpAddress="::ffff:203.0.113.50").principal.ip != []


def test_a_scoped_ipv6_address_keeps_its_zone_in_additional() -> None:
    event = _parse(IpAddress="fe80::1%12")
    assert [str(ip) for ip in event.principal.ip] == ["fe80::1"]
    assert event.additional["principal_ip_zone"] == "12"


@pytest.mark.parametrize("address", ["203.0.113", "WS1", "<script>", "1.2.3.4.5"])
def test_a_bad_address_is_a_parse_error_that_does_not_quote_it(address: str) -> None:
    reason = _error(IpAddress=address)
    assert reason.startswith("event does not fit UDM: principal.ip.0")
    assert address not in reason


def test_port_zero_is_no_port() -> None:
    assert _parse(IpPort="0").principal.port is None
    assert "IpPort" not in _parse(IpPort="0").additional


@pytest.mark.parametrize("port", ["65536", "abc", "-1", True])
def test_a_bad_port_is_a_parse_error(port: object) -> None:
    assert _error(IpPort=port) == "IpPort is not a whole number from 0 to 65535"


@pytest.mark.parametrize("name", ["TargetUserName", "WorkstationName", "IpAddress", "Hostname"])
@pytest.mark.parametrize("value", [["alice"], {"a": 1}, True, 1.5])
def test_a_text_field_holding_another_kind_of_value_is_a_parse_error(
    name: str, value: object
) -> None:
    assert _error(**{name: value}) == f"{name} is not text"


@pytest.mark.parametrize(
    ("written", "stored"),
    [
        ("::ffff:203.0.113.50", "203.0.113.50"),  # IPv4-mapped: the IPv4 machine (P7W-fix)
        ("::FFFF:203.0.113.50", "203.0.113.50"),
        ("::ffff:cb00:7132", "203.0.113.50"),  # the same address in hex groups
        ("0:0:0:0:0:ffff:203.0.113.50", "203.0.113.50"),
        ("2001:db8::ffff:203.0.113.50", "2001:db8::ffff:cb00:7132"),  # not mapped: kept IPv6
        ("::203.0.113.50", "::cb00:7132"),  # IPv4-compatible (old form): kept IPv6
        ("2001:db8::7", "2001:db8::7"),
    ],
)
def test_an_ipv4_mapped_address_is_stored_as_ipv4(written: str, stored: str) -> None:
    event = _parse(IpAddress=written)
    assert [str(ip) for ip in event.principal.ip] == [stored]
    assert "IpAddress" not in event.additional


def test_a_scoped_ipv4_mapped_address_keeps_its_zone() -> None:
    event = _parse(IpAddress="::ffff:203.0.113.50%eth0")
    assert [str(ip) for ip in event.principal.ip] == ["203.0.113.50"]
    assert event.additional["principal_ip_zone"] == "eth0"


def test_the_brute_force_hunt_address_is_the_same_both_ways() -> None:
    plain = _parse(IpAddress="203.0.113.50")
    mapped = _parse(IpAddress="::ffff:203.0.113.50")
    assert plain.principal.ip == mapped.principal.ip


# --- everything else is a generic event -----------------------------------------------------------


def test_a_logon_id_from_another_channel_is_generic() -> None:
    event = _parse(Channel="Application")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.principal.hostname == "WS1.lab.example"
    assert event.additional["TargetUserName"] == "alice"  # nothing mapped, nothing lost
    assert event.additional["IpAddress"] == "203.0.113.50"


def test_an_unmapped_security_event_is_generic() -> None:
    # 4904 (an event source registered) has no mapping; 4672 was the example until Block 10.5.
    event = _parse(EventID=4904, AuditSourceName="App")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.metadata.product_event_type == "4904"
    assert event.additional["AuditSourceName"] == "App"
    assert event.extensions is None and event.security_result == []


def test_an_event_without_a_hostname() -> None:
    event = _parse(EventID=1, Channel="System", Hostname=None)
    assert event.principal.hostname is None


# --- property: any object is an event or a ParseError ---------------------------------------------

_VALUES = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(-(2**64), 2**64),
    st.floats(allow_nan=False, allow_infinity=False),
    st.text(max_size=30),
    st.sampled_from(["-", "", "4624", "10", "203.0.113.5", "fe80::1%x", "2026-12-10 04:00:00"]),
    st.lists(st.integers(), max_size=3),
)
_NAMES = st.sampled_from(sorted(LOGON) + ["TargetServerName", "Other", "IpPort", "LogonType"])


@settings(max_examples=1000, deadline=None)
@given(st.dictionaries(_NAMES, _VALUES, max_size=12), st.sampled_from([4624, 4625, 4634, 4648, 7]))
def test_any_record_is_an_event_or_a_parse_error(fields: dict[str, Any], event_id: int) -> None:
    record = {**fields, "EventID": event_id}
    try:
        [event] = parse_winevtlog(_raw(record))
    except ParseError:
        return
    json.loads(event.model_dump_json())
