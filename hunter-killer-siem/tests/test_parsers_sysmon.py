"""Tests for the Sysmon sub-parser, Windows side: Phase 10, Block 10.2.

Rules: docs/log-sources.md, "Sysmon, Windows and Linux". The sample file
(tests/samples/WINEVTLOG/sysmon.xml) proves the common shapes on real lines; these tests check the
edges one rule at a time. Each test builds one flat record, as the event XML splitter hands it over.
"""

from datetime import UTC, datetime
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.winevtlog import parse_winevtlog
from hunter_killer.udm import (
    Action,
    ApplicationProtocol,
    Direction,
    EventType,
    IpProtocol,
    LogType,
    UdmEvent,
    canonical_json,
)

T = datetime(2026, 12, 13, 5, 0, tzinfo=UTC)
COMMON = {
    "EventTime": "2026-12-13T03:00:00.0000000Z",
    "Hostname": "WS01",
    "SourceName": "Microsoft-Windows-Sysmon",
    "Channel": "Microsoft-Windows-Sysmon/Operational",
    "RecordNumber": "500",
    "UserID": "S-1-5-18",
    "RuleName": "-",
    "UtcTime": "2026-12-13 03:00:00.000",
}
ACTOR = {
    "Image": "C:\\Windows\\System32\\cmd.exe",
    "ProcessId": "6300",
    "ProcessGuid": "{181e0e61-0005-6b1e-1501-00000000a602}",
    "User": "LAB\\alice",
}
NETWORK = {
    **COMMON,
    **ACTOR,
    "EventID": "3",
    "Protocol": "tcp",
    "Initiated": "true",
    "SourceIp": "10.0.2.20",
    "SourcePort": "49795",
    "DestinationIp": "10.0.2.60",
    "DestinationPort": "443",
    "DestinationHostname": "-",
}
DNS = {
    **COMMON,
    **ACTOR,
    "EventID": "22",
    "QueryName": "evil.example",
    "QueryStatus": "0",
    "QueryResults": "type:  5 edge.example.net;::ffff:192.0.2.7;198.51.100.9;",
}
REGISTRY = {
    **COMMON,
    **ACTOR,
    "EventID": "12",
    "EventType": "CreateKey",
    "TargetObject": "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
}
SET_VALUE = {
    **COMMON,
    **ACTOR,
    "EventID": "13",
    "EventType": "SetValue",
    "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
    "Details": "C:\\Users\\Public\\upd.exe",
}
INJECTION = {
    **COMMON,
    "EventID": "8",
    "SourceImage": "C:\\Users\\Public\\beacon.exe",
    "SourceProcessId": "6200",
    "SourceProcessGuid": "{181e0e61-0004-6b1e-1401-00000000a602}",
    "SourceUser": "LAB\\alice",
    "TargetImage": "C:\\Windows\\explorer.exe",
    "TargetProcessId": "812",
    "TargetProcessGuid": "{181e0e61-fd9d-6b1d-0b00-00000000a602}",
    "TargetUser": "LAB\\alice",
}
LAUNCH = {
    **COMMON,
    **ACTOR,
    "EventID": "1",
    "CommandLine": "cmd.exe /c whoami",
    "Hashes": "MD5=AA,SHA1=BB,SHA256=CC,IMPHASH=DD",
    "ParentImage": "C:\\Windows\\explorer.exe",
    "ParentProcessId": "812",
    "ParentProcessGuid": "{181e0e61-fd9d-6b1d-0b00-00000000a602}",
    "ParentCommandLine": "C:\\Windows\\Explorer.EXE",
}


def _raw(fields: dict[str, Any]) -> RawLog:
    return RawLog(
        text=canonical_json(fields),
        log_type=LogType.WINEVTLOG,
        source_file="sysmon.xml",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _parse(base: dict[str, Any], **changes: Any) -> UdmEvent:  # noqa: ANN401
    """`base` with some fields changed; None removes the field."""
    fields = {k: v for k, v in {**base, **changes}.items() if v is not None}
    [event] = parse_winevtlog(_raw(fields))
    return event


def _error(base: dict[str, Any], **changes: Any) -> str:  # noqa: ANN401
    fields = {k: v for k, v in {**base, **changes}.items() if v is not None}
    with pytest.raises(ParseError) as caught:
        parse_winevtlog(_raw(fields))
    return str(caught.value)


# --- routing --------------------------------------------------------------------------------------


def test_only_the_sysmon_channel_is_read_as_sysmon() -> None:
    # Event ID 1 in another channel is not a process launch: routing is by channel.
    event = _parse(LAUNCH, Channel="Application")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.target.process is None


def test_the_linux_channel_name_is_sysmon_too() -> None:
    event = _parse(LAUNCH, Channel="Linux-Sysmon/Operational")
    assert event.metadata.event_type is EventType.PROCESS_LAUNCH


def test_an_unknown_id_is_generic_but_keeps_the_acting_process() -> None:
    event = _parse({**COMMON, **ACTOR, "EventID": "99"})
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.principal.process is not None
    assert event.principal.process.pid == "6300"
    assert event.principal.user is not None and event.principal.user.userid == "alice"


@pytest.mark.parametrize(
    ("event_id", "expected"),
    [
        ("4", EventType.STATUS_UPDATE),
        ("16", EventType.SETTING_MODIFICATION),
        ("17", EventType.PROCESS_UNCATEGORIZED),
        ("18", EventType.PROCESS_UNCATEGORIZED),
        ("24", EventType.PROCESS_UNCATEGORIZED),
        ("25", EventType.PROCESS_UNCATEGORIZED),
        ("29", EventType.FILE_CREATION),
        ("2", EventType.FILE_MODIFICATION),
        ("11", EventType.FILE_CREATION),
        ("23", EventType.FILE_DELETION),
        ("26", EventType.FILE_DELETION),
        ("14", EventType.REGISTRY_MODIFICATION),
        ("6", EventType.PROCESS_MODULE_LOAD),
        ("7", EventType.PROCESS_MODULE_LOAD),
    ],
)
def test_the_event_id_table(event_id: str, expected: EventType) -> None:
    assert _parse({**COMMON, **ACTOR, "EventID": event_id}).metadata.event_type is expected


@pytest.mark.parametrize(
    ("event_id", "expected"), [("27", EventType.FILE_CREATION), ("28", EventType.FILE_DELETION)]
)
def test_blocked_files_say_block(event_id: str, expected: EventType) -> None:
    event = _parse({**COMMON, **ACTOR, "EventID": event_id, "RuleName": "T1105"})
    assert event.metadata.event_type is expected
    [result] = event.security_result
    assert result.action == [Action.BLOCK]
    assert result.rule_name == "T1105"


# --- every event: users, processes, rule names ----------------------------------------------------


def test_a_user_with_no_domain_is_all_name() -> None:
    event = _parse({**COMMON, **ACTOR, "EventID": "11"}, User="root")
    assert event.principal.user is not None and event.principal.user.userid == "root"
    assert event.principal.administrative_domain is None


def test_a_domain_user_is_split_at_the_last_backslash() -> None:
    event = _parse({**COMMON, **ACTOR, "EventID": "11"})
    assert event.principal.user is not None and event.principal.user.userid == "alice"
    assert event.principal.administrative_domain == "LAB"
    assert "User" not in event.additional


def test_the_domain_is_everything_before_the_last_backslash() -> None:
    event = _parse({**COMMON, **ACTOR, "EventID": "11"}, User="A\\B\\carol")
    assert event.principal.user is not None and event.principal.user.userid == "carol"
    assert event.principal.administrative_domain == "A\\B"


def test_the_rule_name_is_kept_and_a_dash_is_no_value() -> None:
    assert _parse(LAUNCH).security_result == []
    [result] = _parse(LAUNCH, RuleName="technique_id=T1059").security_result
    assert result.rule_name == "technique_id=T1059"


def test_the_process_guid_gets_the_sysmon_prefix() -> None:
    event = _parse({**COMMON, **ACTOR, "EventID": "11"})
    assert event.principal.process is not None
    assert event.principal.process.product_specific_process_id == (
        "SYSMON:{181e0e61-0005-6b1e-1501-00000000a602}"
    )


@pytest.mark.parametrize("bad", ["12a", "-1", "0x1a4", "12345678901", " 12", "١٢"])
def test_a_process_id_must_be_plain_digits(bad: str) -> None:
    reason = _error({**COMMON, **ACTOR, "EventID": "11"}, ProcessId=bad)
    assert "ProcessId" in reason
    assert bad not in reason or bad == "-1"  # the reason names the field, never quotes it


def test_the_sysmon_services_own_sid_stays_in_additional() -> None:
    event = _parse({**COMMON, **ACTOR, "EventID": "11"})
    assert event.additional["UserID"] == "S-1-5-18"
    assert event.additional["UtcTime"] == "2026-12-13 03:00:00.000"


# --- 1: process created ---------------------------------------------------------------------------


def test_a_launch_puts_the_parent_in_principal_and_the_new_program_in_target() -> None:
    event = _parse(LAUNCH)
    parent, new = event.principal.process, event.target.process
    assert parent is not None and new is not None
    assert parent.pid == "812"
    assert parent.command_line == "C:\\Windows\\Explorer.EXE"
    assert parent.file is not None and parent.file.full_path == "C:\\Windows\\explorer.exe"
    assert new.pid == "6300"
    assert new.command_line == "cmd.exe /c whoami"
    assert new.file is not None
    assert (new.file.md5, new.file.sha1, new.file.sha256) == ("aa", "bb", "cc")
    assert event.additional["IMPHASH"] == "DD"
    for used in ("Hashes", "Image", "ParentImage", "CommandLine", "ProcessGuid"):
        assert used not in event.additional


def test_an_unknown_hash_name_goes_to_additional() -> None:
    event = _parse(LAUNCH, Hashes="SHA256=CC,SSDEEP=3:abc:def")
    assert event.target.process is not None and event.target.process.file is not None
    assert event.target.process.file.sha256 == "cc"
    assert event.additional["SSDEEP"] == "3:abc:def"


@pytest.mark.parametrize(
    "bad", ["SHA256", "SHA256=CC,,MD5=AA", "SHA256=CC,SHA256=DD", "=CC", "SHA 256=CC", "SHA256="]
)
def test_hashes_that_dont_read_stay_whole(bad: str) -> None:
    event = _parse(LAUNCH, Hashes=bad)
    assert event.additional["Hashes"] == bad
    assert event.target.process is not None and event.target.process.file is not None
    assert event.target.process.file.sha256 is None


def test_a_hash_name_that_is_already_a_field_keeps_hashes_whole() -> None:
    # Reading IMPHASH out of Hashes would overwrite the record's own IMPHASH field in additional.
    event = _parse(LAUNCH, IMPHASH="from-the-record")
    assert event.additional["IMPHASH"] == "from-the-record"
    assert event.additional["Hashes"] == LAUNCH["Hashes"]


# --- 3: network connection ------------------------------------------------------------------------


def test_a_connection_maps_source_and_destination() -> None:
    event = _parse(NETWORK)
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION
    assert [str(ip) for ip in event.principal.ip] == ["10.0.2.20"]
    assert event.principal.port == 49795
    assert [str(ip) for ip in event.target.ip] == ["10.0.2.60"]
    assert event.target.port == 443
    assert event.target.hostname is None  # "-" is no value
    assert event.network is not None
    assert event.network.ip_protocol is IpProtocol.TCP
    assert event.network.direction is Direction.OUTBOUND
    assert "Protocol" not in event.additional and "Initiated" not in event.additional


def test_an_inbound_udp_connection() -> None:
    event = _parse(NETWORK, Protocol="UDP", Initiated="false")
    assert event.network is not None
    assert event.network.ip_protocol is IpProtocol.UDP
    assert event.network.direction is Direction.INBOUND


def test_values_the_table_doesnt_map_stay_in_additional() -> None:
    event = _parse(NETWORK, Protocol="icmp", Initiated="maybe")
    assert event.network is None or event.network.ip_protocol is None
    assert event.network is None or event.network.direction is None
    assert event.additional["Protocol"] == "icmp"
    assert event.additional["Initiated"] == "maybe"


def test_a_mapped_ipv6_source_is_stored_as_ipv4() -> None:
    event = _parse(NETWORK, SourceIp="::ffff:10.0.2.21")
    assert [str(ip) for ip in event.principal.ip] == ["10.0.2.21"]


@pytest.mark.parametrize(
    ("name", "bad"),
    [
        ("SourcePort", "65536"),
        ("DestinationPort", "http"),
        ("SourceIp", "not-an-ip"),
        ("DestinationIp", "10.0.2"),
    ],
)
def test_a_bad_port_or_address_is_an_error(name: str, bad: str) -> None:
    reason = _error(NETWORK, **{name: bad})
    assert "ip" in reason or "port" in reason or name in reason


# --- 12, 13, 14: registry -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("CreateKey", EventType.REGISTRY_CREATION),
        ("DeleteKey", EventType.REGISTRY_DELETION),
        ("DeleteValue", EventType.REGISTRY_DELETION),
        ("RenameKey", EventType.REGISTRY_MODIFICATION),
        (None, EventType.REGISTRY_MODIFICATION),
    ],
)
def test_registry_12_by_its_event_type(kind: str | None, expected: EventType) -> None:
    event = _parse(REGISTRY, EventType=kind)
    assert event.metadata.event_type is expected
    assert event.target.registry is not None
    assert event.target.registry.registry_key == REGISTRY["TargetObject"]


def test_registry_13_splits_key_and_value_name() -> None:
    event = _parse(SET_VALUE)
    assert event.metadata.event_type is EventType.REGISTRY_MODIFICATION
    registry = event.target.registry
    assert registry is not None
    assert registry.registry_key == "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
    assert registry.registry_value_name == "Updater"
    assert registry.registry_value_data == "C:\\Users\\Public\\upd.exe"
    assert event.additional["EventType"] == "SetValue"


def test_registry_13_with_no_backslash_is_all_key() -> None:
    registry = _parse(SET_VALUE, TargetObject="Updater").target.registry
    assert registry is not None
    assert registry.registry_key == "Updater"
    assert registry.registry_value_name is None


# --- 5, 8, 10: process to process -----------------------------------------------------------------


def test_a_termination_puts_the_ended_process_in_target() -> None:
    event = _parse({**COMMON, **ACTOR, "EventID": "5"})
    assert event.metadata.event_type is EventType.PROCESS_TERMINATION
    assert event.principal.process is None
    assert event.target.process is not None and event.target.process.pid == "6300"


@pytest.mark.parametrize("event_id", ["8", "10"])
def test_injection_and_open_map_source_and_target(event_id: str) -> None:
    event = _parse(INJECTION, EventID=event_id)
    source, target = event.principal.process, event.target.process
    assert source is not None and target is not None
    assert source.pid == "6200" and target.pid == "812"
    assert source.file is not None and source.file.full_path == "C:\\Users\\Public\\beacon.exe"
    assert target.product_specific_process_id == "SYSMON:{181e0e61-fd9d-6b1d-0b00-00000000a602}"
    assert event.principal.user is not None and event.principal.user.userid == "alice"
    assert event.target.user is not None and event.target.user.userid == "alice"
    assert event.target.administrative_domain == "LAB"


def test_guid_spelled_in_capitals_is_read_too() -> None:
    event = _parse(
        INJECTION,
        EventID="10",
        SourceProcessGuid=None,
        TargetProcessGuid=None,
        SourceProcessGUID="{a}",
        TargetProcessGUID="{b}",
    )
    assert event.principal.process is not None and event.target.process is not None
    assert event.principal.process.product_specific_process_id == "SYSMON:{a}"
    assert event.target.process.product_specific_process_id == "SYSMON:{b}"
    assert "SourceProcessGUID" not in event.additional


# --- 22: DNS --------------------------------------------------------------------------------------


def test_a_dns_query_with_its_answers() -> None:
    event = _parse(DNS)
    assert event.metadata.event_type is EventType.NETWORK_DNS
    assert event.network is not None and event.network.dns is not None
    assert event.network.application_protocol is ApplicationProtocol.DNS
    assert [q.name for q in event.network.dns.questions] == ["evil.example"]
    assert [a.data for a in event.network.dns.answers] == [
        "edge.example.net",
        "192.0.2.7",
        "198.51.100.9",
    ]
    assert event.network.dns.response_code == 0


@pytest.mark.parametrize("bad", ["abc", "70000", "-1"])
def test_a_status_that_is_not_a_code_stays_in_additional(bad: str) -> None:
    event = _parse(DNS, QueryStatus=bad)
    assert event.network is not None and event.network.dns is not None
    assert event.network.dns.response_code is None
    assert event.additional["QueryStatus"] == bad


def test_a_failed_query_keeps_its_windows_code() -> None:
    event = _parse(DNS, QueryStatus="9003", QueryResults="-")
    assert event.network is not None and event.network.dns is not None
    assert event.network.dns.response_code == 9003
    assert event.network.dns.answers == []


# --- hostile input --------------------------------------------------------------------------------


@settings(max_examples=300, deadline=None)
@given(
    event_id=st.sampled_from(["1", "3", "5", "8", "10", "12", "13", "22", "99"]),
    value=st.text(max_size=40),
    name=st.sampled_from(
        [
            "Hashes",
            "Hash",
            "User",
            "TargetUser",
            "TargetObject",
            "QueryResults",
            "QueryStatus",
            "Protocol",
            "Initiated",
            "ProcessId",
            "SourcePort",
            "SourceIp",
        ]
    ),
)
def test_any_value_is_parsed_or_refused_cleanly(event_id: str, value: str, name: str) -> None:
    fields = {**NETWORK, **INJECTION, **DNS, **SET_VALUE, "EventID": event_id, name: value}
    try:
        parse_winevtlog(_raw(fields))
    except ParseError:
        pass
