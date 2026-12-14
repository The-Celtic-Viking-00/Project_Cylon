"""Tests for the Windows event parser, the other mapped events: Phase 7, Block 7.5c.

Rules: docs/log-sources.md, "WINEVTLOG" (processes, accounts, groups, log cleared, services).
Each test builds one NXLog record as the splitter hands it over and checks the UDM.
"""

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.winevtlog import parse_winevtlog
from hunter_killer.udm import EventType, LogType, UdmEvent, canonical_json

T = datetime(2026, 12, 10, 5, 0, tzinfo=UTC)
COMMON = {
    "EventTime": "2026-12-10T04:00:00Z",
    "Hostname": "WS1.lab.example",
    "SourceName": "Microsoft-Windows-Security-Auditing",
    "Channel": "Security",
    "RecordNumber": 1301,
}
PROCESS = {
    **COMMON,
    "EventID": 4688,
    "SubjectUserName": "alice",
    "SubjectDomainName": "LAB",
    "ProcessId": "0x1a4",
    "ParentProcessName": "C:\\Windows\\System32\\cmd.exe",
    "NewProcessId": "0x1F40",
    "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "CommandLine": "powershell.exe -nop -enc SQBFAFgA",
    "TokenElevationType": "%%1936",
}
ACCOUNT = {
    **COMMON,
    "EventID": 4720,
    "SubjectUserName": "admin1",
    "TargetUserName": "backdoor",
    "TargetSid": "S-1-5-21-1111111111-2222222222-3333333333-1009",
}
GROUP = {
    **COMMON,
    "EventID": 4732,
    "SubjectUserName": "admin1",
    "MemberName": "-",
    "MemberSid": "S-1-5-21-1111111111-2222222222-3333333333-1009",
    "TargetUserName": "Administrators",
    "TargetDomainName": "Builtin",
}
WIPE = {
    **COMMON,
    "EventID": 1102,
    "SourceName": "Microsoft-Windows-Eventlog",
    "SubjectUserName": "admin1",
}
SERVICE = {
    **COMMON,
    "EventID": 7045,
    "SourceName": "Service Control Manager",
    "Channel": "System",
    "ServiceName": "updater",
    "ImagePath": "C:\\Users\\Public\\Temp\\upd.exe",
    "ServiceType": "user mode service",
    "StartType": "auto start",
    "AccountName": "LocalSystem",
}


def _raw(fields: dict[str, Any]) -> RawLog:
    return RawLog(
        text=canonical_json(fields),
        log_type=LogType.WINEVTLOG,
        source_file="abc_events.log",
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


# --- 4688: a process was created ------------------------------------------------------------------


def test_a_process_launch() -> None:
    event = _parse(PROCESS)
    assert event.metadata.event_type is EventType.PROCESS_LAUNCH
    assert event.principal.hostname == "WS1.lab.example"
    assert event.principal.user is not None
    assert event.principal.user.userid == "alice"
    parent, new = event.principal.process, event.target.process
    assert parent is not None and new is not None
    assert parent.pid == "420"  # 0x1a4
    assert parent.file is not None
    assert parent.file.full_path == "C:\\Windows\\System32\\cmd.exe"
    assert new.pid == "8000"  # 0x1F40: upper-case hex digits too
    assert new.file is not None
    assert new.file.full_path.endswith("powershell.exe")
    assert new.command_line == "powershell.exe -nop -enc SQBFAFgA"
    assert event.target.hostname is None


def test_a_process_launch_keeps_the_unused_fields_and_not_the_used_ones() -> None:
    event = _parse(PROCESS)
    a = event.additional
    assert event.principal.administrative_domain == "LAB"  # Block 10.5: with its user
    assert "SubjectDomainName" not in a
    assert a["TokenElevationType"] == "%%1936"
    used = {"SubjectUserName", "ProcessId", "ParentProcessName", "NewProcessId", "NewProcessName"}
    assert used.isdisjoint(a)
    assert "CommandLine" not in a


@pytest.mark.parametrize(
    ("text", "pid"),
    [("0x0", "0"), ("0x4", "4"), ("0xffffffff", "4294967295"), ("0x" + "f" * 16, str(2**64 - 1))],
)
def test_process_ids_become_decimal_text(text: str, pid: str) -> None:
    event = _parse(PROCESS, NewProcessId=text)
    assert event.target.process is not None
    assert event.target.process.pid == pid


@pytest.mark.parametrize(
    "text",
    ["420", "0x", "1a4", "0X1A4", "0x1g", " 0x1a4", "0x1a4 ", "-0x1", "0x" + "f" * 17, "0x١"],
)
def test_a_bad_process_id_is_a_parse_error(text: str) -> None:
    assert (
        _error(PROCESS, NewProcessId=text) == "NewProcessId is not a process ID (0x and hex digits)"
    )
    assert _error(PROCESS, ProcessId=text) == "ProcessId is not a process ID (0x and hex digits)"


def test_a_process_id_as_a_json_number_is_a_parse_error() -> None:
    # Windows writes these IDs in hex; a plain number would be read the wrong way round.
    assert _error(PROCESS, ProcessId=420).startswith("ProcessId is not a process ID")


def test_a_process_launch_with_no_values() -> None:
    blank = dict.fromkeys(
        ["SubjectUserName", "ProcessId", "ParentProcessName", "NewProcessId", "NewProcessName"], "-"
    )
    event = _parse(PROCESS, CommandLine="", **blank)
    assert event.metadata.event_type is EventType.PROCESS_LAUNCH
    assert event.principal.user is None and event.principal.process is None
    assert event.target.process is None
    assert {"ProcessId", "CommandLine"}.isdisjoint(event.additional)


def test_a_command_line_that_is_not_text_is_a_parse_error() -> None:
    assert _error(PROCESS, CommandLine=["a"]) == "CommandLine is not text"


# --- 4720, 4726: accounts -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("event_id", "event_type"),
    [(4720, EventType.USER_CREATION), (4726, EventType.USER_DELETION)],
)
def test_an_account_created_or_deleted(event_id: int, event_type: EventType) -> None:
    event = _parse(ACCOUNT, EventID=event_id)
    assert event.metadata.event_type is event_type
    assert event.principal.hostname == "WS1.lab.example"
    assert event.principal.user is not None and event.principal.user.userid == "admin1"
    assert event.target.user is not None and event.target.user.userid == "backdoor"
    assert event.target.user.windows_sid == ACCOUNT["TargetSid"]  # Block 10.5: with its user
    assert {"SubjectUserName", "TargetUserName", "TargetSid"}.isdisjoint(event.additional)
    assert event.security_result == [] and event.extensions is None


# --- 4728, 4732, 4756: a member added to a group --------------------------------------------------


@pytest.mark.parametrize("event_id", [4728, 4732, 4756])
def test_a_member_added_to_a_group(event_id: int) -> None:
    event = _parse(GROUP, EventID=event_id)
    assert event.metadata.event_type is EventType.GROUP_MODIFICATION
    assert event.principal.user is not None and event.principal.user.userid == "admin1"
    # MemberName is "-" for a local account, so the SID names the member.
    assert event.target.user is not None
    assert event.target.user.userid == GROUP["MemberSid"]
    assert event.target.user.windows_sid == GROUP["MemberSid"]
    assert event.additional["group_name"] == "Administrators"
    assert event.additional["TargetDomainName"] == "Builtin"
    assert {"MemberName", "MemberSid", "TargetUserName", "SubjectUserName"}.isdisjoint(
        event.additional
    )


def test_a_group_member_with_a_name_gets_its_sid_beside_it() -> None:
    event = _parse(GROUP, MemberName="CN=bob,CN=Users,DC=lab,DC=example")
    assert event.target.user is not None
    assert event.target.user.userid == "CN=bob,CN=Users,DC=lab,DC=example"
    assert event.target.user.windows_sid == GROUP["MemberSid"]  # Block 10.5
    assert {"MemberName", "MemberSid"}.isdisjoint(event.additional)


@pytest.mark.parametrize("event_id", [4729, 4733, 4757])
def test_a_member_removed_from_a_group(event_id: int) -> None:
    event = _parse(GROUP, EventID=event_id)
    assert event.metadata.event_type is EventType.GROUP_MODIFICATION
    assert event.additional["group_name"] == "Administrators"


def test_a_group_change_with_no_member_and_no_group() -> None:
    event = _parse(GROUP, MemberName=None, MemberSid="-", TargetUserName="")
    assert event.metadata.event_type is EventType.GROUP_MODIFICATION
    assert event.target.user is None
    assert "group_name" not in event.additional


# --- 1102: the Security log was cleared -----------------------------------------------------------


def test_the_security_log_cleared() -> None:
    event = _parse(WIPE, TargetUserName="kept")
    assert event.metadata.event_type is EventType.SYSTEM_AUDIT_LOG_WIPE
    assert event.metadata.product_name == "Microsoft-Windows-Eventlog"
    assert event.principal.user is not None and event.principal.user.userid == "admin1"
    assert event.principal.hostname == "WS1.lab.example"
    assert event.target.user is None  # 1102 has no target account
    assert event.additional["TargetUserName"] == "kept"


# --- 7045: a service was installed ----------------------------------------------------------------


def test_a_service_installed() -> None:
    event = _parse(SERVICE)
    assert event.metadata.event_type is EventType.SERVICE_CREATION
    assert event.principal.hostname == "WS1.lab.example"
    assert event.target.application == "updater"
    assert event.target.process is not None and event.target.process.file is not None
    assert event.target.process.file.full_path == "C:\\Users\\Public\\Temp\\upd.exe"
    assert event.additional["StartType"] == "auto start"
    assert event.additional["AccountName"] == "LocalSystem"
    assert {"ServiceName", "ImagePath"}.isdisjoint(event.additional)


# --- the channel decides --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("base", "channel"),
    [
        (PROCESS, "System"),
        (ACCOUNT, "Application"),
        (GROUP, None),
        (WIPE, "-"),
        (SERVICE, "Security"),
    ],
)
def test_a_mapped_event_id_from_another_channel_is_generic(
    base: dict[str, Any], channel: str | None
) -> None:
    event = _parse(base, Channel=channel)
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.principal.hostname == "WS1.lab.example"
    assert event.principal.user is None and event.target.process is None
    assert event.target.application is None


def test_a_generic_event_never_reads_the_process_ids() -> None:
    # 4688 from another channel: a bad ProcessId is just data, not a parse error.
    event = _parse(PROCESS, Channel="Application", ProcessId="not hex")
    assert event.additional["ProcessId"] == "not hex"


# --- property: any object is an event or a ParseError ---------------------------------------------

_VALUES = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(-(2**64), 2**64),
    st.text(max_size=30),
    st.sampled_from(["-", "", "0x1a4", "0x" + "f" * 16, "0x" + "f" * 17, "Security", "System"]),
    st.from_regex(r"0x[0-9a-fA-F]{0,20}", fullmatch=True),
    st.lists(st.integers(), max_size=3),
)
_NAMES = st.sampled_from(
    sorted({*PROCESS, *GROUP, *SERVICE} - {"EventID", "EventTime"}) + ["Other"]
)


@settings(max_examples=1000, deadline=None)
@given(
    st.dictionaries(_NAMES, _VALUES, max_size=12),
    st.sampled_from([4688, 4720, 4726, 4728, 4732, 4756, 1102, 7045]),
    st.sampled_from(["Security", "System", None]),
)
def test_any_record_is_an_event_or_a_parse_error(
    fields: dict[str, Any], event_id: int, channel: str | None
) -> None:
    record = {**fields, "EventID": event_id, "EventTime": "2026-12-10T04:00:00Z"}
    if channel is not None:
        record["Channel"] = channel
    try:
        [event] = parse_winevtlog(_raw(record))
    except ParseError:
        return
    json.loads(event.model_dump_json())
