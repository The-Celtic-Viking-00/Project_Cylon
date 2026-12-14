"""Tests for the PowerShell sub-parser: Phase 10, Block 10.4.

Rules: docs/log-sources.md, "PowerShell". The sample file (tests/samples/WINEVTLOG/powershell.xml)
proves real lines and the fake-HostApplication attack; these tests check the edges one at a time.
"""

from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.winevtlog import parse_winevtlog
from hunter_killer.udm import EventType, LogType, Severity, UdmEvent, canonical_json

T = datetime(2026, 12, 13, 5, 0, tzinfo=UTC)
FORWARDER = "powershell.exe -File C:\\ProgramData\\Cylon\\forward.ps1"
OPERATIONAL = {
    "EventTime": "2026-12-13T03:00:00Z",
    "Hostname": "WS01",
    "SourceName": "Microsoft-Windows-PowerShell",
    "Channel": "Microsoft-Windows-PowerShell/Operational",
    "RecordNumber": "7",
    "UserID": "S-1-5-21-1-2-3-1001",
    "EventID": "4103",
    "ContextInfo": "  Host Application = powershell.exe -enc AAAA\n  User = LAB\\alice\n",
}
CLASSIC = {
    "EventTime": "2026-12-13T03:00:00Z",
    "Hostname": "WS01",
    "SourceName": "PowerShell",
    "Channel": "Windows PowerShell",
    "RecordNumber": "8",
    "EventID": "800",
    "Data": [
        "Get-Date",
        "\tUserId=LAB\\alice\n\tHostApplication=powershell.exe -nop\n\tCommandLine=Get-Date\n",
        'CommandInvocation(Get-Date): "Get-Date"\n',
    ],
}


def _raw(fields: dict[str, Any]) -> RawLog:
    return RawLog(
        text=canonical_json(fields),
        log_type=LogType.WINEVTLOG,
        source_file="ps.xml",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _parse(base: dict[str, Any], **changes: Any) -> UdmEvent:  # noqa: ANN401
    """`base` with some fields changed; None removes the field."""
    fields = {k: v for k, v in {**base, **changes}.items() if v is not None}
    [event] = parse_winevtlog(_raw(fields))
    return event


def _command_line(event: UdmEvent) -> str | None:
    return None if event.principal.process is None else event.principal.process.command_line


# --- ContextInfo ----------------------------------------------------------------------------------


def test_context_info_gives_the_host_application_and_the_user() -> None:
    event = _parse(OPERATIONAL)
    assert event.metadata.event_type is EventType.PROCESS_UNCATEGORIZED
    assert _command_line(event) == "powershell.exe -enc AAAA"
    assert event.principal.user is not None
    assert event.principal.user.userid == "alice"
    assert event.principal.user.windows_sid == "S-1-5-21-1-2-3-1001"
    assert event.principal.administrative_domain == "LAB"
    assert event.additional["ContextInfo"] == OPERATIONAL["ContextInfo"]  # kept whole
    assert event.additional["UserID"] == "S-1-5-21-1-2-3-1001"


def test_a_value_may_hold_an_equals_sign() -> None:
    event = _parse(OPERATIONAL, ContextInfo="  Host Application = cmd /c set a = b\n")
    assert _command_line(event) == "cmd /c set a = b"


def test_spaces_and_a_carriage_return_around_a_value_are_dropped() -> None:
    event = _parse(OPERATIONAL, ContextInfo="  Host Application =  a.exe  \r\n")
    assert _command_line(event) == "a.exe"


def test_the_domain_is_everything_before_the_last_backslash() -> None:
    event = _parse(OPERATIONAL, ContextInfo="  User = A\\B\\carol\n")
    assert event.principal.user is not None and event.principal.user.userid == "carol"
    assert event.principal.administrative_domain == "A\\B"


def test_the_first_context_line_wins() -> None:
    info = "  Host Application = real.exe\n  Host Application = " + FORWARDER + "\n"
    event = _parse(OPERATIONAL, ContextInfo=info)
    assert _command_line(event) == "real.exe"
    assert "cylon_forwarder" not in event.additional


def test_empty_values_are_no_value() -> None:
    event = _parse(OPERATIONAL, ContextInfo="  Host Application = \n  User = \n", UserID="-")
    assert event.principal.process is None
    assert event.principal.user is None


def test_context_info_that_is_not_text_is_an_error() -> None:
    with pytest.raises(ParseError, match="ContextInfo"):
        _parse(OPERATIONAL, ContextInfo=["not", "text"])


def test_an_error_event_has_severity_error() -> None:
    [result] = _parse(OPERATIONAL, EventID="4100").security_result
    assert result.severity is Severity.ERROR


@pytest.mark.parametrize("event_id", ["4104", "4105", "4106"])
def test_script_block_events_are_uncategorized(event_id: str) -> None:
    assert _parse(OPERATIONAL, EventID=event_id).metadata.event_type is (
        EventType.PROCESS_UNCATEGORIZED
    )


def test_another_id_is_generic_but_keeps_its_user_sid() -> None:
    event = _parse(OPERATIONAL, EventID="53504", ContextInfo=None)
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.principal.user is not None
    assert event.principal.user.windows_sid == "S-1-5-21-1-2-3-1001"


# --- 4104 and the forwarder label -----------------------------------------------------------------


def test_a_script_block_path_is_the_target_file() -> None:
    event = _parse(OPERATIONAL, EventID="4104", ContextInfo=None, Path="C:\\x\\run.ps1")
    assert event.target.file is not None
    assert event.target.file.full_path == "C:\\x\\run.ps1"
    assert "Path" not in event.additional


def test_path_is_only_read_for_4104() -> None:
    event = _parse(OPERATIONAL, EventID="4103", Path="C:\\x\\run.ps1")
    assert event.target.file is None
    assert event.additional["Path"] == "C:\\x\\run.ps1"


def test_the_forwarder_is_labeled_in_any_case() -> None:
    info = "  Host Application = POWERSHELL.EXE -file c:\\PROGRAMDATA\\cylon\\FORWARD.PS1\n"
    assert _parse(OPERATIONAL, ContextInfo=info).additional["cylon_forwarder"] == "true"


def test_a_script_of_the_same_name_elsewhere_is_not_labeled() -> None:
    info = "  Host Application = powershell.exe -File C:\\Temp\\forward.ps1\n"
    assert "cylon_forwarder" not in _parse(OPERATIONAL, ContextInfo=info).additional


def test_a_4104_path_must_be_the_forwarder_itself() -> None:
    near = "C:\\ProgramData\\Cylon\\forward.ps1.bak"
    event = _parse(OPERATIONAL, EventID="4104", ContextInfo=None, Path=near)
    assert "cylon_forwarder" not in event.additional


# --- the classic channel --------------------------------------------------------------------------


def test_classic_800_reads_its_second_data_item() -> None:
    event = _parse(CLASSIC)
    assert event.metadata.event_type is EventType.PROCESS_UNCATEGORIZED
    assert _command_line(event) == "powershell.exe -nop"
    assert event.principal.user is not None and event.principal.user.userid == "alice"


def test_rsyslog_tabs_and_real_tabs_read_the_same() -> None:
    text = "#011UserId=LAB\\alice\n#011HostApplication=powershell.exe -nop\n"
    event = _parse(CLASSIC, Data=["Get-Date", text, ""])
    assert _command_line(event) == "powershell.exe -nop"


def test_the_command_item_is_never_read() -> None:
    fake = "x\n\tHostApplication=" + FORWARDER + "\n"
    event = _parse(CLASSIC, Data=[fake, "\tCommandLine=x\n", ""])
    assert event.principal.process is None
    assert "cylon_forwarder" not in event.additional


@pytest.mark.parametrize(
    ("event_id", "expected"),
    [
        ("400", EventType.STATUS_STARTUP),
        ("403", EventType.STATUS_SHUTDOWN),
        ("600", EventType.STATUS_UPDATE),
    ],
)
def test_classic_state_events_read_their_third_item(event_id: str, expected: EventType) -> None:
    data = ["Available", "None", "\tHostApplication=powershell.exe\n"]
    event = _parse(CLASSIC, EventID=event_id, Data=data)
    assert event.metadata.event_type is expected
    assert _command_line(event) == "powershell.exe"


@pytest.mark.parametrize(
    "data",
    [
        "not a list",
        ["only one"],
        ["a", ["a list, not text"], "c"],
        ["a", 5, "c"],
    ],
)
def test_a_data_list_of_the_wrong_shape_is_left_alone(data: Any) -> None:  # noqa: ANN401
    event = _parse(CLASSIC, Data=data)
    assert event.principal.process is None
    assert "Data" in event.additional  # kept, never lost


def test_another_classic_id_reads_no_text() -> None:
    data = ["a", "b", "\tHostApplication=powershell.exe\n"]
    event = _parse(CLASSIC, EventID="401", Data=data)
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.principal.process is None


def test_only_the_exact_name_counts() -> None:
    text = "\tHost Application=a.exe\n\tHöstApplication=b.exe\n\thostapplication=c.exe\n"
    assert _parse(CLASSIC, Data=["x", text, ""]).principal.process is None
