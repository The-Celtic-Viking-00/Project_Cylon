"""Tests for the Microsoft Defender Antivirus sub-parser: Phase 10, Block 10.7.

Rules: docs/log-sources.md, "Microsoft Defender Antivirus". The sample file
(tests/samples/WINEVTLOG/defender.xml) proves whole events; these tests check the edges one at a
time.
"""

from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.winevtlog import parse_winevtlog
from hunter_killer.udm import Action, EventType, LogType, Severity, UdmEvent, canonical_json

T = datetime(2026, 12, 13, 5, 0, tzinfo=UTC)
DETECTION = {
    "EventTime": "2026-12-13T03:50:00Z",
    "Hostname": "WS01",
    "SourceName": "Microsoft-Windows-Windows Defender",
    "Channel": "Microsoft-Windows-Windows Defender/Operational",
    "RecordNumber": "8001",
    "UserID": "S-1-5-18",
    "EventID": "1117",
    "Threat Name": "HackTool:Win32/Mimikatz.D",
    "Severity Name": "High",
    "Category Name": "Tool",
    "Process Name": "C:\\Windows\\explorer.exe",
    "Detection User": "LAB\\jdoe",
    "Path": "file:_C:\\Users\\Public\\m.exe",
    "Action Name": "Quarantine",
}
SCAN = {
    **{k: DETECTION[k] for k in ("EventTime", "Hostname", "SourceName", "Channel", "RecordNumber")},
    "EventID": "1000",
    "Domain": "NT AUTHORITY",
    "User": "SYSTEM",
    "SID": "S-1-5-18",
}


def _raw(fields: dict[str, Any]) -> RawLog:
    return RawLog(
        text=canonical_json(fields),
        log_type=LogType.WINEVTLOG,
        source_file="defender.xml",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _parse(base: dict[str, Any], **changes: Any) -> UdmEvent:  # noqa: ANN401
    """`base` with some fields changed (names with spaces through `**{...}`); None removes one."""
    fields = {k: v for k, v in {**base, **changes}.items() if v is not None}
    [event] = parse_winevtlog(_raw(fields))
    return event


def _path(event: UdmEvent) -> str | None:
    return None if event.target.file is None else event.target.file.full_path


# --- which type -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("event_id", "expected"),
    [
        ("1116", EventType.SCAN_FILE),
        ("1117", EventType.SCAN_FILE),
        ("1000", EventType.SCAN_HOST),
        ("1001", EventType.SCAN_HOST),
        ("1002", EventType.SCAN_HOST),
        ("1150", EventType.STATUS_HEARTBEAT),
        ("1151", EventType.STATUS_HEARTBEAT),
        ("1152", EventType.STATUS_HEARTBEAT),
        ("2000", EventType.STATUS_UPDATE),
        ("2002", EventType.STATUS_UPDATE),
        ("2010", EventType.STATUS_UPDATE),
        ("5017", EventType.STATUS_UPDATE),
        ("5001", EventType.SETTING_MODIFICATION),
        ("5004", EventType.SETTING_MODIFICATION),
        ("5007", EventType.SETTING_MODIFICATION),
        ("5010", EventType.SETTING_MODIFICATION),
        ("5012", EventType.SETTING_MODIFICATION),
        ("1013", EventType.GENERIC_EVENT),
    ],
)
def test_the_event_id_picks_the_type(event_id: str, expected: EventType) -> None:
    event = _parse(SCAN, EventID=event_id)
    assert event.metadata.event_type is expected
    assert event.principal.hostname == "WS01"


def test_another_channel_is_not_defender() -> None:
    event = _parse(DETECTION, Channel="Application")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.security_result == []


# --- a detection ---------------------------------------------------------------------------------


def test_a_detection_gives_its_finding() -> None:
    event = _parse(DETECTION)
    [result] = event.security_result
    assert result.threat_name == "HackTool:Win32/Mimikatz.D"
    assert result.category_details == ["Tool"]
    assert result.severity is Severity.HIGH
    assert result.action == [Action.QUARANTINE]
    assert _path(event) == "C:\\Users\\Public\\m.exe"
    assert event.principal.process is not None and event.principal.process.file is not None
    assert event.principal.process.file.full_path == "C:\\Windows\\explorer.exe"
    assert event.principal.user is not None and event.principal.user.userid == "jdoe"
    assert event.principal.administrative_domain == "LAB"
    # The finding's words stay in additional beside their IDs; the user and process are moved.
    for kept in ("Threat Name", "Severity Name", "Category Name", "Action Name", "Path"):
        assert kept in event.additional
    assert "Detection User" not in event.additional
    assert "Process Name" not in event.additional


@pytest.mark.parametrize(
    ("word", "expected"),
    [
        ("Low", Severity.LOW),
        ("Moderate", Severity.MEDIUM),
        ("HIGH", Severity.HIGH),
        ("severe", Severity.CRITICAL),
        ("Extreme", None),
        ("Medium", None),  # Defender says Moderate
        (None, None),
    ],
)
def test_the_severity_word(word: str | None, expected: Severity | None) -> None:
    [result] = _parse(DETECTION, **{"Severity Name": word}).security_result
    assert result.severity is expected


@pytest.mark.parametrize(
    ("word", "expected"),
    [
        ("Quarantine", [Action.QUARANTINE]),
        ("remove", [Action.BLOCK]),
        ("Clean", [Action.BLOCK]),
        ("BLOCK", [Action.BLOCK]),
        ("Allow", [Action.ALLOW]),
        ("No action", []),
        ("User defined", []),
        ("Not Applicable", []),
        (None, []),
    ],
)
def test_1117_the_action_word(word: str | None, expected: list[Action]) -> None:
    [result] = _parse(DETECTION, **{"Action Name": word}).security_result
    assert result.action == expected


def test_1116_never_has_an_action() -> None:
    [result] = _parse(DETECTION, EventID="1116").security_result
    assert result.action == []
    assert result.threat_name == "HackTool:Win32/Mimikatz.D"


def test_a_detection_with_nothing_to_say_has_no_result() -> None:
    event = _parse(
        DETECTION,
        **{"Threat Name": None, "Severity Name": None, "Category Name": None, "Action Name": None},
    )
    assert event.security_result == []
    assert event.metadata.event_type is EventType.SCAN_FILE


def test_the_first_file_resource_is_the_target() -> None:
    path = "containerfile:_C:\\t.zip; file:_C:\\t.zip->(Zip)/nc.exe;file:_C:\\second.exe"
    event = _parse(DETECTION, Path=path)
    assert _path(event) == "C:\\t.zip->(Zip)/nc.exe"
    assert event.additional["Path"] == path  # every resource kept


@pytest.mark.parametrize(
    "path",
    ["amsi:_C:\\x.exe", "file:_", "files:_C:\\x.exe", "FILE:_C:\\x.exe", "C:\\x.exe", " ; "],
)
def test_no_file_resource_is_no_target(path: str) -> None:
    event = _parse(DETECTION, Path=path)
    assert _path(event) is None
    assert event.additional["Path"] == path


def test_an_unknown_process_is_no_value_and_kept() -> None:
    event = _parse(DETECTION, **{"Process Name": "unknown"})
    assert event.principal.process is None
    assert event.additional["Process Name"] == "unknown"


def test_the_detection_user_is_split_at_the_last_backslash() -> None:
    event = _parse(DETECTION, **{"Detection User": "A\\B\\c"})
    assert event.principal.user is not None and event.principal.user.userid == "c"
    assert event.principal.administrative_domain == "A\\B"


def test_detection_fields_are_not_read_from_other_events() -> None:
    event = _parse(DETECTION, EventID="5007")
    assert event.security_result == []
    assert event.target.file is None
    assert event.principal.user is None
    assert event.additional["Detection User"] == "LAB\\jdoe"


# --- a scan --------------------------------------------------------------------------------------


def test_a_scan_gives_its_user() -> None:
    event = _parse(SCAN)
    assert event.principal.user is not None
    assert event.principal.user.userid == "SYSTEM"
    assert event.principal.user.windows_sid == "S-1-5-18"
    assert event.principal.administrative_domain == "NT AUTHORITY"
    for moved in ("User", "Domain", "SID"):
        assert moved not in event.additional


def test_a_scan_without_a_user_keeps_its_sid_and_domain() -> None:
    event = _parse(SCAN, User=None)
    assert event.principal.user is None
    assert event.principal.administrative_domain is None
    assert event.additional["SID"] == "S-1-5-18"
    assert event.additional["Domain"] == "NT AUTHORITY"


def test_the_scan_user_is_only_read_for_scans() -> None:
    event = _parse(SCAN, EventID="1013", User="LAB\\Administrator")
    assert event.principal.user is None
    assert event.additional["User"] == "LAB\\Administrator"
