"""Tests for scheduled tasks, services and boot events: Phase 10, Block 10.6.

Rules: docs/log-sources.md, "Scheduled tasks, services, boot". The sample file
(tests/samples/WINEVTLOG/tasks_services.xml) proves the real lines; these tests check the edges one
at a time.
"""

from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.winevtlog import parse_winevtlog
from hunter_killer.udm import Action, EventType, LogType, UdmEvent, canonical_json

T = datetime(2026, 12, 13, 5, 0, tzinfo=UTC)
TASK = {
    "EventTime": "2026-12-13T03:00:00Z",
    "Hostname": "WS01",
    "SourceName": "Microsoft-Windows-TaskScheduler",
    "Channel": "Microsoft-Windows-TaskScheduler/Operational",
    "RecordNumber": "9",
    "UserID": "S-1-5-18",
    "EventID": "106",
    "TaskName": "\\Updater",
    "UserContext": "LAB\\jdoe",
}
SERVICE = {
    "EventTime": "2026-12-13T03:00:00Z",
    "Hostname": "WS01",
    "SourceName": "Service Control Manager",
    "Channel": "System",
    "RecordNumber": "10",
    "EventID": "7036",
    "param1": "Print Spooler",
    "param2": "stopped",
}


def _raw(fields: dict[str, Any]) -> RawLog:
    return RawLog(
        text=canonical_json(fields),
        log_type=LogType.WINEVTLOG,
        source_file="tasks.xml",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _parse(base: dict[str, Any], **changes: Any) -> UdmEvent:  # noqa: ANN401
    """`base` with some fields changed; None removes the field."""
    fields = {k: v for k, v in {**base, **changes}.items() if v is not None}
    [event] = parse_winevtlog(_raw(fields))
    return event


def _actions(event: UdmEvent) -> list[Action]:
    return [action for result in event.security_result for action in result.action]


# --- Task Scheduler: which type -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("event_id", "expected"),
    [
        ("106", EventType.SCHEDULED_TASK_CREATION),
        ("140", EventType.SCHEDULED_TASK_MODIFICATION),
        ("141", EventType.SCHEDULED_TASK_DELETION),
        ("142", EventType.SCHEDULED_TASK_DISABLE),
        ("129", EventType.PROCESS_LAUNCH),
        ("100", EventType.SCHEDULED_TASK_UNCATEGORIZED),
        ("201", EventType.SCHEDULED_TASK_UNCATEGORIZED),
        ("4698", EventType.SCHEDULED_TASK_UNCATEGORIZED),  # Security's ID means nothing here
    ],
)
def test_the_task_event_id_picks_the_type(event_id: str, expected: EventType) -> None:
    event = _parse(TASK, EventID=event_id)
    assert event.metadata.event_type is expected
    assert event.principal.hostname == "WS01"


def test_the_task_name_is_the_target_resource() -> None:
    event = _parse(TASK)
    assert event.target.resource is not None
    assert event.target.resource.name == "\\Updater"
    assert "TaskName" not in event.additional


def test_the_task_channel_alone_decides() -> None:
    # A task event ID from another channel is not read as a task.
    event = _parse(TASK, Channel="Application")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.target.resource is None
    assert event.additional["TaskName"] == "\\Updater"


# --- Task Scheduler: who -------------------------------------------------------------------------


def test_user_context_is_split_at_the_last_backslash() -> None:
    event = _parse(TASK, UserContext="NT AUTHORITY\\SYSTEM")
    assert event.principal.user is not None
    assert event.principal.user.userid == "SYSTEM"
    assert event.principal.administrative_domain == "NT AUTHORITY"
    assert "UserContext" not in event.additional

    deep = _parse(TASK, UserContext="A\\B\\c")
    assert deep.principal.user is not None
    assert deep.principal.user.userid == "c"
    assert deep.principal.administrative_domain == "A\\B"


def test_a_user_without_a_domain_has_no_domain() -> None:
    event = _parse(TASK, UserContext="(default user)")
    assert event.principal.user is not None
    assert event.principal.user.userid == "(default user)"
    assert event.principal.administrative_domain is None


def test_user_name_is_read_when_there_is_no_user_context() -> None:
    event = _parse(TASK, EventID="141", UserContext=None, UserName="LAB\\alice")
    assert event.principal.user is not None
    assert event.principal.user.userid == "alice"
    assert event.principal.administrative_domain == "LAB"


def test_user_context_wins_and_user_name_is_kept() -> None:
    event = _parse(TASK, UserName="LAB\\alice")
    assert event.principal.user is not None
    assert event.principal.user.userid == "jdoe"
    assert event.additional["UserName"] == "LAB\\alice"


def test_the_header_sid_is_not_the_task_user() -> None:
    event = _parse(TASK)
    assert event.principal.user is not None
    assert event.principal.user.windows_sid is None
    assert event.additional["UserID"] == "S-1-5-18"


# --- Task Scheduler: ResultCode -------------------------------------------------------------------


@pytest.mark.parametrize("code", ["2147943568", "1", "4294967295", 5])
def test_a_result_code_other_than_zero_is_a_failure(code: str | int) -> None:
    event = _parse(TASK, EventID="101", ResultCode=code)
    assert _actions(event) == [Action.FAIL]
    assert event.additional["ResultCode"] == str(code)  # the code says why: kept


@pytest.mark.parametrize(
    "code", ["0", "00", "0x80070490", "-1", " 5", "4294967296", "12345678901", "٥", "9" * 5000]
)
def test_zero_or_another_form_sets_no_action(code: str) -> None:
    event = _parse(TASK, EventID="101", ResultCode=code)
    assert event.security_result == []
    assert event.additional["ResultCode"] == code


# --- Task Scheduler: 129, the task's process ------------------------------------------------------


def test_129_gives_the_process() -> None:
    event = _parse(
        TASK,
        EventID="129",
        UserContext=None,
        Path="%SystemRoot%\\System32\\dsregcmd.exe",
        **{"EventData.ProcessID": "4708", "ProcessID": "1684"},
    )
    assert event.target.process is not None
    assert event.target.process.pid == "4708"
    assert event.target.process.file is not None
    assert event.target.process.file.full_path == "%SystemRoot%\\System32\\dsregcmd.exe"
    assert event.additional["ProcessID"] == "1684"  # the Task Scheduler's own process
    assert "Path" not in event.additional


def test_a_bad_129_process_id_is_an_error() -> None:
    with pytest.raises(ParseError, match="EventData.ProcessID is not a process ID"):
        _parse(TASK, EventID="129", **{"EventData.ProcessID": "0x1124"})


def test_path_is_only_read_for_129() -> None:
    event = _parse(TASK, Path="C:\\x.exe", **{"EventData.ProcessID": "5"})
    assert event.target.process is None
    assert event.additional["Path"] == "C:\\x.exe"
    assert event.additional["EventData.ProcessID"] == "5"


# --- Services ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("word", "expected"),
    [
        ("running", EventType.SERVICE_START),
        ("Running", EventType.SERVICE_START),
        ("STOPPED", EventType.SERVICE_STOP),
        ("paused", EventType.SERVICE_UNSPECIFIED),
        ("stopped ", EventType.SERVICE_UNSPECIFIED),  # only the case is ignored
        (None, EventType.SERVICE_UNSPECIFIED),
    ],
)
def test_7036_reads_the_state_word(word: str | None, expected: EventType) -> None:
    event = _parse(SERVICE, param2=word)
    assert event.metadata.event_type is expected
    assert event.target.application == "Print Spooler"
    assert event.additional.get("param2") == word  # the word stays


@pytest.mark.parametrize(
    ("event_id", "expected"),
    [
        ("7040", EventType.SERVICE_MODIFICATION),
        ("7034", EventType.SERVICE_UNSPECIFIED),
        ("7026", EventType.SERVICE_UNSPECIFIED),
    ],
)
def test_other_service_events(event_id: str, expected: EventType) -> None:
    event = _parse(SERVICE, EventID=event_id)
    assert event.metadata.event_type is expected
    assert event.target.application == "Print Spooler"
    assert "param1" not in event.additional
    assert event.additional["param2"] == "stopped"  # 7040's old start type, 7034's count


def test_the_service_name_loses_its_spaces_and_line_ends() -> None:
    event = _parse(SERVICE, EventID="7026", param1="\r\n dam \n")
    assert event.target.application == "dam"


def test_a_blank_service_name_is_no_value_and_is_kept() -> None:
    event = _parse(SERVICE, param1=" \n")
    assert event.target.application is None
    assert event.additional["param1"] == " \n"


def test_7045_is_unchanged() -> None:
    event = _parse(SERVICE, EventID="7045", param1=None, param2=None, ServiceName="evil")
    assert event.metadata.event_type is EventType.SERVICE_CREATION
    assert event.target.application == "evil"


# --- Boot and shutdown ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("provider", "event_id", "expected"),
    [
        ("EventLog", "6005", EventType.STATUS_STARTUP),
        ("EventLog", "6006", EventType.STATUS_SHUTDOWN),
        ("EventLog", "6008", EventType.STATUS_SHUTDOWN),
        ("User32", "1074", EventType.STATUS_SHUTDOWN),
        ("Microsoft-Windows-Kernel-General", "12", EventType.STATUS_STARTUP),
        ("Microsoft-Windows-Kernel-General", "13", EventType.STATUS_SHUTDOWN),
    ],
)
def test_boot_and_shutdown(provider: str, event_id: str, expected: EventType) -> None:
    event = _parse(SERVICE, SourceName=provider, EventID=event_id)
    assert event.metadata.event_type is expected
    assert event.principal.hostname == "WS01"
    assert event.target.application is None  # param1 is not a service here
    assert event.additional["param1"] == "Print Spooler"


@pytest.mark.parametrize(
    ("provider", "event_id"),
    [
        ("Microsoft-Windows-UserModePowerService", "12"),  # the same ID from another provider
        ("EventLog", "7036"),
        ("Service Control Manager", "6005"),
        ("service control manager", "7036"),  # the provider's name is matched exactly
    ],
)
def test_the_provider_and_the_id_both_decide(provider: str, event_id: str) -> None:
    event = _parse(SERVICE, SourceName=provider, EventID=event_id)
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.target.application is None
    assert event.additional["param1"] == "Print Spooler"


def test_a_system_event_from_another_channel_is_generic() -> None:
    event = _parse(SERVICE, Channel="Application")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.target.application is None


def test_nxlog_provider_name_is_read_when_there_is_no_source_name() -> None:
    event = _parse(SERVICE, SourceName=None, ProviderName="Service Control Manager")
    assert event.metadata.event_type is EventType.SERVICE_STOP
    assert event.metadata.product_name == "Service Control Manager"
