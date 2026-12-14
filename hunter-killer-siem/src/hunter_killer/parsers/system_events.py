"""`task_fields` and `service_fields`: scheduled tasks, services, boot (Phase 10, Block 10.6).

Rules: docs/log-sources.md, "Scheduled tasks, services, boot". In short:

- Task Scheduler (`Microsoft-Windows-TaskScheduler/Operational`): the event ID picks the type
  (`TASK_TYPES`; any other ID is `SCHEDULED_TASK_UNCATEGORIZED`). `TaskName` is the target resource,
  `UserContext` or `UserName` the user, and a `ResultCode` in digits other than 0 means `FAIL`.
- The `System` channel: the provider AND the event ID pick the row (`SYSTEM_TYPES`), because the
  same number means other things from other providers (Kernel-General 12 is a boot, another
  provider's 12 is not). Service Control Manager's `param1` is the service's name; the DNS
  client's 1014 (Block 10.8) is a lookup that timed out.
- Like `sysmon.py` these are sub-parsers: they fill the UDM dict and mark what they used;
  everything else goes to `additional`.
"""

import re
from typing import Any

from hunter_killer.parsers.winfields import decimal_pid, put, text, use, user
from hunter_killer.udm import Action, EventType

TASK_CHANNEL = "Microsoft-Windows-TaskScheduler/Operational"

# Task Scheduler event ID -> event type (log-sources.md).
# Any other ID: SCHEDULED_TASK_UNCATEGORIZED.
TASK_TYPES: dict[int, EventType] = {
    106: EventType.SCHEDULED_TASK_CREATION,
    140: EventType.SCHEDULED_TASK_MODIFICATION,
    141: EventType.SCHEDULED_TASK_DELETION,
    142: EventType.SCHEDULED_TASK_DISABLE,
    129: EventType.PROCESS_LAUNCH,
}
TASK_PROCESS_ID = 129  # its `Path` and process ID are the task's new process

SCM = "Service Control Manager"
DNS_CLIENT = "Microsoft-Windows-DNS-Client"
STATE_CHANGE = 7036  # the state word in `param2` picks start or stop
# (provider, event ID) -> event type, for the `System` channel (log-sources.md).
SYSTEM_TYPES: dict[tuple[str, int], EventType] = {
    (SCM, 7036): EventType.SERVICE_UNSPECIFIED,  # until the state word says more
    (SCM, 7040): EventType.SERVICE_MODIFICATION,
    (SCM, 7034): EventType.SERVICE_UNSPECIFIED,
    (SCM, 7026): EventType.SERVICE_UNSPECIFIED,
    ("EventLog", 6005): EventType.STATUS_STARTUP,
    ("EventLog", 6006): EventType.STATUS_SHUTDOWN,
    ("EventLog", 6008): EventType.STATUS_SHUTDOWN,
    ("User32", 1074): EventType.STATUS_SHUTDOWN,
    ("Microsoft-Windows-Kernel-General", 12): EventType.STATUS_STARTUP,
    ("Microsoft-Windows-Kernel-General", 13): EventType.STATUS_SHUTDOWN,
    (DNS_CLIENT, 1014): EventType.NETWORK_DNS,  # Block 10.8: a lookup timed out
}
# 7036's state words, compared after casefold(). Windows writes them in English on these machines.
STATES = {"running": EventType.SERVICE_START, "stopped": EventType.SERVICE_STOP}

# A Task Scheduler result code: 1 to 10 plain digits, at most 2**32 - 1 (checked in `_failed`).
_RESULT = re.compile(r"[0-9]{1,10}")
_MOST = 2**32 - 1


def task_fields(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """Fill `fields` (the UDM dict being built) from one Task Scheduler `record`; mark what was
    used."""
    event_type = TASK_TYPES.get(event_id, EventType.SCHEDULED_TASK_UNCATEGORIZED)
    fields["metadata"]["event_type"] = event_type
    put(fields, "principal", "hostname", text(record, "Hostname"))
    put(fields, "target", "resource", "name", use(record, used, "TaskName"))
    # `or` stops at the first one found, so a `UserName` beside a `UserContext` stays in additional.
    user(fields, "principal", use(record, used, "UserContext") or use(record, used, "UserName"))
    if event_id == TASK_PROCESS_ID:
        put(fields, "target", "process", "pid", decimal_pid(record, used, "EventData.ProcessID"))
        put(fields, "target", "process", "file", "full_path", use(record, used, "Path"))
    if _failed(text(record, "ResultCode")):  # not marked used: the code stays in additional
        fields["security_result"] = [{"action": [Action.FAIL]}]


def system_type(record: dict[str, Any], event_id: int) -> EventType | None:
    """The event type when this `System` event is one of `SYSTEM_TYPES`, else None."""
    provider = text(record, "SourceName") or text(record, "ProviderName")
    return SYSTEM_TYPES.get((provider or "", event_id))


def service_fields(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """Fill `fields` from one `System` event that `system_type` knows; mark what was used."""
    event_type = system_type(record, event_id) or EventType.GENERIC_EVENT
    provider = text(record, "SourceName") or text(record, "ProviderName")
    if provider == SCM:
        if event_id == STATE_CHANGE:
            word = text(record, "param2")  # read, not used: the word stays in additional
            event_type = STATES.get((word or "").casefold(), event_type)
        name = (text(record, "param1") or "").strip()
        if name:  # a blank name is no value, and stays in additional as it was
            used.add("param1")
            put(fields, "target", "application", name)
    elif provider == DNS_CLIENT:  # 1014: the name asked for; there is no answer
        query = use(record, used, "QueryName")
        put(fields, "network", "dns", "questions", None if query is None else [{"name": query}])
    fields["metadata"]["event_type"] = event_type
    put(fields, "principal", "hostname", text(record, "Hostname"))


def _failed(code: str | None) -> bool:
    """Is this `ResultCode` a whole number in digits other than 0 (a failure)?"""
    if code is None or not _RESULT.fullmatch(code):
        return False
    return 0 < int(code) <= _MOST
