"""`defender_fields`: Microsoft Defender Antivirus events into UDM (Phase 10, Block 10.7).

Rules: docs/log-sources.md, "Microsoft Defender Antivirus". In short:

- One channel, `Microsoft-Windows-Windows Defender/Operational`; the event ID picks the type
  (`TYPES`).
- A detection (1116, 1117) fills `security_result`: the threat's name, category and severity, and
  for 1117 what Defender did. The file is the first `file:_` resource in `Path`; the program that
  touched it and the user it ran as are `principal`.
- A scan (1000, 1001, 1002) names the user it ran as.
- Defender's data names have spaces (`Threat Name`); they are read and kept exactly so. Like
  `sysmon.py` this is a sub-parser: it fills the UDM dict and marks what it used; the rest goes to
  `additional`, including the finding's words, which stay beside their IDs.
"""

from typing import Any

from hunter_killer.parsers.winfields import put, text, use, user
from hunter_killer.udm import Action, EventType, Severity

DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"

# Event ID -> event type (log-sources.md). Any other ID: GENERIC_EVENT.
TYPES: dict[int, EventType] = {
    1116: EventType.SCAN_FILE,
    1117: EventType.SCAN_FILE,
    1000: EventType.SCAN_HOST,
    1001: EventType.SCAN_HOST,
    1002: EventType.SCAN_HOST,
    1150: EventType.STATUS_HEARTBEAT,
    1151: EventType.STATUS_HEARTBEAT,
    1152: EventType.STATUS_HEARTBEAT,
    2000: EventType.STATUS_UPDATE,
    2002: EventType.STATUS_UPDATE,
    2010: EventType.STATUS_UPDATE,
    5017: EventType.STATUS_UPDATE,
    5001: EventType.SETTING_MODIFICATION,
    5004: EventType.SETTING_MODIFICATION,
    5007: EventType.SETTING_MODIFICATION,
    5010: EventType.SETTING_MODIFICATION,
    5012: EventType.SETTING_MODIFICATION,
}
DETECTIONS = frozenset({1116, 1117})
ACTION_TAKEN = 1117  # only this one says what Defender did
SCANS = frozenset({1000, 1001, 1002})

# Defender's words, compared after casefold(), to UDM's (log-sources.md). Other words set nothing.
SEVERITIES = {
    "low": Severity.LOW,
    "moderate": Severity.MEDIUM,
    "high": Severity.HIGH,
    "severe": Severity.CRITICAL,
}
ACTIONS = {
    "quarantine": Action.QUARANTINE,
    "remove": Action.BLOCK,
    "clean": Action.BLOCK,
    "block": Action.BLOCK,
    "allow": Action.ALLOW,
}
FILE_RESOURCE = "file:_"  # how `Path` marks a file; other kinds: containerfile:_, amsi:_, webfile:_
NO_PROCESS = "unknown"  # what `Process Name` says when Defender doesn't know (after casefold)


def defender_fields(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """Fill `fields` (the UDM dict being built) from one Defender `record`; mark what was used."""
    fields["metadata"]["event_type"] = TYPES.get(event_id, EventType.GENERIC_EVENT)
    put(fields, "principal", "hostname", text(record, "Hostname"))
    if event_id in DETECTIONS:
        _detection(record, event_id, fields, used)
    elif event_id in SCANS:
        _scan(record, fields, used)


def _detection(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """1116, 1117: the finding (read, not used: its words stay beside their IDs), file, who."""
    result: dict[str, Any] = {}
    put(result, "threat_name", text(record, "Threat Name"))
    category = text(record, "Category Name")
    put(result, "category_details", None if category is None else [category])
    put(result, "severity", SEVERITIES.get((text(record, "Severity Name") or "").casefold()))
    if event_id == ACTION_TAKEN:
        action = ACTIONS.get((text(record, "Action Name") or "").casefold())
        put(result, "action", None if action is None else [action])
    if result:
        fields["security_result"] = [result]
    put(fields, "target", "file", "full_path", _first_file(text(record, "Path")))
    process = text(record, "Process Name")
    if process is not None and process.casefold() != NO_PROCESS:
        used.add("Process Name")
        put(fields, "principal", "process", "file", "full_path", process)
    user(fields, "principal", use(record, used, "Detection User"))


def _first_file(path: str | None) -> str | None:
    """The first `file:_` resource's path in Defender's `Path` (resources joined by `;`)."""
    for resource in (path or "").split(";"):
        name = resource.strip().removeprefix(FILE_RESOURCE)
        if resource.strip().startswith(FILE_RESOURCE) and name:
            return name
    return None


def _scan(record: dict[str, Any], fields: dict[str, Any], used: set[str]) -> None:
    """1000, 1001, 1002: the user the scan ran as; SID and domain only with a name."""
    name = use(record, used, "User")
    if name is None:
        return  # no name, no user: the SID and domain stay in additional
    put(fields, "principal", "user", "userid", name)
    put(fields, "principal", "user", "windows_sid", use(record, used, "SID"))
    put(fields, "principal", "administrative_domain", use(record, used, "Domain"))
