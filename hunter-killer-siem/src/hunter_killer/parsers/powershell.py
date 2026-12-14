"""`powershell_fields`: one PowerShell event's fields into UDM (Phase 10, Block 10.4).

Rules: docs/log-sources.md, "PowerShell". In short:

- Two channels: `Microsoft-Windows-PowerShell/Operational` (4103, 4104, 4105, 4106, 4100) and the
  classic `Windows PowerShell` (400, 403, 600, 800). The event ID picks the event type (`TYPES`).
- Who and how: the host application (the command line that started PowerShell) and the user come
  from `ContextInfo` (`Name = value` lines) or from the classic events' `Name=value` text. Those
  texts are read line by line, and **the first line with a name wins**, so a command that holds a
  fake `HostApplication=` line can't replace the real one.
- The classic text sits at a fixed place in the unnamed `Data` list (Microsoft's templates): never
  the first item of 800, which is the command itself and can hold anything.
- Cylon's own forwarder (`C:\\ProgramData\\Cylon\\forward.ps1`) is labeled
  `additional["cylon_forwarder"] = "true"`, never dropped (build-plan decision 10.4).
- Like `sysmon.py` this is a sub-parser: it fills the UDM dict and marks what it used; everything
  else goes to `additional`, so the whole `ContextInfo`, `ScriptBlockText` and `Data` are kept.
"""

from typing import Any

from hunter_killer.parsers.winfields import put, text, use
from hunter_killer.parsers.winfields import user as split_user
from hunter_killer.udm import EventType, Severity

OPERATIONAL = "Microsoft-Windows-PowerShell/Operational"
CLASSIC = "Windows PowerShell"
POWERSHELL_CHANNELS = frozenset({OPERATIONAL, CLASSIC})

# (channel, event ID) -> event type (log-sources.md, the PowerShell table). Others: GENERIC_EVENT.
TYPES: dict[tuple[str, int], EventType] = {
    (OPERATIONAL, 4103): EventType.PROCESS_UNCATEGORIZED,
    (OPERATIONAL, 4104): EventType.PROCESS_UNCATEGORIZED,
    (OPERATIONAL, 4105): EventType.PROCESS_UNCATEGORIZED,
    (OPERATIONAL, 4106): EventType.PROCESS_UNCATEGORIZED,
    (OPERATIONAL, 4100): EventType.PROCESS_UNCATEGORIZED,
    (CLASSIC, 400): EventType.STATUS_STARTUP,
    (CLASSIC, 403): EventType.STATUS_SHUTDOWN,
    (CLASSIC, 600): EventType.STATUS_UPDATE,
    (CLASSIC, 800): EventType.PROCESS_UNCATEGORIZED,
}
ERROR_ID = 4100  # an error: security_result.severity = ERROR
SCRIPT_BLOCK_ID = 4104  # its `Path` is the script's file
# Where the classic `Name=value` text is in the unnamed `Data` list, counted from 0.
DETAILS_AT = {400: 2, 403: 2, 600: 2, 800: 1}
FORWARDER = "c:\\programdata\\cylon\\forward.ps1"  # compared after casefold(), so any case matches
TAB_AS_TEXT = "#011"  # how rsyslog writes a tab it received (control characters escaped)


def powershell_fields(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """Fill `fields` (the UDM dict being built) from one PowerShell `record`; mark what was used."""
    channel = text(record, "Channel") or ""
    fields["metadata"]["event_type"] = TYPES.get((channel, event_id), EventType.GENERIC_EVENT)
    put(fields, "principal", "hostname", text(record, "Hostname"))
    # The SID the session runs as; not marked used, so it stays in additional too.
    put(fields, "principal", "user", "windows_sid", text(record, "UserID"))
    if channel == OPERATIONAL:
        names = _context_info(text(record, "ContextInfo"))  # also kept whole in additional
        application, user = names.get("Host Application"), names.get("User")
    else:
        names = _details(record.get("Data"), DETAILS_AT.get(event_id))
        application, user = names.get("HostApplication"), names.get("UserId")
    put(fields, "principal", "process", "command_line", application)
    split_user(fields, "principal", user)  # DOMAIN\name, cut at the last "\"
    path = use(record, used, "Path") if event_id == SCRIPT_BLOCK_ID else None
    put(fields, "target", "file", "full_path", path)
    if event_id == ERROR_ID and channel == OPERATIONAL:
        fields["security_result"] = [{"severity": Severity.ERROR}]
    if _is_forwarder(application) or _is_forwarder(path, whole=True):
        put(fields, "additional", "cylon_forwarder", "true")


def _context_info(value: str | None) -> dict[str, str]:
    """`ContextInfo`'s `Name = value` lines; the first line with a name wins, empty is no value."""
    names: dict[str, str] = {}
    for line in (value or "").split("\n"):
        name, equals, rest = line.partition(" = ")
        name, rest = name.strip(), rest.strip()
        if equals and name and rest and name not in names:
            names[name] = rest
    return names


def _details(data: Any, place: int | None) -> dict[str, str]:  # noqa: ANN401 - any JSON value
    """The classic events' `Name=value` text, from its fixed place in the `Data` list."""
    if place is None or not isinstance(data, list) or len(data) <= place:
        return {}
    item = data[place]
    if not isinstance(item, str):
        return {}
    names: dict[str, str] = {}
    for line in item.split("\n"):
        # A tab, or `#011` when the line came through rsyslog, starts each line.
        line = line.lstrip(" \t").removeprefix(TAB_AS_TEXT)  # noqa: PLW2901 - the line, cleaned
        name, equals, rest = line.partition("=")
        rest = rest.strip()
        if equals and rest and name not in names:
            names[name] = rest
    return names


def _is_forwarder(value: str | None, *, whole: bool = False) -> bool:
    """Does `value` name Cylon's forwarder script? `whole`: it must be the path itself."""
    if value is None:
        return False
    folded = value.casefold()
    return folded == FORWARDER if whole else FORWARDER in folded
