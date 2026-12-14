"""`parse_winevtlog`: one Windows event (an NXLog JSON-lines record) into a `UdmEvent`.

Phase 7, Blocks 7.5b and 7.5c. Rules: docs/log-sources.md, "WINEVTLOG". In short:

- The record text is the splitter's canonical JSON object. Anything else is a `ParseError`.
- Every record: `EventID` (a whole number 0 to 65535, as a JSON number or digits) and `EventTime`
  (ISO 8601 with a zone, or NXLog's zone-less `YYYY-MM-DD HH:MM:SS`, read in `tz`) are required.
  `vendor_name` = `Microsoft`; `product_name` = `SourceName` (or `ProviderName`);
  `product_event_type` = the event ID as text; `product_log_id` = `RecordNumber`;
  `description` = `Message`.
- `-` and empty text are Windows' "no value": never written to a UDM field.
- Ten event IDs get their own event type (the table in log-sources.md); any other event, or one
  from another channel, is a `GENERIC_EVENT` with `principal.hostname` = `Hostname`.
- Every field not used for a UDM field goes to `additional` under its own name: text as it is,
  any other JSON value as its compact JSON text (`5`, `true`, `[1,2]`); JSON null is no value.
- Logins and logouts (4624, 4625, 4634, 4647, 4648) have the sshd shape: the machine logged into
  is `target.hostname`, the source is `principal` (`IpAddress`, `IpPort`, `WorkstationName`).
  `LogonType` gives `extensions.auth.mechanism` and also stays in `additional["LogonType"]`.
  An IPv4-mapped `IpAddress` (`::ffff:203.0.113.50`) is stored as its IPv4 address (P7W-fix).
- Every other event has `principal.hostname` = `Hostname`. 4688 (a process was created): the
  parent in `principal.process`, the new program in `target.process`; Windows' hex process IDs
  (`0x1a4`) become decimal text (`"420"`). 4720 and 4726 (account created, deleted), 4728, 4732
  and 4756 (member added to a group), 1102 (Security log cleared): `principal.user` is who did it.
  7045 (`System` channel, a service was installed): `target.application` and the service's program.
- A value of the wrong kind is a `ParseError` whose reason names the field but never quotes it.
- Phase 10: an event from a Sysmon channel goes to `parsers/sysmon.py` (Block 10.2), one from a
  PowerShell channel to `parsers/powershell.py` (10.4), more Security IDs to `parsers/security.py`
  (10.5), Task Scheduler and the System channel's services and boot events to
  `parsers/system_events.py` (10.6), Defender to `parsers/defender.py` (10.7), Remote Desktop to
  `parsers/rdp.py` (10.8). A generic event gets its header `UserID` as `principal.user.windows_sid`
  (10.8). The helpers
  that read the flat field dict live in `parsers/winfields.py`, shared with the sub-parsers.
"""

import json
import re
from datetime import UTC, datetime, tzinfo
from typing import Any

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.common import PARSERS, ZONE_KEY, split_zone, to_event
from hunter_killer.parsers.defender import DEFENDER_CHANNEL, defender_fields
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.firewall import FIREWALL_CHANNEL, firewall_fields
from hunter_killer.parsers.mssql import is_sql_login, mssql_fields
from hunter_killer.parsers.powershell import POWERSHELL_CHANNELS, powershell_fields
from hunter_killer.parsers.rdp import TYPES as RDP_TYPES
from hunter_killer.parsers.rdp import rdp_fields
from hunter_killer.parsers.security import TYPES as SECURITY_TYPES
from hunter_killer.parsers.security import security_fields, subject, target_user
from hunter_killer.parsers.sysmon import SYSMON_CHANNELS, sysmon_fields
from hunter_killer.parsers.system_events import (
    TASK_CHANNEL,
    service_fields,
    system_type,
    task_fields,
)
from hunter_killer.parsers.windows_channels import TYPES as CHANNEL_TYPES
from hunter_killer.parsers.windows_channels import channel_fields
from hunter_killer.parsers.winfields import hex_pid as _pid
from hunter_killer.parsers.winfields import leftover as _additional
from hunter_killer.parsers.winfields import put as _put
from hunter_killer.parsers.winfields import text as _text
from hunter_killer.parsers.winfields import unmapped as _unmapped
from hunter_killer.parsers.winfields import use as _use
from hunter_killer.parsers.winfields import whole as _whole
from hunter_killer.udm import Action, AuthType, EventType, LogType, Mechanism, UdmEvent

VENDOR = "Microsoft"
SECURITY = "Security"
SYSTEM = "System"
MAX_EVENT_ID = 65535

# `LogonType` numbers to `extensions.auth.mechanism` (log-sources.md, "WINEVTLOG").
LOGON_TYPES = {
    2: Mechanism.INTERACTIVE,
    3: Mechanism.NETWORK,
    4: Mechanism.BATCH,
    5: Mechanism.SERVICE,
    7: Mechanism.UNLOCK,
    8: Mechanism.NETWORK_CLEAR_TEXT,
    9: Mechanism.NEW_CREDENTIALS,
    10: Mechanism.REMOTE_INTERACTIVE,
    11: Mechanism.CACHED_INTERACTIVE,
    12: Mechanism.CACHED_REMOTE_INTERACTIVE,
    13: Mechanism.CACHED_UNLOCK,
}

# The login family: event ID -> (event type, action or None).
LOGINS: dict[int, tuple[EventType, Action | None]] = {
    4624: (EventType.USER_LOGIN, Action.ALLOW),
    4625: (EventType.USER_LOGIN, Action.BLOCK),
    4634: (EventType.USER_LOGOUT, None),
    4647: (EventType.USER_LOGOUT, None),
    4648: (EventType.USER_LOGIN, Action.ALLOW),
}

# The other mapped events: (channel, event ID) -> event type (log-sources.md, "WINEVTLOG").
OTHERS: dict[tuple[str, int], EventType] = {
    (SECURITY, 4688): EventType.PROCESS_LAUNCH,
    (SECURITY, 4720): EventType.USER_CREATION,
    (SECURITY, 4726): EventType.USER_DELETION,
    (SECURITY, 4728): EventType.GROUP_MODIFICATION,
    (SECURITY, 4732): EventType.GROUP_MODIFICATION,
    (SECURITY, 4756): EventType.GROUP_MODIFICATION,
    (SECURITY, 4729): EventType.GROUP_MODIFICATION,  # Block 10.5: removed from a group
    (SECURITY, 4733): EventType.GROUP_MODIFICATION,
    (SECURITY, 4757): EventType.GROUP_MODIFICATION,
    (SECURITY, 1102): EventType.SYSTEM_AUDIT_LOG_WIPE,
    (SYSTEM, 7045): EventType.SERVICE_CREATION,
}

# Fields every record uses for metadata; they never go to `additional`.
# `ProviderName` is only NXLog's spare name for the provider: it counts as used only when there is
# no `SourceName` (Block 10.5 found 5058's own `ProviderName` data, a key storage provider, lost).
COMMON = frozenset({"EventID", "EventTime", "Hostname", "SourceName", "RecordNumber", "Message"})

_ISO = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)
_NXLOG = re.compile(r"(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2}) (?P<time>[0-9]{2}:[0-9]{2}:[0-9]{2})")
_TIME_REASON = "EventTime is not ISO 8601 with a zone or NXLog's YYYY-MM-DD HH:MM:SS"


def parse_winevtlog(raw: RawLog, *, tz: tzinfo = UTC) -> list[UdmEvent]:
    """Parse one Windows event into a list holding one `UdmEvent`.

    `tz` is the zone for NXLog's zone-less `EventTime` (the runner passes `HK_SYSLOG_TZ`).
    """
    if raw.log_type is not LogType.WINEVTLOG:
        # The runner picked the wrong parser: a bug, so not a ParseError.
        raise ValueError(f"parse_winevtlog got a {raw.log_type} record")
    return [to_event(raw, windows_fields(_load(raw.text), tz=tz))]


def windows_fields(record: dict[str, Any], *, tz: tzinfo = UTC) -> dict[str, Any]:
    """The UDM fields of one flat Windows event (`record`), before `to_event` builds the event.

    Phase 10, Block 10.3: `parse_nix_system` calls this too, for Sysmon for Linux's event XML,
    so an event reads the same whichever log type carried it.
    """
    event_id = _event_id(record)
    used = set(COMMON)
    if _text(record, "SourceName") is None:
        used.add("ProviderName")  # it named the product instead
    fields: dict[str, Any] = {"metadata": _metadata(record, event_id, tz)}
    channel = _text(record, "Channel")
    if channel in SYSMON_CHANNELS:  # Phase 10: Sysmon has a sub-parser of its own
        sysmon_fields(record, event_id, fields, used)
    elif channel in POWERSHELL_CHANNELS:  # Block 10.4
        powershell_fields(record, event_id, fields, used)
    elif channel == SECURITY and event_id in LOGINS:
        _login(record, event_id, fields, used)
    elif channel == SECURITY and event_id in SECURITY_TYPES:  # Block 10.5
        security_fields(record, event_id, fields, used)
    elif (channel, event_id) in RDP_TYPES:  # Block 10.8
        rdp_fields(record, event_id, fields, used)
    elif is_sql_login(record, event_id):  # Block 13.13: SQL Server logins (Application channel)
        mssql_fields(record, event_id, fields, used)
    elif channel == DEFENDER_CHANNEL:  # Block 10.7
        defender_fields(record, event_id, fields, used)
    elif channel == FIREWALL_CHANNEL:  # Block 12.1
        firewall_fields(record, event_id, fields, used)
    elif (channel, event_id) in CHANNEL_TYPES:  # Block 12.5: DNS Client, NTLM, WMI, BITS
        channel_fields(record, event_id, fields, used)
    elif channel == TASK_CHANNEL:  # Block 10.6
        task_fields(record, event_id, fields, used)
    elif channel == SYSTEM and system_type(record, event_id) is not None:  # Block 10.6
        service_fields(record, event_id, fields, used)
    else:
        event_type = OTHERS.get((channel or "", event_id), EventType.GENERIC_EVENT)
        fields["metadata"]["event_type"] = event_type
        _put(fields, "principal", "hostname", _text(record, "Hostname"))
        if event_type is EventType.PROCESS_LAUNCH:
            _process(record, fields, used)
        elif event_type is EventType.GROUP_MODIFICATION:
            _group(record, fields, used)
        elif event_type is EventType.SERVICE_CREATION:
            _service(record, fields, used)
        elif event_type is not EventType.GENERIC_EVENT:  # accounts and the log wipe
            subject(record, used, fields)  # with its SID and domain (Block 10.5)
            if event_type is not EventType.SYSTEM_AUDIT_LOG_WIPE:
                target_user(record, used, fields)
    if fields["metadata"]["event_type"] is EventType.GENERIC_EVENT:
        _header_sid(record, fields)  # Block 10.8
    additional = {**_additional(record, used), **fields.pop("additional", {})}
    if additional:
        fields["additional"] = additional
    return fields


def _header_sid(record: dict[str, Any], fields: dict[str, Any]) -> None:
    """A generic event's `UserID` (its header SID) -> `principal.user.windows_sid`, unless the event
    already has one. Read, not used: it stays in `additional` too (log-sources.md, Block 10.8)."""
    user = fields.get("principal", {}).get("user", {})
    if "windows_sid" not in user:
        _put(fields, "principal", "user", "windows_sid", _text(record, "UserID"))


def _load(text: str) -> dict[str, Any]:
    """The record as a dict. The splitter made it so, but a parser trusts nothing."""
    try:
        record = json.loads(text)
    except (ValueError, RecursionError):  # RecursionError: JSON nested too deep
        record = None
    if not isinstance(record, dict):
        raise ParseError("record is not a Windows event (a JSON object)")
    return record


def _event_id(record: dict[str, Any]) -> int:
    event_id = _whole(record, "EventID", MAX_EVENT_ID)
    if event_id is None:
        raise ParseError("EventID is missing")
    return event_id


def _time(record: dict[str, Any], tz: tzinfo) -> datetime:
    """`EventTime`: ISO 8601 with a zone, or NXLog's zone-less form read in `tz`."""
    text = _text(record, "EventTime")
    if text is None:
        raise ParseError("EventTime is missing")
    try:
        if _ISO.fullmatch(text):
            # The pattern keeps out the many other forms fromisoformat takes. Python 3.11+ reads
            # `Z` and any number of fraction digits (Windows writes 7), keeping 6 (microseconds).
            return datetime.fromisoformat(text)
        if match := _NXLOG.fullmatch(text):
            return datetime.fromisoformat(f"{match['date']}T{match['time']}").replace(tzinfo=tz)
    except ValueError:  # a day or hour that doesn't exist, such as month 13
        raise ParseError(_TIME_REASON) from None
    raise ParseError(_TIME_REASON)


def _metadata(record: dict[str, Any], event_id: int, tz: tzinfo) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "event_timestamp": _time(record, tz),
        "vendor_name": VENDOR,
        "product_event_type": str(event_id),
    }
    product = _text(record, "SourceName") or _text(record, "ProviderName")
    if product is not None:
        metadata["product_name"] = product
    number = _text(record, "RecordNumber")
    if number is not None:
        metadata["product_log_id"] = number
    message = _text(record, "Message")
    if message is not None:
        metadata["description"] = message
    return metadata


def _login(record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]) -> None:
    """4624, 4625, 4634, 4647, 4648: the sshd login shape (log-sources.md)."""
    event_type, action = LOGINS[event_id]
    fields["metadata"]["event_type"] = event_type
    host = _text(record, "Hostname")
    if event_id == 4648:  # explicit credentials: who used them, and where
        subject(record, used, fields)
        host = _use(record, used, "TargetServerName") or host
    _put(fields, "target", "hostname", host)
    target_user(record, used, fields)  # with its SID and domain (Block 10.5)
    address = _use(record, used, "IpAddress")
    if address is not None:
        address, zone = split_zone(address)
        _put(fields, "principal", "ip", [_unmapped(address)])
        _put(fields, "additional", ZONE_KEY, zone)
    used.add("IpPort")
    port = _whole(record, "IpPort", 65535)
    _put(fields, "principal", "port", port or None)  # 0: Windows' "no port" for local logons
    _put(fields, "principal", "hostname", _use(record, used, "WorkstationName"))
    logon_type = _whole(record, "LogonType", 2**31 - 1)  # stays in additional too
    mechanism = (
        Mechanism.MECHANISM_UNSPECIFIED
        if logon_type is None
        else LOGON_TYPES.get(logon_type, Mechanism.MECHANISM_OTHER)
    )
    fields["extensions"] = {
        "auth": {"type": AuthType.AUTHTYPE_UNSPECIFIED, "mechanism": [mechanism]}
    }
    if action is not None:
        fields["security_result"] = [{"action": [action]}]


def _process(record: dict[str, Any], fields: dict[str, Any], used: set[str]) -> None:
    """4688: who started it and the parent (`principal`), and the new program (`target`)."""
    subject(record, used, fields)
    _put(fields, "principal", "process", "pid", _pid(record, used, "ProcessId"))
    parent = _use(record, used, "ParentProcessName")
    _put(fields, "principal", "process", "file", "full_path", parent)
    _put(fields, "target", "process", "pid", _pid(record, used, "NewProcessId"))
    _put(fields, "target", "process", "file", "full_path", _use(record, used, "NewProcessName"))
    _put(fields, "target", "process", "command_line", _use(record, used, "CommandLine"))


def _group(record: dict[str, Any], fields: dict[str, Any], used: set[str]) -> None:
    """4728, 4732, 4756 (added), 4729, 4733, 4757 (removed): who changed whom; the group's name is
    `TargetUserName` in these events."""
    subject(record, used, fields)
    member = _use(record, used, "MemberName") or _use(record, used, "MemberSid")
    _put(fields, "target", "user", "userid", member)
    _put(fields, "target", "user", "windows_sid", _use(record, used, "MemberSid"))
    _put(fields, "additional", "group_name", _use(record, used, "TargetUserName"))


def _service(record: dict[str, Any], fields: dict[str, Any], used: set[str]) -> None:
    """7045: the new service's name and the program it runs."""
    _put(fields, "target", "application", _use(record, used, "ServiceName"))
    _put(fields, "target", "process", "file", "full_path", _use(record, used, "ImagePath"))


PARSERS[LogType.WINEVTLOG] = parse_winevtlog
