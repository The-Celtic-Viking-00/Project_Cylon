"""`sysmon_fields`: one Sysmon event's fields into UDM (Phase 10, Block 10.2).

Rules: docs/log-sources.md, "Sysmon, Windows and Linux". In short:

- Sysmon writes the same event IDs and field names on Windows and on Linux, so one table serves
  both. `parse_winevtlog` hands an event here when its channel is one of `SYSMON_CHANNELS`; Block
  10.3 will do the same from `parse_nix_system` for Sysmon for Linux.
- This is a *sub-parser*: it fills the UDM field dict the log type's parser is building and marks
  the raw fields it used. The log type's parser keeps the metadata it already made (time, IDs,
  product) and puts every unused field in `additional` (docs/architecture.md, "Sub-parsers").
- The event ID picks `metadata.event_type` (`TYPES`); 12 also looks at its `EventType` word.
- The acting process (`Image`, `ProcessId`, `ProcessGuid`) is `principal.process`, except: 1 (the
  parent is `principal`, the new program `target`), 5 (the ended process is `target`), and 8 and
  10 (`Source...` is `principal`, `Target...` is `target`).
- `User` (`SourceUser` in 8 and 10) is `principal.user`; `DOMAIN\\name` is split at the last `\\`.
- `Hashes` (or `Hash`) go to the event's file in lower case; other hash names to `additional`.
  Hashes that don't read as `NAME=value` pieces stay whole in `additional`, so nothing is lost.
- An all-zero process GUID is Sysmon's "unknown process" (Linux): no value, like `-`.
- A process ID must be 1 to 10 plain digits, a port 0 to 65535 (`ParseError` otherwise, naming
  the field, never quoting it); a bad address is refused by the UDM model.
"""

import re
from typing import Any

from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.winfields import put, text, unmapped, use, user, whole
from hunter_killer.udm import Action, ApplicationProtocol, Direction, EventType, IpProtocol

# The channels Sysmon writes to: Windows, and Sysmon for Linux (whose events can also arrive as
# Windows event XML). A frozenset is a set that can't be changed after it is made.
SYSMON_CHANNELS = frozenset({"Microsoft-Windows-Sysmon/Operational", "Linux-Sysmon/Operational"})

# Event ID -> event type (log-sources.md, the "By event ID" table). Any other ID: GENERIC_EVENT.
TYPES: dict[int, EventType] = {
    1: EventType.PROCESS_LAUNCH,
    2: EventType.FILE_MODIFICATION,
    3: EventType.NETWORK_CONNECTION,
    4: EventType.STATUS_UPDATE,
    5: EventType.PROCESS_TERMINATION,
    6: EventType.PROCESS_MODULE_LOAD,
    7: EventType.PROCESS_MODULE_LOAD,
    8: EventType.PROCESS_INJECTION,
    10: EventType.PROCESS_OPEN,
    11: EventType.FILE_CREATION,
    12: EventType.REGISTRY_MODIFICATION,  # refined by its EventType word, below
    13: EventType.REGISTRY_MODIFICATION,
    14: EventType.REGISTRY_MODIFICATION,
    15: EventType.FILE_CREATION,
    16: EventType.SETTING_MODIFICATION,
    17: EventType.PROCESS_UNCATEGORIZED,
    18: EventType.PROCESS_UNCATEGORIZED,
    22: EventType.NETWORK_DNS,
    23: EventType.FILE_DELETION,
    24: EventType.PROCESS_UNCATEGORIZED,
    25: EventType.PROCESS_UNCATEGORIZED,
    26: EventType.FILE_DELETION,
    27: EventType.FILE_CREATION,
    28: EventType.FILE_DELETION,
    29: EventType.FILE_CREATION,
}
# Event 12's `EventType` word; any other word (or none) stays REGISTRY_MODIFICATION.
REGISTRY_12 = {
    "CreateKey": EventType.REGISTRY_CREATION,
    "DeleteKey": EventType.REGISTRY_DELETION,
    "DeleteValue": EventType.REGISTRY_DELETION,
}
BLOCKED = frozenset({27, 28})  # Sysmon stopped the file: security_result.action = BLOCK
# Events about a file: where its path is, and that its hashes belong to `target.file`.
FILE_PATHS = {6: "ImageLoaded", 7: "ImageLoaded"}  # every other file event: TargetFilename
FILE_EVENTS = frozenset({2, 6, 7, 11, 15, 23, 26, 27, 28, 29})
PROTOCOLS = {"tcp": IpProtocol.TCP, "udp": IpProtocol.UDP}
DIRECTIONS = {"true": Direction.OUTBOUND, "false": Direction.INBOUND}
HASH_FIELDS = {"MD5": "md5", "SHA1": "sha1", "SHA256": "sha256"}  # Sysmon's name -> UDM's
ZERO_GUID = "{00000000-0000-0000-0000-000000000000}"  # Linux writes it for a parent it never saw

# Plain digits 0-9 spelled out (\d would match other scripts' digits); 10 fit any 32-bit pid.
_PID = re.compile(r"[0-9]{1,10}")
# One piece of `Hashes`: a name of letters and digits, `=`, then a value (no line breaks).
_HASH = re.compile(r"([A-Za-z0-9]+)=(.+)")
# The record type Sysmon writes before a DNS answer that is a name: `type:  5 edge.example.net`.
_ANSWER_TYPE = re.compile(r"type:[ \t]*[0-9]+[ \t]+")


def sysmon_fields(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """Fill `fields` (the UDM dict being built) from one Sysmon `record`; mark what was used."""
    event_type = TYPES.get(event_id, EventType.GENERIC_EVENT)
    if event_id == 12:
        event_type = REGISTRY_12.get(text(record, "EventType") or "", event_type)
    fields["metadata"]["event_type"] = event_type
    put(fields, "principal", "hostname", text(record, "Hostname"))
    _people_and_processes(record, event_id, fields, used)
    if event_id in FILE_EVENTS:
        path = use(record, used, FILE_PATHS.get(event_id, "TargetFilename"))
        put(fields, "target", "file", "full_path", path)
        _hashes_into(record, used, fields, fields.setdefault("target", {}).setdefault("file", {}))
    elif event_id == 3:
        _network(record, fields, used)
    elif event_id in (12, 13, 14):
        _registry(record, event_id, fields, used)
    elif event_id == 22:
        dns_query_fields(record, fields, used)
    result: dict[str, Any] = {}
    put(result, "rule_name", use(record, used, "RuleName"))
    if event_id in BLOCKED:
        result["action"] = [Action.BLOCK]
    if result:
        fields["security_result"] = [result]
    _drop_empty(fields.get("target", {}), "file")


def _people_and_processes(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """Who did it and with which process; for 1, 5, 8 and 10 also what it was done to."""
    if event_id in (8, 10):
        user(fields, "principal", use(record, used, "SourceUser"))
        user(fields, "target", use(record, used, "TargetUser"))
        put(fields, "principal", "process", _process(record, used, "Source"))
        put(fields, "target", "process", _process(record, used, "Target"))
        return
    user(fields, "principal", use(record, used, "User"))
    if event_id == 1:
        put(fields, "principal", "process", _process(record, used, "Parent"))
        new = _process(record, used, "") or {}
        _hashes_into(record, used, fields, new.setdefault("file", {}))
        if not new["file"]:
            del new["file"]
        put(fields, "target", "process", new or None)
    elif event_id == 5:
        put(fields, "target", "process", _process(record, used, ""))
    else:
        put(fields, "principal", "process", _process(record, used, ""))


def _process(record: dict[str, Any], used: set[str], prefix: str) -> dict[str, Any] | None:
    """The process whose fields start with `prefix` (`""`, `Parent`, `Source`, `Target`)."""
    process: dict[str, Any] = {}
    put(process, "pid", _pid(record, used, f"{prefix}ProcessId"))
    put(process, "command_line", use(record, used, f"{prefix}CommandLine"))
    put(process, "file", "full_path", use(record, used, f"{prefix}Image"))
    # Sysmon spells it `ProcessGuid`, but event 10 writes `SourceProcessGUID`: read either.
    guid = use(record, used, f"{prefix}ProcessGuid")
    if guid is None:
        guid = use(record, used, f"{prefix}ProcessGUID")
    if guid == ZERO_GUID:  # Sysmon's "unknown process": no value, like "-"
        guid = None
    put(process, "product_specific_process_id", None if guid is None else f"SYSMON:{guid}")
    return process or None


def _pid(record: dict[str, Any], used: set[str], name: str) -> str | None:
    """A Sysmon process ID: plain decimal digits (unlike Security's `0x1a4`)."""
    value = use(record, used, name)
    if value is not None and not _PID.fullmatch(value):
        raise ParseError(f"{name} is not a process ID (1 to 10 digits)")
    return value


def _hashes_into(
    record: dict[str, Any], used: set[str], fields: dict[str, Any], file: dict[str, Any]
) -> None:
    """`Hashes` (or `Hash`): MD5, SHA1, SHA256 into `file`, other names into `additional`.

    Read only when every piece is `NAME=value`, no name comes twice and no other name is already
    a field of the record; otherwise the text is left alone and goes to `additional` whole."""
    for name in ("Hashes", "Hash"):
        value = text(record, name)
        if value is None:
            continue
        found: dict[str, str] = {}  # upper-case name -> value
        written: dict[str, str] = {}  # upper-case name -> name as Sysmon wrote it
        for piece in value.split(","):
            match = _HASH.fullmatch(piece)
            if (
                match is None
                or match[1].upper() in found
                or (match[1].upper() not in HASH_FIELDS and match[1] in record)
            ):
                return  # unreadable, or it would overwrite a field: stays whole in additional
            found[match[1].upper()] = match[2]
            written[match[1].upper()] = match[1]
        used.add(name)
        for upper, hash_value in found.items():
            if upper in HASH_FIELDS:
                file[HASH_FIELDS[upper]] = hash_value.lower()
            else:
                put(fields, "additional", written[upper], hash_value)
        return  # only the first of the two names is read


def _network(record: dict[str, Any], fields: dict[str, Any], used: set[str]) -> None:
    """3: the source is `principal`, the destination `target`."""
    for noun, side in (("principal", "Source"), ("target", "Destination")):
        address = use(record, used, f"{side}Ip")
        put(fields, noun, "ip", None if address is None else [unmapped(address)])
        used.add(f"{side}Port")
        put(fields, noun, "port", whole(record, f"{side}Port", 65535))
    put(fields, "target", "hostname", use(record, used, "DestinationHostname"))
    for name, table, key in (
        ("Protocol", PROTOCOLS, "ip_protocol"),
        ("Initiated", DIRECTIONS, "direction"),
    ):
        value = text(record, name)
        mapped = None if value is None else table.get(value.lower())
        if mapped is not None:  # a value the table doesn't know stays in additional
            used.add(name)
            put(fields, "network", key, mapped)


def _registry(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """12 and 14: the key. 13: the key up to the last `\\`, the value's name after it, its data."""
    target = use(record, used, "TargetObject")
    if event_id == 13 and target is not None:
        key, slash, name = target.rpartition("\\")
        if slash:
            put(fields, "target", "registry", "registry_key", key or None)
            put(fields, "target", "registry", "registry_value_name", name or None)
            target = None
        put(fields, "target", "registry", "registry_value_data", use(record, used, "Details"))
    put(fields, "target", "registry", "registry_key", target)


def dns_query_fields(record: dict[str, Any], fields: dict[str, Any], used: set[str]) -> None:
    """22: the name asked, Windows' status code, and the answers. The DNS Client channel's 3006
    and 3008 have the same fields, so `windows_channels.py` uses this too (Block 12.5)."""
    put(fields, "network", "application_protocol", ApplicationProtocol.DNS)
    name = use(record, used, "QueryName")
    put(fields, "network", "dns", "questions", None if name is None else [{"name": name}])
    try:
        code = whole(record, "QueryStatus", 65535)
    except ParseError:
        code = None  # not a code: it stays in additional
    if code is not None:
        used.add("QueryStatus")
        put(fields, "network", "dns", "response_code", code)
    results = use(record, used, "QueryResults")
    answers = []
    for piece in (results or "").split(";"):
        answer = piece.strip()
        if prefix := _ANSWER_TYPE.match(answer):
            answer = answer[prefix.end() :]
        if answer:
            answers.append({"data": unmapped(answer)})
    put(fields, "network", "dns", "answers", answers or None)


def _drop_empty(noun: dict[str, Any], key: str) -> None:
    """Remove `noun[key]` when it is an empty dict (a file event with no path and no hash)."""
    if noun.get(key) == {}:
        del noun[key]
