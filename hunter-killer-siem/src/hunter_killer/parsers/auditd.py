"""auditd, the Linux audit system: one record in, one event's fields out (Phase 10, Block 10.10).

Rules: docs/log-sources.md, "auditd, the Linux audit system". In short:

- A record is `[node=HOST ]type=TYPE msg=audit(SECONDS.MILLIS:SERIAL): key=value ...`. `read_record`
  reads it into a `Record`; `audit_fields` maps a `Record` to UDM fields (without the shared three
  metadata fields, which `to_event` adds).
- Records are NOT joined: each one is its own event, and `additional["audit_event_id"]` is the pivot
  that finds the others of the same action.
- Reached two ways: from `NIX_SYSTEM` when the program is one of `AUDIT_PROGRAMS` and the message is
  a record (`nix_system.py` asks `read_record`), and from `inbox/AUDITD/` (`parse_auditd`, log type
  `AUDITD`), one `audit.log` line per record.

Why a module of its own: `nix_system.py` reads the syslog header, then hands the message here; the
`AUDITD` parser reads the same records with no header. One reader serves both.

The key=value reader is one pass of plain Python, as for logfmt in `linux_programs.py`: no regex
runs on the attacker-controlled body, so nothing can backtrack.
"""

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.common import PARSERS, ZONE_KEY, split_zone, to_event
from hunter_killer.parsers.errors import ParseError
from hunter_killer.udm import Action, AuthType, EventType, LogType, UdmEvent

VENDOR = "Linux"
PRODUCT = "auditd"
# The syslog tags audit records arrive with. `audispd` is the one the lab's syslog plugin writes.
AUDIT_PROGRAMS = frozenset({"audispd", "audisp-syslog", "auditd", "audit"})

# The record head. Every part is a fixed shape with a capped length, so this can't backtrack:
# - `(?:node=(?P<node>\S{1,255}) )?` an optional `node=HOST ` (aggregated logs name the host);
# - `type=` 1 to 64 capitals, digits, `_`, `[` and `]` (an unknown type is `UNKNOWN[1334]`);
# - `msg=audit(` seconds `.` three digits of milliseconds `:` the serial `):`;
# - `(?P<body>.*)` everything after one optional space (an EOE record has nothing).
_HEAD = re.compile(
    r"(?:node=(?P<node>\S{1,255}) )?type=(?P<type>[A-Z0-9_\[\]]{1,64}) "
    r"msg=audit\((?P<seconds>[0-9]{1,12})\.(?P<millis>[0-9]{3}):(?P<serial>[0-9]{1,20})\):"
    r" ?(?P<body>.*)",
    re.ASCII | re.DOTALL,
)
# What auditd hex-encodes when the text has a space, a quote or a control character (only when
# the value is written WITHOUT quotes). An EXECVE's `aN` arguments are added in `_decode`.
_ENCODED = frozenset({"proctitle", "cmd", "acct", "comm", "exe", "cwd", "name", "key", "data"})
_HEX = re.compile(r"(?:[0-9A-F]{2})+", re.ASCII)
_ARGUMENT = re.compile(r"a[0-9]{1,7}", re.ASCII)  # an EXECVE argument: a0, a1, ...
_PID = re.compile(r"[0-9]{1,10}", re.ASCII)
SEPARATOR = "\x1d"  # the byte before the ENRICHED names (rsyslog turns it into a space)
UNSET_IDS = frozenset({"4294967295", "-1", "unset"})  # a login uid that was never set

# The syscalls that start a program, by `arch` (from the kernel's syscall tables), when the
# record has no enriched `SYSCALL=` name: x86_64, aarch64, i386.
_EXEC_SYSCALLS = {
    "c000003e": frozenset({"59", "322"}),
    "c00000b7": frozenset({"221", "281"}),
    "40000003": frozenset({"11", "358"}),
}
_EXEC_NAMES = frozenset({"execve", "execveat"})

# Record type -> event type, for the types read the same simple way (user-space records).
USER_SPACE_TYPES = {
    "USER_CMD": EventType.PROCESS_LAUNCH,
    "USER_AUTH": EventType.USER_LOGIN,
    "USER_LOGIN": EventType.USER_LOGIN,
    "ADD_USER": EventType.USER_CREATION,
    "DEL_USER": EventType.USER_DELETION,
    "ADD_GROUP": EventType.GROUP_CREATION,
    "DEL_GROUP": EventType.GROUP_DELETION,
    "USER_CHAUTHTOK": EventType.USER_CHANGE_PASSWORD,
    "SERVICE_START": EventType.SERVICE_START,
    "SERVICE_STOP": EventType.SERVICE_STOP,
}
OTHER_TYPES = {
    "CONFIG_CHANGE": EventType.SETTING_MODIFICATION,
    "DAEMON_START": EventType.STATUS_STARTUP,
    "DAEMON_END": EventType.STATUS_SHUTDOWN,
    "PROCTITLE": EventType.PROCESS_UNCATEGORIZED,
    "EXECVE": EventType.PROCESS_LAUNCH,
}
LOGIN_TYPES = frozenset({"USER_AUTH", "USER_LOGIN"})
RESULTS = {"success": Action.ALLOW, "1": Action.ALLOW, "failed": Action.BLOCK, "0": Action.BLOCK}
SUCCESS = {"yes": Action.ALLOW, "no": Action.BLOCK}
NO_VALUE = "?"  # auditd's "unknown" (hostname=? addr=? terminal=?)


@dataclass(frozen=True, slots=True)
class Record:
    """One audit record: its head, and its key=values in the order they were first seen."""

    type: str
    time: datetime
    event_id: str  # SECONDS.MILLIS:SERIAL
    node: str | None
    values: dict[str, str]


def read_record(message: str) -> Record | None:
    """The record in `message`, or None when it does not start with a record head.

    A head with a time Python can't hold (year past 9999) is a `ParseError`.
    """
    if not (head := _HEAD.fullmatch(message)):
        return None
    try:
        time = datetime.fromtimestamp(int(head["seconds"]), UTC)
    except (OverflowError, OSError, ValueError):  # past year 9999, or the platform's limit
        raise ParseError("audit record time is out of range") from None
    time += timedelta(milliseconds=int(head["millis"]))
    record_type = head["type"]
    values = _pairs(head["body"])
    inner = values.pop("msg", None)
    if inner is not None:  # a user-space record: msg='op=... acct=... res=success'
        for key, value in _pairs(_unquote(inner)).items():
            values.setdefault(key if key not in values else f"msg.{key}", value)
    return Record(
        type=record_type,
        time=time,
        event_id=f"{head['seconds']}.{head['millis']}:{head['serial']}",
        node=head["node"],
        values=_decode(record_type, values),
    )


def _pairs(text: str) -> dict[str, str]:
    """`a=1 b="two" c='x=y'` -> {"a": "1", "b": '"two"', "c": "'x=y'"}: one pass, first key wins.

    Quotes are KEPT on the value here, so `_decode` can tell a quoted value (never hex) from a bare
    one; `_decode` takes them off. A word with no `=` is skipped. Spaces and the 0x1D byte separate.
    """
    values: dict[str, str] = {}
    index, size = 0, len(text)
    while index < size:
        while index < size and text[index] in f" {SEPARATOR}":
            index += 1
        start = index
        while index < size and text[index] not in f" ={SEPARATOR}":
            index += 1
        key = text[start:index]
        if index >= size or text[index] != "=":
            continue  # a bare word, or the end
        index += 1  # past "="
        start = index
        if index < size and text[index] in "\"'":
            end = text.find(text[index], index + 1)  # auditd never escapes inside quotes
            index = size if end == -1 else end + 1
        else:
            while index < size and text[index] not in f" {SEPARATOR}":
                index += 1
        if key and key not in values:
            values[key] = text[start:index]
    return values


def _unquote(value: str) -> str:
    """`"x"` or `'x'` -> `x`; an opening quote with no end (a cut record) loses just that quote."""
    if value[:1] not in ("'", '"'):
        return value
    return value[1:-1] if len(value) >= 2 and value[-1] == value[0] else value[1:]  # noqa: PLR2004


def _decode(record_type: str, values: dict[str, str]) -> dict[str, str]:
    """Take quotes off, and decode the hex values auditd encoded (log-sources.md, "Values")."""
    out: dict[str, str] = {}
    for key, value in values.items():
        if value[:1] in ("'", '"'):  # quoted: read as written, never hex
            out[key] = _unquote(value)
            continue
        encoded = key in _ENCODED or (record_type == "EXECVE" and _is_argument(key))
        out[key] = _unhex(value) if encoded and _HEX.fullmatch(value) else value
    return out


def _is_argument(key: str) -> bool:
    """`a0`, `a12`, or a piece of a long one, `a1[0]`."""
    name, bracket, rest = key.partition("[")
    if bracket and not (rest.endswith("]") and rest[:-1].isascii() and rest[:-1].isdigit()):
        return False
    return _ARGUMENT.fullmatch(name) is not None


def _unhex(value: str) -> str:
    """Hex text -> the text it encodes; NUL bytes (between arguments) become spaces."""
    return bytes.fromhex(value).decode("utf-8", errors="replace").replace("\x00", " ")


# --- mapping -------------------------------------------------------------------------------------


def audit_fields(record: Record) -> dict[str, Any]:
    """The UDM fields of one record (the host from `node=` is left to the caller)."""
    values = dict(record.values)  # every value we do not map is kept in additional
    fields: dict[str, Any] = {
        "metadata": {
            "event_type": EventType.GENERIC_EVENT,
            "event_timestamp": record.time,
            "product_event_type": record.type,
            "vendor_name": VENDOR,
            "product_name": PRODUCT,
        }
    }
    principal: dict[str, Any] = {}
    target: dict[str, Any] = {}
    login = record.type in LOGIN_TYPES
    if not login and (actor := _actor(values)) is not None:
        principal["user"] = {"userid": actor}
    if record.type == "SYSCALL" and _is_exec(values):
        fields["metadata"]["event_type"] = EventType.PROCESS_LAUNCH
        _process(target, values, "pid", "exe")
        _process(principal, values, "ppid", None)
        if (action := SUCCESS.get(values.get("success", ""))) is not None:
            fields["security_result"] = [{"action": [action]}]
    else:
        event_type = USER_SPACE_TYPES.get(record.type) or OTHER_TYPES.get(record.type)
        if event_type is not None:
            fields["metadata"]["event_type"] = event_type
        # The program that wrote the record. A login's runs ON the machine logged in to: target.
        _process(target if login else principal, values, "pid", "exe")
        if record.type in USER_SPACE_TYPES:
            _user_space(record.type, values, fields, principal, target)
        elif record.type == "EXECVE":
            if (line := _command_line(values)) is not None:
                target["process"] = {"command_line": line}
        elif record.type == "PROCTITLE" and values.get("proctitle"):
            target["process"] = {"command_line": values.pop("proctitle")}
    for noun, parts in (("principal", principal), ("target", target)):
        if parts:
            fields[noun] = parts
    additional = {key: value for key, value in values.items() if value}
    additional["audit_event_id"] = record.event_id
    fields["additional"] = additional
    return fields


def _actor(values: dict[str, str]) -> str | None:
    """Who did it: the login user (AUID), or else the user the process ran as (UID)."""
    for name, number in (("AUID", "auid"), ("UID", "uid")):
        for value in (values.get(name), values.get(number)):
            if value and value not in UNSET_IDS:
                return value
    return None


def _is_exec(values: dict[str, str]) -> bool:
    if (name := values.get("SYSCALL")) is not None:
        return name in _EXEC_NAMES
    return values.get("syscall", "") in _EXEC_SYSCALLS.get(values.get("arch", ""), frozenset())


def _process(noun: dict[str, Any], values: dict[str, str], pid: str, exe: str | None) -> None:
    """Move a decimal `pid` and an `exe` path from `values` into `noun.process`."""
    process: dict[str, Any] = noun.setdefault("process", {})
    if _PID.fullmatch(values.get(pid, "")):
        process["pid"] = values.pop(pid)
    if exe is not None and (path := values.get(exe)) and path not in {NO_VALUE, "(null)"}:
        process["file"] = {"full_path": values.pop(exe)}
    if not process:
        del noun["process"]


def _command_line(values: dict[str, str]) -> str | None:
    """An EXECVE's `a0 a1 ...` joined by spaces; a long argument is rebuilt from `aN[0]`, ..."""
    count = values.get("argc", "")
    if not _PID.fullmatch(count):
        return None
    arguments: list[str] = []
    # A record holds at most as many arguments as it has values: never loop to a forged argc.
    for number in range(min(int(count), len(values))):
        name = f"a{number}"
        if name in values:
            arguments.append(values.pop(name))
            continue
        pieces: list[str] = []
        while (piece := f"{name}[{len(pieces)}]") in values:
            pieces.append(values.pop(piece))
        if not pieces:
            break  # a gap: the record was cut
        arguments.append("".join(pieces))
    return " ".join(arguments) if arguments else None


def _user_space(
    record_type: str,
    values: dict[str, str],
    fields: dict[str, Any],
    principal: dict[str, Any],
    target: dict[str, Any],
) -> None:
    """The fields of the user-space types (PAM, sudo, shadow-utils, systemd)."""
    if (action := RESULTS.get(values.get("res", ""))) is not None:
        fields["security_result"] = [{"action": [action]}]
    account = values.get("acct")
    account = None if account in (None, "", NO_VALUE) else account
    if record_type == "USER_CMD":
        if command := values.pop("cmd", None):
            target["process"] = {"command_line": command}
    elif record_type in LOGIN_TYPES:
        if account is not None:
            target["user"] = {"userid": values.pop("acct")}
        _remote(values, principal)
        fields["extensions"] = {"auth": {"type": AuthType.AUTHTYPE_UNSPECIFIED}}
    elif record_type in ("ADD_GROUP", "DEL_GROUP"):
        if account is not None:
            values["group_name"] = values.pop("acct")
    elif record_type in ("SERVICE_START", "SERVICE_STOP"):
        if unit := values.pop("unit", None):
            target["application"] = unit
    elif account is not None:  # ADD_USER, DEL_USER, USER_CHAUTHTOK
        target["user"] = {"userid": values.pop("acct")}
    elif record_type in ("ADD_USER", "DEL_USER") and values.get("id"):
        target["user"] = {"userid": values["id"]}


def _remote(values: dict[str, str], principal: dict[str, Any]) -> None:
    """A login's `addr` -> principal.ip (an IP only) and `hostname` -> principal.hostname."""
    address = values.get("addr", "")
    # A link-local IPv6 address with a zone (fe80::1%eth0): the address goes to principal.ip, the
    # zone to additional, as for sshd (P3-fix). UDM's ip fields refuse the zone.
    plain, zone = split_zone(address)
    try:
        principal["ip"] = [str(ipaddress.ip_address(plain))]
    except ValueError:  # `?`, empty, or a name: stays in additional
        pass
    else:  # runs only when the try worked
        values.pop("addr")
        if zone is not None:
            values[ZONE_KEY] = zone
    host = values.get("hostname", "")
    if host and host != NO_VALUE:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            principal["hostname"] = values.pop("hostname")


# --- the AUDITD log type: audit.log lines from inbox/AUDITD/ -------------------------------------


def parse_auditd(raw: RawLog) -> list[UdmEvent]:
    """Parse one `audit.log` line (no syslog header) into a list holding one `UdmEvent`."""
    if raw.log_type is not LogType.AUDITD:
        raise ValueError(f"parse_auditd got a {raw.log_type} record")  # the runner's bug
    record = read_record(raw.text)
    if record is None:
        raise ParseError("not an audit record (type=... msg=audit(...):)")
    fields = audit_fields(record)
    add_host(fields, record.node)
    fields["metadata"]["description"] = raw.text
    return [to_event(raw, fields)]


def add_host(fields: dict[str, Any], host: str | None) -> None:
    """Put the record's host where it belongs, unless a host is there already (first one wins).

    Logins happen ON that machine: target. Every other record was written by it: principal.
    """
    if host is None:
        return
    side = "target" if fields["metadata"]["event_type"] is EventType.USER_LOGIN else "principal"
    fields.setdefault(side, {}).setdefault("hostname", host)


PARSERS[LogType.AUDITD] = parse_auditd
