"""Velociraptor rows (`VELOCIRAPTOR`): one JSON row in, one event's fields out (Block 12.9).

Rules: docs/log-sources.md, "VELOCIRAPTOR". In short:

- The format is ours (SecOps has no default parser): one JSON object per row, with `Artifact`
  (the artifact's name, required), `ClientId`, `Fqdn`, `FlowId` and `_ts` beside the row's own
  columns. `read_row(text)` reads a line strictly; `row_fields(row, raw_text, received_at)` maps it.
- Time: `_ts`, else `Timestamp`, else the time Cylon received the line (marked in `additional`):
  a hunt result such as a process list has no time of its own.
- The artifact picks the type for two families: process lists -> `PROCESS_UNCATEGORIZED` (a
  process seen running, not launched); socket lists -> `NETWORK_CONNECTION`, or
  `NETWORK_UNCATEGORIZED` for a listening socket. Every other row is a `GENERIC_EVENT`.
- An endpoint row is never refused for one odd column: a mapped column whose value doesn't fit
  (a `Pid` that is not a whole number, an address that is not an address) stays in `additional`.

Built from hand-written rows (Don's card "Build both parsers now", 2026-12-13): no Velociraptor
clients run in the lab yet, so the first real rows may need fixes.
"""

import ipaddress
import re
from datetime import datetime
from typing import Any

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.common import PARSERS, to_event
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.flatten import MAX_NESTING, flatten
from hunter_killer.parsers.zeek import event_time, read_json_object, soft_ip
from hunter_killer.udm import EventType, IpProtocol, LogType, UdmEvent
from hunter_killer.udm.models import MAX_COUNT

VENDOR = "Velocidex"  # the project's own name (github.com/Velocidex)
PRODUCT = "Velociraptor"
VELOCIRAPTOR_PROGRAMS = frozenset({"velociraptor-rows"})  # the server's own log is `velociraptor`
TIME_SOURCE = "cylon_time_source"  # set to "received" when the row had no time of its own

PROCESS_LISTS = frozenset({"Windows.System.Pslist", "Linux.Sys.Pslist"})
# Each socket artifact's columns: local address, local port, remote address, remote port.
SOCKET_LISTS = {
    "Windows.Network.Netstat": ("Laddr.IP", "Laddr.Port", "Raddr.IP", "Raddr.Port"),
    "Windows.Network.NetstatEnriched": ("Laddr", "Lport", "Raddr", "Rport"),
    "Linux.Network.Netstat": ("LocalAddr", "LocalPort", "RemoteAddr", "RemotePort"),
}
SOCKET_TYPES = {"TCP": IpProtocol.TCP, "TCP6": IpProtocol.TCP, "UDP": IpProtocol.UDP}
SOCKET_TYPES |= {"UDP6": IpProtocol.UDP}
# Block 12.11: `Linux.Network.Netstat/TCP4` rows carry no `Type`; the source's name says it.
SOURCE_TYPES = {"TCP4": IpProtocol.TCP, "TCP6": IpProtocol.TCP, "UDP4": IpProtocol.UDP}
SOURCE_TYPES |= {"UDP6": IpProtocol.UDP}
# Where a socket row keeps its process: NetstatEnriched at the top, Linux under `ProcessInfo`.
PID_COLUMNS = ("Pid", "ProcessInfo.Pid")
COMMAND_COLUMNS = ("CommandLine", "ProcessInfo.CommandLine")
_DIGITS = re.compile(r"[0-9]{1,10}")  # fullmatch(): Linux.Sys.Pslist writes its Pid as text
HASHES = (("Hash.MD5", "md5"), ("Hash.SHA1", "sha1"), ("Hash.SHA256", "sha256"))
MAX_PORT = 65535

TOO_DEEP = f"Velociraptor row is nested more than {MAX_NESTING} levels"


def read_row(text: str) -> dict[str, Any]:
    """The row in `text`, or a `ParseError` saying why not."""
    row = read_json_object(text, "Velociraptor row")
    if not isinstance(row.get("Artifact"), str) or not row["Artifact"]:
        raise ParseError("not a Velociraptor row (no Artifact)")
    return row


def row_fields(row: dict[str, Any], raw_text: str, received_at: datetime) -> dict[str, Any]:
    """The UDM fields of one row. `raw_text` is the description; `received_at` is the time
    when the row gives none."""
    rest = dict(row)  # each mapped value is taken out; what is left goes to `additional`
    artifact: str = rest.pop("Artifact")
    extra: dict[str, str] = {}
    time = None
    for column in ("_ts", "Timestamp"):
        if column in rest and not _no_time(rest[column]):
            time = event_time(rest.pop(column), column)
            break
    if time is None:
        time = received_at
        extra[TIME_SOURCE] = "received"
    name = artifact.split("/", 1)[0]  # `Name/Source` names one source of an artifact
    principal: dict[str, Any] = {}
    fqdn = rest.get("Fqdn")
    if isinstance(fqdn, str) and fqdn:
        principal["hostname"] = rest.pop("Fqdn")
    fields: dict[str, Any] = {
        "metadata": {
            "event_type": EventType.GENERIC_EVENT,
            "event_timestamp": time,
            "vendor_name": VENDOR,
            "product_name": PRODUCT,
            "product_event_type": artifact,
            "description": raw_text,
        }
    }
    if name in PROCESS_LISTS:
        fields["metadata"]["event_type"] = EventType.PROCESS_UNCATEGORIZED
        _process(rest, principal)
    elif name in SOCKET_LISTS:
        _process(rest, principal)
        target: dict[str, Any] = {}
        local_ip, local_port, remote_ip, remote_port = SOCKET_LISTS[name]
        _address(rest, local_ip, local_port, principal, remote=False)
        _address(rest, remote_ip, remote_port, target, remote=True)
        connected = "ip" in target and target.get("port", 0) > 0
        fields["metadata"]["event_type"] = (
            EventType.NETWORK_CONNECTION if connected else EventType.NETWORK_UNCATEGORIZED
        )
        if target:
            fields["target"] = target
        kind = rest.get("Type")
        if isinstance(kind, str) and kind in SOCKET_TYPES:
            fields["network"] = {"ip_protocol": SOCKET_TYPES[rest.pop("Type")]}
        elif (source := artifact.partition("/")[2]) in SOURCE_TYPES:
            fields["network"] = {"ip_protocol": SOURCE_TYPES[source]}
    if principal:
        fields["principal"] = principal
    additional = flatten(rest.items(), too_deep=TOO_DEEP)
    _keep_own(additional, TIME_SOURCE)
    additional |= extra
    if additional:
        fields["additional"] = additional
    return fields


def parse_velociraptor(raw: RawLog) -> list[UdmEvent]:
    """Parse one row from `inbox/VELOCIRAPTOR/` into a list holding one `UdmEvent`."""
    if raw.log_type is not LogType.VELOCIRAPTOR:
        raise ValueError(f"parse_velociraptor got a {raw.log_type} record")  # the runner's bug
    return [to_event(raw, row_fields(read_row(raw.text), raw.text, raw.received_at))]


def _no_time(value: object) -> bool:
    """The number 0: a collection that wrote no time (Don's card "Do both", 2026-12-13). The lab's
    first real rows came with `_ts` 0 and were dated 1970, outside every hunt's time range. The
    0 itself stays in `additional`, so the row still shows what it said."""
    return not isinstance(value, bool) and isinstance(value, (int, float)) and value == 0


def _keep_own(additional: dict[str, str], name: str) -> None:
    """P12b-fix (F1): `name` is Cylon's own mark. A value the row itself gives under it is kept
    as `NAME#2` (as a syslog header clash is): the row can't fake the mark or lose its value."""
    if name in additional:
        value = additional.pop(name)
        number = 2
        while f"{name}#{number}" in additional:  # a row may hold `NAME#2` already
            number += 1
        additional[f"{name}#{number}"] = value


def _peek(rest: dict[str, Any], column: str) -> Any:  # noqa: ANN401 - any JSON value
    """A column by its dotted name: a flat key (`Laddr.IP`), else the nested path, else None."""
    if column in rest:
        return rest[column]
    value: Any = rest
    for part in column.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def _take(rest: dict[str, Any], column: str) -> None:
    """Remove a column found by `_peek`, copying each nested object on the way."""
    if column in rest:
        del rest[column]
        return
    *parents, last = column.split(".")
    parent = rest
    for key in parents:
        parent[key] = parent = dict(parent[key])  # a copy: the row itself is never changed
    del parent[last]


def _whole(value: object, top: int) -> int | None:
    """A JSON whole number from 0 to `top` (never `true`, `1.0` or text), or None."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= top:
        return None
    return value


def _number(value: object, top: int) -> int | None:
    """`_whole`, or decimal text of 1 to 10 ASCII digits (`"812"`): Linux.Sys.Pslist writes its
    `Pid` as text (Block 12.11). Other text (`"x"`, `"٣"`, `" 1"`) gives None."""
    if isinstance(value, str) and _DIGITS.fullmatch(value):
        return _whole(int(value), top)
    return _whole(value, top)


def _command(rest: dict[str, Any]) -> str | None:
    """The command line, taken out of `rest`, or None. Linux's `/proc/<pid>/cmdline` separates
    the parts with NUL characters: they become spaces, and trailing ones go (Block 12.11)."""
    for column in COMMAND_COLUMNS:
        value = _peek(rest, column)
        if isinstance(value, str) and (command := value.rstrip("\x00").replace("\x00", " ")):
            _take(rest, column)
            return command
    return None


def _text(rest: dict[str, Any], column: str) -> str | None:
    """A column's non-empty text, taken out of `rest`, or None (the value stays)."""
    value = _peek(rest, column)
    if not isinstance(value, str) or not value:
        return None
    _take(rest, column)
    return value


def _process(rest: dict[str, Any], noun: dict[str, Any]) -> None:
    """The process columns a process list (or an enriched socket list) carries."""
    process: dict[str, Any] = {}
    for column in PID_COLUMNS:
        if (number := _number(_peek(rest, column), MAX_COUNT)) is not None:
            _take(rest, column)
            process["pid"] = str(number)
            break
    if (number := _number(_peek(rest, "Ppid"), MAX_COUNT)) is not None:
        _take(rest, "Ppid")
        process["parent_process"] = {"pid": str(number)}
    if (command := _command(rest)) is not None:
        process["command_line"] = command
    file: dict[str, Any] = {}
    path = _text(rest, "Exe") or _text(rest, "Path")
    if path is not None:
        file["full_path"] = path
    for column, key in HASHES:
        if (digest := _text(rest, column)) is not None:
            file[key] = digest
    if file:
        process["file"] = file
    if process:
        noun["process"] = process
    if (user := _text(rest, "Username")) is not None:
        noun["user"] = {"userid": user}


def _address(
    rest: dict[str, Any], ip_column: str, port_column: str, noun: dict[str, Any], *, remote: bool
) -> None:
    """One end of a socket. A value that is not an address or a port stays where it is. A
    listening socket's ends are `0.0.0.0:0` or `:::0`, not places (Block 12.11): an unspecified
    address never goes to `ip`, and a remote port 0 never to `port`; they stay in `additional`."""
    address = soft_ip(_peek(rest, ip_column))
    if address is not None and not ipaddress.ip_address(address).is_unspecified:
        noun["ip"] = [address]
        _take(rest, ip_column)
    port = _whole(_peek(rest, port_column), MAX_PORT)
    if port is not None and not (remote and port == 0):
        noun["port"] = port
        _take(rest, port_column)


PARSERS[LogType.VELOCIRAPTOR] = parse_velociraptor
