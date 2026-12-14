"""The Windows Firewall packet log parser (`pfirewall.log`): one row in, one UDM event out.

Phase 12, Block 12.2. The rules are the table in docs/log-sources.md ("WINDOWS_FIREWALL"):

- The splitter (`ingest/w3c.py`) made each row `{#Fields name: value}`, every value text, plus
  `#Computer` (the machine the forwarder read it on) when the file named one. `-` is no value.
- `date` and `time` (`2026-12-13` and `09:20:01`) are the machine's local time with no zone:
  they are read in `HK_SYSLOG_TZ`, the lab's zone, as NXLog's Windows times are (Block 7.5d).
  Missing or unreadable is a `ParseError`.
- `action`: `ALLOW` and `DROP` are `ALLOW` and `BLOCK`; the word is also
  `metadata.product_event_type`. `INFO-EVENTS-LOST` (Windows dropped log rows) is a
  `GENERIC_EVENT` with the count kept in `additional["info"]`. Another word sets no action.
- `src-ip`/`src-port` are the principal, `dst-ip`/`dst-port` the target; `path` `SEND` is
  `OUTBOUND`, `RECEIVE` `INBOUND`. `NETWORK_CONNECTION` when either address is there.
- `#Computer` is `observer.hostname`: the machine whose firewall wrote the row (it may be either
  end), as the sender says. `#Sender` is `observer.ip`: the address that really sent the row to the
  relay (P12-fix), so a row that claims DC01 but came from elsewhere shows it.
- `pid` is `principal.process.pid` for `SEND` and `target.process.pid` for `RECEIVE`: it is the
  local program's.
- `protocol`: `TCP`, `UDP`, `ICMP`, `ICMPv6` by name, or a number by the table below; another
  value stays in `additional`.
- Every other column with a value goes to `additional` under its own name (`size`, `tcpflags`,
  `tcpsyn`, `tcpack`, `tcpwin`, `icmptype`, `icmpcode`, `info`). Reasons never quote a value.
"""

import json
import re
from datetime import UTC, datetime, tzinfo
from typing import Any

from hunter_killer.ingest import RawLog
from hunter_killer.ingest.w3c import COMPUTER_KEY, SENDER_KEY
from hunter_killer.parsers.common import PARSERS, to_event
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.winfields import unmapped
from hunter_killer.udm import Action, Direction, EventType, IpProtocol, LogType, UdmEvent

VENDOR = "Microsoft"
PRODUCT = "Windows Defender Firewall"
MISSING = "-"
ACTIONS = {"ALLOW": Action.ALLOW, "DROP": Action.BLOCK}
EVENTS_LOST = "INFO-EVENTS-LOST"
PATHS = {"SEND": Direction.OUTBOUND, "RECEIVE": Direction.INBOUND}
PROTOCOLS = {
    "TCP": IpProtocol.TCP,
    "UDP": IpProtocol.UDP,
    "ICMP": IpProtocol.ICMP,
    "ICMPV6": IpProtocol.ICMP6,
    "1": IpProtocol.ICMP,
    "2": IpProtocol.IGMP,
    "6": IpProtocol.TCP,
    "17": IpProtocol.UDP,
    "47": IpProtocol.GRE,
    "50": IpProtocol.ESP,
    "58": IpProtocol.ICMP6,
}
MAPPED = frozenset(
    {"date", "time", "action", "src-ip", "dst-ip", "src-port", "dst-port", "path", "pid"}
    | {COMPUTER_KEY, SENDER_KEY}
)
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_TIME = re.compile(r"[0-9]{2}:[0-9]{2}:[0-9]{2}")
_PORT = re.compile(r"[0-9]{1,5}")
_PID = re.compile(r"[0-9]{1,10}")
MAX_PORT = 65535


def parse_windows_firewall(raw: RawLog, *, tz: tzinfo = UTC) -> list[UdmEvent]:
    """Parse one `pfirewall.log` row into a list holding one `UdmEvent`."""
    if raw.log_type is not LogType.WINDOWS_FIREWALL:
        raise ValueError(f"parse_windows_firewall got a {raw.log_type} record")
    row = _load(raw.text)
    action = _value(row, "action")
    path = _value(row, "path")
    source = _value(row, "src-ip")
    target = _value(row, "dst-ip")
    connection = action != EVENTS_LOST and (source is not None or target is not None)
    fields: dict[str, Any] = {
        "metadata": {
            "event_type": EventType.NETWORK_CONNECTION if connection else EventType.GENERIC_EVENT,
            "event_timestamp": _time(row, tz),
            "vendor_name": VENDOR,
            "product_name": PRODUCT,
            "product_event_type": action,
        },
        "principal": _noun(source, _port(row, "src-port")),
        "target": _noun(target, _port(row, "dst-port")),
    }
    pid = _pid(row)
    if pid is not None and path in PATHS:
        side = "principal" if PATHS[path] is Direction.OUTBOUND else "target"
        fields[side]["process"] = {"pid": pid}
    observer: dict[str, Any] = {}
    computer, sender = row.get(COMPUTER_KEY), row.get(SENDER_KEY)
    if computer is not None:
        observer["hostname"] = computer
    if sender is not None:
        observer["ip"] = [unmapped(sender)]  # pydantic checks it is an IP address
    if observer:
        fields["observer"] = observer
    additional = {
        name: value for name, value in row.items() if name not in MAPPED and value != MISSING
    }
    network = _network(row, path, additional)
    if network:
        fields["network"] = network
    if action in ACTIONS:
        fields["security_result"] = [{"action": [ACTIONS[action]]}]
    if pid is not None and path not in PATHS:
        additional["pid"] = pid  # no side to give it to
    if path is not None and path not in PATHS:
        additional["path"] = path  # FORWARD, or a word we don't know
    if additional:
        fields["additional"] = additional
    return [to_event(raw, fields)]


def _load(text: str) -> dict[str, str]:
    """The record as a dict of text. The splitter made it so, but a parser trusts nothing."""
    try:
        row = json.loads(text)
    except (ValueError, RecursionError):
        row = None
    if not isinstance(row, dict) or not all(isinstance(v, str) for v in row.values()):
        raise ParseError("record is not a firewall log row (a JSON object of text values)")
    return row


def _value(row: dict[str, str], name: str) -> str | None:
    value = row.get(name)
    return None if value is None or value == MISSING else value


def _time(row: dict[str, str], tz: tzinfo) -> datetime:
    date, time = _value(row, "date"), _value(row, "time")
    if date is None or time is None:
        raise ParseError("the row has no date or no time")
    if not _DATE.fullmatch(date) or not _TIME.fullmatch(time):
        raise ParseError("date or time is not YYYY-MM-DD and HH:MM:SS")
    try:
        local = datetime.fromisoformat(f"{date}T{time}").replace(tzinfo=tz)
        return local.astimezone(UTC)
    except (ValueError, OverflowError):  # 2026-02-30, or a year 1 time pushed past the edge
        raise ParseError("date or time is not a real time") from None


def _port(row: dict[str, str], name: str) -> int | None:
    value = _value(row, name)
    if value is None:
        return None
    if not _PORT.fullmatch(value) or int(value) > MAX_PORT:
        raise ParseError(f"{name} is not a port number")
    return int(value)


def _pid(row: dict[str, str]) -> str | None:
    value = _value(row, "pid")
    if value is not None and not _PID.fullmatch(value):
        raise ParseError("pid is not a process ID (1 to 10 digits)")
    return value


def _noun(address: str | None, port: int | None) -> dict[str, Any]:
    noun: dict[str, Any] = {}
    if address is not None:
        noun["ip"] = [unmapped(address)]  # pydantic checks it is an IP address
    if port is not None:
        noun["port"] = port
    return noun


def _network(row: dict[str, str], path: str | None, additional: dict[str, str]) -> dict[str, Any]:
    network: dict[str, Any] = {}
    protocol = _value(row, "protocol")
    if protocol is not None:
        if protocol.upper() in PROTOCOLS:
            network["ip_protocol"] = PROTOCOLS[protocol.upper()]
            additional.pop("protocol", None)
    if path in PATHS:
        network["direction"] = PATHS[path]
    return network


PARSERS[LogType.WINDOWS_FIREWALL] = parse_windows_firewall
