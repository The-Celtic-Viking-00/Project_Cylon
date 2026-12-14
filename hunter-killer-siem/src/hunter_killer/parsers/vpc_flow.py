"""The AWS VPC Flow Logs parser: one flow record (canonical JSON text) in, one UDM event out.

Phase 7, Block 7.2b. The rules are the table in docs/log-sources.md ("AWS_VPC_FLOW"):

- The splitter (`ingest/vpcflow.py`) made each record `{header name: value}`, every value text.
  `-` means "no value": that field is left out, never 0 or "".
- **Event type:** `NETWORK_CONNECTION`; `GENERIC_EVENT` when both `srcaddr` and `dstaddr` are
  missing (as Google's parser does).
- `start` (whole seconds since 1970, 1 to 11 digits) is `metadata.event_timestamp`. Missing or
  unreadable is a `ParseError`: an event with no time can't be found by a search.
- `srcaddr`/`srcport` are the principal, `dstaddr`/`dstport` the target. For ICMP and ICMP6 the
  ports are left out (AWS writes 0: ICMP has no ports).
- `protocol` (a number) becomes `network.ip_protocol` by the table in docs/udm-subset.md; any
  other number is `UNKNOWN_IP_PROTOCOL`, with the number kept in `additional["protocol"]`.
- `bytes`/`packets` are `network.sent_bytes`/`sent_packets`: each record is one direction of a
  flow, counted as its source sent it.
- `action`: `ACCEPT` is `ALLOW`, `REJECT` is `BLOCK`, `-` is no `security_result`; anything else
  is a `ParseError`. `flow-direction`: `ingress` is `INBOUND`, `egress` is `OUTBOUND`; any other
  value stays in `additional`.
- Phase 12, Block 12.3 (version 5 fields): `pkt-srcaddr`/`pkt-dstaddr`, the addresses in the
  packet, go to `intermediary.ip` when they differ from `srcaddr`/`dstaddr` (Google's choice: the
  other end of a NAT hop); equal ones add nothing. `instance-id` is the instance whose interface
  logged the flow: `principal.resource` on `egress`, `target.resource` on `ingress`
  (`VIRTUAL_MACHINE`); with no direction it stays in `additional`.
- Every other column with a value goes to `additional` under its own name.
- Numbers must be plain digits 0-9, at most 19 of them (`int()` alone would also take `+5`,
  ` 5`, `5_000` and other scripts' digits). Reasons never quote the bad value. A `bytes` or
  `packets` count over 2^63 - 1 is a `ParseError` too: search could never compare it (P7-fix).
"""

import json
import re
from datetime import UTC, datetime
from typing import Any

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.common import PARSERS, to_event
from hunter_killer.parsers.errors import ParseError
from hunter_killer.udm import (
    Action,
    Direction,
    EventType,
    IpProtocol,
    LogType,
    ResourceType,
    UdmEvent,
)
from hunter_killer.udm.models import MAX_COUNT

VENDOR = "AMAZON"  # the vendor Google's CloudTrail parser uses (log-sources.md)
PRODUCT = "AWS VPC Flow"  # our choice: Google's VPC Flow mapping page could not be read
MISSING = "-"  # how VPC Flow Logs write "no value"

# The protocol numbers we name (docs/udm-subset.md); any other number is UNKNOWN_IP_PROTOCOL.
PROTOCOLS = {
    1: IpProtocol.ICMP,
    6: IpProtocol.TCP,
    17: IpProtocol.UDP,
    47: IpProtocol.GRE,
    50: IpProtocol.ESP,
    58: IpProtocol.ICMP6,
}
NO_PORTS = frozenset({IpProtocol.ICMP, IpProtocol.ICMP6})
ACTIONS = {"ACCEPT": Action.ALLOW, "REJECT": Action.BLOCK}
DIRECTIONS = {"ingress": Direction.INBOUND, "egress": Direction.OUTBOUND}
INSTANCE_SIDES = {"egress": "principal", "ingress": "target"}  # who owns the logging interface

# The columns the table maps to UDM fields; every other one goes to `additional`.
# (`protocol` and `flow-direction` join `additional` only when their value isn't in the table.)
MAPPED = frozenset(
    {
        "start",
        "srcaddr",
        "dstaddr",
        "srcport",
        "dstport",
        "protocol",
        "bytes",
        "packets",
        "action",
        "flow-direction",
        "pkt-srcaddr",  # Block 12.3: to intermediary when it differs, else nothing new
        "pkt-dstaddr",
    }
)
_NUMBER = re.compile(r"[0-9]{1,19}")  # 0-9 spelled out: \d would also match other scripts' digits
_SECONDS = re.compile(r"[0-9]{1,11}")  # 11 digits reach the year 5138, well inside 9999


def parse_vpc_flow(raw: RawLog) -> list[UdmEvent]:
    """Parse one VPC Flow record into a list holding one `UdmEvent`."""
    if raw.log_type is not LogType.AWS_VPC_FLOW:
        # The runner picked the wrong parser: a bug, so not a ParseError.
        raise ValueError(f"parse_vpc_flow got a {raw.log_type} record")
    row = _load(raw.text)
    source = _value(row, "srcaddr")
    target = _value(row, "dstaddr")
    protocol = _protocol(row)
    fields: dict[str, Any] = {
        "metadata": {
            "event_type": (
                EventType.GENERIC_EVENT
                if source is None and target is None
                else EventType.NETWORK_CONNECTION
            ),
            "event_timestamp": _start(row),
            "vendor_name": VENDOR,
            "product_name": PRODUCT,
        },
        "principal": _noun(source, None if protocol in NO_PORTS else _number(row, "srcport")),
        "target": _noun(target, None if protocol in NO_PORTS else _number(row, "dstport")),
    }
    additional = {
        name: value for name, value in row.items() if name not in MAPPED and value != MISSING
    }
    hops = [
        packet
        for packet, record in (
            (_value(row, "pkt-srcaddr"), source),
            (_value(row, "pkt-dstaddr"), target),
        )
        if packet is not None and packet != record
    ]
    if hops:
        fields["intermediary"] = {"ip": hops}
    _instance(row, fields, additional)
    network = _network(row, protocol, additional)
    if network:
        fields["network"] = network
    action = _value(row, "action")
    if action is not None:
        if action not in ACTIONS:
            raise ParseError("action is not ACCEPT, REJECT or -")
        fields["security_result"] = [{"action": [ACTIONS[action]]}]
    if additional:
        fields["additional"] = additional
    return [to_event(raw, fields)]


def _load(text: str) -> dict[str, str]:
    """The record as a dict of text. The splitter made it so, but a parser trusts nothing."""
    try:
        row = json.loads(text)
    except (ValueError, RecursionError):  # RecursionError: JSON nested too deep
        row = None
    if not isinstance(row, dict) or not all(isinstance(v, str) for v in row.values()):
        raise ParseError("record is not a VPC Flow row (a JSON object of text values)")
    return row


def _value(row: dict[str, str], name: str) -> str | None:
    """The column's text, or None when it is missing or `-`."""
    value = row.get(name)
    return None if value is None or value == MISSING else value


def _number(row: dict[str, str], name: str) -> int | None:
    """The column as a whole number, None when missing; ParseError if it isn't plain digits."""
    value = _value(row, name)
    if value is None:
        return None
    if not _NUMBER.fullmatch(value):
        raise ParseError(f"{name} is not a whole number")
    return int(value)


def _count(row: dict[str, str], name: str) -> int | None:
    """A byte or packet count; ParseError past MAX_COUNT, the most search can compare (P7-fix)."""
    number = _number(row, name)
    if number is not None and number > MAX_COUNT:
        raise ParseError(f"{name} is larger than {MAX_COUNT}")
    return number


def _start(row: dict[str, str]) -> datetime:
    value = _value(row, "start")
    if value is None:
        raise ParseError("start is missing")
    if not _SECONDS.fullmatch(value):
        raise ParseError("start is not a whole number of seconds since 1970")
    # The parser turns the number into a time itself: the model refuses plain numbers (Phase 1).
    return datetime.fromtimestamp(int(value), tz=UTC)


def _protocol(row: dict[str, str]) -> IpProtocol | None:
    number = _number(row, "protocol")
    if number is None:
        return None
    return PROTOCOLS.get(number, IpProtocol.UNKNOWN_IP_PROTOCOL)


def _noun(address: str | None, port: int | None) -> dict[str, Any]:
    noun: dict[str, Any] = {}
    if address is not None:
        noun["ip"] = [address]  # pydantic checks it is an IP address (else a ParseError)
    if port is not None:
        noun["port"] = port
    return noun


def _instance(row: dict[str, str], fields: dict[str, Any], additional: dict[str, str]) -> None:
    """`instance-id`: the logging instance, on the side `flow-direction` names (Block 12.3)."""
    instance = _value(row, "instance-id")
    side = INSTANCE_SIDES.get(_value(row, "flow-direction") or "")
    if instance is None or side is None:
        return  # with no direction, it stays in `additional` as written
    additional.pop("instance-id")
    fields[side]["resource"] = {"name": instance, "resource_type": ResourceType.VIRTUAL_MACHINE}


def _network(
    row: dict[str, str], protocol: IpProtocol | None, additional: dict[str, str]
) -> dict[str, Any]:
    """`network`'s fields; a protocol or direction not in the tables is kept in `additional`."""
    network: dict[str, Any] = {}
    if protocol is not None:
        network["ip_protocol"] = protocol
        if protocol is IpProtocol.UNKNOWN_IP_PROTOCOL:
            additional["protocol"] = row["protocol"]  # the number itself, still huntable
    sent_bytes = _count(row, "bytes")
    if sent_bytes is not None:
        network["sent_bytes"] = sent_bytes
    sent_packets = _count(row, "packets")
    if sent_packets is not None:
        network["sent_packets"] = sent_packets
    direction = _value(row, "flow-direction")
    if direction is not None:
        if direction in DIRECTIONS:
            network["direction"] = DIRECTIONS[direction]
        else:
            additional["flow-direction"] = direction
    return network


PARSERS[LogType.AWS_VPC_FLOW] = parse_vpc_flow
