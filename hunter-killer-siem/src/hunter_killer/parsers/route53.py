"""Route 53 Resolver query logs: one lookup in, one `NETWORK_DNS` event out (Phase 11, Block 11.3).

Rules: docs/log-sources.md, "AWS_ROUTE_53". In short:

- Each record is one JSON object (the splitter's canonical text), read again strictly here: a
  parser trusts nothing.
- `query_timestamp` is the event time; without one, or without a zone, the record is a
  `ParseError` (an event with no time can't be found by a search).
- The asking machine is the `principal`: `srcaddr`, `srcport`, and the instance ID from `srcids`.
- The question, its record type, the response code and the answers go in `network.dns`; record
  types and response codes become numbers by the tables in docs/udm-subset.md. A word not in a
  table gets no number and stays in `additional`, so nothing is lost.
- A DNS Firewall verdict goes in `security_result`; the action word itself stays in `additional`
  too, so `ALERT` (allowed, but flagged) can be told apart from `ALLOW`.
- Every value not mapped stays in `additional` by its dotted path (`parsers/flatten.py`).

No `ParseError` reason quotes a value from the record: it is hostile text.
"""

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from hunter_killer.ingest import RawLog
from hunter_killer.ingest.strict_json import StrictJsonError, as_written, loads_strict
from hunter_killer.parsers.common import PARSERS, to_event
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.flatten import MAX_NESTING, flatten
from hunter_killer.parsers.winfields import unmapped
from hunter_killer.udm import Action, ApplicationProtocol, EventType, IpProtocol, LogType, UdmEvent
from hunter_killer.udm.enums import ResourceType

VENDOR = "AMAZON"  # as the CloudTrail and VPC Flow parsers
PRODUCT = "AWS Route 53 Resolver"  # our choice: Google's AWS_ROUTE_53 mapping page couldn't be read

# DNS record types by name, and the number DNS (and UDM) gives each (docs/udm-subset.md).
RECORD_TYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "NAPTR": 35,
    "DS": 43,
    "RRSIG": 46,
    "DNSKEY": 48,
    "SVCB": 64,
    "HTTPS": 65,
    "ANY": 255,
    "CAA": 257,
}
# DNS response codes by name (docs/udm-subset.md).
RCODES = {
    "NOERROR": 0,
    "FORMERR": 1,
    "SERVFAIL": 2,
    "NXDOMAIN": 3,
    "NOTIMP": 4,
    "REFUSED": 5,
    "YXDOMAIN": 6,
    "YXRRSET": 7,
    "NXRRSET": 8,
    "NOTAUTH": 9,
    "NOTZONE": 10,
}
TRANSPORTS = {"UDP": IpProtocol.UDP, "TCP": IpProtocol.TCP}
# ALERT means "allowed, and flagged": the lookup went through, so the action is ALLOW.
FIREWALL_ACTIONS = {"BLOCK": Action.BLOCK, "ALLOW": Action.ALLOW, "ALERT": Action.ALLOW}
MAX_TYPE = 65535  # a DNS type is 16 bits
PLAIN_CLASS = "IN"  # the internet class: an answer's Class is kept only when it is another one

# `TYPE<n>` (RFC 3597's name for a type with no name). [0-9] and not \d: \d also takes other
# scripts' digits. 1 to 5 digits; the value is checked against MAX_TYPE after.
_NUMBERED_TYPE = re.compile(r"TYPE([0-9]{1,5})")
_PORT = re.compile(r"[0-9]{1,5}")

# parse_route53's inner `take`: the text under a name, taken out of the record (else None).
Take = Callable[[str], str | None]

NOT_STRICT = "query log record is not strict JSON (a duplicate key, NaN, or nested too deeply)"
TOO_DEEP = f"query log record is nested more than {MAX_NESTING} levels"
NO_RDATA = "an answer has no text Rdata"


def parse_route53(raw: RawLog) -> list[UdmEvent]:
    """Parse one Resolver query log record into a list holding one `UdmEvent`."""
    if raw.log_type is not LogType.AWS_ROUTE_53:
        # The runner picked the wrong parser: a bug, so not a ParseError.
        raise ValueError(f"parse_route53 got a {raw.log_type} record")
    # A shallow copy: each mapped value is taken out of `rest`, and whatever is left over goes
    # to `additional`. The answers are read on their own (they are a list of objects).
    rest = dict(_load(raw.text))
    answers, answer_extras = _answers(rest.pop("answers", None))

    def take(name: str) -> str | None:
        """The text under `name`, taken out of `rest`; None (and left in place) for any other."""
        value = rest.get(name)
        if not isinstance(value, str):
            return None
        del rest[name]
        return value

    time = _time(rest.get("query_timestamp"))
    del rest["query_timestamp"]
    principal = _principal(rest, take)
    dns: dict[str, Any] = {"answers": answers}
    name = take("query_name")
    if name is not None:
        question: dict[str, Any] = {"name": name}
        if (number := _number_from(rest.get("query_type"), RECORD_TYPES)) is not None:
            question["type"] = number
            del rest["query_type"]
        dns["questions"] = [question]
    if (code := _number_from(rest.get("rcode"), RCODES)) is not None:
        dns["response_code"] = code
        del rest["rcode"]
    network: dict[str, Any] = {"application_protocol": ApplicationProtocol.DNS, "dns": dns}
    transport = rest.get("transport")
    if isinstance(transport, str) and transport in TRANSPORTS:
        network["ip_protocol"] = TRANSPORTS[transport]
        del rest["transport"]

    fields: dict[str, Any] = {
        "metadata": {
            "event_type": EventType.GENERIC_EVENT if name is None else EventType.NETWORK_DNS,
            "event_timestamp": time,
            "vendor_name": VENDOR,
            "product_name": PRODUCT,
        },
        "principal": principal,
        "network": network,
    }
    if result := _firewall(rest, take):
        fields["security_result"] = [result]
    additional = flatten([*rest.items(), *answer_extras], too_deep=TOO_DEEP)
    if additional:
        fields["additional"] = additional
    return [to_event(raw, fields)]


def _load(text: str) -> dict[str, Any]:
    """The record as a JSON object, read strictly, or a `ParseError` saying why not."""
    try:
        record = loads_strict(text)
    except StrictJsonError:  # its message would quote a key: hostile text stays out of reasons
        raise ParseError(NOT_STRICT) from None
    except ValueError:  # not JSON at all; the message would quote the text
        raise ParseError("query log record is not JSON") from None
    if not isinstance(record, dict):
        raise ParseError("query log record is not a JSON object")
    try:
        # Plain UTF-8 encoding fails only on a lone surrogate (`\ud800`), which DuckDB refuses.
        json.dumps(record, ensure_ascii=False, default=as_written).encode("utf-8")
    except UnicodeEncodeError:
        raise ParseError(
            "query log record holds text that is not valid Unicode (a lone surrogate)"
        ) from None
    return record


def _time(value: object) -> datetime:
    """`query_timestamp` in UTC, or a `ParseError` when it is missing, zone-less or not a time."""
    if not isinstance(value, str):
        raise ParseError("query log record has no query_timestamp")
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        raise ParseError("query_timestamp is not a time") from None
    if stamp.tzinfo is None:
        raise ParseError("query_timestamp has no time zone")
    try:
        return stamp.astimezone(UTC)
    except OverflowError:  # past the calendar's ends once moved to UTC (year 0 or 10000)
        raise ParseError("query_timestamp is not a time") from None


def _principal(rest: dict[str, Any], take: Take) -> dict[str, Any]:
    """`srcaddr`, `srcport` and the instance ID from `srcids`: the machine that asked."""
    principal: dict[str, Any] = {}
    if rest.get("srcaddr") is not None:
        address = take("srcaddr")
        if address is None:
            raise ParseError("srcaddr is not text")
        # An IPv4-mapped address is stored as IPv4 (P7W-fix); a bad one is refused by the model.
        principal["ip"] = [unmapped(address)]
    if rest.get("srcport") is not None:
        port = take("srcport")
        if port is None or not _PORT.fullmatch(port) or int(port) > MAX_TYPE:
            raise ParseError("srcport is not a port number")
        principal["port"] = int(port)
    srcids = rest.get("srcids")
    if isinstance(srcids, dict) and isinstance(instance := srcids.get("instance"), str):
        principal["resource"] = {"name": instance, "resource_type": ResourceType.VIRTUAL_MACHINE}
        left = {key: value for key, value in srcids.items() if key != "instance"}
        if left:
            rest["srcids"] = left
        else:
            del rest["srcids"]
    return principal


def _answers(value: object) -> tuple[list[dict[str, Any]], list[tuple[str, Any]]]:
    """The answers for UDM, and every answer part not mapped, as (`answers.N.<key>`, value)."""
    if value is None:
        return [], []
    if not isinstance(value, list):
        raise ParseError("answers is not a list")
    answers: list[dict[str, Any]] = []
    extras: list[tuple[str, Any]] = []
    for index, answer in enumerate(value):
        if not isinstance(answer, dict) or not isinstance(answer.get("Rdata"), str):
            raise ParseError(NO_RDATA)
        mapped: dict[str, Any] = {"data": answer["Rdata"]}
        for key, part in answer.items():
            if key == "Rdata":
                continue
            if key == "Type" and (number := _number_from(part, RECORD_TYPES)) is not None:
                mapped["type"] = number
            elif key == "Class" and part == PLAIN_CLASS:
                continue
            else:
                extras.append((f"answers.{index}.{key}", part))
        answers.append(mapped)
    return answers, extras


def _firewall(rest: dict[str, Any], take: Take) -> dict[str, Any]:
    """A DNS Firewall verdict: the action (the word stays in `additional`) and the rule group."""
    result: dict[str, Any] = {}
    word = rest.get("firewall_rule_action")
    if isinstance(word, str) and word in FIREWALL_ACTIONS:
        result["action"] = [FIREWALL_ACTIONS[word]]
    if (group := take("firewall_rule_group_id")) is not None:
        result["rule_id"] = group
    return result


def _number_from(value: object, table: dict[str, int]) -> int | None:
    """The number for a record type or response code word, or None when there is none."""
    if not isinstance(value, str):
        return None
    if value in table:
        return table[value]
    if table is RECORD_TYPES and (match := _NUMBERED_TYPE.fullmatch(value)):
        # TYPE000001 is refused: a name with leading zeros is not how DNS tools write a type.
        digits = match.group(1)
        if (digits == "0" or not digits.startswith("0")) and int(digits) <= MAX_TYPE:
            return int(digits)
    return None


PARSERS[LogType.AWS_ROUTE_53] = parse_route53
