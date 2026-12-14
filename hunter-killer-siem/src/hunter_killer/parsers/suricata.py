"""Suricata eve.json: one line in, one event's fields out (Phase 12, Block 12.4).

Rules: docs/log-sources.md, "SURICATA_EVE". In short:

- `read_eve(text)` reads the line strictly (`ingest/strict_json.py`) and checks it is an eve
  record (a JSON object with `event_type` and `timestamp`); `eve_fields(record, raw_text)` maps it
  to UDM fields (without the shared three metadata fields, which `to_event` adds).
- The type comes from `event_type`: `dns` with a question is `NETWORK_DNS`, `http` is
  `NETWORK_HTTP`, `anomaly` and `stats` are `GENERIC_EVENT`, and every other record with both
  addresses (`alert`, `flow`, `tls`, `ssh`, `fileinfo`...) is `NETWORK_CONNECTION`.
- `src_ip`/`src_port` -> principal and `dest_ip`/`dest_port` -> target, as Suricata wrote them
  (for an alert, the packet's own direction; the flow's first side stays in `additional` as
  `flow.src_ip`...). The sensor (`host`, or the syslog header's host) is the `observer`.
- An alert fills `security_result`: the signature's ID and name, its category and severity, and
  `allowed`/`blocked` as ALLOW/BLOCK.
- `flow_id` -> `network.session_id`, `community_id` -> `network.community_id`: one connection's
  alert, flow, DNS, HTTP and TLS records share them, so a hunt can join them.
- Reached two ways: from `NIX_SYSTEM` when the program is `suricata-eve` (the lab's imfile tag)
  and the message starts with `{`, and from `inbox/SURICATA_EVE/` (`parse_suricata_eve`).

Every value not mapped stays in `additional` by its dotted path, so nothing the record says is lost.
Our own mapping: Google's SURICATA_EVE parser page could not be read (as for AWS_ROUTE_53).
"""

import json
from datetime import UTC, datetime
from typing import Any

from hunter_killer.ingest import RawLog
from hunter_killer.ingest.strict_json import StrictJsonError, as_written, loads_strict
from hunter_killer.parsers.common import PARSERS, to_event
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.flatten import MAX_NESTING, flatten
from hunter_killer.parsers.route53 import RCODES, RECORD_TYPES
from hunter_killer.parsers.winfields import unmapped
from hunter_killer.udm import (
    Action,
    ApplicationProtocol,
    EventType,
    IpProtocol,
    LogType,
    Severity,
    UdmEvent,
)
from hunter_killer.udm.models import MAX_COUNT

VENDOR = "OISF"  # the Open Information Security Foundation, which makes Suricata
PRODUCT = "Suricata"
SURICATA_PROGRAMS = frozenset({"suricata-eve"})  # the tag the lab's rsyslog imfile gives eve.json

GENERIC_TYPES = frozenset({"anomaly", "stats"})  # not one connection: kept as generic events
# Suricata's protocol words (the names in /etc/protocols), upper-cased, and the IANA numbers.
PROTOCOL_NAMES = {
    "ICMP": IpProtocol.ICMP,
    "IGMP": IpProtocol.IGMP,
    "TCP": IpProtocol.TCP,
    "UDP": IpProtocol.UDP,
    "GRE": IpProtocol.GRE,
    "ESP": IpProtocol.ESP,
    "IPV6-ICMP": IpProtocol.ICMP6,
    "PIM": IpProtocol.PIM,
    "VRRP": IpProtocol.VRRP,
    "SCTP": IpProtocol.SCTP,
}
PROTOCOL_NUMBERS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP"}
PROTOCOL_NUMBERS |= {58: "IPV6-ICMP", 103: "PIM", 112: "VRRP", 132: "SCTP"}
MAX_PROTOCOL = 255
# `app_proto` words with a UDM name. Others (`tls`, `failed`, `dcerpc`...) stay in additional:
# TLS is not always HTTPS, so it is not guessed.
APP_PROTOCOLS = {
    "dns": ApplicationProtocol.DNS,
    "http": ApplicationProtocol.HTTP,
    "ssh": ApplicationProtocol.SSH,
    "ftp": ApplicationProtocol.FTP,
    "smb": ApplicationProtocol.SMB,
    "rdp": ApplicationProtocol.RDP,
    "ntp": ApplicationProtocol.NTP,
    "ldap": ApplicationProtocol.LDAP,
    "krb5": ApplicationProtocol.KRB5,
    "smtp": ApplicationProtocol.SMTP,
    "imap": ApplicationProtocol.IMAP,
    "pop3": ApplicationProtocol.POP3,
    "dhcp": ApplicationProtocol.DHCP,
    "quic": ApplicationProtocol.QUIC,
    "telnet": ApplicationProtocol.TELNET,
}
ACTIONS = {"allowed": Action.ALLOW, "blocked": Action.BLOCK}
# Suricata's severity is the rule's priority: 1 is the most serious. ET Open uses 1 to 4.
SEVERITIES = {1: Severity.HIGH, 2: Severity.MEDIUM, 3: Severity.LOW}
MAX_PRIORITY = 255
MAX_PORT = 65535
MAX_STATUS = 999
# The flow counters, and where each goes: "toserver" is what the client sent.
COUNTERS = (
    ("bytes_toserver", "sent_bytes"),
    ("bytes_toclient", "received_bytes"),
    ("pkts_toserver", "sent_packets"),
    ("pkts_toclient", "received_packets"),
)
HTTP_TEXT = (
    ("http_method", "method"),
    ("http_user_agent", "user_agent"),
    ("http_refer", "referral_url"),
)

NOT_STRICT = "eve record is not strict JSON (a duplicate key, NaN, or nested too deeply)"
TOO_DEEP = f"eve record is nested more than {MAX_NESTING} levels"


def read_eve(text: str) -> dict[str, Any]:
    """The eve record in `text`, or a `ParseError` saying why not."""
    try:
        record = loads_strict(text)
    except StrictJsonError:  # its message would quote a key: hostile text stays out of reasons
        raise ParseError(NOT_STRICT) from None
    except ValueError:  # not JSON at all; the message would quote the text
        raise ParseError("eve record is not JSON") from None
    if not isinstance(record, dict) or not isinstance(record.get("event_type"), str):
        raise ParseError("not a Suricata eve record (no event_type)")
    try:
        # Plain UTF-8 encoding fails only on a lone surrogate (`\ud800`), which DuckDB refuses.
        json.dumps(record, ensure_ascii=False, default=as_written).encode("utf-8")
    except UnicodeEncodeError:
        raise ParseError(
            "eve record holds text that is not valid Unicode (a lone surrogate)"
        ) from None
    return record


def eve_fields(record: dict[str, Any], raw_text: str) -> dict[str, Any]:
    """The UDM fields of one eve record. `raw_text` (the whole line) is the description."""
    # A shallow copy: each mapped value is taken out of `rest` (`_take` copies a nested object
    # before it changes it), and whatever is left over goes to `additional`.
    rest = dict(record)
    kind: str = rest.pop("event_type")
    time = _time(rest.pop("timestamp", None))
    principal = _end(rest, "src_ip", "src_port")
    target = _end(rest, "dest_ip", "dest_port")
    network = _network(rest)
    fields: dict[str, Any] = {
        "metadata": {
            "event_timestamp": time,
            "vendor_name": VENDOR,
            "product_name": PRODUCT,
            "product_event_type": kind,
            "description": raw_text,
        }
    }
    event_type = EventType.GENERIC_EVENT
    if kind == "dns" and (dns := _dns(rest)) is not None:
        event_type, network["dns"] = EventType.NETWORK_DNS, dns
    elif kind == "http":
        event_type = EventType.NETWORK_HTTP
    elif kind not in GENERIC_TYPES and "ip" in principal and "ip" in target:
        event_type = EventType.NETWORK_CONNECTION
    fields["metadata"]["event_type"] = event_type
    if (http := _http(rest, target)) is not None:
        network["http"] = http
    if (tls := _tls(rest)) is not None:
        network["tls"] = tls
    if (result := _alert(rest)) is not None:
        fields["security_result"] = [result]
    for noun, parts in (("principal", principal), ("target", target), ("network", network)):
        if parts:
            fields[noun] = parts
    sensor = rest.get("host")  # the sensor's name, when `sensor-name` is set in suricata.yaml
    if isinstance(sensor, str) and sensor:
        fields["observer"] = {"hostname": rest.pop("host")}
    additional = flatten(rest.items(), too_deep=TOO_DEEP)
    if additional:
        fields["additional"] = additional
    return fields


def parse_suricata_eve(raw: RawLog) -> list[UdmEvent]:
    """Parse one eve.json line into a list holding one `UdmEvent`."""
    if raw.log_type is not LogType.SURICATA_EVE:
        raise ValueError(f"parse_suricata_eve got a {raw.log_type} record")  # the runner's bug
    return [to_event(raw, eve_fields(read_eve(raw.text), raw.text))]


def _take(rest: dict[str, Any], path: tuple[str, ...]) -> Any:  # noqa: ANN401 - any JSON value
    """Take the value at `path` out of `rest` (copying each object on the way), or None."""
    parent = rest
    for key in path[:-1]:
        child = parent.get(key)
        if not isinstance(child, dict):
            return None
        parent[key] = parent = dict(child)  # a copy: the record itself is never changed
    return parent.pop(path[-1], None)


def _peek(rest: dict[str, Any], path: tuple[str, ...]) -> Any:  # noqa: ANN401 - any JSON value
    """The value at `path`, left in place, or None."""
    value: Any = rest
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _time(value: object) -> datetime:
    """`timestamp` in UTC, or a `ParseError` when it is missing, zone-less or not a time."""
    if not isinstance(value, str):
        raise ParseError("eve record has no timestamp")
    try:
        stamp = datetime.fromisoformat(value)  # Suricata writes `+0000`; Python 3.11 reads it
    except ValueError:
        raise ParseError("timestamp is not a time") from None
    if stamp.tzinfo is None:
        raise ParseError("timestamp has no time zone")
    try:
        return stamp.astimezone(UTC)
    except OverflowError:  # past the calendar's ends once moved to UTC (year 0 or 10000)
        raise ParseError("timestamp is not a time") from None


def _whole(value: object, top: int) -> int | None:
    """A JSON whole number from 0 to `top` (never `true`, `1.0` or text), or None."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= top:
        return None
    return value


def _end(rest: dict[str, Any], ip_name: str, port_name: str) -> dict[str, Any]:
    """One end of the connection: its address and port. A bad one is a `ParseError`."""
    noun: dict[str, Any] = {}
    address = rest.get(ip_name)
    if address is not None:
        if not isinstance(address, str):
            raise ParseError(f"{ip_name} is not text")
        # An IPv4-mapped address is stored as IPv4 (P7W-fix); a bad one is refused by the model.
        noun["ip"] = [unmapped(rest.pop(ip_name))]
    port = rest.get(port_name)
    if port is not None:
        if (number := _whole(port, MAX_PORT)) is None:
            raise ParseError(f"{port_name} is not a port number")
        noun["port"] = number
        del rest[port_name]
    return noun


def _network(rest: dict[str, Any]) -> dict[str, Any]:
    """Protocols, the two connection IDs and the flow's counters."""
    network: dict[str, Any] = {}
    if (protocol := _protocol(rest.get("proto"))) is not None:
        network["ip_protocol"] = protocol
        if protocol is not IpProtocol.UNKNOWN_IP_PROTOCOL:
            del rest["proto"]  # an unknown number keeps its word in additional
    app = rest.get("app_proto")
    if isinstance(app, str) and app in APP_PROTOCOLS:
        network["application_protocol"] = APP_PROTOCOLS[rest.pop("app_proto")]
    flow_id = rest.get("flow_id")
    if _whole(flow_id, MAX_COUNT) is not None:
        network["session_id"] = str(rest.pop("flow_id"))
    community = rest.get("community_id")
    if isinstance(community, str) and community:
        network["community_id"] = rest.pop("community_id")
    for name, udm in COUNTERS:
        number = _whole(_peek(rest, ("flow", name)), MAX_COUNT)
        if number is not None:
            network[udm] = number
            _take(rest, ("flow", name))
    return network


def _protocol(value: object) -> IpProtocol | None:
    """`proto` as a UDM protocol: a name, or a number (text, as Suricata writes an unnamed one)."""
    if not isinstance(value, str):
        return None
    word = value.upper()
    if word.isascii() and word.isdigit() and len(word) <= 3:  # noqa: PLR2004 - 255 has 3 digits
        number = int(word)
        if number > MAX_PROTOCOL:
            return None
        word = PROTOCOL_NUMBERS.get(number, "")
        return PROTOCOL_NAMES.get(word, IpProtocol.UNKNOWN_IP_PROTOCOL)
    return PROTOCOL_NAMES.get(word)


def _dns(rest: dict[str, Any]) -> dict[str, Any] | None:
    """The DNS question(s), answers and response code: eve's version 2 and version 3 shapes.

    Version 3 (Suricata 8) lists the questions in `dns.queries`; version 2 (Suricata 7) gives the
    one question as `dns.rrname`/`dns.rrtype`. Answers come as `dns.answers` (each with `rdata`)
    or, in the grouped format only, as `dns.grouped` (type -> list of values).
    """
    questions = _questions(rest)
    if not questions:
        return None
    dns: dict[str, Any] = {"questions": questions}
    answers = _answers(rest)
    if answers:
        dns["answers"] = answers
    rcode = _peek(rest, ("dns", "rcode"))
    if isinstance(rcode, str) and rcode in RCODES:
        dns["response_code"] = RCODES[rcode]
        _take(rest, ("dns", "rcode"))
    return dns


def _question(item: object) -> dict[str, Any] | None:
    """One question from an object with a text `rrname` (and maybe a known `rrtype`)."""
    if not isinstance(item, dict) or not isinstance(item.get("rrname"), str):
        return None
    question: dict[str, Any] = {"name": item["rrname"]}
    if isinstance(kind := item.get("rrtype"), str) and kind in RECORD_TYPES:
        question["type"] = RECORD_TYPES[kind]
    return question


def _whole_question(item: object, question: dict[str, Any] | None) -> bool:
    """True when `question` holds all of `item`: a name, and a type only if it was read."""
    if question is None or not isinstance(item, dict):
        return False
    return set(item) == {"rrname"} or (set(item) == {"rrname", "rrtype"} and "type" in question)


def _questions(rest: dict[str, Any]) -> list[dict[str, Any]]:
    """Version 3's `queries`, else version 2's `rrname`/`rrtype`.

    The `queries` list leaves `additional` only when every item was read whole; otherwise it stays
    there as written, so an unknown type or a part we don't map is not lost.
    """
    queries = _peek(rest, ("dns", "queries"))
    if isinstance(queries, list) and queries:
        read = [_question(item) for item in queries]
        if all(_whole_question(i, q) for i, q in zip(queries, read, strict=True)):
            _take(rest, ("dns", "queries"))
        return [question for question in read if question is not None]
    question = _question(_peek(rest, ("dns",)))
    if question is None:
        return []
    _take(rest, ("dns", "rrname"))
    if "type" in question:
        _take(rest, ("dns", "rrtype"))
    return [question]


def _answers(rest: dict[str, Any]) -> list[dict[str, Any]]:
    """`dns.answers` (each with text `rdata`), else `dns.grouped`. Parts not mapped stay."""
    detailed = _peek(rest, ("dns", "answers"))
    if isinstance(detailed, list) and detailed:
        answers: list[dict[str, Any]] = []
        for item in detailed:
            if isinstance(item, dict) and isinstance(item.get("rdata"), str):
                answer: dict[str, Any] = {"data": item["rdata"]}
                if isinstance(kind := item.get("rrtype"), str) and kind in RECORD_TYPES:
                    answer["type"] = RECORD_TYPES[kind]
                answers.append(answer)
        return answers  # the list itself stays in additional: names and TTLs are kept there
    grouped = _peek(rest, ("dns", "grouped"))
    if not isinstance(grouped, dict):
        return []
    answers = []
    for kind, values in grouped.items():
        if not isinstance(values, list):
            continue
        for value in values:
            if isinstance(value, str):
                answer = {"data": value}
                if kind in RECORD_TYPES:
                    answer["type"] = RECORD_TYPES[kind]
                answers.append(answer)
    return answers


def _http(rest: dict[str, Any], target: dict[str, Any]) -> dict[str, Any] | None:
    """`http`: the method, user agent, referrer and status; the host and URL go to `target`."""
    if not isinstance(_peek(rest, ("http",)), dict):
        return None
    http: dict[str, Any] = {}
    for name, udm in HTTP_TEXT:
        if isinstance(_peek(rest, ("http", name)), str):
            http[udm] = _take(rest, ("http", name))
    if (status := _whole(_peek(rest, ("http", "status")), MAX_STATUS)) is not None:
        http["response_code"] = status
        _take(rest, ("http", "status"))
    if isinstance(_peek(rest, ("http", "hostname")), str):
        target["hostname"] = _take(rest, ("http", "hostname"))
    if isinstance(_peek(rest, ("http", "url")), str):
        target["url"] = _take(rest, ("http", "url"))
    return http or None


def _tls(rest: dict[str, Any]) -> dict[str, Any] | None:
    """`tls`: version, SNI, JA3/JA3S hashes, and the certificate's subject and issuer."""
    if not isinstance(_peek(rest, ("tls",)), dict):
        return None
    client: dict[str, Any] = {}
    server: dict[str, Any] = {}
    certificate: dict[str, Any] = {}
    tls: dict[str, Any] = {}
    for path, part, key in (
        (("tls", "version"), tls, "version"),
        (("tls", "sni"), client, "server_name"),
        (("tls", "ja3", "hash"), client, "ja3"),
        (("tls", "ja3s", "hash"), server, "ja3s"),
        (("tls", "subject"), certificate, "subject"),
        (("tls", "issuerdn"), certificate, "issuer"),
    ):
        if isinstance(_peek(rest, path), str):
            part[key] = _take(rest, path)
    if certificate:
        server["certificate"] = certificate
    if client:
        tls["client"] = client
    if server:
        tls["server"] = server
    return tls or None


def _alert(rest: dict[str, Any]) -> dict[str, Any] | None:
    """`alert`: the signature that fired, as a `security_result`."""
    if not isinstance(_peek(rest, ("alert",)), dict):
        return None
    result: dict[str, Any] = {}
    action = _peek(rest, ("alert", "action"))
    if isinstance(action, str) and action in ACTIONS:
        result["action"] = [ACTIONS[action]]
        _take(rest, ("alert", "action"))
    if (signature_id := _whole(_peek(rest, ("alert", "signature_id")), MAX_COUNT)) is not None:
        result["rule_id"] = str(signature_id)
        _take(rest, ("alert", "signature_id"))
    if isinstance(signature := _peek(rest, ("alert", "signature")), str):
        # The signature is the rule's name and the plainest summary of what was seen.
        result["rule_name"] = result["summary"] = signature
        _take(rest, ("alert", "signature"))
    if isinstance(category := _peek(rest, ("alert", "category")), str) and category:
        result["category_details"] = [category]
        _take(rest, ("alert", "category"))
    priority = _whole(_peek(rest, ("alert", "severity")), MAX_PRIORITY)
    if priority:  # 0 is not a priority Suricata gives: it stays in additional
        result["severity"] = SEVERITIES.get(priority, Severity.INFORMATIONAL)
        _take(rest, ("alert", "severity"))
    return result or None


PARSERS[LogType.SURICATA_EVE] = parse_suricata_eve
