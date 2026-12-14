"""Zeek JSON logs (`BRO_JSON`): one line in, one event's fields out (Phase 12, Block 12.8).

Rules: docs/log-sources.md, "BRO_JSON". In short:

- Zeek writes one log per protocol (`conn.log`, `dns.log`...), one JSON object per line, with flat
  dotted keys (`id.orig_h` is one key). `read_zeek(text)` reads a line strictly and checks it is an
  object with a `ts`; `zeek_fields(record, raw_text, log)` maps it to UDM fields (without the
  shared three metadata fields, which `to_event` adds).
- The log's name comes from the record's `_path`, else from where the line came from: the
  `zeek-<log>` syslog tag, or the inbox file's name (`log_name_from_file`). It picks the type:
  `dns` -> `NETWORK_DNS`, `http` -> `NETWORK_HTTP`, `notice` -> `GENERIC_EVENT` with a
  `security_result`, `weird`/`files`/`x509` (or no name) -> `GENERIC_EVENT`, and every other log
  with both ends (`conn`, `ssl`, `ssh`...) -> `NETWORK_CONNECTION`.
- `id.orig_h`/`id.orig_p` -> principal, `id.resp_h`/`id.resp_p` -> target. `uid` ->
  `network.session_id` and `community_id` -> `network.community_id`, so one connection's lines
  (and Suricata's records of it) can be joined.

Built from hand-written samples (Don's card "Build both parsers now", 2026-12-13): Zeek is not
installed in the lab yet. Our own mapping: Google's BRO_JSON parser page could not be read.
Every value not mapped stays in `additional` under its key, so nothing the line says is lost.
"""

import ipaddress
import json
import re
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Any

from hunter_killer.ingest import RawLog
from hunter_killer.ingest.archive import HASH_HEX
from hunter_killer.ingest.strict_json import StrictJsonError, as_written, loads_strict
from hunter_killer.parsers.common import PARSERS, to_event
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.flatten import MAX_NESTING, flatten
from hunter_killer.parsers.winfields import unmapped
from hunter_killer.udm import Action, ApplicationProtocol, EventType, IpProtocol, LogType, UdmEvent
from hunter_killer.udm.models import MAX_COUNT

VENDOR = "Zeek"
PRODUCT = "Zeek"
ZEEK_PROGRAM = "zeek"  # the syslog program, alone or as `zeek-<log>` (the lab's imfile tags)

_LOG_NAME = re.compile(r"[a-z0-9_]{1,32}")  # fullmatch(): a log name such as `conn` or `smb_files`
# The `<16 hex>_` the archive puts in front of every file name (ingest/archive.py): ingest and
# reprocess both hand the parser the archive name, so `conn.log` arrives as `0123..._conn.log.gz`.
_ARCHIVE_PREFIX = re.compile(rf"[0-9a-f]{{{HASH_HEX}}}_")
GENERIC_LOGS = frozenset({"notice", "weird", "files", "x509"})  # not one connection
PROTOCOLS = {"tcp": IpProtocol.TCP, "udp": IpProtocol.UDP, "icmp": IpProtocol.ICMP}
# `service` words with a UDM name. `ssl` stays in additional: TLS is not always HTTPS.
SERVICES = {
    "dns": ApplicationProtocol.DNS,
    "http": ApplicationProtocol.HTTP,
    "ssh": ApplicationProtocol.SSH,
    "ftp": ApplicationProtocol.FTP,
    "smb": ApplicationProtocol.SMB,
    "rdp": ApplicationProtocol.RDP,
    "ntp": ApplicationProtocol.NTP,
    "ldap": ApplicationProtocol.LDAP,
    "krb": ApplicationProtocol.KRB5,
    "krb_tcp": ApplicationProtocol.KRB5,
    "smtp": ApplicationProtocol.SMTP,
    "imap": ApplicationProtocol.IMAP,
    "pop3": ApplicationProtocol.POP3,
    "dhcp": ApplicationProtocol.DHCP,
    "quic": ApplicationProtocol.QUIC,
}
COUNTERS = (
    ("orig_bytes", "sent_bytes"),  # what the side that started the connection sent
    ("resp_bytes", "received_bytes"),
    ("orig_pkts", "sent_packets"),
    ("resp_pkts", "received_packets"),
)
HTTP_TEXT = (("method", "method"), ("user_agent", "user_agent"), ("referrer", "referral_url"))
TLS_PARTS = (
    ("version", "", "version"),
    ("server_name", "client", "server_name"),
    ("ja3", "client", "ja3"),
    ("ja3s", "server", "ja3s"),
)
SENSOR_KEYS = ("_node_name", "_system_name")  # the sensor's name, when Zeek writes it
MAX_PORT = 65535
MAX_STATUS = 999
MAX_DNS_NUMBER = 65535

TOO_DEEP = f"Zeek record is nested more than {MAX_NESTING} levels"


def read_zeek(text: str) -> dict[str, Any]:
    """The Zeek record in `text`, or a `ParseError` saying why not."""
    record = read_json_object(text, "Zeek record", "not a Zeek record (a JSON object with ts)")
    if "ts" not in record:
        raise ParseError("not a Zeek record (a JSON object with ts)")
    return record


def read_json_object(text: str, what: str, not_object: str | None = None) -> dict[str, Any]:
    """`text` read strictly as one JSON object (shared with the Velociraptor parser). `what`
    names the record in the reasons; `not_object` is the reason when it is not an object."""
    try:
        record = loads_strict(text)
    except StrictJsonError:  # its message would quote a key: hostile text stays out of reasons
        raise ParseError(
            f"{what} is not strict JSON (a duplicate key, NaN, or nested too deeply)"
        ) from None
    except ValueError:  # not JSON at all; the message would quote the text
        raise ParseError(f"{what} is not JSON") from None
    if not isinstance(record, dict):
        raise ParseError(not_object or f"{what} is not a JSON object")
    try:
        # Plain UTF-8 encoding fails only on a lone surrogate (`\ud800`), which DuckDB refuses.
        json.dumps(record, ensure_ascii=False, default=as_written).encode("utf-8")
    except UnicodeEncodeError:
        raise ParseError(
            f"{what} holds text that is not valid Unicode (a lone surrogate)"
        ) from None
    return record


def log_name(value: object) -> str | None:
    """`value` as a Zeek log name (`conn`, `smb_files`), or None when it is not one."""
    return value if isinstance(value, str) and _LOG_NAME.fullmatch(value) else None


def log_name_from_file(source_file: str) -> str | None:
    """The log's name from an inbox file's name: `conn.log` and `conn.10:00:00-11:00:00.log`
    give `conn`; a name that is not a log name gives None. The archive's `<16 hex>_` in front
    is dropped first, once, so the archived `400407e68b2da4d8_conn.log.gz` gives `conn` too."""
    name = PurePosixPath(source_file).name
    prefix = _ARCHIVE_PREFIX.match(name)
    if prefix is not None:
        name = name[prefix.end() :]
    return log_name(name.split(".", 1)[0])


def log_name_from_program(program: str) -> str | None:
    """The `<log>` of a `zeek-<log>` syslog program, or None (`zeek` alone names no log)."""
    head, _, rest = program.partition("-")
    return log_name(rest) if head == ZEEK_PROGRAM and rest else None


def event_time(value: object, name: str) -> datetime:
    """A time as Zeek and Velociraptor write it: seconds since 1970 as a JSON number, or ISO 8601
    text with a zone. Anything else, or a time past the calendar's ends, is a `ParseError`."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ParseError(f"{name} is not a time")
    if isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value)
        except ValueError:
            raise ParseError(f"{name} is not a time") from None
        if stamp.tzinfo is None:
            raise ParseError(f"{name} has no time zone")
    else:
        try:
            stamp = datetime.fromtimestamp(value, UTC)
        except (OverflowError, OSError, ValueError):  # too far from 1970 for the calendar
            raise ParseError(f"{name} is not a time") from None
    try:
        return stamp.astimezone(UTC)
    except OverflowError:  # past the calendar's ends once moved to UTC (year 0 or 10000)
        raise ParseError(f"{name} is not a time") from None


def zeek_fields(record: dict[str, Any], raw_text: str, log: str | None) -> dict[str, Any]:
    """The UDM fields of one Zeek record. `log` is the name the line's origin gives (the syslog
    tag or the file name); the record's own `_path` wins. `raw_text` is the description."""
    rest = dict(record)  # each mapped value is taken out; what is left goes to `additional`
    time = event_time(rest.pop("ts"), "ts")
    if "_path" in rest:  # the record names its own log: a bad name is no name, never the file's
        log = log_name(rest["_path"])
        if log is not None:
            del rest["_path"]
    principal = _end(rest, "id.orig_h", "id.orig_p")
    target = _end(rest, "id.resp_h", "id.resp_p")
    network = _network(rest, log)
    metadata: dict[str, Any] = {
        "event_timestamp": time,
        "vendor_name": VENDOR,
        "product_name": PRODUCT,
        "description": raw_text,
    }
    if log is not None:
        metadata["product_event_type"] = log
    fields: dict[str, Any] = {"metadata": metadata}
    event_type = EventType.GENERIC_EVENT
    if log == "dns" and (dns := _dns(rest)) is not None:
        event_type, network["dns"] = EventType.NETWORK_DNS, dns
    elif log == "http":
        event_type = EventType.NETWORK_HTTP
    elif log is not None and log not in GENERIC_LOGS and "ip" in principal and "ip" in target:
        event_type = EventType.NETWORK_CONNECTION
    metadata["event_type"] = event_type
    if log == "http" and (http := _http(rest, target)) is not None:
        network["http"] = http
    if log == "ssl" and (tls := _tls(rest)) is not None:
        network["tls"] = tls
    result: dict[str, Any] | None = None
    if log == "ssh":
        network.setdefault("application_protocol", ApplicationProtocol.SSH)
        result = _ssh(rest)
    elif log == "notice":
        result = _notice(rest, principal, target)
    if result is not None:
        fields["security_result"] = [result]
    for noun, parts in (("principal", principal), ("target", target), ("network", network)):
        if parts:
            fields[noun] = parts
    for key in SENSOR_KEYS:
        sensor = rest.get(key)
        if isinstance(sensor, str) and sensor:
            fields["observer"] = {"hostname": rest.pop(key)}
            break
    additional = flatten(rest.items(), too_deep=TOO_DEEP)
    if additional:
        fields["additional"] = additional
    return fields


def parse_bro_json(raw: RawLog) -> list[UdmEvent]:
    """Parse one Zeek JSON line from `inbox/BRO_JSON/` into a list holding one `UdmEvent`."""
    if raw.log_type is not LogType.BRO_JSON:
        raise ValueError(f"parse_bro_json got a {raw.log_type} record")  # the runner's bug
    fields = zeek_fields(read_zeek(raw.text), raw.text, log_name_from_file(raw.source_file))
    return [to_event(raw, fields)]


def soft_ip(value: object) -> str | None:
    """`value` as an address the UDM model takes (IPv4-mapped IPv6 written as IPv4), or None.
    For a field that only fills a gap (P12b-fix F2): a bad one stays in `additional` instead of
    costing the whole record. A scoped IPv6 address (`fe80::1%eth0`) is not one: UDM refuses it."""
    if not isinstance(value, str) or "%" in value:
        return None
    address = unmapped(value)
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return None
    return address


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
        noun["ip"] = [unmapped(rest.pop(ip_name))]  # the model refuses a bad address
    port = rest.get(port_name)
    if port is not None:
        if (number := _whole(port, MAX_PORT)) is None:
            raise ParseError(f"{port_name} is not a port number")
        noun["port"] = number
        del rest[port_name]
    return noun


def _network(rest: dict[str, Any], log: str | None) -> dict[str, Any]:
    """Protocols, the two connection IDs and (in `conn`) the counters."""
    network: dict[str, Any] = {}
    proto = rest.get("proto")
    if isinstance(proto, str) and proto.lower() in PROTOCOLS:
        network["ip_protocol"] = PROTOCOLS[rest.pop("proto").lower()]
    service = rest.get("service")
    if isinstance(service, str) and service in SERVICES:
        network["application_protocol"] = SERVICES[rest.pop("service")]
    for key, udm in (("uid", "session_id"), ("community_id", "community_id")):
        value = rest.get(key)
        if isinstance(value, str) and value:
            network[udm] = rest.pop(key)
    if log == "conn":
        for name, udm in COUNTERS:
            if (number := _whole(rest.get(name), MAX_COUNT)) is not None:
                network[udm] = number
                del rest[name]
    return network


def _dns(rest: dict[str, Any]) -> dict[str, Any] | None:
    """`query`/`qtype`, the text `answers` and `rcode`. The `answers` list stays in additional
    beside `TTLs`, so each answer's TTL can still be read."""
    query = rest.get("query")
    if not isinstance(query, str):
        return None
    question: dict[str, Any] = {"name": rest.pop("query")}
    if (qtype := _whole(rest.get("qtype"), MAX_DNS_NUMBER)) is not None:
        question["type"] = qtype
        del rest["qtype"]
    dns: dict[str, Any] = {"questions": [question]}
    answers = rest.get("answers")
    if isinstance(answers, list):
        found = [{"data": item} for item in answers if isinstance(item, str)]
        if found:
            dns["answers"] = found
    if (rcode := _whole(rest.get("rcode"), MAX_DNS_NUMBER)) is not None:
        dns["response_code"] = rcode
        del rest["rcode"]
    return dns


def _http(rest: dict[str, Any], target: dict[str, Any]) -> dict[str, Any] | None:
    """The method, user agent, referrer and status; the host and URI go to `target`."""
    http: dict[str, Any] = {}
    for name, udm in HTTP_TEXT:
        if isinstance(rest.get(name), str):
            http[udm] = rest.pop(name)
    if (status := _whole(rest.get("status_code"), MAX_STATUS)) is not None:
        http["response_code"] = status
        del rest["status_code"]
    if isinstance(rest.get("host"), str):
        target["hostname"] = rest.pop("host")
    if isinstance(rest.get("uri"), str):
        target["url"] = rest.pop("uri")
    return http or None


def _tls(rest: dict[str, Any]) -> dict[str, Any] | None:
    """Version, SNI, JA3/JA3S and (older Zeek) the certificate's subject and issuer."""
    parts: dict[str, dict[str, Any]] = {"": {}, "client": {}, "server": {}}
    for name, side, key in TLS_PARTS:
        if isinstance(rest.get(name), str):
            parts[side][key] = rest.pop(name)
    certificate = {
        key: rest.pop(name)
        for name, key in (("subject", "subject"), ("issuer", "issuer"))
        if isinstance(rest.get(name), str)
    }
    if certificate:
        parts["server"]["certificate"] = certificate
    tls = parts[""]
    for side in ("client", "server"):
        if parts[side]:
            tls[side] = parts[side]
    return tls or None


def _ssh(rest: dict[str, Any]) -> dict[str, Any] | None:
    """`auth_success`: `true` is an allowed login, `false` a failed one; anything else, none."""
    success = rest.get("auth_success")
    if not isinstance(success, bool):
        return None
    del rest["auth_success"]
    return {"action": [Action.ALLOW if success else Action.BLOCK]}


def _notice(
    rest: dict[str, Any], principal: dict[str, Any], target: dict[str, Any]
) -> dict[str, Any] | None:
    """`note`, `msg`, `sub` as the result; `src`, `dst`, `p` fill the ends `id.*` left empty.
    A `src` or `dst` that is not an address stays in `additional` (P12b-fix F2)."""
    result: dict[str, Any] = {}
    for name, key in (("note", "rule_name"), ("msg", "summary"), ("sub", "description")):
        if isinstance(rest.get(name), str):
            result[key] = rest.pop(name)
    if "ip" not in principal and (src := soft_ip(rest.get("src"))) is not None:
        principal["ip"] = [src]
        del rest["src"]
    if "ip" not in target and (dst := soft_ip(rest.get("dst"))) is not None:
        target["ip"] = [dst]
        del rest["dst"]
    if "port" not in target and (port := _whole(rest.get("p"), MAX_PORT)) is not None:
        target["port"] = port
        del rest["p"]
    return result or None


PARSERS[LogType.BRO_JSON] = parse_bro_json
