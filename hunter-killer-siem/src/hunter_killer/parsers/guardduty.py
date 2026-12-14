"""AWS GuardDuty findings: one exported finding in, one event out (Phase 13, Block 13.10).

Rules: docs/log-sources.md, "GUARDDUTY". In short:

- Each record is one finding as GuardDuty exports it to S3: one JSON object per line, camelCase.
  It is read again strictly here: a parser trusts nothing.
- A finding needs a text `id`, a text `type` and a time with a zone (`service.eventLastSeen`,
  else `updatedAt`); without them it is a `ParseError`.
- Every other value is mapped only when it has the expected shape. A value of the wrong kind
  (an address that is not an address, a port out of range) is simply not mapped: it stays in
  `additional`, so one odd field never costs the whole finding.
- The finding itself goes in `security_result`: `type` the rule's name, `id` its ID, `title` the
  summary, `description`, and the severity by the plan's bands.
- The resource (an instance, an access key, an S3 bucket) is one noun; the action decides where
  it goes. An inbound connection or port probe makes it `target` and the remote end
  `principal`; an outbound connection or a DNS question makes it `principal`. An access key's
  user is always `principal` (the one who called).
- Every value not mapped stays in `additional` by its dotted path (`parsers/flatten.py`).

No `ParseError` reason quotes a value from the record: it is hostile text.
"""

import json
from datetime import UTC, datetime
from typing import Any

from hunter_killer.ingest import RawLog
from hunter_killer.ingest.strict_json import StrictJsonError, as_written, loads_strict
from hunter_killer.parsers.common import PARSERS, to_event
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.flatten import MAX_NESTING, flatten
from hunter_killer.parsers.zeek import soft_ip
from hunter_killer.udm import ApplicationProtocol, EventType, IpProtocol, LogType, UdmEvent
from hunter_killer.udm.enums import Direction, ResourceType, Severity

VENDOR = "AMAZON"  # as the CloudTrail, VPC Flow and Route 53 parsers
PRODUCT = "AWS GuardDuty"
MAX_PORT = 65535

# The plan's bands (build-plan 13.10): the lowest score of each, highest first. GuardDuty scores
# a finding from 1.0 to 10.0; a number below 0 or above 10 gets no band (it stays in additional).
SEVERITY_BANDS = ((7, Severity.HIGH), (4, Severity.MEDIUM), (0, Severity.LOW))
TOP_SEVERITY = 10
PROTOCOLS = {"TCP": IpProtocol.TCP, "UDP": IpProtocol.UDP, "ICMP": IpProtocol.ICMP}
DIRECTIONS = {
    "INBOUND": Direction.INBOUND,
    "OUTBOUND": Direction.OUTBOUND,
    "UNKNOWN": Direction.UNKNOWN_DIRECTION,
}

NOT_STRICT = "finding is not strict JSON (a duplicate key, NaN, or nested too deeply)"
TOO_DEEP = f"finding is nested more than {MAX_NESTING} levels"

# Paths into the record, as tuples of keys.
ACTION = ("service", "action")
CONNECTION = (*ACTION, "networkConnectionAction")
PROBE = (*ACTION, "portProbeAction")
DNS_ACTION = (*ACTION, "dnsRequestAction")
API_CALL = (*ACTION, "awsApiCallAction")
INSTANCE = ("resource", "instanceDetails")


def parse_guardduty(raw: RawLog) -> list[UdmEvent]:
    """Parse one exported GuardDuty finding into a list holding one `UdmEvent`."""
    if raw.log_type is not LogType.GUARDDUTY:
        # The runner picked the wrong parser: a bug, so not a ParseError.
        raise ValueError(f"parse_guardduty got a {raw.log_type} record")
    return [to_event(raw, finding_fields(_load(raw.text)))]


def finding_fields(record: dict[str, Any]) -> dict[str, Any]:
    """The UDM fields of one finding."""
    # A shallow copy: each mapped value is taken out of `rest` (`_take` copies a nested object
    # before it changes it), and whatever is left over goes to `additional`.
    rest = dict(record)
    finding_id, kind = rest.get("id"), rest.get("type")
    if not isinstance(finding_id, str) or not finding_id:
        raise ParseError("finding has no text id")
    if not isinstance(kind, str) or not kind:
        raise ParseError("finding has no text type")
    del rest["id"], rest["type"]
    time = _time(rest)
    resource, user = _resource(rest)
    principal: dict[str, Any] = {}
    target: dict[str, Any] = {}
    network: dict[str, Any] = {}
    action = _peek(rest, (*ACTION, "actionType"))
    event_type = EventType.GENERIC_EVENT
    if action == "NETWORK_CONNECTION":
        event_type = EventType.NETWORK_CONNECTION
        principal, target = _connection(rest, resource, network)
    elif action == "PORT_PROBE":
        event_type = EventType.NETWORK_CONNECTION
        principal, target = _probe(rest, resource, network)
    elif action == "DNS_REQUEST":
        principal = resource  # the resource asked the question
        if (question := _question(rest, network)) is not None:
            event_type = EventType.NETWORK_DNS
            network["application_protocol"] = ApplicationProtocol.DNS
            network["dns"] = {"questions": [question]}
    elif action == "AWS_API_CALL":
        event_type = EventType.USER_RESOURCE_ACCESS
        target = resource
        caller_path = (*API_CALL, "remoteIpDetails", "ipAddressV4")
        if (caller := soft_ip(_peek(rest, caller_path))) is not None:
            principal["ip"] = [caller]
            _take(rest, caller_path)
    else:
        target = resource
    if user is not None:  # an access key's user called: always the principal
        principal["user"] = {"userid": user}

    fields: dict[str, Any] = {
        "metadata": {
            "event_type": event_type,
            "event_timestamp": time,
            "vendor_name": VENDOR,
            "product_name": PRODUCT,
            "product_event_type": kind,
        },
        "security_result": [_result(rest, finding_id, kind)],
    }
    for noun, parts in (("principal", principal), ("target", target), ("network", network)):
        if parts:
            fields[noun] = parts
    additional = flatten(rest.items(), too_deep=TOO_DEEP)
    if additional:
        fields["additional"] = additional
    return fields


def _load(text: str) -> dict[str, Any]:
    """The finding as a JSON object, read strictly, or a `ParseError` saying why not."""
    try:
        record = loads_strict(text)
    except StrictJsonError:  # its message would quote a key: hostile text stays out of reasons
        raise ParseError(NOT_STRICT) from None
    except ValueError:  # not JSON at all; the message would quote the text
        raise ParseError("finding is not JSON") from None
    if not isinstance(record, dict):
        raise ParseError("finding is not a JSON object")
    try:
        # Plain UTF-8 encoding fails only on a lone surrogate (`\ud800`), which DuckDB refuses.
        json.dumps(record, ensure_ascii=False, default=as_written).encode("utf-8")
    except UnicodeEncodeError:
        raise ParseError(
            "finding holds text that is not valid Unicode (a lone surrogate)"
        ) from None
    return record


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


def _stamp(value: object) -> datetime | None:
    """`value` as a time in UTC, or None when it is not text, not a time, or has no zone."""
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)  # Python 3.11 reads GuardDuty's `...000Z`
    except ValueError:
        return None
    if stamp.tzinfo is None:
        return None
    try:
        return stamp.astimezone(UTC)
    except OverflowError:  # past the calendar's ends once moved to UTC (year 0 or 10000)
        return None


def _time(rest: dict[str, Any]) -> datetime:
    """When GuardDuty last saw the activity, else when it updated the finding (taken out)."""
    for path in (("service", "eventLastSeen"), ("updatedAt",)):
        if (stamp := _stamp(_peek(rest, path))) is not None:
            _take(rest, path)
            return stamp
    raise ParseError("finding has no time with a zone (service.eventLastSeen or updatedAt)")


def _whole(value: object, top: int) -> int | None:
    """A JSON whole number from 0 to `top` (never `true`, `1.0` or text), or None."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= top:
        return None
    return value


def _add_ip(noun: dict[str, Any], address: str, *, first: bool = False) -> None:
    """Add `address` to the noun's `ip` list once (at the front when `first`)."""
    addresses: list[str] = noun.setdefault("ip", [])
    if address in addresses:
        return
    if first:
        addresses.insert(0, address)
    else:
        addresses.append(address)


def _resource(rest: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """The resource's noun (instance or bucket), and an access key's user name (else None)."""
    kind = _peek(rest, ("resource", "resourceType"))
    noun: dict[str, Any] = {}
    if kind == "Instance" and isinstance(details := _peek(rest, INSTANCE), dict):
        instance_id = details.get("instanceId")
        if isinstance(instance_id, str) and instance_id:
            noun["resource"] = {"name": instance_id, "resource_type": ResourceType.VIRTUAL_MACHINE}
            _take(rest, (*INSTANCE, "instanceId"))
        # The interfaces and tags lists stay whole in `additional` (as JSON text).
        interfaces = details.get("networkInterfaces")
        for interface in interfaces if isinstance(interfaces, list) else []:
            if isinstance(interface, dict):
                if (address := soft_ip(interface.get("privateIpAddress"))) is not None:
                    _add_ip(noun, address)
        tags = details.get("tags")
        for tag in tags if isinstance(tags, list) else []:
            if isinstance(tag, dict) and tag.get("key") == "Name":
                if isinstance(name := tag.get("value"), str) and name:
                    noun["hostname"] = name
                break
    elif kind == "AccessKey":
        user = _peek(rest, ("resource", "accessKeyDetails", "userName"))
        if isinstance(user, str) and user:
            _take(rest, ("resource", "accessKeyDetails", "userName"))
            return noun, user
    elif kind == "S3Bucket":
        buckets = _peek(rest, ("resource", "s3BucketDetails"))
        first = buckets[0] if isinstance(buckets, list) and buckets else None
        if isinstance(first, dict) and isinstance(name := first.get("name"), str) and name:
            noun["resource"] = {"name": name, "resource_type": ResourceType.STORAGE_BUCKET}
    return noun, None


def _protocol(rest: dict[str, Any], path: tuple[str, ...], network: dict[str, Any]) -> None:
    """`protocol` at `path` into `network.ip_protocol` (taken out), when it is a known word."""
    word = _peek(rest, path)
    if isinstance(word, str) and word in PROTOCOLS:
        network["ip_protocol"] = PROTOCOLS[word]
        _take(rest, path)


def _connection(
    rest: dict[str, Any], resource: dict[str, Any], network: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """A connection: (principal, target), by its direction."""
    local = dict(resource)
    remote: dict[str, Any] = {}
    parts = (
        (("remoteIpDetails", "ipAddressV4"), ("remotePortDetails", "port"), remote),
        (("localIpDetails", "ipAddressV4"), ("localPortDetails", "port"), local),
    )
    for ip_path, port_path, noun in parts:
        if (address := soft_ip(_peek(rest, (*CONNECTION, *ip_path)))) is not None:
            _add_ip(noun, address, first=True)
            _take(rest, (*CONNECTION, *ip_path))
        if (port := _whole(_peek(rest, (*CONNECTION, *port_path)), MAX_PORT)) is not None:
            noun["port"] = port
            _take(rest, (*CONNECTION, *port_path))
    _protocol(rest, (*CONNECTION, "protocol"), network)
    word = _peek(rest, (*CONNECTION, "connectionDirection"))
    if isinstance(word, str) and word in DIRECTIONS:
        network["direction"] = DIRECTIONS[word]
        _take(rest, (*CONNECTION, "connectionDirection"))
    if word == "INBOUND":
        return remote, local
    return local, remote


def _probe(
    rest: dict[str, Any], resource: dict[str, Any], network: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """A port probe: (the probing addresses, the resource). The details list stays whole."""
    remote: dict[str, Any] = {}
    local = dict(resource)
    local_addresses: list[str] = []
    ports: set[int | None] = set()
    details = _peek(rest, (*PROBE, "portProbeDetails"))
    for detail in details if isinstance(details, list) else []:
        if not isinstance(detail, dict):
            ports.add(None)
            continue
        if (address := soft_ip(_peek(detail, ("remoteIpDetails", "ipAddressV4")))) is not None:
            _add_ip(remote, address)
        if (address := soft_ip(_peek(detail, ("localIpDetails", "ipAddressV4")))) is not None:
            if address not in local_addresses:
                local_addresses.append(address)
        ports.add(_whole(_peek(detail, ("localPortDetails", "port")), MAX_PORT))
    for address in reversed(local_addresses):  # in their order, ahead of the other interfaces
        _add_ip(local, address, first=True)
    if len(ports) == 1 and (port := next(iter(ports))) is not None:
        local["port"] = port
    network["direction"] = Direction.INBOUND
    return remote, local


def _question(rest: dict[str, Any], network: dict[str, Any]) -> dict[str, Any] | None:
    """The DNS question, `{"name": domain}` (taken out), or None when there is no domain."""
    _protocol(rest, (*DNS_ACTION, "protocol"), network)
    domain = _peek(rest, (*DNS_ACTION, "domain"))
    if not isinstance(domain, str) or not domain:
        return None
    _take(rest, (*DNS_ACTION, "domain"))
    return {"name": domain}


def _result(rest: dict[str, Any], finding_id: str, kind: str) -> dict[str, Any]:
    """The finding as a `security_result`. The severity number stays in `additional`."""
    result: dict[str, Any] = {"rule_name": kind, "rule_id": finding_id}
    for name, udm_name in (("title", "summary"), ("description", "description")):
        if isinstance(text := rest.get(name), str) and text:
            result[udm_name] = rest.pop(name)
    score = rest.get("severity")
    if isinstance(score, bool) or not isinstance(score, int | float):
        return result
    if 0 <= score <= TOP_SEVERITY:
        result["severity"] = next(band for low, band in SEVERITY_BANDS if score >= low)
    return result


PARSERS[LogType.GUARDDUTY] = parse_guardduty
