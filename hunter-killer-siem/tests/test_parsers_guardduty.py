"""Tests for the GuardDuty findings parser: Phase 13, Block 13.10 (`parsers/guardduty.py`).

Rules: docs/log-sources.md, "GUARDDUTY". One exported finding (canonical JSON text, as the
splitter makes it) gives one event. Expected values are written by hand from the mapping tables;
the whole-file sample of real exported findings is `tests/samples/GUARDDUTY/findings_real.jsonl`.
These small findings use GuardDuty's export shape (camelCase) with only the parts each test needs.
"""

import copy
from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import PARSERS, ParseError
from hunter_killer.parsers.guardduty import parse_guardduty
from hunter_killer.udm import EventType, LogType, UdmEvent
from hunter_killer.udm.event_id import canonical_json

T = datetime(2026, 12, 14, 2, 0, tzinfo=UTC)
INSTANCE: dict[str, Any] = {
    "resourceType": "Instance",
    "instanceDetails": {
        "instanceId": "i-REDACTED",
        "networkInterfaces": [
            {"privateIpAddress": "10.0.2.10"},
            {"privateIpAddress": "10.0.3.10"},
            {"privateIpAddress": "10.0.2.10"},  # once only
        ],
        "tags": [{"key": "Role", "value": "dc"}, {"key": "Name", "value": "DC01-Windows-AD"}],
    },
}
BASE: dict[str, Any] = {
    "schemaVersion": "2.0",
    "id": "f0000000000000000000000000000001",
    "type": "UnauthorizedAccess:EC2/SSHBruteForce",
    "title": "SSH brute force against DC01.",
    "description": "Someone is guessing SSH passwords.",
    "severity": 5,
    "updatedAt": "2026-12-14T01:40:00.000Z",
    "resource": INSTANCE,
    "service": {
        "eventLastSeen": "2026-12-14T01:36:24.000Z",
        "count": 3,
        "action": {
            "actionType": "NETWORK_CONNECTION",
            "networkConnectionAction": {
                "connectionDirection": "INBOUND",
                "protocol": "TCP",
                "remoteIpDetails": {"ipAddressV4": "203.0.113.9"},
                "remotePortDetails": {"port": 51000},
                "localIpDetails": {"ipAddressV4": "10.0.2.99"},
                "localPortDetails": {"port": 22},
                "blocked": False,
            },
        },
    },
}


def _raw(record: dict[str, Any] | str) -> RawLog:
    text = record if isinstance(record, str) else canonical_json(record)
    return RawLog(
        text=text,
        log_type=LogType.GUARDDUTY,
        source_file="f.jsonl",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _one(record: dict[str, Any]) -> UdmEvent:
    [event] = parse_guardduty(_raw(record))
    return event


def _dump(record: dict[str, Any]) -> dict[str, Any]:
    return _one(record).model_dump(mode="json", exclude_none=True, exclude_defaults=True)


def _with(path: tuple[str, ...], value: object) -> dict[str, Any]:
    """BASE with the value at `path` replaced (deleted when `value` is `...`)."""
    record = copy.deepcopy(BASE)
    parent = record
    for key in path[:-1]:
        parent = parent[key]
    if value is ...:
        del parent[path[-1]]
    else:
        parent[path[-1]] = value
    return record


CONNECTION = ("service", "action", "networkConnectionAction")


def test_registered_for_its_log_type() -> None:
    assert PARSERS[LogType.GUARDDUTY] is parse_guardduty


def test_wrong_log_type_is_a_bug_not_a_parse_error() -> None:
    raw = _raw(BASE).model_copy(update={"log_type": LogType.AWS_ROUTE_53})
    with pytest.raises(ValueError, match="got a"):
        parse_guardduty(raw)


def test_inbound_connection_puts_the_remote_end_in_principal() -> None:
    event = _dump(BASE)
    assert event["metadata"]["event_type"] == "NETWORK_CONNECTION"
    assert event["metadata"]["event_timestamp"] == "2026-12-14T01:36:24Z"  # eventLastSeen
    assert event["metadata"]["product_event_type"] == "UnauthorizedAccess:EC2/SSHBruteForce"
    assert event["metadata"]["vendor_name"] == "AMAZON"
    assert event["metadata"]["product_name"] == "AWS GuardDuty"
    assert event["principal"] == {"ip": ["203.0.113.9"], "port": 51000}
    assert event["target"] == {
        "hostname": "DC01-Windows-AD",
        "ip": ["10.0.2.99", "10.0.2.10", "10.0.3.10"],  # the local address first, each once
        "port": 22,
        "resource": {"name": "i-REDACTED", "resource_type": "VIRTUAL_MACHINE"},
    }
    assert event["network"] == {"ip_protocol": "TCP", "direction": "INBOUND"}
    assert event["security_result"] == [
        {
            "rule_name": "UnauthorizedAccess:EC2/SSHBruteForce",
            "rule_id": "f0000000000000000000000000000001",
            "summary": "SSH brute force against DC01.",
            "description": "Someone is guessing SSH passwords.",
            "severity": "MEDIUM",
        }
    ]
    additional = event["additional"]
    assert additional["severity"] == "5"  # the number is kept
    assert additional["updatedAt"] == "2026-12-14T01:40:00.000Z"
    assert additional["service.count"] == "3"
    assert additional["service.action.actionType"] == "NETWORK_CONNECTION"
    assert additional["service.action.networkConnectionAction.blocked"] == "false"
    assert "service.eventLastSeen" not in additional
    assert "service.action.networkConnectionAction.remoteIpDetails.ipAddressV4" not in additional
    assert "resource.instanceDetails.instanceId" not in additional
    assert "resource.instanceDetails.tags" in additional  # lists stay whole


@pytest.mark.parametrize("word", ["OUTBOUND", "UNKNOWN"])
def test_outbound_or_unknown_puts_the_instance_in_principal(word: str) -> None:
    event = _dump(_with((*CONNECTION, "connectionDirection"), word))
    assert event["principal"]["resource"]["name"] == "i-REDACTED"
    assert event["principal"]["port"] == 22
    assert event["target"] == {"ip": ["203.0.113.9"], "port": 51000}
    assert event["network"]["direction"] == {"OUTBOUND": "OUTBOUND"}.get(word, "UNKNOWN_DIRECTION")


def test_bad_values_are_not_mapped_and_stay_in_additional() -> None:
    record = _with((*CONNECTION, "remoteIpDetails", "ipAddressV4"), "999.1.1.1")
    record["service"]["action"]["networkConnectionAction"]["localPortDetails"]["port"] = 70000
    record["service"]["action"]["networkConnectionAction"]["protocol"] = "SCTP"
    record["service"]["action"]["networkConnectionAction"]["connectionDirection"] = "SIDEWAYS"
    event = _dump(record)
    # An unknown direction word reads as "not inbound": the instance acted; the remote end has
    # only its port left, and the local port (70000) is not mapped.
    assert event["target"] == {"port": 51000}
    assert "port" not in event["principal"]
    additional = event["additional"]
    assert additional["service.action.networkConnectionAction.remoteIpDetails.ipAddressV4"] == (
        "999.1.1.1"
    )
    assert additional["service.action.networkConnectionAction.localPortDetails.port"] == "70000"
    assert additional["service.action.networkConnectionAction.protocol"] == "SCTP"
    assert additional["service.action.networkConnectionAction.connectionDirection"] == "SIDEWAYS"
    assert "direction" not in event.get("network", {})


def test_a_scoped_or_mapped_address() -> None:
    record = _with((*CONNECTION, "remoteIpDetails", "ipAddressV4"), "::ffff:198.51.100.7")
    assert _dump(record)["principal"]["ip"] == ["198.51.100.7"]  # stored as IPv4 (P7W-fix)
    record = _with((*CONNECTION, "remoteIpDetails", "ipAddressV4"), "fe80::1%eth0")
    assert "ip" not in _dump(record)["principal"]  # UDM refuses a scoped address


def test_port_probe_lists_every_prober_and_one_port_only_when_shared() -> None:
    def detail(remote: str, port: int) -> dict[str, Any]:
        return {
            "localIpDetails": {"ipAddressV4": "10.0.2.99"},
            "localPortDetails": {"port": port},
            "remoteIpDetails": {"ipAddressV4": remote},
        }

    action = {
        "actionType": "PORT_PROBE",
        "portProbeAction": {
            "portProbeDetails": [detail("203.0.113.1", 3389), detail("203.0.113.2", 3389)],
            "blocked": False,
        },
    }
    event = _dump(_with(("service", "action"), action))
    assert event["metadata"]["event_type"] == "NETWORK_CONNECTION"
    assert event["principal"] == {"ip": ["203.0.113.1", "203.0.113.2"]}
    assert event["target"]["ip"] == ["10.0.2.99", "10.0.2.10", "10.0.3.10"]
    assert event["target"]["port"] == 3389
    assert event["network"] == {"direction": "INBOUND"}
    assert "service.action.portProbeAction.portProbeDetails" in event["additional"]
    action["portProbeAction"]["portProbeDetails"].append(detail("203.0.113.1", 445))
    assert "port" not in _dump(_with(("service", "action"), action))["target"]
    action["portProbeAction"]["portProbeDetails"] = [detail("203.0.113.1", 3389), "odd"]
    assert "port" not in _dump(_with(("service", "action"), action))["target"]


def test_dns_request_the_instance_asked() -> None:
    action = {
        "actionType": "DNS_REQUEST",
        "dnsRequestAction": {"domain": "c2.example.net", "protocol": "UDP", "blocked": False},
    }
    event = _dump(_with(("service", "action"), action))
    assert event["metadata"]["event_type"] == "NETWORK_DNS"
    assert event["principal"]["resource"]["name"] == "i-REDACTED"
    assert "target" not in event
    assert event["network"] == {
        "ip_protocol": "UDP",
        "application_protocol": "DNS",
        "dns": {"questions": [{"name": "c2.example.net"}]},
    }
    del action["dnsRequestAction"]["domain"]
    assert _dump(_with(("service", "action"), action))["metadata"]["event_type"] == "GENERIC_EVENT"


def test_api_call_with_an_access_key() -> None:
    record = copy.deepcopy(BASE)
    record["resource"] = {
        "resourceType": "AccessKey",
        "accessKeyDetails": {"userName": "adm-carol.lee", "accessKeyId": "ASIAEXAMPLE"},
    }
    record["service"]["action"] = {
        "actionType": "AWS_API_CALL",
        "awsApiCallAction": {
            "api": "ListBuckets",
            "serviceName": "s3.amazonaws.com",
            "remoteIpDetails": {"ipAddressV4": "198.51.100.20"},
        },
    }
    event = _dump(record)
    assert event["metadata"]["event_type"] == "USER_RESOURCE_ACCESS"
    assert event["principal"] == {"ip": ["198.51.100.20"], "user": {"userid": "adm-carol.lee"}}
    assert "target" not in event
    assert event["additional"]["service.action.awsApiCallAction.api"] == "ListBuckets"
    assert event["additional"]["resource.accessKeyDetails.accessKeyId"] == "ASIAEXAMPLE"


def test_s3_bucket_is_the_target() -> None:
    record = copy.deepcopy(BASE)
    record["resource"] = {
        "resourceType": "S3Bucket",
        "s3BucketDetails": [{"name": "threathunt-vpcflow-ACCOUNT_ID"}, {"name": "second"}],
    }
    record["service"]["action"] = {"actionType": "AWS_API_CALL", "awsApiCallAction": {}}
    event = _dump(record)
    assert event["target"] == {
        "resource": {"name": "threathunt-vpcflow-ACCOUNT_ID", "resource_type": "STORAGE_BUCKET"}
    }
    assert "resource.s3BucketDetails" in event["additional"]


def test_other_resource_and_no_action_is_generic() -> None:
    record = copy.deepcopy(BASE)
    record["resource"] = {"resourceType": "EKSCluster", "eksClusterDetails": {"name": "lab"}}
    del record["service"]["action"]
    event = _dump(record)
    assert event["metadata"]["event_type"] == "GENERIC_EVENT"
    assert "target" not in event and "principal" not in event
    assert event["additional"]["resource.eksClusterDetails.name"] == "lab"


def test_instance_with_no_usable_parts() -> None:
    record = _with(("resource", "instanceDetails"), {"instanceId": 7, "tags": "x"})
    assert "resource" not in _dump(record)["target"]


@pytest.mark.parametrize(
    ("score", "band"),
    [
        (0, "LOW"),
        (1, "LOW"),
        (3.9, "LOW"),
        (4, "MEDIUM"),
        (6.9, "MEDIUM"),
        (7, "HIGH"),
        (8.9, "HIGH"),
        (10, "HIGH"),
        (10.5, None),
        (-1, None),
        (True, None),
        ("8", None),
    ],
)
def test_severity_bands(score: object, band: str | None) -> None:
    result = _dump(_with(("severity",), score))["security_result"][0]
    assert result.get("severity") == band


def test_updated_at_is_the_time_when_event_last_seen_is_missing_or_bad() -> None:
    for value in (..., "yesterday", "2026-12-14T01:36:24", 17):
        event = _dump(_with(("service", "eventLastSeen"), value))
        assert event["metadata"]["event_timestamp"] == "2026-12-14T01:40:00Z"
        assert "updatedAt" not in event["additional"]


@pytest.mark.parametrize(
    ("record", "reason"),
    [
        ("not json", "finding is not JSON"),
        ("[1, 2]", "finding is not a JSON object"),
        ('{"id": "a", "id": "b"}', "not strict JSON"),
        ('{"id": "\\ud800", "type": "x"}', "lone surrogate"),
        (_with(("id",), ...), "no text id"),
        (_with(("id",), ""), "no text id"),
        (_with(("type",), 5), "no text type"),
    ],
)
def test_refused_findings(record: dict[str, Any] | str, reason: str) -> None:
    with pytest.raises(ParseError, match=reason):
        parse_guardduty(_raw(record))


def test_a_finding_with_no_time_is_refused() -> None:
    record = _with(("service", "eventLastSeen"), ...)
    record["updatedAt"] = "2026-12-14T01:40:00"  # no zone
    with pytest.raises(ParseError, match="no time with a zone"):
        parse_guardduty(_raw(record))


def test_a_finding_nested_too_deep_is_refused() -> None:
    deep: dict[str, Any] = {"x": 1}
    for _ in range(9):
        deep = {"d": deep}
    record = _with(("extra",), deep)
    with pytest.raises(ParseError, match="nested more than 8 levels"):
        parse_guardduty(_raw(record))


def test_event_type_enum_values_exist() -> None:
    assert EventType.USER_RESOURCE_ACCESS.value == "USER_RESOURCE_ACCESS"
