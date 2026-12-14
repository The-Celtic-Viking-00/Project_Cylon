"""Tests for the Route 53 Resolver query log parser: Phase 11, Block 11.3 (`parsers/route53.py`).

Rules: docs/log-sources.md, "AWS_ROUTE_53". One query log line (canonical JSON text, as the
splitter makes it) gives one `NETWORK_DNS` event. Expected values are written by hand from the
mapping table; the whole-file sample is `tests/samples/AWS_ROUTE_53/queries.log.gz`.
"""

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import PARSERS, ParseError
from hunter_killer.parsers.route53 import RCODES, RECORD_TYPES, parse_route53
from hunter_killer.udm import Action, EventType, IpProtocol, LogType, UdmEvent
from hunter_killer.udm.event_id import canonical_json

T = datetime(2026, 12, 13, 9, 0, tzinfo=UTC)
BASE: dict[str, Any] = {
    "version": "1.100000",
    "account_id": "111122223333",
    "region": "us-east-2",
    "vpc_id": "vpc-REDACTED",
    "query_timestamp": "2026-12-13T08:15:02Z",
    "query_name": "www.example.com.",
    "query_type": "A",
    "query_class": "IN",
    "rcode": "NOERROR",
    "answers": [{"Rdata": "192.0.2.44", "Type": "A", "Class": "IN"}],
    "srcaddr": "10.0.2.30",
    "srcport": "41532",
    "transport": "UDP",
    "srcids": {"instance": "i-REDACTED"},
}
BASE_LEFT = {
    "version": "1.100000",
    "account_id": "111122223333",
    "region": "us-east-2",
    "vpc_id": "vpc-REDACTED",
    "query_class": "IN",
}


def _raw(record: dict[str, Any] | str) -> RawLog:
    text = record if isinstance(record, str) else canonical_json(record)
    return RawLog(
        text=text,
        log_type=LogType.AWS_ROUTE_53,
        source_file="q.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _one(record: dict[str, Any]) -> UdmEvent:
    [event] = parse_route53(_raw(record))
    return event


def _with(**changes: Any) -> dict[str, Any]:
    return {**BASE, **changes}


def _without(*names: str) -> dict[str, Any]:
    return {k: v for k, v in BASE.items() if k not in names}


def _dns(event: UdmEvent) -> Any:
    assert event.network is not None and event.network.dns is not None
    return event.network.dns


# --- registration and the whole event ------------------------------------------------------------


def test_the_parser_is_registered() -> None:
    assert PARSERS[LogType.AWS_ROUTE_53] is parse_route53


def test_another_log_type_is_a_runner_bug() -> None:
    raw = RawLog(
        text="{}",
        log_type=LogType.WAZUH,
        source_file="a",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    with pytest.raises(ValueError, match="parse_route53 got a WAZUH record"):
        parse_route53(raw)


def test_a_plain_lookup() -> None:
    event = _one(BASE)
    dumped = event.model_dump(mode="json", exclude_none=True, exclude_defaults=True)
    del dumped["metadata"]["id"], dumped["metadata"]["ingested_timestamp"]
    assert dumped == {
        "metadata": {
            "event_type": "NETWORK_DNS",
            "event_timestamp": "2026-12-13T08:15:02Z",
            "log_type": "AWS_ROUTE_53",
            "vendor_name": "AMAZON",
            "product_name": "AWS Route 53 Resolver",
        },
        "principal": {
            "ip": ["10.0.2.30"],
            "port": 41532,
            "resource": {"name": "i-REDACTED", "resource_type": "VIRTUAL_MACHINE"},
        },
        "network": {
            "ip_protocol": "UDP",
            "application_protocol": "DNS",
            "dns": {
                "questions": [{"name": "www.example.com.", "type": 1}],
                "answers": [{"data": "192.0.2.44", "type": 1}],
                "response_code": 0,
            },
        },
        "additional": BASE_LEFT,
    }


# --- the tables ----------------------------------------------------------------------------------


def test_the_record_type_table_is_the_doc_table() -> None:
    # docs/udm-subset.md, "DNS numbers (Phase 11, Route 53)", copied by hand.
    assert RECORD_TYPES == {
        "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
        "SRV": 33, "NAPTR": 35, "DS": 43, "RRSIG": 46, "DNSKEY": 48, "SVCB": 64, "HTTPS": 65,
        "ANY": 255, "CAA": 257,
    }  # fmt: skip


def test_the_response_code_table_is_the_doc_table() -> None:
    assert RCODES == {
        "NOERROR": 0, "FORMERR": 1, "SERVFAIL": 2, "NXDOMAIN": 3, "NOTIMP": 4, "REFUSED": 5,
        "YXDOMAIN": 6, "YXRRSET": 7, "NXRRSET": 8, "NOTAUTH": 9, "NOTZONE": 10,
    }  # fmt: skip


@pytest.mark.parametrize(("word", "number"), sorted(RECORD_TYPES.items()))
def test_every_record_type_gives_its_number(word: str, number: int) -> None:
    dns = _dns(_one(_with(query_type=word, answers=[{"Rdata": "x", "Type": word}])))
    assert dns.questions[0].type == number
    assert dns.answers[0].type == number


@pytest.mark.parametrize(("word", "number"), sorted(RCODES.items()))
def test_every_rcode_gives_its_number(word: str, number: int) -> None:
    assert _dns(_one(_with(rcode=word))).response_code == number


@pytest.mark.parametrize(
    ("word", "number"), [("TYPE0", 0), ("TYPE65534", 65534), ("TYPE65535", 65535), ("TYPE7", 7)]
)
def test_a_numbered_type_gives_its_number(word: str, number: int) -> None:
    event = _one(_with(query_type=word))
    assert _dns(event).questions[0].type == number
    assert "query_type" not in event.additional


@pytest.mark.parametrize(
    "word",
    [
        "a",
        "txt",
        "TYPE65536",
        "TYPE",
        "TYPE-1",
        "TYPE+1",
        "TYPE٣",
        "TYPE 1",
        "TYPE000001",
        "TYPE00001",  # leading zeros: not how DNS tools write a type
        "TYPE01",
        "",
        " A",
        "TYPE" + "1" * 5000,  # past Python's int() digit limit: must not crash
    ],
)
def test_another_type_word_stays_in_additional(word: str) -> None:
    event = _one(_with(query_type=word))
    assert _dns(event).questions[0].type is None
    assert event.additional["query_type"] == word


@pytest.mark.parametrize("value", [16, None, ["A"], {"x": "A"}, True])
def test_a_type_that_is_not_text_stays_in_additional(value: Any) -> None:
    event = _one(_with(query_type=value))
    assert _dns(event).questions[0].type is None
    if value is None:
        assert "query_type" not in event.additional  # null is no value
    else:
        assert "query_type" in event.additional or "query_type.x" in event.additional


@pytest.mark.parametrize("word", ["noerror", "BADVERS", "", "3", "NXDOMAIN "])
def test_another_rcode_stays_in_additional(word: str) -> None:
    event = _one(_with(rcode=word))
    assert _dns(event).response_code is None
    assert event.additional["rcode"] == word


def test_no_rcode_is_no_response_code() -> None:
    event = _one(_without("rcode"))
    assert _dns(event).response_code is None
    assert "rcode" not in event.additional


# --- the question --------------------------------------------------------------------------------


def test_the_name_is_kept_as_written() -> None:
    event = _one(_with(query_name="WWW.Example.COM."))
    assert _dns(event).questions[0].name == "WWW.Example.COM."


@pytest.mark.parametrize("value", [None, 5, ["a."], {"a": "b"}])
def test_no_name_text_is_a_generic_event(value: Any) -> None:
    record = _without("query_name") if value is None else _with(query_name=value)
    event = _one(record)
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert _dns(event).questions == []
    assert event.additional["query_type"] == "A"  # a type with no question stays in additional
    assert _dns(event).response_code == 0  # the rest of the DNS facts are still mapped
    assert event.network is not None and event.network.application_protocol is not None


# --- answers -------------------------------------------------------------------------------------


def test_answers_keep_their_order_and_types() -> None:
    answers = [
        {"Rdata": "example.com.", "Type": "CNAME", "Class": "IN"},
        {"Rdata": "192.0.2.44", "Type": "A", "Class": "IN"},
        {"Rdata": "192.0.2.45", "Type": "A"},  # no Class: nothing to keep
    ]
    dns = _dns(_one(_with(answers=answers)))
    assert [(a.data, a.type) for a in dns.answers] == [
        ("example.com.", 5),
        ("192.0.2.44", 1),
        ("192.0.2.45", 1),
    ]


def test_odd_answer_parts_stay_in_additional_by_index() -> None:
    answers = [
        {"Rdata": "a", "Type": "A", "Class": "IN"},
        {"Rdata": "b", "Type": "NULL", "Class": "CH", "TTL": 300, "Extra": {"x": "y"}},
        {"Rdata": "c", "Type": 5},
    ]
    event = _one(_with(answers=answers))
    assert [(a.data, a.type) for a in _dns(event).answers] == [("a", 1), ("b", None), ("c", None)]
    assert {k: v for k, v in event.additional.items() if k.startswith("answers.")} == {
        "answers.1.Type": "NULL",
        "answers.1.Class": "CH",
        "answers.1.TTL": "300",
        "answers.1.Extra.x": "y",
        "answers.2.Type": "5",
    }


def test_empty_and_null_answers_are_no_answers() -> None:
    assert _dns(_one(_with(answers=[]))).answers == []
    assert _dns(_one(_with(answers=None))).answers == []
    assert "answers" not in _one(_with(answers=None)).additional


@pytest.mark.parametrize(
    ("answers", "reason"),
    [
        ({"Rdata": "x"}, "answers is not a list"),
        ("192.0.2.1", "answers is not a list"),
        ([["x"]], "an answer has no text Rdata"),
        (["x"], "an answer has no text Rdata"),
        ([{"Type": "A"}], "an answer has no text Rdata"),
        ([{"Rdata": None}], "an answer has no text Rdata"),
        ([{"Rdata": 5}], "an answer has no text Rdata"),
        ([{"Rdata": "ok"}, {"Rdata": ["x"]}], "an answer has no text Rdata"),
    ],
)
def test_broken_answers_are_parse_errors(answers: Any, reason: str) -> None:
    with pytest.raises(ParseError) as caught:
        parse_route53(_raw(_with(answers=answers)))
    assert caught.value.reason == reason


# --- who asked -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "stored"),
    [
        ("10.0.2.30", "10.0.2.30"),
        ("::ffff:10.0.2.30", "10.0.2.30"),  # IPv4-mapped: stored as IPv4 (P7W-fix rule)
        ("2001:db8::30", "2001:db8::30"),
    ],
)
def test_the_source_address(given: str, stored: str) -> None:
    event = _one(_with(srcaddr=given))
    assert [str(ip) for ip in event.principal.ip] == [stored]


@pytest.mark.parametrize("given", ["not-an-ip", "fe80::1%eth0", "10.0.2.300", ""])
def test_a_bad_source_address_is_a_parse_error(given: str) -> None:
    with pytest.raises(ParseError, match=r"principal\.ip"):
        parse_route53(_raw(_with(srcaddr=given)))


@pytest.mark.parametrize("value", [5, ["10.0.2.30"], {"a": "b"}, True])
def test_a_source_address_that_is_not_text_is_a_parse_error(value: Any) -> None:
    with pytest.raises(ParseError) as caught:
        parse_route53(_raw(_with(srcaddr=value)))
    assert caught.value.reason == "srcaddr is not text"


def test_no_source_is_no_principal_address() -> None:
    event = _one(_without("srcaddr", "srcport"))
    assert event.principal.ip == [] and event.principal.port is None


@pytest.mark.parametrize(("given", "port"), [("0", 0), ("53", 53), ("65535", 65535), ("00053", 53)])
def test_the_source_port(given: str, port: int) -> None:
    assert _one(_with(srcport=given)).principal.port == port


@pytest.mark.parametrize(
    "given",
    [
        "65536",
        "99999",
        "-1",
        "+53",
        " 53",
        "53 ",
        "5_3",
        "٥٣",
        "",
        "123456",
        "000053",
        "0x35",
        53,
        None,
    ],
)
def test_a_bad_source_port_is_a_parse_error(given: Any) -> None:
    if given is None:
        assert _one(_with(srcport=given)).principal.port is None  # null is no value
        return
    with pytest.raises(ParseError) as caught:
        parse_route53(_raw(_with(srcport=given)))
    assert caught.value.reason == "srcport is not a port number"


def test_the_instance_is_the_principal_resource() -> None:
    resource = _one(BASE).principal.resource
    assert resource is not None
    assert (resource.name, str(resource.resource_type)) == (
        "i-REDACTED",
        "VIRTUAL_MACHINE",
    )


def test_other_source_ids_stay_in_additional() -> None:
    srcids = {
        "instance": "i-1",
        "resolver_endpoint": "rslvr-in-1",
        "resolver_network_interface": "rni-1",
    }
    event = _one(_with(srcids=srcids))
    assert event.principal.resource is not None and event.principal.resource.name == "i-1"
    assert event.additional["srcids.resolver_endpoint"] == "rslvr-in-1"
    assert event.additional["srcids.resolver_network_interface"] == "rni-1"
    assert "srcids.instance" not in event.additional


@pytest.mark.parametrize("srcids", [{"instance": 5}, {"instance": None}, "i-1", ["i-1"], {}])
def test_no_instance_text_is_no_resource(srcids: Any) -> None:
    event = _one(_with(srcids=srcids))
    assert event.principal.resource is None


# --- transport and DNS Firewall ------------------------------------------------------------------


@pytest.mark.parametrize(("word", "protocol"), [("UDP", IpProtocol.UDP), ("TCP", IpProtocol.TCP)])
def test_transport(word: str, protocol: IpProtocol) -> None:
    event = _one(_with(transport=word))
    assert event.network is not None and event.network.ip_protocol is protocol
    assert "transport" not in event.additional


@pytest.mark.parametrize("word", ["udp", "SCTP", "DoH", "", 17])
def test_another_transport_stays_in_additional(word: Any) -> None:
    event = _one(_with(transport=word))
    assert event.network is not None and event.network.ip_protocol is None
    assert event.additional["transport"] == str(word)


@pytest.mark.parametrize(
    ("word", "action"),
    [("BLOCK", Action.BLOCK), ("ALLOW", Action.ALLOW), ("ALERT", Action.ALLOW)],
)
def test_firewall_actions(word: str, action: Action) -> None:
    event = _one(_with(firewall_rule_action=word, firewall_rule_group_id="rslvr-frg-1"))
    [result] = event.security_result
    assert result.action == [action]
    assert result.rule_id == "rslvr-frg-1"
    assert event.additional["firewall_rule_action"] == word  # kept, so ALERT can be hunted


@pytest.mark.parametrize("word", ["block", "DENY", "", 1])
def test_another_firewall_action_sets_no_action(word: Any) -> None:
    event = _one(_with(firewall_rule_action=word, firewall_rule_group_id="rslvr-frg-1"))
    [result] = event.security_result
    assert result.action == []
    assert result.rule_id == "rslvr-frg-1"
    assert event.additional["firewall_rule_action"] == str(word)


def test_an_action_without_a_group() -> None:
    [result] = _one(_with(firewall_rule_action="BLOCK")).security_result
    assert (result.action, result.rule_id) == ([Action.BLOCK], None)


def test_no_firewall_fields_is_no_security_result() -> None:
    assert _one(BASE).security_result == []


def test_a_group_id_that_is_not_text_stays_in_additional() -> None:
    event = _one(_with(firewall_rule_group_id=7))
    assert event.security_result == []
    assert event.additional["firewall_rule_group_id"] == "7"


# --- time ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "stored"),
    [
        ("2026-12-13T08:15:02Z", datetime(2026, 12, 13, 8, 15, 2, tzinfo=UTC)),
        ("2026-12-13T03:15:02-05:00", datetime(2026, 12, 13, 8, 15, 2, tzinfo=UTC)),
        ("2026-12-13T08:15:02.25Z", datetime(2026, 12, 13, 8, 15, 2, 250000, tzinfo=UTC)),
    ],
)
def test_the_query_time(given: str, stored: datetime) -> None:
    assert _one(_with(query_timestamp=given)).metadata.event_timestamp == stored


@pytest.mark.parametrize(
    ("given", "reason"),
    [
        (None, "query log record has no query_timestamp"),
        (1612461115, "query log record has no query_timestamp"),
        ("2026-12-13T08:15:02", "query_timestamp has no time zone"),
        ("yesterday", "query_timestamp is not a time"),
        ("0001-01-01T00:00:00+05:00", "query_timestamp is not a time"),
        ("9999-12-31T23:30:00-05:00", "query_timestamp is not a time"),
    ],
)
def test_a_bad_query_time_is_a_parse_error(given: Any, reason: str) -> None:
    record = _without("query_timestamp") if given is None else _with(query_timestamp=given)
    with pytest.raises(ParseError) as caught:
        parse_route53(_raw(record))
    assert caught.value.reason == reason


# --- everything else -----------------------------------------------------------------------------


def test_a_record_with_every_field_mapped_has_no_additional() -> None:
    # P11-fix (N1): nothing is left over, so the event has no `additional` at all.
    record = {
        "query_timestamp": "2026-12-13T08:15:02Z",
        "query_name": "www.example.com.",
        "query_type": "A",
        "rcode": "NOERROR",
        "answers": [{"Rdata": "192.0.2.44", "Type": "A", "Class": "IN"}],
        "srcaddr": "10.0.2.30",
        "srcport": "41532",
        "transport": "UDP",
        "srcids": {"instance": "i-REDACTED"},
        "firewall_rule_group_id": "rslvr-frg-1",
    }
    event = _one(record)
    assert event.additional == {}
    assert event.security_result[0].rule_id == "rslvr-frg-1"


def test_unknown_fields_are_kept_by_dotted_path() -> None:
    event = _one(
        _with(
            additional_properties={"is_delayed": "true", "deep": {"er": 1}},
            new_field=[1, 2],
            flag=False,
            nothing=None,
        )
    )
    assert event.additional["additional_properties.is_delayed"] == "true"
    assert event.additional["additional_properties.deep.er"] == "1"
    assert event.additional["new_field"] == "[1,2]"
    assert event.additional["flag"] == "false"
    assert "nothing" not in event.additional


def test_a_clashing_dotted_name_keeps_both_values() -> None:
    event = _one(
        _with(**{"srcids.resolver_endpoint": "first", "srcids": {"resolver_endpoint": "x"}})
    )
    kept = {
        event.additional["srcids.resolver_endpoint"],
        event.additional["srcids.resolver_endpoint#2"],
    }
    assert kept == {"first", "x"}


def test_a_huge_number_is_kept_as_written() -> None:
    text = canonical_json(BASE)[:-1] + ',"big":' + "9" * 400 + "}"
    [event] = parse_route53(_raw(text))
    assert event.additional["big"] == "9" * 400


def test_nesting_past_eight_levels_is_a_parse_error() -> None:
    deep: Any = "x"
    for _ in range(9):
        deep = {"k": deep}
    with pytest.raises(ParseError) as caught:
        parse_route53(_raw(_with(extra=deep)))
    assert caught.value.reason == "query log record is nested more than 8 levels"
    ok: Any = "x"
    for _ in range(8):
        ok = {"k": ok}
    assert _one(_with(extra=ok)).additional["extra" + ".k" * 8] == "x"


STRICT = "query log record is not strict JSON (a duplicate key, NaN, or nested too deeply)"
SURROGATE = "query log record holds text that is not valid Unicode (a lone surrogate)"


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("not json", "query log record is not JSON"),
        ("[1, 2]", "query log record is not a JSON object"),
        ('"x"', "query log record is not a JSON object"),
        ('{"a": 1, "a": 2}', STRICT),
        ('{"a": NaN}', STRICT),
        ("[" * 100_000 + "]" * 100_000, STRICT),
        ('{"query_name": "\\ud800"}', SURROGATE),
    ],
)
def test_text_that_is_not_a_record(text: str, reason: str) -> None:
    with pytest.raises(ParseError) as caught:
        parse_route53(_raw(text))
    assert caught.value.reason == reason


def test_no_reason_quotes_the_record() -> None:
    marker = "marker-value-in-the-line"
    for record in (
        _with(srcport=marker),
        _with(srcaddr=marker),
        _with(query_timestamp=marker),
        _with(answers=[{"Rdata": [marker]}]),
    ):
        with pytest.raises(ParseError) as caught:
            parse_route53(_raw(record))
        assert marker not in caught.value.reason


def test_the_same_line_gives_the_same_event() -> None:
    assert _one(BASE) == _one(json.loads(canonical_json(BASE)))
