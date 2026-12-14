"""Tests for the Suricata eve.json parser: Phase 12, Block 12.4 (`parsers/suricata.py`).

Rules: docs/log-sources.md, "SURICATA_EVE". One eve line gives one event, typed by its
`event_type`. Expected values are written by hand from the mapping tables; the whole-file samples
are `tests/samples/SURICATA_EVE/eve.json` and, over syslog, `tests/samples/NIX_SYSTEM/suricata.log`.
"""

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import PARSERS, ParseError
from hunter_killer.parsers.nix_system import parse_nix_system
from hunter_killer.parsers.suricata import eve_fields, parse_suricata_eve, read_eve
from hunter_killer.udm import (
    Action,
    ApplicationProtocol,
    EventType,
    IpProtocol,
    LogType,
    Severity,
    UdmEvent,
)

T = datetime(2026, 12, 13, 18, 0, tzinfo=UTC)
STAMP = "2026-12-13T17:41:02.118204+0000"
NOT_A_TIME = "timestamp is not a time"
NOT_STRICT = "eve record is not strict JSON (a duplicate key, NaN, or nested too deeply)"
BASE: dict[str, Any] = {
    "timestamp": STAMP,
    "event_type": "flow",
    "src_ip": "10.0.1.10",
    "src_port": 51544,
    "dest_ip": "10.0.2.30",
    "dest_port": 22,
    "proto": "TCP",
}


def _raw(record: dict[str, Any] | str, log_type: LogType = LogType.SURICATA_EVE) -> RawLog:
    text = record if isinstance(record, str) else json.dumps(record)
    return RawLog(
        text=text,
        log_type=log_type,
        source_file="eve.json",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _one(**changes: Any) -> UdmEvent:
    """BASE with `changes` (a value of None removes that name), parsed."""
    record = {**BASE, **changes}
    record = {key: value for key, value in record.items() if value is not None}
    [event] = parse_suricata_eve(_raw(record))
    return event


def _reason(record: dict[str, Any] | str) -> str:
    with pytest.raises(ParseError) as caught:
        parse_suricata_eve(_raw(record))
    return caught.value.reason


# --- the basics --------------------------------------------------------------------------------


def test_registered_for_its_label() -> None:
    assert PARSERS[LogType.SURICATA_EVE] is parse_suricata_eve


def test_another_label_is_the_runners_bug() -> None:
    with pytest.raises(ValueError, match="parse_suricata_eve got a NIX_SYSTEM record"):
        parse_suricata_eve(_raw(BASE, LogType.NIX_SYSTEM))


def test_a_flow_is_a_connection_between_its_two_ends() -> None:
    event = _one()
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION
    assert event.metadata.event_timestamp == datetime(2026, 12, 13, 17, 41, 2, 118204, tzinfo=UTC)
    assert (event.metadata.vendor_name, event.metadata.product_name) == ("OISF", "Suricata")
    assert event.metadata.product_event_type == "flow"
    assert [str(ip) for ip in event.principal.ip] == ["10.0.1.10"]
    assert (event.principal.port, event.target.port) == (51544, 22)
    assert [str(ip) for ip in event.target.ip] == ["10.0.2.30"]
    assert event.network is not None
    assert event.network.ip_protocol is IpProtocol.TCP
    assert event.additional == {}


def test_the_description_is_the_whole_line() -> None:
    text = json.dumps(BASE)
    [event] = parse_suricata_eve(_raw(text))
    assert event.metadata.description == text


def test_the_record_read_is_not_changed() -> None:
    record = read_eve(json.dumps({**BASE, "flow": {"bytes_toserver": 5, "state": "new"}}))
    before = json.dumps(record)
    eve_fields(record, "line")
    assert json.dumps(record) == before  # `_take` copies each nested object before it changes it


@pytest.mark.parametrize(
    ("changes", "event_type"),
    [
        ({"event_type": "anomaly"}, EventType.GENERIC_EVENT),
        ({"event_type": "stats"}, EventType.GENERIC_EVENT),
        ({"event_type": "fileinfo"}, EventType.NETWORK_CONNECTION),
        ({"event_type": "flow", "dest_ip": None}, EventType.GENERIC_EVENT),
        ({"event_type": "flow", "src_ip": None}, EventType.GENERIC_EVENT),
        ({"event_type": "http"}, EventType.NETWORK_HTTP),
        ({"event_type": "dns"}, EventType.NETWORK_CONNECTION),  # no question: not a lookup
        ({"event_type": "dns", "dns": {"rrname": "a.example"}}, EventType.NETWORK_DNS),
    ],
)
def test_the_type_follows_event_type(changes: dict[str, Any], event_type: EventType) -> None:
    assert _one(**changes).metadata.event_type is event_type


# --- refused lines -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("record", "reason"),
    [
        ("not json", "eve record is not JSON"),
        ('{"a":1,"a":2}', NOT_STRICT),
        ('{"timestamp":NaN,"event_type":"flow"}', NOT_STRICT),
        ("[1, 2]", "not a Suricata eve record (no event_type)"),
        ({"timestamp": STAMP}, "not a Suricata eve record (no event_type)"),
        ({"timestamp": STAMP, "event_type": 5}, "not a Suricata eve record (no event_type)"),
        ({"event_type": "flow"}, "eve record has no timestamp"),
        ({"event_type": "flow", "timestamp": 1765647662}, "eve record has no timestamp"),
        ({"event_type": "flow", "timestamp": "yesterday"}, "timestamp is not a time"),
        ({"event_type": "flow", "timestamp": "2026-12-13T17:41:02"}, "timestamp has no time zone"),
        # Past the calendar's ends once moved to UTC.
        ({"event_type": "flow", "timestamp": "0001-01-01T00:00:00+0500"}, NOT_A_TIME),
        ({"event_type": "flow", "timestamp": "9999-12-31T23:30:00-0500"}, NOT_A_TIME),
        ({**BASE, "src_ip": 10}, "src_ip is not text"),
        ({**BASE, "dest_ip": ["10.0.0.1"]}, "dest_ip is not text"),
        ({**BASE, "src_port": "22"}, "src_port is not a port number"),
        ({**BASE, "src_port": True}, "src_port is not a port number"),
        ({**BASE, "dest_port": 65536}, "dest_port is not a port number"),
        ({**BASE, "dest_port": -1}, "dest_port is not a port number"),
        ({**BASE, "dest_port": 22.0}, "dest_port is not a port number"),
    ],
)
def test_bad_lines_are_refused_with_a_reason(record: dict[str, Any] | str, reason: str) -> None:
    assert _reason(record) == reason


def test_a_bad_address_is_refused_by_the_model_without_its_value() -> None:
    reason = _reason({**BASE, "src_ip": "10.0.1.999<script>"})
    assert reason.startswith("event does not fit UDM: principal.ip.0")
    assert "<script>" not in reason


def test_a_lone_surrogate_is_refused() -> None:
    reason = _reason('{"timestamp":"' + STAMP + '","event_type":"flow","x":"\\ud800"}')
    assert reason == "eve record holds text that is not valid Unicode (a lone surrogate)"


def test_nesting_past_eight_levels_is_refused() -> None:
    deep: Any = "leaf"
    for _ in range(9):
        deep = {"k": deep}
    assert _reason({**BASE, "deep": deep}) == "eve record is nested more than 8 levels"


def test_an_ipv4_mapped_address_is_stored_as_ipv4() -> None:
    event = _one(src_ip="::ffff:10.0.1.10", dest_ip="fe80:0000:0000:0000:0000:0000:0000:0001")
    assert [str(ip) for ip in event.principal.ip] == ["10.0.1.10"]
    assert [str(ip) for ip in event.target.ip] == ["fe80::1"]  # Suricata writes IPv6 in full


# --- protocols and connection IDs --------------------------------------------------------------


@pytest.mark.parametrize(
    ("proto", "expected", "kept"),
    [
        ("TCP", IpProtocol.TCP, False),
        ("udp", IpProtocol.UDP, False),
        ("IPv6-ICMP", IpProtocol.ICMP6, False),
        ("ICMP", IpProtocol.ICMP, False),
        ("SCTP", IpProtocol.SCTP, False),
        ("047", IpProtocol.GRE, False),
        ("17", IpProtocol.UDP, False),
        ("253", IpProtocol.UNKNOWN_IP_PROTOCOL, True),
        ("256", None, True),
        ("0006", None, True),
        ("HOPOPT", None, True),
        ("٦", None, True),  # an Arabic-Indic six: a digit to Python, not to Suricata
    ],
)
def test_protocol(proto: str, expected: IpProtocol | None, kept: bool) -> None:  # noqa: FBT001
    event = _one(proto=proto)
    # Nothing else in BASE fills `network`: with no protocol read, there is no network part.
    assert (event.network.ip_protocol if event.network else None) is expected
    assert ("proto" in event.additional) is kept


@pytest.mark.parametrize(
    ("app", "expected"),
    [
        ("ssh", ApplicationProtocol.SSH),
        ("dns", ApplicationProtocol.DNS),
        ("krb5", ApplicationProtocol.KRB5),
        ("tls", None),
        ("failed", None),
        ("SSH", None),  # Suricata writes its words in lower case; another spelling is kept
    ],
)
def test_app_proto(app: str, expected: ApplicationProtocol | None) -> None:
    event = _one(app_proto=app)
    assert event.network is not None
    assert event.network.application_protocol is expected
    assert ("app_proto" in event.additional) is (expected is None)


def test_flow_id_and_community_id_join_one_connection() -> None:
    event = _one(flow_id=1123581321345589, community_id="1:Xn3Jd2c8vZr1Q0b8mUe0aYv3k1s=")
    assert event.network is not None
    assert event.network.session_id == "1123581321345589"
    assert event.network.community_id == "1:Xn3Jd2c8vZr1Q0b8mUe0aYv3k1s="


@pytest.mark.parametrize("flow_id", [True, -1, 2**63, "123", 1.5])
def test_a_flow_id_that_is_not_a_whole_number_stays_in_additional(flow_id: object) -> None:
    event = _one(flow_id=flow_id)
    assert event.network is not None
    assert event.network.session_id is None
    assert "flow_id" in event.additional


def test_an_empty_community_id_stays_in_additional() -> None:
    event = _one(community_id="")
    assert event.network is not None
    assert event.network.community_id is None
    assert event.additional["community_id"] == ""


def test_flow_counters_by_side() -> None:
    flow = {
        "pkts_toserver": 14,
        "pkts_toclient": 12,
        "bytes_toserver": 2958,
        "bytes_toclient": 3870,
        "state": "closed",
    }
    event = _one(flow=flow)
    assert event.network is not None
    assert (event.network.sent_bytes, event.network.received_bytes) == (2958, 3870)
    assert (event.network.sent_packets, event.network.received_packets) == (14, 12)
    assert event.additional == {"flow.state": "closed"}


def test_a_bad_counter_stays_in_additional() -> None:
    event = _one(flow={"bytes_toserver": -5, "pkts_toclient": True})
    assert event.network is not None
    assert (event.network.sent_bytes, event.network.received_packets) == (None, None)
    assert event.additional == {"flow.bytes_toserver": "-5", "flow.pkts_toclient": "true"}


def test_a_flow_that_is_not_an_object_stays_in_additional() -> None:
    event = _one(flow=[1, 2])
    assert event.additional == {"flow": "[1,2]"}


# --- the sensor --------------------------------------------------------------------------------


def test_host_is_the_sensor() -> None:
    event = _one(host="lnx01-sensor")
    assert event.observer is not None
    assert event.observer.hostname == "lnx01-sensor"


@pytest.mark.parametrize("host", ["", 7])
def test_an_empty_or_odd_host_stays_in_additional(host: object) -> None:
    event = _one(host=host)
    assert event.observer is None
    assert "host" in event.additional


# --- alerts ------------------------------------------------------------------------------------

ALERT = {
    "action": "allowed",
    "gid": 1,
    "signature_id": 2001219,
    "rev": 20,
    "signature": "ET SCAN Potential SSH Scan",
    "category": "Attempted Information Leak",
    "severity": 2,
}


def test_an_alert_is_a_security_result() -> None:
    event = _one(event_type="alert", alert=ALERT)
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION
    [result] = event.security_result
    assert result.action == [Action.ALLOW]
    assert result.rule_id == "2001219"
    assert result.rule_name == result.summary == "ET SCAN Potential SSH Scan"
    assert result.category_details == ["Attempted Information Leak"]
    assert result.severity is Severity.MEDIUM
    assert event.additional == {"alert.gid": "1", "alert.rev": "20"}


@pytest.mark.parametrize(
    ("priority", "severity"),
    [
        (1, Severity.HIGH),
        (2, Severity.MEDIUM),
        (3, Severity.LOW),
        (4, Severity.INFORMATIONAL),
        (255, Severity.INFORMATIONAL),
        (0, None),
        (256, None),
        (True, None),
        ("1", None),
    ],
)
def test_alert_severity(priority: object, severity: Severity | None) -> None:
    event = _one(event_type="alert", alert={**ALERT, "severity": priority})
    [result] = event.security_result
    assert result.severity is severity
    assert ("alert.severity" in event.additional) is (severity is None)


@pytest.mark.parametrize(
    ("action", "expected"), [("allowed", [Action.ALLOW]), ("blocked", [Action.BLOCK]), ("drop", [])]
)
def test_alert_action(action: str, expected: list[Action]) -> None:
    event = _one(event_type="alert", alert={**ALERT, "action": action})
    [result] = event.security_result
    assert result.action == expected
    assert ("alert.action" in event.additional) is (not expected)


def test_an_alert_with_nothing_mapped_gives_no_result() -> None:
    event = _one(event_type="alert", alert={"gid": 1})
    assert event.security_result == []
    assert event.additional == {"alert.gid": "1"}


def test_an_alert_carries_http_and_tls_when_given() -> None:
    event = _one(
        event_type="alert",
        alert=ALERT,
        http={"hostname": "lnx01.lab.internal", "url": "/x"},
        tls={"sni": "a.example"},
    )
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION
    assert (event.target.hostname, event.target.url) == ("lnx01.lab.internal", "/x")
    assert event.network is not None
    assert event.network.tls is not None
    assert event.network.tls.client is not None
    assert event.network.tls.client.server_name == "a.example"


# --- DNS ---------------------------------------------------------------------------------------


def test_version_2_query() -> None:
    event = _one(event_type="dns", dns={"type": "query", "rrname": "a.example", "rrtype": "AAAA"})
    assert event.network is not None
    assert event.network.dns is not None
    assert [(q.name, q.type) for q in event.network.dns.questions] == [("a.example", 28)]
    assert event.additional == {"dns.type": "query"}


def test_an_unknown_type_word_stays_in_additional() -> None:
    event = _one(event_type="dns", dns={"rrname": "a.example", "rrtype": "NULL"})
    assert event.network is not None
    assert event.network.dns is not None
    assert [(q.name, q.type) for q in event.network.dns.questions] == [("a.example", None)]
    assert event.additional == {"dns.rrtype": "NULL"}


def test_version_3_queries_leave_additional_when_read_whole() -> None:
    queries = [{"rrname": "a.example", "rrtype": "A"}, {"rrname": "b.example"}]
    event = _one(event_type="dns", dns={"version": 3, "queries": queries})
    assert event.network is not None
    assert event.network.dns is not None
    assert [(q.name, q.type) for q in event.network.dns.questions] == [
        ("a.example", 1),
        ("b.example", None),
    ]
    assert event.additional == {"dns.version": "3"}


@pytest.mark.parametrize(
    "odd",
    [
        {"rrname": "b.example", "rrtype": "NULL"},  # a type we can't number
        {"rrname": "b.example", "ttl": 5},  # a part we don't map
        {"rrname": 7},  # no text name
        "b.example",  # not an object
    ],
)
def test_version_3_queries_stay_whole_in_additional_otherwise(odd: object) -> None:
    queries = [{"rrname": "a.example", "rrtype": "A"}, odd]
    event = _one(event_type="dns", dns={"queries": queries})
    assert event.network is not None
    assert event.network.dns is not None
    assert event.network.dns.questions[0].name == "a.example"
    assert json.loads(event.additional["dns.queries"]) == queries


def test_answers_and_response_code() -> None:
    answers = [
        {"rrname": "a.example", "rrtype": "CNAME", "rdata": "cdn.example"},
        {"rrname": "cdn.example", "rrtype": "A", "rdata": "203.0.113.80"},
        {"rrname": "cdn.example", "rrtype": "SOA", "soa": {"mname": "ns1"}},  # no rdata: skipped
        {"rrname": "cdn.example", "rrtype": "NULL", "rdata": "x"},
    ]
    dns = {"rrname": "a.example", "rcode": "NXDOMAIN", "answers": answers}
    event = _one(event_type="dns", dns=dns)
    assert event.network is not None
    assert event.network.dns is not None
    got = [(a.data, a.type) for a in event.network.dns.answers]
    assert got == [("cdn.example", 5), ("203.0.113.80", 1), ("x", None)]
    assert event.network.dns.response_code == 3
    assert json.loads(event.additional["dns.answers"]) == answers  # names and TTLs are kept


def test_grouped_answers_when_there_are_no_detailed_ones() -> None:
    grouped = {
        "A": ["192.0.2.1", "192.0.2.2"],
        "TXT": ["v=spf1"],
        "NULL": ["x"],
        "MX": "odd",
        "AAAA": [5],
    }
    event = _one(event_type="dns", dns={"rrname": "a.example", "grouped": grouped})
    assert event.network is not None
    assert event.network.dns is not None
    got = [(a.data, a.type) for a in event.network.dns.answers]
    assert got == [("192.0.2.1", 1), ("192.0.2.2", 1), ("v=spf1", 16), ("x", None)]
    assert event.additional["dns.grouped.MX"] == "odd"


def test_an_unknown_rcode_stays_in_additional() -> None:
    event = _one(event_type="dns", dns={"rrname": "a.example", "rcode": "BADCOOKIE"})
    assert event.network is not None
    assert event.network.dns is not None
    assert event.network.dns.response_code is None
    assert event.additional == {"dns.rcode": "BADCOOKIE"}


# --- HTTP and TLS ------------------------------------------------------------------------------


def test_http() -> None:
    http = {
        "hostname": "lnx01.lab.internal",
        "url": "/admin?x=1",
        "http_user_agent": "sqlmap/1.8",
        "http_method": "POST",
        "http_refer": "http://lnx01.lab.internal/",
        "status": 302,
        "protocol": "HTTP/1.1",
    }
    event = _one(event_type="http", http=http)
    assert event.metadata.event_type is EventType.NETWORK_HTTP
    assert (event.target.hostname, event.target.url) == ("lnx01.lab.internal", "/admin?x=1")
    assert event.network is not None
    assert event.network.http is not None
    got = event.network.http
    assert (got.method, got.user_agent) == ("POST", "sqlmap/1.8")
    assert got.referral_url == "http://lnx01.lab.internal/"
    assert got.response_code == 302
    assert event.additional == {"http.protocol": "HTTP/1.1"}


@pytest.mark.parametrize("status", [1000, -1, True, "200", 200.0])
def test_a_bad_status_stays_in_additional(status: object) -> None:
    event = _one(event_type="http", http={"status": status})
    assert event.network is not None
    assert event.network.http is None
    assert "http.status" in event.additional


def test_tls() -> None:
    tls = {
        "version": "TLS 1.3",
        "sni": "a.example",
        "subject": "CN=a.example",
        "issuerdn": "CN=R11",
        "ja3": {"hash": "e7d7", "string": "771,4865"},
        "ja3s": {"hash": "eb1d", "string": "771,49199"},
        "ja4": "t13d1516h2_8daaf6152771_b186095e22b6",
    }
    event = _one(event_type="tls", tls=tls)
    assert event.network is not None
    assert event.network.tls is not None
    got = event.network.tls
    assert got.version == "TLS 1.3"
    assert got.client is not None
    assert (got.client.server_name, got.client.ja3) == ("a.example", "e7d7")
    assert got.server is not None
    assert got.server.ja3s == "eb1d"
    assert got.server.certificate is not None
    certificate = got.server.certificate
    assert (certificate.subject, certificate.issuer) == ("CN=a.example", "CN=R11")
    assert event.additional == {
        "tls.ja3.string": "771,4865",
        "tls.ja3s.string": "771,49199",
        "tls.ja4": "t13d1516h2_8daaf6152771_b186095e22b6",
    }


def test_tls_with_only_a_certificate() -> None:
    event = _one(event_type="tls", tls={"issuerdn": "CN=R11"})
    assert event.network is not None
    assert event.network.tls is not None
    assert event.network.tls.client is None
    assert event.network.tls.server is not None
    assert event.network.tls.server.certificate is not None
    assert event.network.tls.server.certificate.issuer == "CN=R11"


def test_tls_with_nothing_mapped() -> None:
    event = _one(event_type="tls", tls={"ja3": "not an object", "serial": "01"})
    assert event.network is not None
    assert event.network.tls is None
    assert event.additional == {"tls.ja3": "not an object", "tls.serial": "01"}


# --- over syslog -------------------------------------------------------------------------------

HEADER = "<166>1 2026-12-13T17:41:02.120001+00:00 ip-10-0-2-30 suricata-eve - - - "


def _syslog(message: str) -> UdmEvent:
    [event] = parse_nix_system(_raw(HEADER + message, LogType.NIX_SYSTEM))
    return event


def test_over_syslog_the_record_is_read_and_the_header_is_the_sensor() -> None:
    event = _syslog(json.dumps(BASE))
    assert event.metadata.log_type is LogType.NIX_SYSTEM
    assert event.metadata.product_name == "Suricata"
    assert event.metadata.event_timestamp == datetime(2026, 12, 13, 17, 41, 2, 118204, tzinfo=UTC)
    assert event.observer is not None
    assert event.observer.hostname == "ip-10-0-2-30"
    assert event.metadata.description == HEADER + json.dumps(BASE)
    assert event.additional["syslog_host"] == "ip-10-0-2-30"
    assert event.additional["syslog_time"] == "2026-12-13T17:41:02.120001+00:00"


def test_over_syslog_eves_own_host_wins() -> None:
    event = _syslog(json.dumps({**BASE, "host": "lnx01-sensor"}))
    assert event.observer is not None
    assert event.observer.hostname == "lnx01-sensor"
    assert event.additional["syslog_host"] == "ip-10-0-2-30"


def test_over_syslog_a_record_cannot_pose_as_the_header() -> None:
    event = _syslog(json.dumps({**BASE, "syslog_host": "ip-10-0-2-50", "syslog_time": "x"}))
    assert event.additional["syslog_host"] == "ip-10-0-2-30"
    assert event.additional["syslog_host#2"] == "ip-10-0-2-50"
    assert event.additional["syslog_time#2"] == "x"


def test_over_syslog_a_bad_record_is_an_error() -> None:
    with pytest.raises(ParseError, match="eve record has no timestamp"):
        _syslog('{"event_type":"flow"}')


def test_over_syslog_a_message_that_is_not_json_is_a_plain_line() -> None:
    event = _syslog("eve output file reopened")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.metadata.product_name == "suricata-eve"
    assert event.principal.application == "suricata-eve"


def test_another_program_is_not_read_as_eve() -> None:
    [event] = parse_nix_system(
        _raw(HEADER.replace("suricata-eve", "suricata") + json.dumps(BASE), LogType.NIX_SYSTEM)
    )
    assert event.metadata.product_name == "suricata"
    assert event.metadata.event_type is EventType.GENERIC_EVENT


# --- Block 13.6: Suricata's SMB records repeat a key with the same value -------------------------

# A real line from the lab's packet sensor (NSM01). Suricata's SMB logger writes `tree_id` twice
# with the same value in an SMB2_COMMAND_TREE_CONNECT record; the strict reader now keeps a
# same-value duplicate (it hides nothing) instead of refusing the whole record, so the flow is not
# lost. See src/hunter_killer/ingest/strict_json.py (_refuse_duplicate_keys).
SMB_TREE_CONNECT = (
    '{"timestamp":"2026-12-14T12:04:21.386150+0000","flow_id":357280533303841,"in_iface":"ens5",'
    '"event_type":"smb","src_ip":"10.0.2.20","src_port":49861,"dest_ip":"10.0.2.10","dest_port":445,'
    '"proto":"TCP","smb":{"id":4,"dialect":"3.11","command":"SMB2_COMMAND_TREE_CONNECT",'
    '"status":"STATUS_SUCCESS","status_code":"0x0","session_id":804842511532069,'
    '"tree_id":1,"tree_id":1,"named_pipe":"\\\\\\\\EC2AMAZ-VAFPAEE.lab.local\\\\IPC$",'
    '"share_type":"PIPE"},"community_id":"1:b6domlmDpd/Mcf7gQ1su/fmiEvk="}'
)


def test_a_real_smb_record_with_a_repeated_tree_id_now_parses() -> None:
    [event] = parse_suricata_eve(_raw(SMB_TREE_CONNECT))
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION
    assert [str(ip) for ip in event.principal.ip] == ["10.0.2.20"]
    assert [str(ip) for ip in event.target.ip] == ["10.0.2.10"]
    assert event.target.port == 445  # noqa: PLR2004
    # The repeated key was kept once, as its (single, agreed) value.
    assert event.additional["smb.tree_id"] == "1"


def test_a_conflicting_duplicate_key_in_an_eve_record_is_still_refused() -> None:
    # Two *different* values for one key stay an error: the strict reader won't silently pick one.
    bad = '{"timestamp":"' + STAMP + '","event_type":"flow","src_ip":"1.1.1.1","src_ip":"2.2.2.2"}'
    with pytest.raises(ParseError, match="strict JSON"):
        parse_suricata_eve(_raw(bad))
