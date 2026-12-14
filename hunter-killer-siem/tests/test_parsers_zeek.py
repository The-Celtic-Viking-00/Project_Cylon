"""Tests for Zeek JSON logs (`BRO_JSON`, Phase 12, Block 12.8).

Rules: docs/log-sources.md, "BRO_JSON". The samples (tests/samples/BRO_JSON/ and
NIX_SYSTEM/zeek.log) prove whole files; these tests check the edges one at a time.
"""

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.nix_system import parse_nix_system
from hunter_killer.parsers.zeek import (
    event_time,
    log_name_from_file,
    log_name_from_program,
    parse_bro_json,
)
from hunter_killer.udm import Action, EventType, IpProtocol, LogType, UdmEvent

T = datetime(2026, 12, 13, 18, 0, tzinfo=UTC)
BASE: dict[str, Any] = {
    "ts": 1797183662.5,
    "uid": "CsWbRg3xKtCvd4Fqj5",
    "id.orig_h": "10.0.1.10",
    "id.orig_p": 51544,
    "id.resp_h": "10.0.2.30",
    "id.resp_p": 22,
}


def _raw(text: str, source_file: str = "conn.log", log_type: LogType = LogType.BRO_JSON) -> RawLog:
    return RawLog(
        text=text,
        log_type=log_type,
        source_file=source_file,
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _parse(record: dict[str, Any], source_file: str = "conn.log") -> UdmEvent:
    [event] = parse_bro_json(_raw(json.dumps(record), source_file))
    return event


def _refused(text: str) -> str:
    with pytest.raises(ParseError) as caught:
        parse_bro_json(_raw(text))
    return str(caught.value)


# --- reading a line ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("not json", "Zeek record is not JSON"),
        ("[1, 2]", "not a Zeek record (a JSON object with ts)"),
        ('{"uid": "C1"}', "not a Zeek record (a JSON object with ts)"),
        ('{"ts": 1, "ts": 2}', "not strict JSON"),
        ('{"ts": NaN}', "not strict JSON"),
        ('{"ts": 1, "x": "\\ud800"}', "lone surrogate"),
        ("[" * 100_000 + "]" * 100_000, "not strict JSON"),
    ],
)
def test_a_line_that_is_not_a_zeek_record_is_refused(text: str, reason: str) -> None:
    assert reason in _refused(text)


def test_a_reason_never_quotes_the_line() -> None:
    assert "evil" not in _refused('{"evil": 1, "evil": 2}')
    assert "evil" not in _refused('{"ts": "evil"}')


def test_nesting_deeper_than_the_flattener_allows_is_refused() -> None:
    deep: Any = 1
    for _ in range(10):
        deep = {"a": deep}
    assert "nested more than 8 levels" in _refused(json.dumps({**BASE, "x": deep}))


def test_the_wrong_log_type_is_a_runner_bug() -> None:
    with pytest.raises(ValueError, match="parse_bro_json got a NIX_SYSTEM record"):
        parse_bro_json(_raw(json.dumps(BASE), log_type=LogType.NIX_SYSTEM))


# --- time -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (1797183662, datetime(2026, 12, 13, 17, 41, 2, tzinfo=UTC)),
        (1797183662.25, datetime(2026, 12, 13, 17, 41, 2, 250000, tzinfo=UTC)),
        ("2026-12-13T17:41:02Z", datetime(2026, 12, 13, 17, 41, 2, tzinfo=UTC)),
        ("2026-12-13T11:41:02-06:00", datetime(2026, 12, 13, 17, 41, 2, tzinfo=UTC)),
        (0, datetime(1970, 1, 1, tzinfo=UTC)),
    ],
)
def test_a_time_is_seconds_or_iso_text(value: object, expected: datetime) -> None:
    assert event_time(value, "ts") == expected


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        (True, "ts is not a time"),
        (None, "ts is not a time"),
        ([1], "ts is not a time"),
        ("yesterday", "ts is not a time"),
        ("2026-12-13T17:41:02", "ts has no time zone"),
        (10**20, "ts is not a time"),
        (-(10**20), "ts is not a time"),
        (1e300, "ts is not a time"),
        ("0001-01-01T00:00:00+05:00", "ts is not a time"),
        ("9999-12-31T23:30:00-05:00", "ts is not a time"),
    ],
)
def test_a_bad_time_is_a_parse_error(value: object, reason: str) -> None:
    with pytest.raises(ParseError, match=reason):
        event_time(value, "ts")


# --- the log's name ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "log"),
    [
        ("conn.log", "conn"),
        ("BRO_JSON/dns.log", "dns"),
        ("smb_files.10:00:00-11:00:00.log", "smb_files"),
        ("Conn.log", None),
        ("my conn.log", None),
        (".log", None),
        ("x" * 33 + ".log", None),
        # the archive's `<16 hex>_` comes off once, so an archived file still names its log
        ("400407e68b2da4d8_conn.log.gz", "conn"),
        ("400407e68b2da4d8_400407e68b2da4d8_conn.log.gz", "400407e68b2da4d8_conn"),  # once only
        ("400407E68B2DA4D8_conn.log.gz", None),
        ("400407e68b2da4d_conn.log.gz", "400407e68b2da4d_conn"),  # 15 hex: not the prefix
    ],
)
def test_the_file_name_names_the_log(name: str, log: str | None) -> None:
    assert log_name_from_file(name) == log


@pytest.mark.parametrize(
    ("program", "log"),
    [("zeek-conn", "conn"), ("zeek-smb_files", "smb_files"), ("zeek", None), ("zeek-", None)],
)
def test_the_syslog_tag_names_the_log(program: str, log: str | None) -> None:
    assert log_name_from_program(program) == log


def test_the_records_own_path_wins_over_the_file_name() -> None:
    event = _parse({**BASE, "_path": "ssh"}, source_file="conn.log")
    assert event.metadata.product_event_type == "ssh"
    assert "_path" not in event.additional


def test_a_bad_path_names_no_log_and_never_falls_back_to_the_file() -> None:
    event = _parse({**BASE, "_path": "Conn Log"}, source_file="conn.log")
    assert event.metadata.product_event_type is None
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.additional["_path"] == "Conn Log"


def test_a_file_that_names_no_log_gives_a_generic_event() -> None:
    event = _parse(BASE, source_file="Zeek Export.json")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.metadata.product_event_type is None


# --- every record -----------------------------------------------------------------------------


def test_the_ends_and_the_ids() -> None:
    event = _parse({**BASE, "community_id": "1:abc="})
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION
    assert [str(ip) for ip in event.principal.ip] == ["10.0.1.10"]
    assert event.principal.port == 51544  # noqa: PLR2004
    assert event.target.port == 22  # noqa: PLR2004
    assert event.network is not None
    assert event.network.session_id == "CsWbRg3xKtCvd4Fqj5"
    assert event.network.community_id == "1:abc="


def test_an_ipv4_mapped_address_is_stored_as_ipv4() -> None:
    event = _parse({**BASE, "id.orig_h": "::ffff:10.0.1.10"})
    assert [str(ip) for ip in event.principal.ip] == ["10.0.1.10"]


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"id.orig_h": 1}, "id.orig_h is not text"),
        ({"id.orig_h": "not an address"}, "principal.ip"),
        ({"id.resp_h": "fe80::1%eth0"}, "target.ip"),
        ({"id.orig_p": "51544"}, "id.orig_p is not a port number"),
        ({"id.resp_p": 65536}, "id.resp_p is not a port number"),
        ({"id.resp_p": -1}, "id.resp_p is not a port number"),
        ({"id.resp_p": True}, "id.resp_p is not a port number"),
        ({"id.resp_p": 22.0}, "id.resp_p is not a port number"),
    ],
)
def test_a_bad_end_is_a_parse_error(change: dict[str, Any], reason: str) -> None:
    assert reason in _refused(json.dumps({**BASE, **change}))


@pytest.mark.parametrize(
    ("proto", "expected"),
    [("tcp", IpProtocol.TCP), ("UDP", IpProtocol.UDP), ("icmp", IpProtocol.ICMP)],
)
def test_the_protocol(proto: str, expected: IpProtocol) -> None:
    event = _parse({**BASE, "proto": proto})
    assert event.network is not None
    assert event.network.ip_protocol is expected
    assert "proto" not in event.additional


def test_an_unknown_protocol_stays_in_additional() -> None:
    event = _parse({**BASE, "proto": "unknown_transport"})
    assert event.additional["proto"] == "unknown_transport"


@pytest.mark.parametrize(
    ("service", "expected"),
    [("dns", "DNS"), ("krb_tcp", "KRB5"), ("krb", "KRB5"), ("quic", "QUIC"), ("ssh", "SSH")],
)
def test_a_service_with_a_udm_name(service: str, expected: str) -> None:
    event = _parse({**BASE, "service": service})
    assert event.network is not None
    assert event.network.application_protocol == expected


@pytest.mark.parametrize("service", ["ssl", "ssl,http", "DNS", "gquic"])
def test_any_other_service_stays_in_additional(service: str) -> None:
    event = _parse({**BASE, "service": service})
    assert event.additional["service"] == service
    assert event.network is None or event.network.application_protocol is None


@pytest.mark.parametrize("key", ["_node_name", "_system_name"])
def test_the_sensor_is_the_observer(key: str) -> None:
    event = _parse({**BASE, key: "lnx01-zeek"})
    assert event.observer is not None
    assert event.observer.hostname == "lnx01-zeek"


def test_an_empty_sensor_name_stays_in_additional() -> None:
    event = _parse({**BASE, "_node_name": ""})
    assert event.observer is None
    assert event.additional["_node_name"] == ""


# --- by log -----------------------------------------------------------------------------------


def test_conn_counters_are_whole_numbers_only() -> None:
    event = _parse(
        {**BASE, "orig_bytes": 10, "resp_bytes": 1.5, "orig_pkts": True, "resp_pkts": -1}
    )
    assert event.network is not None
    assert event.network.sent_bytes == 10  # noqa: PLR2004
    assert event.network.received_bytes is None
    assert event.additional["resp_bytes"] == "1.5"
    assert event.additional["orig_pkts"] == "true"
    assert event.additional["resp_pkts"] == "-1"


def test_counters_are_read_only_in_conn() -> None:
    event = _parse({**BASE, "_path": "ssl", "orig_bytes": 10})
    assert event.network is not None
    assert event.network.sent_bytes is None
    assert event.additional["orig_bytes"] == "10"


def test_a_conn_line_with_one_end_is_generic() -> None:
    record = {k: v for k, v in BASE.items() if k != "id.resp_h"}
    assert _parse(record).metadata.event_type is EventType.GENERIC_EVENT


def test_dns_without_a_query_is_a_connection() -> None:
    event = _parse({**BASE, "_path": "dns", "query": 5})
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION
    assert event.additional["query"] == "5"


def test_dns_keeps_only_text_answers_and_a_good_type() -> None:
    record = {**BASE, "_path": "dns", "query": "a.example", "qtype": 70000, "answers": ["x", 1]}
    event = _parse(record)
    assert event.network is not None
    assert event.network.dns is not None
    assert event.network.dns.questions[0].type is None
    assert [a.data for a in event.network.dns.answers] == ["x"]
    assert event.additional["qtype"] == "70000"
    assert event.additional["answers"] == '["x",1]'  # the list is kept whole


def test_http_with_a_referrer_and_a_bad_status() -> None:
    record = {**BASE, "_path": "http", "referrer": "http://a/", "status_code": 1000, "host": 7}
    event = _parse(record)
    assert event.metadata.event_type is EventType.NETWORK_HTTP
    assert event.network is not None
    assert event.network.http is not None
    assert event.network.http.referral_url == "http://a/"
    assert event.network.http.response_code is None
    assert event.additional["status_code"] == "1000"
    assert event.additional["host"] == "7"


def test_an_http_line_with_nothing_to_map_has_no_http_part() -> None:
    event = _parse({**BASE, "_path": "http"})
    assert event.network is not None
    assert event.network.http is None


def test_ssl_from_older_zeek_has_the_certificate_names() -> None:
    record = {**BASE, "_path": "ssl", "subject": "CN=c2.example.net", "issuer": "CN=Evil CA"}
    event = _parse(record)
    assert event.network is not None
    assert event.network.tls is not None
    assert event.network.tls.server is not None
    assert event.network.tls.server.certificate is not None
    assert event.network.tls.server.certificate.issuer == "CN=Evil CA"
    assert event.network.tls.client is None


@pytest.mark.parametrize(("success", "action"), [(True, Action.ALLOW), (False, Action.BLOCK)])
def test_ssh_login_result(success: bool, action: Action) -> None:  # noqa: FBT001
    event = _parse({**BASE, "_path": "ssh", "auth_success": success})
    assert event.security_result[0].action == [action]


def test_ssh_with_no_login_result_has_no_security_result() -> None:
    event = _parse({**BASE, "_path": "ssh", "auth_success": None})
    assert event.security_result == []
    assert event.network is not None
    assert event.network.application_protocol == "SSH"


def test_ssh_keeps_a_service_zeek_named() -> None:
    event = _parse({**BASE, "_path": "ssh", "service": "ftp"})
    assert event.network is not None
    assert event.network.application_protocol == "FTP"


def test_a_notice_keeps_the_id_ends_over_src_and_dst() -> None:
    record = {**BASE, "_path": "notice", "note": "SSH::Password_Guessing", "src": "1.2.3.4", "p": 1}
    event = _parse(record)
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.security_result[0].rule_name == "SSH::Password_Guessing"
    assert [str(ip) for ip in event.principal.ip] == ["10.0.1.10"]
    assert event.target.port == 22  # noqa: PLR2004
    assert event.additional["src"] == "1.2.3.4"
    assert event.additional["p"] == "1"


def test_a_notice_with_nothing_to_map_has_no_security_result() -> None:
    event = _parse({"ts": 1, "_path": "notice", "note": 5})
    assert event.security_result == []
    assert event.additional["note"] == "5"


@pytest.mark.parametrize("bad", ["x", "", "fe80::1%eth0", "010.0.0.1", "10.0.0.0/8", 5])
def test_a_notice_with_a_bad_src_or_dst_keeps_it_in_additional(bad: object) -> None:
    # P12b-fix (F2): `src` and `dst` only fill a gap, so a bad one no longer costs the record.
    record = {"ts": 1, "_path": "notice", "note": "Scan::Port_Scan", "src": bad, "dst": bad}
    event = _parse(record)
    assert event.security_result[0].rule_name == "Scan::Port_Scan"
    assert event.principal.ip == []
    assert event.target.ip == []
    assert event.additional["src"] == event.additional["dst"] == str(bad)


def test_a_notice_src_written_as_mapped_ipv6_is_stored_as_ipv4() -> None:
    event = _parse({"ts": 1, "_path": "notice", "src": "::ffff:10.0.2.40", "dst": "10.0.1.10"})
    assert [str(ip) for ip in event.principal.ip] == ["10.0.2.40"]
    assert [str(ip) for ip in event.target.ip] == ["10.0.1.10"]
    assert "src" not in event.additional


def test_a_bad_id_end_is_still_a_parse_error() -> None:
    # The `id.*` ends are the record's core: Zeek always writes them as addresses.
    assert "principal.ip" in _refused(json.dumps({**BASE, "id.orig_h": "x"}))


@pytest.mark.parametrize("log", ["weird", "files", "x509", "notice"])
def test_logs_that_are_not_one_connection_are_generic(log: str) -> None:
    assert _parse({**BASE, "_path": log}).metadata.event_type is EventType.GENERIC_EVENT


def test_any_other_two_ended_log_is_a_connection() -> None:
    assert _parse({**BASE, "_path": "rdp"}).metadata.event_type is EventType.NETWORK_CONNECTION


# --- over syslog ------------------------------------------------------------------------------


def _syslog(program: str, message: str) -> UdmEvent:
    text = f"<166>1 2026-12-13T17:41:02.300000+00:00 ip-10-0-2-30 {program} - - - {message}"
    [event] = parse_nix_system(_raw(text, "zeek.log", LogType.NIX_SYSTEM))
    return event


def test_the_zeek_tag_takes_the_route_and_names_the_log() -> None:
    event = _syslog("zeek-ssh", json.dumps({**BASE, "auth_success": False}))
    assert event.metadata.product_name == "Zeek"
    assert event.metadata.product_event_type == "ssh"
    assert event.security_result[0].action == [Action.BLOCK]
    assert event.observer is not None
    assert event.observer.hostname == "ip-10-0-2-30"


def test_a_bare_zeek_tag_needs_the_records_path() -> None:
    event = _syslog("zeek", json.dumps(BASE))
    assert event.metadata.product_event_type is None
    assert event.metadata.event_type is EventType.GENERIC_EVENT


@pytest.mark.parametrize("program", ["zeekish", "Zeek-conn", "suricata"])
def test_other_programs_do_not_take_the_route(program: str) -> None:
    event = _syslog(program, json.dumps(BASE))
    assert event.metadata.product_name == program
    assert event.metadata.product_event_type == "generic"


def test_a_bad_zeek_line_over_syslog_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="Zeek record is not strict JSON"):
        _syslog("zeek-conn", '{"ts": 1, "ts": 2}')
