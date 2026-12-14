"""Tests for `pfirewall.log`: the W3C splitter and its parser (Phase 12, Block 12.2).

Rules: docs/log-sources.md, "WINDOWS_FIREWALL". The sample (tests/samples/WINDOWS_FIREWALL/)
proves whole files; these tests check the edges one at a time.
"""

from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

from hunter_killer.ingest import RawLog, split_w3c
from hunter_killer.ingest.w3c import BAD_COMPUTER, BAD_FIELDS, BAD_SENDER, NO_FIELDS
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.windows_firewall import parse_windows_firewall
from hunter_killer.udm import Action, EventType, LogType, UdmEvent, canonical_json

T = datetime(2026, 12, 13, 16, 0, tzinfo=UTC)
HEADER = b"#Fields: date time action protocol src-ip dst-ip src-port dst-port path pid\n"
ROW = b"2026-12-13 15:20:00 DROP TCP 10.0.1.10 10.0.2.20 51544 445 RECEIVE 4\n"
BASE = {
    "date": "2026-12-13",
    "time": "15:20:00",
    "action": "DROP",
    "protocol": "TCP",
    "src-ip": "10.0.1.10",
    "dst-ip": "10.0.2.20",
    "src-port": "51544",
    "dst-port": "445",
    "path": "RECEIVE",
    "pid": "4",
}


def _split(data: bytes, cap: int = 1000):  # noqa: ANN202
    return split_w3c(
        data,
        log_type=LogType.WINDOWS_FIREWALL,
        source_file="pfirewall.log",
        received_at=T,
        max_record_bytes=cap,
    )


def _parse(tz: ZoneInfo | None = None, **changes: str | None) -> UdmEvent:
    row = {k: v for k, v in {**BASE, **changes}.items() if v is not None}
    raw = RawLog(
        text=canonical_json(row),
        log_type=LogType.WINDOWS_FIREWALL,
        source_file="pfirewall.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    [event] = parse_windows_firewall(raw) if tz is None else parse_windows_firewall(raw, tz=tz)
    return event


# --- the splitter ----------------------------------------------------------------------------


def test_a_row_takes_its_names_from_the_newest_fields_line() -> None:
    other = b"#Fields: date time action src-ip\n2026-12-13 15:21:00 ALLOW 10.0.1.10\n"
    result = _split(HEADER + ROW + other)
    assert [r.record_index for r in result.records] == [2, 4]
    assert '"dst-ip"' in result.records[0].text
    assert '"dst-ip"' not in result.records[1].text


def test_a_row_before_any_fields_line_is_an_error() -> None:
    result = _split(ROW + HEADER + ROW)
    assert [(e.record_index, e.reason) for e in result.errors] == [(1, NO_FIELDS)]
    assert result.records[0].occurrence == 1  # the second copy of the row is its first record


@pytest.mark.parametrize(
    "bad",
    [b"#Fields:", b"#Fields: date date", b"#Fields: Date time", b"#Fields: a #b", b"#Fields: a_b"],
)
def test_a_bad_fields_line_is_an_error_and_unnames_the_rows_after_it(bad: bytes) -> None:
    result = _split(HEADER + bad + b"\n" + ROW)
    assert [(e.record_index, e.reason) for e in result.errors] == [(2, BAD_FIELDS), (3, NO_FIELDS)]
    assert result.records == ()


def test_the_computer_line_goes_into_every_row_after_it() -> None:
    result = _split(HEADER + ROW + b"#Computer: WS01\r\n" + ROW)
    assert '"#Computer"' not in result.records[0].text
    assert '"#Computer":"WS01"' in result.records[1].text


@pytest.mark.parametrize(
    "bad", [b"#Computer:", b"#Computer: two words", b"#Computer: " + b"x" * 256]
)
def test_a_bad_computer_line_is_an_error_and_drops_the_name(bad: bytes) -> None:
    result = _split(b"#Computer: WS01\n" + bad + b"\n" + HEADER + ROW)
    assert [(e.record_index, e.reason) for e in result.errors] == [(2, BAD_COMPUTER)]
    assert '"#Computer"' not in result.records[0].text


def test_the_sender_line_goes_into_every_row_after_it() -> None:
    # P12-fix (F1): the relay writes `#Sender: <ip>`, the address that really connected.
    result = _split(HEADER + ROW + b"#Sender: 10.0.1.10\r\n" + ROW + b"#Sender: 10.0.2.20\n" + ROW)
    assert '"#Sender"' not in result.records[0].text
    assert '"#Sender":"10.0.1.10"' in result.records[1].text
    assert '"#Sender":"10.0.2.20"' in result.records[2].text  # the newest one counts
    assert result.errors == ()
    assert result.skipped == 0  # a #Sender line is read, not skipped


def test_the_sender_and_the_computer_are_kept_apart() -> None:
    result = _split(b"#Sender: 10.0.1.10\n#Computer: DC01\n" + HEADER + ROW)
    assert '"#Computer":"DC01"' in result.records[0].text
    assert '"#Sender":"10.0.1.10"' in result.records[0].text


@pytest.mark.parametrize(
    "bad",
    [
        b"#Sender:",
        b"#Sender: 10.0.1.10 10.0.2.20",
        b"#Sender: DC01",
        b"#Sender: 10.0.1.256",
        b"#Sender: fe80::1%eth0",  # a scoped address: the model has no zone
        b"#Sender: 10.0.2.0/24",
        b"#Sender: " + b"1" * 5000,
    ],
)
def test_a_bad_sender_line_is_an_error_and_drops_the_sender(bad: bytes) -> None:
    result = _split(b"#Sender: 10.0.1.10\n" + bad + b"\n" + HEADER + ROW, cap=10_000)
    assert [(e.record_index, e.reason) for e in result.errors] == [(2, BAD_SENDER)]
    assert '"#Sender"' not in result.records[0].text


def test_other_directives_and_blank_lines_are_skipped_and_counted() -> None:
    result = _split(b"\xef\xbb\xbf#Version: 1.5\n#Software: x\n \t\n" + HEADER + ROW)
    assert result.skipped == 3  # noqa: PLR2004
    assert len(result.records) == 1


def test_a_line_over_the_cap_is_an_error() -> None:
    result = _split(b"#Fields: a b\nx " + b"y" * 20 + b"\nx y\n", cap=12)
    assert [e.record_index for e in result.errors] == [2]
    assert len(result.records) == 1
    assert "HK_MAX_RECORD_BYTES" in result.errors[0].reason


def test_a_cap_below_one_is_a_bug() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        _split(ROW, cap=0)


# --- the parser ------------------------------------------------------------------------------


def test_a_dropped_inbound_packet() -> None:
    event = _parse()
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION
    assert event.metadata.product_event_type == "DROP"
    assert event.security_result[0].action == [Action.BLOCK]
    assert event.network.direction == "INBOUND"
    assert event.target.process.pid == "4"  # RECEIVE: the local program is the target's
    assert event.principal.process is None


def test_send_gives_the_pid_to_the_principal() -> None:
    event = _parse(path="SEND", action="ALLOW")
    assert event.principal.process.pid == "4"
    assert event.network.direction == "OUTBOUND"
    assert event.security_result[0].action == [Action.ALLOW]


def test_forward_keeps_path_and_pid_in_additional() -> None:
    event = _parse(path="FORWARD")
    assert event.network.direction is None
    assert event.additional["path"] == "FORWARD"
    assert event.additional["pid"] == "4"


def test_times_are_read_in_the_lab_zone() -> None:
    event = _parse(tz=ZoneInfo("America/Chicago"))
    assert event.metadata.event_timestamp == datetime(2026, 12, 13, 21, 20, tzinfo=UTC)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"date": None}, "no date or no time"),
        ({"time": "-"}, "no date or no time"),
        ({"date": "13/12/2026"}, "not YYYY-MM-DD"),
        ({"time": "3:20:00"}, "not YYYY-MM-DD"),
        ({"date": "2026-13-01"}, "not a real time"),
        ({"date": "0001-01-01", "time": "00:00:00"}, None),  # fine in UTC
        ({"src-port": "65536"}, "src-port is not a port number"),
        ({"dst-port": "+445"}, "dst-port is not a port number"),
        ({"pid": "0x4"}, "pid is not a process ID"),
        ({"src-ip": "10.0.1.300"}, "principal"),
    ],
)
def test_bad_values_are_parse_errors(changes: dict[str, str | None], reason: str | None) -> None:
    if reason is None:
        _parse(**changes)
        return
    with pytest.raises(ParseError, match=reason):
        _parse(**changes)


def test_year_one_pushed_before_the_calendar_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="not a real time"):
        _parse(tz=ZoneInfo("Asia/Tokyo"), date="0001-01-01", time="00:00:00")


@pytest.mark.parametrize(
    ("protocol", "named"),
    [("tcp", "TCP"), ("ICMPv6", "ICMP6"), ("2", "IGMP"), ("17", "UDP")],
)
def test_protocols_by_name_or_number(protocol: str, named: str) -> None:
    event = _parse(protocol=protocol)
    assert event.network.ip_protocol == named
    assert "protocol" not in event.additional


def test_an_unknown_protocol_stays_in_additional() -> None:
    event = _parse(protocol="SCTP")
    assert event.network.ip_protocol is None
    assert event.additional["protocol"] == "SCTP"


def test_events_lost_is_generic_even_with_addresses() -> None:
    event = _parse(action="INFO-EVENTS-LOST")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.security_result == []


# Block 13.14: Windows writes INFO-EVENTS-LOST with no pid column at all (real DC01 lines).
FULL = (
    b"#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn "
    b"tcpack tcpwin icmptype icmpcode info path pid\n"
)
LOST = b"2026-12-14 00:40:21 INFO-EVENTS-LOST - - - - - - - - - - - - 68 -\n"


def test_a_real_events_lost_row_one_value_short_is_read() -> None:
    result = _split(FULL + LOST)
    assert result.errors == ()
    [record] = result.records
    [event] = parse_windows_firewall(record)
    assert event.metadata.product_event_type == "INFO-EVENTS-LOST"
    assert event.additional == {"info": "68"}


def test_an_events_lost_row_with_every_value_is_still_read() -> None:
    result = _split(FULL + LOST.replace(b"68 -", b"68 - -"))
    assert result.errors == ()
    assert len(result.records) == 1


@pytest.mark.parametrize(
    "row",
    [
        LOST.replace(b" - 68", b" 68"),  # two values short
        LOST.replace(b"INFO-EVENTS-LOST", b"DROP"),  # another action one value short
        LOST.replace(b"INFO-EVENTS-LOST", b"info-events-lost"),  # the word is exact
    ],
)
def test_other_short_rows_are_still_errors(row: bytes) -> None:
    result = _split(FULL + row)
    assert result.records == ()
    assert len(result.errors) == 1


def test_no_action_column_means_no_padding() -> None:
    header = b"#Fields: date time verb info pid\n"
    result = _split(header + b"2026-12-14 00:40:21 INFO-EVENTS-LOST 68\n")
    assert result.records == ()
    assert len(result.errors) == 1


def test_an_unknown_action_sets_no_outcome() -> None:
    event = _parse(action="OPEN")
    assert event.metadata.product_event_type == "OPEN"
    assert event.security_result == []


def test_a_mapped_ipv4_address_is_stored_as_ipv4() -> None:
    event = _parse(**{"src-ip": "::ffff:10.0.1.10"})
    assert [str(ip) for ip in event.principal.ip] == ["10.0.1.10"]


def test_a_row_that_is_not_text_values_is_a_parse_error() -> None:
    raw = RawLog(
        text='{"date": 5}',
        log_type=LogType.WINDOWS_FIREWALL,
        source_file="x",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    with pytest.raises(ParseError, match="not a firewall log row"):
        parse_windows_firewall(raw)


def test_the_wrong_log_type_is_a_bug() -> None:
    raw = RawLog(
        text="{}",
        log_type=LogType.WINEVTLOG,
        source_file="x",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    with pytest.raises(ValueError, match="got a WINEVTLOG record"):
        parse_windows_firewall(raw)


def test_the_sender_is_the_observer_ip() -> None:
    # P12-fix (F1): a forged `#Computer: DC01` row shows who really sent it.
    event = _parse_with({"#Computer": "DC01", "#Sender": "10.0.1.10"})
    assert event.observer is not None
    assert event.observer.hostname == "DC01"
    assert [str(ip) for ip in event.observer.ip] == ["10.0.1.10"]
    assert "#Sender" not in event.additional


def test_a_sender_alone_still_makes_an_observer() -> None:
    event = _parse_with({"#Sender": "::ffff:10.0.2.20"})
    assert event.observer is not None
    assert event.observer.hostname is None
    assert [str(ip) for ip in event.observer.ip] == ["10.0.2.20"]  # the ::ffff: rule


def test_a_sender_that_is_not_an_address_is_a_parse_error() -> None:
    # The splitter never makes one; the parser trusts nothing and quotes nothing.
    with pytest.raises(ParseError, match="observer.ip") as caught:
        _parse_with({"#Sender": "evil<b>"})
    assert "evil" not in str(caught.value)


def _parse_with(extra: dict[str, str]) -> UdmEvent:
    """`_parse` for the `#` keys, which are not Python names."""
    raw = RawLog(
        text=canonical_json({**BASE, **extra}),
        log_type=LogType.WINDOWS_FIREWALL,
        source_file="pfirewall.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    [event] = parse_windows_firewall(raw)
    return event
