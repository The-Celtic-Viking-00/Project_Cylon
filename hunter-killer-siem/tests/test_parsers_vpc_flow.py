"""Tests for the VPC Flow parser: Phase 7, Block 7.2b (`parsers/vpc_flow.py`).

Rules: docs/log-sources.md, "AWS_VPC_FLOW" (fixed values, event type, the mapping table and the
notes under it); docs/build-plan.md, Phase 7, Block 7.2b. Expected values are written by hand.

Each test builds one record the way the splitter does (`canonical_json` of the header names and
the row's values), so the parser is tested on exactly what it will get.
"""

from __future__ import annotations

from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import PARSERS, ParseError
from hunter_killer.parsers.vpc_flow import PRODUCT, VENDOR, parse_vpc_flow
from hunter_killer.udm import (
    Action,
    Direction,
    EventType,
    IpProtocol,
    LogType,
    UdmEvent,
    canonical_json,
    make_event_id,
)

T = datetime(2026, 12, 11, 9, 0, tzinfo=UTC)
DEFAULT = {
    "version": "2",
    "account-id": "123456789012",
    "interface-id": "eni-REDACTED",
    "srcaddr": "10.0.1.15",
    "dstaddr": "10.0.2.20",
    "srcport": "49152",
    "dstport": "22",
    "protocol": "6",
    "packets": "10",
    "bytes": "840",
    "start": "1765443600",
    "end": "1765443660",
    "action": "ACCEPT",
    "log-status": "OK",
}


def _raw(fields: dict[str, Any], *, log_type: LogType = LogType.AWS_VPC_FLOW) -> RawLog:
    return RawLog(
        text=canonical_json(fields),
        log_type=log_type,
        source_file="abc_flows.log",
        record_index=2,
        occurrence=1,
        received_at=T,
    )


def _parse(**changes: str | None) -> UdmEvent:
    """DEFAULT with some values changed; None removes the column."""
    fields = {k: v for k, v in {**DEFAULT, **changes}.items() if v is not None}
    [event] = parse_vpc_flow(_raw(fields))
    return event


def _error(**changes: str | None) -> str:
    fields = {k: v for k, v in {**DEFAULT, **changes}.items() if v is not None}
    with pytest.raises(ParseError) as caught:
        parse_vpc_flow(_raw(fields))
    return str(caught.value)


# --- the default record ---------------------------------------------------------------------------


def test_an_accepted_ssh_flow() -> None:
    event = _parse()
    meta = event.metadata
    assert meta.event_type is EventType.NETWORK_CONNECTION
    assert meta.event_timestamp == datetime(2025, 12, 11, 9, 0, tzinfo=UTC)
    assert (meta.vendor_name, meta.product_name) == ("AMAZON", "AWS VPC Flow")
    assert (VENDOR, PRODUCT) == ("AMAZON", "AWS VPC Flow")
    assert meta.product_event_type is None
    assert meta.log_type is LogType.AWS_VPC_FLOW
    assert meta.id == make_event_id(LogType.AWS_VPC_FLOW, canonical_json(DEFAULT), 1)
    assert event.principal.ip == [ip_address("10.0.1.15")]
    assert event.principal.port == 49152
    assert event.target.ip == [ip_address("10.0.2.20")]
    assert event.target.port == 22
    assert event.network is not None
    assert event.network.ip_protocol is IpProtocol.TCP
    assert (event.network.sent_bytes, event.network.sent_packets) == (840, 10)
    assert event.network.received_bytes is None
    assert event.network.direction is None
    assert [r.action for r in event.security_result] == [[Action.ALLOW]]


def test_the_rest_goes_to_additional_under_its_own_name() -> None:
    assert _parse().additional == {
        "version": "2",
        "account-id": "123456789012",
        "interface-id": "eni-REDACTED",
        "end": "1765443660",
        "log-status": "OK",
    }


def test_the_parser_is_registered() -> None:
    assert PARSERS[LogType.AWS_VPC_FLOW] is parse_vpc_flow


def test_a_record_of_another_log_type_is_a_bug_not_a_parse_error() -> None:
    with pytest.raises(ValueError, match="parse_vpc_flow got a NIX_SYSTEM record"):
        parse_vpc_flow(_raw(DEFAULT, log_type=LogType.NIX_SYSTEM))


# --- action ---------------------------------------------------------------------------------------


def test_reject_is_block() -> None:
    assert [r.action for r in _parse(action="REJECT").security_result] == [[Action.BLOCK]]


@pytest.mark.parametrize("missing", ["-", None])
def test_no_action_means_no_security_result(missing: str | None) -> None:
    event = _parse(action=missing)
    assert event.security_result == []
    assert "action" not in event.additional


@pytest.mark.parametrize("bad", ["accept", "DENY", "ACCEPT "])
def test_any_other_action_is_a_parse_error(bad: str) -> None:
    assert _error(action=bad) == "action is not ACCEPT, REJECT or -"


# --- protocol and ports ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("number", "name"),
    [
        ("1", IpProtocol.ICMP),
        ("6", IpProtocol.TCP),
        ("17", IpProtocol.UDP),
        ("47", IpProtocol.GRE),
        ("50", IpProtocol.ESP),
        ("58", IpProtocol.ICMP6),
    ],
)
def test_protocol_numbers_become_names(number: str, name: IpProtocol) -> None:
    event = _parse(protocol=number)
    assert event.network is not None and event.network.ip_protocol is name
    assert "protocol" not in event.additional


@pytest.mark.parametrize("number", ["2", "132", "255", "300", "0"])
def test_other_protocol_numbers_are_unknown_and_kept(number: str) -> None:
    event = _parse(protocol=number)
    assert event.network is not None
    assert event.network.ip_protocol is IpProtocol.UNKNOWN_IP_PROTOCOL
    assert event.additional["protocol"] == number


@pytest.mark.parametrize("icmp", ["1", "58"])
def test_icmp_leaves_the_ports_out(icmp: str) -> None:
    event = _parse(protocol=icmp, srcport="0", dstport="0")
    assert (event.principal.port, event.target.port) == (None, None)
    assert "srcport" not in event.additional and "dstport" not in event.additional


def test_no_protocol_means_no_ip_protocol() -> None:
    event = _parse(protocol="-")
    assert event.network is not None and event.network.ip_protocol is None


def test_port_zero_on_tcp_is_kept() -> None:
    assert _parse(srcport="0").principal.port == 0


@pytest.mark.parametrize("missing", ["-", None])
def test_a_missing_port_is_left_out(missing: str | None) -> None:
    event = _parse(srcport=missing, dstport=missing)
    assert (event.principal.port, event.target.port) == (None, None)


def test_a_port_over_65535_is_a_parse_error() -> None:
    assert _error(dstport="70000").startswith("event does not fit UDM: target.port")


@pytest.mark.parametrize("bad", ["22a", "-5", "+5", "5.0", " 5", chr(0x0663)])
def test_a_port_that_is_not_plain_digits_is_a_parse_error(bad: str) -> None:
    """chr(0x0663) is the Arabic-Indic digit three: int() reads it, but it is not 0-9."""
    assert _error(srcport=bad) == "srcport is not a whole number"


def test_a_number_over_19_digits_is_a_parse_error() -> None:
    assert _error(bytes="1" * 20) == "bytes is not a whole number"
    assert _parse(bytes="1" * 19).network is not None


@pytest.mark.parametrize("field", ["protocol", "packets", "bytes", "dstport"])
def test_every_number_field_is_checked(field: str) -> None:
    assert _error(**{field: "x"}) == f"{field} is not a whole number"


# --- bytes and packets ----------------------------------------------------------------------------


@pytest.mark.parametrize("missing", ["-", None])
def test_missing_counts_are_left_out(missing: str | None) -> None:
    event = _parse(bytes=missing, packets=missing)
    assert event.network is not None
    assert (event.network.sent_bytes, event.network.sent_packets) == (None, None)


def test_zero_counts_are_kept_as_zero() -> None:
    event = _parse(bytes="0", packets="0")
    assert event.network is not None
    assert (event.network.sent_bytes, event.network.sent_packets) == (0, 0)


def test_no_network_fields_means_no_network() -> None:
    assert _parse(protocol=None, bytes=None, packets=None).network is None


# --- addresses and the event type -----------------------------------------------------------------


def test_ipv6_addresses() -> None:
    event = _parse(srcaddr="2001:db8::1", dstaddr="2001:db8::2")
    assert event.principal.ip == [ip_address("2001:db8::1")]
    assert event.target.ip == [ip_address("2001:db8::2")]


def test_a_bad_address_is_a_parse_error() -> None:
    assert _error(srcaddr="10.0.1.300").startswith("event does not fit UDM: principal.ip")


@pytest.mark.parametrize(("src", "dst"), [("-", "10.0.2.20"), ("10.0.1.15", "-")])
def test_one_address_is_still_a_connection(src: str, dst: str) -> None:
    assert _parse(srcaddr=src, dstaddr=dst).metadata.event_type is EventType.NETWORK_CONNECTION


@pytest.mark.parametrize("missing", ["-", None])
def test_no_address_at_all_is_a_generic_event(missing: str | None) -> None:
    event = _parse(srcaddr=missing, dstaddr=missing)
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert (event.principal.ip, event.target.ip) == ([], [])


# --- start ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("missing", ["-", None])
def test_no_start_is_a_parse_error(missing: str | None) -> None:
    assert _error(start=missing) == "start is missing"


@pytest.mark.parametrize(
    "bad", ["", "17654436OO", "1765443600.5", "-1", "123456789012", chr(0x0661)]
)
def test_a_start_that_is_not_1_to_11_digits_is_a_parse_error(bad: str) -> None:
    assert _error(start=bad) == "start is not a whole number of seconds since 1970"


def test_start_zero_is_1970() -> None:
    assert _parse(start="0").metadata.event_timestamp == datetime(1970, 1, 1, tzinfo=UTC)


def test_the_largest_start_is_read() -> None:
    assert _parse(start="99999999999").metadata.event_timestamp.year == 5138


def test_end_stays_text_in_additional() -> None:
    assert _parse(end="whatever").additional["end"] == "whatever"


# --- flow-direction and the version 5 fields ------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "direction"), [("ingress", Direction.INBOUND), ("egress", Direction.OUTBOUND)]
)
def test_flow_direction(raw: str, direction: Direction) -> None:
    event = _parse(**{"flow-direction": raw})
    assert event.network is not None and event.network.direction is direction
    assert "flow-direction" not in event.additional


def test_an_unknown_flow_direction_is_kept_in_additional() -> None:
    event = _parse(**{"flow-direction": "sideways"})
    assert event.network is not None and event.network.direction is None
    assert event.additional["flow-direction"] == "sideways"


def test_version_5_fields_go_to_additional_and_dashes_are_left_out() -> None:
    event = _parse(
        **{
            "vpc-id": "vpc-0abc",
            "instance-id": "i-0123",
            "tcp-flags": "2",
            "pkt-srcaddr": "203.0.113.9",
            "pkt-dstaddr": "-",
            "traffic-path": "-",
        }
    )
    assert event.additional["vpc-id"] == "vpc-0abc"
    assert event.additional["instance-id"] == "i-0123"
    assert event.additional["tcp-flags"] == "2"
    # Block 12.3: a packet address that differs goes to intermediary, not additional.
    assert "pkt-srcaddr" not in event.additional
    assert [str(ip) for ip in event.intermediary.ip] == ["203.0.113.9"]
    assert "pkt-dstaddr" not in event.additional
    assert "traffic-path" not in event.additional


# --- the record text itself -----------------------------------------------------------------------


@pytest.mark.parametrize("text", ["[1, 2]", '"x"', "not json", '{"start": 1765443600}', "{}"])
def test_a_record_that_is_not_the_splitters_object_is_a_parse_error(text: str) -> None:
    raw = RawLog(
        text=text,
        log_type=LogType.AWS_VPC_FLOW,
        source_file="f",
        record_index=2,
        occurrence=1,
        received_at=T,
    )
    with pytest.raises(ParseError):
        parse_vpc_flow(raw)


def test_a_deeply_nested_record_is_a_parse_error_not_a_crash() -> None:
    raw = RawLog(
        text="[" * 100_000 + "]" * 100_000,
        log_type=LogType.AWS_VPC_FLOW,
        source_file="f",
        record_index=2,
        occurrence=1,
        received_at=T,
    )
    with pytest.raises(ParseError):
        parse_vpc_flow(raw)


def test_reasons_never_quote_the_value() -> None:
    hostile = "hunter2-typed-into-the-wrong-box"
    for field in ("srcport", "start", "action", "bytes"):
        assert hostile not in _error(**{field: hostile})


# --- a property: any values give an event or a ParseError -----------------------------------------

_value = st.one_of(
    st.sampled_from(
        ["-", "0", "6", "1", "58", "65535", "65536", "ACCEPT", "REJECT", "ingress", "x"]
    ),
    st.text(max_size=12),
    st.integers(0, 10**21).map(str),
)


@settings(max_examples=3000, deadline=None)
@given(changes=st.dictionaries(st.sampled_from(sorted(DEFAULT) + ["flow-direction"]), _value))
def test_any_values_give_an_event_or_a_parse_error(changes: dict[str, str]) -> None:
    fields = {**DEFAULT, **changes}
    try:
        [event] = parse_vpc_flow(_raw(fields))
    except ParseError:
        return
    assert event.metadata.vendor_name == "AMAZON"
    assert all(value != "-" for value in event.additional.values())


# --- version 5 fields (Phase 12, Block 12.3) ---------------------------------------------------


def _v5(**changes: str | None) -> UdmEvent:
    return _parse(**{"pkt-srcaddr": "-", "pkt-dstaddr": "-", "instance-id": "-", **changes})


def test_packet_addresses_that_differ_go_to_intermediary() -> None:
    event = _v5(**{"pkt-srcaddr": "198.51.100.23", "pkt-dstaddr": "203.0.113.9"})
    assert event.intermediary is not None
    assert [str(ip) for ip in event.intermediary.ip] == ["198.51.100.23", "203.0.113.9"]
    assert "pkt-srcaddr" not in event.additional
    assert "pkt-dstaddr" not in event.additional


def test_packet_addresses_equal_to_the_record_add_nothing() -> None:
    event = _v5(**{"pkt-srcaddr": "10.0.1.15", "pkt-dstaddr": "10.0.2.20"})
    assert event.intermediary is None
    assert "pkt-srcaddr" not in event.additional


def test_a_bad_packet_address_is_a_parse_error() -> None:
    with pytest.raises(ParseError):
        _v5(**{"pkt-dstaddr": "10.0.2.999"})


@pytest.mark.parametrize(("direction", "side"), [("egress", "principal"), ("ingress", "target")])
def test_the_instance_is_on_the_side_its_interface_sent_or_got(direction: str, side: str) -> None:
    event = _v5(**{"instance-id": "i-0abc", "flow-direction": direction})
    resource = getattr(event, side).resource
    assert resource is not None
    assert (resource.name, resource.resource_type) == ("i-0abc", "VIRTUAL_MACHINE")
    other = event.target if side == "principal" else event.principal
    assert other.resource is None
    assert "instance-id" not in event.additional


@pytest.mark.parametrize("direction", [None, "-", "sideways"])
def test_with_no_known_direction_the_instance_stays_in_additional(direction: str | None) -> None:
    event = _v5(**{"instance-id": "i-0abc", "flow-direction": direction})
    assert event.principal.resource is None
    assert event.target.resource is None
    assert event.additional["instance-id"] == "i-0abc"
