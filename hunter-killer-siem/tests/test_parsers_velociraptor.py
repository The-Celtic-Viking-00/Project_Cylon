"""Tests for Velociraptor rows (`VELOCIRAPTOR`, Phase 12, Block 12.9).

Rules: docs/log-sources.md, "VELOCIRAPTOR". The samples (tests/samples/VELOCIRAPTOR/ and
NIX_SYSTEM/velociraptor_rows.log) prove whole files; these tests check the edges one at a time.
"""

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.nix_system import parse_nix_system
from hunter_killer.parsers.velociraptor import parse_velociraptor, row_fields
from hunter_killer.udm import EventType, IpProtocol, LogType, UdmEvent

T = datetime(2026, 12, 13, 18, 0, tzinfo=UTC)
NETSTAT: dict[str, Any] = {
    "Artifact": "Windows.Network.Netstat",
    "Fqdn": "WS01",
    "_ts": 1797183601,
    "Pid": 4120,
    "Type": "TCP",
    "Laddr.IP": "10.0.2.40",
    "Laddr.Port": 49833,
    "Raddr.IP": "10.0.1.10",
    "Raddr.Port": 4444,
}
PSLIST: dict[str, Any] = {"Artifact": "Windows.System.Pslist", "Fqdn": "WS01", "_ts": 1797183600}


def _raw(text: str, log_type: LogType = LogType.VELOCIRAPTOR) -> RawLog:
    return RawLog(
        text=text,
        log_type=log_type,
        source_file="rows.json",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _parse(row: dict[str, Any]) -> UdmEvent:
    [event] = parse_velociraptor(_raw(json.dumps(row)))
    return event


def _refused(text: str) -> str:
    with pytest.raises(ParseError) as caught:
        parse_velociraptor(_raw(text))
    return str(caught.value)


# --- reading a row ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("not json", "Velociraptor row is not JSON"),
        ('"text"', "Velociraptor row is not a JSON object"),
        ("{}", "no Artifact"),
        ('{"Artifact": ""}', "no Artifact"),
        ('{"Artifact": 5}', "no Artifact"),
        ('{"Artifact": "A", "Artifact": "B"}', "not strict JSON"),
        ('{"Artifact": "A", "x": "\\udfff"}', "lone surrogate"),
        ('{"Artifact": "A", "_ts": "soon"}', "_ts is not a time"),
        ('{"Artifact": "A", "_ts": true}', "_ts is not a time"),
        ('{"Artifact": "A", "Timestamp": "2026-12-13T10:00:00"}', "Timestamp has no time zone"),
    ],
)
def test_a_row_that_cannot_be_read_is_refused(text: str, reason: str) -> None:
    assert reason in _refused(text)


def test_a_reason_never_quotes_the_row() -> None:
    assert "evil" not in _refused('{"evil": 1, "evil": 2}')


def test_the_wrong_log_type_is_a_runner_bug() -> None:
    with pytest.raises(ValueError, match="parse_velociraptor got a NIX_SYSTEM record"):
        parse_velociraptor(_raw(json.dumps(PSLIST), LogType.NIX_SYSTEM))


# --- time -------------------------------------------------------------------------------------


def test_ts_wins_over_timestamp() -> None:
    event = _parse({**PSLIST, "Timestamp": "2020-01-01T00:00:00Z"})
    assert event.metadata.event_timestamp == datetime(2026, 12, 13, 17, 40, tzinfo=UTC)
    assert event.additional["Timestamp"] == "2020-01-01T00:00:00Z"


def test_timestamp_is_read_when_there_is_no_ts() -> None:
    row = {"Artifact": "A", "Timestamp": 1797183600.5}
    assert _parse(row).metadata.event_timestamp == datetime(
        2026, 12, 13, 17, 40, 0, 500000, tzinfo=UTC
    )


def test_a_row_with_no_time_takes_the_time_it_was_received_and_says_so() -> None:
    event = _parse({"Artifact": "Generic.Client.Info"})
    assert event.metadata.event_timestamp == T
    assert event.additional["cylon_time_source"] == "received"


def test_a_row_with_its_own_time_is_not_marked() -> None:
    assert "cylon_time_source" not in _parse(PSLIST).additional


def test_a_row_cannot_fake_the_time_mark() -> None:
    # P12b-fix (F1): the name is Cylon's; a row's own value under it is kept as `#2`.
    event = _parse({**PSLIST, "cylon_time_source": "received"})
    assert "cylon_time_source" not in event.additional
    assert event.additional["cylon_time_source#2"] == "received"


def test_a_row_without_a_time_keeps_its_own_value_beside_the_mark() -> None:
    event = _parse({"Artifact": "A", "cylon_time_source": "x", "cylon_time_source#2": "y"})
    assert event.additional["cylon_time_source"] == "received"
    assert event.additional["cylon_time_source#2"] == "y"
    assert event.additional["cylon_time_source#3"] == "x"


# --- every row --------------------------------------------------------------------------------


def test_the_host_and_the_artifact() -> None:
    event = _parse({"Artifact": "Windows.Detection.Autoruns", "Fqdn": "WS01", "Entry": "x"})
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.metadata.product_event_type == "Windows.Detection.Autoruns"
    assert event.metadata.vendor_name == "Velocidex"
    assert event.principal.hostname == "WS01"
    assert event.additional["Entry"] == "x"


@pytest.mark.parametrize("fqdn", ["", 5, None])
def test_a_host_that_is_not_text_stays_out_of_principal(fqdn: object) -> None:
    event = _parse({"Artifact": "A", "Fqdn": fqdn})
    assert event.principal.hostname is None


def test_a_generic_row_with_process_columns_is_not_read_as_a_process() -> None:
    event = _parse({"Artifact": "Custom.Thing", "Pid": 5})
    assert event.principal.process is None
    assert event.additional["Pid"] == "5"


def test_a_source_name_after_a_slash_still_picks_the_family() -> None:
    event = _parse({**PSLIST, "Artifact": "Windows.System.Pslist/Main"})
    assert event.metadata.event_type is EventType.PROCESS_UNCATEGORIZED


# --- process lists ----------------------------------------------------------------------------


def test_a_process_list_row() -> None:
    row = {**PSLIST, "Pid": 4, "Ppid": 0, "Exe": "C:\\x.exe", "Hash": {"SHA256": "ab"}}
    event = _parse(row)
    assert event.metadata.event_type is EventType.PROCESS_UNCATEGORIZED
    assert event.principal.process is not None
    assert event.principal.process.pid == "4"
    assert event.principal.process.parent_process is not None
    assert event.principal.process.parent_process.pid == "0"
    assert event.principal.process.file is not None
    assert event.principal.process.file.sha256 == "ab"
    assert "Hash" not in event.additional


def test_flat_hash_columns_are_read_too() -> None:
    event = _parse({**PSLIST, "Hash.MD5": "aa"})
    assert event.principal.process is not None
    assert event.principal.process.file is not None
    assert event.principal.process.file.md5 == "aa"


@pytest.mark.parametrize("pid", ["x", " 4", "4.0", "\u0663", "12345678901", 4.0, True, -1, 2**63])
def test_a_pid_that_is_not_a_whole_number_stays_in_additional(pid: object) -> None:
    event = _parse({**PSLIST, "Pid": pid})
    assert event.principal.process is None
    assert "Pid" in event.additional


def test_a_process_row_with_nothing_to_map_has_no_process() -> None:
    event = _parse({**PSLIST, "Username": "", "Exe": 5})
    assert event.principal.process is None
    assert event.principal.user is None
    assert event.additional["Exe"] == "5"


# --- socket lists -----------------------------------------------------------------------------


def test_an_open_connection() -> None:
    event = _parse(NETSTAT)
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION
    assert [str(ip) for ip in event.principal.ip] == ["10.0.2.40"]
    assert event.principal.port == 49833  # noqa: PLR2004
    assert [str(ip) for ip in event.target.ip] == ["10.0.1.10"]
    assert event.target.port == 4444  # noqa: PLR2004
    assert event.network is not None
    assert event.network.ip_protocol is IpProtocol.TCP
    assert event.principal.process is not None
    assert event.principal.process.pid == "4120"


def test_nested_address_columns_are_read_too() -> None:
    row = {k: v for k, v in NETSTAT.items() if not k.startswith(("Laddr", "Raddr"))}
    row |= {"Laddr": {"IP": "10.0.2.40", "Port": 1}, "Raddr": {"IP": "10.0.1.10", "Port": 2}}
    event = _parse(row)
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION
    assert event.target.port == 2  # noqa: PLR2004
    assert "Raddr.IP" not in event.additional


def test_a_listening_socket_is_uncategorized() -> None:
    event = _parse({**NETSTAT, "Raddr.IP": "0.0.0.0", "Raddr.Port": 0})  # noqa: S104 - a sample
    assert event.metadata.event_type is EventType.NETWORK_UNCATEGORIZED


def test_a_socket_with_no_remote_end_is_uncategorized() -> None:
    row = {k: v for k, v in NETSTAT.items() if not k.startswith("Raddr")}
    event = _parse(row)
    assert event.metadata.event_type is EventType.NETWORK_UNCATEGORIZED
    assert event.target.ip == []


@pytest.mark.parametrize("address", ["nope", "fe80::1%eth0", "10.0.0.0/8", 5, ""])
def test_a_bad_address_stays_in_additional(address: object) -> None:
    event = _parse({**NETSTAT, "Raddr.IP": address})
    assert event.metadata.event_type is EventType.NETWORK_UNCATEGORIZED
    assert event.target.ip == []
    assert "Raddr.IP" in event.additional


@pytest.mark.parametrize("port", [65536, -1, "22", True])
def test_a_bad_port_stays_in_additional(port: object) -> None:
    event = _parse({**NETSTAT, "Raddr.Port": port})
    assert event.target.port is None
    assert "Raddr.Port" in event.additional
    assert event.metadata.event_type is EventType.NETWORK_UNCATEGORIZED


def test_an_ipv4_mapped_address_is_stored_as_ipv4() -> None:
    event = _parse({**NETSTAT, "Raddr.IP": "::ffff:10.0.1.10"})
    assert [str(ip) for ip in event.target.ip] == ["10.0.1.10"]


@pytest.mark.parametrize(
    ("kind", "protocol"),
    [("TCP6", IpProtocol.TCP), ("UDP", IpProtocol.UDP), ("UDP6", IpProtocol.UDP)],
)
def test_the_socket_type(kind: str, protocol: IpProtocol) -> None:
    event = _parse({**NETSTAT, "Type": kind})
    assert event.network is not None
    assert event.network.ip_protocol is protocol


def test_an_unknown_socket_type_stays_in_additional() -> None:
    event = _parse({**NETSTAT, "Type": "RAW"})
    assert event.network is None
    assert event.additional["Type"] == "RAW"


def test_the_row_given_is_never_changed() -> None:
    row = {**NETSTAT, "Raddr": {"IP": "1.2.3.4"}, "Hash": {"MD5": "aa"}}
    before = json.dumps(row)
    _parse(row)
    assert json.dumps(row) == before


# --- over syslog ------------------------------------------------------------------------------


def _syslog(program: str, message: str) -> UdmEvent:
    text = f"<134>1 2026-12-13T17:40:01.500000+00:00 ip-10-0-2-50 {program} - - - {message}"
    [event] = parse_nix_system(_raw(text, LogType.NIX_SYSTEM))
    return event


def test_the_rows_program_takes_the_route() -> None:
    event = _syslog("velociraptor-rows", json.dumps(NETSTAT))
    assert event.metadata.product_name == "Velociraptor"
    assert event.principal.hostname == "WS01"  # the client, not the server that sent the line
    assert event.additional["syslog_host"] == "ip-10-0-2-50"
    assert event.observer is None


def test_the_servers_own_log_keeps_its_old_route() -> None:
    event = _syslog("velociraptor", "[INFO] 2026-12-13T17:40:01Z Starting server")
    assert event.metadata.product_name == "velociraptor"
    assert event.additional["log_level"] == "INFO"


def test_a_bad_row_over_syslog_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="no Artifact"):
        _syslog("velociraptor-rows", '{"Fqdn": "WS01"}')


def test_row_fields_never_changes_the_row_it_reads() -> None:
    # Mapped columns are taken out of copies, so a caller's row (nested objects too) stays whole.
    row: dict[str, Any] = {
        "Artifact": "Windows.Network.Netstat",
        "Laddr": {"IP": "10.0.2.40", "Port": 49833},
        "Raddr": {"IP": "10.0.1.10", "Port": 4444},
        "Hash": {"SHA256": "ab" * 32},
        "Pid": 4120,
    }
    before = json.loads(json.dumps(row))
    fields = row_fields(row, json.dumps(row), T)
    assert row == before
    assert fields["target"] == {"ip": ["10.0.1.10"], "port": 4444}


# --- time 0 (Don's card "Do both", 2026-12-13) --------------------------------------------------


@pytest.mark.parametrize("zero", [0, 0.0])
def test_a_ts_of_zero_counts_as_no_time(zero: float) -> None:
    # The lab's first real rows came with `_ts` 0 and were dated 1970, outside every hunt.
    event = _parse({**PSLIST, "_ts": zero})
    assert event.metadata.event_timestamp == T
    assert event.additional["cylon_time_source"] == "received"
    assert event.additional["_ts"] == str(zero)  # what the row said stays


def test_a_ts_of_zero_falls_back_to_timestamp() -> None:
    event = _parse({**PSLIST, "_ts": 0, "Timestamp": 1797183600})
    assert event.metadata.event_timestamp == datetime(2026, 12, 13, 17, 40, tzinfo=UTC)
    assert "cylon_time_source" not in event.additional
    assert event.additional["_ts"] == "0"


def test_a_timestamp_of_zero_counts_as_no_time_too() -> None:
    event = _parse({"Artifact": "A", "Timestamp": 0})
    assert event.metadata.event_timestamp == T
    assert event.additional["Timestamp"] == "0"


@pytest.mark.parametrize("value", [False, "0", 1])
def test_only_the_number_zero_is_no_time(value: object) -> None:
    row = {**PSLIST, "_ts": value}
    if value == 1:
        assert _parse(row).metadata.event_timestamp == datetime(1970, 1, 1, 0, 0, 1, tzinfo=UTC)
    else:
        assert _refused(json.dumps(row)) == "_ts is not a time"


# --- Block 12.11: what the first real rows showed ------------------------------------------------


def test_a_pid_written_as_text_is_read() -> None:
    # Linux.Sys.Pslist writes `"Pid":"1","Ppid":"0"`.
    process = _parse(
        {**PSLIST, "Artifact": "Linux.Sys.Pslist", "Pid": "1", "Ppid": "0"}
    ).principal.process
    assert process is not None
    assert process.pid == "1"
    assert process.parent_process is not None
    assert process.parent_process.pid == "0"


ANY_V4 = "0.0.0.0"  # noqa: S104 - the text of a listening socket's address, nothing is bound
LINUX_LISTEN: dict[str, Any] = {
    "Artifact": "Linux.Network.Netstat/TCP4",
    "_ts": 1797200936,
    "ProcessInfo": {
        "Pid": 980,
        "Command": "sshd\n",
        "CommandLine": "sshd: /usr/sbin/sshd -D\u0000-o\u0000x\u0000",
    },
    "LocalAddr": ANY_V4,
    "LocalPort": 22,
    "RemoteAddr": ANY_V4,
    "RemotePort": 0,
}


def test_a_linux_socket_reads_its_process_from_processinfo() -> None:
    event = _parse(LINUX_LISTEN)
    process = event.principal.process
    assert process is not None
    assert process.pid == "980"
    assert process.command_line == "sshd: /usr/sbin/sshd -D -o x"  # NULs are spaces, trailing gone
    assert event.additional["ProcessInfo.Command"] == "sshd\n"
    assert "ProcessInfo.Pid" not in event.additional


def test_a_listening_socket_has_no_unspecified_addresses_or_remote_port() -> None:
    event = _parse(LINUX_LISTEN)
    assert event.metadata.event_type is EventType.NETWORK_UNCATEGORIZED
    assert event.principal.ip == []
    assert event.principal.port == 22  # noqa: PLR2004 - the listening port stays
    assert event.target.ip == []
    assert event.target.port is None
    assert event.additional["LocalAddr"] == event.additional["RemoteAddr"] == ANY_V4
    assert event.additional["RemotePort"] == "0"


def test_an_ipv6_listener_too() -> None:
    row = {
        **LINUX_LISTEN,
        "Artifact": "Linux.Network.Netstat/TCP6",
        "LocalAddr": "::",
        "RemoteAddr": "::",
    }
    event = _parse(row)
    assert event.principal.ip == []
    assert event.additional["LocalAddr"] == "::"


def test_the_source_name_gives_the_protocol_when_type_is_missing() -> None:
    assert _parse(LINUX_LISTEN).network.ip_protocol is IpProtocol.TCP
    row = {**LINUX_LISTEN, "Artifact": "Linux.Network.Netstat/UDP6"}
    assert _parse(row).network.ip_protocol is IpProtocol.UDP
    row = {**LINUX_LISTEN, "Artifact": "Linux.Network.Netstat/TCP5"}
    assert _parse(row).network is None


def test_type_wins_over_the_source_name() -> None:
    row = {**LINUX_LISTEN, "Artifact": "Linux.Network.Netstat/TCP4", "Type": "UDP"}
    assert _parse(row).network.ip_protocol is IpProtocol.UDP


def test_a_command_line_of_only_nuls_stays_in_additional() -> None:
    row = {**LINUX_LISTEN, "ProcessInfo": {"Pid": 1, "CommandLine": "\u0000\u0000"}}
    event = _parse(row)
    assert event.principal.process is not None
    assert event.principal.process.command_line is None
    assert event.additional["ProcessInfo.CommandLine"] == "\x00\x00"
