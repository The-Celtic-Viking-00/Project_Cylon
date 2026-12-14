"""Tests for the Windows channels added in Phase 12, Block 12.5 (`parsers/windows_channels.py`).

Rules: docs/log-sources.md, "More Windows channels: DNS Client, NTLM, WMI, BITS". The sample file
(tests/samples/WINEVTLOG/channels.xml) proves whole events; these tests check the edges. Records are
given in NXLog's flat JSON form, which `parse_winevtlog` reads the same way as event XML.
"""

from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.windows_channels import BITS, DNS_CLIENT, NTLM, TYPES, WMI
from hunter_killer.parsers.winevtlog import parse_winevtlog
from hunter_killer.udm import (
    Action,
    ApplicationProtocol,
    EventType,
    LogType,
    Mechanism,
    UdmEvent,
    canonical_json,
)

T = datetime(2026, 12, 13, 16, 30, tzinfo=UTC)
HEAD = {"EventTime": "2026-12-13T16:00:00Z", "Hostname": "WS01", "RecordNumber": "1"}
INBOUND = {
    **HEAD,
    "SourceName": "Microsoft-Windows-NTLM",
    "Channel": NTLM,
    "EventID": "4023",
    "ProcessName": "System",
    "ProcessPID": "4",
    "Username": "bob",
    "DomainName": "LAB",
    "RemoteClientMachine": "ATK01",
    "ClientIP": "10.0.1.10",
    "NtlmVersion": "1",
    "Status": "0x0",
}


def _parse(base: dict[str, Any], **changes: Any) -> UdmEvent:  # noqa: ANN401
    """`base` with some fields changed; None removes one."""
    fields = {k: v for k, v in {**base, **changes}.items() if v is not None}
    raw = RawLog(
        text=canonical_json(fields),
        log_type=LogType.WINEVTLOG,
        source_file="channels.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    [event] = parse_winevtlog(raw)
    return event


def _event(channel: str, event_id: int, **data: Any) -> UdmEvent:  # noqa: ANN401
    source = channel.removesuffix("/Operational")
    return _parse(
        {**HEAD, "SourceName": source, "Channel": channel, "EventID": str(event_id)}, **data
    )


@pytest.mark.parametrize(("key", "event_type"), sorted(TYPES.items()))
def test_every_listed_id_gets_its_type(key: tuple[str, int], event_type: EventType) -> None:
    channel, event_id = key
    assert _event(channel, event_id).metadata.event_type is event_type


@pytest.mark.parametrize(
    ("channel", "event_id"),
    [
        (DNS_CLIENT, 3020),
        (NTLM, 4001),
        (WMI, 5859),
        (BITS, 4),
        ("Microsoft-Windows-WinRM/Operational", 91),
        ("Microsoft-Windows-SmbClient/Security", 31001),
        ("System", 3008),  # the same ID in another channel is not a DNS Client lookup
    ],
)
def test_other_ids_and_channels_stay_generic(channel: str, event_id: int) -> None:
    event = _event(channel, event_id, UserID="S-1-5-20")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.principal.user is not None
    assert event.principal.user.windows_sid == "S-1-5-20"  # Block 10.8's rule still holds


# --- DNS Client ------------------------------------------------------------------------------


@pytest.mark.parametrize(("kind", "number"), [("28", 28), ("65535", 65535)])
def test_3006_query_type(kind: str, number: int) -> None:
    event = _event(DNS_CLIENT, 3006, QueryName="a.example", QueryType=kind)
    assert event.network is not None
    assert event.network.dns is not None
    assert [(q.name, q.type) for q in event.network.dns.questions] == [("a.example", number)]
    assert "QueryType" not in event.additional


@pytest.mark.parametrize("kind", ["65536", "999999", "AAAA", "-1", "٢٨"])
def test_3006_a_query_type_that_is_not_a_type_stays_in_additional(kind: str) -> None:
    event = _event(DNS_CLIENT, 3006, QueryName="a.example", QueryType=kind)
    assert event.network is not None
    assert event.network.dns is not None
    assert event.network.dns.questions[0].type is None
    assert event.additional["QueryType"] == kind


def test_3006_without_a_name_has_no_question_and_keeps_its_type() -> None:
    event = _event(DNS_CLIENT, 3006, QueryType="1")
    assert event.network is not None
    assert event.network.dns is None
    assert event.additional["QueryType"] == "1"


def test_3008_query_type_is_not_read() -> None:
    # 3008 has no QueryType in Microsoft's manifest; one given anyway is kept, not mapped.
    event = _event(DNS_CLIENT, 3008, QueryName="a.example", QueryType="1")
    assert event.network is not None
    assert event.network.dns is not None
    assert event.network.dns.questions[0].type is None
    assert event.additional["QueryType"] == "1"


# --- NTLM ------------------------------------------------------------------------------------


def test_4023_is_a_network_login() -> None:
    event = _parse(INBOUND)
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert event.target.hostname == "WS01"
    assert event.target.user is not None
    assert (event.target.user.userid, event.target.administrative_domain) == ("bob", "LAB")
    assert event.principal.hostname == "ATK01"
    assert [str(ip) for ip in event.principal.ip] == ["10.0.1.10"]
    assert event.security_result[0].action == [Action.ALLOW]
    assert event.extensions is not None
    assert event.extensions.auth is not None
    assert event.extensions.auth.mechanism == [Mechanism.NETWORK]
    assert event.additional["NtlmVersion"] == "1"
    assert event.additional["Status"] == "0x0"


@pytest.mark.parametrize(
    ("status", "action"),
    [("0x0", [Action.ALLOW]), ("0x00000000", [Action.ALLOW]), ("0xC000006D", [Action.BLOCK])],
)
def test_4022_status_decides_the_action(status: str, action: list[Action]) -> None:
    assert _parse(INBOUND, EventID="4022", Status=status).security_result[0].action == action


@pytest.mark.parametrize("status", ["0", "STATUS_SUCCESS", "0x123456789", "0x", None])
def test_a_status_that_is_not_ntstatus_gives_no_action(status: str | None) -> None:
    event = _parse(INBOUND, Status=status)
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert event.security_result[0].action == []


@pytest.mark.parametrize("address", ["10.0.1.10%5", "fe80::1%", "ATK01", "999.0.0.1"])
def test_a_client_ip_that_is_not_an_address_stays_in_additional(address: str) -> None:
    event = _parse(INBOUND, ClientIP=address)
    assert event.principal.ip == []
    assert event.additional["ClientIP"] == address


def test_a_scoped_client_keeps_its_address_and_the_zone_apart() -> None:
    event = _parse(INBOUND, ClientIP="fe80::1%eth0")
    assert [str(ip) for ip in event.principal.ip] == ["fe80::1"]
    assert event.additional["principal_ip_zone"] == "eth0"
    assert "ClientIP" not in event.additional


@pytest.mark.parametrize("address", ["fe80::1%eth0", "10.0.2.20%5"])
def test_a_scoped_target_stays_in_additional(address: str) -> None:
    event = _event(NTLM, 4020, TargetIP=address)
    assert event.target.ip == []
    assert event.additional["TargetIP"] == address


def test_an_ipv4_mapped_client_is_stored_as_ipv4() -> None:
    event = _parse(INBOUND, ClientIP="::ffff:10.0.1.10")
    assert [str(ip) for ip in event.principal.ip] == ["10.0.1.10"]


@pytest.mark.parametrize("pid", ["0x4", "-1", "12345678901", "four"])
def test_a_bad_process_id_stays_in_additional(pid: str) -> None:
    event = _parse(INBOUND, ProcessPID=pid)
    assert event.target.process is not None
    assert event.target.process.pid is None
    assert event.additional["ProcessPID"] == pid


def test_a_domain_without_a_user_stays_in_additional() -> None:
    event = _parse(INBOUND, Username=None)
    assert event.target.user is None
    assert event.target.administrative_domain is None
    assert event.additional["DomainName"] == "LAB"


def test_8001_client_side() -> None:
    event = _event(
        NTLM,
        8001,
        TargetName="cifs/dc01",
        UserName="alice",
        DomainName="LAB",
        CallerPID="912",
        ProcessName="C:\\Windows\\explorer.exe",
        ClientUserName="alice",
        ClientDomainName="LAB",
    )
    assert event.principal.hostname == "WS01"
    assert event.principal.process is not None
    assert event.principal.process.pid == "912"
    assert event.principal.user is not None
    assert event.principal.user.userid == "alice"
    assert event.target.user is not None
    assert event.target.user.userid == "alice"
    assert event.additional["TargetName"] == "cifs/dc01"


def test_8002_server_side() -> None:
    event = _event(NTLM, 8002, CallerPID="4", ClientUserName="ANONYMOUS LOGON")
    assert event.target.hostname == "WS01"
    assert event.target.process is not None
    assert event.target.process.pid == "4"
    assert event.principal.user is not None
    assert event.principal.user.userid == "ANONYMOUS LOGON"


def test_8003_workstation_is_the_source() -> None:
    event = _event(NTLM, 8003, UserName="alice", DomainName="LAB", Workstation="ATK01")
    assert (event.principal.hostname, event.target.hostname) == ("ATK01", "WS01")


@pytest.mark.parametrize("name", ["SChannelName", "SecureChannelName"])
def test_8004_reads_either_server_name(name: str) -> None:
    event = _event(NTLM, 8004, UserName="alice", WorkstationName="ATK01", **{name: "WS02"})
    assert event.observer is not None
    assert event.observer.hostname == "WS01"
    assert (event.principal.hostname, event.target.hostname) == ("ATK01", "WS02")


def test_8004_with_both_names_keeps_the_second() -> None:
    event = _event(NTLM, 8004, SChannelName="WS02", SecureChannelName="WS03")
    assert event.target.hostname == "WS02"
    assert event.additional["SecureChannelName"] == "WS03"


def test_4020_outbound() -> None:
    event = _event(
        NTLM, 4020, ProcessPID="77", Username="alice", TargetMachine="DC01", TargetIP="10.0.2.20"
    )
    assert event.principal.hostname == "WS01"
    assert event.target.hostname == "DC01"
    assert [str(ip) for ip in event.target.ip] == ["10.0.2.20"]
    assert event.target.user is not None
    assert event.target.user.userid == "alice"


# --- WMI and BITS ----------------------------------------------------------------------------


def test_5860_reads_its_own_process_field() -> None:
    event = _event(
        WMI, 5860, ClientMachine="ATK01", User="LAB\\alice", Processid="5120", Query="SELECT"
    )
    assert event.principal.process is not None
    assert event.principal.process.pid == "5120"
    assert (event.principal.hostname, event.target.hostname) == ("ATK01", "WS01")
    assert event.security_result == []  # a subscription is not a failure
    assert event.additional["Query"] == "SELECT"


def test_5858_is_a_failed_call() -> None:
    event = _event(WMI, 5858, ClientProcessId="5120", User="alice")
    assert event.security_result[0].action == [Action.FAIL]
    assert event.principal.user is not None
    assert event.principal.user.userid == "alice"
    assert event.principal.administrative_domain is None


def test_5857_the_header_process_id_is_not_the_host_process() -> None:
    # Flat JSON has one ProcessID: the header's. The host process's is UserData.ProcessID.
    event = _event(WMI, 5857, ProcessID="1200", HostProcess="wmiprvse.exe")
    assert event.principal.process is not None
    assert event.principal.process.pid is None
    assert event.additional["ProcessID"] == "1200"


def test_5861_names_the_consumer() -> None:
    event = _event(WMI, 5861, CONSUMER='CommandLineEventConsumer="x"', ESS="filter")
    assert event.metadata.event_type is EventType.SETTING_CREATION
    assert event.target.resource is not None
    assert event.target.resource.name == 'CommandLineEventConsumer="x"'
    assert event.additional["ESS"] == "filter"


@pytest.mark.parametrize(
    ("url", "protocol"),
    [
        ("http://10.0.1.10/x.exe", ApplicationProtocol.HTTP),
        ("HTTPS://example.com/x", ApplicationProtocol.HTTPS),
        ("\\\\server\\share\\x.exe", None),
        ("ftp://example.com/x", None),
    ],
)
def test_bits_transfer_url_and_scheme(url: str, protocol: ApplicationProtocol | None) -> None:
    event = _event(BITS, 60, url=url, hr="0x0")
    assert event.metadata.event_type is EventType.NETWORK_HTTP
    assert event.target.url == url
    assert (event.network.application_protocol if event.network else None) is protocol
    assert event.additional["hr"] == "0x0"


def test_bits_job_owner_and_program() -> None:
    event = _event(
        BITS, 3, jobOwner="LAB\\alice", processPath="C:\\x\\bitsadmin.exe", processId="9"
    )
    assert event.principal.user is not None
    assert (event.principal.user.userid, event.principal.administrative_domain) == ("alice", "LAB")
    assert event.principal.process is not None
    assert event.principal.process.pid == "9"
    assert event.principal.process.file is not None
    assert event.principal.process.file.full_path == "C:\\x\\bitsadmin.exe"
