"""Tests for the Security channel's Phase 10 IDs and the SID and domain rule: Block 10.5.

Rules: docs/log-sources.md, "Security, more event IDs". The sample file
(tests/samples/WINEVTLOG/security_more.xml) proves the table on 11 real and 13 hand-written events;
these tests check the edges one rule at a time.
"""

from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.winevtlog import parse_winevtlog
from hunter_killer.udm import (
    Action,
    Direction,
    EventType,
    IpProtocol,
    LogType,
    UdmEvent,
    canonical_json,
)

T = datetime(2026, 12, 13, 5, 0, tzinfo=UTC)
COMMON = {
    "EventTime": "2026-12-13T03:00:00Z",
    "Hostname": "DC01",
    "SourceName": "Microsoft-Windows-Security-Auditing",
    "Channel": "Security",
    "RecordNumber": "9",
}
SUBJECT = {
    "SubjectUserName": "admin",
    "SubjectUserSid": "S-1-5-21-9-500",
    "SubjectDomainName": "LAB",
}
TARGET = {"TargetUserName": "jdoe", "TargetSid": "S-1-5-21-9-1107", "TargetDomainName": "LAB"}
KERBEROS = {
    **COMMON,
    **TARGET,
    "EventID": "4769",
    "ServiceName": "svc",
    "IpAddress": "10.0.2.50",
    "IpPort": "0",
    "Status": "0x0",
}
FIREWALL = {
    **COMMON,
    "EventID": "5156",
    "EventData.ProcessID": "4556",
    "Application": "app.exe",
    "Direction": "%%14593",
    "SourceAddress": "10.0.2.20",
    "SourcePort": "51234",
    "DestAddress": "10.0.2.60",
    "DestPort": "443",
    "Protocol": "6",
}


def _raw(fields: dict[str, Any]) -> RawLog:
    return RawLog(
        text=canonical_json(fields),
        log_type=LogType.WINEVTLOG,
        source_file="s.xml",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _parse(base: dict[str, Any], **changes: Any) -> UdmEvent:  # noqa: ANN401
    fields = {k: v for k, v in {**base, **changes}.items() if v is not None}
    [event] = parse_winevtlog(_raw(fields))
    return event


# --- the SID and domain rule ----------------------------------------------------------------------


def test_subject_sid_and_domain_go_with_the_subject() -> None:
    event = _parse({**COMMON, **SUBJECT, "EventID": "4719"})
    assert event.principal.user is not None
    assert (event.principal.user.userid, event.principal.user.windows_sid) == (
        "admin",
        "S-1-5-21-9-500",
    )
    assert event.principal.administrative_domain == "LAB"
    assert {"SubjectUserSid", "SubjectDomainName"}.isdisjoint(event.additional)


def test_with_no_subject_name_its_sid_stays_in_additional() -> None:
    event = _parse({**COMMON, **SUBJECT, "EventID": "4719"}, SubjectUserName="-")
    assert event.principal.user is None
    assert event.additional["SubjectUserSid"] == "S-1-5-21-9-500"
    assert event.additional["SubjectDomainName"] == "LAB"


def test_target_user_sid_wins_over_target_sid() -> None:
    event = _parse({**COMMON, **SUBJECT, **TARGET, "EventID": "4724"}, TargetUserSid="S-1-5-21-9-1")
    assert event.target.user is not None and event.target.user.windows_sid == "S-1-5-21-9-1"
    assert event.additional["TargetSid"] == "S-1-5-21-9-1107"  # not used, so kept


def test_a_lockout_keeps_the_callers_computer_in_additional() -> None:
    event = _parse({**COMMON, **SUBJECT, **TARGET, "EventID": "4740"}, TargetDomainName="KALI")
    assert event.metadata.event_type is EventType.USER_CHANGE_PERMISSIONS
    assert event.target.administrative_domain is None
    assert event.additional["TargetDomainName"] == "KALI"


def test_an_event_provider_name_is_kept_when_source_name_names_the_product() -> None:
    event = _parse({**COMMON, **SUBJECT, "EventID": "5058"}, ProviderName="Key Storage")
    assert event.metadata.product_name == "Microsoft-Windows-Security-Auditing"
    assert event.additional["ProviderName"] == "Key Storage"


def test_provider_name_still_names_the_product_without_source_name() -> None:
    event = _parse({**COMMON, "EventID": "4608"}, SourceName=None, ProviderName="Auditing")
    assert event.metadata.product_name == "Auditing"
    assert "ProviderName" not in event.additional


# --- Kerberos and NTLM ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "action"),
    [
        ("0x0", Action.ALLOW),
        ("0x00000000", Action.ALLOW),
        ("0x18", Action.BLOCK),
        ("0xC000006A", Action.BLOCK),
    ],
)
def test_status_gives_the_action_and_stays_in_additional(status: str, action: Action) -> None:
    event = _parse(KERBEROS, Status=status)
    assert [r.action for r in event.security_result] == [[action]]
    assert event.additional["Status"] == status


@pytest.mark.parametrize("status", [None, "-", "0", "0x", "0x123456789", "denied"])
def test_a_status_of_another_form_sets_no_action(status: str | None) -> None:
    event = _parse(KERBEROS, Status=status)
    assert event.security_result == []


def test_a_kerberos_login_is_a_network_login_to_the_dc() -> None:
    event = _parse(KERBEROS)
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert event.target.hostname == "DC01"
    assert event.target.application == "svc"
    assert event.principal.port is None  # 0 is no port
    assert event.extensions is not None and event.extensions.auth is not None
    assert [str(m) for m in event.extensions.auth.mechanism] == ["NETWORK"]


def test_a_mapped_and_a_scoped_address() -> None:
    assert [str(ip) for ip in _parse(KERBEROS, IpAddress="::ffff:10.0.2.9").principal.ip] == [
        "10.0.2.9"
    ]
    event = _parse(KERBEROS, IpAddress="fe80::1%12")
    assert [str(ip) for ip in event.principal.ip] == ["fe80::1"]
    assert event.additional["principal_ip_zone"] == "12"


def test_ntlm_reads_the_workstation() -> None:
    event = _parse(
        {
            **COMMON,
            "EventID": "4776",
            "TargetUserName": "jdoe",
            "Workstation": "KALI",
            "Status": "0xc000006a",
        }
    )
    assert event.principal.hostname == "KALI"
    assert event.target.user is not None and event.target.user.userid == "jdoe"
    assert [r.action for r in event.security_result] == [[Action.BLOCK]]


# --- the firewall ---------------------------------------------------------------------------------


def test_an_allowed_outbound_tcp_connection() -> None:
    event = _parse(FIREWALL)
    assert event.network is not None
    assert event.network.ip_protocol is IpProtocol.TCP
    assert event.network.direction is Direction.OUTBOUND
    assert event.principal.process is not None and event.principal.process.pid == "4556"
    assert [r.action for r in event.security_result] == [[Action.ALLOW]]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Inbound", Direction.INBOUND),
        ("%%14592", Direction.INBOUND),
        ("OUTBOUND", Direction.OUTBOUND),
    ],
)
def test_a_direction_by_code_or_by_word(value: str, expected: Direction) -> None:
    event = _parse(FIREWALL, Direction=value)
    assert event.network is not None and event.network.direction is expected


def test_values_the_table_doesnt_know_stay_in_additional() -> None:
    event = _parse(FIREWALL, EventID="5157", Protocol="47", Direction="%%14600")
    assert event.network is None
    assert (event.additional["Protocol"], event.additional["Direction"]) == ("47", "%%14600")
    assert [r.action for r in event.security_result] == [[Action.BLOCK]]


def test_a_bad_application_process_id_is_an_error() -> None:
    with pytest.raises(ParseError, match=r"EventData\.ProcessID"):
        _parse(FIREWALL, **{"EventData.ProcessID": "0x10"})


def test_a_bad_hex_process_id_is_an_error() -> None:
    with pytest.raises(ParseError, match="ProcessId"):
        _parse({**COMMON, **SUBJECT, "EventID": "4689", "ProcessId": "1234"})


# --- the rest of the table ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("event_id", "expected"),
    [
        ("4698", EventType.SCHEDULED_TASK_CREATION),
        ("4699", EventType.SCHEDULED_TASK_DELETION),
        ("4700", EventType.SCHEDULED_TASK_ENABLE),
        ("4701", EventType.SCHEDULED_TASK_DISABLE),
        ("4702", EventType.SCHEDULED_TASK_MODIFICATION),
    ],
)
def test_scheduled_task_events_name_the_task(event_id: str, expected: EventType) -> None:
    event = _parse({**COMMON, **SUBJECT, "EventID": event_id, "TaskName": "\\Updater"})
    assert event.metadata.event_type is expected
    assert event.target.resource is not None and event.target.resource.name == "\\Updater"


@pytest.mark.parametrize(
    ("event_id", "expected"),
    [
        ("4722", EventType.USER_CHANGE_PERMISSIONS),
        ("4725", EventType.USER_CHANGE_PERMISSIONS),
        ("4738", EventType.USER_CHANGE_PERMISSIONS),
        ("4767", EventType.USER_CHANGE_PERMISSIONS),
        ("4723", EventType.USER_CHANGE_PASSWORD),
        ("4724", EventType.USER_CHANGE_PASSWORD),
    ],
)
def test_account_changes_have_both_users(event_id: str, expected: EventType) -> None:
    event = _parse({**COMMON, **SUBJECT, **TARGET, "EventID": event_id})
    assert event.metadata.event_type is expected
    assert event.target.administrative_domain == "LAB"
    assert event.target.user is not None and event.target.user.windows_sid == "S-1-5-21-9-1107"


@pytest.mark.parametrize("event_id", ["4608", "4826", "4902", "5024", "5033", "6417"])
def test_status_events(event_id: str) -> None:
    assert _parse({**COMMON, "EventID": event_id}).metadata.event_type in {
        EventType.STATUS_STARTUP,
        EventType.STATUS_UPDATE,
    }


def test_a_5059_and_5061_key_and_client_process() -> None:
    for event_id in ("5059", "5061"):
        event = _parse(
            {**COMMON, **SUBJECT, "EventID": event_id, "KeyName": "k", "ClientProcessId": "77"}
        )
        assert event.target.resource is not None and event.target.resource.name == "k"
        assert event.principal.process is not None and event.principal.process.pid == "77"


# --- Block 13.15: computer-account change (4742) and directory-object change (5136) ----


def test_4742_is_a_change_whose_target_is_the_computer_account() -> None:
    # A real 4742 names the changed machine in TargetUserName (here FS01$ gaining delegation);
    # it maps like 4738 (the subject did it, the computer is the target), and the new UAC value
    # that carries the actual change stays in additional, raw, for a hunt to read.
    event = _parse(
        {
            **COMMON,
            **SUBJECT,
            "EventID": "4742",
            "TargetUserName": "FS01$",
            "TargetSid": "S-1-5-21-9-1216",
            "TargetDomainName": "LAB",
            "NewUacValue": "0x2080",
        }
    )
    assert event.metadata.event_type is EventType.USER_CHANGE_PERMISSIONS
    assert event.principal.user is not None and event.principal.user.userid == "admin"
    assert event.target.user is not None and event.target.user.userid == "FS01$"
    assert event.target.user.windows_sid == "S-1-5-21-9-1216"
    assert event.target.administrative_domain == "LAB"
    assert event.additional["NewUacValue"] == "0x2080"


def test_5136_names_the_directory_object_and_keeps_the_attribute() -> None:
    # 5136 fires when a directory object is changed. The object's full DN is the resource; the
    # attribute that changed, its value, and the operation code all stay in additional so a hunt can
    # tell a member-add (here adm-rkeller joining a group) from any other attribute change.
    event = _parse(
        {
            **COMMON,
            **SUBJECT,
            "EventID": "5136",
            "ObjectDN": "CN=Domain Admins,CN=Users,DC=lab,DC=local",
            "ObjectClass": "group",
            "AttributeLDAPDisplayName": "member",
            "AttributeValue": "CN=adm-rkeller,OU=Admins,DC=lab,DC=local",
            "OperationType": "%%14674",
        }
    )
    assert event.metadata.event_type is EventType.SETTING_MODIFICATION
    assert event.principal.user is not None and event.principal.user.userid == "admin"
    assert event.target.user is None  # 5136 has no target user, only a target object
    assert event.target.resource is not None
    assert event.target.resource.name == "CN=Domain Admins,CN=Users,DC=lab,DC=local"
    assert event.additional["AttributeLDAPDisplayName"] == "member"
    assert event.additional["AttributeValue"] == "CN=adm-rkeller,OU=Admins,DC=lab,DC=local"
    assert event.additional["OperationType"] == "%%14674"
