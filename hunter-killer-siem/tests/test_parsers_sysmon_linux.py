"""Tests for Sysmon for Linux through NIX_SYSTEM: Phase 10, Block 10.3.

Rules: docs/log-sources.md, "Sysmon, Windows and Linux" ("On Linux"). The sample file
(tests/samples/NIX_SYSTEM/sysmon_linux.log) proves real lines; these tests check the edges.
"""

from datetime import UTC, datetime

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.ingest.eventxml import NESTED, REFUSED, EventProblem, read_event
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.nix_system import parse_nix_system
from hunter_killer.udm import EventType, LogType, UdmEvent

T = datetime(2026, 12, 13, 5, 0, tzinfo=UTC)
EVENT = (
    '<Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/>'
    '<EventID>11</EventID><TimeCreated SystemTime="2026-12-13T02:27:02.156430000Z"/>'
    "<EventRecordID>74128</EventRecordID><Channel>Linux-Sysmon/Operational</Channel>"
    '<Computer>lnx01</Computer><Security UserId="0"/></System><EventData>'
    '<Data Name="RuleName">-</Data><Data Name="ProcessId">764</Data>'
    '<Data Name="ProcessGuid">{00000000-0000-0000-0000-000000000000}</Data>'
    '<Data Name="Image">/usr/bin/touch</Data><Data Name="TargetFilename">/home/kali/x.sh</Data>'
    '<Data Name="User">root</Data></EventData></Event>'
)


def _raw(line: str) -> RawLog:
    return RawLog(
        text=line,
        log_type=LogType.NIX_SYSTEM,
        source_file="syslog.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _parse(line: str) -> UdmEvent:
    [event] = parse_nix_system(_raw(line))
    return event


def _line(message: str, program: str = "sysmon") -> str:
    return f"<14>2026-12-13T02:27:02.200000+00:00 hdr-host {program}: {message}"


# --- read_event ---------------------------------------------------------------------------------


def test_read_event_gives_the_flat_object() -> None:
    record = read_event(EVENT)
    assert record["EventID"] == "11"
    assert record["Hostname"] == "lnx01"
    assert record["SourceName"] == "Linux-Sysmon"
    assert record["TargetFilename"] == "/home/kali/x.sh"


def test_linux_spells_userid_its_own_way_and_it_is_kept() -> None:
    assert read_event(EVENT)["UserID"] == "0"


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ('<!DOCTYPE Event [<!ENTITY a "b">]><Event>&a;</Event>', REFUSED),
        ("<!DOCTYPE Event><Event/>", REFUSED),  # any DTD, even one with no entities
        ("<Event><System>", "message is not well-formed XML"),
        ("<Other/>", "message is not an Event element"),
        ("<Event>" + "<a>" * 12 + "</a>" * 12 + "</Event>", NESTED),
    ],
)
def test_read_event_refuses_cleanly(text: str, reason: str) -> None:
    with pytest.raises(EventProblem) as caught:
        read_event(text)
    assert reason in str(caught.value)


def test_the_reason_never_quotes_the_message() -> None:
    with pytest.raises(EventProblem) as caught:
        read_event("<Event>password=hunter2<")
    assert "hunter2" not in str(caught.value)


# --- through parse_nix_system -------------------------------------------------------------------


def test_a_sysmon_line_is_read_as_a_sysmon_event() -> None:
    event = _parse(_line(EVENT))
    assert event.metadata.event_type is EventType.FILE_CREATION
    assert event.metadata.log_type is LogType.NIX_SYSTEM
    assert event.metadata.vendor_name == "Microsoft"
    assert event.metadata.product_name == "Linux-Sysmon"
    assert event.metadata.event_timestamp == datetime(2026, 12, 13, 2, 27, 2, 156430, tzinfo=UTC)
    assert event.principal.hostname == "lnx01"  # Computer wins over the header's host
    assert event.target.file is not None and event.target.file.full_path == "/home/kali/x.sh"
    assert event.additional["syslog_time"] == "2026-12-13T02:27:02.200000+00:00"
    assert event.additional["syslog_facility"] == "user"
    assert event.metadata.description == _line(EVENT)


def test_an_all_zero_guid_is_no_value() -> None:
    event = _parse(_line(EVENT))
    assert event.principal.process is not None
    assert event.principal.process.pid == "764"
    assert event.principal.process.product_specific_process_id is None
    assert "ProcessGuid" not in event.additional


def test_the_sender_is_kept_beside_computer() -> None:
    # P10-fix (F1): `Computer` is text any program can write; the header names the sender.
    event = _parse(_line(EVENT))
    assert event.principal.hostname == "lnx01"
    assert event.additional["syslog_host"] == "hdr-host"


def test_a_forged_sender_is_kept_apart() -> None:
    forged = EVENT.replace("</EventData>", '<Data Name="syslog_host">siem01</Data></EventData>')
    event = _parse(_line(forged))
    assert event.additional["syslog_host"] == "hdr-host"
    assert event.additional["syslog_host#2"] == "siem01"


def test_a_plain_syslog_line_has_no_sender_key() -> None:
    line = _line("Accepted password for bob from 10.0.0.9 port 1 ssh2", program="sshd[5]")
    assert "syslog_host" not in _parse(line).additional


def test_no_computer_means_the_headers_host() -> None:
    event = _parse(_line(EVENT.replace("<Computer>lnx01</Computer>", "")))
    assert event.principal.hostname == "hdr-host"


def test_spaces_before_the_event_are_allowed() -> None:
    assert _parse(_line("   " + EVENT)).metadata.event_type is EventType.FILE_CREATION


def test_plain_text_from_sysmon_stays_generic() -> None:
    event = _parse(_line("Sysmon v1.3.3 starting"))
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.metadata.vendor_name == "Linux"


def test_another_program_never_has_its_message_read_as_xml() -> None:
    event = _parse(_line(EVENT, program="logger"))
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.metadata.product_name == "logger"


def test_broken_xml_from_sysmon_is_a_parse_error() -> None:
    with pytest.raises(ParseError) as caught:
        parse_nix_system(_raw(_line("<Event><System>")))
    assert "not well-formed" in str(caught.value)


def test_a_windows_field_error_is_a_parse_error_too() -> None:
    bad = EVENT.replace('<Data Name="ProcessId">764</Data>', '<Data Name="ProcessId">x</Data>')
    with pytest.raises(ParseError) as caught:
        parse_nix_system(_raw(_line(bad)))
    assert "ProcessId" in str(caught.value)


def test_the_header_pid_is_kept() -> None:
    line = "<14>2026-12-13T02:27:02.200000+00:00 hdr-host sysmon[769]: " + EVENT
    assert _parse(line).additional["syslog_pid"] == "769"


def test_an_rfc5424_sysmon_line() -> None:
    line = "<14>1 2026-12-13T07:40:30.034079+00:00 kali sysmon - - -  " + EVENT
    event = _parse(line)
    assert event.metadata.event_type is EventType.FILE_CREATION
    assert event.additional["syslog_time"] == "2026-12-13T07:40:30.034079+00:00"
