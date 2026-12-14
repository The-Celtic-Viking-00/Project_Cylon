"""Tests for syslog from the network: Phase 7, Blocks 7.1a (`<PRI>`) and 7.1b (RFC 5424).

Rules: docs/log-sources.md, "NIX_SYSTEM", "Over the network"; docs/build-plan.md, Phase 7.
Expected values are written by hand from those rules.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.nix_system import (
    FACILITIES,
    SEVERITIES,
    parse_nix_system,
    read_header,
)
from hunter_killer.udm import LogType, UdmEvent

T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)


def _raw(text: str) -> RawLog:
    return RawLog(
        text=text,
        log_type=LogType.NIX_SYSTEM,
        source_file="listener-20261210T0400Z-1.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _one(text: str) -> UdmEvent:
    (event,) = parse_nix_system(_raw(text))  # a one-item tuple: fails unless exactly one event
    return event


# --- 7.1a: an optional <PRI> before the classic and ISO headers -----------------------------------


def test_the_name_tables_follow_the_rfc() -> None:
    # RFC 5424 section 6.2.1 lists 24 facilities (0 to 23) and 8 severities (0 to 7).
    assert len(FACILITIES) == 24 and len(SEVERITIES) == 8
    assert (FACILITIES[0], FACILITIES[4], FACILITIES[10], FACILITIES[16], FACILITIES[23]) == (
        "kern",
        "auth",
        "authpriv",
        "local0",
        "local7",
    )
    assert SEVERITIES == ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")


def test_a_classic_line_may_start_with_a_pri() -> None:
    header = read_header("<38>Dec  9 23:10:01 web1 sshd[2001]: hello", received_at=T, tz=UTC)
    assert header.pri == 38
    assert (header.host, header.program, header.pid, header.message) == (
        "web1",
        "sshd",
        "2001",
        "hello",
    )
    assert header.time == datetime(2026, 12, 9, 23, 10, 1, tzinfo=UTC)


def test_an_iso_line_may_start_with_a_pri() -> None:
    header = read_header("<86>2026-12-09T23:11:02Z web1 sudo: x", received_at=T, tz=UTC)
    assert header.pri == 86
    assert header.time == datetime(2026, 12, 9, 23, 11, 2, tzinfo=UTC)


def test_a_file_line_has_no_pri() -> None:
    assert read_header("Dec  9 23:10:01 web1 sshd: x", received_at=T, tz=UTC).pri is None


@pytest.mark.parametrize(
    ("pri", "facility", "severity"),
    [(0, "kern", "emerg"), (13, "user", "notice"), (38, "auth", "info"), (191, "local7", "debug")],
)
def test_facility_and_severity_go_to_additional_as_names(
    pri: int, facility: str, severity: str
) -> None:
    event = _one(f"<{pri}>Dec  9 23:12:00 web1 app: x")
    assert event.additional["syslog_facility"] == facility
    assert event.additional["syslog_severity"] == severity
    assert event.security_result == []  # a message's priority is not a security verdict


def test_the_rule_s_own_additional_values_are_kept() -> None:
    event = _one("<38>Dec  9 23:10:01 web1 sshd[1]: Failed password for root from 192.0.2.1 ssh2")
    assert event.additional["auth_method"] == "password"
    assert event.additional["syslog_facility"] == "auth"
    assert event.metadata.description is not None and event.metadata.description.startswith("<38>")


def test_a_pri_over_191_is_a_parse_error_naming_it() -> None:
    with pytest.raises(ParseError, match=r"^syslog priority <192> is over 191$"):
        read_header("<192>Dec  9 23:14:00 web1 app: x", received_at=T, tz=UTC)
    with pytest.raises(ParseError, match="over 191"):
        read_header("<999>Dec  9 23:14:00 web1 app: x", received_at=T, tz=UTC)


@pytest.mark.parametrize(
    "line",
    [
        "<1000>Dec  9 23:14:00 web1 app: x",  # more than 3 digits
        "<>Dec  9 23:14:00 web1 app: x",
        "<-1>Dec  9 23:14:00 web1 app: x",
        "<38> Dec  9 23:14:00 web1 app: x",  # a space after the PRI is not in either format
        "<38>",
        "<3" + chr(0x0668) + ">Dec  9 23:14:00 web1 app: x",  # an Arabic-Indic digit: not 0-9
        "38>Dec  9 23:14:00 web1 app: x",
    ],
)
def test_a_broken_pri_is_no_header(line: str) -> None:
    with pytest.raises(ParseError, match="no syslog header"):
        read_header(line, received_at=T, tz=UTC)


# --- 7.1b: RFC 5424 ------------------------------------------------------------------------------

LINE_5424 = (
    "<165>1 2026-12-09T23:21:00.5+01:00 app1 evntslog 8710 ID47 "
    '[exampleSDID@32473 iut="3"][origin ip="192.0.2.10"] An entry'
)


def test_an_rfc_5424_header_is_read_field_by_field() -> None:
    header = read_header(LINE_5424, received_at=T, tz=UTC)
    assert header.pri == 165
    assert header.time == datetime(2026, 12, 9, 22, 21, 0, 500000, tzinfo=UTC)
    assert (header.host, header.program, header.pid, header.msgid) == (
        "app1",
        "evntslog",
        "8710",
        "ID47",
    )
    assert header.structured_data == '[exampleSDID@32473 iut="3"][origin ip="192.0.2.10"]'
    assert header.message == "An entry"


def test_nil_fields_are_left_out() -> None:
    header = read_header("<13>1 2026-12-09T23:22:00Z - - - - - hi", received_at=T, tz=UTC)
    assert (header.host, header.program, header.pid, header.msgid, header.structured_data) == (
        None,
        None,
        None,
        None,
        None,
    )
    assert header.message == "hi"
    event = _one("<13>1 2026-12-09T23:22:00Z - - - - - hi")
    assert event.principal.hostname is None and event.principal.application is None
    assert event.metadata.product_name is None
    assert "syslog_msgid" not in event.additional
    assert "syslog_structured_data" not in event.additional


def test_no_msg_is_an_empty_message() -> None:
    assert read_header("<13>1 2026-12-09T23:22:00Z h a - - -", received_at=T, tz=UTC).message == ""
    assert (
        read_header("<13>1 2026-12-09T23:22:00Z h a - - [x]", received_at=T, tz=UTC).message == ""
    )


def test_a_bom_before_the_message_is_dropped() -> None:
    line = "<13>1 2026-12-09T23:22:00Z h a - - - " + chr(0xFEFF) + "hi" + chr(0xFEFF)
    assert read_header(line, received_at=T, tz=UTC).message == "hi" + chr(0xFEFF)


def test_app_name_is_the_program_the_rules_use() -> None:
    event = _one(
        "<38>1 2026-12-09T23:20:01Z web1 sshd 21 - - "
        "Failed password for root from 203.0.113.9 port 4 ssh2"
    )
    assert event.metadata.event_type.value == "USER_LOGIN"
    assert event.target.hostname == "web1" and event.target.process is not None
    assert event.target.process.pid == "21"


def test_procid_is_kept_as_text() -> None:
    assert _one("<30>1 2026-12-09T23:27:00Z h systemd w-3 - - x").principal.process is not None
    assert _one("<30>1 2026-12-09T23:27:00Z h systemd w-3 - - x").principal.process.pid == "w-3"


def test_msgid_and_structured_data_go_to_additional() -> None:
    event = _one(LINE_5424)
    assert event.additional["syslog_msgid"] == "ID47"
    assert event.additional["syslog_structured_data"].startswith("[exampleSDID@32473")


@pytest.mark.parametrize(
    "sd",
    [
        "[a]",
        '[a b="1"]',
        '[a b="1" c="2"][d e=""]',
        '[a b="x \\] y"]',  # an escaped ]
        '[a b="x \\" y"]',  # an escaped quote
        '[a b="x \\\\"]',  # an escaped backslash at the end of a value
        '[a b="] inside quotes"]',  # quote-aware: a ] inside a value doesn't end the element
    ],
)
def test_structured_data_is_read_to_its_real_end(sd: str) -> None:
    header = read_header(f"<13>1 2026-12-09T23:22:00Z h a - - {sd} msg", received_at=T, tz=UTC)
    assert header.structured_data == sd
    assert header.message == "msg"


@pytest.mark.parametrize(
    "rest",
    [
        "[a",  # no ]
        '[a b="1]',  # the value never closes
        '[a b="1\\"]',  # the closing quote is escaped
        "[]",  # an element needs a name
        "[ a]",
        "[a]x",  # something glued to the end
        "-x",
        "x",
        " x",  # a second space where the structured data should start
    ],
)
def test_broken_structured_data_is_a_parse_error(rest: str) -> None:
    with pytest.raises(ParseError, match=r"^broken structured data in the RFC 5424 header$"):
        read_header(f"<13>1 2026-12-09T23:22:00Z h a - - {rest}", received_at=T, tz=UTC)


def test_a_space_after_the_structured_data_starts_the_message() -> None:
    assert (
        read_header("<13>1 2026-12-09T23:22:00Z h a - - [a] [b]", received_at=T, tz=UTC).message
        == "[b]"
    )


def test_a_nil_time_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match=r"^no time in the RFC 5424 header$"):
        read_header("<13>1 - h a - - - x", received_at=T, tz=UTC)


@pytest.mark.parametrize(
    "line",
    [
        "<13>2 2026-12-09T23:22:00Z h a - - - x",  # only version 1 exists
        "<13>1 2026-12-09T23:22:00Z " + "h" * 256 + " a - - - x",  # HOSTNAME is at most 255
        "<13>1 2026-12-09T23:22:00Z h " + "a" * 49 + " - - - x",  # APP-NAME at most 48
        "<13>1 2026-12-09T23:22:00Z h a " + "p" * 129 + " - - x",  # PROCID at most 128
        "<13>1 2026-12-09T23:22:00Z h a - " + "m" * 33 + " - x",  # MSGID at most 32
        "<13>1 2026-12-09T23:22:00Z h a - -",  # no structured data at all
        "<13>1 2026-12-09 h a - - - x",  # a date is not a time
        "<13>1  2026-12-09T23:22:00Z h a - - - x",  # two spaces
    ],
)
def test_a_malformed_rfc_5424_header_is_no_header(line: str) -> None:
    with pytest.raises(ParseError, match="no syslog header"):
        read_header(line, received_at=T, tz=UTC)


def test_the_longest_fields_are_accepted() -> None:
    line = (
        "<13>1 2026-12-09T23:22:00Z "
        + " ".join(["h" * 255, "a" * 48, "p" * 128, "m" * 32])
        + " - x"
    )
    header = read_header(line, received_at=T, tz=UTC)
    assert header.host == "h" * 255 and header.msgid == "m" * 32


def test_a_5424_time_out_of_range_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="not a real date"):
        read_header("<13>1 2026-13-09T23:22:00Z h a - - - x", received_at=T, tz=UTC)


# --- 7.10: a tag rsyslog cut at 32 characters -----------------------------------------------
# rsyslog's forward templates write %syslogtag:1:32%, the first 32 characters of "program[pid]:", so
# a long tag loses its colon. This line is the one the AWS lab sent (amazon-ssm-agent, 2026-12-13).
SSM = (
    "<30>2026-12-13T02:27:23.973893+00:00 ip-10-0-2-30 amazon-ssm-agent.amazon-ssm-agen"
    " 2026-12-13 02:27:23.9734 INFO [CredentialRefresher] Next credential rotation will be in 9.0"
    " minutes"
)
LONG = "p" * 26  # with "[1234]" a tag of exactly 32 characters


def test_a_tag_cut_at_32_characters_is_read() -> None:
    header = read_header(SSM, received_at=T, tz=UTC)
    assert header.program == "amazon-ssm-agent.amazon-ssm-agen"
    assert len(header.program) == 32
    assert header.pid is None
    assert header.host == "ip-10-0-2-30"
    assert header.pri == 30
    assert header.tag_cut is True
    assert header.message.startswith("2026-12-13 02:27:23.9734 INFO [CredentialRefresher]")


def test_a_cut_tag_is_marked_in_additional() -> None:
    event = _one(SSM)
    assert event.principal is not None
    assert event.principal.application == "amazon-ssm-agent.amazon-ssm-agen"
    assert event.metadata.product_name == "amazon-ssm-agent.amazon-ssm-agen"
    assert event.additional is not None
    assert event.additional["syslog_tag_cut"] == "true"
    assert event.additional["syslog_facility"] == "daemon"  # 30 = 3 * 8 + 6


def test_a_whole_tag_has_no_cut_mark() -> None:
    event = _one("<30>2026-12-13T02:27:23+00:00 lnx01 amazon-ssm-agent[812]: hello")
    assert event.additional is not None
    assert "syslog_tag_cut" not in event.additional
    header = read_header("Dec  9 23:10:01 web1 sshd[2001]: hi", received_at=T, tz=UTC)
    assert header.tag_cut is False


def test_a_cut_tag_keeps_a_whole_pid() -> None:
    # "program[pid]:" of 33 characters: only the colon was cut.
    header = read_header(f"Dec  9 23:10:01 web1 {LONG}[1234] hello", received_at=T, tz=UTC)
    assert (header.program, header.pid, header.message) == (LONG, "1234", "hello")
    assert header.tag_cut is True


def test_a_pid_cut_in_the_middle_is_dropped() -> None:
    program = "q" * 20
    tag = f"{program}[12345678901"  # 32 characters: the pid's end and the colon were cut
    assert len(tag) == 32
    header = read_header(f"Dec  9 23:10:01 web1 {tag} hello", received_at=T, tz=UTC)
    assert (header.program, header.pid, header.tag_cut) == (program, None, True)


def test_a_cut_tag_may_have_an_empty_message() -> None:
    header = read_header(f"Dec  9 23:10:01 web1 {'r' * 32} ", received_at=T, tz=UTC)
    assert (header.program, header.message, header.tag_cut) == ("r" * 32, "", True)


@pytest.mark.parametrize(
    "tag",
    [
        "s" * 31,  # shorter than the cut: a real tag would still have its colon
        "s" * 33,  # longer than the cut
        "s" * 10 + "]" + "s" * 21,  # 32 characters, but a "]" can't be in a program name
        "s" * 10 + "[12]" + "s" * 18,  # 32 characters, but text after a whole [pid]
        "s" * 10 + "[1x" + "s" * 19,  # 32 characters, but a pid that isn't digits
    ],
)
def test_other_tags_without_a_colon_are_still_no_header(tag: str) -> None:
    assert len(tag) in (31, 32, 33)
    with pytest.raises(ParseError, match="no syslog header"):
        read_header(f"Dec  9 23:10:01 web1 {tag} hello", received_at=T, tz=UTC)


def test_a_32_character_tag_needs_the_space_after_it() -> None:
    with pytest.raises(ParseError, match="no syslog header"):
        read_header(f"Dec  9 23:10:01 web1 {'t' * 32}", received_at=T, tz=UTC)


def test_mark_lines_are_still_no_header() -> None:
    with pytest.raises(ParseError, match="no syslog header"):
        read_header("<46>2026-12-13T02:27:23+00:00 lnx01 -- MARK --", received_at=T, tz=UTC)
