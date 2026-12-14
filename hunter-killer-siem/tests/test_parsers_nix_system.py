"""Tests for `parsers.nix_system`, first part: Phase 3, Block 8a (the syslog header).

What 8a maps (docs/log-sources.md, "NIX_SYSTEM"): the header (time, host, `program[pid]:`) of the
two file formats, classic (`Dec  5 08:49:01`, no year, no timezone) and ISO
(`2026-12-05T08:49:01.123456+00:00`). Every line with a readable header becomes a
`GENERIC_EVENT` labelled `generic`; sshd comes in 8b, pam/sudo/repeats in 8c. A line with no
`program:` part is a `ParseError`.

The classic year rule (docs/architecture.md, "Other rules"): the year of the received time, or the
year before if that would put the event more than a day in the future. The timezone comes in as
a keyword, `tz` (Don, 2026-12-10), default UTC.
"""

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import PARSERS, ParseError
from hunter_killer.parsers.nix_system import Header, parse_nix_system, read_header
from hunter_killer.udm import EventType, LogType, UdmEvent, make_event_id

T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
LINE = "Dec  5 08:49:01 web1 CRON[2201]: (root) CMD (run-parts /etc/cron.hourly)"


def _raw(text: str = LINE, received_at: datetime = T) -> RawLog:
    return RawLog(
        text=text,
        log_type=LogType.NIX_SYSTEM,
        source_file="0123456789abcdef_syslog.gz",
        record_index=3,
        occurrence=1,
        received_at=received_at,
    )


def _one(text: str = LINE, **kwargs: object) -> UdmEvent:
    events = parse_nix_system(_raw(text), **kwargs)  # type: ignore[arg-type]
    assert len(events) == 1
    return events[0]


# --- registration and the fixed fields ----------------------------------------------------------


def test_registered_for_nix_system() -> None:
    assert PARSERS[LogType.NIX_SYSTEM] is parse_nix_system


def test_wrong_log_type_is_a_bug_not_a_parse_error() -> None:
    raw = RawLog(
        text=LINE,
        log_type=LogType.AWS_CLOUDTRAIL,
        source_file="x.json",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    with pytest.raises(ValueError, match="parse_nix_system got a AWS_CLOUDTRAIL record"):
        parse_nix_system(raw)


def test_classic_line_becomes_an_event() -> None:
    event = _one()
    # A cron command: generic until Block 10.9 gave cron its own rule.
    assert event.metadata.event_type is EventType.PROCESS_LAUNCH
    assert event.metadata.event_timestamp == datetime(2026, 12, 5, 8, 49, 1, tzinfo=UTC)
    assert event.metadata.vendor_name == "Linux"
    assert event.metadata.product_name == "CRON"
    assert event.metadata.product_event_type == "cron_command"
    assert event.metadata.description == LINE  # the whole line, header included
    assert event.metadata.id == make_event_id(LogType.NIX_SYSTEM, LINE, 1)
    assert event.metadata.ingested_timestamp == T


def test_header_goes_to_principal_for_an_event_that_is_not_a_login() -> None:
    event = _one()
    assert event.principal.hostname == "web1"
    assert event.principal.application == "CRON"
    assert event.principal.process is not None
    assert event.principal.process.pid == "2201"  # text, as UDM stores it
    assert event.target.hostname is None  # nothing in target


def test_no_pid_leaves_process_empty() -> None:
    event = _one("Dec  5 08:49:01 web1 kernel: Linux version 6.1.0")
    assert event.metadata.product_name == "kernel"
    assert event.principal.application == "kernel"
    assert event.principal.process is None


# --- read_header: the parts ---------------------------------------------------------------------


def test_read_header_parts() -> None:
    header = read_header(LINE, received_at=T, tz=UTC)
    assert header == Header(
        time=datetime(2026, 12, 5, 8, 49, 1, tzinfo=UTC),
        host="web1",
        program="CRON",
        pid="2201",
        message="(root) CMD (run-parts /etc/cron.hourly)",
    )


@pytest.mark.parametrize(
    ("line", "program", "pid"),
    [
        (
            "Dec  5 08:49:01 web1 systemd-logind[512]: New session 7 of user don.",
            "systemd-logind",
            "512",
        ),
        (
            "Dec  5 08:49:01 web1 /usr/sbin/cron[88]: (CRON) INFO (pidfile fd = 3)",
            "/usr/sbin/cron",
            "88",
        ),
        ("Dec  5 08:49:01 web1 kernel: [  12.5] eth0: link up", "kernel", None),
        ("Dec  5 08:49:01 web1 sshd[1234]: Failed password for root", "sshd", "1234"),
    ],
)
def test_program_names(line: str, program: str, pid: str | None) -> None:
    header = read_header(line, received_at=T, tz=UTC)
    assert (header.program, header.pid) == (program, pid)


def test_message_keeps_its_own_colons_and_brackets() -> None:
    header = read_header(
        "Dec  5 08:49:01 web1 kernel: [  12.5] eth0: link up", received_at=T, tz=UTC
    )
    assert header.message == "[  12.5] eth0: link up"


def test_empty_message_is_allowed() -> None:
    assert read_header("Dec  5 08:49:01 web1 kernel:", received_at=T, tz=UTC).message == ""


def test_two_digit_day() -> None:
    header = read_header("Nov 15 23:59:59 web1 CRON[1]: x", received_at=T, tz=UTC)
    assert header.time == datetime(2026, 11, 15, 23, 59, 59, tzinfo=UTC)


# --- the classic year rule and the timezone -----------------------------------------------------


def test_year_is_the_received_year() -> None:
    assert read_header(LINE, received_at=T, tz=UTC).time.year == 2026


def test_exactly_one_day_ahead_stays_in_the_received_year() -> None:
    # T is Dec 10 04:00 UTC; Dec 11 04:00 is exactly one day ahead: not MORE than a day.
    header = read_header("Dec 11 04:00:00 web1 CRON[1]: x", received_at=T, tz=UTC)
    assert header.time == T + timedelta(days=1)


def test_more_than_one_day_ahead_goes_to_the_year_before() -> None:
    header = read_header("Dec 11 04:00:01 web1 CRON[1]: x", received_at=T, tz=UTC)
    assert header.time == datetime(2025, 12, 11, 4, 0, 1, tzinfo=UTC)


def test_new_years_eve_line_read_in_january() -> None:
    january = datetime(2027, 1, 1, 0, 5, tzinfo=UTC)
    header = read_header("Dec 31 23:59:00 web1 CRON[1]: x", received_at=january, tz=UTC)
    assert header.time == datetime(2026, 12, 31, 23, 59, tzinfo=UTC)


def test_timezone_applies_to_classic_lines() -> None:
    chicago = ZoneInfo("America/Chicago")  # UTC-6 in December
    header = read_header(LINE, received_at=T, tz=chicago)
    assert header.time == datetime(2026, 12, 5, 14, 49, 1, tzinfo=UTC)


def test_year_comes_from_the_received_time_in_the_log_timezone() -> None:
    # Received 2026-12-31 20:00 UTC, which is already 2027-01-01 05:00 in Tokyo. A Tokyo machine
    # wrote "Jan  1 04:00" an hour ago, so the year is 2027: the received year seen in Tokyo.
    # (Taking the year in UTC would give 2026, a whole year wrong.)
    tokyo = ZoneInfo("Asia/Tokyo")
    received = datetime(2026, 12, 31, 20, 0, tzinfo=UTC)
    header = read_header("Jan  1 04:00:00 web1 CRON[1]: x", received_at=received, tz=tokyo)
    assert header.time == datetime(2026, 12, 31, 19, 0, tzinfo=UTC)


def test_parse_passes_tz_through() -> None:
    event = _one(tz=ZoneInfo("Europe/London"))  # UTC+0 in December, so the same instant
    assert event.metadata.event_timestamp == datetime(2026, 12, 5, 8, 49, 1, tzinfo=UTC)
    event = _one(tz=ZoneInfo("Asia/Tokyo"))  # UTC+9
    assert event.metadata.event_timestamp == datetime(2026, 12, 4, 23, 49, 1, tzinfo=UTC)


def test_feb_29_in_a_year_without_one_is_a_parse_error() -> None:
    received = datetime(2027, 3, 1, tzinfo=UTC)  # 2027 has no Feb 29
    with pytest.raises(ParseError, match="Feb 29 08:49:01 is not a real date in 2027"):
        read_header("Feb 29 08:49:01 web1 CRON[1]: x", received_at=received, tz=UTC)


def test_feb_29_in_a_leap_year_is_fine() -> None:
    received = datetime(2028, 3, 1, tzinfo=UTC)
    header = read_header("Feb 29 08:49:01 web1 CRON[1]: x", received_at=received, tz=UTC)
    assert header.time == datetime(2028, 2, 29, 8, 49, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    "stamp", ["Dec 32 08:49:01", "Dec  5 24:00:00", "Dec  5 08:60:01", "Dec  5 23:59:60"]
)
def test_impossible_classic_times_are_parse_errors(stamp: str) -> None:
    with pytest.raises(ParseError, match="is not a real date"):
        read_header(f"{stamp} web1 CRON[1]: x", received_at=T, tz=UTC)


# --- the ISO header -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("stamp", "expected"),
    [
        ("2026-12-05T08:49:01.123456+00:00", datetime(2026, 12, 5, 8, 49, 1, 123456, tzinfo=UTC)),
        ("2026-12-05T08:49:01+00:00", datetime(2026, 12, 5, 8, 49, 1, tzinfo=UTC)),
        ("2026-12-05T08:49:01.123+00:00", datetime(2026, 12, 5, 8, 49, 1, 123000, tzinfo=UTC)),
        ("2026-12-05T08:49:01.5Z", datetime(2026, 12, 5, 8, 49, 1, 500000, tzinfo=UTC)),
        ("2026-12-05T02:49:01-06:00", datetime(2026, 12, 5, 8, 49, 1, tzinfo=UTC)),
    ],
)
def test_iso_header(stamp: str, expected: datetime) -> None:
    header = read_header(f"{stamp} web1 sshd[9]: hello", received_at=T, tz=UTC)
    assert header.time == expected
    assert (header.host, header.program, header.pid, header.message) == (
        "web1",
        "sshd",
        "9",
        "hello",
    )


def test_iso_header_ignores_the_tz_setting_and_the_year_rule() -> None:
    # The line carries its own offset and year, so neither HK_SYSLOG_TZ nor the year rule apply,
    # even for a time far in the future.
    line = "2030-06-01T00:00:00+00:00 web1 CRON[1]: x"
    header = read_header(line, received_at=T, tz=ZoneInfo("Asia/Tokyo"))
    assert header.time == datetime(2030, 6, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    "stamp",
    [
        "2026-12-05T08:49:01",  # no offset
        "2026-12-05T08:49:01.1234567+00:00",  # 7 fraction digits
        "2026-12-05T08:49:01.+00:00",  # a dot with no digits
        "2026-12-05 08:49:01+00:00",  # a space instead of T (that splits the header wrongly)
        "26-12-05T08:49:01+00:00",  # two-digit year
    ],
)
def test_iso_shapes_that_are_not_accepted(stamp: str) -> None:
    with pytest.raises(ParseError, match="no syslog header"):
        read_header(f"{stamp} web1 CRON[1]: x", received_at=T, tz=UTC)


@pytest.mark.parametrize("stamp", ["2026-13-05T08:49:01Z", "2026-12-05T08:49:01+25:00"])
def test_iso_shape_right_but_value_impossible(stamp: str) -> None:
    with pytest.raises(ParseError, match="is not a real date"):
        read_header(f"{stamp} web1 CRON[1]: x", received_at=T, tz=UTC)


# --- lines that are not syslog ------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "Dec  5 08:49:01 web1 -- MARK --",  # no program: part
        "Dec  5 08:49:01 web1 sshd[12a]: x",  # pid that is not a number
        "Dec  5 08:49:01 web1 sshd[]: x",  # empty pid
        "Dec  5 08:49:01 web1 sshd[1] x",  # no colon
        "Dec  5 08:49:01 web1",  # stops after the host
        "Dec 5 08:49:01 web1 CRON[1]: x",  # one space before a one-digit day
        "dec  5 08:49:01 web1 CRON[1]: x",  # month names are capitalised in syslog files
        "garbage that is not a log line",
        " Dec  5 08:49:01 web1 CRON[1]: x",  # a space before the header
        "Dec  5 08:49:01 web1 CRON[1]: x\n",  # a line end must never slip past the end anchor
    ],
)
def test_lines_without_a_header_are_parse_errors(line: str) -> None:
    with pytest.raises(ParseError, match="no syslog header"):
        read_header(line, received_at=T, tz=UTC)


def test_non_ascii_digits_are_not_digits() -> None:
    # In Python, \d matches digits from every script unless the pattern says ASCII. Arabic-Indic
    # digits must not pass as a time.
    arabic_five = chr(0x0665)
    line = f"Dec  {arabic_five} 08:49:01 web1 CRON[1]: x"
    with pytest.raises(ParseError, match="no syslog header"):
        read_header(line, received_at=T, tz=UTC)


def test_parse_error_reason_does_not_quote_the_line() -> None:
    typed_by_mistake = "hunter2-oops"  # what a user might type into the wrong prompt
    with pytest.raises(ParseError) as caught:
        parse_nix_system(_raw(f"garbage {typed_by_mistake}"))
    assert typed_by_mistake not in caught.value.reason


def test_header_regexes_stay_fast_on_hostile_input() -> None:
    # A long run of characters that almost matches: anchored, non-nested patterns finish at once.
    # (A nested pattern such as (a+)+ would take years on this.)
    import time

    hostile = "Dec  5 08:49:01 " + "a" * 200_000 + " b" * 50_000
    started = time.perf_counter()
    with pytest.raises(ParseError):
        read_header(hostile, received_at=T, tz=UTC)
    assert time.perf_counter() - started < 1.0
