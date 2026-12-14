"""Tests for Block P3-fix: the fixes from the Phase 3 security review (Don, 2026-12-11).

Report: https://claude.ai/artifact/2JiQCrRWTnDjG3WH56DGws. Rules: docs/architecture.md ("Walking the
inbox", "CloudTrail in detail", "Archive") and docs/log-sources.md (sshd, `message repeated`).
Every finding of the review has a test here that failed before the fix.
"""

import json
import logging
import os
import signal
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import FrameType
from typing import Any

import duckdb
import pytest
from pydantic import ValidationError

from hunter_killer import cli, runner
from hunter_killer.config import Settings
from hunter_killer.ingest import RawLog, archive_name, read_file, split_cloudtrail, split_lines
from hunter_killer.ingest.archive import reject_file
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.cloudtrail import parse_cloudtrail
from hunter_killer.parsers.common import split_zone
from hunter_killer.parsers.nix_system import parse_nix_system
from hunter_killer.runner import (
    InboxState,
    PassResult,
    ReprocessRefused,
    find_archived,
    ingest_file,
    ingest_once,
    reprocess_file,
)
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import LogType, UdmEvent

START = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
CAP = 262_144
HEAD = "Dec  9 23:00:05 web1 "
FAILED = "sshd[1]: Failed password for root from 203.0.113.50 port 50001 ssh2"
LINE = b"Dec  9 08:00:00 web1 CRON[1]: (root) CMD (true)\n"
LINK_LOCAL = "fe80::5054:ff:fe12:3456"
BAD_NAME = os.fsdecode(b"auth\xff.log")  # a Linux name holding a byte that is not UTF-8
GOOD = {
    "eventVersion": "1.09",
    "eventTime": "2026-12-10T03:51:00Z",
    "eventSource": "iam.amazonaws.com",
    "eventName": "ListUsers",
    "awsRegion": "us-east-1",
}


# --- helpers ------------------------------------------------------------------------------------


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        inbox_settle_seconds=5,
        syslog_tz="UTC",
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path)
    create_schema(c)
    yield c
    c.close()


@pytest.fixture
def no_hang() -> Iterator[None]:
    """Fail the test after 10 seconds instead of hanging forever (a FIFO read would wait)."""

    def stop(signum: int, frame: FrameType | None) -> None:
        raise TimeoutError("the read waited forever")

    old = signal.signal(signal.SIGALRM, stop)
    signal.alarm(10)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, old)


def _put(settings: Settings, relative: str, data: bytes = LINE, age: float = 60) -> Path:
    path = settings.inbox_dir / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    stamp = (START - timedelta(seconds=age)).timestamp()
    os.utime(path, (stamp, stamp))
    return path


def _pass(settings: Settings, con: duckdb.DuckDBPyConnection, state: InboxState) -> PassResult:
    return ingest_once(settings, con, state=state, started_at=START)


def _statuses(result: PassResult, settings: Settings) -> dict[str, str]:
    return {
        path.relative_to(settings.inbox_dir).as_posix(): file.status for path, file in result.files
    }


def _env(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the real command line at this test's folders (settle time 0: read at once)."""
    for name, value in [
        ("HK_DB_PATH", settings.db_path),
        ("HK_INBOX_DIR", settings.inbox_dir),
        ("HK_ARCHIVE_DIR", settings.archive_dir),
        ("HK_REJECTED_DIR", settings.rejected_dir),
        ("HK_INBOX_SETTLE_SECONDS", 0),
    ]:
        monkeypatch.setenv(name, str(value))
    monkeypatch.chdir(settings.db_path.parent)  # no stray .env file is read


def _rows(con: duckdb.DuckDBPyConnection, sql: str) -> list[tuple[Any, ...]]:
    return con.execute(sql).fetchall()


def _syslog(text: str) -> list[UdmEvent]:
    """Split one line and parse it, as the runner does."""
    split = split_lines(
        (text + "\n").encode(),
        log_type=LogType.NIX_SYSTEM,
        source_file="a.log",
        received_at=START,
        max_record_bytes=CAP,
    )
    [raw] = split.records
    return parse_nix_system(raw, tz=UTC)


def _trail(file_text: str) -> Any:
    return split_cloudtrail(
        file_text.encode(), source_file="ct.json", received_at=START, max_record_bytes=CAP
    )


# --- finding 1 (High): a huge `message repeated` count ------------------------------------------


def test_repeat_count_over_ten_digits_is_a_generic_event() -> None:
    line = HEAD + "sshd[1]: message repeated " + "9" * 5000 + " times: [ x]"
    [event] = _syslog(line)  # before the fix: ValueError, and the whole file was held back
    assert event.metadata.product_event_type == "generic"
    assert event.metadata.description == line  # the full text stays searchable
    assert "repeat_count" not in event.additional


def test_repeat_count_of_4301_digits_too() -> None:
    [event] = _syslog(HEAD + "sshd[1]: message repeated " + "9" * 4301 + " times: [ x]")
    assert event.metadata.product_event_type == "generic"


def test_repeat_count_of_ten_digits_is_unwrapped() -> None:
    [event] = _syslog(HEAD + "sshd[1]: message repeated 9999999999 times: [ " + FAILED[9:] + "]")
    assert event.metadata.product_event_type == "sshd_failed_password"
    assert event.additional["repeat_count"] == "9999999999"


def test_repeat_count_of_eleven_digits_is_not_unwrapped() -> None:
    [event] = _syslog(HEAD + "sshd[1]: message repeated 99999999999 times: [ " + FAILED[9:] + "]")
    assert event.metadata.product_event_type == "generic"


def test_hostile_repeat_line_no_longer_holds_back_the_file(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    hostile = HEAD + "x: message repeated " + "9" * 5000 + " times: [ x]"
    data = "\n".join([HEAD + FAILED, hostile, HEAD + FAILED.replace("50001", "50002")]) + "\n"
    path = _put(settings, "NIX_SYSTEM/auth.log", data.encode())
    result = _pass(settings, con, InboxState())
    assert _statuses(result, settings) == {"NIX_SYSTEM/auth.log": "ok"}
    assert not path.exists()
    assert _rows(con, "SELECT count(*) FROM events") == [(3,)]


# --- choice C: a parser bug costs one record, not the file --------------------------------------


def _break_record(monkeypatch: pytest.MonkeyPatch, bad_index: int) -> None:
    """Make the syslog parser raise KeyError on one record only."""
    real = runner.parse_nix_system

    def flaky(raw: RawLog, *, tz: Any) -> list[UdmEvent]:
        if raw.record_index == bad_index:
            raise KeyError("oops")
        return real(raw, tz=tz)

    monkeypatch.setattr(runner, "parse_nix_system", flaky)


def test_parser_bug_on_one_record_keeps_the_rest(
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _break_record(monkeypatch, 2)
    lines = [b"Dec  9 08:00:0%d web1 CRON[1]: (root) CMD (true)\n" % n for n in range(3)]
    path = _put(settings, "NIX_SYSTEM/auth.log", b"".join(lines))
    with caplog.at_level(logging.ERROR, logger="hunter_killer.runner"):
        result = ingest_file(path, LogType.NIX_SYSTEM, settings=settings, con=con, started_at=START)
    assert (result.status, result.stored, result.failed, result.parser_bugs) == ("ok", 2, 1, 1)
    assert not path.exists()  # archived
    assert _rows(con, "SELECT record_index, reason FROM parse_errors") == [
        (2, "parser bug: KeyError (see the log)")
    ]
    [record] = caplog.records
    assert record.levelno == logging.ERROR
    assert record.getMessage() == "NIX_SYSTEM parser failed on auth.log, record 2: KeyError"
    assert record.exc_info is not None  # the full traceback goes to the log


def test_parser_bug_excerpt_keeps_the_record_text(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    _break_record(monkeypatch, 1)
    path = _put(settings, "NIX_SYSTEM/auth.log")
    ingest_file(path, LogType.NIX_SYSTEM, settings=settings, con=con, started_at=START)
    assert _rows(con, "SELECT raw_excerpt FROM parse_errors") == [(LINE.decode().rstrip("\n"),)]


def test_cloudtrail_parser_bug_costs_one_record(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = runner.PARSERS[LogType.AWS_CLOUDTRAIL]

    def flaky(raw: RawLog) -> list[UdmEvent]:
        if raw.record_index == 1:
            raise TypeError("oops")
        return real(raw)

    monkeypatch.setitem(runner.PARSERS, LogType.AWS_CLOUDTRAIL, flaky)
    records = [dict(GOOD, eventID="a"), dict(GOOD, eventID="b")]
    path = _put(settings, "AWS_CLOUDTRAIL/x.json", json.dumps({"Records": records}).encode())
    result = ingest_file(path, LogType.AWS_CLOUDTRAIL, settings=settings, con=con, started_at=START)
    assert (result.stored, result.parser_bugs) == (1, 1)
    assert _rows(con, "SELECT reason FROM parse_errors") == [
        ("parser bug: TypeError (see the log)",)
    ]


def test_cli_exit_1_and_the_line_names_the_parser_bug(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _break_record(monkeypatch, 1)
    _env(settings, monkeypatch)
    _put(settings, "NIX_SYSTEM/a.log", LINE + LINE.replace(b"08:00:00", b"08:00:01"))
    assert cli.main(["ingest"]) == 1
    assert capsys.readouterr().out.splitlines() == [
        "NIX_SYSTEM/a.log: ok, 1 stored, 0 duplicates, 1 failed, 1 parser bug (see the log)",
        "1 file read, 0 rejected, 0 left for later",
    ]


def test_reprocess_still_refuses_on_a_parser_bug(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _put(settings, "NIX_SYSTEM/auth.log")
    result = ingest_file(path, LogType.NIX_SYSTEM, settings=settings, con=con, started_at=START)
    assert result.moved_to is not None
    _break_record(monkeypatch, 1)
    with pytest.raises(runner.ParserBug, match="record 1: KeyError"):
        reprocess_file(result.moved_to, settings=settings, con=con, started_at=START)
    assert _rows(con, "SELECT count(*) FROM events") == [(1,)]  # the old rows stay


# --- finding 2: file names that are not UTF-8 ---------------------------------------------------


def test_archive_name_writes_a_bad_byte_as_text() -> None:
    name = archive_name(b"x", BAD_NAME)
    assert name.endswith("_auth\\xff.log.gz")
    name.encode("utf-8")  # valid text: no lone surrogate left


def test_archive_name_of_a_long_bad_name_still_fits() -> None:
    name = archive_name(b"x", os.fsdecode(b"\xff" * 300))
    assert len(name.encode("utf-8")) <= 255
    name.encode("utf-8")


def test_reject_name_writes_a_bad_byte_as_text(tmp_path: Path) -> None:
    source = tmp_path / BAD_NAME
    source.write_bytes(b"x")
    moved = reject_file(source, rejected_dir=tmp_path / "rejected", log_type=LogType.NIX_SYSTEM)
    assert moved.name.endswith("_auth\\xff.log")


def test_bad_name_is_read_and_later_files_too(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    _put(settings, "AWS_CLOUDTRAIL/" + BAD_NAME, json.dumps({"Records": [GOOD]}).encode())
    _put(settings, "NIX_SYSTEM/z_good.log")
    result = _pass(settings, con, InboxState())  # before the fix: ValidationError, pass stopped
    assert [file.status for _, file in result.files] == ["ok", "ok"]
    assert _rows(con, "SELECT original_name FROM ingest_runs ORDER BY run_id") == [
        ("auth\\xff.log",),
        ("z_good.log",),
    ]
    assert _rows(con, "SELECT count(*) FROM events") == [(2,)]


def test_cli_prints_a_bad_name_as_text(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _env(settings, monkeypatch)
    _put(settings, "NIX_SYSTEM/" + BAD_NAME)
    assert cli.main(["ingest"]) == 0
    assert capsys.readouterr().out.splitlines()[0] == (
        "NIX_SYSTEM/auth\\xff.log: ok, 1 stored, 0 duplicates, 0 failed"
    )


# --- finding 3 and Note 7: numbers JSON can't keep ----------------------------------------------

TOO_LONG = "9" * 5000
NUMBER_REASON = "record holds a number too large to read"


def test_huge_integer_is_an_error_for_its_own_record_only() -> None:
    text = (
        '{"Records": ['
        + json.dumps(dict(GOOD, eventID="a"))
        + ", "
        + json.dumps(dict(GOOD, eventID="b"))[:-1]
        + ', "n": '
        + TOO_LONG
        + "}]}"
    )
    split = _trail(text)
    assert [raw.record_index for raw in split.records] == [1]
    [error] = split.errors
    assert (error.record_index, error.reason) == (2, NUMBER_REASON)
    assert TOO_LONG[:100] in error.excerpt  # the excerpt shows the number as it was written


@pytest.mark.parametrize("number", ["1e400", "-1e400", "1E999"])
def test_number_past_a_float_is_an_error_not_infinity(number: str) -> None:
    split = _trail('{"Records": [' + json.dumps(GOOD)[:-1] + ', "x": ' + number + "}]}")
    assert split.records == ()
    [error] = split.errors
    assert (error.record_index, error.reason) == (1, NUMBER_REASON)
    assert "Infinity" not in error.excerpt
    assert number in error.excerpt


def test_huge_number_as_a_whole_entry_is_not_an_object() -> None:
    split = _trail('{"Records": [' + TOO_LONG + ", 1e400, " + json.dumps(GOOD) + "]}")
    assert [raw.record_index for raw in split.records] == [3]
    assert [(e.record_index, e.reason) for e in split.errors] == [
        (1, "record is not a JSON object (got number)"),
        (2, "record is not a JSON object (got number)"),
    ]
    assert split.errors[0].excerpt.startswith("9999")
    assert split.errors[1].excerpt == "1e400"


def test_huge_number_outside_records_is_ignored() -> None:
    split = _trail('{"x": ' + TOO_LONG + ', "Records": [' + json.dumps(GOOD) + "]}")
    assert (len(split.records), split.errors) == (1, ())


def test_normal_numbers_are_unchanged() -> None:
    split = _trail('{"Records": [' + json.dumps(dict(GOOD, n=12, f=1.5, big=10**30)) + "]}")
    [raw] = split.records
    assert json.loads(raw.text)["big"] == 10**30
    assert '"f":1.5' in raw.text


def test_huge_number_file_keeps_its_other_records(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    text = '{"Records": [' + json.dumps(GOOD) + ', {"n": ' + TOO_LONG + "}]}"
    _put(settings, "AWS_CLOUDTRAIL/ct.json", text.encode())
    _pass(settings, con, InboxState())
    assert _rows(con, "SELECT count(*) FROM events") == [(1,)]
    assert _rows(con, "SELECT record_index, reason FROM parse_errors") == [(2, NUMBER_REASON)]


# --- finding 4 (choice B): link-local IPv6 with a zone ------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (LINK_LOCAL + "%eth0", (LINK_LOCAL, "eth0")),
        ("fe80::1%2", ("fe80::1", "2")),
        ("2001:db8::5", ("2001:db8::5", None)),
        ("203.0.113.5", ("203.0.113.5", None)),
        ("1.2.3.4%eth0", ("1.2.3.4%eth0", None)),  # not IPv6: left alone
        ("fe80::1%", ("fe80::1%", None)),  # no zone after the %
        ("host%eth0", ("host%eth0", None)),
        ("ec2.amazonaws.com", ("ec2.amazonaws.com", None)),
    ],
)
def test_split_zone(text: str, expected: tuple[str, str | None]) -> None:
    assert split_zone(text) == expected


def test_sshd_link_local_login_is_a_login() -> None:
    [event] = _syslog(HEAD + FAILED.replace("203.0.113.50", LINK_LOCAL + "%eth0"))
    assert event.metadata.product_event_type == "sshd_failed_password"
    assert [str(ip) for ip in event.principal.ip] == [LINK_LOCAL]
    assert event.additional["principal_ip_zone"] == "eth0"


def test_sshd_plain_address_gets_no_zone() -> None:
    [event] = _syslog(HEAD + FAILED)
    assert "principal_ip_zone" not in event.additional


def test_cloudtrail_link_local_source() -> None:
    split = _trail(json.dumps({"Records": [dict(GOOD, sourceIPAddress=LINK_LOCAL + "%en0")]}))
    [event] = parse_cloudtrail(split.records[0])
    assert [str(ip) for ip in event.principal.ip] == [LINK_LOCAL]
    assert event.additional["principal_ip_zone"] == "en0"


def test_link_local_brute_force_is_stored_as_logins(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    lines = [
        HEAD + FAILED.replace("203.0.113.50", LINK_LOCAL + "%eth0").replace("50001", p)
        for p in ("1", "2", "3")
    ]
    _put(settings, "NIX_SYSTEM/auth.log", ("\n".join(lines) + "\n").encode())
    _pass(settings, con, InboxState())
    assert _rows(con, "SELECT count(*) FROM events") == [(3,)]
    assert _rows(con, "SELECT count(*) FROM parse_errors") == [(0,)]


# --- finding 5: named pipes ---------------------------------------------------------------------


@pytest.mark.usefixtures("no_hang")
def test_read_file_refuses_a_pipe_without_waiting(tmp_path: Path) -> None:
    pipe = tmp_path / "pipe.log"
    os.mkfifo(pipe)
    with pytest.raises(OSError, match="not a regular file"):
        read_file(pipe, 100)


@pytest.mark.usefixtures("no_hang")
def test_pipe_in_the_inbox_is_left_alone_with_one_warning(
    settings: Settings, con: duckdb.DuckDBPyConnection, caplog: pytest.LogCaptureFixture
) -> None:
    folder = settings.inbox_dir / "NIX_SYSTEM"
    folder.mkdir(parents=True)
    os.mkfifo(folder / "pipe.log")
    _put(settings, "NIX_SYSTEM/z_good.log")
    state = InboxState()
    with caplog.at_level(logging.WARNING, logger="hunter_killer.runner"):
        first = _pass(settings, con, state)
        _pass(settings, con, state)
    assert _statuses(first, settings) == {"NIX_SYSTEM/z_good.log": "ok"}
    assert [r.getMessage() for r in caplog.records] == [
        "NIX_SYSTEM/pipe.log is not a regular file; it is left alone"
    ]
    assert (folder / "pipe.log").exists()


# --- finding 6: a file that vanishes or can't be opened -----------------------------------------


def test_vanished_file_is_skipped_quietly(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    gone = settings.inbox_dir / "AWS_CLOUDTRAIL" / "gone.json"
    real = runner._files_below

    def listing(folder: Path, inbox: Path, state: InboxState) -> list[Path]:
        found = real(folder, inbox, state)
        return [gone, *found] if folder.name == "AWS_CLOUDTRAIL" else found

    monkeypatch.setattr(runner, "_files_below", listing)
    _put(settings, "NIX_SYSTEM/a.log")
    result = _pass(settings, con, InboxState())  # before the fix: FileNotFoundError
    assert _statuses(result, settings) == {"NIX_SYSTEM/a.log": "ok"}


def test_file_that_vanishes_while_read_is_skipped(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    def vanished(path: Path, max_bytes: int) -> Any:
        raise FileNotFoundError(2, "No such file or directory", str(path))

    monkeypatch.setattr(runner, "read_file", vanished)
    _put(settings, "NIX_SYSTEM/a.log")
    assert _pass(settings, con, InboxState()).files == ()


def _deny(monkeypatch: pytest.MonkeyPatch, name: str) -> list[Path]:
    """Make read_file raise PermissionError for one file name; return the paths it was asked."""
    calls: list[Path] = []
    real = runner.read_file

    def denied(path: Path, max_bytes: int) -> Any:
        calls.append(path)
        if path.name == name:
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, max_bytes)

    monkeypatch.setattr(runner, "read_file", denied)
    return calls


def test_unreadable_file_is_logged_left_and_the_pass_goes_on(
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _deny(monkeypatch, "a.log")
    bad = _put(settings, "NIX_SYSTEM/a.log")
    _put(settings, "NIX_SYSTEM/b.log")
    with caplog.at_level(logging.ERROR, logger="hunter_killer.runner"):
        result = _pass(settings, con, InboxState())
    assert _statuses(result, settings) == {
        "NIX_SYSTEM/a.log": "unreadable",
        "NIX_SYSTEM/b.log": "ok",
    }
    assert bad.exists()
    [record] = caplog.records
    assert record.getMessage() == "NIX_SYSTEM/a.log can't be read: PermissionError"
    assert record.exc_info is not None


def test_unreadable_file_is_skipped_until_it_changes(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _deny(monkeypatch, "a.log")
    _put(settings, "NIX_SYSTEM/a.log")
    state = InboxState()
    _pass(settings, con, state)
    assert _pass(settings, con, state).files == ()  # skipped quietly while unchanged
    assert len(calls) == 1
    _put(settings, "NIX_SYSTEM/a.log", LINE + LINE)  # changed: size and time
    assert _statuses(_pass(settings, con, state), settings) == {"NIX_SYSTEM/a.log": "unreadable"}
    assert len(calls) == 2


def test_same_size_but_new_time_is_a_change(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _deny(monkeypatch, "a.log")
    _put(settings, "NIX_SYSTEM/a.log", age=60)
    state = InboxState()
    _pass(settings, con, state)
    _put(settings, "NIX_SYSTEM/a.log", age=30)
    _pass(settings, con, state)
    assert len(calls) == 2


def test_unreadable_memory_is_per_file_and_lost_on_restart(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _deny(monkeypatch, "a.log")
    _put(settings, "NIX_SYSTEM/a.log")
    state = InboxState()
    _pass(settings, con, state)
    _put(settings, "NIX_SYSTEM/b.log")
    assert _statuses(_pass(settings, con, state), settings) == {"NIX_SYSTEM/b.log": "ok"}
    _pass(settings, con, InboxState())  # a restart: a.log tried again (b.log is archived)
    assert [path.name for path in calls] == ["a.log", "b.log", "a.log"]


def test_cli_reports_an_unreadable_file(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _deny(monkeypatch, "a.log")
    _env(settings, monkeypatch)
    _put(settings, "NIX_SYSTEM/a.log")
    assert cli.main(["ingest"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "NIX_SYSTEM/a.log: can't be read, left in the inbox (see the log)",
        "0 files read, 0 rejected, 1 left for later",
    ]


# --- Notes 8 and 9 ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "when",
    [
        datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=5))),
        datetime(9999, 12, 31, 23, 30, tzinfo=timezone(timedelta(hours=-5))),
    ],
)
def test_rawlog_calendar_edge_is_a_validation_error(when: datetime) -> None:
    with pytest.raises(ValidationError, match="years 1 to 9999"):
        RawLog(
            text="x",
            log_type=LogType.NIX_SYSTEM,
            source_file="a.log",
            record_index=1,
            occurrence=1,
            received_at=when,
        )


def test_find_archived_too_long_name_is_a_refusal(settings: Settings) -> None:
    for log_type in ("AWS_CLOUDTRAIL", "NIX_SYSTEM"):
        (settings.archive_dir / log_type).mkdir(parents=True)
    with pytest.raises(ReprocessRefused, match="no archived file named"):
        find_archived("9" * 300, settings)


# --- Note 11: branches no test reached ----------------------------------------------------------


def test_reprocess_refuses_a_folder_that_is_not_a_log_type(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = settings.archive_dir / "NOT_A_TYPE" / "0123456789abcdef_x.log.gz"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"x")
    with pytest.raises(ReprocessRefused, match="is not in an archive/LOG_TYPE/ folder"):
        reprocess_file(path, settings=settings, con=con, started_at=START)


def _one(record: dict[str, Any]) -> UdmEvent:
    [raw] = _trail(json.dumps({"Records": [record]})).records
    [event] = parse_cloudtrail(raw)
    return event


def test_iam_empty_user_name_sets_no_target_user() -> None:
    event = _one(dict(GOOD, requestParameters={"userName": ""}))
    assert event.target.user is None
    assert event.additional["requestParameters"] == '{"userName":""}'


def test_assumed_role_without_session_issuer() -> None:
    identity = {
        "type": "AssumedRole",
        "arn": "arn:aws:sts::1:assumed-role/r/s",
        "sessionContext": {},
    }
    event = _one(dict(GOOD, userIdentity=identity))
    assert event.metadata.product_event_type == "ListUsers"


def test_pam_session_without_uid_has_no_uid() -> None:
    [event] = _syslog(
        HEAD + "sshd[1]: pam_unix(sshd:session): session opened for user don by (uid=0)"
    )
    assert event.metadata.product_event_type == "pam_session_opened"
    assert "uid" not in event.additional


def test_parse_error_is_still_a_parse_error() -> None:
    # A control for choice C: a bad record stays a ParseError, never a "parser bug".
    split = _trail(json.dumps({"Records": [dict(GOOD, eventName=5)]}))
    with pytest.raises(ParseError, match="eventName is not text"):
        parse_cloudtrail(split.records[0])
