"""Tests for the `search` command: Phase 4, Block 4.9 (`cli.py`).

Rules: docs/architecture.md, "The `search` command":

- `--start` and `--end` are required ISO 8601 times with a time zone (Don, 2026-12-11).
- Text output: one line per event, newest first, `UDM.path=value` for the summary fields the event
  has, then a total. A capped search says so in the last line.
- `--json`: one document `{"capped": ..., "events": [...], "unreadable": [...]}` (Don, 2026-12-11;
  `unreadable` since P4-fix), ASCII only.
- Unprintable characters in stored values are written as visible escapes, never sent to the
  terminal as they are (log text is hostile).
- Exit codes: 0 worked (zero results and capped included); 2 the search could not run, with one
  plain line on stderr.

Expected lines are written out by hand, never produced by the code under test.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from hunter_killer import cli
from hunter_killer.storage.connection import connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import LogType, UdmEvent, make_event_id

# Typed backslash-u escapes are turned into real characters by the editing tools, so the
# hostile characters are built with chr() (see docs/current-focus.md, lessons).
ESC = chr(0x1B)  # starts a terminal control sequence: ESC [31m turns the text red
RLO = chr(0x202E)  # "right-to-left override": shows the text after it backwards
NEL = chr(0x85)  # a C1 control character ("next line") that pydantic's JSON leaves as it is


def _event(n: int, minute: int, event_type: str, **nouns: Any) -> UdmEvent:
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, f"cli search {n}", 1),
                "event_type": event_type,
                "event_timestamp": datetime(2026, 12, 10, 8, minute, tzinfo=UTC),
                "log_type": "NIX_SYSTEM",
            },
            **nouns,
        }
    )


LOGIN_BLOCK = _event(
    1,
    0,
    "USER_LOGIN",
    principal={"hostname": "web1", "ip": ["203.0.113.5"]},
    target={"user": {"userid": "alice"}},
    security_result=[{"action": ["BLOCK"]}],
)
LOGIN_ALLOW = _event(
    2,
    5,
    "USER_LOGIN",
    principal={"hostname": "web1", "ip": ["203.0.113.5"]},
    target={"user": {"userid": "alice"}, "application": "sshd"},
    security_result=[{"action": ["ALLOW"]}],
)
HOSTILE = _event(
    3,
    10,
    "GENERIC_EVENT",
    principal={
        "hostname": "evil host",
        "ip": ["10.0.0.1", "10.0.0.2"],
        "user": {"userid": "a" + ESC + "[31mb" + RLO + "c" + NEL},
    },
    target={"hostname": "db1", "ip": ["10.0.0.9"], "user": {"userid": 'x"y\\z'}},
    security_result=[{"action": ["BLOCK"]}, {"action": ["ALLOW", "BLOCK"]}],
)
BARE = _event(4, 15, "GENERIC_EVENT")  # no summary fields at all
EVENTS = [LOGIN_BLOCK, LOGIN_ALLOW, HOSTILE, BARE]

EVERYTHING = 'metadata.log_type = "NIX_SYSTEM"'
RANGE = ["--start", "2026-12-10T08:00:00Z", "--end", "2026-12-10T09:00:00Z"]

# The expected screen, written by hand. Newest first.
LINE_BARE = "2026-12-10T08:15:00Z GENERIC_EVENT"
LINE_HOSTILE = (
    "2026-12-10T08:10:00Z GENERIC_EVENT"
    ' principal.hostname="evil host"'
    " principal.ip=10.0.0.1,10.0.0.2"
    " principal.user.userid=a\\x1b[31mb\\u202ec\\x85"
    " target.hostname=db1"
    " target.ip=10.0.0.9"
    ' target.user.userid="x\\"y\\\\z"'
    " security_result.action=BLOCK,ALLOW"
)
LINE_ALLOW = (
    "2026-12-10T08:05:00Z USER_LOGIN principal.hostname=web1 principal.ip=203.0.113.5"
    " target.user.userid=alice target.application=sshd security_result.action=ALLOW"
)
LINE_BLOCK = (
    "2026-12-10T08:00:00Z USER_LOGIN principal.hostname=web1 principal.ip=203.0.113.5"
    " target.user.userid=alice security_result.action=BLOCK"
)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # chdir: Settings also reads a ".env" file from the current folder; the temp folder has none.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HK_DB_PATH", str(tmp_path / "hk.duckdb"))
    monkeypatch.setenv("HK_INBOX_DIR", str(tmp_path / "inbox"))
    monkeypatch.setenv("HK_ARCHIVE_DIR", str(tmp_path / "archive"))
    monkeypatch.setenv("HK_REJECTED_DIR", str(tmp_path / "rejected"))
    con = connect(tmp_path / "hk.duckdb")
    create_schema(con)
    write(
        con,
        [
            StoredEvent(event=e, source_file="auth.log", record_index=i + 1)
            for i, e in enumerate(EVENTS)
        ],
    )
    con.close()  # the command opens the database itself
    return tmp_path


def _run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = cli.main(["search", *args])
    out, err = capsys.readouterr()
    return code, out, err


# --- text output --------------------------------------------------------------------------------


def test_one_line_per_event_newest_first_then_a_total(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _run(capsys, EVERYTHING, *RANGE)
    assert (code, err) == (0, "")
    assert out.splitlines() == [LINE_BARE, LINE_HOSTILE, LINE_ALLOW, LINE_BLOCK, "4 events"]


def test_hostile_characters_never_reach_the_terminal(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, out, _ = _run(capsys, 'principal.hostname = "evil host"', *RANGE)
    assert out.splitlines() == [LINE_HOSTILE, "1 event"]
    # Every character printed is printable: no ESC, no right-to-left override, no C1 control.
    assert all(ch.isprintable() for ch in out.replace("\n", ""))


def test_one_result_says_event_not_events(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, 'target.application = "sshd"', *RANGE)
    assert code == 0
    assert out.splitlines() == [LINE_ALLOW, "1 event"]


def test_no_results_is_not_an_error(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = _run(capsys, 'principal.hostname = "nobody"', *RANGE)
    assert (code, out, err) == (0, "0 events\n", "")


def test_start_is_in_and_end_is_out(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # 08:05 to 08:15: the 08:05 event is in, the 08:15 event is out.
    _, out, _ = _run(
        capsys, EVERYTHING, "--start", "2026-12-10T08:05:00Z", "--end", "2026-12-10T08:15:00Z"
    )
    assert out.splitlines() == [LINE_HOSTILE, LINE_ALLOW, "2 events"]


def test_times_in_other_zones_mean_the_same_moment(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 02:05 in Chicago (UTC-06:00) is 08:05 UTC; the lines still show UTC.
    _, out, _ = _run(
        capsys,
        EVERYTHING,
        "--start",
        "2026-12-10T02:05:00-06:00",
        "--end",
        "2026-12-10T02:10:00-06:00",
    )
    assert out.splitlines() == [LINE_ALLOW, "1 event"]


def test_a_capped_search_keeps_the_newest_and_says_so(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HK_MAX_SEARCH_RESULTS", "2")
    code, out, _ = _run(capsys, EVERYTHING, *RANGE)
    assert code == 0
    assert out.splitlines() == [
        LINE_BARE,
        LINE_HOSTILE,
        "2 events shown; more matched. Narrow the time range or the query.",
    ]


def test_exactly_the_cap_is_not_capped(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HK_MAX_SEARCH_RESULTS", "4")
    _, out, _ = _run(capsys, EVERYTHING, *RANGE)
    assert out.splitlines()[-1] == "4 events"


# --- --json -------------------------------------------------------------------------------------


def test_json_is_one_document_with_capped_and_events(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _run(capsys, EVERYTHING, *RANGE, "--json")
    assert (code, err) == (0, "")
    document = json.loads(out)
    assert list(document) == ["capped", "events", "unreadable"]  # unreadable: P4-fix
    assert document["capped"] is False
    # Read back, the events equal the stored ones, newest first.
    assert [UdmEvent.model_validate(e) for e in document["events"]] == [
        BARE,
        HOSTILE,
        LOGIN_ALLOW,
        LOGIN_BLOCK,
    ]


def test_json_is_plain_ascii(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, out, _ = _run(capsys, 'principal.hostname = "evil host"', *RANGE, "--json")
    assert out.isascii()  # ESC, the override and the C1 control are all written as \u escapes
    assert "\\u001b[31mb\\u202ec\\u0085" in out


def test_json_capped(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HK_MAX_SEARCH_RESULTS", "1")
    _, out, _ = _run(capsys, EVERYTHING, *RANGE, "--json")
    document = json.loads(out)
    assert document["capped"] is True
    assert [UdmEvent.model_validate(e) for e in document["events"]] == [BARE]


def test_json_with_no_results(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, out, _ = _run(capsys, 'principal.hostname = "nobody"', *RANGE, "--json")
    assert json.loads(out) == {"capped": False, "events": [], "unreadable": []}


# --- what must be refused -----------------------------------------------------------------------

BAD = [
    pytest.param(["a = 1", *RANGE], "line 1, column 1: unknown field a", id="unknown field"),
    pytest.param(
        ['principal.ip = "x"', *RANGE], "line 1, column 1: 'x' is not an IP address", id="bad value"
    ),
    pytest.param(
        [EVERYTHING, "--start", "yesterday", "--end", "2026-12-10T09:00:00Z"],
        "the start time 'yesterday' is not an ISO 8601 time, such as 2026-12-10T08:00:00Z",
        id="not ISO",
    ),
    pytest.param(
        [EVERYTHING, "--start", "2026-12-10T08:00:00Z", "--end", "2026-12-10T09:00:00"],
        "the end time needs a time zone, such as UTC",
        id="no time zone",
    ),
    pytest.param(
        [EVERYTHING, "--start", "2026-12-10", "--end", "2026-12-11T00:00:00Z"],
        "the start time needs a time zone, such as UTC",
        id="date only",
    ),
    pytest.param(
        [EVERYTHING, "--start", "2026-12-10T09:00:00Z", "--end", "2026-12-10T08:00:00Z"],
        "the end time (2026-12-10T08:00:00+00:00) must be after the start time "
        "(2026-12-10T09:00:00+00:00)",
        id="end before start",
    ),
    pytest.param(
        [EVERYTHING, "--start", "2026-12-10T09:00:00Z", "--end", "2026-12-10T09:00:00Z"],
        "the end time (2026-12-10T09:00:00+00:00) must be after the start time "
        "(2026-12-10T09:00:00+00:00)",
        id="end equals start",
    ),
    pytest.param(
        [EVERYTHING, "--start", "0001-01-01T00:00:00+05:00", "--end", "2026-12-10T09:00:00Z"],
        "the start time '0001-01-01T00:00:00+05:00' is outside the years 1 to 9999 in UTC",
        id="before year 1 in UTC",
    ),
    pytest.param(
        [EVERYTHING, "--start", "2026-12-10T09:00:00Z", "--end", "9999-12-31T23:00:00-05:00"],
        "the end time '9999-12-31T23:00:00-05:00' is outside the years 1 to 9999 in UTC",
        id="after year 9999 in UTC",
    ),
]


@pytest.mark.parametrize(("args", "message"), BAD)
def test_a_search_that_cannot_run_exits_2_with_one_line(
    home: Path, capsys: pytest.CaptureFixture[str], args: list[str], message: str
) -> None:
    code, out, err = _run(capsys, *args)
    assert (code, out) == (2, "")
    assert err == f"hunter-killer: {message}\n"


def test_an_error_message_is_kept_to_one_printable_line(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # RE2's reason echoes the pattern as it is, so a raw ESC would reach stderr unescaped.
    bad = "principal.hostname = /a" + ESC + "(/"
    code, out, err = _run(capsys, bad, *RANGE)
    assert (code, out) == (2, "")
    assert err.endswith("\n") and err.count("\n") == 1
    assert all(ch.isprintable() for ch in err.rstrip("\n"))
    assert "/a\\x1b(/ is not a pattern RE2 can run" in err


def test_a_bad_cap_setting_exits_2(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HK_MAX_SEARCH_RESULTS", "0")
    code, out, err = _run(capsys, EVERYTHING, *RANGE)
    assert (code, out) == (2, "")
    assert err.startswith("hunter-killer: bad setting: ") and "HK_MAX_SEARCH_RESULTS" in err


@pytest.mark.parametrize("missing", ["--start", "--end"])
def test_start_and_end_are_required(
    home: Path, capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    args = list(RANGE)
    at = args.index(missing)
    del args[at : at + 2]
    with pytest.raises(SystemExit) as stop:  # argparse refuses bad usage with exit code 2
        cli.main(["search", EVERYTHING, *args])
    assert stop.value.code == 2
    assert f"the following arguments are required: {missing}" in capsys.readouterr().err


def test_an_injection_attempt_is_only_a_value(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _run(capsys, 'principal.hostname = "x\'; DROP TABLE events; --"', *RANGE)
    assert (code, out) == (0, "0 events\n")
    _, out, _ = _run(capsys, EVERYTHING, *RANGE)
    assert out.splitlines()[-1] == "4 events"  # the table is still whole


# --- one value on a line, by hand -----------------------------------------------------------------
# The cases the stored events above don't reach, checked on the helper itself.

SHOWN = [
    pytest.param("web1", "web1", id="plain"),
    pytest.param("", '""', id="empty is quoted"),
    pytest.param("a,b", '"a,b"', id="a comma is quoted"),
    pytest.param("a b", '"a b"', id="a space is quoted"),
    pytest.param("C:\\temp", "C:\\\\temp", id="a backslash is doubled"),
    pytest.param("\\x1b", "\\\\x1b", id="a typed escape can't pass for a real one"),
    pytest.param("caf" + chr(0xE9), "caf" + chr(0xE9), id="printable non-ASCII stays"),
    pytest.param("a" + chr(0xA0) + "b", "a\\xa0b", id="no-break space is escaped"),
    pytest.param("a" + chr(0x2028) + "b", "a\\u2028b", id="line separator is escaped"),
    pytest.param("a" + chr(0xE0001) + "b", "a\\U000e0001b", id="a tag character is escaped"),
    pytest.param("a\tb", "a\\x09b", id="a tab is escaped"),
]


@pytest.mark.parametrize(("value", "shown"), SHOWN)
def test_one_value_as_shown(value: str, shown: str) -> None:
    assert cli._show(value) == shown
