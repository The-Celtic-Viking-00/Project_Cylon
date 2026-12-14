"""Tests for the Windows event wiring: Phase 7, Blocks 7.5d and 7.8b.

Rules: docs/build-plan.md, Phase 7 addition, Block 7.5d (WINEVTLOG joins the readable log types
with its own splitter branch, the JSON-lines splitter, and the parser gets `HK_SYSLOG_TZ` for
NXLog's zone-less times); Block 7.8b (the splitter branch calls `split_winevtlog`, which reads
Windows event XML as well as JSON lines); docs/log-sources.md, "WINEVTLOG" and "Event XML".
"""

import json
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer import runner
from hunter_killer.config import Settings
from hunter_killer.runner import (
    INGESTIBLE,
    InboxState,
    _split,
    find_archived,
    ingest_file,
    ingest_once,
    reprocess_file,
)
from hunter_killer.search import search
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import LogType

SAMPLES = Path(__file__).parent / "samples" / "WINEVTLOG"
START = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
WIN = LogType.WINEVTLOG
WINDOW = (datetime(2026, 12, 9, tzinfo=UTC), datetime(2026, 12, 11, tzinfo=UTC))


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        inbox_settle_seconds=5,
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path)
    create_schema(c)
    yield c
    c.close()


def _drop(settings: Settings, name: str) -> Path:
    path = settings.inbox_dir / WIN.value / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((SAMPLES / name).read_bytes())
    stamp = (START - timedelta(minutes=5)).timestamp()
    os.utime(path, (stamp, stamp))
    return path


def _one(con: duckdb.DuckDBPyConnection, sql: str) -> Any:
    row = con.execute(sql).fetchone()
    assert row is not None
    return row[0] if len(row) == 1 else row


def test_windows_events_are_readable() -> None:
    assert WIN in INGESTIBLE


def test_a_windows_file_is_read_stored_and_archived(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = _drop(settings, "logons.log")
    result = ingest_file(path, WIN, settings=settings, con=con, started_at=START)
    assert (result.status, result.stored, result.duplicates, result.failed) == ("ok", 8, 0, 0)
    assert not path.exists()
    assert result.moved_to is not None
    assert result.moved_to.parent == settings.archive_dir / "WINEVTLOG"
    assert _one(con, "SELECT count(*) FROM events WHERE log_type = 'WINEVTLOG'") == 8


def test_bad_lines_are_parse_errors_and_the_good_lines_are_kept(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = _drop(settings, "bad_lines.log")
    result = ingest_file(path, WIN, settings=settings, con=con, started_at=START)
    assert (result.status, result.stored, result.failed) == ("ok", 2, 8)
    rows = con.execute("SELECT record_index, reason FROM parse_errors ORDER BY 1").fetchall()
    assert [r[0] for r in rows] == [2, 4, 5, 6, 7, 8, 9, 10]
    assert rows[-1][1] == "NewProcessId is not a process ID (0x and hex digits)"


def test_zone_less_times_are_read_in_the_lab_time_zone(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    ny = settings.model_copy(update={"syslog_tz": "America/New_York"})
    ingest_file(_drop(ny, "zone_times.log"), WIN, settings=ny, con=con, started_at=START)
    events = search(con, 'metadata.log_type = "WINEVTLOG"', *WINDOW).events
    found = {e.metadata.product_log_id: e.metadata.event_timestamp for e in events}
    # 04:10 in New York (UTC-5 in December) is 09:10 UTC; the ISO times keep their own offsets.
    assert found["3401"] == datetime(2026, 12, 10, 9, 10, tzinfo=UTC)
    assert found["3402"] == datetime(2026, 12, 10, 4, 11, tzinfo=UTC)
    assert found["3403"] == datetime(2026, 12, 10, 4, 12, 0, 123456, tzinfo=UTC)


def test_a_windows_file_never_reaches_another_splitter() -> None:
    data = (SAMPLES / "processes.log").read_bytes()
    split = _split(WIN, data, "f.log", START, Settings())
    assert len(split.records) == 2
    assert split.records[0].text.startswith('{"Channel":"Security"')  # canonical JSON


def test_the_inbox_pass_reads_the_windows_folder(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    _drop(settings, "accounts.log")
    _drop(settings, "services.log")
    result = ingest_once(settings, con, state=InboxState(), started_at=START)
    assert sorted((p.name, f.stored) for p, f in result.files) == [
        ("accounts.log", 4),
        ("services.log", 1),
    ]


def test_the_check_queries(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    for name in ("logons.log", "processes.log", "accounts.log"):
        ingest_file(_drop(settings, name), WIN, settings=settings, con=con, started_at=START)
    rdp = search(
        con,
        'metadata.log_type = "WINEVTLOG" AND extensions.auth.mechanism = "REMOTE_INTERACTIVE"',
        *WINDOW,
    )
    # The RDP logon and its logoff.
    assert sorted(e.metadata.product_event_type or "" for e in rdp.events) == ["4624", "4634"]
    brute = search(
        con, 'principal.ip = "203.0.113.50" AND metadata.event_type = "USER_LOGIN"', *WINDOW
    )
    actions = [e.security_result[0].action[0].value for e in reversed(brute.events)]
    assert actions == ["BLOCK", "BLOCK", "BLOCK", "ALLOW"]  # oldest first: success last
    encoded = search(con, r"target.process.command_line = /\s-enc(odedcommand)?\s/ nocase", *WINDOW)
    assert [e.target.process.pid for e in encoded.events if e.target.process] == ["8000"]
    admins = search(con, 'additional.fields["group_name"] = "Administrators"', *WINDOW)
    assert [e.metadata.event_type.value for e in admins.events] == ["GROUP_MODIFICATION"]


def test_a_windows_file_can_be_reprocessed(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    moved = ingest_file(
        _drop(settings, "processes.log"), WIN, settings=settings, con=con, started_at=START
    ).moved_to
    assert moved is not None
    again = reprocess_file(
        find_archived(moved.name, settings), settings=settings, con=con, started_at=START
    )
    assert (again.deleted_events, again.saved.stored) == (2, 2)


# --- Block 7.8b: Windows event XML through the same folder --------------------------------------


def test_an_event_xml_file_is_read_stored_and_archived(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = _drop(settings, "xml_wevtutil.xml")
    result = ingest_file(path, WIN, settings=settings, con=con, started_at=START)
    assert (result.status, result.stored, result.duplicates, result.failed) == ("ok", 6, 0, 0)
    assert not path.exists()
    assert result.moved_to is not None
    assert result.moved_to.parent == settings.archive_dir / "WINEVTLOG"


def test_an_event_xml_record_is_stored_as_its_json_form() -> None:
    # The XML is flattened to the NXLog field names, so one parser reads both forms.
    data = (SAMPLES / "xml_utf16.xml").read_bytes()
    split = _split(WIN, data, "f.xml", START, Settings())
    assert len(split.records) == 1
    fields = json.loads(split.records[0].text)
    assert (fields["EventID"], fields["Channel"]) == ("4648", "Security")


def test_bad_event_xml_lines_are_parse_errors_and_the_good_lines_are_kept(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = _drop(settings, "xml_lines.xml")
    result = ingest_file(path, WIN, settings=settings, con=con, started_at=START)
    assert (result.status, result.stored, result.failed) == ("ok", 3, 3)
    rows = con.execute("SELECT record_index, reason FROM parse_errors ORDER BY 1").fetchall()
    assert [r[0] for r in rows] == [4, 5, 6]
    assert rows[1][1] == "XML with a DTD or entities is refused (they can expand without end)"


def test_a_broken_event_xml_file_keeps_the_events_before_the_break(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = _drop(settings, "xml_broken.xml")
    result = ingest_file(path, WIN, settings=settings, con=con, started_at=START)
    assert (result.status, result.stored, result.failed) == ("ok", 1, 1)
    rows = con.execute("SELECT record_index, reason FROM parse_errors").fetchall()
    assert rows == [
        (0, "the file is not well-formed XML: not well-formed (invalid token): line 41, column 7")
    ]


def test_the_event_xml_brute_force_hunt(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    ingest_file(
        _drop(settings, "xml_wevtutil.xml"), WIN, settings=settings, con=con, started_at=START
    )
    # wevtutil wrote the address as ::ffff:198.51.100.44; it is stored as plain IPv4.
    brute = search(
        con, 'principal.ip = "198.51.100.44" AND metadata.event_type = "USER_LOGIN"', *WINDOW
    )
    actions = [e.security_result[0].action[0].value for e in reversed(brute.events)]
    assert actions == ["BLOCK", "ALLOW"]  # oldest first: the failure, then the success


# --- P7X-fix: one file can't stop the pass --------------------------------------------------------


def _drop_bytes(settings: Settings, name: str, data: bytes) -> Path:
    path = settings.inbox_dir / WIN.value / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    stamp = (START - timedelta(minutes=5)).timestamp()
    os.utime(path, (stamp, stamp))
    return path


def _nested(depth: int) -> bytes:
    inner = "<a>" * depth + "</a>" * depth
    event = f"<Event><System><EventID>1</EventID></System><EventData>{inner}</EventData></Event>"
    return f"<Events>{event}</Events>".encode()  # a document: read with iterparse, then tostring


def test_an_event_nested_1000_deep_is_an_error_and_the_pass_goes_on(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    # P7X-3: this 7 KB file crashed every pass (RecursionError), and no file after it was read.
    _drop_bytes(settings, "a_deep.xml", _nested(1000))
    _drop(settings, "logons.log")
    result = ingest_once(settings, con, state=InboxState(), started_at=START)
    by_name = {path.name: file for path, file in result.files}
    assert (by_name["a_deep.xml"].status, by_name["a_deep.xml"].failed) == ("ok", 1)
    assert by_name["logons.log"].stored == 8
    reason = _one(con, "SELECT reason FROM parse_errors WHERE source_file LIKE '%a_deep.xml%'")
    assert reason == "a value is nested more than 8 levels deep"


def test_a_splitter_bug_rejects_that_file_and_the_pass_goes_on(
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    real = runner._split

    def broken(log_type: LogType, content: bytes, *args: Any) -> Any:  # noqa: ANN401
        if b"BOOM" in content:
            raise RecursionError("maximum recursion depth exceeded")
        return real(log_type, content, *args)

    monkeypatch.setattr(runner, "_split", broken)
    bad = _drop_bytes(settings, "a_bad.xml", b"<Event>BOOM</Event>\n")
    _drop(settings, "logons.log")
    result = ingest_once(settings, con, state=InboxState(), started_at=START)
    by_name = {path.name: file for path, file in result.files}
    assert (by_name["a_bad.xml"].status, by_name["a_bad.xml"].splitter_bug) == ("rejected", True)
    assert by_name["logons.log"].stored == 8
    assert not bad.exists()
    [moved] = (settings.rejected_dir / "WINEVTLOG").iterdir()
    assert moved.read_bytes() == b"<Event>BOOM</Event>\n"
    assert by_name["a_bad.xml"].moved_to == moved
    row = con.execute("SELECT status, reason FROM ingest_runs WHERE status = 'rejected'").fetchall()
    assert row == [("rejected", "splitter bug: RecursionError (see the log)")]
    assert "splitter bug" in caplog.text
    assert "Traceback" in caplog.text or any(r.exc_info for r in caplog.records)
