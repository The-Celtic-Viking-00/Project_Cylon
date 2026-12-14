"""Tests for the runner's `ingest_file`: Phase 3, Block 9a.

Each test drops a file into a temporary inbox, runs `ingest_file` against a temporary database,
and checks what was stored and where the file went (docs/architecture.md, "How data moves";
build-plan.md, Block 9). The files are the hand-written samples from `tests/samples/`.
"""

import gzip
import os
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer import runner
from hunter_killer.config import Settings
from hunter_killer.ingest import archive_name
from hunter_killer.parsers import PARSERS
from hunter_killer.runner import DIGEST_REASON, FileResult, ingest_file
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import LogType

SAMPLES = Path(__file__).parent / "samples"
START = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)  # the run's start: received time for every file
SYSLOG = LogType.NIX_SYSTEM
TRAIL = LogType.AWS_CLOUDTRAIL


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        inbox_settle_seconds=5,
        max_file_mb=1,
        syslog_tz="UTC",
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path)
    create_schema(c)
    yield c
    c.close()


def _drop(settings: Settings, log_type: LogType, name: str, data: bytes, age: float = 60) -> Path:
    """Put `data` in the inbox as `name`, last changed `age` seconds before START."""
    path = settings.inbox_dir / log_type.value / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    stamp = (START - timedelta(seconds=age)).timestamp()
    os.utime(path, (stamp, stamp))  # set the access and modified times
    return path


def _sample(log_type: LogType, name: str) -> bytes:
    return (SAMPLES / log_type.value / name).read_bytes()


def _ingest(settings: Settings, con: duckdb.DuckDBPyConnection, path: Path, lt: LogType) -> Any:
    return ingest_file(path, lt, settings=settings, con=con, started_at=START)


def _rows(con: duckdb.DuckDBPyConnection, sql: str) -> list[tuple[Any, ...]]:
    return con.execute(sql).fetchall()


def _runs(con: duckdb.DuckDBPyConnection) -> list[tuple[Any, ...]]:
    return _rows(
        con,
        "SELECT source_file, original_name, log_type, started_at, records_read, stored, "
        "duplicates, failed, skipped, status, reason FROM ingest_runs ORDER BY run_id",
    )


# --- a normal syslog file -----------------------------------------------------------------------


def test_syslog_file_is_stored_and_archived(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    data = _sample(SYSLOG, "bad_lines.log")
    path = _drop(settings, SYSLOG, "auth.log", data)
    result = _ingest(settings, con, path, SYSLOG)

    name = archive_name(data, "auth.log")
    archived = settings.archive_dir / "NIX_SYSTEM" / name
    assert result == FileResult(
        status="ok", moved_to=archived, run_id=result.run_id, stored=1, duplicates=0, failed=3
    )
    assert not path.exists()  # gone from the inbox
    assert gzip.decompress(archived.read_bytes()) == data
    # 6 lines: 1 event, 3 parse errors, 2 blank lines skipped.
    assert _runs(con) == [(name, "auth.log", "NIX_SYSTEM", START, 6, 1, 0, 3, 2, "ok", None)]
    assert _rows(con, "SELECT source_file, ingested_timestamp FROM events") == [(name, START)]


def test_parse_errors_keep_their_record_text(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = _drop(settings, SYSLOG, "auth.log", _sample(SYSLOG, "bad_lines.log"))
    _ingest(settings, con, path, SYSLOG)
    rows = _rows(
        con,
        "SELECT record_index, reason, raw_excerpt, received_at, log_type FROM parse_errors "
        "ORDER BY record_index",
    )
    header = "no syslog header (time, host, program:) at the start of the line"
    assert rows == [
        (3, header, "Dec  9 08:20:00 web1 -- MARK --", START, "NIX_SYSTEM"),
        (5, header, "this line is garbage", START, "NIX_SYSTEM"),
        (
            6,
            "header time Dec 32 08:00:00 is not a real date in 2026",
            "Dec 32 08:00:00 web1 CRON[2]: (root) CMD (true)",
            START,
            "NIX_SYSTEM",
        ),
    ]


def test_syslog_timezone_setting_reaches_the_parser(tmp_path: Path) -> None:
    chicago = Settings(
        db_path=tmp_path / "c.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        syslog_tz="America/Chicago",  # UTC-6 in December
    )
    c = connect(chicago.db_path)
    create_schema(c)
    path = _drop(chicago, SYSLOG, "x.log", b"Dec  9 08:00:00 web1 CRON[1]: x\n")
    _ingest(chicago, c, path, SYSLOG)
    assert _rows(c, "SELECT event_timestamp FROM events") == [
        (datetime(2026, 12, 9, 14, 0, tzinfo=UTC),)
    ]
    c.close()


def test_same_file_twice_stores_nothing_new(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    data = _sample(SYSLOG, "duplicate_lines.log")
    _ingest(settings, con, _drop(settings, SYSLOG, "a.log", data), SYSLOG)
    second = _ingest(settings, con, _drop(settings, SYSLOG, "a.log", data), SYSLOG)
    assert (second.status, second.stored, second.duplicates) == ("ok", 0, 2)
    assert _rows(con, "SELECT count(*) FROM events") == [(2,)]  # 2 identical lines, 2 IDs
    assert [run[5:8] for run in _runs(con)] == [(2, 0, 0), (0, 2, 0)]


# --- CloudTrail ---------------------------------------------------------------------------------


def test_gzipped_cloudtrail_file(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    gz = _sample(TRAIL, "mixed_file.json.gz")
    path = _drop(settings, TRAIL, "111122223333_CloudTrail_us-east-1_x.json.gz", gz)
    result = _ingest(settings, con, path, TRAIL)

    content = gzip.decompress(gz)
    name = archive_name(content, path.name)
    assert name.endswith("_111122223333_CloudTrail_us-east-1_x.json.gz")  # no second .gz
    assert (result.status, result.stored, result.failed) == ("ok", 2, 1)
    assert result.moved_to == settings.archive_dir / "AWS_CLOUDTRAIL" / name
    assert _rows(con, "SELECT record_index, reason FROM parse_errors") == [
        (2, "eventTime is missing")
    ]
    assert _rows(con, "SELECT source_file, record_index FROM events ORDER BY record_index") == [
        (name, 1),
        (name, 3),
    ]


def test_not_json_file_is_one_error_at_record_zero(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = _drop(settings, TRAIL, "broken.json", _sample(TRAIL, "not_json.json"))
    result = _ingest(settings, con, path, TRAIL)
    assert (result.status, result.stored, result.failed) == ("ok", 0, 1)
    rows = _rows(con, "SELECT record_index, raw_excerpt FROM parse_errors")
    assert rows == [
        (0, "This is not JSON: a CloudTrail file that was cut off or is the wrong kind of file.\n")
    ]
    assert _runs(con)[0][4] == 1  # records_read


def test_digest_is_skipped_and_archived_unread(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    gz = _sample(TRAIL, "CloudTrail-Digest/digest.json.gz")
    path = _drop(settings, TRAIL, "AWSLogs/111122223333/CloudTrail-Digest/us-east-1/d.json.gz", gz)
    result = _ingest(settings, con, path, TRAIL)
    name = archive_name(gzip.decompress(gz), "d.json.gz")
    assert result == FileResult(
        status="skipped",
        moved_to=settings.archive_dir / "AWS_CLOUDTRAIL" / name,
        run_id=result.run_id,
    )
    assert not path.exists()
    assert _runs(con) == [
        (name, "d.json.gz", "AWS_CLOUDTRAIL", START, 0, 0, 0, 0, 0, "skipped", DIGEST_REASON)
    ]
    assert _rows(con, "SELECT count(*) FROM parse_errors") == [(0,)]


def test_digest_word_above_the_inbox_does_not_count(tmp_path: Path) -> None:
    # The check looks only below <inbox>/<LOG_TYPE>/, so a folder name higher up can't hide logs.
    inbox = tmp_path / "CloudTrail-Digest" / "inbox"
    s = Settings(
        db_path=tmp_path / "d.duckdb",
        inbox_dir=inbox,
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
    )
    c = connect(s.db_path)
    create_schema(c)
    path = _drop(s, TRAIL, "x.json", _sample(TRAIL, "access_denied.json"))
    assert _ingest(s, c, path, TRAIL).status == "ok"
    c.close()


# --- files that can't be read -------------------------------------------------------------------


def test_oversized_file_is_rejected(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    data = b"x" * (1024 * 1024 + 1)  # one byte over HK_MAX_FILE_MB = 1
    path = _drop(settings, SYSLOG, "huge.log", data)
    result = _ingest(settings, con, path, SYSLOG)
    assert result.status == "rejected"
    assert result.moved_to is not None
    assert result.moved_to.parent == settings.rejected_dir / "NIX_SYSTEM"
    assert result.moved_to.read_bytes() == data  # kept exactly as it arrived
    assert not path.exists()
    [run] = _runs(con)
    assert run[0] == result.moved_to.name  # the rejected name, so the row points at the file
    assert run[1:3] == ("huge.log", "NIX_SYSTEM")
    assert run[4:10] == (0, 0, 0, 0, 0, "rejected")
    assert "HK_MAX_FILE_MB" in run[10]
    assert _rows(con, "SELECT count(*) FROM events") == [(0,)]


def test_broken_gzip_is_rejected(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    broken = gzip.compress(b"Dec  9 08:00:00 web1 CRON[1]: x\n" * 50)[:40]  # cut short
    path = _drop(settings, SYSLOG, "cut.log.gz", broken)
    result = _ingest(settings, con, path, SYSLOG)
    assert result.status == "rejected"
    assert _runs(con)[0][10].startswith("broken gzip")


# --- files left alone ---------------------------------------------------------------------------


def test_file_still_changing_is_left_alone(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = _drop(settings, SYSLOG, "new.log", b"Dec  9 08:00:00 web1 CRON[1]: x\n", age=4.9)
    assert _ingest(settings, con, path, SYSLOG) == FileResult(status="not_settled")
    assert path.exists()
    assert _runs(con) == []


def test_file_exactly_settled_is_read(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    path = _drop(settings, SYSLOG, "new.log", b"Dec  9 08:00:00 web1 CRON[1]: x\n", age=5)
    assert _ingest(settings, con, path, SYSLOG).status == "ok"


def test_parser_bug_makes_each_record_a_parse_error(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    # P3-fix (Don, 2026-12-11, choice C): a bug costs its record, not the whole file.
    def broken(*args: object, **kwargs: object) -> list[object]:
        raise KeyError("oops")

    monkeypatch.setattr(runner, "parse_nix_system", broken)
    data = _sample(SYSLOG, "other_programs.log")
    path = _drop(settings, SYSLOG, "auth.log", data)
    result = _ingest(settings, con, path, SYSLOG)
    lines = data.count(b"\n")
    assert (result.status, result.stored, result.failed, result.parser_bugs) == (
        "ok",
        0,
        lines,
        lines,
    )
    assert not path.exists()  # archived like any read file
    assert _rows(con, "SELECT DISTINCT reason FROM parse_errors") == [
        ("parser bug: KeyError (see the log)",)
    ]


def test_cloudtrail_parser_bug_too(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object) -> list[object]:
        raise TypeError("oops")

    # setitem changes one entry of the PARSERS dict for this test only.
    monkeypatch.setitem(PARSERS, TRAIL, broken)
    path = _drop(settings, TRAIL, "x.json", _sample(TRAIL, "access_denied.json"))
    result = _ingest(settings, con, path, TRAIL)
    assert (result.stored, result.parser_bugs) == (0, 1)
    assert _rows(con, "SELECT reason FROM parse_errors") == [
        ("parser bug: TypeError (see the log)",)
    ]


def test_failed_save_leaves_the_file_in_the_inbox(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_save(*args: object) -> None:
        raise StorageError("disk full")

    monkeypatch.setattr(runner, "save_file", failing_save)
    path = _drop(settings, SYSLOG, "auth.log", _sample(SYSLOG, "other_programs.log"))
    with pytest.raises(StorageError, match="disk full"):
        _ingest(settings, con, path, SYSLOG)
    assert path.exists()
    assert not (settings.archive_dir / "NIX_SYSTEM").exists()  # never archived before saving


# --- caller mistakes ----------------------------------------------------------------------------


def test_log_type_without_a_reader_is_refused(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Every label has a reader since Phase 11; take its parser away to see the rule still holds.
    monkeypatch.delitem(PARSERS, LogType.AWS_ROUTE_53, raising=False)
    path = _drop(settings, LogType.AWS_ROUTE_53, "queries.log", b"{}\n")
    with pytest.raises(ValueError, match="can't read AWS_ROUTE_53 files yet"):
        _ingest(settings, con, path, LogType.AWS_ROUTE_53)


def test_parser_alone_is_not_enough_without_a_splitter(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A parser alone is not enough: until the runner also knows how to split that log type, it
    # refuses. (Every label is readable since Phase 11, so the runner's list loses one here.)
    monkeypatch.setitem(PARSERS, LogType.AWS_ROUTE_53, lambda raw: [])
    monkeypatch.setattr(runner, "INGESTIBLE", runner.INGESTIBLE - {LogType.AWS_ROUTE_53})
    path = _drop(settings, LogType.AWS_ROUTE_53, "queries.log", b"{}\n")
    with pytest.raises(ValueError, match="can't read AWS_ROUTE_53 files yet"):
        _ingest(settings, con, path, LogType.AWS_ROUTE_53)


def test_file_outside_its_inbox_folder_is_refused(
    settings: Settings, con: duckdb.DuckDBPyConnection, tmp_path: Path
) -> None:
    stray = tmp_path / "stray.log"
    stray.write_bytes(b"x\n")
    with pytest.raises(ValueError):
        _ingest(settings, con, stray, SYSLOG)
    shutil.rmtree(settings.inbox_dir, ignore_errors=True)
