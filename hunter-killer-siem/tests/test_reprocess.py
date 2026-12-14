"""Tests for reprocessing an archived file: Phase 3, Block 10b.

Rules: docs/architecture.md, "Reprocessing after a parser fix" (Don, 2026-12-10).
Each test first ingests a sample for real, then reprocesses its archived copy.
"""

import gzip
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer import cli, runner
from hunter_killer.config import Settings
from hunter_killer.parsers import ParseError
from hunter_killer.runner import (
    ParserBug,
    ReprocessRefused,
    find_archived,
    ingest_file,
    reprocess_file,
)
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import LogType

SAMPLES = Path(__file__).parent / "samples"
START = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
LATER = START + timedelta(hours=1)
SYSLOG = LogType.NIX_SYSTEM
TRAIL = LogType.AWS_CLOUDTRAIL


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        inbox_settle_seconds=0,
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path)
    create_schema(c)
    yield c
    c.close()


def _archived(
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    log_type: LogType,
    name: str,
    data: bytes,
) -> Path:
    """Drop `data` in the inbox, ingest it, and return its archived path."""
    path = settings.inbox_dir / log_type.value / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    stamp = (START - timedelta(minutes=1)).timestamp()
    os.utime(path, (stamp, stamp))
    result = ingest_file(path, log_type, settings=settings, con=con, started_at=START)
    assert result.moved_to is not None
    return result.moved_to


def _bad_lines(settings: Settings, con: duckdb.DuckDBPyConnection) -> Path:
    data = (SAMPLES / "NIX_SYSTEM" / "bad_lines.log").read_bytes()
    return _archived(settings, con, SYSLOG, "auth.log", data)


def _count(con: duckdb.DuckDBPyConnection, table: str) -> Any:
    return con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]  # noqa: S608 (fixed names)


def _reprocess(settings: Settings, con: duckdb.DuckDBPyConnection, path: Path) -> Any:
    return reprocess_file(path, settings=settings, con=con, started_at=LATER)


# --- reprocess_file -----------------------------------------------------------------------------


def test_reprocess_replaces_the_rows_and_keeps_the_archive(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    archived = _bad_lines(settings, con)
    before = archived.read_bytes()
    result = _reprocess(settings, con, archived)
    assert (result.deleted_events, result.deleted_errors) == (1, 3)
    assert (result.saved.stored, result.saved.duplicates, result.saved.failed) == (1, 0, 3)
    assert archived.read_bytes() == before  # left exactly where and as it was
    assert (_count(con, "events"), _count(con, "parse_errors")) == (1, 3)
    runs = con.execute(
        "SELECT source_file, original_name, started_at, status FROM ingest_runs ORDER BY run_id"
    ).fetchall()
    assert runs == [
        (archived.name, "auth.log", START, "ok"),
        (archived.name, "auth.log", LATER, "ok"),  # a second row: history is kept
    ]
    received = con.execute("SELECT DISTINCT ingested_timestamp FROM events").fetchall()
    assert received == [(LATER,)]  # the re-read's time


def test_a_fixed_parser_turns_old_errors_into_events(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> list[object]:
        raise ParseError("broken parser")

    monkeypatch.setattr(runner, "parse_nix_system", broken)
    data = (SAMPLES / "NIX_SYSTEM" / "other_programs.log").read_bytes()
    archived = _archived(settings, con, SYSLOG, "x.log", data)
    assert (_count(con, "events"), _count(con, "parse_errors")) == (0, 4)

    monkeypatch.undo()  # the parser is fixed
    result = _reprocess(settings, con, archived)
    assert (result.deleted_events, result.deleted_errors, result.saved.stored) == (0, 4, 4)
    assert (_count(con, "events"), _count(con, "parse_errors")) == (4, 0)


def test_cloudtrail_reprocess(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    gz = (SAMPLES / "AWS_CLOUDTRAIL" / "mixed_file.json.gz").read_bytes()
    archived = _archived(settings, con, TRAIL, "t.json.gz", gz)
    result = _reprocess(settings, con, archived)
    assert (result.deleted_events, result.deleted_errors) == (2, 1)
    assert (result.saved.stored, result.saved.failed) == (2, 1)


def test_whole_file_error_gets_the_new_received_time(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    data = (SAMPLES / "AWS_CLOUDTRAIL" / "not_json.json").read_bytes()
    archived = _archived(settings, con, TRAIL, "broken.json", data)
    _reprocess(settings, con, archived)
    assert con.execute("SELECT record_index, received_at FROM parse_errors").fetchall() == [
        (0, LATER)
    ]


def test_parser_bug_keeps_the_old_rows(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    archived = _bad_lines(settings, con)

    def buggy(*args: object, **kwargs: object) -> list[object]:
        raise KeyError("oops")

    monkeypatch.setattr(runner, "parse_nix_system", buggy)
    with pytest.raises(ParserBug):
        _reprocess(settings, con, archived)
    assert (_count(con, "events"), _count(con, "parse_errors"), _count(con, "ingest_runs")) == (
        1,
        3,
        1,
    )


def test_reprocess_restarts_the_files_retention_clock(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    # Block 8.3: the re-read events count from LATER, so the file must live HK_RAW_RETENTION_DAYS
    # from LATER too, or retention could delete the raw file of events still stored.
    archived = _bad_lines(settings, con)
    old = (START - timedelta(days=80)).timestamp()
    os.utime(archived, (old, old))
    _reprocess(settings, con, archived)
    assert archived.stat().st_mtime == LATER.timestamp()


def test_reprocess_never_turns_the_clock_back(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    archived = _bad_lines(settings, con)
    newer = (LATER + timedelta(days=1)).timestamp()
    os.utime(archived, (newer, newer))
    _reprocess(settings, con, archived)
    assert archived.stat().st_mtime == newer


def test_a_failed_reprocess_leaves_the_clock_alone(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    archived = _bad_lines(settings, con)
    old = (START - timedelta(days=80)).timestamp()
    os.utime(archived, (old, old))

    def buggy(*args: object, **kwargs: object) -> list[object]:
        raise KeyError("oops")

    monkeypatch.setattr(runner, "parse_nix_system", buggy)
    with pytest.raises(ParserBug):
        _reprocess(settings, con, archived)
    assert archived.stat().st_mtime == old


# --- refusals -----------------------------------------------------------------------------------


def test_missing_file(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    gone = settings.archive_dir / "NIX_SYSTEM" / "0123456789abcdef_gone.log.gz"
    with pytest.raises(ReprocessRefused, match="does not exist"):
        _reprocess(settings, con, gone)


def test_file_outside_the_archive_is_refused(
    settings: Settings, con: duckdb.DuckDBPyConnection, tmp_path: Path
) -> None:
    stray = tmp_path / "0123456789abcdef_x.log.gz"
    stray.write_bytes(gzip.compress(b"x\n"))
    with pytest.raises(ReprocessRefused, match="is not in an archive/LOG_TYPE/ folder"):
        _reprocess(settings, con, stray)


def test_inbox_file_is_refused(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    path = settings.inbox_dir / "NIX_SYSTEM" / "0123456789abcdef_x.log"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"x\n")
    with pytest.raises(ReprocessRefused, match="is not in an archive/LOG_TYPE/ folder"):
        _reprocess(settings, con, path)


def test_file_in_a_subfolder_of_the_archive_is_refused(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    archived = _bad_lines(settings, con)
    deeper = archived.parent / "old" / archived.name
    deeper.parent.mkdir()
    deeper.write_bytes(archived.read_bytes())
    with pytest.raises(ReprocessRefused, match="is not in an archive/LOG_TYPE/ folder"):
        _reprocess(settings, con, deeper)


def test_log_type_without_a_reader_is_refused(
    settings: Settings, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Every label has a reader since Phase 11; take one away to see the rule still holds.
    monkeypatch.setattr(runner, "INGESTIBLE", runner.INGESTIBLE - {LogType.AWS_ROUTE_53})
    path = settings.archive_dir / "AWS_ROUTE_53" / "0123456789abcdef_f.log.gz"
    path.parent.mkdir(parents=True)
    path.write_bytes(gzip.compress(b"x\n"))
    with pytest.raises(ReprocessRefused, match="can't reprocess AWS_ROUTE_53 files yet"):
        _reprocess(settings, con, path)


def test_changed_content_is_refused(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    archived = _bad_lines(settings, con)
    archived.write_bytes(gzip.compress(b"Dec  9 08:00:00 web1 CRON[1]: something else\n"))
    with pytest.raises(ReprocessRefused, match="was changed after archiving"):
        _reprocess(settings, con, archived)
    assert _count(con, "events") == 1  # nothing touched


def test_name_without_a_hash_is_refused(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    # Long enough to hold 16 characters, but they are not hex followed by "_".
    path = settings.archive_dir / "NIX_SYSTEM" / "auth-log-from-web1.log.gz"
    path.parent.mkdir(parents=True)
    path.write_bytes(gzip.compress(b"x\n"))
    with pytest.raises(ReprocessRefused, match="is not an archive name"):
        _reprocess(settings, con, path)


def test_unreadable_archive_is_refused(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    archived = _bad_lines(settings, con)
    archived.write_bytes(archived.read_bytes()[:30])  # a broken gzip
    with pytest.raises(ReprocessRefused, match="can't read .*: broken gzip"):
        _reprocess(settings, con, archived)


def test_digest_is_refused(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    # A digest in a CloudTrail-Digest folder: its archive name has lost that folder, so the
    # skipped run row is what tells it apart.
    gz = (SAMPLES / "AWS_CLOUDTRAIL" / "CloudTrail-Digest" / "digest.json.gz").read_bytes()
    archived = _archived(settings, con, TRAIL, "CloudTrail-Digest/d.json.gz", gz)
    with pytest.raises(ReprocessRefused, match="was skipped as a CloudTrail digest"):
        _reprocess(settings, con, archived)


def test_digest_name_is_refused_even_without_a_run_row(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    content = b'{"Records": []}'
    name = runner.archive_name(content, "111122223333_CloudTrail-Digest_us-east-1_x.json.gz")
    path = settings.archive_dir / "AWS_CLOUDTRAIL" / name
    path.parent.mkdir(parents=True)
    path.write_bytes(gzip.compress(content))
    with pytest.raises(ReprocessRefused, match="was skipped as a CloudTrail digest"):
        _reprocess(settings, con, path)


# --- find_archived: a bare name -----------------------------------------------------------------


def test_bare_name_is_found(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    archived = _bad_lines(settings, con)
    assert find_archived(archived.name, settings) == archived


def test_path_is_kept_as_given(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    archived = _bad_lines(settings, con)
    assert find_archived(str(archived), settings) == archived


def test_bare_name_not_found(settings: Settings) -> None:
    with pytest.raises(ReprocessRefused, match="no archived file named 'nope.log.gz'"):
        find_archived("nope.log.gz", settings)


def test_bare_name_in_two_folders(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    archived = _bad_lines(settings, con)
    other = settings.archive_dir / "AWS_CLOUDTRAIL" / archived.name
    other.parent.mkdir(parents=True)
    other.write_bytes(archived.read_bytes())
    with pytest.raises(ReprocessRefused, match="is in more than one archive folder; give its path"):
        find_archived(archived.name, settings)


# --- the command --------------------------------------------------------------------------------


@pytest.fixture
def env(settings: Settings, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Settings:
    monkeypatch.chdir(tmp_path)
    for name in ("db_path", "inbox_dir", "archive_dir", "rejected_dir"):
        monkeypatch.setenv(f"HK_{name.upper()}", str(getattr(settings, name)))
    return settings


def test_command_prints_what_it_replaced(env: Settings, capsys: pytest.CaptureFixture[str]) -> None:
    c = connect(env.db_path)
    create_schema(c)
    archived = _bad_lines(env, c)
    c.close()
    assert cli.main(["reprocess", archived.name]) == 0
    assert capsys.readouterr().out == (
        f"{archived.name}: replaced 1 event and 3 parse errors; "
        "now 1 stored, 0 duplicates, 3 failed\n"
    )


def test_command_refusal_is_one_line_and_exit_2(
    env: Settings, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["reprocess", "nope.log.gz"]) == 2
    assert capsys.readouterr().err == "hunter-killer: no archived file named 'nope.log.gz'\n"


def test_command_parser_bug_is_exit_1(
    env: Settings, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    c = connect(env.db_path)
    create_schema(c)
    archived = _bad_lines(env, c)
    c.close()

    def buggy(*args: object, **kwargs: object) -> list[object]:
        raise KeyError("oops")

    monkeypatch.setattr(runner, "parse_nix_system", buggy)
    assert cli.main(["reprocess", str(archived)]) == 1
    assert "parser failed" in capsys.readouterr().err


def test_command_needs_a_file(env: Settings, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        cli.main(["reprocess"])
    assert caught.value.code == 2


def test_file_never_read_here_uses_its_name_for_the_original(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    # An archive copied in from another SIEM: no run row, so the name minus its hash is used.
    content = b"Dec  9 08:00:00 web1 CRON[1]: x\n"
    name = runner.archive_name(content, "auth.log")
    path = settings.archive_dir / "NIX_SYSTEM" / name
    path.parent.mkdir(parents=True)
    path.write_bytes(gzip.compress(content))
    assert _reprocess(settings, con, path).saved.stored == 1
    assert con.execute("SELECT original_name FROM ingest_runs").fetchall() == [("auth.log.gz",)]
