"""The Phase 3 closing check (Block 11): every sample, through the real command, into the database.

Rules: build-plan.md, Block 11; docs/log-sources.md, "Sample logs".
`test_parsers_samples.py` checks each parser on its own. This test checks the whole pipeline end
to end, the way Don will run it: copy every sample into an inbox, run `hunter-killer ingest`
once, then read back what landed in DuckDB.

- Events are read back from the stored JSON (the `event` column), so a writer or schema bug that
  loses a field shows up here even when the parser is right.
- The clock is frozen at T (the time the expected files were written for). Syslog has no year,
  and the year rule picks it from the time the file was read, so `year_rollover.log` would
  give another answer on another day without this.
- A sample's rows are found by its archive name: the content hash (of the unzipped bytes) in
  front of the name it had in the inbox (Block 6).
"""

import json
import os
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer import cli, runner
from hunter_killer.ingest import archive_name, read_file
from hunter_killer.parsers import ParseError
from hunter_killer.udm import UdmEvent

SAMPLES = Path(__file__).parent / "samples"
T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)  # the same T as test_parsers_samples.py
EXPECTED_SUFFIXES = (".udm.json", ".errors.json")
DIGEST_FOLDER = "CloudTrail-Digest"


class _FrozenClock(datetime):
    """A datetime whose now() is always T. Only now() changes; everything else is the real one."""

    @classmethod
    def now(cls, tz: Any = None) -> "_FrozenClock":
        return cls.fromtimestamp(T.timestamp(), tz=tz)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # The same setup as test_cli.py: HK_ variables point everything at a temporary folder.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HK_DB_PATH", str(tmp_path / "hk.duckdb"))
    monkeypatch.setenv("HK_INBOX_DIR", str(tmp_path / "inbox"))
    monkeypatch.setenv("HK_ARCHIVE_DIR", str(tmp_path / "archive"))
    monkeypatch.setenv("HK_REJECTED_DIR", str(tmp_path / "rejected"))
    monkeypatch.setenv("HK_INBOX_SETTLE_SECONDS", "0")
    monkeypatch.setenv("HK_SYSLOG_TZ", "UTC")  # the timezone the expected files were written in
    monkeypatch.setattr(runner, "datetime", _FrozenClock)
    monkeypatch.setattr(cli, "datetime", _FrozenClock)

    def no_sleep(seconds: float) -> None:
        raise AssertionError("only watch sleeps")

    monkeypatch.setattr(cli, "_sleep", no_sleep)
    return tmp_path


# --- helpers -------------------------------------------------------------------------------------


def _raw_samples() -> list[Path]:
    """Every raw sample file, sorted: not the expected files, not hidden files."""
    return [
        path
        for path in sorted(SAMPLES.rglob("*"))
        if path.is_file()
        and not path.name.startswith(".")
        and not path.name.endswith(EXPECTED_SUFFIXES)
    ]


def _stem(raw_path: Path) -> str:
    return raw_path.name.removesuffix(".gz").rsplit(".", 1)[0]


def _expected_events(raw_path: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = json.loads(
        raw_path.with_name(f"{_stem(raw_path)}.udm.json").read_text(encoding="utf-8")
    )
    return events


def _expected_errors(raw_path: Path) -> list[list[Any]]:
    path = raw_path.with_name(f"{_stem(raw_path)}.errors.json")
    if not path.exists():
        return []
    errors: list[list[Any]] = json.loads(path.read_text(encoding="utf-8"))
    return errors


def _copy_into_inbox(home: Path, raw_path: Path) -> Path:
    """Copy one sample to the same place below the inbox as below samples/ (subfolders kept)."""
    target = home / "inbox" / raw_path.relative_to(SAMPLES)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(raw_path, target)
    # Back-date the copy so the settle check (file unchanged before the run started) passes
    # with the clock frozen at T, which is earlier than the real time the copy was made.
    old = T.timestamp() - 60
    os.utime(target, (old, old))
    return target


def _archive_name_of(raw_path: Path) -> str:
    content = read_file(raw_path, 100 * 1024 * 1024).data  # unzipped, as the runner hashes it
    return archive_name(content, raw_path.name)


def _stored_events(con: duckdb.DuckDBPyConnection, source_file: str) -> list[dict[str, Any]]:
    """The events of one file, read back from the stored JSON, in record order."""
    rows = con.execute(
        "SELECT event_id, event FROM events WHERE source_file = ? ORDER BY record_index",
        [source_file],
    ).fetchall()
    found = []
    for event_id, stored_json in rows:
        event = UdmEvent.model_validate_json(stored_json)  # must still be a valid UDM event
        assert event.metadata.id == event_id  # the key column and the JSON agree
        dumped = event.model_dump(mode="json", exclude_none=True, exclude_defaults=True)
        del dumped["metadata"]["id"]
        del dumped["metadata"]["ingested_timestamp"]
        found.append(dumped)
    return found


def _stored_errors(con: duckdb.DuckDBPyConnection, source_file: str) -> list[list[Any]]:
    rows = con.execute(
        "SELECT record_index, reason FROM parse_errors WHERE source_file = ?", [source_file]
    ).fetchall()
    return sorted([index, reason] for index, reason in rows)


def _run_row(con: duckdb.DuckDBPyConnection, source_file: str) -> dict[str, Any]:
    columns = "records_read, stored, duplicates, failed, skipped, status, original_name"
    rows = con.execute(
        f"SELECT {columns} FROM ingest_runs WHERE source_file = ?",  # noqa: S608 (fixed text)
        [source_file],
    ).fetchall()
    assert len(rows) == 1, f"{source_file}: expected one ingest_runs row, found {len(rows)}"
    return dict(zip(columns.split(", "), rows[0], strict=True))


# --- test 1: everything, once --------------------------------------------------------------------


def test_every_sample_through_the_real_ingest_command(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    samples = _raw_samples()
    assert len(samples) >= 36  # a sample that quietly disappears must not shrink this test
    for raw_path in samples:
        _copy_into_inbox(home, raw_path)

    assert cli.main(["ingest"]) == 0
    capsys.readouterr()  # the printed lines are test_cli.py's job; here the database counts

    con = duckdb.connect(str(home / "hk.duckdb"), read_only=True)
    try:
        total_expected = 0
        for raw_path in samples:
            shown = raw_path.relative_to(SAMPLES).as_posix()
            name = _archive_name_of(raw_path)
            expected = _expected_events(raw_path)
            errors = _expected_errors(raw_path)
            total_expected += len(expected)

            assert _stored_events(con, name) == expected, shown
            assert _stored_errors(con, name) == sorted(errors), shown

            run = _run_row(con, name)
            assert run["original_name"] == raw_path.name, shown
            if DIGEST_FOLDER in raw_path.parts:
                assert run["status"] == "skipped", shown  # read, never split or stored
                assert run["stored"] == 0, shown
            else:
                assert run["status"] == "ok", shown
                assert run["stored"] == len(expected), shown
                assert run["duplicates"] == 0, shown
                assert run["failed"] == len(errors), shown
                # Every record read is accounted for: stored, a duplicate, failed or skipped
                # (a blank line). A whole-file error, such as not_json.json, counts as one.
                accounted = run["stored"] + run["duplicates"] + run["failed"] + run["skipped"]
                assert run["records_read"] == accounted, shown

            # The file left the inbox and sits in archive/LOG_TYPE under its archive name.
            log_type = raw_path.relative_to(SAMPLES).parts[0]
            assert (home / "archive" / log_type / name).is_file(), shown

        (total,) = con.execute("SELECT count(*) FROM events").fetchone() or (0,)
        assert total == total_expected  # nothing stored that no sample expects
        (runs,) = con.execute("SELECT count(*) FROM ingest_runs").fetchone() or (0,)
        assert runs == len(samples)
    finally:
        con.close()

    left = [p for p in (home / "inbox").rglob("*") if p.is_file()]
    assert left == []  # every sample was taken out of the inbox
    assert not (home / "rejected").exists() or not any((home / "rejected").rglob("*"))

    # A second run finds nothing new.
    assert cli.main(["ingest"]) == 0
    assert capsys.readouterr().out.splitlines()[-1] == "0 files read, 0 rejected, 0 left for later"


# --- test 2: a parser fix, then reprocess --------------------------------------------------------


def test_reprocess_after_a_parser_fix_through_the_real_command(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    raw_path = SAMPLES / "NIX_SYSTEM" / "other_programs.log"
    _copy_into_inbox(home, raw_path)
    name = _archive_name_of(raw_path)
    expected = _expected_events(raw_path)
    fixed_parser = runner.parse_nix_system

    def broken(*args: object, **kwargs: object) -> list[object]:
        raise ParseError("the parser has a bug today")

    # 1. Ingest with a broken parser: every line becomes a parse error, nothing is stored.
    monkeypatch.setattr(runner, "parse_nix_system", broken)
    assert cli.main(["ingest"]) == 0
    con = duckdb.connect(str(home / "hk.duckdb"), read_only=True)
    try:
        assert _stored_events(con, name) == []
        assert len(_stored_errors(con, name)) == len(expected)
    finally:
        con.close()

    # 2. "Fix" the parser and reprocess the archived copy by its name.
    monkeypatch.setattr(runner, "parse_nix_system", fixed_parser)
    capsys.readouterr()
    assert cli.main(["reprocess", name]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"{name}: replaced 0 events and {len(expected)} parse errors; now ")

    con = duckdb.connect(str(home / "hk.duckdb"), read_only=True)
    try:
        assert _stored_events(con, name) == expected  # the same events a clean ingest gives
        assert _stored_errors(con, name) == []  # the old errors are gone
    finally:
        con.close()
