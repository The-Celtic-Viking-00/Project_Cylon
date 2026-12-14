"""Tests for `hunter-killer prune`: Phase 8, Block 8.3.

Rules: docs/architecture.md, "Retention (Phase 8)"; the exit codes of the command line
(0 it worked, 1 it worked but something needs a look, 2 it could not run).

- `prune` deletes what is older than HK_RETENTION_DAYS / HK_RAW_RETENTION_DAYS, prints one line
  with what went and the two cut-off times, and exits 0.
- A raw file that can't be deleted is named in the log, counted in the line, and exits 1.

Each test runs the real `main()` with `HK_` variables pointing at a temporary folder.
"""

from __future__ import annotations

import os
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from hunter_killer import cli
from hunter_killer.storage.connection import connect
from hunter_killer.storage.retention import PruneResult

SAMPLE = Path(__file__).parent / "samples" / "NIX_SYSTEM" / "brute_force_then_success.log"
DAY = 24 * 60 * 60


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)  # no ".env" file here
    monkeypatch.setenv("HK_DB_PATH", str(tmp_path / "hk.duckdb"))
    monkeypatch.setenv("HK_INBOX_DIR", str(tmp_path / "inbox"))
    monkeypatch.setenv("HK_ARCHIVE_DIR", str(tmp_path / "archive"))
    monkeypatch.setenv("HK_REJECTED_DIR", str(tmp_path / "rejected"))
    monkeypatch.setenv("HK_BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("HK_INBOX_SETTLE_SECONDS", "0")
    return tmp_path


def _ingest_sample(home: Path) -> Path:
    """Ingest the 7-event sample for real; return its archived file."""
    folder = home / "inbox" / "NIX_SYSTEM"
    folder.mkdir(parents=True)
    shutil.copy(SAMPLE, folder / "auth.log")
    assert cli.main(["ingest"]) == 0
    (archived,) = (home / "archive" / "NIX_SYSTEM").iterdir()
    return archived


def _age_rows(home: Path, days: int) -> None:
    """Move every stored ingest time `days` back, as if the sample was read that long ago."""
    con = connect(home / "hk.duckdb")
    try:
        con.execute(
            "UPDATE events SET ingested_timestamp = ingested_timestamp - to_days(?)", [days]
        )
        con.execute(
            "UPDATE ingest_runs SET started_at = started_at - to_days(?), "
            "finished_at = finished_at - to_days(?)",
            [days, days],
        )
    finally:
        con.close()


def _count(home: Path, table: str) -> int:
    con = connect(home / "hk.duckdb")
    try:
        row = con.execute(f"SELECT count(*) FROM {table}").fetchone()  # noqa: S608 - fixed names
    finally:
        con.close()
    assert row is not None
    return int(row[0])


def test_nothing_old_deletes_nothing_and_exits_0(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _ingest_sample(home)
    capsys.readouterr()
    assert cli.main(["prune"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("retention: deleted 0 events and 0 parse errors received before ")
    assert "; 0 ingest runs and 0 raw files from before " in out
    assert _count(home, "events") == 7


def test_old_events_go_but_their_raw_file_and_run_stay(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 40 days: past the 30 event days, inside the 90 raw days.
    archived = _ingest_sample(home)
    _age_rows(home, 40)
    capsys.readouterr()
    assert cli.main(["prune"]) == 0
    assert "deleted 7 events and 0 parse errors" in capsys.readouterr().out
    assert (_count(home, "events"), _count(home, "ingest_runs")) == (0, 1)
    assert archived.exists()


def test_past_the_raw_days_the_run_and_the_file_go_too(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    archived = _ingest_sample(home)
    _age_rows(home, 100)
    old = time.time() - 100 * DAY
    os.utime(archived, (old, old))
    capsys.readouterr()
    assert cli.main(["prune"]) == 0
    assert "; 1 ingest runs and 1 raw files from before " in capsys.readouterr().out
    assert (_count(home, "events"), _count(home, "ingest_runs")) == (0, 0)
    assert not archived.exists()


def test_the_settings_set_the_ages(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _ingest_sample(home)
    _age_rows(home, 40)
    monkeypatch.setenv("HK_RETENTION_DAYS", "45")  # 40 days old is still kept
    capsys.readouterr()
    assert cli.main(["prune"]) == 0
    assert "deleted 0 events" in capsys.readouterr().out


def test_the_cutoffs_are_printed_in_utc(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[datetime] = []
    real = cli.retention.prune

    def spy(con: Any, settings: Any, *, now: datetime) -> PruneResult:
        seen.append(now)
        return real(con, settings, now=now)

    monkeypatch.setattr(cli.retention, "prune", spy)
    assert cli.main(["prune"]) == 0
    assert seen[0].tzinfo is UTC  # the clock is read in UTC, never local time
    assert capsys.readouterr().out.count("Z") >= 2


def test_a_file_that_can_t_be_deleted_exits_1(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def stuck(con: Any, settings: Any, *, now: datetime) -> PruneResult:
        return PruneResult(0, 0, 0, 1, 1, now, now)

    monkeypatch.setattr(cli.retention, "prune", stuck)
    assert cli.main(["prune"]) == 1
    out = capsys.readouterr().out
    assert out.rstrip().endswith(
        "1 raw files or folders could not be deleted or listed (the log names them)"
    )


def test_prune_is_listed_in_the_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "prune" in capsys.readouterr().out
