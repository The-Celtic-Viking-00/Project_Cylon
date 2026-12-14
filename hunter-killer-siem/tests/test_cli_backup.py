"""Tests for `hunter-killer backup`: Phase 8, Block 8.4.

Rules: docs/architecture.md, "Backups (Phase 8)"; exit codes 0 it worked, 1 it worked but an
older backup could not be deleted, 2 it could not run (nothing was deleted then).
Each test runs the real `main()` with `HK_` variables pointing at a temporary folder.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer import cli
from hunter_killer.storage.backup import BackupError, BackupResult

SAMPLE = Path(__file__).parent / "samples" / "NIX_SYSTEM" / "brute_force_then_success.log"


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


def test_backup_writes_a_folder_that_restores(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = home / "inbox" / "NIX_SYSTEM"
    folder.mkdir(parents=True)
    shutil.copy(SAMPLE, folder / "auth.log")
    assert cli.main(["ingest"]) == 0
    capsys.readouterr()
    assert cli.main(["backup"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"backup: wrote {(home / 'backups').resolve()}/hk-")
    assert out.rstrip().endswith("(7 events); deleted 0 older backups")
    (written,) = (home / "backups").iterdir()
    restored = duckdb.connect(str(home / "restored.duckdb"))
    try:
        restored.execute(f"IMPORT DATABASE '{written}'")
        assert restored.execute("SELECT count(*) FROM events").fetchone() == (7,)
    finally:
        restored.close()


def test_a_backup_that_can_t_be_written_exits_2(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def full(*args: Any, **kwargs: Any) -> BackupResult:
        raise BackupError("backup to x failed, nothing was deleted: No space left on device")

    monkeypatch.setattr(cli.backups, "backup", full)
    assert cli.main(["backup"]) == 2
    err = capsys.readouterr().err
    assert "No space left on device" in err and "Traceback" not in err


def test_an_old_backup_that_can_t_be_deleted_exits_1(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def stuck(*args: Any, **kwargs: Any) -> BackupResult:
        return BackupResult(folder=home / "b" / "hk-1", events=0, removed=(), failures=1)

    monkeypatch.setattr(cli.backups, "backup", stuck)
    assert cli.main(["backup"]) == 1
    assert "1 older backups could not be deleted or listed" in capsys.readouterr().out


def test_hk_backup_keep_is_used(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("HK_BACKUP_KEEP", "1")
    old = home / "backups" / "hk-20200101T000000Z"
    old.mkdir(parents=True)
    assert cli.main(["backup"]) == 0
    assert "deleted 1 older backups" in capsys.readouterr().out
    assert not old.exists()


def test_backup_is_listed_in_the_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "backup" in capsys.readouterr().out
