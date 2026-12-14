"""Tests for the command line: Phase 3, Block 10a (`ingest` and `watch`).

Rules: docs/architecture.md, "The command line and the runner"; build-plan.md, Block 10
(exit codes, Don 2026-12-10: 0 worked, 1 a parser bug, 2 could not run).
Each test runs the real `main()` with `HK_` variables pointing at a temporary folder.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from hunter_killer import cli, runner
from hunter_killer.storage.connection import DatabaseLockedError, StorageError

SAMPLES = Path(__file__).parent / "samples"
LINE = b"Dec  9 08:00:00 web1 CRON[1]: (root) CMD (true)\n"


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # chdir: Settings also reads a ".env" file from the current folder; the temp folder has none.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HK_DB_PATH", str(tmp_path / "hk.duckdb"))
    monkeypatch.setenv("HK_INBOX_DIR", str(tmp_path / "inbox"))
    monkeypatch.setenv("HK_ARCHIVE_DIR", str(tmp_path / "archive"))
    monkeypatch.setenv("HK_REJECTED_DIR", str(tmp_path / "rejected"))
    monkeypatch.setenv("HK_INBOX_SETTLE_SECONDS", "0")  # read files at once
    monkeypatch.setenv("HK_INBOX_POLL_SECONDS", "7")
    monkeypatch.setenv("HK_MAX_FILE_MB", "1")

    def no_sleep(seconds: float) -> None:
        raise AssertionError("only watch sleeps")  # an ingest that loops fails fast, not hangs

    monkeypatch.setattr(cli, "_sleep", no_sleep)
    return tmp_path


def _put(home: Path, relative: str, data: bytes = LINE) -> Path:
    path = home / "inbox" / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


# --- ingest -------------------------------------------------------------------------------------


def test_ingest_prints_one_line_per_file_and_a_total(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _put(home, "NIX_SYSTEM/bad.log", (SAMPLES / "NIX_SYSTEM" / "bad_lines.log").read_bytes())
    _put(home, "NIX_SYSTEM/huge.log", b"x" * (1024 * 1024 + 1))
    digest = (SAMPLES / "AWS_CLOUDTRAIL" / "CloudTrail-Digest" / "digest.json.gz").read_bytes()
    _put(home, "AWS_CLOUDTRAIL/CloudTrail-Digest/d.json.gz", digest)
    assert cli.main(["ingest"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out == [
        "AWS_CLOUDTRAIL/CloudTrail-Digest/d.json.gz: skipped (CloudTrail digest), archived unread",
        "NIX_SYSTEM/bad.log: ok, 1 stored, 0 duplicates, 3 failed",
        "NIX_SYSTEM/huge.log: rejected, see ingest_runs for the reason",
        "2 files read, 1 rejected, 0 left for later",
    ]
    assert not (home / "inbox" / "NIX_SYSTEM" / "bad.log").exists()


def test_ingest_on_an_empty_inbox(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["ingest"]) == 0
    assert capsys.readouterr().out == "0 files read, 0 rejected, 0 left for later\n"
    assert (home / "inbox" / "NIX_SYSTEM").is_dir()
    assert (home / "hk.duckdb").exists()  # the database and its tables were made


def test_ingest_counts_with_singular_words(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _put(home, "NIX_SYSTEM/a.log")
    assert cli.main(["ingest"]) == 0
    assert capsys.readouterr().out.splitlines()[-1] == "1 file read, 0 rejected, 0 left for later"


def test_unsettled_file_is_left_for_later(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HK_INBOX_SETTLE_SECONDS", "3600")
    _put(home, "NIX_SYSTEM/a.log")
    assert cli.main(["ingest"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "NIX_SYSTEM/a.log: still changing, left for the next pass",
        "0 files read, 0 rejected, 1 left for later",
    ]


def test_parser_bug_gives_exit_code_1(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> list[object]:
        raise KeyError("oops")

    monkeypatch.setattr(runner, "parse_nix_system", broken)
    _put(home, "NIX_SYSTEM/a.log")
    assert cli.main(["ingest"]) == 1
    # P3-fix (Don, 2026-12-11): the record is a parse error and the file is read and archived.
    assert capsys.readouterr().out.splitlines() == [
        "NIX_SYSTEM/a.log: ok, 0 stored, 0 duplicates, 1 failed, 1 parser bug (see the log)",
        "1 file read, 0 rejected, 0 left for later",
    ]


def test_splitter_bug_rejects_the_file_and_gives_exit_code_1(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> object:
        raise RecursionError("deep")

    monkeypatch.setattr(runner, "_split", broken)
    _put(home, "NIX_SYSTEM/a.log")
    _put(home, "NIX_SYSTEM/b.log")
    assert cli.main(["ingest"]) == 1
    # P7X-fix: each file is rejected with the reason, and the pass reads every file.
    assert capsys.readouterr().out.splitlines() == [
        "NIX_SYSTEM/a.log: rejected (splitter bug, see the log)",
        "NIX_SYSTEM/b.log: rejected (splitter bug, see the log)",
        "0 files read, 2 rejected, 0 left for later",
    ]
    assert len(list((home / "rejected" / "NIX_SYSTEM").iterdir())) == 2


# --- could not run: exit code 2, one plain line -------------------------------------------------


def test_bad_setting(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HK_SYSLOG_TZ", "Mars/Olympus")
    assert cli.main(["ingest"]) == 2
    assert capsys.readouterr().err == (
        "hunter-killer: bad setting: HK_SYSLOG_TZ 'Mars/Olympus' is not a time zone name "
        "(names are exact, such as UTC or Europe/London)\n"
    )


def test_bad_setting_without_the_name_in_its_message(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # pydantic's own messages don't name the variable, so the command line adds it in front.
    monkeypatch.setenv("HK_MAX_FILE_MB", "lots")
    assert cli.main(["ingest"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("hunter-killer: bad setting: HK_MAX_FILE_MB: ")
    assert len(err.splitlines()) == 1


def test_locked_database(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def locked(path: object, **kwargs: object) -> None:
        raise DatabaseLockedError("hk.duckdb is in use by another Hunter-Killer process")

    monkeypatch.setattr(cli, "connect", locked)
    assert cli.main(["ingest"]) == 2
    assert capsys.readouterr().err == (
        "hunter-killer: hk.duckdb is in use by another Hunter-Killer process\n"
    )


def test_storage_error_during_the_pass(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_save(*args: object) -> None:
        raise StorageError("disk full")

    monkeypatch.setattr(runner, "save_file", failing_save)
    path = _put(home, "NIX_SYSTEM/a.log")
    assert cli.main(["ingest"]) == 2
    assert capsys.readouterr().err == "hunter-killer: disk full\n"
    assert path.exists()


def test_no_command_is_a_usage_error(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:  # argparse exits by itself on bad usage
        cli.main([])
    assert caught.value.code == 2
    assert "usage: hunter-killer" in capsys.readouterr().err


# --- watch --------------------------------------------------------------------------------------


def test_watch_loops_until_ctrl_c(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) == 1:
            _put(home, "NIX_SYSTEM/later.log")  # a file arrives between passes
        if len(sleeps) == 3:
            raise KeyboardInterrupt  # what Ctrl-C does

    monkeypatch.setattr(cli, "_sleep", fake_sleep)
    _put(home, "NIX_SYSTEM/first.log")
    assert cli.main(["watch"]) == 0
    assert sleeps == [7, 7, 7]  # HK_INBOX_POLL_SECONDS
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("watching ")
    assert out[0].endswith("inbox every 7 seconds; Ctrl-C stops")
    # Quiet passes print nothing; passes that did something print their files and total.
    assert out[1:] == [
        "NIX_SYSTEM/first.log: ok, 1 stored, 0 duplicates, 0 failed",
        "1 file read, 0 rejected, 0 left for later",
        "NIX_SYSTEM/later.log: ok, 0 stored, 1 duplicates, 0 failed",
        "1 file read, 0 rejected, 0 left for later",
        "stopped",
    ]


def test_watch_remembers_an_unreadable_file_between_passes(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []

    def denied(*args: object, **kwargs: object) -> object:
        calls.append(1)
        raise PermissionError(13, "Permission denied")

    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(runner, "read_file", denied)
    monkeypatch.setattr(cli, "_sleep", fake_sleep)
    _put(home, "NIX_SYSTEM/a.log")
    assert cli.main(["watch"]) == 0
    assert len(calls) == 1  # one InboxState for the whole watch: tried once, not every pass


def test_watch_stops_on_a_storage_error(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_save(*args: object) -> None:
        raise StorageError("disk full")

    monkeypatch.setattr(runner, "save_file", failing_save)
    monkeypatch.setattr(cli, "_sleep", lambda seconds: None)
    _put(home, "NIX_SYSTEM/a.log")
    assert cli.main(["watch"]) == 2
    assert capsys.readouterr().err == "hunter-killer: disk full\n"


# --- python -m hunter_killer --------------------------------------------------------------------


def test_python_dash_m_runs_main(home: Path) -> None:
    # A real child process, as Don will run it. env= passes our HK_ settings on to it.
    done = subprocess.run(
        [sys.executable, "-m", "hunter_killer", "ingest"],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src")},
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout == "0 files read, 0 rejected, 0 left for later\n"
