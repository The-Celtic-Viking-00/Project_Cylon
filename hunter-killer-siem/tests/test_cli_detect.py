"""Tests for `hunter-killer detect`, `rules` and `alerts`: Phase 5, Block 5.8.

Rules: docs/architecture.md, "The command line and the runner" and "Detection (Phase 5)"; the exit
codes (0 it worked, 1 it worked but something needs a look, 2 it could not run).

Each test runs the real `main()` with `HK_` variables pointing at a temporary folder, the real
`rules/` folder copied in, and the brute-force sample ingested for real.
"""

from __future__ import annotations

import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import hunter_killer.detect.report as text
from hunter_killer import cli
from hunter_killer.detect.engine import RuleOutcome
from hunter_killer.storage.connection import DatabaseLockedError, connect
from hunter_killer.storage.detections import Detection, RecordResult

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "tests" / "samples" / "NIX_SYSTEM" / "brute_force_then_success.log"
BRUTE = "ssh_bruteforce_then_success"


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)  # no ".env" file here
    monkeypatch.setenv("HK_DB_PATH", str(tmp_path / "hk.duckdb"))
    monkeypatch.setenv("HK_INBOX_DIR", str(tmp_path / "inbox"))
    monkeypatch.setenv("HK_ARCHIVE_DIR", str(tmp_path / "archive"))
    monkeypatch.setenv("HK_REJECTED_DIR", str(tmp_path / "rejected"))
    monkeypatch.setenv("HK_BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("HK_RULES_DIR", str(tmp_path / "rules"))
    monkeypatch.setenv("HK_INBOX_SETTLE_SECONDS", "0")
    shutil.copytree(ROOT / "rules", tmp_path / "rules")
    return tmp_path


def _ingest(home: Path, sample: Path = SAMPLE) -> None:
    folder = home / "inbox" / "NIX_SYSTEM"
    folder.mkdir(parents=True, exist_ok=True)
    shutil.copy(sample, folder / sample.name)
    assert cli.main(["ingest"]) == 0


def test_detect_prints_the_new_detection(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _ingest(home)
    capsys.readouterr()
    assert cli.main(["detect"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert f"{BRUTE}: 1 new detection (1 new alert)" in out
    (line,) = [line for line in out if line.startswith(f"  {BRUTE} HIGH")]
    assert 'user="don" ip="203.0.113.50"' in line
    assert "2026-12-09T22:47:00Z..2026-12-09T23:02:00Z 7 events alert 1" in line
    assert 'failed_attempts=6 hosts=["web1"] risk_score=80' in line
    assert "windows_security_log_cleared: nothing new" in out
    assert out[-1] == "2 rules run, 1 new detection, 1 new alert, 0 failed"


def test_a_second_detect_adds_nothing(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _ingest(home)
    assert cli.main(["detect"]) == 0
    capsys.readouterr()
    assert cli.main(["detect"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert f"{BRUTE}: nothing new" in out
    assert out[-1] == "2 rules run, 0 new detections, 0 new alerts, 0 failed"


def test_a_broken_rule_file_is_named_and_exits_1(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (home / "rules" / "broken.yaral").write_text("rule broken {\n  meta:\n", encoding="utf-8")
    _ingest(home)
    capsys.readouterr()
    assert cli.main(["detect"]) == 1
    out = capsys.readouterr().out
    assert "broken.yaral: the rule ended early" in out
    assert "1 new detection" in out  # the other rules still ran


def test_a_failed_rule_exits_1(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _ingest(home)
    with connect(home / "hk.duckdb") as con:
        con.execute("UPDATE events SET event = '[1]'")  # a stored row this version can't read
    capsys.readouterr()
    assert cli.main(["detect"]) == 1
    out = capsys.readouterr().out
    assert f"{BRUTE}: failed: stored event" in out and "is not a JSON object" in out
    assert out.splitlines()[-1].endswith("1 failed")
    assert cli.main(["rules"]) == 0
    assert "failed: stored event" in capsys.readouterr().out


def test_a_partial_run_is_said_and_still_counts(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # P5-fix: past the cap a live run works in batches and keeps the newest events around them.
    # It is not a failure (exit 0), but it says so under the rule's line and in `rules`.
    monkeypatch.setenv("HK_MAX_RULE_EVENTS", "5")
    _ingest(home)
    capsys.readouterr()
    assert cli.main(["detect"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert f"{BRUTE}: 1 new detection (1 new alert)" in out
    assert "  partial: $fail had more than 5 events around the new ones" in "\n".join(out)
    assert out[-1] == "2 rules run, 1 new detection, 1 new alert, 0 failed"
    assert cli.main(["rules"]) == 0
    line = next(x for x in capsys.readouterr().out.splitlines() if x.startswith(BRUTE))
    assert ", partial: $fail had more than 5" in line and "failed" not in line


def test_a_failed_run_still_lists_what_its_earlier_batches_stored(
    capsys: pytest.CaptureFixture[str],
) -> None:
    detection = Detection(
        BRUTE,
        "v1",
        "HIGH",
        (("user", "don"),),
        datetime(2026, 12, 9, 22, 47, tzinfo=UTC),
        datetime(2026, 12, 9, 23, 2, tzinfo=UTC),
        event_ids=("e1",),
    )
    stored = RecordResult(1, 1, 0, (1,), ((detection.detection_id, 1),))
    cli._report_rule(RuleOutcome(BRUTE, (detection,), stored, "disk trouble", 7))
    out = capsys.readouterr().out.splitlines()
    assert out[0] == f"{BRUTE}: failed: disk trouble"
    assert out[1].startswith(f'  {BRUTE} HIGH user="don"') and "alert 1" in out[1]


def test_no_rules_folder_is_said(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HK_RULES_DIR", str(home / "none"))
    assert cli.main(["detect"]) == 0
    assert "does not exist (HK_RULES_DIR)" in capsys.readouterr().out
    assert cli.main(["rules"]) == 0
    assert "does not exist (HK_RULES_DIR)" in capsys.readouterr().out


# --- retrohunt ------------------------------------------------------------------------------


def test_retrohunt_finds_old_events(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _ingest(home)
    con = connect(home / "hk.duckdb")
    try:  # as if the sample was read 30 days ago: too old for a new rule's first run
        con.execute("UPDATE events SET ingested_timestamp = ingested_timestamp - INTERVAL 30 DAY")
    finally:
        con.close()
    assert cli.main(["detect"]) == 0
    capsys.readouterr()
    args = ["detect", "--rule", BRUTE, "--start", "2026-12-09T00:00:00Z"]
    assert cli.main([*args, "--end", "2026-12-10T00:00:00Z"]) == 0
    out = capsys.readouterr().out
    assert f"{BRUTE}: 1 new detection (1 new alert)" in out
    assert cli.main([*args, "--end", "2026-12-10T00:00:00Z"]) == 0
    assert f"{BRUTE}: nothing new" in capsys.readouterr().out


def test_retrohunt_prints_only_new_detections(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _ingest(home)
    assert cli.main(["detect"]) == 0
    # A second attacker in another file, then a retrohunt over both: two detections found, one
    # of them stored before, so one line.
    other = home / "other.log"
    other.write_text(
        SAMPLE.read_text(encoding="utf-8").replace("203.0.113.50", "198.51.100.9"),
        encoding="utf-8",
    )
    _ingest(home, other)
    capsys.readouterr()
    args = ["detect", "--rule", BRUTE, "--start", "2026-12-09T00:00:00Z"]
    assert cli.main([*args, "--end", "2026-12-10T00:00:00Z"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == f"{BRUTE}: 1 new detection (1 new alert)"
    assert len(out) == 2 and 'ip="198.51.100.9"' in out[1]


def test_a_retrohunt_over_the_cap_exits_1(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _ingest(home)
    monkeypatch.setenv("HK_MAX_RULE_EVENTS", "2")
    capsys.readouterr()
    args = ["detect", "--rule", BRUTE, "--start", "2026-12-09T00:00:00Z"]
    assert cli.main([*args, "--end", "2026-12-10T00:00:00Z"]) == 1
    assert "failed: $fail matched more than 2 events" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--rule", BRUTE], "go together"),
        (["--start", "2026-12-09T00:00:00Z", "--end", "2026-12-10T00:00:00Z"], "go together"),
        (
            ["--rule", "nope", "--start", "2026-12-09T00:00:00Z", "--end", "2026-12-10T00:00:00Z"],
            "no rule named nope",
        ),
        (
            ["--rule", BRUTE, "--start", "2026-12-10T00:00:00Z", "--end", "2026-12-09T00:00:00Z"],
            "end must be after start",
        ),
        (["--rule", BRUTE, "--start", "2026-12-09", "--end", "2026-12-10"], "time zone"),
        (["--rule", BRUTE, "--start", "yesterday", "--end", "2026-12-10Z"], "not an ISO 8601"),
    ],
)
def test_retrohunt_mistakes_exit_2(
    home: Path, capsys: pytest.CaptureFixture[str], args: list[str], message: str
) -> None:
    assert cli.main(["detect", *args]) == 2
    err = capsys.readouterr().err
    assert message in err and err.count("\n") == 1


def test_an_unprintable_rule_name_is_escaped(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    name = "x" + chr(0x1B) + "[31m"
    args = ["detect", "--rule", name, "--start", "2026-12-09T00:00:00Z"]
    assert cli.main([*args, "--end", "2026-12-10T00:00:00Z"]) == 2
    err = capsys.readouterr().err
    assert chr(0x1B) not in err and "\\x1b" in err


# --- rules and alerts -----------------------------------------------------------------------


def test_rules_lists_each_rule_and_its_last_run(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["rules"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out == [
        f"{BRUTE} HIGH match user, ip over 15m; never run",
        "windows_security_log_cleared HIGH single event; never run",
        "2 rules loaded, 0 files with errors",
    ]
    _ingest(home)
    assert cli.main(["detect"]) == 0
    capsys.readouterr()
    assert cli.main(["rules"]) == 0
    first = capsys.readouterr().out.splitlines()[0]
    assert first.startswith(f"{BRUTE} HIGH match user, ip over 15m; last run 20")
    assert first.endswith("Z, ok")


def test_rules_shows_a_broken_file_and_exits_1(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (home / "rules" / "bad.yaral").write_text("rule bad { }\n", encoding="utf-8")
    assert cli.main(["rules"]) == 1
    out = capsys.readouterr().out.splitlines()
    assert any(line.startswith(str(home / "rules" / "bad.yaral") + ": line 1") for line in out)
    assert out[-1] == "2 rules loaded, 1 file with errors"


def test_alerts_list_and_close(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _ingest(home)
    assert cli.main(["detect"]) == 0
    capsys.readouterr()
    assert cli.main(["alerts"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out == [
        f'#1 open HIGH {BRUTE} user="don" ip="203.0.113.50" '
        "2026-12-09T22:47:00Z..2026-12-09T23:02:00Z 1 detection",
        "1 alert",
    ]
    assert cli.main(["alerts", "--status", "closed"]) == 0
    assert capsys.readouterr().out == "0 alerts\n"
    assert cli.main(["alerts", "close", "1"]) == 0
    assert capsys.readouterr().out == "alert #1 closed\n"
    assert cli.main(["alerts", "close", "1"]) == 0
    assert capsys.readouterr().out == "alert #1 already closed\n"
    assert cli.main(["alerts", "--status", "closed"]) == 0
    assert capsys.readouterr().out.startswith("#1 closed HIGH")


def test_closing_an_unknown_alert_exits_2(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["alerts", "close", "99"]) == 2
    assert capsys.readouterr().err == "hunter-killer: alerts: no alert #99\n"


def test_alerts_usage_mistakes(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        cli.main(["alerts", "close", "one"])
    assert stop.value.code == 2
    with pytest.raises(SystemExit) as stop:
        cli.main(["alerts", "--status", "maybe"])
    assert stop.value.code == 2


def test_writing_commands_stop_while_the_database_is_in_use(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A real second process can't be started here: `connect` is swapped for one that says what
    # the real one says when `serve` holds the file.
    def locked(path: object, **kwargs: object) -> None:
        raise DatabaseLockedError("hk.duckdb is in use by another Hunter-Killer process")

    monkeypatch.setattr(cli, "connect", locked)
    for args in (["detect"], ["alerts", "close", "1"], ["rules"], ["alerts"]):
        assert cli.main(args) == 2
        assert capsys.readouterr().err == (
            "hunter-killer: hk.duckdb is in use by another Hunter-Killer process\n"
        )


# --- the text lines (detect/report.py) ------------------------------------------------------


@pytest.mark.parametrize(
    ("minutes", "shown"), [(15, "15m"), (90, "90m"), (120, "2h"), (1440, "1d"), (2880, "2d")]
)
def test_window_lengths(minutes: int, shown: str) -> None:
    assert text.length(timedelta(minutes=minutes)) == shown


def test_values_are_json_with_every_non_ascii_character_escaped() -> None:
    assert text.value("don") == '"don"'
    assert text.value("evil" + chr(0x202E) + "gpj.exe") == '"evil\\u202egpj.exe"'
    assert text.value(chr(0x1B) + '[31m"') == '"\\u001b[31m\\""'
    assert text.value(["a", 1]) == '["a",1]'


def test_a_single_event_detection_shows_one_time() -> None:
    at = datetime(2026, 12, 10, 5, 0, tzinfo=UTC)
    detection = Detection(
        rule_name="r",
        rule_version="v",
        severity="LOW",
        match_values=(),
        window_start=at,
        window_end=at,
        outcomes={"host": None},
        event_ids=("e1",),
    )
    assert text.detection_line(detection, 4) == (
        "r LOW 2026-12-10T05:00:00Z 1 event alert 4 host=null"
    )
