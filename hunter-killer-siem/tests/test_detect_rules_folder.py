"""Every rule in `rules/` loads, fires on its must-fire samples and stays quiet on its must-not-fire
samples. Phase 5, Block 5.10 (rules/README.md, "Every rule needs").

A new `.yaral` file without an entry in CASES fails `test_every_rule_has_samples`: a rule nobody
has seen fire (or stay quiet) is not finished.

Each case puts its sample files through the real inbox pass (`ingest_once`), with the pass start
fixed at 10 Dec 2026 04:00 UTC (classic syslog lines get their year from it), then runs the one
rule live, as `detect` and `serve` do.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from hunter_killer.config import Settings
from hunter_killer.detect import load_rules
from hunter_killer.detect.engine import run_rule
from hunter_killer.runner import InboxState, ingest_once
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "tests" / "samples"
STARTED = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)


@dataclass(frozen=True)
class Case:
    fire: tuple[str, ...]  # sample files (LOG_TYPE/name) on which the rule must fire
    fires: int  # how many detections those give
    quiet: tuple[str, ...]  # sample files on which it must stay quiet


CASES = {
    "ssh_bruteforce_then_success": Case(
        fire=("NIX_SYSTEM/brute_force_then_success.log",),
        fires=1,
        # Single failures and successes, invalid users, sessions, sudo: never 5 failures and
        # then a success for one user and IP.
        quiet=(
            "NIX_SYSTEM/sshd_failed_password.log",
            "NIX_SYSTEM/sshd_accepted_password.log",
            "NIX_SYSTEM/sshd_invalid_user.log",
            "NIX_SYSTEM/sshd_session.log",
            "NIX_SYSTEM/sudo.log",
            "WINEVTLOG/logons.log",  # a Windows brute force: the rule is for NIX_SYSTEM only
        ),
    ),
    "windows_security_log_cleared": Case(
        fire=("WINEVTLOG/accounts.log",),
        fires=1,
        quiet=("WINEVTLOG/logons.log", "WINEVTLOG/processes.log", "NIX_SYSTEM/sudo.log"),
    ),
}


def _run(tmp_path: Path, rule_name: str, files: tuple[str, ...]) -> int:
    settings = Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        rules_dir=ROOT / "rules",
        inbox_settle_seconds=0,
    )
    settled = (STARTED - timedelta(minutes=1)).timestamp()
    for name in files:
        target = settings.inbox_dir / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(SAMPLES / name, target)
        os.utime(target, (settled, settled))  # older than the pass: settled
    con = connect(settings.db_path)
    try:
        create_schema(con)
        result = ingest_once(settings, con, state=InboxState(), started_at=STARTED)
        assert all(file.status == "ok" for _, file in result.files)
        (rule,) = [r for r in load_rules(settings.rules_dir).rules if r.name == rule_name]
        outcome = run_rule(con, rule, settings, now=STARTED + timedelta(minutes=1))
        assert outcome.error is None
        return len(outcome.detections)
    finally:
        con.close()


def test_every_rule_loads() -> None:
    rules = load_rules(ROOT / "rules")
    assert rules.errors == () and not rules.folder_missing


def test_every_rule_has_samples() -> None:
    names = {rule.name for rule in load_rules(ROOT / "rules").rules}
    assert names == set(CASES)


@pytest.mark.parametrize("rule_name", sorted(CASES))
def test_the_rule_fires_on_its_samples(tmp_path: Path, rule_name: str) -> None:
    case = CASES[rule_name]
    assert _run(tmp_path, rule_name, case.fire) == case.fires


@pytest.mark.parametrize("rule_name", sorted(CASES))
def test_the_rule_stays_quiet_on_the_others(tmp_path: Path, rule_name: str) -> None:
    assert _run(tmp_path, rule_name, CASES[rule_name].quiet) == 0
