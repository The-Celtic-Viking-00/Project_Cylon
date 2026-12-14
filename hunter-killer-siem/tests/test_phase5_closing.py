"""The Phase 5 closing check (Block 5.10): every sample through the inbox, one detection pass, then
the alerts in the API and on the pages, and one closed.

Rules: roadmap.md, Phase 5 "done when"; build-plan.md, Block 5.10: the samples go through the
inbox, one `detect` pass: the SSH brute force gives one alert, a second pass adds nothing, four
failures or a success for another user stay quiet; the single-event Windows log-wipe rule fires
once for each log wipe; the alert shows in `GET /api/alerts` and on the page, and closes.

The way Don will use it: `hunter-killer serve` is running with the rules in `rules/`; logs land in
the inbox; within a minute the rule loop runs every rule over what is new; an alert shows on the
`/alerts` page; he opens it, follows its events, and closes it once he has looked.

Here, with the real pieces:
1. Every sample file (every log type) is copied into the inbox, plus two files written here: four
   failures and a success from one IP, and six failures for one user then a success for another.
2. ONE inbox pass (`ingest_once`, what the watcher calls), its start fixed at 10 Dec 2026 04:00 UTC
   so classic syslog lines get the year the hand-written files use.
3. ONE live run of every rule in `rules/` (`run_rules`, what `detect` and the serve loop call).
4. The real app answers through `TestClient`; the alert is closed with the page's form.

What must fire is read from the hand-written `.udm.json` files by plain Python here: the log-wipe
rule fires once for each `SYSTEM_AUDIT_LOG_WIPE` event in them.
"""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest
from fastapi.testclient import TestClient

from hunter_killer.api.app import create_app
from hunter_killer.api.db import Database
from hunter_killer.config import Settings
from hunter_killer.detect import load_rules
from hunter_killer.detect.engine import RuleOutcome, run_rules
from hunter_killer.runner import InboxState, ingest_once
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "tests" / "samples"
STARTED = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
FIRST_RUN = STARTED + timedelta(minutes=1)
BRUTE = "ssh_bruteforce_then_success"
WIPE = "windows_security_log_cleared"
BASE = "http://127.0.0.1:8000"


def _lines(ip: str, fails: list[str], ok: str) -> str:
    """Failures every 5 seconds from 23:10:05 on Dec 9, then a success a minute later."""
    out = []
    for n, user in enumerate(fails, start=1):
        out.append(
            f"Dec  9 23:10:{5 * n:02d} web2 sshd[60{n:02d}]: "
            f"Failed password for {user} from {ip} port {41000 + n} ssh2"
        )
    out.append(
        f"Dec  9 23:11:30 web2 sshd[6099]: Accepted password for {ok} from {ip} port 41099 ssh2"
    )
    return "\n".join(out) + "\n"


QUIET_FILES = {
    # Four failures then a success: one short of the rule's five.
    "four_failures.log": _lines("198.51.100.4", ["don"] * 4, "don"),
    # Six failures for alice, then a success for bob from the same IP: a different $user group.
    "other_user.log": _lines("198.51.100.5", ["alice"] * 6, "bob"),
}


def _expected_wipes() -> list[dict[str, Any]]:
    """Every log-wipe event in the hand-written expected files."""
    found = []
    for path in sorted(SAMPLES.glob("*/*.udm.json")):
        for event in json.loads(path.read_text(encoding="utf-8")):
            if event["metadata"]["event_type"] == "SYSTEM_AUDIT_LOG_WIPE":
                found.append(event)
    return found


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        rules_dir=ROOT / "rules",
        inbox_settle_seconds=0,
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    settled = (STARTED - timedelta(minutes=1)).timestamp()
    for folder in (p for p in SAMPLES.iterdir() if p.is_dir()):
        for sample in folder.iterdir():
            if sample.is_file() and not sample.name.endswith((".udm.json", ".errors.json")):
                target = settings.inbox_dir / folder.name / sample.name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(sample, target)
    for name, text in QUIET_FILES.items():
        (settings.inbox_dir / "NIX_SYSTEM" / name).write_text(text, encoding="utf-8")
    for path in settings.inbox_dir.rglob("*"):
        if path.is_file():
            os.utime(path, (settled, settled))  # older than the pass: settled
    c = connect(settings.db_path)
    create_schema(c)
    ingest_once(settings, c, state=InboxState(), started_at=STARTED)
    yield c
    c.close()


def _run(con: duckdb.DuckDBPyConnection, settings: Settings, now: datetime) -> list[RuleOutcome]:
    return run_rules(con, load_rules(settings.rules_dir), settings, now=now)


def test_phase5_closing(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    # The two quiet files were stored (so staying quiet means something): 5 and 7 logins.
    for ip, logins in (("198.51.100.4", 5), ("198.51.100.5", 7)):
        row = con.execute(
            "SELECT count(*) FROM events WHERE list_contains(principal_ip, ?) "
            "AND event_type = 'USER_LOGIN'",
            [ip],
        ).fetchone()
        assert row is not None and row[0] == logins

    # --- one detection pass ---
    outcomes = {o.rule: o for o in _run(con, settings, FIRST_RUN)}
    assert set(outcomes) == {BRUTE, WIPE}
    assert all(o.error is None for o in outcomes.values())

    # The brute force: one detection, one alert, for the sample's attacker only.
    (brute,) = outcomes[BRUTE].detections
    assert dict(brute.match_values) == {"user": "don", "ip": "203.0.113.50"}
    assert brute.outcomes == {"failed_attempts": 6, "hosts": ["web1"], "risk_score": 80}
    stored = outcomes[BRUTE].stored
    assert stored is not None and stored.new_alerts == 1

    # The log wipe: one detection for each wipe in the expected files.
    wipes = _expected_wipes()
    assert len(wipes) == 2
    found = sorted(
        (d.window_start, d.outcomes["host"], d.outcomes["who"]) for d in outcomes[WIPE].detections
    )
    expected = sorted(
        (
            datetime.fromisoformat(w["metadata"]["event_timestamp"]),
            w["principal"]["hostname"],
            w["principal"]["user"]["userid"],
        )
        for w in wipes
    )
    assert found == expected

    # --- a second pass adds nothing ---
    again = _run(con, settings, FIRST_RUN + timedelta(minutes=1))
    assert all(o.detections == () and o.error is None for o in again)

    # --- the API and the pages ---
    db = Database(con, timeout_seconds=5, memory_mb=256)
    client = TestClient(create_app(db, settings), base_url=BASE)
    alerts = client.get("/api/alerts?status=open").json()["alerts"]
    assert sorted(a["rule_name"] for a in alerts) == [BRUTE, WIPE, WIPE]
    (alert,) = [a for a in alerts if a["rule_name"] == BRUTE]
    number = alert["alert_id"]
    assert alert["match_values"] == [["user", "don"], ["ip", "203.0.113.50"]]

    detail = client.get(f"/api/alerts/{number}").json()
    (detection,) = detail["detections"]
    assert detection["event_count"] == 7 and len(detection["event_ids"]) == 7
    # Each of its events opens in the event page, and none is marked missing.
    assert detection["missing_event_ids"] == []
    for event_id in detection["event_ids"]:
        assert client.get(f"/events/{event_id}").status_code == 200
    alert_html = client.get(f"/alerts/{number}").text
    assert all(f'<a href="/events/{e}">' in alert_html for e in detection["event_ids"])
    assert "no longer stored" not in alert_html

    page = client.get("/alerts?status=open").text
    assert f'<a href="/alerts/{number}">#{number}</a>' in page
    assert f'action="/alerts/{number}/close"' in client.get(f"/alerts/{number}").text

    # --- and it closes, with the page's form ---
    closed = client.post(f"/alerts/{number}/close", follow_redirects=False)
    assert closed.status_code == 303
    open_now = client.get("/api/alerts?status=open").json()["alerts"]
    assert sorted(a["rule_name"] for a in open_now) == [WIPE, WIPE]
    assert client.get(f"/api/alerts/{number}").json()["alert"]["status"] == "closed"

    # A rule run after closing finds nothing new, and the closed alert stays closed.
    assert all(o.detections == () for o in _run(con, settings, FIRST_RUN + timedelta(hours=1)))
    assert client.get(f"/api/alerts/{number}").json()["alert"]["status"] == "closed"
    rules = client.get("/api/rules").json()
    assert all(r["last_error"] is None and r["last_run_at"] for r in rules["rules"])
