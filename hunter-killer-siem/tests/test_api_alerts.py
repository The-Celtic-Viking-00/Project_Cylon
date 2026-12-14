"""Tests for alerts and rules on the web, and the rule loop in serve: Phase 5, Block 5.9.

Rules: docs/build-plan.md, Phase 5, Block 5.9; docs/architecture.md, "API (Phase 6)" (alerts
and rules) and "Detection (Phase 5)":

- `GET /api/alerts?status=`, `GET /api/alerts/{id}`, `POST /api/alerts/{id}/close`,
  `GET /api/rules`; pages `/alerts`, `/alerts/{id}` (with a close form) and `/rules`.
- The same guards as every request: a POST from another site can't close an alert.
- Stored text (match values, outcomes) is HTML-escaped and shown with unprintable characters
  escaped.
- `serve` runs every rule each HK_RULE_INTERVAL_SECONDS through the writer, and keeps going
  after a failure.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest
from fastapi.testclient import TestClient

import hunter_killer.api.serve as serve_module
from hunter_killer.api.app import create_app
from hunter_killer.api.db import Database, DatabaseBusy, DatabaseClosed, ReadTimeout
from hunter_killer.api.serve import run_detection
from hunter_killer.config import Settings
from hunter_killer.detect.engine import run_rules as engine_run_rules
from hunter_killer.runner import InboxState, ingest_once
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.detections import Detection, list_alerts, record
from hunter_killer.storage.schema import create_schema

ROOT = Path(__file__).resolve().parent.parent
BASE = "http://127.0.0.1:8000"
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
T0 = datetime(2026, 12, 12, 8, 0, tzinfo=UTC)
RLO = chr(0x202E)
XSS = "<img src=x onerror=alert(1)>"
ID = "a" * 64


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    rules = tmp_path / "rules"
    shutil.copytree(ROOT / "rules", rules)
    return Settings(db_path=tmp_path / "hk.duckdb", inbox_dir=tmp_path / "inbox", rules_dir=rules)


def _detection(user: str = "don", start: datetime = T0, **outcomes: object) -> Detection:
    return Detection(
        rule_name="ssh_bruteforce_then_success",
        rule_version="f" * 64,
        severity="HIGH",
        match_values=(("user", user), ("ip", "203.0.113.50")),
        window_start=start,
        window_end=start + timedelta(minutes=15),
        outcomes=outcomes or {"failed_attempts": 6},
        event_ids=(ID,),
        event_count=7,
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path)
    create_schema(c)
    record(c, [_detection()], now=NOW)  # alert 1
    record(c, [_detection(user=XSS + RLO, hosts=[XSS, "a" + RLO])], now=NOW)  # alert 2
    yield c
    c.close()


@pytest.fixture
def client(con: duckdb.DuckDBPyConnection, settings: Settings) -> TestClient:
    db = Database(con, timeout_seconds=5, memory_mb=256)
    return TestClient(create_app(db, settings, clock=lambda: NOW), base_url=BASE)


# --- JSON ----------------------------------------------------------------------------------


def test_api_alerts_lists_them(client: TestClient) -> None:
    reply = client.get("/api/alerts")
    assert reply.status_code == 200
    alerts = reply.json()["alerts"]
    assert [a["alert_id"] for a in alerts] == [2, 1]
    first = alerts[1]
    assert first["status"] == "open" and first["rule_name"] == "ssh_bruteforce_then_success"
    assert first["match_values"] == [["user", "don"], ["ip", "203.0.113.50"]]
    assert first["first_start"] == "2026-12-12T08:00:00Z"
    assert first["closed_at"] is None
    # Every non-ASCII character escaped in the reply's bytes.
    assert "\\u202e" in reply.text and RLO not in reply.text


def test_api_alerts_filters_by_status(client: TestClient) -> None:
    assert client.post("/api/alerts/1/close").json() == {"alert_id": 1, "result": "closed"}
    assert [a["alert_id"] for a in client.get("/api/alerts?status=open").json()["alerts"]] == [2]
    closed = client.get("/api/alerts?status=closed").json()["alerts"]
    assert [a["alert_id"] for a in closed] == [1] and closed[0]["closed_at"] is not None
    bad = client.get("/api/alerts?status=maybe")
    assert bad.status_code == 400 and bad.json() == {"error": "status must be open or closed"}


def test_api_alert_has_its_detections(client: TestClient) -> None:
    reply = client.get("/api/alerts/1")
    assert reply.status_code == 200
    body = reply.json()
    assert body["alert"]["alert_id"] == 1
    (detection,) = body["detections"]
    assert detection["event_ids"] == [ID] and detection["event_count"] == 7
    # The fixture stores no events: ID is one retention removed (review F6).
    assert detection["missing_event_ids"] == [ID]
    assert detection["outcomes"] == {"failed_attempts": 6}
    assert detection["window_end"] == "2026-12-12T08:15:00Z"


@pytest.mark.parametrize("alert_id", ["99", "x", "-1", "9" * 19, "9" * 18, "1.0"])
def test_an_unknown_alert_is_404(client: TestClient, alert_id: str) -> None:
    assert client.get(f"/api/alerts/{alert_id}").status_code == 404
    assert client.post(f"/api/alerts/{alert_id}/close").status_code == 404
    assert client.get(f"/alerts/{alert_id}").status_code == 404
    assert client.post(f"/alerts/{alert_id}/close").status_code == 404


def test_closing_twice_says_so(client: TestClient) -> None:
    assert client.post("/api/alerts/2/close").json()["result"] == "closed"
    assert client.post("/api/alerts/2/close").json()["result"] == "already closed"


def test_another_site_cannot_close_an_alert(client: TestClient) -> None:
    for headers in ({"origin": "http://evil.example"}, {"sec-fetch-site": "cross-site"}):
        assert client.post("/api/alerts/1/close", headers=headers).status_code == 403
        assert client.post("/alerts/1/close", headers=headers).status_code == 403
    assert client.get("/api/alerts?status=open").json()["alerts"][-1]["alert_id"] == 1


def test_api_rules(client: TestClient, settings: Settings) -> None:
    (settings.rules_dir / "bad.yaral").write_text("rule bad { }\n", encoding="utf-8")
    body = client.get("/api/rules").json()
    assert body["rules_dir_missing"] is False
    names = [rule["name"] for rule in body["rules"]]
    assert names == ["ssh_bruteforce_then_success", "windows_security_log_cleared"]
    brute = body["rules"][0]
    assert brute["window"] == "15m" and brute["match"] == ["user", "ip"]
    assert brute["last_run_at"] is None and brute["last_error"] is None
    assert body["rules"][1]["window"] is None
    (error,) = body["errors"]
    assert error["file"].endswith("bad.yaral") and error["message"].startswith("line 1")


# --- pages ---------------------------------------------------------------------------------


def test_the_alerts_page(client: TestClient) -> None:
    html = client.get("/alerts").text
    assert '<a href="/alerts/1">#1</a>' in html and '<a href="/alerts/2">#2</a>' in html
    # Stored text: escaped for HTML, and the override shown as an escape.
    assert XSS not in html and "&lt;img src=x" in html
    assert RLO not in html and "\\u202e" in html
    assert 'href="/alerts?status=open"' in html  # in the nav and the filter


def test_the_alerts_page_filters(client: TestClient) -> None:
    client.post("/api/alerts/1/close")
    html = client.get("/alerts?status=closed").text
    assert '<a href="/alerts/1">#1</a>' in html and "/alerts/2" not in html
    assert client.get("/alerts?status=x").status_code == 400


def test_the_alert_page_and_its_close_button(client: TestClient) -> None:
    html = client.get("/alerts/2").text
    assert '<form method="post" action="/alerts/2/close">' in html
    # Its event is not stored (as after retention): named, not linked (review F6).
    assert f'<a href="/events/{ID}">' not in html
    assert f'{ID[:16]} <span class="meta">(no longer stored: removed by retention)' in html
    assert "$hosts" in html and XSS not in html and RLO not in html
    reply = client.post("/alerts/2/close", follow_redirects=False)
    assert reply.status_code == 303 and reply.headers["location"] == "/alerts/2"
    after = client.get("/alerts/2").text
    assert "closed 20" in after and "<form" not in after


def test_the_rules_page(client: TestClient, settings: Settings) -> None:
    (settings.rules_dir / "bad.yaral").write_text("rule bad { }\n", encoding="utf-8")
    html = client.get("/rules").text
    assert "ssh_bruteforce_then_success" in html and "match user, ip over 15m" in html
    assert "single event" in html and "never" in html
    assert "Files that did not load" in html and "bad.yaral" in html


def test_the_rules_page_without_a_folder(client: TestClient, settings: Settings) -> None:
    shutil.rmtree(settings.rules_dir)
    assert "does not exist (HK_RULES_DIR)" in client.get("/rules").text
    assert client.get("/api/rules").json()["rules_dir_missing"] is True


def test_the_nav_links_alerts_and_rules(client: TestClient) -> None:
    html = client.get("/").text
    # Phase 9: the Alerts button also holds the open-alert badge, loaded by HTMX.
    assert '<a href="/alerts?status=open">Alerts <span hx-get="/alerts/badge"' in html
    assert '<a href="/rules">Rules</a>' in html


# --- the rule loop in serve ----------------------------------------------------------------


def _fast(settings: Settings) -> Settings:
    # Settings refuse less than 10 seconds; the loop just reads the number.
    return settings.model_copy(update={"rule_interval_seconds": 0.05})


async def _until(check: Any, seconds: float = 10) -> None:
    deadline = asyncio.get_running_loop().time() + seconds
    while not check():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("timed out")
        await asyncio.sleep(0.02)


def test_the_rule_loop_runs_every_rule_through_the_writer(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs: list[int] = []
    real = engine_run_rules

    def counted(*args: Any, **kwargs: Any) -> Any:
        runs.append(len(args[1].rules))
        return real(*args, **kwargs)

    monkeypatch.setattr(serve_module, "run_rules", counted)
    db = Database(con, timeout_seconds=5, memory_mb=256)

    async def main() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(run_detection(db, _fast(settings), stop))
        await _until(lambda: len(runs) >= 3)
        stop.set()
        await asyncio.wait_for(task, timeout=5)

    asyncio.run(main())
    assert runs[:3] == [2, 2, 2]
    marks = con.execute("SELECT rule_name FROM rule_runs ORDER BY rule_name").fetchall()
    assert [m[0] for m in marks] == ["ssh_bruteforce_then_success", "windows_security_log_cleared"]


def test_the_rule_loop_logs_a_new_detection(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sample = ROOT / "tests" / "samples" / "NIX_SYSTEM" / "brute_force_then_success.log"
    folder = settings.inbox_dir / "NIX_SYSTEM"
    folder.mkdir(parents=True)
    shutil.copy(sample, folder / "auth.log")
    ready = settings.model_copy(update={"inbox_settle_seconds": 0})
    ingest_once(ready, con, state=InboxState())
    db = Database(con, timeout_seconds=5, memory_mb=256)

    async def main() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(run_detection(db, _fast(ready), stop))
        await _until(lambda: "detection: ssh_bruteforce_then_success HIGH" in caplog.text)
        stop.set()
        await asyncio.wait_for(task, timeout=5)

    with caplog.at_level(logging.INFO):
        asyncio.run(main())
    # The fixture's two alerts are on Dec 12; the sample's attack (Dec 9) opens a third.
    assert len(list_alerts(con)) == 3


def test_a_broken_rule_file_is_logged_once(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    (settings.rules_dir / "bad.yaral").write_text("rule bad { }\n", encoding="utf-8")
    db = Database(con, timeout_seconds=5, memory_mb=256)

    async def main() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(run_detection(db, _fast(settings), stop))
        await asyncio.sleep(0.4)  # several runs
        stop.set()
        await asyncio.wait_for(task, timeout=5)

    with caplog.at_level(logging.WARNING):
        asyncio.run(main())
    assert caplog.text.count("rule file not loaded") == 1


def test_a_failed_run_is_logged_and_tried_again(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[int] = []

    def broken(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        raise RuntimeError("boom")

    monkeypatch.setattr(serve_module, "run_rules", broken)
    db = Database(con, timeout_seconds=5, memory_mb=256)

    async def main() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(run_detection(db, _fast(settings), stop))
        await _until(lambda: len(calls) >= 2)
        stop.set()
        await asyncio.wait_for(task, timeout=5)

    with caplog.at_level(logging.ERROR):
        asyncio.run(main())
    assert "a rule run failed; trying again" in caplog.text


def _ingest_sample(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    sample = ROOT / "tests" / "samples" / "NIX_SYSTEM" / "brute_force_then_success.log"
    folder = settings.inbox_dir / "NIX_SYSTEM"
    folder.mkdir(parents=True)
    shutil.copy(sample, folder / "auth.log")
    ingest_once(settings.model_copy(update={"inbox_settle_seconds": 0}), con, state=InboxState())


def _loop_until(
    con: duckdb.DuckDBPyConnection, settings: Settings, done: Any, level: int = logging.WARNING
) -> None:
    db = Database(con, timeout_seconds=5, memory_mb=256)

    async def main() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(run_detection(db, settings, stop))
        await _until(done)
        stop.set()
        await asyncio.wait_for(task, timeout=5)

    asyncio.run(main())


def test_a_failed_rule_is_a_warning_on_one_printable_line(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Review F5: the error quotes the stored event's ID, and errors can quote stored text, so
    # the log line goes through printable(): a line break is written as \x0a, not a new line.
    fast = settings.model_copy(update={"rule_interval_seconds": 0.05})
    _ingest_sample(con, fast)
    con.execute("UPDATE events SET event = '[1]', event_id = event_id || chr(10) || 'FORGED'")
    with caplog.at_level(logging.WARNING):
        _loop_until(con, fast, lambda: "rule ssh_bruteforce_then_success failed" in caplog.text)
    (line,) = [
        r.getMessage() for r in caplog.records if "bruteforce_then_success failed" in r.getMessage()
    ][:1]
    assert "\\x0aFORGED" in line and "\n" not in line


def test_a_partial_run_is_a_warning(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    capped = settings.model_copy(update={"max_rule_events": 5, "rule_interval_seconds": 0.05})
    _ingest_sample(con, capped)
    with caplog.at_level(logging.INFO):
        _loop_until(con, capped, lambda: "detection: ssh_bruteforce_then_success" in caplog.text)
    assert "rule ssh_bruteforce_then_success: partial: $fail had more than 5" in caplog.text


def test_a_rule_file_name_is_logged_printable(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    (settings.rules_dir / "bad\x1b[2J.yaral").write_text("rule bad { }\n", encoding="utf-8")
    fast = settings.model_copy(update={"rule_interval_seconds": 0.05})
    with caplog.at_level(logging.WARNING):
        _loop_until(con, fast, lambda: "rule file not loaded" in caplog.text)
    assert "bad\\x1b[2J.yaral" in caplog.text and "\x1b" not in caplog.text


def test_the_rule_loop_ends_when_the_database_is_closed(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    db = Database(con, timeout_seconds=5, memory_mb=256)
    db.close()

    async def main() -> None:
        await asyncio.wait_for(run_detection(db, settings, asyncio.Event()), timeout=5)

    asyncio.run(main())


# --- database trouble on the alert and rule pages (P5-fix: the review found it untested) ----------


class _Failing:
    """A Database stand-in whose every read and write fails with one error."""

    def __init__(self, error: Exception) -> None:
        self.error = error

    async def read(self, fn: object) -> object:
        raise self.error

    def write(self, fn: object) -> object:
        raise self.error


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (DatabaseBusy("busy now"), 503),
        (DatabaseClosed("shutting down"), 503),
        (ReadTimeout("too slow"), 504),
        (StorageError("SECRET detail"), 500),
    ],
)
def test_database_trouble_on_the_alert_pages(
    settings: Settings, error: Exception, status: int, caplog: pytest.LogCaptureFixture
) -> None:
    app = create_app(_Failing(error), settings, clock=lambda: NOW)  # type: ignore[arg-type]
    client = TestClient(app, base_url=BASE)
    for reply in (client.get("/alerts"), client.get("/alerts/1"), client.get("/rules")):
        assert reply.status_code == status
        assert "SECRET" not in reply.text and 'role="alert"' in reply.text
    if status == 500:
        assert "database error: SECRET detail" in caplog.text  # the detail goes to the log only


@pytest.mark.parametrize(
    ("error", "status"), [(DatabaseClosed("shutting down"), 503), (StorageError("SECRET"), 500)]
)
def test_database_trouble_when_closing_from_the_page(
    settings: Settings, error: Exception, status: int
) -> None:
    app = create_app(_Failing(error), settings, clock=lambda: NOW)  # type: ignore[arg-type]
    reply = TestClient(app, base_url=BASE).post("/alerts/1/close", follow_redirects=False)
    assert reply.status_code == status and "SECRET" not in reply.text
