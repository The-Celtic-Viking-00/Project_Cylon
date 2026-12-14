"""Tests for the restyled alerts list, rules and health pages: Phase 9, Block 9.5.

Rules: docs/build-plan.md, Phase 9, Block 9.5: the same dark cards and tables; statuses as
chips; nothing new read. Chip classes come from fixed tables (`view.STATUS_CHIPS`,
`alert_view.SEVERITY_CHIPS`), never from stored text.
"""

import shutil
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb
import pytest
from fastapi.testclient import TestClient

from hunter_killer.api.app import create_app
from hunter_killer.api.db import Database
from hunter_killer.api.view import STATUS_CHIPS, status_chip
from hunter_killer.config import Settings
from hunter_killer.storage.connection import connect
from hunter_killer.storage.detections import Detection, record
from hunter_killer.storage.schema import create_schema

ROOT = Path(__file__).resolve().parent.parent
BASE = "http://127.0.0.1:8000"
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
XSS = "<img src=x onerror=alert(1)>"


@pytest.mark.parametrize(
    ("status", "chip"),
    [
        ("open", "chip-block"),
        ("closed", "chip-other"),
        ("receiving", "chip-allow"),
        ("quiet", "chip-block"),
        ("no data yet", "chip-other"),
        ("ok", "chip-allow"),
        ("rejected", "chip-block"),
        ("skipped", "chip-other"),
        ("OPEN", "chip-other"),
        ('x" onclick="y', "chip-other"),
        (None, "chip-other"),
    ],
)
def test_status_chip_comes_from_a_fixed_table(status: object, chip: str) -> None:
    assert status_chip(status) == chip


def test_every_status_the_storage_allows_has_a_chip() -> None:
    # The CHECK constraints in storage/schema.py and health's Status: each has its own colour.
    assert set(STATUS_CHIPS) == {
        "open",
        "closed",
        "receiving",
        "quiet",
        "no data yet",
        "ok",
        "rejected",
        "skipped",
    }


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    rules = tmp_path / "rules"
    shutil.copytree(ROOT / "rules", rules)
    (rules / "bad.yaral").write_text("rule {", encoding="utf-8")
    return Settings(db_path=tmp_path / "hk.duckdb", inbox_dir=tmp_path / "inbox", rules_dir=rules)


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path)
    create_schema(c)
    t0 = NOW - timedelta(hours=1)
    for i, severity in enumerate(["HIGH", "LOW", XSS]):
        found = Detection(f"r{i}", "v", severity, (("u", str(i)),), t0, t0, {}, ("a" * 64,))
        record(c, [found], now=NOW)
    yield c
    c.close()


@pytest.fixture
def client(con: duckdb.DuckDBPyConnection, settings: Settings) -> TestClient:
    db = Database(con, timeout_seconds=5, memory_mb=256)
    return TestClient(create_app(db, settings, clock=lambda: NOW), base_url=BASE)


def test_the_alerts_list_has_pill_filters_and_chips(client: TestClient) -> None:
    html = client.get("/alerts").text
    assert '<a href="/alerts" class="pill-link" aria-current="true">All</a>' in html
    assert '<a href="/alerts?status=open" class="pill-link">Open</a>' in html
    assert '<td><span class="chip chip-block">open</span></td>' in html
    assert '<td><span class="chip sev-high">HIGH</span></td>' in html
    assert '<td><span class="chip sev-low">LOW</span></td>' in html
    # A severity no table knows is plain, and its text escaped.
    assert '<span class="chip sev-other">&lt;img src=x onerror=alert(1)&gt;</span>' in html
    assert XSS not in html and " style=" not in html


def test_the_alerts_filter_marks_the_one_shown(client: TestClient) -> None:
    client.post("/api/alerts/1/close")
    html = client.get("/alerts?status=closed").text
    assert (
        '<a href="/alerts?status=closed" class="pill-link" aria-current="true">Closed</a>' in html
    )
    assert '<a href="/alerts" class="pill-link">All</a>' in html
    assert '<td><span class="chip chip-other">closed</span></td>' in html


def test_the_rules_page_has_severity_chips(client: TestClient) -> None:
    html = client.get("/rules").text
    assert '<td class="mono">ssh_bruteforce_then_success</td>' in html
    assert '<td><span class="chip sev-high">HIGH</span></td>' in html
    assert "bad.yaral" in html and " style=" not in html


def test_the_health_page_has_status_chips(client: TestClient) -> None:
    html = client.get("/health").text
    assert '<td><span class="chip chip-other">no data yet</span></td>' in html
    assert " style=" not in html


# --- P9-fix F1: a broken alerts table never leaks a raw error into the pages ---------------------


def test_a_broken_alerts_table_leaves_the_badge_out(
    client: TestClient, con: duckdb.DuckDBPyConnection
) -> None:
    con.execute("DROP TABLE alerts")
    reply = client.get("/alerts/badge")
    # The badge is swapped into the bar of every page: an error there must be nothing at all.
    assert reply.status_code == 200 and reply.text == ""


def test_a_broken_alerts_table_is_a_plain_500_page(
    client: TestClient, con: duckdb.DuckDBPyConnection
) -> None:
    con.execute("DROP TABLE alerts")
    reply = client.get("/alerts")
    assert reply.status_code == 500
    assert "<html" in reply.text and "The database could not answer" in reply.text
    assert "Catalog Error" not in reply.text


def test_a_broken_rule_runs_table_is_a_plain_500_page(
    client: TestClient, con: duckdb.DuckDBPyConnection
) -> None:
    con.execute("DROP TABLE rule_runs")
    reply = client.get("/rules")
    assert reply.status_code == 500 and "The database could not answer" in reply.text
