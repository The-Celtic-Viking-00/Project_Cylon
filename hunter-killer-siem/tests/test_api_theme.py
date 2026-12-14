"""Tests for the Cylon look's frame: Phase 9, Block 9.1 (`base.html`, `style.css`, the badge).

Rules: docs/build-plan.md, Phase 9, Block 9.1; docs/architecture.md, "Pages: the Cylon look":

- Every page has the black banner with CYLON and the scanner orb, then one bar with the page's
  name, the buttons Search, Alerts, Rules and Health (the current one marked), and the server
  address.
- No page carries a `style=` attribute or a style element: the Content-Security-Policy allows
  styles only from this server's files, so inline styles would be dropped.
- The orb is CSS only and stops when the system asks for reduced motion; CYLON's font is ours.
- `GET /alerts/badge` gives the open-alert count for the Alerts button (HTMX loads it).
"""

from __future__ import annotations

import re
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb
import pytest
from fastapi.testclient import TestClient

from hunter_killer.api.app import CSP, create_app
from hunter_killer.api.db import Database
from hunter_killer.config import Settings
from hunter_killer.storage.connection import connect
from hunter_killer.storage.detections import (
    Detection,
    close_alert,
    count_open_alerts,
    record,
)
from hunter_killer.storage.schema import create_schema

ROOT = Path(__file__).resolve().parent.parent
BASE = "http://127.0.0.1:8000"
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
T0 = datetime(2026, 12, 12, 8, 0, tzinfo=UTC)


def _detection(user: str) -> Detection:
    return Detection(
        rule_name="ssh_bruteforce_then_success",
        rule_version="f" * 64,
        severity="HIGH",
        match_values=(("user", user), ("ip", "203.0.113.50")),
        window_start=T0,
        window_end=T0 + timedelta(minutes=15),
        outcomes={"failed_attempts": 6},
        event_ids=("a" * 64,),
        event_count=7,
    )


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    rules = tmp_path / "rules"
    shutil.copytree(ROOT / "rules", rules)
    return Settings(db_path=tmp_path / "hk.duckdb", inbox_dir=tmp_path / "inbox", rules_dir=rules)


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path)
    create_schema(c)
    yield c
    c.close()


@pytest.fixture
def client(con: duckdb.DuckDBPyConnection, settings: Settings) -> TestClient:
    db = Database(con, timeout_seconds=5, memory_mb=256)
    return TestClient(create_app(db, settings, clock=lambda: NOW), base_url=BASE)


# Every page, the bar's label it shows, and the nav button that is marked as the current one.
PAGES = [
    ("/", "UDM Search", "Search"),
    ("/health", "Health", "Health"),
    ("/alerts", "Alerts", "Alerts"),
    ("/rules", "Rules", "Rules"),
    ("/events/" + "b" * 64, "Event", "Search"),  # 404: no such event
    ("/alerts/7", "Alerts", "Alerts"),  # 404: no such alert
]


@pytest.mark.parametrize(("path", "label", "current"), PAGES)
def test_every_page_has_the_banner_and_the_bar(
    client: TestClient, path: str, label: str, current: str
) -> None:
    html = client.get(path).text
    assert '<header class="banner">' in html
    assert '<span class="cylon-word">CYLON</span>' in html
    assert '<div class="scan" aria-hidden="true">' in html
    # Block 9.7: a Centurion head each side of the word (alt="": decoration, skipped by screen
    # readers), and a cyan rail with a glint along the top and the bottom.
    head = r'<img class="(centurion(?: mirror)?)" src="/static/centurion.png" alt=""'
    assert re.findall(head, html) == ["centurion", "centurion mirror"]
    left, word = html.index('class="centurion"'), html.index("cylon-word")
    assert left < word < html.index("centurion mirror")
    for edge in ("top", "bottom"):
        rail = f'<div class="rail {edge}" aria-hidden="true"><span class="glint"></span></div>'
        assert rail in html
    assert re.search(r'class="bar-label"[^>]*>' + re.escape(label) + "<", html), label
    marked = re.findall(r'<a href="([^"]+)" aria-current="page"', html)
    names = {"/": "Search", "/alerts?status=open": "Alerts", "/rules": "Rules", "/health": "Health"}
    assert [names[href] for href in marked] == [current]
    for href in names:
        assert f'href="{href}"' in html
    assert '<span class="server">127.0.0.1:8000</span>' in html


@pytest.mark.parametrize(("path", "label", "current"), PAGES)
def test_no_page_has_an_inline_style(
    client: TestClient, path: str, label: str, current: str
) -> None:
    reply = client.get(path)
    assert " style=" not in reply.text and "<style" not in reply.text
    assert reply.headers["content-security-policy"] == CSP


def test_the_search_bar_label_names_the_query_box(client: TestClient) -> None:
    html = client.get("/").text
    assert '<label for="query" class="bar-label">UDM Search</label>' in html
    assert html.count('id="query"') == 1


def test_an_ipv6_server_address_is_written_with_brackets(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    six = settings.model_copy(update={"api_host": "::1"})
    db = Database(con, timeout_seconds=5, memory_mb=256)
    client = TestClient(create_app(db, six, clock=lambda: NOW), base_url="http://[::1]:8000")
    assert '<span class="server">[::1]:8000</span>' in client.get("/").text


def test_the_style_sheet_has_the_orb_the_font_and_reduced_motion(client: TestClient) -> None:
    css = client.get("/static/style.css").text
    assert "@keyframes sweep" in css and "@keyframes flip" in css
    assert "prefers-reduced-motion" in css
    assert 'url("/static/cylon.woff2")' in css
    assert "http" not in css  # nothing loaded from another site


def test_the_font_is_served(client: TestClient) -> None:
    reply = client.get("/static/cylon.woff2")
    assert reply.status_code == 200
    assert reply.content[:4] == b"wOF2"


def test_the_centurion_is_served_as_a_png(client: TestClient) -> None:
    # Block 9.7: nosniff is on, so the browser shows the picture only if its type is right.
    reply = client.get("/static/centurion.png")
    assert reply.status_code == 200
    assert reply.headers["content-type"] == "image/png"
    assert "img-src 'self'" in reply.headers["content-security-policy"]


def _rule(css: str, selector: str) -> str:
    start = css.index(selector + " {")
    return css[start : css.index("}", start)]


def test_the_right_head_is_mirrored_and_the_glints_run_against_the_orb(client: TestClient) -> None:
    css = client.get("/static/style.css").text
    assert "transform: scaleX(-1)" in _rule(css, ".centurion.mirror")
    # The orb plays "sweep" forwards; the glints play the same clock backwards, so they stay
    # opposite.
    assert "animation: sweep 3.2s ease-in-out infinite alternate;" in _rule(css, ".orb-run")
    assert "animation: sweep 3.2s ease-in-out infinite alternate-reverse;" in _rule(css, ".glint")
    # Reduced motion stops the glints with the orb.
    reduced = css[css.index("prefers-reduced-motion") :]
    assert ".orb-run, .orb-flip, .glint { animation: none; }" in reduced


# --- the open-alert badge ------------------------------------------------------------------


def test_no_open_alerts_gives_an_empty_badge(client: TestClient) -> None:
    reply = client.get("/alerts/badge")
    assert reply.status_code == 200
    assert reply.text == ""


def test_the_badge_counts_open_alerts(client: TestClient, con: duckdb.DuckDBPyConnection) -> None:
    record(con, [_detection("a"), _detection("b"), _detection("c")], now=NOW)
    close_alert(con, 1, now=NOW)
    reply = client.get("/alerts/badge")
    assert reply.text == '<span class="badge" aria-label="2 open alerts">2</span>'


def test_the_badge_caps_at_99(
    client: TestClient, con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hunter_killer.api.alerts as alerts_module

    monkeypatch.setattr(alerts_module, "count_open_alerts", lambda cursor: 150)
    assert ">99+</span>" in client.get("/alerts/badge").text


def test_the_alerts_button_loads_the_badge(client: TestClient) -> None:
    html = client.get("/").text
    assert 'hx-get="/alerts/badge" hx-trigger="load" hx-swap="outerHTML"' in html


def test_a_badge_that_cannot_be_read_is_left_out(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hunter_killer.api.alerts as alerts_module
    from hunter_killer.api.db import DatabaseBusy

    def busy(cursor: object) -> int:
        raise DatabaseBusy("busy")

    monkeypatch.setattr(alerts_module, "count_open_alerts", busy)
    reply = client.get("/alerts/badge")
    assert (reply.status_code, reply.text) == (200, "")


def test_count_open_alerts(con: duckdb.DuckDBPyConnection) -> None:
    assert count_open_alerts(con) == 0
    record(con, [_detection("a"), _detection("b")], now=NOW)
    assert count_open_alerts(con) == 2
    close_alert(con, 2, now=NOW)
    assert count_open_alerts(con) == 1
