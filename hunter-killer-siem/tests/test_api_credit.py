"""Tests for the GeoIP credit line on the pages: Phase 8, Block 8.1c.

Rules: docs/architecture.md, "Enrichment (Phase 8)": the pages show the line the GeoIP licence asks
for (DB-IP Lite, CC BY 4.0: "IP Geolocation by DB-IP" linked to db-ip.com), picked from the open
database's own type, and nothing when no GeoIP database is open.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from geoip_test_db import write_city

from hunter_killer.api.app import create_app
from hunter_killer.api.db import Database
from hunter_killer.api.serve import watch_inbox
from hunter_killer.config import Settings
from hunter_killer.enrich.context import Credit
from hunter_killer.runner import InboxState
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema

DBIP = Credit("", "IP Geolocation by DB-IP", "https://db-ip.com")
MAXMIND = Credit(
    "This product includes GeoLite2 data created by MaxMind, available from",
    "https://www.maxmind.com",
    "https://www.maxmind.com",
)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",
    )


@pytest.fixture
def db(settings: Settings) -> Iterator[Database]:
    con = connect(settings.db_path)
    create_schema(con)
    database = Database(con, timeout_seconds=5, memory_mb=256)
    yield database
    database.close()


BASE = "http://127.0.0.1:8000"  # the server answers only to its own address


def _client(app: object) -> TestClient:
    return TestClient(app, base_url=BASE)  # type: ignore[arg-type]


def _footer(html: str) -> str:
    start = html.find("<footer")
    return "" if start < 0 else html[start : html.index("</footer>") + len("</footer>")]


@pytest.mark.parametrize("path", ["/", "/health"])
def test_no_database_no_credit(db: Database, settings: Settings, path: str) -> None:
    client = _client(create_app(db, settings))
    assert _footer(client.get(path).text) == ""


@pytest.mark.parametrize("path", ["/", "/health"])
def test_the_dbip_credit_is_on_every_page(db: Database, settings: Settings, path: str) -> None:
    client = _client(create_app(db, settings, credits=lambda: (DBIP,)))
    footer = _footer(client.get(path).text)
    assert footer == (
        '<footer class="credit">'
        '<p><a href="https://db-ip.com" rel="noreferrer">IP Geolocation by DB-IP</a></p>'
        "</footer>"
    )


def test_two_credits_keep_their_order_and_text_before_the_link(
    db: Database, settings: Settings
) -> None:
    client = _client(create_app(db, settings, credits=lambda: (MAXMIND, DBIP)))
    footer = _footer(client.get("/").text)
    assert footer == (
        '<footer class="credit">'
        "<p>This product includes GeoLite2 data created by MaxMind, available from "
        '<a href="https://www.maxmind.com" rel="noreferrer">https://www.maxmind.com</a></p>'
        '<p><a href="https://db-ip.com" rel="noreferrer">IP Geolocation by DB-IP</a></p>'
        "</footer>"
    )


def test_the_credit_is_read_fresh_for_each_page(db: Database, settings: Settings) -> None:
    # The watcher can load or swap a database while the server runs.
    shown: list[tuple[Credit, ...]] = [()]
    client = _client(create_app(db, settings, credits=lambda: shown[0]))
    assert _footer(client.get("/").text) == ""
    shown[0] = (DBIP,)
    assert "db-ip.com" in _footer(client.get("/").text)


def test_credit_text_is_escaped(db: Database, settings: Settings) -> None:
    # Only our two fixed credits exist, but the template must still escape what it is given.
    odd = Credit("<b>x</b>", "<script>y</script>", 'https://e.example/"><script>')
    html = _footer(_client(create_app(db, settings, credits=lambda: (odd,))).get("/").text)
    assert "<script>" not in html and "<b>" not in html
    assert "&lt;b&gt;x&lt;/b&gt;" in html


def test_the_watcher_state_gives_the_pages_their_credit(
    db: Database, settings: Settings, tmp_path: Path
) -> None:
    # serve hands one InboxState to the watcher and the pages: after a pass has loaded the
    # database, the pages show its credit.
    with_geo = settings.model_copy(update={"geoip_db": write_city(tmp_path / "city.mmdb")})
    state = InboxState()
    asyncio.run(_run_one_pass(db, with_geo, state))
    assert state.context.credits == (DBIP,)
    client = _client(create_app(db, with_geo, credits=lambda: state.context.credits))
    assert "db-ip.com" in _footer(client.get("/").text)


async def _run_one_pass(db: Database, settings: Settings, state: InboxState) -> None:
    stop = asyncio.Event()

    def after_pass(_: object) -> None:
        stop.set()  # one pass is enough

    await asyncio.wait_for(watch_inbox(db, settings, stop, after_pass, state=state), timeout=10)
