"""The Phase 9 closing check (Block 9.6): the Cylon look, end to end.

Rules: roadmap.md, Phase 9 "done when"; build-plan.md, Block 9.6: through `TestClient`, every
page has the banner and the bar, no `style=` attribute and the unchanged policy; a facet button
narrows a real search; the panel shows an event's GeoIP country; an alert page shows its timeline
dots and rule text.

With the real pieces: the brute-force sample read by one inbox pass (`ingest_once`, what the
watcher calls) with the hand-written GeoIP test databases (documentation addresses only), the
rules in the repo's `rules/` run once (`run_rules`, what `serve`'s rule loop calls), then the
real app. Every expected answer is worked out by hand from the sample file: 6 failed logins and
1 success for `don` from 203.0.113.50 (Australia, AS64500) on web1.
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient
from geoip_test_db import write_asn, write_city

from hunter_killer.api.app import CSP, create_app
from hunter_killer.api.db import Database
from hunter_killer.config import Settings
from hunter_killer.detect import load_rules
from hunter_killer.detect.engine import run_rules
from hunter_killer.runner import InboxState, ingest_once
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "tests" / "samples" / "NIX_SYSTEM" / "brute_force_then_success.log"
PASS = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)  # the inbox pass; the sample is Dec 9, 23:00
NOW = PASS + timedelta(minutes=5)
BASE = "http://127.0.0.1:8000"
FORM = {"content-type": "application/x-www-form-urlencoded"}
COUNTRY = "principal.ip_geo_artifact.location.country_or_region"
RANGE = {"range": "custom", "start": "2026-12-09T00:00:00", "end": "2026-12-11T00:00:00"}
EVENT_LINK = re.compile(r'<a href="/events/([0-9a-f]{64})"')


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    rules = tmp_path / "rules"
    shutil.copytree(ROOT / "rules", rules)
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",
        rules_dir=rules,
        geoip_db=write_city(tmp_path / "city.mmdb"),
        asn_db=write_asn(tmp_path / "asn.mmdb"),
        inbox_settle_seconds=5,
    )


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    con = connect(settings.db_path)
    create_schema(con)
    path = settings.inbox_dir / "NIX_SYSTEM" / "auth.log"
    path.parent.mkdir(parents=True)
    path.write_bytes(SAMPLE.read_bytes())
    stamp = (PASS - timedelta(minutes=1)).timestamp()  # settled when the pass starts
    os.utime(path, (stamp, stamp))
    result = ingest_once(settings, con, state=InboxState(), started_at=PASS)
    assert [f.stored for _, f in result.files] == [7]
    run_rules(con, load_rules(settings.rules_dir), settings, now=NOW)
    db = Database(con, timeout_seconds=30, memory_mb=256)
    yield TestClient(create_app(db, settings, clock=lambda: NOW), base_url=BASE)
    con.close()


def _search(client: TestClient, fields: dict[str, str], *, htmx: bool = True) -> str:
    headers = FORM | ({"hx-request": "true"} if htmx else {})
    reply = client.post("/search", content=urlencode(RANGE | fields).encode(), headers=headers)
    assert reply.status_code == 200, reply.text
    return reply.text


def test_every_page_has_the_banner_the_bar_and_the_policy(client: TestClient) -> None:
    event_id = EVENT_LINK.findall(_search(client, {"query": 'principal.ip = "203.0.113.50"'}))[0]
    pages = ["/", "/alerts", "/alerts/1", "/rules", "/health", f"/events/{event_id}"]
    for url in pages:
        reply = client.get(url)
        assert reply.status_code == 200, url
        html = reply.text
        assert '<span class="cylon-word">CYLON</span>' in html, url
        assert '<div class="bar">' in html and 'aria-current="page"' in html, url
        assert " style=" not in html and "<style" not in html, url
        assert reply.headers["content-security-policy"] == CSP, url
    panel = client.get(f"/events/{event_id}/panel")
    assert panel.headers["content-security-policy"] == CSP and " style=" not in panel.text


def test_a_facet_button_narrows_a_real_search(client: TestClient) -> None:
    html = _search(client, {"query": 'metadata.log_type = "NIX_SYSTEM"'})
    assert len(EVENT_LINK.findall(html)) == 7
    assert '<span class="v">Australia</span> <span class="n">7</span>' in html
    assert '<span class="v">BLOCK</span> <span class="n">6</span>' in html
    narrowed = _search(
        client, {"query": 'metadata.log_type = "NIX_SYSTEM"', "add": "security_result.action=ALLOW"}
    )
    assert len(EVENT_LINK.findall(narrowed)) == 1
    assert "security_result.action = &#34;ALLOW&#34;</textarea>" in narrowed
    again = _search(client, {"query": "", "add": f"{COUNTRY}=Australia"})
    assert len(EVENT_LINK.findall(again)) == 7


def test_the_panel_shows_the_geoip_country_and_its_alert(client: TestClient) -> None:
    html = _search(client, {"query": 'security_result.action = "ALLOW"'})
    (event_id,) = EVENT_LINK.findall(html)
    panel = client.get(f"/events/{event_id}/panel").text
    assert f'203.0.113.50 <span class="geo">Australia {chr(0xB7)} AS64500</span>' in panel
    assert f'<th scope="row">{COUNTRY}</th><td>Australia</td>' in panel
    assert '<a href="/alerts/1">Alert #1</a> ssh_bruteforce_then_success' in panel
    pivot = _search(client, {"query": "", "pivot": "principal.ip=203.0.113.50"})
    assert len(EVENT_LINK.findall(pivot)) == 7


def test_the_alert_page_shows_its_timeline_and_rule_text(client: TestClient) -> None:
    html = client.get("/alerts/1").text
    dots = re.findall(r'<circle cx="[0-9.]+" cy="32" r="7" class="(dot-[a-z]+)">', html)
    assert sorted(dots) == ["dot-allow"] + ["dot-block"] * 6
    assert dots[-1] == "dot-allow"  # oldest first: the success comes last
    assert '<pre class="rule-text"><code>rule ssh_bruteforce_then_success {' in html
    assert (
        '<div class="card"><span class="k">$user</span><span class="v">&#34;don&#34;</span>' in html
    )
    assert "Showing 7 of 7 stored events." in html
