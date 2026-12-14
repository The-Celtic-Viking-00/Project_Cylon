"""The Phase 6 closing check (Block 6.6): the search page and the health view on real data.

Rules: roadmap.md, Phase 6 "done when": a sample dropped in the inbox is found through the search
page and counted in the health view. build-plan.md, Block 6.6.

The way Don will use it: `hunter-killer serve` is running; he drops log files into the inbox; the
watcher's next pass stores them; he searches on the page and checks the health page.

Here: two samples (an SSH brute force on NIX_SYSTEM and a failed console login on AWS_CLOUDTRAIL)
go into the inbox, the real watcher runs ONE pass through the real `Database`, and then the real
app (pages and JSON API) answers through `TestClient`. The expected events are read from the
hand-written `.udm.json` files by plain Python, never by the search code.
"""

import asyncio
import json
import os
import re
import shutil
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

from hunter_killer.api.app import create_app
from hunter_killer.api.db import Database
from hunter_killer.api.serve import watch_inbox
from hunter_killer.config import Settings
from hunter_killer.runner import PassResult
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import UdmEvent

SAMPLES = Path(__file__).parent / "samples"
SSH = SAMPLES / "NIX_SYSTEM" / "brute_force_then_success.log"
CONSOLE = SAMPLES / "AWS_CLOUDTRAIL" / "console_login_failed.json"
WIDE = {"start": "2000-01-01T00:00:00Z", "end": "2100-01-01T00:00:00Z"}


def _expected(sample: Path) -> list[dict[str, Any]]:
    """The hand-written events for `sample` (its .udm.json beside it), newest first."""
    events: list[dict[str, Any]] = json.loads(sample.with_suffix(".udm.json").read_text("utf-8"))
    return sorted(events, key=lambda e: e["metadata"]["event_timestamp"], reverse=True)


def _comparable(event: dict[str, Any]) -> dict[str, Any]:
    """An event from the API in the hand-written files' form: no id, no ingest time (only the run
    knows those), and no empty or default fields."""
    dumped = UdmEvent.model_validate(event).model_dump(
        mode="json", exclude_none=True, exclude_defaults=True
    )
    del dumped["metadata"]["id"]
    del dumped["metadata"]["ingested_timestamp"]
    return dumped


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",  # Phase 8: serve backs up daily
        inbox_settle_seconds=0,
        syslog_tz="UTC",
    )


@pytest.fixture
def db(settings: Settings) -> Iterator[Database]:
    con = connect(settings.db_path)
    create_schema(con)
    database = Database(con, timeout_seconds=30, memory_mb=256)
    yield database
    database.close()


@pytest.fixture
def client(db: Database, settings: Settings) -> TestClient:
    # Drop both samples, as Don would, then let the real watcher make exactly one pass.
    for sample, log_type, name in (
        (SSH, "NIX_SYSTEM", "auth.log"),
        (CONSOLE, "AWS_CLOUDTRAIL", "trail.json"),
    ):
        folder = settings.inbox_dir / log_type
        folder.mkdir(parents=True, exist_ok=True)
        shutil.copy(sample, folder / name)
        old = time.time() - 60
        os.utime(folder / name, (old, old))

    passes: list[PassResult] = []

    async def one_pass() -> None:
        stop = asyncio.Event()

        def report(result: PassResult) -> None:
            passes.append(result)
            stop.set()  # one pass is enough

        await watch_inbox(db, settings, stop, report)

    asyncio.run(one_pass())
    assert len(passes) == 1
    assert [(path.name, result.status) for path, result in passes[0].files] == [
        ("trail.json", "ok"),
        ("auth.log", "ok"),
    ]
    return TestClient(create_app(db, settings), base_url="http://127.0.0.1:8000")


def test_the_sample_is_found_through_the_api(client: TestClient) -> None:
    expected = _expected(SSH)
    reply = client.post("/api/search", json={"query": 'principal.ip = "203.0.113.50"', **WIDE})
    assert reply.status_code == 200
    found = reply.json()["events"]
    # Newest first, and the same events, field for field, as the hand-written file.
    assert [_comparable(e) for e in found] == expected


def test_the_sample_is_found_through_the_search_page(client: TestClient) -> None:
    form = {
        "query": 'principal.ip = "203.0.113.50" AND security_result.action = "ALLOW"',
        "range": "custom",
        "start": "2000-01-01T00:00",
        "end": "2100-01-01T00:00",
    }
    expected = [
        e
        for e in _expected(SSH)
        if e["principal"]["ip"] == ["203.0.113.50"]
        and any("ALLOW" in r.get("action", []) for r in e.get("security_result", []))
    ]
    assert len(expected) == 1  # the one success after the failures
    page = client.post(
        "/search",
        content=urlencode(form).encode(),
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert page.status_code == 200
    links = re.findall(r'<a href="/events/([0-9a-f]{64})"', page.text)
    assert len(links) == 1
    assert _comparable(client.get(f"/api/events/{links[0]}").json()) == expected[0]
    # Following the link shows the whole event, every value under its UDM path.
    event_page = client.get(f"/events/{links[0]}").text
    assert '<tr><th scope="row">principal.ip</th><td>203.0.113.50</td></tr>' in event_page
    userid = expected[0]["target"]["user"]["userid"]
    assert f'<tr><th scope="row">target.user.userid</th><td>{userid}</td></tr>' in event_page


def test_both_samples_are_counted_in_the_health_view(client: TestClient) -> None:
    health = client.get("/api/health").json()
    rows = {row["log_type"]: row for row in health["log_types"]}
    for log_type, sample in (("NIX_SYSTEM", SSH), ("AWS_CLOUDTRAIL", CONSOLE)):
        row = rows[log_type]
        assert row["status"] == "receiving"
        assert row["events_24h"] == len(_expected(sample))
        assert row["parse_errors_24h"] == 0
        assert row["waiting_files"] == 0  # read and archived
    names = [run["original_name"] for run in health["recent_runs"]]
    assert sorted(names) == ["auth.log", "trail.json"]
    # And on the page.
    page = client.get("/health").text
    assert page.count('<tr class="status-receiving">') == 2
    assert "<td>auth.log</td>" in page and "<td>trail.json</td>" in page
