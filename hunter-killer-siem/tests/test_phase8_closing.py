"""The Phase 8 closing check (Block 8.5): context, retention and backups, end to end.

Rules: roadmap.md, Phase 8 "done when"; build-plan.md, Block 8.5:

- A known public test address gets its country, state, city and AS number from the GeoIP
  databases and is found with `principal.ip_geo_artifact.location.country_or_region`; a private
  address stays bare (it is never looked up).
- An asset row from the CSV is found with `labels["criticality"]`.
- A fake clock shows retention deleting exactly the old rows (and, later, exactly the old raw file
  and its run), never the newer ones.
- A backup restores with `IMPORT DATABASE` (through `restore()`, P8-fix), and the same hunt finds
  the same events in it.

The way Don will use it: `HK_GEOIP_DB` and `HK_ASN_DB` name the DB-IP Lite files, `HK_ASSETS_CSV`
his list of lab machines; `serve` enriches every pass, prunes and backs up once a day.

Here, with the real pieces: hand-written test databases (`geoip_test_db.py`, documentation
addresses only), a hand-written CSV, two inbox passes (`ingest_once`, what the watcher calls) whose
start times are a fake clock 20 days apart, the real app through `TestClient`, then `prune` and
`backup` as `serve` runs them. Every expected answer is worked out by hand from the sample files.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest
from fastapi.testclient import TestClient
from geoip_test_db import write_asn, write_city

from hunter_killer.api.app import create_app
from hunter_killer.api.db import Database
from hunter_killer.config import Settings
from hunter_killer.runner import InboxState, ingest_once
from hunter_killer.search import search
from hunter_killer.storage.backup import backup, restore
from hunter_killer.storage.connection import connect
from hunter_killer.storage.retention import prune
from hunter_killer.storage.schema import create_schema

SAMPLE = Path(__file__).parent / "samples" / "NIX_SYSTEM" / "brute_force_then_success.log"
# The fake clock: the first pass, and a second one 20 days later.
FIRST = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
SECOND = FIRST + timedelta(days=20)
# Two logins on db1 from a private address, read by the second pass.
LAN_LINES = (
    b"2026-12-29T10:00:00+00:00 db1 sshd[700]: Failed password for eve from 10.0.0.7"
    b" port 51000 ssh2\n"
    b"2026-12-29T10:00:05+00:00 db1 sshd[701]: Accepted password for eve from 10.0.0.7"
    b" port 51001 ssh2\n"
)
WIDE = {"start": "2026-01-01T00:00:00Z", "end": "2028-01-01T00:00:00Z"}
WINDOW = (datetime(2026, 1, 1, tzinfo=UTC), datetime(2028, 1, 1, tzinfo=UTC))
COUNTRY = 'principal.ip_geo_artifact.location.country_or_region = "Australia"'


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    assets = tmp_path / "assets.csv"
    assets.write_text(
        "ip,hostname,owner,role,criticality\n"
        ",web1,Don,web server,high\n"  # the machine the brute force hit
        ",db1,Don,database,low\n",
        encoding="utf-8",
    )
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",
        geoip_db=write_city(tmp_path / "city.mmdb"),
        asn_db=write_asn(tmp_path / "asn.mmdb"),
        assets_csv=assets,
        inbox_settle_seconds=5,
    )


def _drop(settings: Settings, name: str, data: bytes, at: datetime) -> None:
    path = settings.inbox_dir / "NIX_SYSTEM" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    stamp = (at - timedelta(minutes=1)).timestamp()  # settled when the pass starts
    os.utime(path, (stamp, stamp))


def _archived(settings: Settings, original: str) -> Path:
    (path,) = (settings.archive_dir / "NIX_SYSTEM").glob(f"*_{original}.gz")
    return path


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path, backup_dir=settings.backup_dir)
    create_schema(c)
    state = InboxState()  # one memory for both passes, as the watcher keeps it
    _drop(settings, "auth.log", SAMPLE.read_bytes(), FIRST)
    first = ingest_once(settings, c, state=state, started_at=FIRST)
    assert [f.stored for _, f in first.files] == [7]
    _drop(settings, "lan.log", LAN_LINES, SECOND)
    second = ingest_once(settings, c, state=state, started_at=SECOND)
    assert [f.stored for _, f in second.files] == [2]
    # Each archived file's clock is the pass that wrote it (Block 8.3: the SIEM's own time).
    for name, at in (("auth.log", FIRST), ("lan.log", SECOND)):
        os.utime(_archived(settings, name), (at.timestamp(), at.timestamp()))
    yield c
    c.close()


def _hunt(con: duckdb.DuckDBPyConnection, settings: Settings, query: str) -> list[dict[str, Any]]:
    """The query through the real app, as the search page sends it."""
    db = Database(con, timeout_seconds=30, memory_mb=256)
    client = TestClient(create_app(db, settings), base_url="http://127.0.0.1:8000")
    reply = client.post("/api/search", json={"query": query, **WIDE})
    assert reply.status_code == 200, reply.text
    events: list[dict[str, Any]] = reply.json()["events"]
    return events


def _count(con: duckdb.DuckDBPyConnection, table: str) -> int:
    row = con.execute(f"SELECT count(*) FROM {table}").fetchone()  # noqa: S608 - fixed names
    assert row is not None
    return int(row[0])


# --- context --------------------------------------------------------------------------------------


def test_a_public_address_gets_its_place_and_network(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    found = _hunt(con, settings, COUNTRY)
    assert len(found) == 7  # every line of the brute force came from 203.0.113.50
    (geo,) = found[0]["principal"]["ip_geo_artifact"]
    assert geo["ip"] == "203.0.113.50"
    place = geo["location"]
    assert (place["country_or_region"], place["state"], place["city"]) == (
        "Australia",
        "Queensland",
        "Brisbane",
    )
    assert geo["network"] == {"asn": "64500", "organization_name": "Example Net"}
    assert len(_hunt(con, settings, 'principal.ip_geo_artifact.network.asn = "64500"')) == 7
    city = 'principal.ip_geo_artifact.location.city = "Brisbane"'
    assert len(_hunt(con, settings, city)) == 7


def test_a_private_address_stays_bare(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    found = _hunt(con, settings, 'principal.ip = "10.0.0.7"')
    assert len(found) == 2
    assert all(event["principal"]["ip_geo_artifact"] == [] for event in found)


def test_an_asset_is_found_by_its_label(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    high = _hunt(con, settings, 'target.asset.attribute.labels["criticality"] = "high"')
    assert len(high) == 7 and {e["target"]["hostname"] for e in high} == {"web1"}
    low = _hunt(con, settings, 'target.asset.attribute.labels["criticality"] = "low"')
    assert len(low) == 2 and {e["target"]["hostname"] for e in low} == {"db1"}
    assert low[0]["target"]["asset"]["category"] == "database"


# --- retention, on a fake clock -------------------------------------------------------------------


def test_retention_deletes_exactly_the_old_rows(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    # 30 days and a minute after the first pass: its 7 events are old, the second pass's 2 are
    # 10 days old. Raw files and runs are kept for 90 days, so nothing else goes yet.
    result = prune(con, settings, now=FIRST + timedelta(days=30, minutes=1))
    assert (result.events, result.parse_errors, result.runs, result.files) == (7, 0, 0, 0)
    assert _hunt(con, settings, COUNTRY) == []
    assert len(_hunt(con, settings, 'principal.ip = "10.0.0.7"')) == 2
    assert _archived(settings, "auth.log").exists()

    # A minute before the second pass's 30 days are up: nothing more goes.
    result = prune(con, settings, now=SECOND + timedelta(days=30, minutes=-1))
    assert (result.events, result.runs, result.files) == (0, 0, 0)

    # 90 days and a minute after the first pass: its run row and its raw file go, not the
    # second's (70 days old), whose events (over 30 days) went too.
    result = prune(con, settings, now=FIRST + timedelta(days=90, minutes=1))
    assert (result.events, result.runs, result.files) == (2, 1, 1)
    assert not _archived_exists(settings, "auth.log")
    assert _archived(settings, "lan.log").exists()
    assert _count(con, "ingest_runs") == 1


def _archived_exists(settings: Settings, original: str) -> bool:
    return any((settings.archive_dir / "NIX_SYSTEM").glob(f"*_{original}.gz"))


# --- backups --------------------------------------------------------------------------------------


def test_a_backup_restores_and_answers_the_same_hunt(
    con: duckdb.DuckDBPyConnection, settings: Settings, tmp_path: Path
) -> None:
    written = backup(con, settings, now=SECOND + timedelta(hours=1))
    assert written.events == 9
    # Moved, as to another disk, then restored into a new, empty database file.
    moved = tmp_path / "usb" / written.folder.name
    shutil.move(written.folder, moved)
    # restore(): the restore steps in architecture.md, into a new file (P8-fix).
    assert restore(moved, tmp_path / "restored.duckdb") == 9
    restored = connect(tmp_path / "restored.duckdb")
    try:
        before = search(con, COUNTRY, *WINDOW)
        after = search(restored, COUNTRY, *WINDOW)
        assert len(after.events) == 7
        assert [e.model_dump() for e in after.events] == [e.model_dump() for e in before.events]
        assert _count(restored, "ingest_runs") == 2
    finally:
        restored.close()
