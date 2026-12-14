"""Tests for enrichment in the runner: Phase 8, Block 8.1c.

Rules: docs/architecture.md, "Enrichment (Phase 8)": enrichment runs in `runner._parse_all` right
after each parse, so `ingest`, `watch`, `serve` and `reprocess` enrich the same way. The context
files are refreshed once per inbox pass. A failure in enrichment never costs an event: the event is
stored as the parser made it, and the failure is logged.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest
from geoip_test_db import write_asn, write_city

from hunter_killer import runner
from hunter_killer.config import Settings
from hunter_killer.enrich.context import ContextFiles
from hunter_killer.runner import InboxState, find_archived, ingest_file, ingest_once, reprocess_file
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import LogType

START = datetime(2026, 12, 12, 6, 0, tzinfo=UTC)
NIX = LogType.NIX_SYSTEM
# A failed and a good SSH login from a public address, and one from a private address.
LINES = (
    b"2026-12-12T05:50:00+00:00 web01 sshd[100]: Failed password for root from 203.0.113.5"
    b" port 50000 ssh2\n"
    b"2026-12-12T05:51:00+00:00 web01 sshd[101]: Accepted password for don from 10.0.0.7"
    b" port 50001 ssh2\n"
)


@pytest.fixture
def geo_files(tmp_path: Path) -> tuple[Path, Path]:
    return write_city(tmp_path / "city.mmdb"), write_asn(tmp_path / "asn.mmdb")


def _settings(tmp_path: Path, **values: Any) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",
        inbox_settle_seconds=5,
        **values,
    )


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(tmp_path / "hk.duckdb")
    create_schema(c)
    yield c
    c.close()


def _drop(settings: Settings, name: str = "auth.log", data: bytes = LINES) -> Path:
    path = settings.inbox_dir / NIX.value / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    stamp = (START - timedelta(minutes=5)).timestamp()
    os.utime(path, (stamp, stamp))
    return path


def _geo(con: duckdb.DuckDBPyConnection) -> list[tuple[str, str | None, str | None]]:
    """(principal IPs, country, ASN) per stored event, oldest first, read straight from DuckDB."""
    return [
        (row[0], row[1], row[2])
        for row in con.execute(
            "SELECT principal_ip[1],"
            " json_extract_string(event, '$.principal.ip_geo_artifact[0].location"
            ".country_or_region'),"
            " json_extract_string(event, '$.principal.ip_geo_artifact[0].network.asn')"
            " FROM events ORDER BY event_timestamp"
        ).fetchall()
    ]


def test_an_inbox_pass_enriches_with_the_configured_databases(
    tmp_path: Path, con: duckdb.DuckDBPyConnection, geo_files: tuple[Path, Path]
) -> None:
    city, asn = geo_files
    settings = _settings(tmp_path, geoip_db=city, asn_db=asn)
    _drop(settings)
    ingest_once(settings, con, state=InboxState(), started_at=START)
    assert _geo(con) == [("203.0.113.5", "Australia", "64500"), ("10.0.0.7", None, None)]


def test_without_databases_events_are_stored_as_before(
    tmp_path: Path, con: duckdb.DuckDBPyConnection
) -> None:
    settings = _settings(tmp_path)
    _drop(settings)
    ingest_once(settings, con, state=InboxState(), started_at=START)
    assert _geo(con) == [("203.0.113.5", None, None), ("10.0.0.7", None, None)]


def test_a_missing_database_costs_no_event(
    tmp_path: Path, con: duckdb.DuckDBPyConnection, caplog: pytest.LogCaptureFixture
) -> None:
    settings = _settings(tmp_path, geoip_db=tmp_path / "missing.mmdb")
    _drop(settings)
    with caplog.at_level(logging.WARNING):
        result = ingest_once(settings, con, state=InboxState(), started_at=START)
    ((_, file_result),) = result.files
    assert (file_result.status, file_result.stored) == ("ok", 2)
    assert any("HK_GEOIP_DB" in r.getMessage() for r in caplog.records)


def test_the_files_are_refreshed_once_per_pass(
    tmp_path: Path,
    con: duckdb.DuckDBPyConnection,
    geo_files: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    city, _ = geo_files
    settings = _settings(tmp_path, geoip_db=city)
    calls: list[Settings] = []
    real = ContextFiles.refresh

    def counting(self: ContextFiles, given: Settings) -> Any:
        calls.append(given)
        return real(self, given)

    monkeypatch.setattr(ContextFiles, "refresh", counting)
    _drop(settings, "a.log")
    _drop(settings, "b.log", LINES.replace(b"sshd[100]", b"sshd[200]").replace(b"[101]", b"[201]"))
    state = InboxState()
    ingest_once(settings, con, state=state, started_at=START)
    ingest_once(settings, con, state=state, started_at=START + timedelta(minutes=1))
    assert len(calls) == 2  # two passes, two files in the first: still one refresh per pass


def test_one_state_keeps_the_databases_open_between_passes(
    tmp_path: Path, con: duckdb.DuckDBPyConnection, geo_files: tuple[Path, Path]
) -> None:
    city, _ = geo_files
    settings = _settings(tmp_path, geoip_db=city)
    state = InboxState()
    first = state.context.refresh(settings)
    ingest_once(settings, con, state=state, started_at=START)
    assert state.context.refresh(settings).geo is first.geo


def test_ingest_file_on_its_own_does_not_enrich(
    tmp_path: Path, con: duckdb.DuckDBPyConnection, geo_files: tuple[Path, Path]
) -> None:
    # Only a pass (or reprocess) opens the context files; a bare ingest_file call is unchanged.
    city, _ = geo_files
    settings = _settings(tmp_path, geoip_db=city)
    path = _drop(settings)
    ingest_file(path, NIX, settings=settings, con=con, started_at=START)
    assert _geo(con)[0] == ("203.0.113.5", None, None)


def test_reprocess_enriches_too(
    tmp_path: Path, con: duckdb.DuckDBPyConnection, geo_files: tuple[Path, Path]
) -> None:
    city, asn = geo_files
    settings = _settings(tmp_path)
    path = _drop(settings)
    ingest_file(path, NIX, settings=settings, con=con, started_at=START)
    assert _geo(con)[0] == ("203.0.113.5", None, None)
    archived = find_archived(next((settings.archive_dir / NIX.value).iterdir()).name, settings)
    with_geo = _settings(tmp_path, geoip_db=city, asn_db=asn)
    enrichment = ContextFiles().refresh(with_geo)
    reprocess_file(
        archived,
        settings=with_geo,
        con=con,
        started_at=START + timedelta(hours=1),
        enrichment=enrichment,
    )
    assert _geo(con)[0] == ("203.0.113.5", "Australia", "64500")


def test_an_enrichment_bug_keeps_the_event_as_parsed(
    tmp_path: Path,
    con: duckdb.DuckDBPyConnection,
    geo_files: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    city, _ = geo_files
    settings = _settings(tmp_path, geoip_db=city)
    _drop(settings)

    def broken(event: object, enrichment: object) -> object:
        raise ZeroDivisionError("a bug in enrichment")

    monkeypatch.setattr(runner, "enrich", broken)
    with caplog.at_level(logging.ERROR):
        result = ingest_once(settings, con, state=InboxState(), started_at=START)
    ((_, file_result),) = result.files
    # Both events are stored, unenriched; the file is not counted as failed.
    assert (file_result.status, file_result.stored, file_result.failed) == ("ok", 2, 0)
    assert _geo(con) == [("203.0.113.5", None, None), ("10.0.0.7", None, None)]
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1  # once per file, not once per event
    assert "enrichment failed" in errors[0].getMessage()
    assert "ZeroDivisionError" in errors[0].getMessage()
    assert errors[0].exc_info is not None  # the traceback is in the log


def test_asset_labels_are_stored_and_found_by_search(
    tmp_path: Path, con: duckdb.DuckDBPyConnection
) -> None:
    # Block 8.2b: the asset list joins a real pass, and the labels form finds the event.
    from hunter_killer.search import search

    csv_file = tmp_path / "assets.csv"
    csv_file.write_text(
        "ip,hostname,owner,role,criticality\n"
        ",web01,Don,web server,high\n"
        "10.0.0.7,,Eve,laptop,low\n",
        encoding="utf-8",
    )
    settings = _settings(tmp_path, assets_csv=csv_file)
    _drop(settings)
    ingest_once(settings, con, state=InboxState(), started_at=START)
    window = (START - timedelta(hours=1), START)

    def found(query: str) -> list[str]:
        result = search(con, query, *window)
        return sorted(str(e.principal.ip[0]) for e in result.events)

    # The target is web01 (the machine logged into); the second login came from Eve's laptop.
    assert found('target.asset.attribute.labels["criticality"] = "high"') == [
        "10.0.0.7",
        "203.0.113.5",
    ]
    assert found('principal.asset.attribute.labels["owner"] = "Eve"') == ["10.0.0.7"]
    assert found('principal.asset.category = "laptop"') == ["10.0.0.7"]
