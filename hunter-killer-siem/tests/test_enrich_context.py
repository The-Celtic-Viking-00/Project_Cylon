"""Tests for keeping the context files open and fresh: Phase 8, Block 8.1c (`enrich/context.py`).

Rules: docs/architecture.md, "Enrichment (Phase 8)":

- Each context file is opened once and opened again when it changes (size, change time or the file
  itself), checked once per inbox pass with `refresh`.
- A setting that is left out turns that enrichment off.
- A missing or broken file is one warning (until it changes again), and the events go on without
  it. A file that was loaded keeps its last good copy when the new one is missing or broken.
- The credit line the GeoIP licence asks for is picked from the database's own type.
"""

from __future__ import annotations

import logging
import os
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

import pytest
from geoip_test_db import ASN, write_asn, write_city, write_db

from hunter_killer.config import Settings
from hunter_killer.enrich import Enrichment, context, enrich
from hunter_killer.enrich.context import ContextFiles, Credit, credits_for
from hunter_killer.udm import EventType, LogType, UdmEvent, make_event_id

# The wording each licence asks for: text before the link, the link's own text, and where it goes.
DBIP = Credit("", "IP Geolocation by DB-IP", "https://db-ip.com")
MAXMIND = Credit(
    "This product includes GeoLite2 data created by MaxMind, available from",
    "https://www.maxmind.com",
    "https://www.maxmind.com",
)


def _settings(tmp_path: Path, **values: object) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",
        **values,  # type: ignore[arg-type]
    )


def _event() -> UdmEvent:
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, "ctx", 1),
                "event_type": EventType.GENERIC_EVENT,
                "event_timestamp": datetime(2026, 12, 12, tzinfo=UTC),
                "log_type": LogType.NIX_SYSTEM,
            },
            "principal": {"ip": ["203.0.113.5"]},
        }
    )


def _city_of(enrichment: Enrichment) -> str | None:
    if enrichment.geo is None:
        return None
    entry = enrichment.geo.lookup(ip_address("203.0.113.5"))
    if entry is None or entry.location is None:
        return None
    return entry.location.city


def _touch_later(path: Path, seconds: int) -> None:
    """Move the file's modified time forward, so a rewrite of the same size still looks new."""
    stamp = path.stat().st_mtime + seconds
    os.utime(path, (stamp, stamp))


# --- turning on and off ------------------------------------------------------------------------


def test_with_no_files_set_enrichment_is_off(tmp_path: Path) -> None:
    enrichment = ContextFiles().refresh(_settings(tmp_path))
    assert enrichment.geo is None
    event = _event()
    assert enrich(event, enrichment) is event


def test_a_set_database_is_opened_and_used(tmp_path: Path) -> None:
    city = write_city(tmp_path / "city.mmdb")
    asn = write_asn(tmp_path / "asn.mmdb")
    enrichment = ContextFiles().refresh(_settings(tmp_path, geoip_db=city, asn_db=asn))
    event = enrich(_event(), enrichment)
    (geo,) = event.principal.ip_geo_artifact
    assert geo.location is not None and geo.location.city == "Brisbane"
    assert geo.network is not None and geo.network.asn == "64500"


def test_an_unchanged_file_is_not_opened_again(tmp_path: Path) -> None:
    city = write_city(tmp_path / "city.mmdb")
    files = ContextFiles()
    first = files.refresh(_settings(tmp_path, geoip_db=city))
    second = files.refresh(_settings(tmp_path, geoip_db=city))
    assert second.geo is first.geo  # the very same open database


def test_a_changed_file_is_opened_again(tmp_path: Path) -> None:
    city = tmp_path / "city.mmdb"
    write_db(city, {"203.0.113.0/24": {"city": {"names": {"en": "Old Town"}}}}, "DBIP-City-Lite")
    files = ContextFiles()
    settings = _settings(tmp_path, geoip_db=city)
    assert _city_of(files.refresh(settings)) == "Old Town"
    # Next month's file, written over the old one (same size or not).
    write_db(city, {"203.0.113.0/24": {"city": {"names": {"en": "New Town"}}}}, "DBIP-City-Lite")
    _touch_later(city, 60)
    assert _city_of(files.refresh(settings)) == "New Town"


def test_a_file_replaced_by_a_rename_is_opened_again(tmp_path: Path) -> None:
    city = tmp_path / "city.mmdb"
    write_db(city, {"203.0.113.0/24": {"city": {"names": {"en": "Old Town"}}}}, "DBIP-City-Lite")
    files = ContextFiles()
    settings = _settings(tmp_path, geoip_db=city)
    assert _city_of(files.refresh(settings)) == "Old Town"
    fresh = write_db(
        tmp_path / "new.mmdb",
        {"203.0.113.0/24": {"city": {"names": {"en": "New Town"}}}},  # as long as "Old Town"
        "DBIP-City-Lite",
    )
    # Give it the old file's size and time: only the file itself (its inode) differs.
    assert fresh.stat().st_size == city.stat().st_size
    stamp = city.stat().st_mtime_ns
    os.utime(fresh, ns=(stamp, stamp))
    fresh.replace(city)
    assert _city_of(files.refresh(settings)) == "New Town"


def test_a_new_path_setting_opens_the_new_file(tmp_path: Path) -> None:
    one = write_db(tmp_path / "a.mmdb", {"203.0.113.0/24": {"city": {"names": {"en": "A"}}}}, "X")
    two = write_db(tmp_path / "b.mmdb", {"203.0.113.0/24": {"city": {"names": {"en": "B"}}}}, "X")
    files = ContextFiles()
    assert _city_of(files.refresh(_settings(tmp_path, geoip_db=one))) == "A"
    assert _city_of(files.refresh(_settings(tmp_path, geoip_db=two))) == "B"
    # And left out again: off.
    assert files.refresh(_settings(tmp_path)).geo is None


# --- missing and broken files ------------------------------------------------------------------


def test_a_missing_file_warns_once_and_enrichment_goes_on_without_it(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    files = ContextFiles()
    settings = _settings(
        tmp_path, geoip_db=tmp_path / "nope.mmdb", asn_db=write_asn(tmp_path / "a")
    )
    with caplog.at_level(logging.WARNING, logger="hunter_killer.enrich.context"):
        for _ in range(3):
            enrichment = files.refresh(settings)
    event = enrich(_event(), enrichment)
    (geo,) = event.principal.ip_geo_artifact
    assert geo.location is None  # no city database
    assert geo.network is not None and geo.network.asn == "64500"  # the ASN one still works
    messages = [r.getMessage() for r in caplog.records]
    assert len(messages) == 1, messages
    assert "HK_GEOIP_DB" in messages[0] and "nope.mmdb" in messages[0]
    assert "without it" in messages[0]


def test_a_broken_new_file_keeps_the_last_good_copy(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    city = write_city(tmp_path / "city.mmdb")
    files = ContextFiles()
    settings = _settings(tmp_path, geoip_db=city)
    assert _city_of(files.refresh(settings)) == "Brisbane"
    city.write_bytes(b"half a download")
    with caplog.at_level(logging.WARNING, logger="hunter_killer.enrich.context"):
        assert _city_of(files.refresh(settings)) == "Brisbane"
        assert _city_of(files.refresh(settings)) == "Brisbane"
    messages = [r.getMessage() for r in caplog.records]
    assert len(messages) == 1, messages
    assert "not a valid .mmdb" in messages[0] and "last good copy" in messages[0]


def test_a_file_that_goes_away_keeps_the_last_good_copy(tmp_path: Path) -> None:
    city = write_city(tmp_path / "city.mmdb")
    files = ContextFiles()
    settings = _settings(tmp_path, geoip_db=city)
    files.refresh(settings)
    city.unlink()
    assert _city_of(files.refresh(settings)) == "Brisbane"


def test_a_fixed_file_is_used_and_a_new_problem_warns_again(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    city = tmp_path / "city.mmdb"
    files = ContextFiles()
    settings = _settings(tmp_path, geoip_db=city)
    with caplog.at_level(logging.INFO, logger="hunter_killer.enrich.context"):
        files.refresh(settings)  # missing: warning 1
        write_city(city)
        assert _city_of(files.refresh(settings)) == "Brisbane"  # loaded: one info line
        city.write_bytes(b"broken")
        _touch_later(city, 60)
        files.refresh(settings)  # broken: warning 2
    levels = [(r.levelname, r.getMessage().split(":")[0]) for r in caplog.records]
    assert [level for level, _ in levels] == ["WARNING", "INFO", "WARNING"], levels


def test_a_loaded_file_is_reported_once(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    city = write_city(tmp_path / "city.mmdb")
    files = ContextFiles()
    with caplog.at_level(logging.INFO, logger="hunter_killer.enrich.context"):
        files.refresh(_settings(tmp_path, geoip_db=city))
        files.refresh(_settings(tmp_path, geoip_db=city))
    messages = [r.getMessage() for r in caplog.records]
    assert messages == [f"HK_GEOIP_DB: loaded {city} (DBIP-City-Lite)"]


# --- the credit line ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("types", "expected"),
    [
        ((None, None), ()),
        (("DBIP-City-Lite", None), (DBIP,)),
        ((None, "DBIP-ASN-Lite (compat=GeoLite2-ASN)"), (DBIP,)),  # DB-IP, though it says GeoLite2
        (("DBIP-City-Lite", "DBIP-ASN-Lite"), (DBIP,)),  # one line for both
        (("GeoLite2-City", None), (MAXMIND,)),
        (("GeoLite2-City", "GeoLite2-ASN"), (MAXMIND,)),
        (("GeoLite2-City", "DBIP-ASN-Lite"), (MAXMIND, DBIP)),
        (("My-Own-Lab-DB", None), ()),  # Don's own file needs no credit
        (("dbip-city-lite", None), ()),  # the type is matched exactly as the vendors write it
    ],
)
def test_the_credit_follows_the_database_type(
    types: tuple[str | None, str | None], expected: tuple[Credit, ...]
) -> None:
    assert credits_for(types) == expected


def test_the_files_report_the_credit_of_what_is_loaded(tmp_path: Path) -> None:
    files = ContextFiles()
    assert files.credits == ()
    city = write_city(tmp_path / "city.mmdb")
    files.refresh(_settings(tmp_path, geoip_db=city))
    assert files.credits == (DBIP,)
    gl = write_db(tmp_path / "gl.mmdb", ASN, "GeoLite2-ASN")
    files.refresh(_settings(tmp_path, geoip_db=city, asn_db=gl))
    assert files.credits == (DBIP, MAXMIND)
    files.refresh(_settings(tmp_path))
    assert files.credits == ()


def test_a_broken_file_is_not_opened_again_until_it_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reading a 130 MB file every 10 seconds only to refuse it again would waste the machine.
    city = tmp_path / "city.mmdb"
    city.write_bytes(b"half a download")
    opened: list[Path] = []
    real = context.open_database

    def counting(path: Path) -> object:
        opened.append(path)
        return real(path)

    monkeypatch.setattr(context, "open_database", counting)
    files = ContextFiles()
    settings = _settings(tmp_path, geoip_db=city)
    for _ in range(3):
        assert files.refresh(settings).geo is None
    assert opened == [city]
    write_city(city)
    _touch_later(city, 60)
    assert _city_of(files.refresh(settings)) == "Brisbane"
    assert opened == [city, city]


def test_a_new_setting_starts_over_and_never_keeps_the_old_file(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # "Keep the last good copy" is for the SAME file. A setting that now names another (broken)
    # file must not go on answering from the old one, and says it goes on without it.
    good = write_city(tmp_path / "good.mmdb")
    broken = tmp_path / "broken.mmdb"
    broken.write_bytes(b"nope")
    files = ContextFiles()
    assert _city_of(files.refresh(_settings(tmp_path, geoip_db=good))) == "Brisbane"
    with caplog.at_level(logging.WARNING, logger="hunter_killer.enrich.context"):
        assert files.refresh(_settings(tmp_path, geoip_db=broken)).geo is None
    assert files.credits == ()
    (message,) = [r.getMessage() for r in caplog.records]
    assert "broken.mmdb" in message and "going on without it" in message


# --- the asset list (Block 8.2b) ---------------------------------------------------------------

ASSETS = "ip,hostname,owner,role,criticality\n203.0.113.5,web01,Don,web server,high\n"


def test_the_asset_list_is_used_with_geoip(tmp_path: Path) -> None:
    csv_file = tmp_path / "assets.csv"
    csv_file.write_text(ASSETS, encoding="utf-8")
    city = write_city(tmp_path / "city.mmdb")
    enrichment = ContextFiles().refresh(_settings(tmp_path, geoip_db=city, assets_csv=csv_file))
    event = enrich(_event(), enrichment)
    assert event.principal.asset is not None and event.principal.asset.category == "web server"
    assert event.principal.ip_geo_artifact[0].location is not None


def test_an_edited_asset_list_is_read_again(tmp_path: Path) -> None:
    csv_file = tmp_path / "assets.csv"
    csv_file.write_text(ASSETS, encoding="utf-8")
    files = ContextFiles()
    settings = _settings(tmp_path, assets_csv=csv_file)
    first = enrich(_event(), files.refresh(settings))
    assert first.principal.asset is not None and first.principal.asset.category == "web server"
    csv_file.write_text(ASSETS.replace("web server", "jump box"), encoding="utf-8")
    _touch_later(csv_file, 60)
    again = enrich(_event(), files.refresh(settings))
    assert again.principal.asset is not None and again.principal.asset.category == "jump box"


def test_skipped_asset_rows_are_logged_with_their_lines(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    rows = "".join(f"not-an-ip-{i},,Don,web,high\n" for i in range(25))
    csv_file = tmp_path / "assets.csv"
    csv_file.write_text(ASSETS + rows, encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="hunter_killer.enrich.context"):
        ContextFiles().refresh(_settings(tmp_path, assets_csv=csv_file))
    messages = [r.getMessage() for r in caplog.records]
    # The first 20 lines one by one, then a count, so a big mistake can't flood the log.
    assert len(messages) == 21, messages
    assert messages[0] == (
        "HK_ASSETS_CSV: line 3: 'not-an-ip-0' is not an IP address; this row is skipped"
    )
    assert messages[-1] == "HK_ASSETS_CSV: 5 more rows skipped"


def test_a_broken_asset_list_keeps_the_last_good_copy(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    csv_file = tmp_path / "assets.csv"
    csv_file.write_text(ASSETS, encoding="utf-8")
    files = ContextFiles()
    settings = _settings(tmp_path, assets_csv=csv_file)
    files.refresh(settings)
    csv_file.write_text("ip;hostname\n", encoding="utf-8")
    _touch_later(csv_file, 60)
    with caplog.at_level(logging.WARNING, logger="hunter_killer.enrich.context"):
        event = enrich(_event(), files.refresh(settings))
    assert event.principal.asset is not None
    (message,) = [r.getMessage() for r in caplog.records]
    assert message.startswith("HK_ASSETS_CSV: ") and "keeping the last good copy" in message
