"""Tests for GeoIP enrichment: Phase 8, Block 8.1b (`enrich/geoip.py`).

Rules: docs/architecture.md, "Enrichment (Phase 8)":

- Every public address in `principal.ip`, `src.ip` and `target.ip` gets one `ip_geo_artifact` entry
  on the same noun: `ip`, the English country, state and city, and the ASN digits and organization.
- An IPv4-mapped address (`::ffff:a.b.c.d`) is looked up as IPv4. The entry's `ip` is the address as
  the noun lists it.
- Private and special ranges are skipped from an explicit list, not with `is_global` (which would
  also skip the documentation ranges used here).
- An address with no answer gets no entry. Enrichment only adds: nothing a parser wrote changes.
- A database is read into memory, at most `MAX_DB_BYTES`; a missing, oversized or broken file is a
  `GeoIpError` with the path and the reason.

The expected values come from `tests/geoip_test_db.py`, written by hand.
"""

from __future__ import annotations

import logging
import os
import time
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import pytest
from geoip_test_db import write_asn, write_city, write_db

from hunter_killer.enrich.geoip import (
    MAX_DB_BYTES,
    GeoIp,
    GeoIpError,
    add_geo,
    is_public,
    open_database,
)
from hunter_killer.udm import EventType, LogType, UdmEvent, make_event_id


@pytest.fixture(scope="module")
def files(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    folder = tmp_path_factory.mktemp("geo")
    return write_city(folder / "city.mmdb"), write_asn(folder / "asn.mmdb")


@pytest.fixture(scope="module")
def geo(files: tuple[Path, Path]) -> GeoIp:
    city, asn = files
    return GeoIp(city=open_database(city), asn=open_database(asn))


def _event(**nouns: Any) -> UdmEvent:
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, "geo", 1),
                "event_type": EventType.GENERIC_EVENT,
                "event_timestamp": datetime(2026, 12, 12, tzinfo=UTC),
                "log_type": LogType.NIX_SYSTEM,
            },
            **nouns,
        }
    )


def _geo_of(event: UdmEvent, noun: str) -> list[dict[str, Any]]:
    found = getattr(event, noun)
    if found is None:
        return []
    return [g.model_dump(mode="json", exclude_none=True) for g in found.ip_geo_artifact]


BRISBANE = {
    "ip": "203.0.113.5",
    "location": {"country_or_region": "Australia", "state": "Queensland", "city": "Brisbane"},
    "network": {"asn": "64500", "organization_name": "Example Net"},
}


# --- which addresses are looked up ---------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    [
        "203.0.113.5",  # documentation ranges count as public here (is_global would skip them)
        "198.51.100.1",
        "192.0.2.1",
        "8.8.8.8",
        "100.63.255.255",  # just below the carrier-grade NAT range
        "100.128.0.0",  # just above it
        "172.15.255.255",  # just below 172.16.0.0/12
        "172.32.0.0",  # just above it
        "2001:db8:1::5",
        "2606:4700::1111",
        "::ffff:203.0.113.5",  # mapped: the IPv4 address inside decides
    ],
)
def test_public_addresses_are_looked_up(address: str) -> None:
    assert is_public(ip_address(address))


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.1",  # RFC 1918
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "127.0.0.1",  # loopback
        "127.255.255.254",
        "169.254.169.254",  # link-local (the cloud metadata address)
        "100.64.0.1",  # carrier-grade NAT
        "100.127.255.255",
        "0.0.0.0",  # noqa: S104 (a test value, not a bind address): unspecified
        "0.1.2.3",
        "224.0.0.1",  # multicast
        "239.255.255.250",
        "240.0.0.1",  # reserved
        "255.255.255.255",  # broadcast
        "::",  # IPv6 unspecified
        "::1",  # IPv6 loopback
        "fe80::1",  # IPv6 link-local
        "fc00::1",  # unique local (ULA)
        "fd12:3456::1",
        "ff02::1",  # IPv6 multicast
        "::ffff:10.0.0.1",  # mapped private stays private
        "::ffff:127.0.0.1",
    ],
)
def test_private_and_special_addresses_are_skipped(address: str) -> None:
    assert not is_public(ip_address(address))


# --- one lookup ----------------------------------------------------------------------------------


def test_a_full_answer_fills_every_field(geo: GeoIp) -> None:
    entry = geo.lookup(ip_address("203.0.113.5"))
    assert entry is not None
    assert entry.model_dump(mode="json", exclude_none=True) == BRISBANE


def test_ipv6_is_looked_up_too(geo: GeoIp) -> None:
    entry = geo.lookup(ip_address("2001:db8:1::99"))
    assert entry is not None
    # The first subdivision is the state; English names only.
    assert entry.model_dump(mode="json", exclude_none=True) == {
        "ip": "2001:db8:1::99",
        "location": {"country_or_region": "Germany", "state": "Land Berlin", "city": "Berlin"},
        "network": {"asn": "64501", "organization_name": "Example Six"},
    }


def test_a_country_only_answer_leaves_the_rest_out(geo: GeoIp) -> None:
    entry = geo.lookup(ip_address("198.51.100.7"))
    assert entry is not None
    # The ASN record there holds an impossible AS number and a number for the organization:
    # both are left out, and the good country is still kept.
    assert entry.model_dump(mode="json", exclude_none=True) == {
        "ip": "198.51.100.7",
        "location": {"country_or_region": "Netherlands"},
    }


def test_odd_values_are_left_out_and_long_names_are_cut(geo: GeoIp) -> None:
    entry = geo.lookup(ip_address("192.0.2.1"))
    assert entry is not None
    # country name 123 is not text; subdivisions is not a list; the city is cut to 256; the AS
    # number True is not a number, but the organization beside it is kept.
    assert entry.model_dump(mode="json", exclude_none=True) == {
        "ip": "192.0.2.1",
        "location": {"city": "C" * 256},
        "network": {"organization_name": "Bool Net"},
    }


def test_an_empty_english_name_gives_nothing(geo: GeoIp) -> None:
    assert geo.lookup(ip_address("192.0.2.200")) is None


def test_an_address_in_neither_database_gives_nothing(geo: GeoIp) -> None:
    assert geo.lookup(ip_address("8.8.8.8")) is None


def test_a_mapped_address_is_looked_up_as_ipv4_and_keeps_its_own_form(geo: GeoIp) -> None:
    entry = geo.lookup(ip_address("::ffff:203.0.113.5"))
    assert entry is not None
    # str() of a mapped address differs between Python versions (3.13 writes the dotted form).
    mapped = str(ip_address("::ffff:203.0.113.5"))
    assert entry.model_dump(mode="json", exclude_none=True) == {**BRISBANE, "ip": mapped}


def test_a_private_address_is_never_looked_up(geo: GeoIp) -> None:
    # The test database has an answer for 10.0.0.0/8, 100.64.0.0/10 and fc00::/7.
    for address in ("10.1.2.3", "100.64.0.9", "fd00::1"):
        assert geo.lookup(ip_address(address)) is None


def test_either_database_alone_works(files: tuple[Path, Path]) -> None:
    city, asn = files
    only_city = GeoIp(city=open_database(city), asn=None)
    only_asn = GeoIp(city=None, asn=open_database(asn))
    entry = only_city.lookup(ip_address("203.0.113.5"))
    assert entry is not None and entry.network is None
    assert entry.location is not None and entry.location.city == "Brisbane"
    entry = only_asn.lookup(ip_address("203.0.113.5"))
    assert entry is not None and entry.location is None
    assert entry.network is not None and entry.network.asn == "64500"
    assert GeoIp(city=None, asn=None).lookup(ip_address("203.0.113.5")) is None


def test_an_ipv6_address_in_an_ipv4_only_database_is_skipped_quietly(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from mmdb_writer import MMDBWriter  # type: ignore[import-untyped]
    from netaddr import IPSet  # type: ignore[import-untyped]

    writer = MMDBWriter(ip_version=4, database_type="DBIP-Country-Lite")
    writer.insert_network(IPSet(["203.0.113.0/24"]), {"country": {"names": {"en": "Four"}}})
    writer.to_db_file(str(tmp_path / "v4.mmdb"))
    geo = GeoIp(city=open_database(tmp_path / "v4.mmdb"), asn=None)
    with caplog.at_level(logging.WARNING):
        assert geo.lookup(ip_address("2001:db8:1::1")) is None
        entry = geo.lookup(ip_address("203.0.113.1"))
    assert entry is not None and entry.location is not None
    assert entry.location.country_or_region == "Four"
    assert caplog.records == []


def test_the_database_types_are_reported(geo: GeoIp) -> None:
    # 8.1c picks the credit line from these.
    assert geo.database_types == ("DBIP-City-Lite", "DBIP-ASN-Lite (compat=GeoLite2-ASN)")


# --- a whole event -------------------------------------------------------------------------------


def test_principal_src_and_target_are_enriched_but_not_observer(geo: GeoIp) -> None:
    event = _event(
        principal={"ip": ["203.0.113.5", "10.0.0.1"]},
        src={"ip": ["2001:db8:1::99"]},
        target={"ip": ["198.51.100.7", "8.8.8.8"]},
        observer={"ip": ["203.0.113.6"]},
    )
    enriched = add_geo(event, geo)
    assert _geo_of(enriched, "principal") == [BRISBANE]
    assert [g["ip"] for g in _geo_of(enriched, "src")] == ["2001:db8:1::99"]
    assert [g["ip"] for g in _geo_of(enriched, "target")] == ["198.51.100.7"]
    assert _geo_of(enriched, "observer") == []


def test_nothing_the_parser_wrote_changes(geo: GeoIp) -> None:
    event = _event(
        principal={
            "hostname": "h",
            "ip": ["203.0.113.5"],
            "location": {"name": "us-east-2"},
            # A parser-made entry (none do today) is kept as it is, and its address is not
            # looked up again.
            "ip_geo_artifact": [{"ip": "203.0.113.5", "location": {"country_or_region": "Mars"}}],
        },
        target={"ip": ["198.51.100.7"]},
        additional={"k": "v"},
    )
    enriched = add_geo(event, geo)
    assert enriched.principal.ip_geo_artifact == event.principal.ip_geo_artifact
    before = event.model_dump(mode="json")
    after = enriched.model_dump(mode="json")
    assert after["target"].pop("ip_geo_artifact") == [
        {
            "ip": "198.51.100.7",
            "location": {
                "name": None,
                "country_or_region": "Netherlands",
                "state": None,
                "city": None,
            },
            "network": None,
        }
    ]
    before["target"].pop("ip_geo_artifact")
    assert after == before
    # The event passed in is not changed either.
    assert event.target.ip_geo_artifact == []


def test_a_repeated_address_gets_one_entry(geo: GeoIp) -> None:
    event = _event(principal={"ip": ["203.0.113.5", "203.0.113.5"]})
    assert _geo_of(add_geo(event, geo), "principal") == [BRISBANE]


def test_an_event_with_no_public_address_comes_back_unchanged(geo: GeoIp) -> None:
    event = _event(principal={"ip": ["10.0.0.1"]}, target={"ip": ["127.0.0.1"]})
    assert add_geo(event, geo) == event


def test_the_enriched_event_is_still_a_valid_event(geo: GeoIp) -> None:
    event = _event(principal={"ip": ["203.0.113.5"]}, src={"ip": ["::ffff:203.0.113.5"]})
    enriched = add_geo(event, geo)
    assert UdmEvent.model_validate_json(enriched.model_dump_json()) == enriched


# --- opening a database --------------------------------------------------------------------------


def test_a_missing_file_is_a_clear_error(tmp_path: Path) -> None:
    with pytest.raises(GeoIpError, match=r"nope\.mmdb.*(no such file|not found)"):
        open_database(tmp_path / "nope.mmdb")


def test_a_folder_is_a_clear_error(tmp_path: Path) -> None:
    with pytest.raises(GeoIpError, match="not a regular file"):
        open_database(tmp_path)


def test_a_device_is_not_a_database() -> None:
    with pytest.raises(GeoIpError, match="not a regular file"):
        open_database(Path("/dev/null"))


def test_a_named_pipe_is_refused_without_waiting(tmp_path: Path) -> None:
    # Opening a pipe for reading waits until something writes to it, so a setting that names one
    # would hang the SIEM at start. It is opened without waiting and refused (Block 8.1b review).
    pipe = tmp_path / "geo.mmdb"
    os.mkfifo(pipe)
    started = time.monotonic()
    with pytest.raises(GeoIpError, match="not a regular file"):
        open_database(pipe)
    assert time.monotonic() - started < 5


def test_a_file_that_is_not_a_database_is_a_clear_error(tmp_path: Path) -> None:
    path = tmp_path / "junk.mmdb"
    path.write_bytes(b"not a maxmind database\n" * 10)
    with pytest.raises(GeoIpError, match=r"junk\.mmdb.*not a valid \.mmdb"):
        open_database(path)


def test_an_empty_file_is_a_clear_error(tmp_path: Path) -> None:
    path = tmp_path / "empty.mmdb"
    path.write_bytes(b"")
    with pytest.raises(GeoIpError, match="not a valid .mmdb"):
        open_database(path)


def test_a_file_bigger_than_the_cap_is_refused(files: tuple[Path, Path]) -> None:
    city, _ = files
    size = city.stat().st_size
    with pytest.raises(GeoIpError, match=f"larger than {size - 1:,} bytes"):
        open_database(city, max_bytes=size - 1)
    assert open_database(city, max_bytes=size) is not None


def test_the_default_cap_fits_the_real_lite_databases() -> None:
    # DB-IP City Lite is about 130 MB today; the cap leaves room to grow.
    assert MAX_DB_BYTES == 512 * 1024 * 1024


def test_a_database_is_read_into_memory_so_replacing_the_file_is_safe(tmp_path: Path) -> None:
    # A memory-mapped file that is overwritten in place can crash the whole process (SIGBUS).
    # Read into memory, the open database keeps answering from what it read.
    path = write_city(tmp_path / "city.mmdb")
    geo = GeoIp(city=open_database(path), asn=None)
    path.write_bytes(b"")  # the file is cut to nothing while the database is open
    entry = geo.lookup(ip_address("203.0.113.5"))
    assert entry is not None and entry.location is not None
    assert entry.location.city == "Brisbane"


def test_a_database_written_by_hand_with_a_bad_record_does_not_stop_the_event(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # A record whose `country` is text, not a map: the lookup gives what it can, never an error.
    path = write_db(tmp_path / "odd.mmdb", {"203.0.113.0/24": {"country": "AU"}}, "X")
    geo = GeoIp(city=open_database(path), asn=None)
    assert geo.lookup(ip_address("203.0.113.5")) is None


class _BrokenReader:
    """Stands in for a database whose lookups fail (a damaged file found only at lookup time)."""

    class _Meta:
        ip_version = 6
        database_type = "Broken"

    calls = 0

    def metadata(self) -> _BrokenReader._Meta:
        return self._Meta()

    def get(self, address: object) -> object:
        self.calls += 1
        raise RuntimeError("damaged search tree")


def test_a_failing_lookup_gives_nothing_and_warns_once(caplog: pytest.LogCaptureFixture) -> None:
    reader = _BrokenReader()
    geo = GeoIp(city=reader, asn=None)  # type: ignore[arg-type]
    with caplog.at_level(logging.WARNING, logger="hunter_killer.enrich.geoip"):
        assert geo.lookup(ip_address("203.0.113.5")) is None
        assert geo.lookup(ip_address("203.0.113.6")) is None
    assert reader.calls == 2
    warnings = [r.getMessage() for r in caplog.records]
    assert warnings == ["GeoIP lookup failed (RuntimeError); events go on without it"]
