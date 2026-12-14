"""Tiny GeoIP test databases, written by hand for the Phase 8 tests (never a real database).

`mmdb-writer` (a dev-only library) writes `.mmdb` files in the same format as DB-IP Lite and MaxMind
GeoLite2, so the SIEM reads them exactly as it would read the real files. Every value here is made
up and uses the documentation address ranges (RFC 5737 and RFC 3849), so a test answer can only
come from these files.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from mmdb_writer import MMDBWriter  # type: ignore[import-untyped]
from netaddr import IPSet  # type: ignore[import-untyped]


def _names(english: str) -> dict[str, str]:
    # Two languages, so a test can prove the SIEM keeps the English one.
    return {"en": english, "de": f"{english} (de)"}


# address block: city record, in the shape DB-IP Lite and GeoLite2 City use
CITY: dict[str, dict[str, Any]] = {
    "203.0.113.0/24": {
        "country": {"iso_code": "AU", "names": _names("Australia")},
        "subdivisions": [{"names": _names("Queensland")}],
        "city": {"names": _names("Brisbane")},
    },
    # Only a country: no state or city.
    "198.51.100.0/24": {"country": {"iso_code": "NL", "names": _names("Netherlands")}},
    "2001:db8:1::/48": {
        "country": {"names": _names("Germany")},
        "subdivisions": [{"names": _names("Land Berlin")}, {"names": _names("Second")}],
        "city": {"names": _names("Berlin")},
    },
    # Private and special ranges are never looked up, even when a database has them.
    "10.0.0.0/8": {"country": {"names": _names("Private Land")}},
    "100.64.0.0/10": {"country": {"names": _names("Carrier Land")}},
    "fc00::/7": {"country": {"names": _names("Local Land")}},
    # Odd values: a number where a name belongs, a very long city name, a list for a map.
    "192.0.2.0/25": {
        "country": {"names": {"en": 123}},
        "subdivisions": {"names": _names("not a list")},
        "city": {"names": _names("C" * 1000)},
    },
    # An empty English name and a German one: nothing English to keep.
    "192.0.2.128/25": {"country": {"names": {"de": "Nur Deutsch", "en": ""}}},
}

# address block: ASN record, in the shape DB-IP ASN Lite and GeoLite2 ASN use
ASN: dict[str, dict[str, Any]] = {
    "203.0.113.0/24": {
        "autonomous_system_number": 64500,
        "autonomous_system_organization": "Example Net",
    },
    "2001:db8:1::/48": {
        "autonomous_system_number": 64501,
        "autonomous_system_organization": "Example Six",
    },
    # An AS number too big to be real, and an organization that is not text.
    "198.51.100.0/24": {"autonomous_system_number": 2**40, "autonomous_system_organization": 7},
    # True is not an AS number (Python counts it as the number 1).
    "192.0.2.0/25": {
        "autonomous_system_number": True,
        "autonomous_system_organization": "Bool Net",
    },
}


def write_db(path: Path, records: dict[str, dict[str, Any]], database_type: str) -> Path:
    """Write `records` (address block -> record) to an IPv6 `.mmdb` that also answers IPv4."""
    writer = MMDBWriter(
        ip_version=6,
        database_type=database_type,
        languages=["en", "de"],
        description={"en": "Hunter-Killer test database", "de": "Testdatenbank"},
        ipv4_compatible=True,
    )
    for block, record in records.items():
        writer.insert_network(IPSet([block]), record)
    writer.to_db_file(str(path))
    return path


def write_city(path: Path, database_type: str = "DBIP-City-Lite") -> Path:
    return write_db(path, CITY, database_type)


def write_asn(path: Path, database_type: str = "DBIP-ASN-Lite (compat=GeoLite2-ASN)") -> Path:
    return write_db(path, ASN, database_type)
