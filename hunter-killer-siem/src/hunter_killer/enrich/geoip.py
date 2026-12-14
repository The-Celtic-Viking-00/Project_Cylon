"""GeoIP enrichment: where a public IP address is, and who holds it. Phase 8, Block 8.1b.

Rules: docs/architecture.md, "Enrichment (Phase 8)"; docs/udm-subset.md, "Nouns".

What it does
------------
For every public address in `principal.ip`, `src.ip` and `target.ip`, look the address up in two
local files and add one `ip_geo_artifact` entry to the same noun:

- a **city** database (`HK_GEOIP_DB`, such as DB-IP's free "IP to City Lite"): country, state and
  city, in English;
- an **ASN** database (`HK_ASN_DB`, such as "IP to ASN Lite"): the autonomous system number (the
  network that announces the address on the internet) and the organization that holds it.

Both are `.mmdb` files, the MaxMind DB format that DB-IP and MaxMind both publish, read with the
`maxminddb` library. Nothing is fetched over the network.

Why read the whole file into memory
-----------------------------------
The library can also "memory-map" a file: the operating system shows the file as memory and reads
pages as they are touched. That is fast, but if the file is overwritten in place while it is mapped
(say, by copying next month's download over it), touching a page that is gone kills the whole
process with a SIGBUS signal: no exception, no log line. Reading the file into memory once costs
about its size in RAM (about 130 MB for DB-IP City Lite) and makes a replaced file harmless.

Values from the database are checked one by one: a name must be text (and is cut to 256
characters), an AS number a whole number from 0 to 4,294,967,295. Anything else is left out, so a
damaged or odd database can only give less context, never a broken event.
"""

from __future__ import annotations

import io
import logging
from collections.abc import Iterable, Mapping
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_network
from pathlib import Path

import maxminddb
from maxminddb.reader import Reader

from hunter_killer.enrich.files import ContextFileError, read_capped
from hunter_killer.udm import UdmEvent
from hunter_killer.udm.models import GeoNetwork, IpGeoArtifact, Location, Noun

log = logging.getLogger(__name__)

# The largest database file read into memory. DB-IP City Lite is about 130 MB (2026).
MAX_DB_BYTES = 512 * 1024 * 1024
# The longest name kept from a database; a longer one is cut.
MAX_NAME = 256
# The largest AS number there can be: AS numbers are 32-bit (RFC 6793).
MAX_ASN = 2**32 - 1

# The nouns that are enriched. `observer` is the sensor that saw the event, almost always one of
# our own machines, so it is left alone.
NOUNS = ("principal", "src", "target")

# Address ranges that are never looked up: they are not on the public internet, so a database
# answer for them would be wrong or meaningless. An explicit list, not `ip.is_global`: is_global
# also says no to the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
# 2001:db8::/32) that every sample and test uses, which would make GeoIP untestable.
_NOT_PUBLIC: tuple[IPv4Network | IPv6Network, ...] = tuple(
    ip_network(block)
    for block in (
        "0.0.0.0/8",  # "this network", including the unspecified 0.0.0.0
        "10.0.0.0/8",  # private (RFC 1918)
        "100.64.0.0/10",  # carrier-grade NAT (RFC 6598)
        "127.0.0.0/8",  # loopback
        "169.254.0.0/16",  # link-local
        "172.16.0.0/12",  # private (RFC 1918)
        "192.168.0.0/16",  # private (RFC 1918)
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved, including the broadcast address 255.255.255.255
        "::/128",  # unspecified
        "::1/128",  # loopback
        "fe80::/10",  # link-local
        "fc00::/7",  # unique local (ULA), IPv6's private range
        "ff00::/8",  # multicast
    )
)


class GeoIpError(ContextFileError):
    """A GeoIP database could not be opened. The message names the file and the reason."""


def open_database(path: Path, max_bytes: int = MAX_DB_BYTES) -> Reader:
    """Read the `.mmdb` file at `path` into memory and return a reader for it.

    Raises `GeoIpError` if the file is missing, not a regular file, larger than `max_bytes`, or
    not a valid `.mmdb` file.
    """
    data = read_capped(path, max_bytes, GeoIpError)
    try:
        # MODE_FD reads a file object into memory: the pure-Python reader, never a memory map.
        return Reader(io.BytesIO(data), maxminddb.MODE_FD)
    except Exception as exc:  # the library raises several types for a damaged file
        raise GeoIpError(f"{path} is not a valid .mmdb file ({type(exc).__name__})") from None


def is_public(address: IPv4Address | IPv6Address) -> bool:
    """True if `address` is worth looking up: not in a private or special range.

    An IPv4-mapped IPv6 address (`::ffff:10.0.0.1`) is judged by the IPv4 address inside it.
    """
    address = _as_looked_up(address)
    return not any(address in block for block in _NOT_PUBLIC)


def _as_looked_up(address: IPv4Address | IPv6Address) -> IPv4Address | IPv6Address:
    """The form that is looked up: the IPv4 address inside an IPv4-mapped one, else itself."""
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


class GeoIp:
    """The open city and ASN databases. Either may be None (that lookup is off)."""

    def __init__(self, city: Reader | None, asn: Reader | None) -> None:
        self._city = city
        self._asn = asn
        self._warned = False  # one warning per GeoIp, so a broken database can't flood the log

    @property
    def database_types(self) -> tuple[str | None, str | None]:
        """Each database's own `database_type` text (city, ASN), such as "DBIP-City-Lite"."""
        return (_database_type(self._city), _database_type(self._asn))

    def lookup(self, address: IPv4Address | IPv6Address) -> IpGeoArtifact | None:
        """One `ip_geo_artifact` entry for `address`, or None (private, or no answer)."""
        if not is_public(address):
            return None
        looked_up = _as_looked_up(address)
        location = _location(self._record(self._city, looked_up))
        network = _network(self._record(self._asn, looked_up))
        if location is None and network is None:
            return None
        return IpGeoArtifact(ip=address, location=location, network=network)

    def _record(self, reader: Reader | None, address: IPv4Address | IPv6Address) -> object:
        """The database's record for `address`, or None. A lookup never raises."""
        if reader is None:
            return None
        # An IPv4-only database has no IPv6 addresses: skip quietly (it would raise ValueError).
        if address.version == 6 and reader.metadata().ip_version == 4:
            return None
        try:
            return reader.get(address)
        except Exception as exc:  # a damaged database: the event goes on without this context
            if not self._warned:
                self._warned = True
                log.warning("GeoIP lookup failed (%s); events go on without it", type(exc).__name__)
            return None


def _database_type(reader: Reader | None) -> str | None:
    if reader is None:
        return None
    kind = reader.metadata().database_type
    return kind if isinstance(kind, str) else None


def _english(part: object) -> str | None:
    """`part["names"]["en"]` if every step is the right type, cut to MAX_NAME characters."""
    if not isinstance(part, Mapping):
        return None
    names = part.get("names")
    if not isinstance(names, Mapping):
        return None
    name = names.get("en")
    if not isinstance(name, str) or not name:
        return None
    return name[:MAX_NAME]


def _location(record: object) -> Location | None:
    if not isinstance(record, Mapping):
        return None
    subdivisions = record.get("subdivisions")
    # The first subdivision is the largest one (a state or province), as both formats document.
    state = _english(subdivisions[0]) if isinstance(subdivisions, list) and subdivisions else None
    country = _english(record.get("country"))
    city = _english(record.get("city"))
    if country is None and state is None and city is None:
        return None
    return Location(country_or_region=country, state=state, city=city)


def _network(record: object) -> GeoNetwork | None:
    if not isinstance(record, Mapping):
        return None
    number = record.get("autonomous_system_number")
    # bool is a kind of int in Python, so it is refused by name.
    asn = (
        str(number)
        if isinstance(number, int) and not isinstance(number, bool) and 0 <= number <= MAX_ASN
        else None
    )
    organization = record.get("autonomous_system_organization")
    name = organization[:MAX_NAME] if isinstance(organization, str) and organization else None
    if asn is None and name is None:
        return None
    return GeoNetwork(asn=asn, organization_name=name)


def add_geo(event: UdmEvent, geo: GeoIp) -> UdmEvent:
    """A copy of `event` with an `ip_geo_artifact` entry for each public address it names.

    Only adds: an address that already has an entry on that noun is not looked up again, and every
    other value stays as it was. The event passed in is not changed.
    """
    changes: dict[str, Noun] = {}
    for name in NOUNS:
        noun = getattr(event, name)
        if noun is None:
            continue
        added = _entries(noun, geo)
        if added:
            # model_copy(update=...) makes a new noun with only this field replaced.
            changes[name] = noun.model_copy(
                update={"ip_geo_artifact": [*noun.ip_geo_artifact, *added]}
            )
    if not changes:
        return event
    return event.model_copy(update=changes)


def _entries(noun: Noun, geo: GeoIp) -> list[IpGeoArtifact]:
    have = {entry.ip for entry in noun.ip_geo_artifact if entry.ip is not None}
    found: list[IpGeoArtifact] = []
    for address in _unique(noun.ip):
        if address in have:
            continue
        entry = geo.lookup(address)
        if entry is not None:
            found.append(entry)
    return found


def _unique(addresses: Iterable[IPv4Address | IPv6Address]) -> list[IPv4Address | IPv6Address]:
    """The addresses in their first order, each once."""
    return list(dict.fromkeys(addresses))
