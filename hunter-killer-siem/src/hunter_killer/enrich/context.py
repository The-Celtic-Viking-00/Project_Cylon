"""Keep the context files open and fresh: Phase 8, Block 8.1c.

Rules: docs/architecture.md, "Enrichment (Phase 8)".

The SIEM runs for weeks (`serve`, `watch`) while Don replaces the GeoIP files each month and edits
the asset list by hand. So each file is opened once and opened again when it changes. `refresh`
is called once per inbox pass: it looks at each file's size, change time and identity (device and
inode: a file replaced by a rename is a new file even with the same size and time), and reopens
only what changed. That costs one `stat` per file per pass.

A problem never stops ingest. A missing or broken file is one warning, repeated only when the
problem changes, and events go on without that context. If a good copy was loaded before, it is
kept: half a download copied over last month's file must not switch GeoIP off.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Generic, TypeVar

from maxminddb.reader import Reader

from hunter_killer.config import Settings
from hunter_killer.enrich.assets import Assets, add_assets, load_assets
from hunter_killer.enrich.files import ContextFileError
from hunter_killer.enrich.geoip import GeoIp, add_geo, open_database
from hunter_killer.udm import UdmEvent

log = logging.getLogger(__name__)

T = TypeVar("T")

# (device, inode, size, modified time in nanoseconds): any change means "open it again".
Signature = tuple[int, int, int, int]


@dataclass(frozen=True, slots=True)
class Credit:
    """One credit line a database licence asks for: text, then a link, as the licence words it."""

    before: str  # plain text before the link ("" for none)
    link_text: str
    url: str


# DB-IP Lite (CC BY 4.0) asks for "IP Geolocation by DB-IP" linked to its site; MaxMind's GeoLite2
# licence asks for this sentence with its address.
DBIP = Credit("", "IP Geolocation by DB-IP", "https://db-ip.com")
MAXMIND = Credit(
    "This product includes GeoLite2 data created by MaxMind, available from",
    "https://www.maxmind.com",
    "https://www.maxmind.com",
)


def credits_for(database_types: tuple[str | None, ...]) -> tuple[Credit, ...]:
    """The credit lines for these database types, each once, in order.

    The type is the database's own `database_type` text, matched as the vendors write it:
    DB-IP's start with "DBIP" (its ASN file also says "compat=GeoLite2-ASN", but it is DB-IP's
    data), MaxMind's with "GeoLite2". Any other database (Don's own) needs no credit.
    """
    found: list[Credit] = []
    for kind in database_types:
        if kind is None:
            continue
        credit = (
            DBIP if kind.startswith("DBIP") else MAXMIND if kind.startswith("GeoLite2") else None
        )
        if credit is not None and credit not in found:
            found.append(credit)
    return tuple(found)


@dataclass(frozen=True, slots=True)
class Enrichment:
    """What is open for one pass. Each part is None when it is off or never loaded."""

    geo: GeoIp | None = None
    assets: Assets | None = None  # Block 8.2b

    def apply(self, event: UdmEvent) -> UdmEvent:
        if self.geo is not None:
            event = add_geo(event, self.geo)
        if self.assets is not None:
            event = add_assets(event, self.assets)
        return event


class _Slot(Generic[T]):
    """One context file: what is loaded from it, and what was last said about it."""

    def __init__(self, setting: str, opener: Callable[[Path], T], describe: Callable[[T], str]):
        self.setting = setting  # such as "HK_GEOIP_DB", for the log lines
        self._open = opener
        self._describe = describe
        self.path: Path | None = None
        self.value: T | None = None
        self._loaded: Signature | None = None  # the file `value` came from
        self._problem: tuple[Signature | None, str] | None = None  # the last warning given

    def refresh(self, path: Path | None) -> T | None:
        if path != self.path:  # a new setting (or none): start over
            self.path, self.value, self._loaded, self._problem = path, None, None, None
        if path is None:
            return None
        try:
            info = os.stat(path)
        except OSError as exc:
            self._warn(None, f"{path} can't be read ({exc.strerror or exc})")
            return self.value
        signature = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        if signature == self._loaded:
            return self.value
        if self._problem is not None and self._problem[0] == signature:
            return self.value  # the same broken file as last time: already warned
        try:
            value = self._open(path)
        except ContextFileError as exc:
            self._warn(signature, str(exc))
            return self.value
        self.value, self._loaded, self._problem = value, signature, None
        log.info("%s: loaded %s (%s)", self.setting, path, self._describe(value))
        if isinstance(value, Assets):
            _report_skipped(self.setting, value.problems)
        return value

    def _warn(self, signature: Signature | None, reason: str) -> None:
        if self._problem == (signature, reason):
            return
        self._problem = (signature, reason)
        keeping = "keeping the last good copy" if self.value is not None else "going on without it"
        log.warning("%s: %s; %s", self.setting, reason, keeping)


# The most skipped asset rows logged one by one; the rest are counted, so a file of typos can't
# flood the log.
MAX_ROW_WARNINGS = 20


def _report_skipped(setting: str, problems: tuple[str, ...]) -> None:
    for problem in problems[:MAX_ROW_WARNINGS]:
        log.warning("%s: %s", setting, problem)
    if len(problems) > MAX_ROW_WARNINGS:
        log.warning("%s: %d more rows skipped", setting, len(problems) - MAX_ROW_WARNINGS)


def _describe_assets(assets: Assets) -> str:
    skipped = f", {len(assets.problems):,} skipped" if assets.problems else ""
    return f"{len(assets):,} assets{skipped}"


def _database_type(reader: Reader) -> str:
    kind = reader.metadata().database_type
    return kind if isinstance(kind, str) else "unknown type"


class ContextFiles:
    """The context files of one process, kept open between passes (see the module docstring)."""

    def __init__(self) -> None:
        self._city: _Slot[Reader] = _Slot("HK_GEOIP_DB", open_database, _database_type)
        self._asn: _Slot[Reader] = _Slot("HK_ASN_DB", open_database, _database_type)
        self._assets: _Slot[Assets] = _Slot("HK_ASSETS_CSV", load_assets, _describe_assets)
        self._geo: GeoIp | None = None
        self._readers: tuple[Reader | None, Reader | None] = (None, None)
        # Read by the web pages from another thread: one tuple, replaced whole, never changed.
        self.credits: tuple[Credit, ...] = ()

    def refresh(self, settings: Settings) -> Enrichment:
        """Open what changed since the last call, and return what is open now."""
        readers = (self._city.refresh(settings.geoip_db), self._asn.refresh(settings.asn_db))
        if readers != self._readers:  # build a new GeoIp only when a database changed
            self._readers = readers
            self._geo = None if readers == (None, None) else GeoIp(city=readers[0], asn=readers[1])
            self.credits = credits_for(self._geo.database_types) if self._geo else ()
        return Enrichment(geo=self._geo, assets=self._assets.refresh(settings.assets_csv))
