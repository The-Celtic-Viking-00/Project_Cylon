"""Settings for Hunter-Killer, loaded from environment variables (or a local `.env` file).

Why environment variables? They keep secrets and machine-specific values out of the code,
so the same code runs on any machine. Every setting is prefixed `HK_`,
for example `HK_DB_PATH=/data/hunter_killer.duckdb`.

Where a value comes from, strongest first: an environment variable, then a `.env` file in the
current folder, then the default below.

Each setting is added in the phase that first needs it (the table in `docs/architecture.md`).
Phase 1 added `HK_DB_PATH`; Phase 3 adds the inbox, archive and rejected folders, the two
inbox timings, the syslog time zone and the two size caps; Phase 4 adds the search results cap;
Phase 6 adds the web server's address and port, the search time limit and DuckDB's memory limit;
Phase 7 adds the syslog listener's address, port, rate cap and TCP connection cap; Phase 8 adds
the three optional context files (GeoIP, ASN, assets), the two retention ages and the backup folder
and count.

A bad value stops the SIEM at start-up with a message naming the setting, instead of failing
later in the middle of reading a file.
"""

import ipaddress
import zoneinfo
from pathlib import Path
from typing import Self

from pydantic import Field, ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_BYTES_PER_MB = 1024 * 1024
MAX_SEARCH_RESULTS = 100_000  # the largest HK_MAX_SEARCH_RESULTS allowed (P4-fix, Don 2026-12-11)

# Every exact time-zone name Python knows (598 on this Mac). Checking against this list, and not
# just trying ZoneInfo(name), matters: macOS's disk ignores letter case, so ZoneInfo("utc") works
# there but fails on Linux. An exact list refuses "utc" everywhere.
_TIME_ZONES = zoneinfo.available_timezones()

# The Phase 8 files that may be left out (then that enrichment is off).
_OPTIONAL_FILES = frozenset({"geoip_db", "asn_db", "assets_csv"})


class Settings(BaseSettings):
    # extra="forbid": an unknown name in `.env` (such as the typo HK_DB_PTH) is an error, instead
    # of being ignored while the SIEM quietly uses the default database.
    model_config = SettingsConfigDict(env_prefix="HK_", env_file=".env", extra="forbid")

    # The DuckDB database file. A relative path is relative to the folder the SIEM runs from.
    db_path: Path = Path("data/hunter_killer.duckdb")

    # --- Phase 3: reading files from the inbox --------------------------------------------------

    # Files arrive in <inbox_dir>/<LOG_TYPE>/. After reading, each one moves to archive_dir, or to
    # rejected_dir if it can't be read at all. Ingest creates the folders; settings never do.
    inbox_dir: Path = Path("data/inbox")
    archive_dir: Path = Path("data/archive")
    rejected_dir: Path = Path("data/rejected")

    # Field(gt=0) means "greater than 0", ge=0 "greater than or equal to 0". pydantic checks it.
    inbox_poll_seconds: int = Field(default=10, gt=0)  # `watch`: how often to look at the inbox
    inbox_settle_seconds: int = Field(default=5, ge=0)  # a file must be unchanged this long

    # Classic syslog lines have no time zone; this is the zone they were written in.
    syslog_tz: str = "UTC"

    max_record_bytes: int = Field(default=262_144, gt=0)  # one record (line or CloudTrail entry)
    max_file_mb: int = Field(default=100, gt=0)  # one file, measured after unzipping

    # --- Phase 4: search ------------------------------------------------------------------------

    # A search returns at most this many events, newest first (Block 4.8, Don, 2026-12-11). le= is
    # "less than or equal to": a huge cap would load every match into memory, and from 2^63-1 up
    # DuckDB's LIMIT can't even hold it (P4-fix, Don 2026-12-11: at most 100,000).
    max_search_results: int = Field(default=10_000, gt=0, le=MAX_SEARCH_RESULTS)

    # --- Phase 6: the web server (`serve`) -------------------------------------------------------

    # Only a loopback address (this machine): the server has no login, so it must never listen on
    # a network card (Don: 127.0.0.1 only). The check is `_loopback_only` below.
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1024, le=65535)  # 1024 and up need no admin rights
    # A search running longer than this is stopped (HTTP 504), so one heavy search can't stall it.
    search_timeout_seconds: int = Field(default=30, ge=1, le=300)
    # DuckDB's memory limit while `serve` runs, for the whole database (searches and ingest).
    db_memory_mb: int = Field(default=1024, ge=64, le=65536)

    # --- Phase 7: the syslog listener (`serve`, `listen`) ---------------------------------------

    # Loopback only, like the web server: the listener has no login, so on a network card anyone
    # could write log lines into the SIEM. A local rsyslog relays the lab's machines to it.
    syslog_host: str = "127.0.0.1"
    syslog_port: int = Field(default=5514, ge=1024, le=65535)  # UDP and TCP, the same number
    # Messages a second over UDP and TCP together; more are dropped and counted (a token bucket).
    syslog_rate: int = Field(default=1000, ge=1, le=100_000)
    syslog_max_connections: int = Field(default=32, ge=1, le=256)  # TCP connections at once

    # --- Phase 8: enrichment, retention and backups ---------------------------------------------

    # `Path | None = None`: the setting may be left out, and then it is None ("off"). The SIEM
    # runs without these files; with them, events gain GeoIP and asset fields as they come in.
    geoip_db: Path | None = None  # a city .mmdb file, such as DB-IP's dbip-city-lite
    asn_db: Path | None = None  # an ASN .mmdb file, such as DB-IP's dbip-asn-lite
    assets_csv: Path | None = None  # the hand-kept asset list (docs/architecture.md, Enrichment)

    # Ages in days, counted from when the SIEM ingested the event or archived the file.
    retention_days: int = Field(default=30, ge=1, le=3650)  # events, parse errors, ingest runs
    raw_retention_days: int = Field(default=90, ge=1, le=3650)  # archived and rejected files

    # EXPORT DATABASE writes a dated folder here; only the newest `backup_keep` are kept.
    backup_dir: Path = Path("data/backups")
    backup_keep: int = Field(default=7, ge=1, le=365)

    # --- Phase 5: detection rules (restored by Don, 2026-12-12) -----------------------------------

    # One YARA-L rule per `.yaral` file, directly in this folder (docs/udm-subset.md).
    rules_dir: Path = Path("rules")
    rule_interval_seconds: int = Field(default=60, ge=10, le=3600)  # `serve`: how often rules run
    # A live rule run reads new events in batches of at most this many (that match one of the
    # rule's filters), and at most this many around them for each event variable (the newest are
    # kept past it: a "partial" run). A retrohunt over more fails with an error. 25,000 is about
    # 160 MB per variable at the cap (P5-fix, Don's card; was 100,000).
    max_rule_events: int = Field(default=25_000, ge=1, le=1_000_000)

    # `mode="before"` runs this on the raw text, before it is turned into a Path. That matters:
    # Path("") quietly becomes Path("."), the current folder, so the check must see the text first.
    @field_validator("db_path", mode="before")
    @classmethod
    def _db_path_not_empty(cls, value: object) -> object:
        """Reject an empty or blank HK_DB_PATH: it names a folder, not a database file."""
        if isinstance(value, str) and not value.strip():
            raise ValueError("HK_DB_PATH is empty; give a database file path")
        return value

    # One check for all three folders. pydantic passes `info`; `info.field_name` says which one.
    @field_validator(
        "inbox_dir",
        "archive_dir",
        "rejected_dir",
        "backup_dir",
        "rules_dir",
        "geoip_db",
        "asn_db",
        "assets_csv",
        mode="before",
    )
    @classmethod
    def _folder_not_empty(cls, value: object, info: ValidationInfo) -> object:
        """Reject an empty or blank path: Path("") would quietly mean the current folder.

        For the optional files (GeoIP, ASN, assets) leaving the setting out turns them off, so a
        blank value is a mistake too, and the message says how to turn it off.
        """
        if isinstance(value, str) and not value.strip():
            name = info.field_name or "folder"  # always set for a field check; `or` pleases mypy
            if name in _OPTIONAL_FILES:
                raise ValueError(f"HK_{name.upper()} is empty; give a file path, or leave it out")
            raise ValueError(f"HK_{name.upper()} is empty; give a folder path")
        # A `.env` file can hold a NUL character (an environment variable can't). The operating
        # system cuts a path there, so refuse it now rather than when the file is first opened
        # (Block 8.0 review; the database path has the same check in storage.connect, P2-fix).
        if isinstance(value, str) and "\x00" in value:
            name = info.field_name or "path"
            raise ValueError(f"HK_{name.upper()} holds a NUL character; give a plain path")
        return value

    # One check for both addresses; `info.field_name` names the one being checked.
    @field_validator("api_host", "syslog_host")
    @classmethod
    def _loopback_only(cls, value: str, info: ValidationInfo) -> str:
        """Accept `localhost`, `::1` or an IPv4 loopback address (127.x.x.x), nothing else.

        Written forms that also mean this machine but complicate the Host check in Block 6.3 are
        refused too (Block 6.0 review): an IPv4-mapped `::ffff:127.0.0.1` and a scoped `::1%lo`.
        """
        if value in ("localhost", "::1"):
            return value
        try:
            # ip_address reads IPv4 and IPv6; it refuses names and anything with spaces.
            address = ipaddress.ip_address(value)
            loopback = address.version == 4 and address.is_loopback and str(address) == value
        except ValueError:
            loopback = False
        if not loopback:
            name = f"HK_{(info.field_name or 'host').upper()}"
            raise ValueError(
                f"{name} {value!r} is not a loopback address; it has no login, so it "
                "listens on this machine only (127.0.0.1, ::1 or localhost)"
            )
        return value

    @field_validator("syslog_tz")
    @classmethod
    def _known_time_zone(cls, value: str) -> str:
        """Accept only an exact name from Python's time-zone list, such as UTC or Europe/London."""
        if value not in _TIME_ZONES:
            raise ValueError(
                f"HK_SYSLOG_TZ {value!r} is not a time zone name "
                "(names are exact, such as UTC or Europe/London)"
            )
        return value

    # mode="after" runs once every single field has passed its own checks, so all values are here.
    # `Self` means "this same class": the validator hands back the finished settings object.
    @model_validator(mode="after")
    def _folders_apart(self) -> Self:
        """No two folders may be the same, and none may sit inside another.

        If the archive were the inbox (or inside it), every archived file would be read again on
        every pass. resolve() turns each path into its full form, so "data/../data/inbox" and
        "data/inbox" are seen as the same folder.
        """
        folders = [
            ("HK_INBOX_DIR", self.inbox_dir.resolve()),
            ("HK_ARCHIVE_DIR", self.archive_dir.resolve()),
            ("HK_REJECTED_DIR", self.rejected_dir.resolve()),
            # Phase 8: retention deletes old files in the archive and rejected folders, and backups
            # are pruned in their own folder, so none of these may hold another.
            ("HK_BACKUP_DIR", self.backup_dir.resolve()),
            # Phase 5: rules inside the archive would be deleted by retention; inside the inbox
            # they could be read as logs.
            ("HK_RULES_DIR", self.rules_dir.resolve()),
        ]
        for i, (name_a, path_a) in enumerate(folders):
            for name_b, path_b in folders[i + 1 :]:  # each pair once
                if path_a == path_b:
                    raise ValueError(f"{name_a} and {name_b} are the same folder ({path_a})")
                # `.parents` lists every folder above a path, so this is "b sits inside a".
                if path_a in path_b.parents:
                    raise ValueError(f"{name_b} is inside {name_a} ({path_b})")
                if path_b in path_a.parents:
                    raise ValueError(f"{name_a} is inside {name_b} ({path_a})")
        return self

    @model_validator(mode="after")
    def _record_fits_in_file(self) -> Self:
        """One record can't be bigger than the whole file it comes from."""
        file_bytes = self.max_file_mb * _BYTES_PER_MB
        if self.max_record_bytes > file_bytes:
            raise ValueError(
                f"HK_MAX_RECORD_BYTES ({self.max_record_bytes}) is larger than "
                f"HK_MAX_FILE_MB ({self.max_file_mb} MB = {file_bytes} bytes)"
            )
        return self

    @model_validator(mode="after")
    def _raw_outlives_events(self) -> Self:
        """`reprocess` re-reads the raw file of a stored event, so files must be kept as long."""
        if self.raw_retention_days < self.retention_days:
            raise ValueError(
                f"HK_RAW_RETENTION_DAYS ({self.raw_retention_days}) is less than "
                f"HK_RETENTION_DAYS ({self.retention_days}); raw files must be kept at least as "
                "long as their events"
            )
        return self

    @model_validator(mode="after")
    def _ports_apart(self) -> Self:
        """The listener and the web server both use TCP: they can't share a port number."""
        if self.syslog_port == self.api_port:
            raise ValueError(
                f"HK_SYSLOG_PORT and HK_API_PORT are both {self.api_port}; "
                "give them different ports"
            )
        return self


def get_settings() -> Settings:
    """Return the current settings. Call this instead of creating Settings() everywhere."""
    return Settings()
