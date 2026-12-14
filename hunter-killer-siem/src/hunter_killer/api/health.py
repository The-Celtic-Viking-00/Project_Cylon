"""Ingestion health: what each log source has delivered lately. Phase 6, Block 6.2.

Rules: docs/build-plan.md, Phase 6, Block 6.2; docs/architecture.md, "Health".

Google SecOps has an ingestion-health view: for each log type, is data arriving, how much, and
does it parse? This is the same idea, in words and numbers, with **no alerts** (Don, 2026-12-11):

- **status:** "no data yet" (nothing ever read), "receiving" (something read in the last 24 hours)
  or "quiet" (nothing for 24 hours). A quiet source is the classic "missing data" problem.
- **events and parse errors in the last 24 hours:** a source that sends lines we can't read shows
  up as parse errors, not as silence.
- **GENERIC_EVENT share:** events the parser stored but could not name more exactly.
- **newest event and lag:** newest ingest time minus newest event time. A big lag means events
  arrive late (or a clock is wrong); a negative lag means an event dated in the future.
- **future events:** dated more than 5 minutes after `now`: a wrong clock or a bad time zone.
- **waiting files:** regular files still in the log type's inbox folder.

Every query goes through the reader's `query()`: one SELECT with `?` values, always rolled back.
The clock is a parameter (`now`), so tests freeze it.
"""

from __future__ import annotations

import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import duckdb
from pydantic import BaseModel, ConfigDict

from hunter_killer.runner import INGESTIBLE
from hunter_killer.storage.reader import query
from hunter_killer.udm import LogType

WINDOW = timedelta(hours=24)  # "the last 24 hours"
FUTURE_MARGIN = timedelta(minutes=5)  # clocks drift a little; more than this is "in the future"
RECENT_RUNS = 20
WAITING_CAP = 10_000  # stop counting inbox files here, so a flooded inbox can't slow the page

Status = Literal["no data yet", "receiving", "quiet"]

# The only names that may become an inbox folder path. A log type name read from the database is
# text like any other: "../x" or "/" would walk outside the inbox (Block 6.2 review).
_FOLDER_NAMES = frozenset(t.value for t in LogType)


class LogTypeHealth(BaseModel):
    """One row of the health view: one log type."""

    # frozen: a finished report can't be changed by mistake; extra="forbid": no stray fields.
    model_config = ConfigDict(frozen=True, extra="forbid")

    log_type: str
    status: Status
    last_ingested: datetime | None  # the newest file read or event ingested, whichever is later
    age_seconds: int | None  # how long ago that was
    events_24h: int
    parse_errors_24h: int
    generic_share_24h: float | None  # None when no events came in the window (no 0 / 0)
    newest_event: datetime | None
    lag_seconds: int | None
    future_events: int
    waiting_files: int


class RunRecord(BaseModel):
    """One file read, from `ingest_runs`."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_file: str
    original_name: str
    log_type: str
    finished_at: datetime
    records_read: int
    stored: int
    duplicates: int
    failed: int
    skipped: int
    status: str
    reason: str | None


class HealthReport(BaseModel):
    """The whole health view, as the API returns it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    generated_at: datetime
    log_types: list[LogTypeHealth]
    recent_runs: list[RunRecord]


# Fixed SQL text: the only outside values are the times, passed as `?`.
_EVENTS = """
    SELECT log_type,
           count(*) FILTER (WHERE ingested_timestamp >= ?) AS events_24h,
           count(*) FILTER (WHERE ingested_timestamp >= ? AND event_type = 'GENERIC_EVENT')
               AS generic_24h,
           count(*) FILTER (WHERE event_timestamp > ?) AS future_events,
           max(event_timestamp) AS newest_event,
           max(ingested_timestamp) AS newest_ingest
    FROM events GROUP BY log_type
"""
_ERRORS = (
    "SELECT log_type, count(*) AS errors FROM parse_errors WHERE received_at >= ? GROUP BY log_type"
)
_RUNS = "SELECT log_type, max(finished_at) AS last_run FROM ingest_runs GROUP BY log_type"
_RECENT = """
    SELECT source_file, original_name, log_type, finished_at, records_read, stored, duplicates,
           failed, skipped, status, reason
    FROM ingest_runs ORDER BY run_id DESC LIMIT ?
"""


def ingestion_health(
    con: duckdb.DuckDBPyConnection, *, inbox_dir: Path, now: datetime
) -> HealthReport:
    """The health view as of `now` (a time with a zone). Reads only; never creates a folder."""
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("now must be a datetime with a time zone")
    try:
        now = now.astimezone(UTC)
        since = now - WINDOW
        ahead = now + FUTURE_MARGIN
    except OverflowError:  # 0001-01-01 minus a day has no date (Block 6.2 review)
        raise ValueError("now is too near the edge of the calendar") from None
    # {row["log_type"]: row} turns each list of rows into a lookup by log type.
    events = {row["log_type"]: row for row in query(con, _EVENTS, [since, since, ahead])}
    errors = {row["log_type"]: row["errors"] for row in query(con, _ERRORS, [since])}
    runs = {row["log_type"]: row["last_run"] for row in query(con, _RUNS)}
    # Every log type the SIEM reads, plus any other one the database holds; `|` joins two sets.
    names = {str(t) for t in INGESTIBLE} | set(events) | set(errors) | set(runs)
    rows = [
        _row(name, events.get(name), errors.get(name, 0), runs.get(name), inbox_dir, now)
        for name in sorted(names)
    ]
    recent = [
        RunRecord(**{**row, "finished_at": _utc(row["finished_at"])})
        for row in query(con, _RECENT, [RECENT_RUNS])
    ]
    return HealthReport(generated_at=now, log_types=rows, recent_runs=recent)


def _row(
    name: str,
    events: dict[str, Any] | None,
    errors: int,
    last_run: datetime | None,
    inbox_dir: Path,
    now: datetime,
) -> LogTypeHealth:
    newest_ingest = events["newest_ingest"] if events else None
    newest_event = events["newest_event"] if events else None
    # max() of the times that exist; the `default` covers "neither exists".
    last = max((t for t in (last_run, newest_ingest) if t is not None), default=None)
    status: Status
    if last is None:
        status = "no data yet"
    elif now - last <= WINDOW:
        status = "receiving"
    else:
        status = "quiet"
    in_window = events["events_24h"] if events else 0
    return LogTypeHealth(
        log_type=name,
        status=status,
        last_ingested=_utc(last),
        age_seconds=_seconds(now - last) if last is not None else None,
        events_24h=in_window,
        parse_errors_24h=errors,
        generic_share_24h=(events["generic_24h"] / in_window) if events and in_window else None,
        newest_event=_utc(newest_event),
        lag_seconds=(
            _seconds(newest_ingest - newest_event)
            if newest_ingest is not None and newest_event is not None
            else None
        ),
        future_events=events["future_events"] if events else 0,
        waiting_files=_waiting(inbox_dir / name) if name in _FOLDER_NAMES else 0,
    )


def _utc(moment: datetime | None) -> datetime | None:
    return moment.astimezone(UTC) if moment is not None else None


def _seconds(span: timedelta) -> int:
    # // is whole-number division that rounds down, so 1.9 seconds is 1 and -0.1 is -1.
    return int(span.total_seconds() // 1)


def _waiting(folder: Path) -> int:
    """Regular files below `folder`, as the runner would read them: no hidden names, no links."""
    if folder.is_symlink() or not folder.is_dir():
        return 0
    count = 0
    for here, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for name in files:
            if name.startswith("."):
                continue
            try:
                # lstat looks at the entry itself, never at what a link points to.
                mode = os.lstat(os.path.join(here, name)).st_mode
            except OSError:  # gone since the folder was listed
                continue
            if stat.S_ISREG(mode):
                count += 1
                if count >= WAITING_CAP:
                    return count
    return count
