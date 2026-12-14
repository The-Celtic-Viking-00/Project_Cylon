"""Run one UDM Search over the database. Phase 4, Block 4.8.

Rules: docs/architecture.md, "Time in searches"; docs/udm-subset.md, "Results".

    result = search(con, 'principal.ip = "203.0.113.5"', start, end)
    result.events   # UdmEvent objects, newest first
    result.capped   # True if more events matched than the cap lets through

The steps, each built in an earlier block:

1. `check_query` reads and checks the text (4.2, 4.3, 4.6). Every query mistake is raised there.
2. `to_where` turns the checked query into SQL text plus `?` values (4.4 to 4.7).
3. The reader's `query()` runs it, refusing anything but exactly one SELECT (Phase 2).
4. Each row's stored `event` JSON becomes a `UdmEvent` again (pydantic checks it on the way in), one
   row at a time: a row that fails is listed in `unreadable`, never fatal (P4-fix, Don 2026-12-11).
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

import duckdb
from pydantic import ValidationError

from hunter_killer.config import MAX_SEARCH_RESULTS, get_settings
from hunter_killer.search.check import check_query
from hunter_killer.search.errors import SearchError
from hunter_killer.search.sql import to_where
from hunter_killer.storage.reader import query
from hunter_killer.udm import UdmEvent

log = logging.getLogger(__name__)
_MAX_REASON = 1_024  # characters of pydantic's reason in the log (the cross-cutting log rule)


@dataclass(frozen=True, slots=True)
class UnreadableRow:
    """A stored row this version can't read back (P4-fix): which event, from which archived file."""

    event_id: str
    source_file: str  # the archived name, so `hunter-killer reprocess <source_file>` repairs it
    record_index: int


@dataclass(frozen=True, slots=True)
class SearchResult:
    """What a search found. `capped` is True when more events matched than were returned.

    `unreadable` lists the matching stored rows that today's model refuses (P4-fix), such as a
    scoped IPv6 stored before Block P1-fix. They are left out of `events`; the rest still come back.
    """

    events: list[UdmEvent]
    capped: bool
    # A default, so SearchResult(events, capped) still works.
    unreadable: tuple[UnreadableRow, ...] = ()

    def document(self) -> dict[str, Any]:
        """The result as plain JSON values: `{"capped", "events", "unreadable"}`.

        One shape for `search --json` and `POST /api/search` (Block 6.3). mode="json" turns every
        value into a plain JSON type (IPs and times become text); asdict turns each UnreadableRow
        into {"event_id": ..., "source_file": ..., "record_index": ...}.
        """
        return {
            "capped": self.capped,
            "events": [event.model_dump(mode="json") for event in self.events],
            "unreadable": [asdict(row) for row in self.unreadable],
        }


class TimeRangeError(SearchError):
    """The time range can't be used: a time without a time zone, or an end not after the start."""


def search(
    con: duckdb.DuckDBPyConnection,
    text: str,
    start: datetime,
    end: datetime,
    *,
    max_results: int | None = None,
) -> SearchResult:
    """Find the events that match `text` with `start <= event_timestamp < end`, newest first.

    `max_results` defaults to the HK_MAX_SEARCH_RESULTS setting. Raises a `SearchError` (such as
    `QueryError` or `TimeRangeError`) before anything runs if the query or the range is wrong.
    """
    _check_range(start, end)
    # `x if cond else y`: use the caller's cap if given, otherwise the setting.
    cap = max_results if max_results is not None else get_settings().max_search_results
    # A programming mistake, not a query one, so a plain ValueError (the setting has this range).
    if not 1 <= cap <= MAX_SEARCH_RESULTS:
        raise ValueError(f"max_results must be 1 to {MAX_SEARCH_RESULTS:,}, got {cap}")

    where = to_where(check_query(text))
    # Start is in and end is out, so back-to-back ranges never count an event twice. Newest first;
    # equal times are ordered by event_id so the order never changes between runs. One row more
    # than the cap is fetched: if it comes back, there were more events than we return.
    sql = (
        # noqa: S608 below: where.sql is fixed pieces only, see sql.py.
        "SELECT event_id, source_file, record_index, event FROM events "  # noqa: S608
        f"WHERE event_timestamp >= ? AND event_timestamp < ? AND {where.sql} "
        "ORDER BY event_timestamp DESC, event_id LIMIT ?"
    )
    rows = query(con, sql, [start, end, *where.params, cap + 1])
    capped = len(rows) > cap
    events: list[UdmEvent] = []
    unreadable: list[UnreadableRow] = []
    for row in rows[:cap]:
        try:
            # model_validate_json reads the stored JSON text straight into a UdmEvent, checking
            # every field. Bad JSON is a ValidationError too.
            events.append(UdmEvent.model_validate_json(row["event"]))
        except ValidationError as error:
            found = UnreadableRow(row["event_id"], row["source_file"], row["record_index"])
            unreadable.append(found)
            log.warning(
                "stored event %s (%s, record %d) can't be read by this version: %s",
                row["event_id"],
                row["source_file"],
                row["record_index"],
                _reason(error),
            )
    return SearchResult(events, capped, tuple(unreadable))


def _reason(error: ValidationError) -> str:
    """pydantic's first problem as "where: why", without the stored value (log text is hostile)."""
    problem = error.errors()[0]
    # loc is where the problem is, such as ("principal", "ip"); it becomes principal.ip.
    where = ".".join(str(part) for part in problem["loc"]) or "the event"
    return f"{where}: {problem['msg']}"[:_MAX_REASON]


def _check_range(start: datetime, end: datetime) -> None:
    # A time without a zone is ambiguous: 08:00 where? The whole SIEM refuses such times.
    for name, value in (("start", start), ("end", end)):
        if value.tzinfo is None or value.utcoffset() is None:
            raise TimeRangeError(f"the {name} time needs a time zone, such as UTC")
    if end <= start:
        raise TimeRangeError(
            f"the end time ({end.isoformat()}) must be after the start time ({start.isoformat()})"
        )


def read_time(name: str, text: str) -> datetime:
    """An ISO 8601 time typed by a person (command line or API), moved to UTC.

    A time with no zone is passed on as it is: `search()` refuses it with its own message. Moved
    here from cli.py in Block 6.3, so the command line and the API read times the same way.
    """
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        raise TimeRangeError(
            f"the {name} time {text!r} is not an ISO 8601 time, such as 2026-12-10T08:00:00Z"
        ) from None
    if value.utcoffset() is None:
        return value
    try:
        # 0001-01-01T00:00:00+05:00 is before year 1 in UTC: Python raises OverflowError.
        return value.astimezone(UTC)
    except OverflowError:
        raise TimeRangeError(
            f"the {name} time {text!r} is outside the years 1 to 9999 in UTC"
        ) from None
