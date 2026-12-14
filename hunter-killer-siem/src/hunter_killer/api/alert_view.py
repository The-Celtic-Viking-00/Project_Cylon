"""What the alert page shows beyond the stored alert: its events, timeline and chips. Phase 9, 9.4.

Rules: docs/build-plan.md, Phase 9, Block 9.4; docs/architecture.md, "Pages: the Cylon look".

**The events** of an alert are the ids its detections listed. At most `EVENTS_SHOWN` (50) are
read, newest first; the page counts the rest, and the ones retention has already removed, instead
of reading them all (an alert can name up to `MAX_EVENT_IDS` ids per detection).

**The timeline** is an SVG picture of the match window: one dot per event read, placed by its time
between the alert's first window start and last window end. The page's policy refuses inline
styles, but SVG *attributes* (`cx`, `cy`, `r`) are part of the picture, not styles, so the
positions computed here are allowed. The colour comes from a class in style.css: green for ALLOW,
orange for BLOCK, grey for anything else, so failures and successes are told apart at a glance.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

import duckdb
from pydantic import ValidationError

from hunter_killer.display import printable
from hunter_killer.storage.reader import query
from hunter_killer.udm import UdmEvent

EVENTS_SHOWN = 50
OPEN_LIST = 50  # the side list's length: the newest open alerts
# The timeline's drawing box is 1000 x 64 units (the SVG viewBox); dots keep 24 units from each
# end so a dot at the very start or end is still drawn whole.
WIDTH, HEIGHT, PAD = 1000, 64, 24
# A severity's chip class, from a fixed table (never from the stored text).
SEVERITY_CHIPS = {
    "CRITICAL": "sev-critical",
    "HIGH": "sev-high",
    "MEDIUM": "sev-medium",
    "LOW": "sev-low",
}
DOT_CLASSES = {"ALLOW": "dot-allow", "BLOCK": "dot-block"}


def severity_chip(severity: str) -> str:
    """The chip class for a severity such as "HIGH" (any case); "sev-other" for the rest."""
    return SEVERITY_CHIPS.get(severity.upper(), "sev-other")


@dataclass(frozen=True, slots=True)
class AlertEvents:
    """The events read for one alert."""

    events: tuple[UdmEvent, ...]  # newest first, at most EVENTS_SHOWN
    stored: int  # how many of the alert's events are still stored (read or not)
    unreadable: int  # stored, among those read, but not readable by this version


def read_alert_events(cursor: duckdb.DuckDBPyConnection, event_ids: list[str]) -> AlertEvents:
    """Read at most `EVENTS_SHOWN` of `event_ids` from `events`, newest first, and count the rest.

    Raises StorageError (from `query`) for a database error.
    """
    if not event_ids:
        return AlertEvents((), 0, 0)
    # unnest(?::VARCHAR[]) turns the one list value into rows, so any number of ids is still a
    # single `?` value: the ids never become part of the SQL text.
    within = "event_id IN (SELECT unnest(?::VARCHAR[]))"
    counted = query(cursor, f"SELECT count(*) AS n FROM events WHERE {within}", [event_ids])  # noqa: S608 - fixed text
    rows = query(
        cursor,
        f"SELECT event FROM events WHERE {within} "  # noqa: S608 - fixed text, ids are a ? value
        "ORDER BY event_timestamp DESC, event_id LIMIT ?",
        [event_ids, EVENTS_SHOWN],
    )
    events = []
    unreadable = 0
    for row in rows:
        try:
            events.append(UdmEvent.model_validate_json(row["event"]))
        except ValidationError:
            unreadable += 1
    return AlertEvents(tuple(events), int(counted[0]["n"]), unreadable)


@dataclass(frozen=True, slots=True)
class Dot:
    """One event on the timeline."""

    x: float  # across the viewBox, PAD to WIDTH - PAD
    css: str  # dot-allow, dot-block or dot-other
    event_id: str
    label: str  # the dot's tooltip (an SVG <title>): time and actions


def timeline(events: tuple[UdmEvent, ...], start: datetime, end: datetime) -> list[Dot]:
    """Place each event between `start` and `end`, oldest first. A window of no length puts
    every dot in the middle; an event outside the window (clocks disagree) sits at its edge."""
    span = (end - start).total_seconds()
    dots = []
    for event in sorted(events, key=lambda e: e.metadata.event_timestamp):
        moment = event.metadata.event_timestamp
        share = 0.5 if span <= 0 else (moment - start).total_seconds() / span
        share = min(max(share, 0.0), 1.0)  # clamp to the window
        actions = list(dict.fromkeys(a.value for r in event.security_result for a in r.action))
        css = next((DOT_CLASSES[a] for a in actions if a in DOT_CLASSES), "dot-other")
        label = " ".join([moment.strftime("%H:%M:%S"), *actions])
        dots.append(Dot(round(PAD + share * (WIDTH - 2 * PAD), 1), css, event.metadata.id, label))
    return dots


def rule_lines(text: str) -> str:
    """A rule file's text for a `pre` block: line breaks kept, tabs as four spaces, and every
    other unprintable character written as an escape (so a direction mark can't hide code)."""
    lines = text.replace("\r\n", "\n").split("\n")
    return "\n".join(printable(line.expandtabs(4)) for line in lines)
