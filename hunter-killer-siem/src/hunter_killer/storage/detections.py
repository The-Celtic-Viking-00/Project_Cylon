"""Detections, alerts and rule-run markers. Phase 5, Block 5.2.

Rules: docs/architecture.md, "Detection (Phase 5)"; docs/build-plan.md, Phase 5.

Three tables (created by `storage/schema.py`):

- `rule_runs`: one row per rule: the newest `ingested_timestamp` the rule has read and the
  `event_id` of the last event read at that time (together, its marker), when it last ran, and its
  last error. The engine reads events in (ingested time, event ID) order, only after the marker,
  so a run that stops between two events of one ingest (a batch, P5-fix) goes on from there.
- `detections`: one row per time a rule matched. Its key is the SHA-256 of (rule name, match
  values, window start), so the same match found twice (a rerun, or two overlapping runs) is
  stored once.
- `alerts`: what Don looks at. A new detection joins an **open** alert of the same rule and match
  values whose time span it overlaps (one attack falls in many overlapping hop windows); otherwise
  it opens a new alert. A closed alert is never reopened: a later detection opens a new one.

`record()` writes the detections, folds them into alerts and moves the rule's marker in **one
transaction**, so a crash can neither store a detection without its alert nor move the marker
past detections that were never stored.

All SQL here is fixed text; every value goes in through a `?` slot.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

import duckdb

from hunter_killer.storage.writer import _transaction

MAX_EVENT_IDS = 1_000  # event IDs kept on one detection; the true count is kept beside them
MatchValue = str | int
Outcomes = dict[str, Any]  # whole numbers, text, or lists of them


def _utc(value: datetime, name: str) -> datetime:
    if value.tzinfo is None:
        raise ValueError(f"{name} must carry a time zone")
    return value.astimezone(UTC)


def _json(value: object) -> str:
    """One fixed text form: sorted keys, no spaces, real letters (as `canonical_json`)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass(frozen=True, slots=True)
class Detection:
    """One match of one rule, as the engine found it.

    `match_values` keeps the `match` order: (("user", "root"), ("ip", "203.0.113.5")). A
    single-event rule has none; its window is the event's own time, and its first event ID
    tells its detections apart.
    """

    rule_name: str
    rule_version: str
    severity: str
    match_values: tuple[tuple[str, MatchValue], ...]
    window_start: datetime
    window_end: datetime
    outcomes: Outcomes = field(default_factory=dict)
    event_ids: tuple[str, ...] = ()
    event_count: int = 0

    def __post_init__(self) -> None:
        # frozen=True: set the cleaned values with object.__setattr__, the documented way.
        object.__setattr__(self, "window_start", _utc(self.window_start, "window_start"))
        object.__setattr__(self, "window_end", _utc(self.window_end, "window_end"))
        if self.window_end < self.window_start:
            raise ValueError("window_end is before window_start")
        ids = tuple(self.event_ids)
        count = max(self.event_count, len(ids))
        object.__setattr__(self, "event_ids", ids[:MAX_EVENT_IDS])
        object.__setattr__(self, "event_count", count)

    @property
    def match_json(self) -> str:
        return _json([[name, value] for name, value in self.match_values])

    @property
    def detection_id(self) -> str:
        """SHA-256 of (rule name, match values, window start). A single-event rule adds its
        event, so two events in the same second are two detections."""
        key: list[object] = [
            self.rule_name,
            [[name, value] for name, value in self.match_values],
            self.window_start.isoformat(),
        ]
        if not self.match_values and self.event_ids:
            key.append(self.event_ids[0])
        return hashlib.sha256(_json(key).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class RuleMark:
    """Where a rule run got to: the newest ingest time it read (with the ID of the last event read
    at that time, or None for "every event at that time"), and its error (None if fine).
    `last_ingested` None keeps the stored marker (a failed run)."""

    rule_name: str
    rule_version: str
    last_ingested: datetime | None
    ran_at: datetime
    error: str | None = None
    last_event_id: str | None = None


@dataclass(frozen=True, slots=True)
class RecordResult:
    """What one `record()` stored: new detections, new alerts, and detections folded into an
    alert that was already open."""

    detections: int
    new_alerts: int
    folded: int
    alert_ids: tuple[int, ...] = ()  # the alerts that got a new detection, new or folded
    stored: tuple[tuple[str, int], ...] = ()  # (detection ID, its alert ID) for each one stored


@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: int
    rule_name: str
    severity: str
    match_values: list[list[MatchValue]]
    first_start: datetime
    last_end: datetime
    status: Literal["open", "closed"]
    first_seen: datetime
    last_seen: datetime
    detection_count: int
    closed_at: datetime | None


@dataclass(frozen=True, slots=True)
class StoredDetection:
    detection_id: str
    rule_name: str
    rule_version: str
    severity: str
    match_values: list[list[MatchValue]]
    window_start: datetime
    window_end: datetime
    outcomes: Outcomes
    event_ids: list[str]
    event_count: int
    created_at: datetime
    alert_id: int


@dataclass(frozen=True, slots=True)
class RuleRun:
    rule_name: str
    rule_version: str
    last_ingested: datetime | None
    last_event_id: str | None
    last_run_at: datetime
    last_error: str | None


ERROR_CHARS = 1_024  # a rule error is cut here, like a parse error's reason


def record(
    con: duckdb.DuckDBPyConnection,
    detections: list[Detection],
    *,
    now: datetime,
    mark: RuleMark | None = None,
) -> RecordResult:
    """Store new detections, fold them into alerts, and save `mark`, all in one transaction."""
    now = _utc(now, "now")
    stored = new_alerts = folded = 0
    touched: list[int] = []
    kept: list[tuple[str, int]] = []
    # Oldest first, so an alert grows forward in time as its detections are folded in.
    ordered = sorted(detections, key=lambda d: (d.window_start, d.detection_id))
    with _transaction(con):
        for detection in ordered:
            key = detection.detection_id
            if con.execute("SELECT 1 FROM detections WHERE detection_id = ?", [key]).fetchone():
                continue  # found before: stored once
            alert_id, is_new = _alert_for(con, detection, now)
            con.execute(
                "INSERT INTO detections (detection_id, rule_name, rule_version, severity, "
                "match_values, window_start, window_end, outcomes, event_ids, event_count, "
                "created_at, alert_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    key,
                    detection.rule_name,
                    detection.rule_version,
                    detection.severity,
                    detection.match_json,
                    detection.window_start,
                    detection.window_end,
                    _json(detection.outcomes),
                    list(detection.event_ids),
                    detection.event_count,
                    now,
                    alert_id,
                ],
            )
            stored += 1
            kept.append((key, alert_id))
            new_alerts += is_new
            folded += not is_new
            if alert_id not in touched:
                touched.append(alert_id)
        if mark is not None:
            _save_mark(con, mark)
    return RecordResult(stored, new_alerts, folded, tuple(touched), tuple(kept))


def _alert_for(
    con: duckdb.DuckDBPyConnection, detection: Detection, now: datetime
) -> tuple[int, bool]:
    """The open alert this detection folds into (its span grown), or a new one."""
    row = con.execute(
        "SELECT alert_id FROM alerts WHERE rule_name = ? AND match_values = ? "
        "AND status = 'open' AND first_start < ? AND last_end > ? "
        "ORDER BY alert_id LIMIT 1",
        [detection.rule_name, detection.match_json, detection.window_end, detection.window_start],
    ).fetchone()
    if row is not None:
        alert_id = int(row[0])
        con.execute(
            "UPDATE alerts SET first_start = least(first_start, ?), "
            "last_end = greatest(last_end, ?), last_seen = ?, "
            "detection_count = detection_count + 1 WHERE alert_id = ?",
            [detection.window_start, detection.window_end, now, alert_id],
        )
        return alert_id, False
    # A single-event detection's window is one moment (start = end): it can't overlap, so each
    # one is its own alert, as each such event is its own finding.
    new = con.execute(
        "INSERT INTO alerts (rule_name, severity, match_values, first_start, last_end, status, "
        "first_seen, last_seen, detection_count) VALUES (?, ?, ?, ?, ?, 'open', ?, ?, 1) "
        "RETURNING alert_id",
        [
            detection.rule_name,
            detection.severity,
            detection.match_json,
            detection.window_start,
            detection.window_end,
            now,
            now,
        ],
    ).fetchone()
    assert new is not None  # INSERT ... RETURNING always gives the new row
    return int(new[0]), True


def _save_mark(con: duckdb.DuckDBPyConnection, mark: RuleMark) -> None:
    error = None if mark.error is None else mark.error[:ERROR_CHARS]
    last = None if mark.last_ingested is None else _utc(mark.last_ingested, "last_ingested")
    event_id = None if last is None else mark.last_event_id
    con.execute(
        "INSERT INTO rule_runs (rule_name, rule_version, last_ingested, last_event_id, "
        "last_run_at, last_error) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (rule_name) DO UPDATE SET "
        "rule_version = excluded.rule_version, "
        # A failed run keeps the marker where it was: both of its parts stay unless a new
        # ingest time is given.
        "last_event_id = CASE WHEN excluded.last_ingested IS NULL THEN rule_runs.last_event_id "
        "ELSE excluded.last_event_id END, "
        "last_ingested = coalesce(excluded.last_ingested, rule_runs.last_ingested), "
        "last_run_at = excluded.last_run_at, last_error = excluded.last_error",
        [mark.rule_name, mark.rule_version, last, event_id, _utc(mark.ran_at, "ran_at"), error],
    )


def save_mark(con: duckdb.DuckDBPyConnection, mark: RuleMark) -> None:
    """Save a rule's marker on its own (a failed run, or a new rule starting at "now")."""
    with _transaction(con):
        _save_mark(con, mark)


def rule_runs(con: duckdb.DuckDBPyConnection) -> dict[str, RuleRun]:
    """Every rule's marker, by rule name."""
    rows = con.execute(
        "SELECT rule_name, rule_version, last_ingested, last_event_id, last_run_at, last_error "
        "FROM rule_runs"
    ).fetchall()
    return {row[0]: RuleRun(*row) for row in rows}


_ALERT_COLUMNS = (
    "alert_id, rule_name, severity, match_values, first_start, last_end, status, first_seen, "
    "last_seen, detection_count, closed_at"
)


def _alert(row: tuple[Any, ...]) -> Alert:
    values = list(row)
    values[3] = json.loads(values[3])
    return Alert(*values)


def list_alerts(
    con: duckdb.DuckDBPyConnection,
    *,
    status: Literal["open", "closed"] | None = None,
    limit: int = 500,
) -> list[Alert]:
    """Alerts, newest activity first, at most `limit` of them."""
    if limit < 1:
        raise ValueError("limit must be at least 1")
    sql = f"SELECT {_ALERT_COLUMNS} FROM alerts"  # noqa: S608 - fixed column list, no input
    params: list[object] = []
    if status is not None:
        if status not in ("open", "closed"):
            raise ValueError("status must be open or closed")
        sql += " WHERE status = ?"
        params.append(status)
    sql += " ORDER BY last_seen DESC, alert_id DESC LIMIT ?"
    params.append(limit)
    return [_alert(row) for row in con.execute(sql, params).fetchall()]


def count_open_alerts(con: duckdb.DuckDBPyConnection) -> int:
    """How many alerts are open (the Alerts button's badge, Phase 9)."""
    row = con.execute("SELECT count(*) FROM alerts WHERE status = 'open'").fetchone()
    return int(row[0]) if row else 0


@dataclass(frozen=True, slots=True)
class AlertLink:
    """An alert that holds one event, for the event panel's link (Phase 9, Block 9.3)."""

    alert_id: int
    rule_name: str
    severity: str
    status: str


ALERT_LINKS_MAX = 20  # an event in more alerts than this shows the newest 20


def alerts_with_event(con: duckdb.DuckDBPyConnection, event_id: str) -> list[AlertLink]:
    """The alerts whose detections name `event_id`, newest first, at most `ALERT_LINKS_MAX`.

    `list_contains(event_ids, ?)` is true when the detection's list of event ids holds this one.
    It reads every detection; a home lab keeps few, so no index is needed (yet).
    """
    rows = con.execute(
        "SELECT DISTINCT a.alert_id, a.rule_name, a.severity, a.status FROM alerts a "
        "JOIN detections d ON d.alert_id = a.alert_id WHERE list_contains(d.event_ids, ?) "
        "ORDER BY a.alert_id DESC LIMIT ?",
        [event_id, ALERT_LINKS_MAX],
    ).fetchall()
    return [AlertLink(*row) for row in rows]


def get_alert(con: duckdb.DuckDBPyConnection, alert_id: int) -> Alert | None:
    row = con.execute(
        f"SELECT {_ALERT_COLUMNS} FROM alerts WHERE alert_id = ?",  # noqa: S608 - fixed columns
        [alert_id],
    ).fetchone()
    return None if row is None else _alert(row)


def alert_detections(con: duckdb.DuckDBPyConnection, alert_id: int) -> list[StoredDetection]:
    """The detections folded into one alert, oldest window first."""
    rows = con.execute(
        "SELECT detection_id, rule_name, rule_version, severity, match_values, window_start, "
        "window_end, outcomes, event_ids, event_count, created_at, alert_id FROM detections "
        "WHERE alert_id = ? ORDER BY window_start, detection_id",
        [alert_id],
    ).fetchall()
    found: list[StoredDetection] = []
    for row in rows:
        values = list(row)
        values[4] = json.loads(values[4])
        values[7] = json.loads(values[7])
        found.append(StoredDetection(*values))
    return found


def stored_event_ids(con: duckdb.DuckDBPyConnection, event_ids: list[str]) -> set[str]:
    """Which of `event_ids` are still in `events`. Detections and alerts are kept longer than
    events (retention), so an alert can point at events that are gone (review F6)."""
    if not event_ids:
        return set()
    rows = con.execute(
        "SELECT event_id FROM events WHERE event_id IN (SELECT unnest(?::VARCHAR[]))",
        [event_ids],
    ).fetchall()
    return {row[0] for row in rows}


CloseResult = Literal["closed", "already closed", "unknown"]


def close_alert(con: duckdb.DuckDBPyConnection, alert_id: int, *, now: datetime) -> CloseResult:
    """Close one alert. Closing is final: a later detection opens a new alert."""
    now = _utc(now, "now")
    with _transaction(con):
        row = con.execute("SELECT status FROM alerts WHERE alert_id = ?", [alert_id]).fetchone()
        if row is None:
            return "unknown"
        if row[0] == "closed":
            return "already closed"
        con.execute(
            "UPDATE alerts SET status = 'closed', closed_at = ? WHERE alert_id = ?",
            [now, alert_id],
        )
    return "closed"
