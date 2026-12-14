"""Run rules over the stored events. Phase 5, Blocks 5.3 to 5.7.

Rules: docs/architecture.md, "Detection (Phase 5)"; docs/udm-subset.md, "YARA-L rules this SIEM
runs"; docs/build-plan.md, Phase 5.

SQL selects, Python correlates
------------------------------
Each event variable's filter (already checked by the search checker, Block 5.1) becomes the WHERE
part of one SQL query through `search.sql.to_where`, so a filter selects exactly what the same
UDM Search would. Python then does what SQL does poorly, step by step:

1. **Bind** (5.4): read each placeholder's values from the stored event. A list field gives each
   value separately; an event with no value for one of its placeholders drops out (zero values).
2. **Group** (5.4): one group per combination of `match` values. An event with two IPs is in two
   groups.
3. **Windows** (5.5): hop windows of the match length, starting on whole minutes. Only the starts
   where a window's events change are tried: the first start that takes an event in, and the first
   that lets it go, two per event.
4. **Prune** (5.6): within a window, an event counts only if events of the other variables make
   every two-variable comparison and every shared placeholder true. This is repeated until nothing
   changes.
5. **Condition** (5.6) on the events left, then **outcomes** (5.7).

What is new (5.3, batches from P5-fix)
--------------------------------------
A live run reads events ingested after the rule's marker (`rule_runs.last_ingested` and
`last_event_id`) and up to the run's start, in (ingested time, event ID) order, in **batches** of at
most `HK_MAX_RULE_EVENTS` events that match one of the rule's filters. A single-event rule checks
exactly a batch's events. A multi-event rule reads every event whose event time lies within one
window of a batch's new ones, and tries only windows that hold a new event. Each batch's
detections are stored, and the marker moves to the batch's last event, in one transaction; then
the next batch. A flood of events is worked through instead of failing the rule on every run.

Limits that keep one run short (P5-fix): the events around a batch are capped too (the newest are
kept), and one match group gives at most `MAX_GROUP_DETECTIONS` detections per batch. Either one
makes the run "partial": it still counts, and says so in `rule_runs.last_error`. Time sums are
clamped to the calendar (`_shift`), so a forged event dated year 1 or 9999 can't crash a run, and
any other unexpected failure is recorded for that rule as "internal error" while the rest go on.
"""

from __future__ import annotations

import json
import logging
from bisect import bisect_left
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from itertools import product
from typing import Any

import duckdb

from hunter_killer.config import Settings
from hunter_killer.detect.rules import (
    AllOf,
    AnyOf,
    Condition,
    Count,
    Exists,
    FieldRef,
    Outcome,
    Rule,
    RuleSet,
)
from hunter_killer.detect.values import Value, read_values
from hunter_killer.display import printable
from hunter_killer.search.sql import to_where
from hunter_killer.storage.detections import (
    MAX_EVENT_IDS,
    Detection,
    RecordResult,
    RuleMark,
    record,
    rule_runs,
    save_mark,
)
from hunter_killer.storage.reader import query

log = logging.getLogger(__name__)

HOP = timedelta(minutes=1)  # hop windows start on every whole minute (Don, 2026-12-10)
NEW_RULE_LOOKBACK = timedelta(hours=24)  # a rule seen for the first time starts one day back
MAX_ARRAY = 1_000  # values kept in one array outcome
MAX_GROUP_DETECTIONS = 100  # new detections one match group may give in one batch (P5-fix)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_FIRST = datetime.min.replace(tzinfo=UTC)  # 0001-01-01: the calendar's ends in Python
_LAST = datetime.max.replace(tzinfo=UTC)  # 9999-12-31 23:59:59.999999
GROUP_NOTE = (
    f"partial: a match group gave more than {MAX_GROUP_DETECTIONS} detections in one batch; "
    "its later windows were skipped"
)


def _shift(moment: datetime, delta: timedelta) -> datetime:
    """`moment + delta`, held inside year 1 to 9999. Python raises OverflowError past the
    calendar's ends; an event dated 0001-01-01 (forged, or a parser's fallback) must not crash
    every run of a rule, so the sum stops at the end instead (review F1)."""
    try:
        return moment + delta
    except OverflowError:
        return _LAST if delta > timedelta(0) else _FIRST


class RuleRunError(Exception):
    """A rule could not run (too many candidates, a stored event that can't be read). The run
    records the message in `rule_runs` and the other rules go on."""


@dataclass(frozen=True, slots=True)
class Ev:
    """One candidate event: its ID, times and stored JSON."""

    event_id: str
    timestamp: datetime
    ingested: datetime
    doc: dict[str, Any] = field(compare=False, hash=False)


@dataclass(frozen=True, slots=True)
class RuleOutcome:
    """What one rule run did."""

    rule: str
    detections: tuple[Detection, ...] = ()
    stored: RecordResult | None = None
    error: str | None = None
    new_events: int = 0  # events ingested since the marker that the rule looked at
    note: str | None = None  # "partial: ..." when a limit cut the run short (it still counts)


# --- reading candidates ---------------------------------------------------------------------------


def _where(rule: Rule, var_index: int) -> tuple[str, list[object]]:
    """One event variable's filter as SQL (the search translator), or TRUE for none."""
    variable = rule.variables[var_index]
    if variable.filter is None:
        return "TRUE", []
    where = to_where(variable.filter)
    return where.sql, list(where.params)


def _any_filter(rule: Rule) -> tuple[str, list[object]]:
    """Events that match at least one of the rule's event variables: their filters joined with
    OR. A batch counts only these, so a flood of unrelated events never shrinks a batch."""
    parts: list[str] = []
    params: list[object] = []
    for index in range(len(rule.variables)):
        sql, found = _where(rule, index)
        parts.append(f"({sql})")
        params.extend(found)
    return " OR ".join(parts), params


def _read(
    con: duckdb.DuckDBPyConnection,
    rule: Rule,
    var_index: int,
    time_sql: str,
    time_params: list[object],
    limit: int,
    *,
    newest_first: bool = False,
) -> list[Ev]:
    """At most `limit` events of one variable in the time range, oldest (or newest) first."""
    where_sql, where_params = _where(rule, var_index)
    order = "event_timestamp DESC, event_id DESC" if newest_first else "event_timestamp, event_id"
    sql = (
        # S608 is ruff's "SQL built from text" check. It is a false alarm here: where_sql is built
        # from fixed pieces by search/sql.py, time_sql and order are fixed text in this module,
        # and every value goes in through a ? slot.
        "SELECT event_id, event_timestamp, ingested_timestamp, event FROM events "  # noqa: S608
        f"WHERE {time_sql} AND ({where_sql}) ORDER BY {order} LIMIT ?"
    )
    rows = query(con, sql, [*time_params, *where_params, limit])
    found: list[Ev] = []
    for row in rows:
        try:
            doc = json.loads(row["event"])
        except (TypeError, ValueError):
            raise RuleRunError(f"stored event {row['event_id']} is not readable JSON") from None
        if not isinstance(doc, dict):
            raise RuleRunError(f"stored event {row['event_id']} is not a JSON object")
        found.append(Ev(row["event_id"], row["event_timestamp"], row["ingested_timestamp"], doc))
    return found


def _candidates(
    con: duckdb.DuckDBPyConnection,
    rule: Rule,
    var_index: int,
    time_sql: str,
    time_params: list[object],
    cap: int,
) -> list[Ev]:
    """At most `cap` events of one variable; more is an error (a retrohunt never answers from
    part of its range)."""
    found = _read(con, rule, var_index, time_sql, time_params, cap + 1)
    if len(found) > cap:
        raise RuleRunError(
            f"${rule.variables[var_index].name} matched more than {cap:,} events "
            "(HK_MAX_RULE_EVENTS); narrow its filter, the time range, or raise the setting"
        )
    return found


# --- binding and grouping (Block 5.4) ------------------------------------------------------------


@dataclass(slots=True)
class _Bound:
    """One candidate with its placeholder values read. `cache` keeps the values it gives each
    comparison (by link position and side), so pruning reads the stored JSON once, not once per
    pass and window."""

    ev: Ev
    values: dict[str, list[Value]]
    cache: dict[tuple[int, bool], list[Value]] = field(default_factory=dict)


def _bind(rule: Rule, var: str, events: Iterable[Ev]) -> list[_Bound]:
    bindings = [b for b in rule.bindings if b.ref.var == var]
    bound: list[_Bound] = []
    for ev in events:
        values: dict[str, list[Value]] = {}
        for binding in bindings:
            got = read_values(ev.doc, binding.ref.field)
            values.setdefault(binding.placeholder, [])
            for value in got:
                if value not in values[binding.placeholder]:
                    values[binding.placeholder].append(value)
        # Zero values: an event with no value for a placeholder it binds drops out.
        if all(values.get(b.placeholder) for b in bindings):
            bound.append(_Bound(ev, values))
    return bound


def _groups(
    rule: Rule, bound: dict[str, list[_Bound]]
) -> dict[tuple[Value, ...], dict[str, list[_Bound]]]:
    """Every combination of match values, with each variable's events in it."""
    groups: dict[tuple[Value, ...], dict[str, list[_Bound]]] = {}
    for var, items in bound.items():
        for item in items:
            choices = [item.values[name] for name in rule.match]
            # product() gives every combination: an event with IPs a and b, user u, is in the
            # groups (u, a) and (u, b).
            for key in product(*choices):
                group = groups.setdefault(key, {v.name: [] for v in rule.variables})
                group[var].append(item)
    return groups


# --- hop windows (Block 5.5) ----------------------------------------------------------------------


def _floor_minute(moment: datetime) -> datetime:
    return moment.replace(second=0, microsecond=0)


def _starts(times: Iterable[datetime], window: timedelta) -> list[datetime]:
    """The window starts where the window's events change: for an event at t, the first start
    that takes it in (the minute after t - window) and the first that lets it go (the minute
    after t). Windows are [start, start + window)."""
    starts: set[datetime] = set()
    for t in times:
        try:
            starts.add(_floor_minute(t - window) + HOP)
        except OverflowError:
            # Within one window of year 1: the first start that takes t in would be before the
            # calendar begins, so the calendar's first minute stands in for it (review F1).
            starts.add(_FIRST)
        starts.add(_shift(_floor_minute(t), HOP))
    return sorted(starts)


# --- pruning and the condition (Block 5.6) --------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Pool:
    """The values one side of a comparison offers, read once per pruning pass: the set (for `=`
    and `!=`) and the smallest and largest number (for `<`, `<=`, `>`, `>=`). With these, checking
    one event is quick, so a pass is linear in the window's events."""

    values: frozenset[Value]
    lo: int | None
    hi: int | None

    @classmethod
    def of(cls, values: Iterable[Value]) -> _Pool:
        found = frozenset(values)
        numbers = [v for v in found if isinstance(v, int)]
        if not numbers:
            return cls(found, None, None)
        return cls(found, min(numbers), max(numbers))


def _supported(mine: list[Value], theirs: _Pool, op: str, mine_left: bool) -> bool:
    """Is there one value in `mine` and one in `theirs` that make `op` true? `mine_left` says
    which side of the comparison `mine` is on."""
    if not mine or not theirs.values:
        return False
    if op == "=":
        return any(value in theirs.values for value in mine)
    if op == "!=":
        # Some value of theirs differs from this one unless theirs holds only this value.
        return any(len(theirs.values) > 1 or value not in theirs.values for value in mine)
    lo, hi = theirs.lo, theirs.hi
    mine_numbers = [v for v in mine if isinstance(v, int)]
    if lo is None or hi is None or not mine_numbers:
        return False
    # With mine on the left, `a < b` needs some a below the largest b; on the right, `b < a`
    # needs some a above the smallest b.
    if op in ("<", "<="):
        if mine_left:
            return any(a < hi or (op == "<=" and a == hi) for a in mine_numbers)
        return any(a > lo or (op == "<=" and a == lo) for a in mine_numbers)
    if mine_left:  # > and >=
        return any(a > lo or (op == ">=" and a == lo) for a in mine_numbers)
    return any(a < hi or (op == ">=" and a == hi) for a in mine_numbers)


@dataclass(frozen=True, slots=True)
class _Link:
    """One thing two variables must agree on: a two-variable comparison, or a placeholder both
    bind that `match` does not group by (then it is `=` on the placeholder's values)."""

    left: str
    right: str
    op: str
    left_ref: FieldRef | None = None
    right_ref: FieldRef | None = None
    placeholder: str | None = None


def _links(rule: Rule) -> list[_Link]:
    links = [_Link(p.left.var, p.right.var, p.op, p.left, p.right) for p in rule.pairs]
    by_placeholder: dict[str, list[str]] = {}
    for binding in rule.bindings:
        if binding.placeholder in rule.match:
            continue  # already equal inside a group
        users = by_placeholder.setdefault(binding.placeholder, [])
        if binding.ref.var not in users:
            users.append(binding.ref.var)
    for placeholder, users in by_placeholder.items():
        for i, a in enumerate(users):
            for b in users[i + 1 :]:
                links.append(_Link(a, b, "=", placeholder=placeholder))
    return links


def _link_values(position: int, link: _Link, item: _Bound, left: bool) -> list[Value]:
    if link.placeholder is not None:
        return item.values.get(link.placeholder, [])
    cached = item.cache.get((position, left))
    if cached is None:
        ref = link.left_ref if left else link.right_ref
        assert ref is not None
        cached = item.cache[(position, left)] = read_values(item.ev.doc, ref.field)
    return cached


def _prune(window: dict[str, list[_Bound]], links: list[_Link]) -> dict[str, list[_Bound]]:
    """Drop events that no event of the other variable can satisfy, until nothing changes. Each
    pass is linear: one side's values are pooled, then each event is checked against the pool."""
    alive = {var: list(items) for var, items in window.items()}
    changed = True
    while changed:
        changed = False
        for n, link in enumerate(links):
            right_pool = _Pool.of(
                v for item in alive[link.right] for v in _link_values(n, link, item, False)
            )
            keep = [
                item
                for item in alive[link.left]
                if _supported(_link_values(n, link, item, True), right_pool, link.op, True)
            ]
            left_pool = _Pool.of(v for item in keep for v in _link_values(n, link, item, True))
            keep_right = [
                item
                for item in alive[link.right]
                if _supported(_link_values(n, link, item, False), left_pool, link.op, False)
            ]
            if len(keep) != len(alive[link.left]) or len(keep_right) != len(alive[link.right]):
                changed = True
            alive[link.left], alive[link.right] = keep, keep_right
    return alive


_OPS = {
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    "=": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
}


def _holds(condition: Condition, counts: dict[str, int]) -> bool:
    if isinstance(condition, Exists):
        return counts[condition.var] > 0
    if isinstance(condition, Count):
        return bool(_OPS[condition.op](counts[condition.var], condition.number))
    if isinstance(condition, AllOf):
        return all(_holds(item, counts) for item in condition.items)
    assert isinstance(condition, AnyOf)
    return any(_holds(item, counts) for item in condition.items)


# --- outcomes (Block 5.7) -------------------------------------------------------------------------


def _outcome(outcome: Outcome, events: dict[str, list[Ev]]) -> object:
    if outcome.ref is None:
        if outcome.func in ("array", "array_distinct"):
            return [outcome.literal]
        return outcome.literal
    values: list[Value] = []
    for ev in events.get(outcome.ref.var, []):
        values.extend(read_values(ev.doc, outcome.ref.field))
    func = outcome.func
    if func is None:  # a single-event rule's plain field: one value, a list, or null
        if outcome.ref.field.in_list:
            return values
        return values[0] if values else None
    numbers = [v for v in values if isinstance(v, int)]
    if func == "count":
        return len(values)
    if func == "count_distinct":
        return len(set(values))
    if func == "sum":
        return sum(numbers)
    if func == "min":
        return min(numbers) if numbers else 0
    if func == "max":
        return max(numbers) if numbers else 0
    if func == "array":
        return values[:MAX_ARRAY]
    # array_distinct: each value once, in a fixed order (numbers, then text), so a rerun
    # stores the same list.
    unique = sorted(set(values), key=lambda v: (isinstance(v, str), v))
    return unique[:MAX_ARRAY]


def _outcomes(rule: Rule, events: dict[str, list[Ev]]) -> dict[str, object]:
    return {outcome.name: _outcome(outcome, events) for outcome in rule.outcomes}


# --- correlation ----------------------------------------------------------------------------------


def _monotone(condition: Condition) -> bool:
    """True when fewer events can never make the condition true: `$e`, `#e > n`, `#e >= n`, and
    `and`/`or` of those. Then a window whose events before pruning fail it can be skipped."""
    if isinstance(condition, Exists):
        return True
    if isinstance(condition, Count):
        return condition.op in (">", ">=")
    assert isinstance(condition, AllOf | AnyOf)
    return all(_monotone(item) for item in condition.items)


@dataclass(slots=True)
class _Lane:
    """One variable's events in one group, sorted by event time, with what the window loop needs
    to find a window's events by binary search instead of reading them all."""

    items: list[_Bound]
    times: list[datetime]
    new_before: list[int]  # new_before[k]: how many of items[:k] are new events

    @classmethod
    def of(cls, items: list[_Bound], new_ids: set[str] | None) -> _Lane:
        ordered = sorted(items, key=lambda i: (i.ev.timestamp, i.ev.event_id))
        new_before = [0]
        for item in ordered:
            is_new = new_ids is None or item.ev.event_id in new_ids
            new_before.append(new_before[-1] + is_new)
        return cls(ordered, [i.ev.timestamp for i in ordered], new_before)


def correlate(
    rule: Rule,
    candidates: dict[str, list[Ev]],
    *,
    new_ids: set[str] | None = None,
    notes: list[str] | None = None,
) -> list[Detection]:
    """The detections in `candidates` (each variable's events). With `new_ids`, only windows that
    hold at least one of those events are tried (a live run); without, every window (retrohunt).
    One match group gives at most MAX_GROUP_DETECTIONS; past that GROUP_NOTE goes in `notes`.

    Speed: a window's events are, for each variable, one slice of its time-sorted list (two
    binary searches). A window is skipped before any pruning when it holds no new event, when
    its slices sit inside the last detection's (so would its kept events: pruning only removes
    more when there is less), or when even its unpruned counts fail a condition that fewer
    events can't help. Only the windows left are pruned, so one long attack in a 48-hour window
    costs one pruning per new detection, not one per minute."""
    if rule.single_event:
        return _single(rule, candidates, new_ids)
    assert rule.window is not None
    window = rule.window
    links = _links(rule)
    monotone = _monotone(rule.condition)
    bound = {var: _bind(rule, var, events) for var, events in candidates.items()}
    detections: list[Detection] = []
    for key, group in sorted(_groups(rule, bound).items(), key=lambda kv: repr(kv[0])):
        lanes = {var: _Lane.of(items, new_ids) for var, items in group.items()}
        last_ranges: dict[str, tuple[int, int]] | None = None
        last_seen: frozenset[str] = frozenset()
        made = 0
        for start in _starts((t for lane in lanes.values() for t in lane.times), window):
            end = _shift(start, window)
            ranges = {
                var: (bisect_left(lane.times, start), bisect_left(lane.times, end))
                for var, lane in lanes.items()
            }
            if new_ids is not None and not any(
                lanes[var].new_before[hi] - lanes[var].new_before[lo]
                for var, (lo, hi) in ranges.items()
            ):
                continue  # no new event in this window: an earlier run tried it
            if last_ranges is not None and all(
                last_ranges[var][0] <= lo and hi <= last_ranges[var][1]
                for var, (lo, hi) in ranges.items()
            ):
                continue  # inside the last detection's window: nothing new can be kept
            if monotone and not _holds(
                rule.condition, {var: hi - lo for var, (lo, hi) in ranges.items()}
            ):
                continue
            inside = {var: lanes[var].items[lo:hi] for var, (lo, hi) in ranges.items()}
            alive = _prune(inside, links)
            counts = {var: len(items) for var, items in alive.items()}
            if not _holds(rule.condition, counts):
                continue
            kept = frozenset(i.ev.event_id for items in alive.values() for i in items)
            if new_ids is not None and not kept & new_ids:
                continue  # the new events were pruned away: an earlier run saw this set
            if kept <= last_seen:
                continue  # all in the last detection of this group: nothing new
            if made == MAX_GROUP_DETECTIONS:
                # One group making this many in one batch is a flood or a too-loose rule; each
                # costs a pruning, so stop here and say so (review F3).
                if notes is not None and GROUP_NOTE not in notes:
                    notes.append(GROUP_NOTE)
                break
            made += 1
            last_ranges, last_seen = ranges, kept
            events = {var: [i.ev for i in items] for var, items in alive.items()}
            detections.append(_detection(rule, key, start, end, events))
    return detections


def _detection(
    rule: Rule,
    key: tuple[Value, ...],
    start: datetime,
    end: datetime,
    events: dict[str, list[Ev]],
) -> Detection:
    every = sorted(
        {ev.event_id: ev for evs in events.values() for ev in evs}.values(),
        key=lambda ev: (ev.timestamp, ev.event_id),
    )
    return Detection(
        rule_name=rule.name,
        rule_version=rule.version,
        severity=rule.severity,
        match_values=tuple(zip(rule.match, key, strict=True)),
        window_start=start,
        window_end=end,
        outcomes=_outcomes(rule, events),
        event_ids=tuple(ev.event_id for ev in every[:MAX_EVENT_IDS]),
        event_count=len(every),
    )


def _single(
    rule: Rule, candidates: dict[str, list[Ev]], new_ids: set[str] | None
) -> list[Detection]:
    (variable,) = rule.variables
    detections: list[Detection] = []
    for item in _bind(rule, variable.name, candidates[variable.name]):
        ev = item.ev
        if new_ids is not None and ev.event_id not in new_ids:
            continue
        detections.append(_detection(rule, (), ev.timestamp, ev.timestamp, {variable.name: [ev]}))
    return detections


# --- running a rule (Block 5.3; batches from P5-fix) ----------------------------------------------

# A marker: an ingest time and the ID of the last event read at that time (None: all of them).
_Mark = tuple[datetime, str | None]


def _after(mark: _Mark) -> tuple[str, list[object]]:
    """Events after `mark` in (ingested time, event ID) order."""
    at, event_id = mark
    if event_id is None:
        return "ingested_timestamp > ?", [at]
    return "(ingested_timestamp > ? OR (ingested_timestamp = ? AND event_id > ?))", [
        at,
        at,
        event_id,
    ]


def _upto(mark: tuple[datetime, str]) -> tuple[str, list[object]]:
    """Events up to and including `mark`."""
    at, event_id = mark
    return "(ingested_timestamp < ? OR (ingested_timestamp = ? AND event_id <= ?))", [
        at,
        at,
        event_id,
    ]


def _batch_end(
    con: duckdb.DuckDBPyConnection, rule: Rule, since: _Mark, now: datetime, cap: int
) -> tuple[tuple[datetime, str], bool] | None:
    """Where the next batch ends, and whether it is full: the `cap`-th event after `since` that
    one of the rule's filters matches; when fewer are left, the newest event of any kind (so the
    marker also passes events no filter wants). None: nothing was ingested since `since`."""
    after_sql, after_params = _after(since)
    any_sql, any_params = _any_filter(rule)
    row = con.execute(
        # S608 false alarm: fixed text and translator SQL; values go in through ? slots.
        "SELECT ingested_timestamp, event_id FROM events "  # noqa: S608
        f"WHERE {after_sql} AND ingested_timestamp <= ? AND ({any_sql}) "
        "ORDER BY ingested_timestamp, event_id LIMIT 1 OFFSET ?",
        [*after_params, now, *any_params, cap - 1],
    ).fetchone()
    if row is not None:
        return (row[0], row[1]), True
    row = con.execute(
        "SELECT ingested_timestamp, event_id FROM events "  # noqa: S608 - fixed text
        f"WHERE {after_sql} AND ingested_timestamp <= ? "
        "ORDER BY ingested_timestamp DESC, event_id DESC LIMIT 1",
        [*after_params, now],
    ).fetchone()
    return None if row is None else ((row[0], row[1]), False)


def _around(
    con: duckdb.DuckDBPyConnection,
    rule: Rule,
    new: dict[str, list[Ev]],
    since: _Mark,
    end: tuple[datetime, str],
    cap: int,
    notes: list[str],
) -> dict[str, list[Ev]]:
    """A multi-event rule's candidates for one batch: every event, stored up to the batch's end,
    whose event time is within one window of a new one. That is the batch's own events (already
    read) plus the older ones in reach, read here newest first. A variable gets at most `cap` in
    all: past it, its own events and the newest older ones, and the run is partial (review F2,
    F4: a flood costs at most `cap` events in memory per variable)."""
    assert rule.window is not None
    times = [ev.timestamp for evs in new.values() for ev in evs]
    after_sql, after_params = _after(since)
    upto_sql, upto_params = _upto(end)
    # NOT after(since) AND upto(end): stored before this batch. The batch's own are in `new`.
    older = f"event_timestamp >= ? AND event_timestamp < ? AND {upto_sql} AND NOT {after_sql}"
    params: list[object] = [
        _shift(min(times), -rule.window),
        _shift(max(times), rule.window),
        *upto_params,
        *after_params,
    ]
    candidates: dict[str, list[Ev]] = {}
    for index, variable in enumerate(rule.variables):
        own = new[variable.name]
        room = cap - len(own)
        found = _read(con, rule, index, older, params, room + 1, newest_first=True)
        if len(found) > room:
            found = found[:room]
            notes.append(
                f"partial: ${variable.name} had more than {cap:,} events around the new ones "
                f"(HK_MAX_RULE_EVENTS); {cap:,} were used: the batch's own and the newest others"
            )
        candidates[variable.name] = own + found
    return candidates


def _merge(total: RecordResult | None, more: RecordResult) -> RecordResult:
    if total is None:
        return more
    return RecordResult(
        total.detections + more.detections,
        total.new_alerts + more.new_alerts,
        total.folded + more.folded,
        total.alert_ids + tuple(a for a in more.alert_ids if a not in total.alert_ids),
        total.stored + more.stored,
    )


def _failure(error: Exception) -> str:
    """The message saved for a failed run. Our own errors speak for themselves; anything else
    is a bug, named by its type."""
    if isinstance(error, RuleRunError | duckdb.Error):
        return str(error)
    return f"internal error: {type(error).__name__}: {error}"


def run_rule(
    con: duckdb.DuckDBPyConnection, rule: Rule, settings: Settings, *, now: datetime
) -> RuleOutcome:
    """One live run of `rule`: the events ingested since its marker, batch by batch. Each batch's
    detections and the marker move in one transaction; a failure records its error and keeps the
    marker at the last whole batch, and the rule's other batches wait for the next run."""
    if now.tzinfo is None:
        raise ValueError("now must carry a time zone")
    now = now.astimezone(UTC)
    previous = rule_runs(con).get(rule.name)
    since: _Mark = (
        (previous.last_ingested, previous.last_event_id)
        if previous is not None and previous.last_ingested is not None
        else (now - NEW_RULE_LOOKBACK, None)
    )
    cap = settings.max_rule_events
    detections: list[Detection] = []
    stored: RecordResult | None = None
    notes: list[str] = []
    reported: set[str] = set()
    seen = 0
    try:
        while True:
            found = _batch_end(con, rule, since, now, cap)
            if found is None:
                if stored is None:  # nothing ingested since the last run: note the run
                    save_mark(con, RuleMark(rule.name, rule.version, since[0], now, None, since[1]))
                break
            end, full = found
            after_sql, after_params = _after(since)
            upto_sql, upto_params = _upto(end)
            new_time = f"{after_sql} AND {upto_sql}"
            new = {
                v.name: _candidates(con, rule, i, new_time, [*after_params, *upto_params], cap)
                for i, v in enumerate(rule.variables)
            }
            new_ids = {ev.event_id for evs in new.values() for ev in evs}
            if rule.single_event or not new_ids:
                candidates = new
            else:
                candidates = _around(con, rule, new, since, end, cap, notes)
            batch = correlate(rule, candidates, new_ids=new_ids, notes=notes)
            note = "; ".join(dict.fromkeys(notes)) or None  # each note once, in order
            mark = RuleMark(rule.name, rule.version, end[0], now, note, end[1])
            stored = _merge(stored, record(con, batch, now=now, mark=mark))
            # A later batch can find a window an earlier one found (more events, same start):
            # it is stored once, so it is reported once, as first found.
            detections.extend(d for d in batch if d.detection_id not in reported)
            reported.update(d.detection_id for d in batch)
            seen += len(new_ids)
            since = end
            if not full:
                break
    except Exception as error:  # noqa: BLE001 - one rule failing never stops the rest (F1)
        message = _failure(error)
        if message.startswith("internal error"):
            log.exception("rule %s: internal error", rule.name)
        else:
            log.warning("rule %s failed: %s", rule.name, printable(message))
        save_mark(con, RuleMark(rule.name, rule.version, None, now, error=message))
        return RuleOutcome(rule.name, tuple(detections), stored, message, seen)
    note = "; ".join(dict.fromkeys(notes)) or None
    return RuleOutcome(rule.name, tuple(detections), stored, None, seen, note)


def run_rules(
    con: duckdb.DuckDBPyConnection, rules: RuleSet, settings: Settings, *, now: datetime
) -> list[RuleOutcome]:
    """One live run of every loaded rule, in name order. One rule failing never stops the rest."""
    ordered = sorted(rules.rules, key=lambda r: r.name)
    return [run_rule(con, rule, settings, now=now) for rule in ordered]


def retrohunt(
    con: duckdb.DuckDBPyConnection,
    rule: Rule,
    settings: Settings,
    *,
    start: datetime,
    end: datetime,
    now: datetime,
) -> RuleOutcome:
    """Run `rule` over the events whose event time is in [start, end). The detections are
    recorded like a live run's (a detection found twice is stored once); the marker stays."""
    if start.tzinfo is None or end.tzinfo is None or now.tzinfo is None:
        raise ValueError("start, end and now must carry a time zone")
    if end <= start:
        raise ValueError("end must be after start")
    cap = settings.max_rule_events
    notes: list[str] = []
    try:
        candidates = {
            v.name: _candidates(
                con,
                rule,
                i,
                "event_timestamp >= ? AND event_timestamp < ?",
                [start.astimezone(UTC), end.astimezone(UTC)],
                cap,
            )
            for i, v in enumerate(rule.variables)
        }
        detections = correlate(rule, candidates, notes=notes)
        stored = record(con, detections, now=now.astimezone(UTC))
    except Exception as error:  # noqa: BLE001 - reported to the caller like a live run's
        message = _failure(error)
        if message.startswith("internal error"):
            log.exception("retrohunt of %s: internal error", rule.name)
        return RuleOutcome(rule.name, error=message)
    return RuleOutcome(rule.name, tuple(detections), stored, None, note=notes[0] if notes else None)


def seconds(moment: datetime) -> int:
    """Whole seconds since 1970, as `.seconds` (kept here for tests and the pages)."""
    return int((moment - _EPOCH).total_seconds() // 1)
