"""Alerts and rules on the web: the JSON API and the pages. Phase 5, Block 5.9.

Rules: docs/build-plan.md, Phase 5, Block 5.9; docs/architecture.md, "API (Phase 6)" (the alerts
and rules bullet) and "Detection (Phase 5)".

    GET  /api/alerts?status=open|closed   alerts, newest activity first (at most 500)
    GET  /api/alerts/{id}                 one alert, its detections and their event IDs (each
                                          detection lists the IDs whose events retention has
                                          removed in `missing_event_ids`)
    POST /api/alerts/{id}/close           close it: {"alert_id", "result"}; closing is final
    GET  /api/rules                       each loaded rule, its last run, and the broken files
    GET  /alerts, /alerts/{id}, /rules    the same as pages
    POST /alerts/{id}/close               the alert page's close button (a plain form); answers
                                          303 See Other back to the alert page

Every request passes the same guards as the rest of the server (`app._Guard`): this machine's
Host only, and a POST from another site's page is refused, so a web page elsewhere can't close an
alert. Closing writes, so it goes through `Database.write` (one writer at a time, beside the inbox
watcher and the rule loop), in a worker thread.

Stored text (match values, outcomes, file names in rule errors) is shown with the same two layers
as every page: Jinja's autoescape, then `visible`/`printable` for unprintable characters. The JSON
replies escape every non-ASCII character.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any, Literal, TypeVar

import duckdb
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from hunter_killer.api.alert_view import (
    OPEN_LIST,
    AlertEvents,
    read_alert_events,
    rule_lines,
    timeline,
)
from hunter_killer.api.db import Database, DatabaseBusy, DatabaseClosed, ReadTimeout
from hunter_killer.api.view import result_row
from hunter_killer.config import Settings
from hunter_killer.detect import RuleSet, load_rules
from hunter_killer.detect.report import length, when
from hunter_killer.storage.connection import StorageError
from hunter_killer.storage.detections import (
    Alert,
    CloseResult,
    RuleRun,
    StoredDetection,
    alert_detections,
    close_alert,
    count_open_alerts,
    get_alert,
    list_alerts,
    rule_runs,
    stored_event_ids,
)

log = logging.getLogger(__name__)

# An alert's number as a URL writes it: digits only, at most 18 (fits a 64-bit whole number).
ALERT_ID = re.compile(r"[0-9]{1,18}")
LIST_LIMIT = 500
BADGE_MAX = 99  # the Alerts button shows "99+" past this (Phase 9)

Page = Callable[..., HTMLResponse]
JsonReply = Callable[..., Response]


def _alert_json(alert: Alert) -> dict[str, Any]:
    found = asdict(alert)
    for name in ("first_start", "last_end", "first_seen", "last_seen", "closed_at"):
        found[name] = _iso(found[name])
    return found


def _detection_json(detection: StoredDetection, stored: set[str]) -> dict[str, Any]:
    found = asdict(detection)
    for name in ("window_start", "window_end", "created_at"):
        found[name] = _iso(found[name])
    found["missing_event_ids"] = [e for e in detection.event_ids if e not in stored]
    return found


AlertView = tuple[Alert | None, list[StoredDetection], set[str]]


def _alert_view(cursor: duckdb.DuckDBPyConnection, number: int) -> AlertView:
    """One alert, its detections, and which of their events are still stored."""
    detections = alert_detections(cursor, number)
    ids = list(dict.fromkeys(e for found in detections for e in found.event_ids))
    return get_alert(cursor, number), detections, stored_event_ids(cursor, ids)


@dataclass(frozen=True, slots=True)
class AlertPage:
    """Everything the alert page reads in one go (Phase 9, Block 9.4)."""

    alert: Alert | None
    detections: list[StoredDetection]
    stored: set[str]
    events: AlertEvents
    open_alerts: list[Alert]


def _alert_page_view(cursor: duckdb.DuckDBPyConnection, number: int) -> AlertPage:
    """The alert, its detections and stored events (at most 50 read), and the open alerts.

    A DuckDB error becomes StorageError, the one error type the page turns into a 500 with a
    plain message (the storage functions here run SQL directly, without `query()`'s wrapping).
    """
    try:
        alert, detections, stored = _alert_view(cursor, number)
        ids = list(dict.fromkeys(e for d in detections for e in d.event_ids))
        open_alerts = list_alerts(cursor, status="open", limit=OPEN_LIST)
    except duckdb.Error as error:
        raise StorageError(f"reading the alert page failed: {error}") from error
    return AlertPage(alert, detections, stored, read_alert_events(cursor, ids), open_alerts)


T = TypeVar("T")


def _storage(
    fn: Callable[[duckdb.DuckDBPyConnection], T],
) -> Callable[[duckdb.DuckDBPyConnection], T]:
    """`fn` with a DuckDB error turned into StorageError (P9-fix F1).

    The storage functions for alerts run SQL directly, so a damaged table raised duckdb.Error,
    which no page caught: the generic 500 JSON reply was swapped into the nav bar (the badge) or
    shown in place of the alerts page. StorageError is what every page turns into a plain 500.
    """

    def run(cursor: duckdb.DuckDBPyConnection) -> T:
        try:
            return fn(cursor)
        except duckdb.Error as error:
            raise StorageError(f"reading alerts failed: {error}") from error

    return run


def _iso(moment: datetime | None) -> str | None:
    """A time as the command line writes it: UTC, ending in Z."""
    return None if moment is None else when(moment)


def _rule_rows(rules: RuleSet, runs: dict[str, RuleRun]) -> list[dict[str, Any]]:
    rows = []
    for rule in sorted(rules.rules, key=lambda r: r.name):
        run = runs.get(rule.name)
        rows.append(
            {
                "name": rule.name,
                "severity": rule.severity,
                "description": rule.meta.get("description", ""),
                "match": list(rule.match),
                "window": None if rule.window is None else length(rule.window),
                "version": rule.version,
                "last_run_at": None if run is None else _iso(run.last_run_at),
                "last_ingested": None if run is None else _iso(run.last_ingested),
                "last_error": None if run is None else run.last_error,
            }
        )
    return rows


Status = Literal["open", "closed"]


def _status(text: str | None) -> tuple[bool, Status | None]:
    """The `status` filter: (True, None) for all, (True, "open"), (True, "closed"); (False, None)
    for anything else."""
    if text is None or text == "":
        return True, None
    if text == "open":
        return True, "open"
    if text == "closed":
        return True, "closed"
    return False, None


def add_alerts(
    app: FastAPI,
    db: Database,
    settings: Settings,
    page: Page,
    reply: JsonReply,
) -> None:
    """Register the alert and rule routes on `app` (called by `add_pages`).

    `page(name, status, **context)` renders a template; `reply(content, status)` is a JSON reply
    with every non-ASCII character escaped.
    """

    async def load() -> RuleSet:
        # The rules folder is read on every request, in a worker thread: an edited rule shows at
        # once, and a slow disk never holds up the event loop.
        return await asyncio.to_thread(load_rules, settings.rules_dir)

    async def close(alert_id: int) -> CloseResult:
        def work(cursor: duckdb.DuckDBPyConnection) -> CloseResult:
            return close_alert(cursor, alert_id, now=datetime.now(UTC))

        return await asyncio.to_thread(db.write, work)

    def trouble_page(title: str, error: Exception) -> HTMLResponse:
        status, message = _trouble(error)
        return page("message.html", status, title=title, message=message)

    # --- JSON ---------------------------------------------------------------------------------

    @app.get("/api/alerts")
    async def api_alerts(status: str | None = None) -> Response:
        ok, wanted = _status(status)
        if not ok:
            return reply({"error": "status must be open or closed"}, 400)
        found = await db.read(lambda cursor: list_alerts(cursor, status=wanted, limit=LIST_LIMIT))
        return reply({"alerts": [_alert_json(alert) for alert in found]})

    @app.get("/api/alerts/{alert_id}")
    async def api_alert(alert_id: str) -> Response:
        if not ALERT_ID.fullmatch(alert_id):
            return reply({"error": "no alert has that number"}, 404)
        number = int(alert_id)
        alert, detections, stored = await db.read(lambda cursor: _alert_view(cursor, number))
        if alert is None:
            return reply({"error": "no alert has that number"}, 404)
        return reply(
            {
                "alert": _alert_json(alert),
                "detections": [_detection_json(found, stored) for found in detections],
            }
        )

    @app.post("/api/alerts/{alert_id}/close")
    async def api_close(alert_id: str) -> Response:
        if not ALERT_ID.fullmatch(alert_id):
            return reply({"error": "no alert has that number"}, 404)
        result = await close(int(alert_id))
        if result == "unknown":
            return reply({"error": "no alert has that number"}, 404)
        return reply({"alert_id": int(alert_id), "result": result})

    @app.get("/api/rules")
    async def api_rules() -> Response:
        rules = await load()
        runs = await db.read(rule_runs)
        return reply(
            {
                "rules_dir_missing": rules.folder_missing,
                "rules": _rule_rows(rules, runs),
                "errors": [{"file": e.file, "message": e.message} for e in rules.errors],
            }
        )

    # --- pages --------------------------------------------------------------------------------

    @app.get("/alerts", response_class=HTMLResponse)
    async def alerts_page(status: str | None = None) -> HTMLResponse:
        ok, wanted = _status(status)
        if not ok:
            return page("message.html", 400, title="Alerts", message="Pick open or closed.")
        try:
            found = await db.read(
                _storage(lambda cursor: list_alerts(cursor, status=wanted, limit=LIST_LIMIT))
            )
        except (DatabaseBusy, DatabaseClosed, ReadTimeout, StorageError) as error:
            return trouble_page("Alerts", error)
        # `status` is the HTTP status in page(): the filter goes in as `shown`.
        return page("alerts.html", title="Alerts", alerts=found, shown=wanted, limit=LIST_LIMIT)

    @app.get("/alerts/badge", response_class=HTMLResponse)
    async def alerts_badge() -> HTMLResponse:
        # Phase 9: HTMX loads this into the Alerts button. It is a nice-to-have, so a busy or
        # broken database leaves the badge out instead of showing an error in the bar.
        try:
            count = await db.read(_storage(count_open_alerts))
        except (DatabaseBusy, DatabaseClosed, ReadTimeout, StorageError):
            return HTMLResponse("")
        if count < 1:
            return HTMLResponse("")
        shown = "99+" if count > BADGE_MAX else str(count)
        noun = "alert" if count == 1 else "alerts"
        return HTMLResponse(f'<span class="badge" aria-label="{count} open {noun}">{shown}</span>')

    @app.get("/alerts/{alert_id}", response_class=HTMLResponse)
    async def alert_page(alert_id: str) -> HTMLResponse:
        if not ALERT_ID.fullmatch(alert_id):
            return page("message.html", 404, title="Alert", message="No alert has that number.")
        number = int(alert_id)
        try:
            found = await db.read(lambda cursor: _alert_page_view(cursor, number))
        except (DatabaseBusy, DatabaseClosed, ReadTimeout, StorageError) as error:
            return trouble_page("Alert", error)
        alert = found.alert
        if alert is None:
            return page("message.html", 404, title="Alert", message="No alert has that number.")
        # Phase 9: the rule as it loads now, for its description and text. A rule that was
        # renamed, removed or broken since is None, and the page says so.
        rules = await load()
        rule = next((r for r in rules.rules if r.name == alert.rule_name), None)
        detections = found.detections
        return page(
            "alert.html",
            title=f"Alert {number}",
            layout="alert",
            alert=alert,
            detections=detections,
            stored=found.stored,
            latest=detections[-1] if detections else None,
            events=found.events,
            rows=[result_row(event) for event in found.events.events],
            dots=timeline(found.events.events, alert.first_start, alert.last_end),
            listed=len({e for d in detections for e in d.event_ids}),
            open_alerts=found.open_alerts,
            rule=rule,
            rule_text=None if rule is None else rule_lines(rule.text),
            changed=rule is not None and any(d.rule_version != rule.version for d in detections),
        )

    @app.post("/alerts/{alert_id}/close", response_model=None)
    async def close_from_page(alert_id: str) -> Response:
        if not ALERT_ID.fullmatch(alert_id):
            return page("message.html", 404, title="Alert", message="No alert has that number.")
        try:
            result = await close(int(alert_id))
        except (DatabaseClosed, StorageError) as error:
            return trouble_page("Alert", error)
        if result == "unknown":
            return page("message.html", 404, title="Alert", message="No alert has that number.")
        # 303 See Other: the browser follows it with a GET, so a reload never closes twice.
        return RedirectResponse(f"/alerts/{int(alert_id)}", status_code=303)

    @app.get("/rules", response_class=HTMLResponse)
    async def rules_page() -> HTMLResponse:
        rules = await load()
        try:
            runs = await db.read(_storage(rule_runs))
        except (DatabaseBusy, DatabaseClosed, ReadTimeout, StorageError) as error:
            return trouble_page("Rules", error)
        return page(
            "rules.html",
            title="Rules",
            rules=_rule_rows(rules, runs),
            errors=rules.errors,
            missing=rules.folder_missing,
            rules_dir=str(settings.rules_dir),
        )


def _trouble(error: Exception) -> tuple[int, str]:
    if isinstance(error, ReadTimeout):
        return 504, str(error)
    if isinstance(error, DatabaseBusy | DatabaseClosed):
        return 503, str(error)
    log.error("database error: %s", str(error).partition("\n")[0][:1024])
    return 500, "The database could not answer; see the server log."
