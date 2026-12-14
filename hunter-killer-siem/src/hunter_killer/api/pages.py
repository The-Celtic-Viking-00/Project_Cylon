"""The pages: search, one event, ingestion health. Phase 6, Block 6.4.

Rules: docs/build-plan.md, Phase 6, Block 6.4; docs/architecture.md, "API (Phase 6)".

    GET  /                  the search page
    POST /search            a search from the page's form (the whole page, or just the results
                            when HTMX asks: it sends the header `HX-Request: true`)
    GET  /events/{id}       one event, every value under its UDM path, grouped by noun
    GET  /health            the ingestion health report (Block 6.2)
    /alerts, /alerts/{id}, /rules   Phase 5, Block 5.9: see `api/alerts.py`
    GET  /static/...        HTMX and the style sheet, from this package (never a CDN)

**Two layers of output safety.** Jinja's autoescape turns `<` into `&lt;` (and so on) in every
value, so stored log text can't become markup. Then the `visible` filter writes every unprintable
character as an escape (`\\u202e`), so it can't change how the text reads (see `display.py`).

**HTMX** (a small script that sends a form in the background and swaps the answer into the page)
is set, in the `htmx-config` meta tag, to run no script from a reply (`allowScriptTags`, `allowEval`
off), to talk to this server only (`selfRequestsOnly`), to add no inline style (the CSP would
refuse it), and to keep no copies of pages in the browser's storage (`historyCacheSize: 0`).
Without JavaScript the form still works as a plain POST that returns the whole page.

The form body is `application/x-www-form-urlencoded` (`query=...&range=24h`), read with Python's
own `urllib.parse.parse_qs`: no extra library.

**Phase 9, Block 9.2.** The results are regrouped and counted by `api/view.py`. A facet button
sends one more field, `add=<path>=<value>`: the server (never the browser) writes the new query
with `view.narrow`, runs it, and shows it in the query box. For HTMX, which swaps in only the
results, the reply also carries the query box again marked `hx-swap-oob` ("out of band": HTMX puts
it in place of the element with the same id), so the box always shows the query that ran.
"""

from __future__ import annotations

import logging
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import duckdb
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, PackageLoader, StrictUndefined
from pydantic import ValidationError

from hunter_killer.api.alert_view import severity_chip
from hunter_killer.api.db import Database, DatabaseBusy, DatabaseClosed, ReadTimeout
from hunter_killer.api.health import WAITING_CAP, ingestion_health
from hunter_killer.api.view import (
    FACET_PATHS,
    PIVOT_PATHS,
    addable,
    clause,
    count_facets,
    more_addresses,
    narrow,
    pivots,
    result_row,
    split_context,
    status_chip,
)
from hunter_killer.config import Settings
from hunter_killer.detect.report import value as json_value
from hunter_killer.display import flatten, printable, visible
from hunter_killer.enrich.context import Credit
from hunter_killer.search import SearchError, SearchResult, search
from hunter_killer.storage.connection import StorageError
from hunter_killer.storage.detections import AlertLink, alerts_with_event
from hunter_killer.storage.reader import query
from hunter_killer.udm import UdmEvent

log = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).parent / "static"
EVENT_ID = re.compile(r"[0-9a-f]{64}")  # a SHA-256 in hex, as make_event_id writes it
# add: a facet button (Block 9.2); pivot: a pivot button in the event panel (Block 9.3).
FORM_FIELDS = ("query", "range", "start", "end", "add", "pivot")
PIVOT_AROUND = timedelta(hours=12)  # the full event page's pivots: 12 hours either side
# The quick ranges on the search page: (form value, label, length). "custom" uses start and end.
RANGES = (
    ("1h", "Last hour", timedelta(hours=1)),
    ("24h", "Last 24 hours", timedelta(hours=24)),
    ("7d", "Last 7 days", timedelta(days=7)),
    ("30d", "Last 30 days", timedelta(days=30)),
)
DEFAULT_RANGE = "24h"
_LENGTHS = {value: length for value, _, length in RANGES}
# Phase 9, Block 9.1: a page's first title word -> (the nav button marked as current, the bar's
# label). "Alert 3" and "Alert" both belong to Alerts; an event belongs to Search.
PLACES = {
    "Search": ("search", "UDM Search"),
    "Event": ("search", "Event"),
    "Ingestion": ("health", "Health"),
    "Health": ("health", "Health"),
    "Alerts": ("alerts", "Alerts"),
    "Alert": ("alerts", "Alerts"),
    "Rules": ("rules", "Rules"),
}


class FormError(ValueError):
    """The search form came in wrong: shown on the page as a 400."""


@dataclass(frozen=True, slots=True)
class SearchForm:
    """What the form asked for, after checking. Times are UTC."""

    query: str
    range: str
    start: datetime
    end: datetime
    start_text: str  # as typed, to fill the form again
    end_text: str
    rewritten: bool = False  # True when a facet or pivot button changed the query (Block 9.2)


def _environment() -> Environment:
    # autoescape=True: every {{ value }} is HTML-escaped. StrictUndefined: a misspelt name in a
    # template is an error, not silently empty.
    env = Environment(
        loader=PackageLoader("hunter_killer.api", "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["visible"] = visible
    env.filters["printable"] = printable
    env.filters["utc"] = utc_text
    env.filters["span"] = span_text
    env.filters["json"] = json_value  # a match value or outcome as ASCII-escaped JSON (Phase 5)
    env.filters["shell"] = shell_word  # a stored file name, ready to paste into a shell (P6-fix)
    env.globals["result_row"] = result_row  # Phase 9: one result regrouped (api/view.py)
    env.globals["count_facets"] = count_facets
    env.filters["status_chip"] = status_chip  # "receiving" -> "chip-allow" (api/view.py)
    env.filters["severity_chip"] = severity_chip  # "HIGH" -> "sev-high" (api/alert_view.py)
    return env


def server_address(host: str, port: int) -> str:
    """Where the pages are served, for the bar: `127.0.0.1:8000`, or `[::1]:8000` for IPv6."""
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def shell_word(name: object) -> str:
    """A stored file name as one shell word, the same way the command line shows it (P6-fix).

    `printable` first, so no control character reaches the page; then `shlex.quote`, which wraps
    the name in single quotes when the shell would split it or run part of it (a space, `;`,
    `$(...)`). Without the quotes, a name such as `x.log; rm -rf ~` would be two commands when
    pasted into a terminal.
    """
    return shlex.quote(printable(str(name)))


def add_pages(
    app: FastAPI,
    db: Database,
    settings: Settings,
    clock: Callable[[], datetime],
    credits: Callable[[], tuple[Credit, ...]] = tuple,
) -> Callable[..., HTMLResponse]:
    """Register the pages and the static files on `app` (called by `create_app`). Returns the
    function that renders a page, for the alert and rule pages (Phase 5, `api/alerts.py`)."""
    env = _environment()
    server = server_address(settings.api_host, settings.api_port)

    def page(name: str, status: int = 200, **context: Any) -> HTMLResponse:
        section, label = PLACES.get(str(context.get("title", "")).split(" ")[0], (None, ""))
        frame: dict[str, Any] = {
            "section": section,
            "bar_label": label,
            "server_address": server,
            "layout": "page",
        }
        html = env.get_template(name).render(ranges=RANGES, credits=credits(), **(frame | context))
        return HTMLResponse(html, status_code=status)

    def search_page(status: int = 200, **context: Any) -> HTMLResponse:
        defaults: dict[str, Any] = {
            "query": "",
            "range": DEFAULT_RANGE,
            "start_text": "",
            "end_text": "",
            "outcome": None,
            "rewritten": False,  # the box is on the page already; no out-of-band copy needed
            "layout": "search",
        }
        return page("search.html", status, title="Search", **(defaults | context))

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", response_class=HTMLResponse)
    async def search_home() -> HTMLResponse:
        return search_page()

    @app.post("/search", response_class=HTMLResponse)
    async def search_post(request: Request) -> HTMLResponse:
        fragment = request.headers.get("hx-request") == "true"
        kind = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if kind != "application/x-www-form-urlencoded":
            outcome = Outcome(error="send the search from the search form", status=415)
            return _answer(page, search_page, fragment, outcome, {})
        try:
            form = read_form(await request.body(), clock())
        except FormError as error:
            return _answer(page, search_page, fragment, Outcome(error=str(error), status=400), {})
        filled = {
            "query": form.query,
            "range": form.range,
            "start_text": form.start_text,
            "end_text": form.end_text,
        }
        outcome = await _run_search(db, form)
        return _answer(page, search_page, fragment, outcome, filled, rewritten=form.rewritten)

    async def event_view(event_id: str) -> tuple[int, dict[str, Any]]:
        """Read one event for its page or its panel: (HTTP status, what the template shows).

        On failure the context holds only `message`. Both views read the same way, so the
        panel can never show less (or other) than the page (Block 9.3).
        """
        if not EVENT_ID.fullmatch(event_id):
            return 404, {"message": "No event has that id (an id is 64 lowercase hex characters)."}

        def read(cursor: duckdb.DuckDBPyConnection) -> tuple[list[dict[str, Any]], list[AlertLink]]:
            rows = query(
                cursor,
                "SELECT source_file, record_index, event FROM events WHERE event_id = ?",
                [event_id],
            )
            if not rows:
                return rows, []
            try:
                return rows, alerts_with_event(cursor, event_id)
            except duckdb.Error as error:  # one error type for the caller, as query() gives
                raise StorageError(
                    f"reading the alerts that hold an event failed: {error}"
                ) from error

        try:
            rows, links = await db.read(read)
        except (DatabaseBusy, DatabaseClosed, ReadTimeout, StorageError) as error:
            outcome = _database_trouble(error)
            return outcome.status, {"message": outcome.error}
        if not rows:
            return 404, {"message": "No event has that id."}
        row = rows[0]
        try:
            event = UdmEvent.model_validate_json(row["event"])
        except ValidationError:
            return 409, {
                "message": (
                    "This stored event can't be read by this version. Reprocess its file: "
                    f"hunter-killer reprocess {shell_word(row['source_file'])} "
                    f"(record {row['record_index']})."
                )
            }
        context, groups = split_context(flatten(event))
        return 200, {
            "event": event,
            "event_id": event_id,
            "row": result_row(event),
            "context": context,
            "groups": groups,
            "alerts": links,
            "pivots": pivots(event),
            "more_addresses": more_addresses(event),
            # The full page has no search range to keep, so its pivots search the 24 hours
            # around the event (the panel's pivots use the search form's own range instead).
            "around": around(event.metadata.event_timestamp),
            "source_file": row["source_file"],
            "record_index": row["record_index"],
        }

    @app.get("/events/{event_id}", response_class=HTMLResponse)
    async def event_page(event_id: str) -> HTMLResponse:
        status, context = await event_view(event_id)
        name = "message.html" if "message" in context else "event.html"
        return page(name, status, title="Event", **context)

    @app.get("/events/{event_id}/panel", response_class=HTMLResponse)
    async def event_panel(event_id: str) -> HTMLResponse:
        """The same event as a fragment for the search page's side panel (HTMX swaps it in)."""
        status, context = await event_view(event_id)
        return page("panel.html", status, title="Event", **({"message": None} | context))

    @app.get("/health", response_class=HTMLResponse)
    async def health_page() -> HTMLResponse:
        now = clock()
        try:
            report = await db.read(
                lambda cursor: ingestion_health(cursor, inbox_dir=settings.inbox_dir, now=now)
            )
        except (DatabaseBusy, DatabaseClosed, ReadTimeout, StorageError) as error:
            outcome = _database_trouble(error)
            return page("message.html", outcome.status, title="Health", message=outcome.error)
        return page("health.html", title="Ingestion health", report=report, waiting_cap=WAITING_CAP)

    return page


@dataclass(frozen=True, slots=True)
class Outcome:
    """What a search from the page came to: a result, or an error with its HTTP status."""

    result: SearchResult | None = None
    error: str | None = None
    line: int = 0
    column: int = 0
    status: int = 200
    start: datetime | None = None
    end: datetime | None = None


async def _run_search(db: Database, form: SearchForm) -> Outcome:
    try:
        result = await db.read(lambda cursor: search(cursor, form.query, form.start, form.end))
    except SearchError as error:
        return Outcome(error=str(error), line=error.line, column=error.column, status=400)
    except (DatabaseBusy, DatabaseClosed, ReadTimeout, StorageError) as error:
        return _database_trouble(error)
    return Outcome(result=result, start=form.start, end=form.end)


def _database_trouble(error: Exception) -> Outcome:
    if isinstance(error, ReadTimeout):
        return Outcome(error=str(error), status=504)
    if isinstance(error, DatabaseBusy | DatabaseClosed):
        return Outcome(error=str(error), status=503)
    log.error("database error: %s", str(error).partition("\n")[0][:1024])
    return Outcome(error="The database could not answer; see the server log.", status=500)


def _answer(
    page: Callable[..., HTMLResponse],
    search_page: Callable[..., HTMLResponse],
    fragment: bool,
    outcome: Outcome,
    filled: dict[str, Any],
    *,
    rewritten: bool = False,
) -> HTMLResponse:
    """Just the results for HTMX, or the whole search page for a plain form post.

    `rewritten`: a facet button changed the query, so the HTMX reply also carries the new query
    box (out of band). A whole page has the box in it already.
    """
    if fragment:
        query = filled.get("query", "")
        return page(
            "results.html", outcome.status, outcome=outcome, rewritten=rewritten, query=query
        )
    return search_page(outcome.status, outcome=outcome, **filled)


def read_form(body: bytes, now: datetime) -> SearchForm:
    """Check the search form's body; raises `FormError` with a message for the page."""
    try:
        text = body.decode("utf-8")
        # keep_blank_values: an empty "start=" is kept (and ignored unless the range is custom).
        # max_num_fields: a body of 10,000 tiny fields is refused before it is split up.
        fields = parse_qs(
            text, keep_blank_values=True, max_num_fields=len(FORM_FIELDS), errors="strict"
        )
    except (UnicodeDecodeError, ValueError):
        raise FormError("the form could not be read; send it from the search page") from None
    unknown = sorted(set(fields) - set(FORM_FIELDS))
    if unknown:
        raise FormError("the form has fields the search page doesn't send")
    if any(len(values) > 1 for values in fields.values()):
        raise FormError("the form sent a field twice")
    # {name: values[0]}: parse_qs gives a list for each name; one value each is all we allow.
    got = {name: values[0] for name, values in fields.items()}
    query, rewritten = got.get("query", ""), False
    if "add" in got and "pivot" in got:
        raise FormError("the form sent both a facet and a pivot; send one")
    if "add" in got:
        query, rewritten = _add(query, got["add"]), True
    elif "pivot" in got:
        query, rewritten = _pivot(got["pivot"]), True
    choice = got.get("range", DEFAULT_RANGE)
    start_text, end_text = got.get("start", ""), got.get("end", "")
    if choice in _LENGTHS:
        end = now.astimezone(UTC)
        start = end - _LENGTHS[choice]
    elif choice == "custom":
        start, end = _page_time("start", start_text), _page_time("end", end_text)
    else:
        raise FormError("pick a time range: last hour, 24 hours, 7 days, 30 days, or custom")
    return SearchForm(query, choice, start, end, start_text, end_text, rewritten)


def _add(query: str, field: str) -> str:
    """The query with a facet button's `<path>=<value>` added (Block 9.2, `view.narrow`).

    The path must be one the page counts, and the value one it offers a button for: anything else
    did not come from the page, so it is refused rather than quietly turned into a query.
    """
    # partition splits at the first "=": a path never holds one, a value may ("a=b" stays whole).
    path, sep, value = field.partition("=")
    if not sep or path not in FACET_PATHS:
        raise FormError("the form asked to add a field the search page doesn't count")
    if not addable(value):
        raise FormError("that value can't be added from the page; type it into the query")
    return narrow(query, path, value)


def _pivot(field: str) -> str:
    """A pivot button's `<path>=<value>` as a new query of its own (Block 9.3, `view.clause`)."""
    path, sep, value = field.partition("=")
    if not sep or path not in PIVOT_PATHS:
        raise FormError("the form asked to pivot on a field the event panel doesn't offer")
    if not addable(value):
        raise FormError("that value can't be searched from the page; type it into the query")
    return clause(path, value)


def _page_time(name: str, text: str) -> datetime:
    """A time typed on the page. The page says UTC, so a time with no zone is read as UTC."""
    if not text:
        raise FormError(f"a custom range needs a {name} time")
    try:
        value = datetime.fromisoformat(text)
        if value.utcoffset() is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)
    except (ValueError, OverflowError):
        raise FormError(
            f"the {name} time {text!r} is not a time such as 2026-12-10T08:00:00"
        ) from None


def around(moment: datetime) -> tuple[str, str]:
    """The full event page's pivot range: `PIVOT_AROUND` either side of `moment`, as the custom
    range fields want it (UTC, no zone, whole seconds). Clamped at the calendar's ends, so an
    event dated 0001-01-01 still gets a range instead of an OverflowError."""
    moment = moment.astimezone(UTC)
    low = datetime.min.replace(tzinfo=UTC)
    high = datetime.max.replace(tzinfo=UTC)
    start = moment - PIVOT_AROUND if moment - low > PIVOT_AROUND else low
    end = moment + PIVOT_AROUND if high - moment > PIVOT_AROUND else high
    # isoformat, not strftime: strftime writes the year 1 as "1", which is not a time Python reads.
    return _field_time(start), _field_time(end)


def _field_time(moment: datetime) -> str:
    return moment.replace(tzinfo=None).isoformat(timespec="seconds")


def utc_text(moment: datetime | None) -> str:
    """A time as UTC text ending in Z: 2026-12-09T08:00:00Z."""
    if moment is None:
        return ""
    return moment.astimezone(UTC).isoformat().removesuffix("+00:00") + "Z"


def span_text(seconds: int | None) -> str:
    """A number of seconds in words a person reads at a glance: 2 d 3 h, 5 min, 40 s."""
    if seconds is None:
        return ""
    sign, seconds = ("-", -seconds) if seconds < 0 else ("", seconds)
    days, rest = divmod(seconds, 86_400)  # divmod gives (whole part, remainder) in one step
    hours, rest = divmod(rest, 3_600)
    minutes, secs = divmod(rest, 60)
    if days:
        return f"{sign}{days} d {hours} h"
    if hours:
        return f"{sign}{hours} h {minutes} min"
    if minutes:
        return f"{sign}{minutes} min"
    return f"{sign}{secs} s"
