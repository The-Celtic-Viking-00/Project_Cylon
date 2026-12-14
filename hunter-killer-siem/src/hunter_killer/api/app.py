"""The JSON API: `create_app`. Phase 6, Block 6.3.

Rules: docs/build-plan.md, Phase 6, Block 6.3; docs/architecture.md, "API (Phase 6)".

    POST /api/search          {"query", "start", "end"} -> {"capped", "events", "unreadable"}
    GET  /api/events/{id}     one stored event (id: 64 lowercase hex characters) or 404
    GET  /api/health          the ingestion health report (Block 6.2)
    /api/alerts, /api/alerts/{id}, /api/alerts/{id}/close, /api/rules: Phase 5, `api/alerts.py`

Every error is JSON: `{"error": "..."}`, plus `"line"` and `"column"` for a query mistake (400).
A busy database is 503, a search past the time limit 504.

**Guards on every request** (`_Guard`, an ASGI middleware: code that sees each request before the
routes and each reply after them):

- **Host.** The `Host` header must be one of this machine's names with the configured port, such
  as `127.0.0.1:8000`. A web page on another site can point its own domain name at 127.0.0.1
  ("DNS rebinding"); the browser then sends that domain as the Host, and it is refused (400).
- **Origin.** A POST from a page on another site is refused (403): its `Origin` header (or
  `Sec-Fetch-Site`) gives it away. `POST /api/search` also needs `Content-Type: application/json`,
  which a plain HTML form on another site can't send without the browser asking us first.
- **Size.** A body over 64 KiB is refused (413) before any of it reaches a route.
- **Headers.** Every reply carries a Content-Security-Policy that lets the page load and talk only
  to this server, plus `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` and
  `Cache-Control: no-store` (log data should not sit in the browser's cache).

FastAPI's `/docs` page is off: it loads Swagger from a CDN, which the policy forbids.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable, MutableMapping
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from hunter_killer.api.alerts import add_alerts
from hunter_killer.api.db import Database, DatabaseBusy, DatabaseClosed, ReadTimeout
from hunter_killer.api.health import ingestion_health
from hunter_killer.api.pages import EVENT_ID, add_pages
from hunter_killer.config import Settings
from hunter_killer.enrich.context import Credit
from hunter_killer.search import SearchError, read_time, search
from hunter_killer.storage.connection import StorageError
from hunter_killer.storage.reader import query
from hunter_killer.udm import UdmEvent

log = logging.getLogger(__name__)

MAX_BODY_BYTES = 64 * 1024  # 64 KiB: a 10,000-character query, every character escaped, still fits
LOOPBACK_NAMES = ("127.0.0.1", "localhost", "[::1]")
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# 'self' means this server only. 'none' means nothing at all.
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; "
    "object-src 'none'"
)
SECURITY_HEADERS = {
    "content-security-policy": CSP,
    "x-content-type-options": "nosniff",  # never guess a file's type from its bytes
    "x-frame-options": "DENY",  # no other page may show this one in a frame
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}

# ASGI's three building blocks, as type names. `scope` describes the request, `receive` gets its
# body, `send` writes the reply. Messages are plain dicts.
Message = MutableMapping[str, Any]
Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class SearchRequest(BaseModel):
    """The body of `POST /api/search`: times are ISO 8601 text with a zone, as in the CLI."""

    # strict: "query": 5 is refused rather than turned into "5"; forbid: no unknown fields.
    model_config = ConfigDict(strict=True, extra="forbid")

    query: str
    start: str
    end: str


class _Json(JSONResponse):
    """JSON with every non-ASCII character escaped (`\\u202e`), and no NaN (not valid JSON)."""

    def render(self, content: Any) -> bytes:
        return json.dumps(content, ensure_ascii=True, allow_nan=False).encode("ascii")


def _error(status: int, message: str, **extra: Any) -> _Json:
    return _Json({"error": message, **extra}, status_code=status)


def create_app(
    db: Database,
    settings: Settings,
    *,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    credits: Callable[[], tuple[Credit, ...]] = tuple,
) -> FastAPI:
    """The web app over `db`. `clock` gives "now" for the health report (tests freeze it).

    `credits` gives the GeoIP credit lines to show on every page (Phase 8), read fresh for each
    page because the watcher can load or swap a database while the server runs.
    """
    app = FastAPI(
        title="Hunter-Killer SIEM",
        docs_url=None,  # Swagger loads from a CDN: off
        redoc_url=None,
        swagger_ui_oauth2_redirect_url=None,
        default_response_class=_Json,
    )
    app.add_middleware(_Guard, hosts=allowed_hosts(settings), port=settings.api_port)

    # A decorator (@...) registers the function below it: here, as the handler for an error type.
    @app.exception_handler(SearchError)
    async def _search_error(_: Request, error: SearchError) -> _Json:
        return _error(400, str(error), line=error.line, column=error.column)

    @app.exception_handler(DatabaseBusy)
    async def _busy(_: Request, error: DatabaseBusy) -> _Json:
        reply = _error(503, str(error))
        reply.headers["retry-after"] = "1"
        return reply

    @app.exception_handler(DatabaseClosed)
    async def _closed(_: Request, error: DatabaseClosed) -> _Json:
        return _error(503, str(error))

    @app.exception_handler(ReadTimeout)
    async def _timeout(_: Request, error: ReadTimeout) -> _Json:
        return _error(504, str(error))

    @app.exception_handler(StorageError)
    async def _storage(_: Request, error: StorageError) -> _Json:
        # The full message is for the server log; the reply says only what failed.
        log.error("database error: %s", str(error).partition("\n")[0][:1024])
        return _error(500, "the database could not answer; see the server log")

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, error: StarletteHTTPException) -> _Json:
        return _error(error.status_code, str(error.detail))  # 404 for an unknown page, 405 ...

    @app.post("/api/search")
    async def api_search(request: Request) -> _Json:
        kind = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if kind != "application/json":
            return _error(415, "send the search as JSON (Content-Type: application/json)")
        try:
            # The body is read here, not by FastAPI, so a bad one never echoes its values back.
            asked = SearchRequest.model_validate_json(await request.body())
        except ValidationError as error:
            return _error(400, _first_problem(error))
        start, end = read_time("start", asked.start), read_time("end", asked.end)
        result = await db.read(lambda cursor: search(cursor, asked.query, start, end))
        return _Json(result.document())

    @app.get("/api/events/{event_id}")
    async def api_event(event_id: str) -> _Json:
        if not EVENT_ID.fullmatch(event_id):
            return _error(404, "no event has that id (an id is 64 lowercase hex characters)")
        rows = await db.read(
            lambda cursor: query(
                cursor,
                "SELECT source_file, record_index, event FROM events WHERE event_id = ?",
                [event_id],
            )
        )
        if not rows:
            return _error(404, "no event has that id")
        row = rows[0]
        try:
            event = UdmEvent.model_validate_json(row["event"])
        except ValidationError:
            # As in search (P4-fix): say which archived file to reprocess, never crash.
            return _error(
                409,
                "this stored event can't be read by this version; reprocess its file",
                source_file=row["source_file"],
                record_index=row["record_index"],
            )
        return _Json(event.model_dump(mode="json"))

    @app.get("/api/health")
    async def api_health() -> _Json:
        now = clock()
        report = await db.read(
            lambda cursor: ingestion_health(cursor, inbox_dir=settings.inbox_dir, now=now)
        )
        return _Json(report.model_dump(mode="json"))

    # Block 6.4: /, /search, /events/{id}, /health, /static
    page = add_pages(app, db, settings, clock, credits)
    # Phase 5, Block 5.9: /api/alerts, /api/rules and their pages
    add_alerts(app, db, settings, page, lambda content, status=200: _Json(content, status))
    return app


def allowed_hosts(settings: Settings) -> frozenset[str]:
    """This machine's names, plus the configured `api_host`, as a Host header writes them."""
    names = set(LOOPBACK_NAMES)
    # Settings accept only "localhost", "::1" or an IPv4 loopback address (Block 6.0). An IPv6
    # address goes in brackets in a Host header: [::1]:8000.
    names.add("[::1]" if settings.api_host == "::1" else settings.api_host)
    return frozenset(names)


def _first_problem(error: ValidationError) -> str:
    """pydantic's first problem as "field: why", without the value that was sent."""
    problem = error.errors()[0]
    where = ".".join(str(part) for part in problem["loc"]) or "the body"
    return f"{where}: {problem['msg']}"[:1024]


class _Guard:
    """The request guards described in the module docstring."""

    def __init__(self, app: ASGIApp, *, hosts: frozenset[str], port: int) -> None:
        self.app = app
        self.hosts = frozenset(f"{name}:{port}" for name in hosts)
        self.origins = frozenset(f"http://{name}:{port}" for name in hosts)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":  # "lifespan" (start and stop): nothing to guard
            await self.app(scope, receive, send)
            return
        refusal = self._refusal(scope)
        if refusal is not None:
            await _reply(send, *refusal)
            return
        body = await _read_body(receive)
        if body is None:  # the client went away while sending
            return
        if len(body) > MAX_BODY_BYTES:
            await _reply(send, 413, f"the request body is over {MAX_BODY_BYTES // 1024} KiB")
            return

        delivered = False

        async def replay() -> Message:
            # The route reads the body we already hold; after that, the real stream (which only
            # says "disconnected" from here on).
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        started = False

        async def send_with_headers(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                message["headers"] = _with_security_headers(message.get("headers", []))
            await send(message)

        try:
            await self.app(scope, replay, send_with_headers)
        except Exception:
            # An error nothing else handled: still a JSON reply with the guard headers, and the
            # error is raised on so the server logs it.
            if not started:
                await _reply(send, 500, "the server hit an unexpected error; see the server log")
            raise

    def _refusal(self, scope: Scope) -> tuple[int, str] | None:
        headers = _headers(scope)
        hosts = headers.get("host", [])
        if len(hosts) != 1 or hosts[0].lower() not in self.hosts:
            return 400, "this server answers only to its own address, such as 127.0.0.1"
        if scope["method"] not in _SAFE_METHODS:
            origins = headers.get("origin", [])
            if any(origin.lower() not in self.origins for origin in origins):
                return 403, "requests from other sites are refused"
            if any(
                site not in ("same-origin", "none") for site in headers.get("sec-fetch-site", [])
            ):
                return 403, "requests from other sites are refused"
        lengths = headers.get("content-length", [])
        if any(not length.isdigit() or int(length) > MAX_BODY_BYTES for length in lengths):
            return 413, f"the request body is over {MAX_BODY_BYTES // 1024} KiB"
        return None


def _headers(scope: Scope) -> dict[str, list[str]]:
    """The request's headers by lowercase name; a header sent twice keeps both values."""
    found: dict[str, list[str]] = {}
    for name, value in scope["headers"]:
        # latin-1 turns every byte into one character, so no header can fail to decode.
        found.setdefault(name.decode("latin-1").lower(), []).append(value.decode("latin-1"))
    return found


async def _read_body(receive: Receive) -> bytes | None:
    """The whole body, but never more than one byte past the limit. None if the client left."""
    chunks: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return None
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            return b"x" * (MAX_BODY_BYTES + 1)  # only the size matters now
        chunks.append(chunk)
        if not message.get("more_body", False):
            return b"".join(chunks)


def _with_security_headers(headers: list[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    """The reply's headers with the guard headers set, replacing any of the same name."""
    ours = {
        name.encode("latin-1"): value.encode("latin-1") for name, value in SECURITY_HEADERS.items()
    }
    kept = [(name, value) for name, value in headers if name.lower() not in ours]
    return kept + list(ours.items())


async def _reply(send: Send, status: int, message: str) -> None:
    """A JSON error reply sent straight from the guard, with the guard headers."""
    body = json.dumps({"error": message}, ensure_ascii=True).encode("ascii")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": _with_security_headers(headers),
        }
    )
    await send({"type": "http.response.body", "body": body})
