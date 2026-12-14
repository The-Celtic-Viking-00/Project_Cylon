"""Tests for the JSON API: Phase 6, Block 6.3 (`api/app.py`, `create_app`).

Rules: docs/build-plan.md, Phase 6, Block 6.3; docs/architecture.md, "API (Phase 6)":

- `POST /api/search` with `{"query", "start", "end"}` gives the `search --json` document. A query
  or time mistake is 400 `{"error", "line", "column"}`; a body that is not the right JSON is 400
  (415 if it isn't JSON at all), and never echoes what was sent.
- `GET /api/events/{id}` (64 lowercase hex characters) or 404; an unreadable stored row is 409
  naming the file to reprocess. `GET /api/health` is the Block 6.2 report.
- Busy database 503 (with Retry-After), time limit 504, database error 500 with no details.
- Guards: Host must be this machine with the configured port (400); a POST from another site is
  403; a body over 64 KiB is 413; every reply (errors too) carries the security headers.
- `/docs` and `/redoc` are off; `/openapi.json` stays.

`TestClient` (from Starlette, through httpx) calls the app in-process, as a browser would over
HTTP, without opening a port.
"""

import asyncio
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest
from fastapi.testclient import TestClient

from hunter_killer.api.app import (
    CSP,
    MAX_BODY_BYTES,
    SECURITY_HEADERS,
    allowed_hosts,
    create_app,
)
from hunter_killer.api.db import Database, DatabaseBusy, DatabaseClosed, ReadTimeout
from hunter_killer.config import Settings
from hunter_killer.search import search
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import LogType, UdmEvent, make_event_id

T0 = datetime(2026, 12, 9, 8, 0, tzinfo=UTC)
NOW = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)
BASE = "http://127.0.0.1:8000"
RLO = chr(0x202E)  # RIGHT-TO-LEFT OVERRIDE: flips how the text after it is shown


def _event(i: int, hostname: str = "web1") -> UdmEvent:
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, f"event {i}", 1),
                "event_type": "USER_LOGIN",
                "event_timestamp": T0 + timedelta(minutes=i),
                "log_type": "NIX_SYSTEM",
            },
            "principal": {"hostname": hostname, "ip": ["10.0.0.1"]},
            "target": {"user": {"userid": f"user{i}"}},
        }
    )


EVENTS = [_event(0), _event(1), _event(2, hostname="evil" + RLO + "gpj.exe")]
RANGE = {"start": "2026-12-09T08:00:00Z", "end": "2026-12-09T09:00:00Z"}


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(db_path=tmp_path / "hk.duckdb", inbox_dir=tmp_path / "inbox")


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path)
    create_schema(c)
    write(
        c,
        [
            StoredEvent(event=e, source_file="auth.log", record_index=i + 1)
            for i, e in enumerate(EVENTS)
        ],
    )
    yield c
    c.close()


@pytest.fixture
def client(con: duckdb.DuckDBPyConnection, settings: Settings) -> TestClient:
    db = Database(con, timeout_seconds=5, memory_mb=256)
    return TestClient(create_app(db, settings, clock=lambda: NOW), base_url=BASE)


def _search(client: TestClient, query: str, **headers: str) -> Any:
    return client.post("/api/search", json={"query": query, **RANGE}, headers=headers)


def _assert_guard_headers(reply: Any) -> None:
    for name, value in SECURITY_HEADERS.items():
        assert reply.headers[name] == value, name


# --- POST /api/search ----------------------------------------------------------------------------


def test_a_search_returns_the_same_document_as_the_command_line(
    client: TestClient, con: duckdb.DuckDBPyConnection
) -> None:
    reply = _search(client, 'principal.ip = "10.0.0.1"')
    assert reply.status_code == 200
    expected = search(con, 'principal.ip = "10.0.0.1"', T0, T0 + timedelta(hours=1)).document()
    assert reply.json() == expected
    assert [e["target"]["user"]["userid"] for e in reply.json()["events"]] == [
        "user2",
        "user1",
        "user0",
    ]
    assert reply.json()["capped"] is False and reply.json()["unreadable"] == []


def test_unprintable_text_is_escaped_in_the_json(client: TestClient) -> None:
    reply = _search(client, "principal.hostname = /evil/")
    assert RLO not in reply.text  # the raw character never leaves the server
    assert "\\u202e" in reply.text
    assert reply.json()["events"][0]["principal"]["hostname"] == "evil" + RLO + "gpj.exe"


def test_a_query_mistake_is_400_with_line_and_column(client: TestClient) -> None:
    reply = _search(client, 'principal.ip = "10.0.0.1" AND\n  nosuch.field = "x"')
    assert reply.status_code == 400
    body = reply.json()
    assert set(body) == {"error", "line", "column"}
    assert (body["line"], body["column"]) == (2, 3)
    assert "nosuch.field" in body["error"]


@pytest.mark.parametrize(
    ("start", "end", "words"),
    [
        ("yesterday", "2026-12-09T09:00:00Z", "not an ISO 8601 time"),
        ("2026-12-09T08:00:00", "2026-12-09T09:00:00Z", "time zone"),
        ("2026-12-09T09:00:00Z", "2026-12-09T08:00:00Z", "must be after"),
        ("0001-01-01T00:00:00+05:00", "2026-12-09T09:00:00Z", "years 1 to 9999"),
    ],
)
def test_a_time_mistake_is_400(client: TestClient, start: str, end: str, words: str) -> None:
    reply = client.post(
        "/api/search", json={"query": 'principal.ip = "10.0.0.1"', "start": start, "end": end}
    )
    assert reply.status_code == 400
    assert words in reply.json()["error"]


@pytest.mark.parametrize(
    "body",
    [
        {"query": 5, **RANGE},  # strict: a number is not text
        {"start": RANGE["start"], "end": RANGE["end"]},  # no query
        {"query": "x", "SECRET_FIELD": "x", **RANGE},  # an unknown field
        ["SECRET_VALUE"],
    ],
)
def test_a_wrong_body_is_400_and_echoes_nothing(client: TestClient, body: object) -> None:
    reply = client.post("/api/search", json=body)
    assert reply.status_code == 400
    assert set(reply.json()) == {"error"}
    assert "SECRET_VALUE" not in reply.text


def test_text_that_is_not_json_is_400(client: TestClient) -> None:
    reply = client.post(
        "/api/search", content=b"{not json", headers={"content-type": "application/json"}
    )
    assert reply.status_code == 400


@pytest.mark.parametrize("kind", ["text/plain", "application/x-www-form-urlencoded", None])
def test_a_search_must_be_sent_as_json(client: TestClient, kind: str | None) -> None:
    headers = {"content-type": kind} if kind else {}
    body = json.dumps({"query": "x", **RANGE}).encode()
    reply = client.post("/api/search", content=body, headers=headers)
    assert reply.status_code == 415


# --- GET /api/events/{id} and /api/health --------------------------------------------------------


def test_one_event_by_its_id(client: TestClient) -> None:
    event_id = EVENTS[1].metadata.id
    reply = client.get(f"/api/events/{event_id}")
    assert reply.status_code == 200
    assert reply.json() == EVENTS[1].model_dump(mode="json")


@pytest.mark.parametrize(
    "event_id",
    ["0" * 64, "A" * 64, "0" * 63, "0" * 65, "..%2F..%2Fetc", "' OR 1=1 --"],
)
def test_an_unknown_or_malformed_id_is_404(client: TestClient, event_id: str) -> None:
    reply = client.get(f"/api/events/{event_id}")
    assert reply.status_code == 404
    _assert_guard_headers(reply)
    # A malformed id is refused before the database is asked, with a hint about the form. (A
    # "/" decoded from %2F makes the path match no route at all: a plain 404.)
    if "%" not in event_id:
        assert ("64 lowercase hex" in reply.json()["error"]) is (event_id != "0" * 64)


def test_an_unreadable_stored_event_is_409_naming_its_file(
    client: TestClient, con: duckdb.DuckDBPyConnection
) -> None:
    event_id = EVENTS[0].metadata.id
    con.execute("UPDATE events SET event = '[]' WHERE event_id = ?", [event_id])
    reply = client.get(f"/api/events/{event_id}")
    assert reply.status_code == 409
    assert reply.json()["source_file"] == "auth.log"
    assert reply.json()["record_index"] == 1


def test_health_is_the_block_6_2_report(client: TestClient) -> None:
    reply = client.get("/api/health")
    assert reply.status_code == 200
    body = reply.json()
    assert body["generated_at"] == "2026-12-11T12:00:00Z"
    rows = {row["log_type"]: row for row in body["log_types"]}
    # Phase 7, AUDITD and WAZUH from Blocks 10.10 and 10.11, AWS_ROUTE_53 from Block 11.2
    readable = {
        "AUDITD",
        "AWS_CLOUDTRAIL",
        "AWS_ROUTE_53",
        "AWS_VPC_FLOW",
        "NIX_SYSTEM",
        "WAZUH",
        "WINDOWS_FIREWALL",  # Block 12.2
        "SURICATA_EVE",  # Block 12.4
        "BRO_JSON",  # Block 12.8
        "VELOCIRAPTOR",  # Block 12.9
        "GUARDDUTY",  # Block 13.10
        "WINEVTLOG",
    }
    assert set(rows) == readable
    assert rows["AWS_CLOUDTRAIL"]["status"] == "no data yet"


# --- database trouble ----------------------------------------------------------------------------


class _Failing:
    """Stands in for Database: every read raises `error`."""

    def __init__(self, error: Exception) -> None:
        self.error = error

    async def read(self, fn: object) -> object:
        raise self.error


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (DatabaseBusy("the database is busy with 2 searches; try again in a moment"), 503),
        (DatabaseClosed("the server is shutting down"), 503),
        (ReadTimeout("the search took longer than 30 seconds and was stopped"), 504),
    ],
)
def test_database_limits_become_503_and_504(
    settings: Settings, error: Exception, status: int
) -> None:
    app = create_app(_Failing(error), settings)  # type: ignore[arg-type]
    reply = _search(TestClient(app, base_url=BASE), "x")
    assert reply.status_code == status
    assert reply.json() == {"error": str(error)}
    if isinstance(error, DatabaseBusy):
        assert reply.headers["retry-after"] == "1"


def test_a_database_error_is_500_without_its_details(
    settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    app = create_app(_Failing(StorageError("SECRET table detail\nmore")), settings)  # type: ignore[arg-type]
    reply = TestClient(app, base_url=BASE).get("/api/health")
    assert reply.status_code == 500
    assert "SECRET" not in reply.text
    assert "SECRET table detail" in caplog.text and "more" not in caplog.text


def test_an_unexpected_error_is_500_json_with_the_guard_headers(settings: Settings) -> None:
    app = create_app(_Failing(RuntimeError("boom")), settings)  # type: ignore[arg-type]
    reply = TestClient(app, base_url=BASE, raise_server_exceptions=False).get("/api/health")
    assert reply.status_code == 500
    assert "error" in reply.json() and "boom" not in reply.text
    _assert_guard_headers(reply)


# --- guards --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host", ["127.0.0.1:8000", "localhost:8000", "LOCALHOST:8000", "[::1]:8000"]
)
def test_this_machine_s_names_are_accepted(client: TestClient, host: str) -> None:
    assert client.get("/api/health", headers={"host": host}).status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "evil.example:8000",
        "127.0.0.1:9999",
        "127.0.0.1",
        "127.0.0.1.evil.example:8000",
        "",
        "[::1]",
    ],
)
def test_any_other_host_is_400(client: TestClient, host: str) -> None:
    reply = client.get("/api/health", headers={"host": host})
    assert reply.status_code == 400
    _assert_guard_headers(reply)


def test_the_configured_api_host_is_accepted(
    con: duckdb.DuckDBPyConnection, tmp_path: Path
) -> None:
    settings = Settings(inbox_dir=tmp_path / "inbox", api_host="127.0.0.2", api_port=8123)
    app = create_app(Database(con, timeout_seconds=5, memory_mb=256), settings)
    assert TestClient(app, base_url="http://127.0.0.2:8123").get("/api/health").status_code == 200
    assert TestClient(app, base_url="http://127.0.0.1:8123").get("/api/health").status_code == 200
    assert TestClient(app, base_url="http://127.0.0.1:8000").get("/api/health").status_code == 400


@pytest.mark.parametrize(
    ("api_host", "name"), [("::1", "[::1]"), ("127.0.0.2", "127.0.0.2"), ("localhost", "localhost")]
)
def test_allowed_hosts_writes_names_as_a_host_header_does(api_host: str, name: str) -> None:
    hosts = allowed_hosts(Settings(api_host=api_host))
    assert name in hosts
    assert {"127.0.0.1", "localhost", "[::1]"} <= hosts


@pytest.mark.parametrize(
    "headers",
    [
        {"origin": "http://evil.example"},
        {"origin": "null"},
        {"origin": "http://127.0.0.1:9999"},
        {"origin": "https://127.0.0.1:8000"},
        {"sec-fetch-site": "cross-site"},
        {"sec-fetch-site": "same-site"},
    ],
)
def test_a_post_from_another_site_is_403(client: TestClient, headers: dict[str, str]) -> None:
    reply = _search(client, 'principal.ip = "10.0.0.1"', **headers)
    assert reply.status_code == 403
    _assert_guard_headers(reply)


@pytest.mark.parametrize(
    "headers",
    [
        {"origin": "http://127.0.0.1:8000"},
        {"origin": "http://localhost:8000", "sec-fetch-site": "same-origin"},
        {"sec-fetch-site": "none"},  # typed into the address bar or sent by a tool
    ],
)
def test_a_post_from_this_server_s_own_page_is_fine(
    client: TestClient, headers: dict[str, str]
) -> None:
    assert _search(client, 'principal.ip = "10.0.0.1"', **headers).status_code == 200


def test_a_get_from_another_site_is_not_refused(client: TestClient) -> None:
    # The browser won't let the other site read the answer; only changes need the Origin check.
    assert client.get("/api/health", headers={"origin": "http://evil.example"}).status_code == 200


def test_a_body_over_64_kib_is_413(client: TestClient) -> None:
    assert MAX_BODY_BYTES == 64 * 1024
    big = json.dumps({"query": "x" * MAX_BODY_BYTES, **RANGE}).encode()
    reply = client.post("/api/search", content=big, headers={"content-type": "application/json"})
    assert reply.status_code == 413
    _assert_guard_headers(reply)


def test_a_body_of_exactly_64_kib_is_read(client: TestClient) -> None:
    head = json.dumps({"query": "", **RANGE})[:-1] + ', "pad": "'
    body = (head + "x" * (MAX_BODY_BYTES - len(head) - 2) + '"}').encode()
    assert len(body) == MAX_BODY_BYTES
    reply = client.post("/api/search", content=body, headers={"content-type": "application/json"})
    assert reply.status_code == 400  # read and refused for the unknown field, not for its size
    assert "pad" in reply.json()["error"]


# Raw ASGI: what TestClient can't send (two Host headers, a body in pieces with no length).


def _call(
    app: Any,
    *,
    headers: list[tuple[bytes, bytes]],
    chunks: list[bytes],
    method: str = "POST",
    path: str = "/api/search",
    left: list[int] | None = None,
) -> tuple[int, dict[bytes, bytes]]:
    pieces = [
        {"type": "http.request", "body": c, "more_body": i < len(chunks) - 1}
        for i, c in enumerate(chunks)
    ]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return pieces.pop(0) if pieces else {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": headers,
        "client": ("127.0.0.1", 5000),
        "server": ("127.0.0.1", 8000),
    }
    asyncio.run(app(scope, receive, send))
    if left is not None:
        left.append(len(pieces))  # pieces never read
    start = sent[0]
    return start["status"], dict(start["headers"])


JSON = (b"content-type", b"application/json")


def test_two_host_headers_are_400(client: TestClient) -> None:
    status, _ = _call(
        client.app,
        headers=[(b"host", b"127.0.0.1:8000"), (b"host", b"evil.example:8000")],
        chunks=[b""],
        method="GET",
        path="/api/health",
    )
    assert status == 400


def test_a_body_in_pieces_with_no_length_is_capped_too(client: TestClient) -> None:
    piece = b"x" * 16 * 1024
    left: list[int] = []
    status, headers = _call(
        client.app, headers=[(b"host", b"127.0.0.1:8000"), JSON], chunks=[piece] * 100, left=left
    )
    assert status == 413
    assert left == [95]  # it stopped reading at the fifth piece: the rest never sat in memory
    assert headers[b"content-security-policy"] == CSP.encode()


@pytest.mark.parametrize("length", [b"abc", b"-1", str(MAX_BODY_BYTES + 1).encode()])
def test_a_bad_or_too_big_content_length_is_413(client: TestClient, length: bytes) -> None:
    status, _ = _call(
        client.app,
        headers=[(b"host", b"127.0.0.1:8000"), JSON, (b"content-length", length)],
        chunks=[b"{}"],
    )
    assert status == 413


def test_a_client_that_leaves_mid_body_gets_nothing(client: TestClient) -> None:
    sent: list[Any] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/search",
        "headers": [(b"host", b"127.0.0.1:8000")],
    }
    asyncio.run(client.app(scope, receive, send))  # type: ignore[arg-type]
    assert sent == []


# --- headers and pages that are off --------------------------------------------------------------


def test_every_reply_carries_the_security_headers(client: TestClient) -> None:
    for reply in (
        client.get("/api/health"),
        _search(client, 'principal.ip = "10.0.0.1"'),
        client.get("/no/such/page"),
        client.delete("/api/health"),
    ):
        _assert_guard_headers(reply)
    assert SECURITY_HEADERS == {
        "content-security-policy": CSP,
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "cache-control": "no-store",
    }
    assert CSP == (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; "
        "object-src 'none'"
    )


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/docs/oauth2-redirect"])
def test_the_swagger_pages_are_off(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 404


def test_the_openapi_description_stays(client: TestClient) -> None:
    reply = client.get("/openapi.json")
    assert reply.status_code == 200
    assert "/api/search" in reply.json()["paths"]


def test_the_guard_headers_replace_a_route_s_own(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    from fastapi.responses import PlainTextResponse

    app = create_app(Database(con, timeout_seconds=5, memory_mb=256), settings)

    @app.get("/framed")
    async def framed() -> PlainTextResponse:  # a route that tries to allow framing
        return PlainTextResponse("x", headers={"x-frame-options": "SAMEORIGIN"})

    reply = TestClient(app, base_url=BASE).get("/framed")
    assert reply.headers.get_list("x-frame-options") == ["DENY"]
