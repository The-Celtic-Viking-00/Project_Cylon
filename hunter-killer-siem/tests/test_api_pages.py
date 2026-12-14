"""Tests for the pages: Phase 6, Block 6.4 (`api/pages.py`, templates, `display.py`).

Rules: docs/build-plan.md, Phase 6, Block 6.4; docs/architecture.md, "API (Phase 6)":

- `/` is the search page: a query box, quick ranges (1 h, 24 h, 7 d, 30 d) or a custom start and
  end in UTC. `POST /search` (a form body) answers with the whole page, or only the results when
  HTMX asks (`HX-Request: true`). Errors show with line and column, and keep their status codes.
- `/events/{id}`: every value of the event under its UDM path, grouped by noun.
- `/health`: the Block 6.2 report.
- Stored text is HTML-escaped AND every unprintable character is shown as an escape.
- HTMX comes from /static, configured to run no script from a reply; nothing loads from outside.
"""

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

import duckdb
import pytest
from fastapi.testclient import TestClient

from hunter_killer.api.app import CSP, create_app
from hunter_killer.api.db import Database, DatabaseBusy, ReadTimeout
from hunter_killer.api.pages import FormError, read_form, span_text, utc_text
from hunter_killer.config import Settings
from hunter_killer.display import flatten, printable, visible
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import LogType, UdmEvent, make_event_id

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)
BASE = "http://127.0.0.1:8000"
RLO = chr(0x202E)  # RIGHT-TO-LEFT OVERRIDE
ESC = chr(0x1B)
FORM = {"content-type": "application/x-www-form-urlencoded"}
XSS = "<img src=x onerror=alert(1)>"


def _event(i: int, minutes_ago: int, hostname: str, **extra: object) -> UdmEvent:
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, f"page event {i}", 1),
                "event_type": "USER_LOGIN",
                "event_timestamp": NOW - timedelta(minutes=minutes_ago),
                "log_type": "NIX_SYSTEM",
            },
            "principal": {"hostname": hostname, "ip": ["10.0.0.1", "10.0.0.2"]},
            "target": {"user": {"userid": f"user{i}"}},
            "security_result": [{"action": ["BLOCK"]}, {"action": ["ALLOW"]}],
            **extra,
        }
    )


EVENTS = [
    _event(0, 30, "web1"),
    _event(1, 3 * 60, XSS),
    _event(2, 2 * 24 * 60, "evil" + RLO + "gpj.exe", additional={"k" + ESC + "[31m": "v\\x1b"}),
]
IDS = [e.metadata.id for e in EVENTS]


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


def _post(client: TestClient, fields: dict[str, str], *, htmx: bool = False) -> object:
    headers = FORM | ({"hx-request": "true"} if htmx else {})
    return client.post("/search", content=urlencode(fields).encode(), headers=headers)


def _rows(html: str) -> int:
    return len(re.findall(r'<a href="/events/[0-9a-f]{64}"', html))


# --- the search page -----------------------------------------------------------------------------


def test_the_search_page_has_the_form_and_loads_nothing_from_outside(client: TestClient) -> None:
    reply = client.get("/")
    assert reply.status_code == 200
    assert reply.headers["content-type"].startswith("text/html")
    html = reply.text
    assert '<form method="post" action="/search" hx-post="/search"' in html
    for value in ("1h", "24h", "7d", "30d", "custom"):
        assert f'value="{value}"' in html
    assert 'value="24h" checked' in html
    assert '<script src="/static/htmx.min.js"></script>' in html
    assert '<link rel="stylesheet" href="/static/style.css">' in html
    assert "http://" not in html and "https://" not in html  # no CDN, no outside link
    assert " style=" not in html and "<style" not in html  # the CSP refuses inline style
    assert "<script>" not in html  # no inline script either


def test_htmx_is_set_to_run_no_script_from_a_reply(client: TestClient) -> None:
    html = client.get("/").text
    [config] = re.findall(r"<meta name=\"htmx-config\" content='([^']*)'>", html)
    import json

    settings = json.loads(config)
    assert settings["allowEval"] is False
    assert settings["allowScriptTags"] is False
    assert settings["selfRequestsOnly"] is True
    assert settings["includeIndicatorStyles"] is False
    assert settings["historyCacheSize"] == 0


@pytest.mark.parametrize(("choice", "found"), [("1h", 1), ("24h", 2), ("7d", 3), ("30d", 3)])
def test_the_quick_ranges_count_back_from_now(client: TestClient, choice: str, found: int) -> None:
    reply = _post(client, {"query": 'principal.ip = "10.0.0.1"', "range": choice}, htmx=True)
    assert reply.status_code == 200
    assert _rows(reply.text) == found


def test_htmx_gets_only_the_results_and_a_plain_post_the_whole_page(client: TestClient) -> None:
    fields = {"query": 'principal.ip = "10.0.0.1"', "range": "24h"}
    fragment = _post(client, fields, htmx=True).text
    whole = _post(client, fields).text
    assert "<html" not in fragment and "<table" in fragment
    assert "<html" in whole and '<section id="results"' in whole
    assert _rows(fragment) == _rows(whole) == 2
    # The whole page fills the form in again with what was asked.
    assert "principal.ip = &#34;10.0.0.1&#34;</textarea>" in whole
    assert "2 events from 2026-12-10T12:00:00Z up to 2026-12-11T12:00:00Z" in fragment


def test_a_custom_range_is_read_as_utc(client: TestClient) -> None:
    fields = {
        "query": 'principal.ip = "10.0.0.1"',
        "range": "custom",
        "start": "2026-12-11T08:00",  # what a datetime-local box sends: no zone, so UTC
        "end": "2026-12-11T11:00:00",
    }
    reply = _post(client, fields, htmx=True)
    assert _rows(reply.text) == 1  # only the event 3 hours before NOW
    assert "from 2026-12-11T08:00:00Z up to 2026-12-11T11:00:00Z" in reply.text


def test_a_query_mistake_shows_line_and_column_with_status_400(client: TestClient) -> None:
    reply = _post(
        client,
        {"query": 'principal.ip = "10.0.0.1" AND\n  nosuch.field = "x"', "range": "24h"},
        htmx=True,
    )
    assert reply.status_code == 400
    assert 'class="error" role="alert"' in reply.text
    assert "Line 2, column 3." in reply.text


@pytest.mark.parametrize(
    ("body", "words"),
    [
        ("query=x&range=2y", "pick a time range"),
        ("query=x&range=custom&start=&end=2026-12-11T00:00", "needs a start time"),
        ("query=x&range=custom&start=soon&end=2026-12-11T00:00", "is not a time"),
        ("query=x&range=24h&evil=1", "fields the search page"),
        ("query=x&query=y&range=24h", "a field twice"),
        ("query=%FF&range=24h", "could not be read"),
        ("&".join(f"f{i}=1" for i in range(50)), "could not be read"),
    ],
)
def test_a_wrong_form_is_400_with_a_message(client: TestClient, body: str, words: str) -> None:
    reply = client.post("/search", content=body.encode(), headers=FORM | {"hx-request": "true"})
    assert reply.status_code == 400
    assert words in reply.text


def test_bytes_that_are_not_utf8_are_400(client: TestClient) -> None:
    reply = client.post("/search", content=b"query=\xff&range=24h", headers=FORM)
    assert reply.status_code == 400


def test_a_search_must_come_as_a_form(client: TestClient) -> None:
    reply = client.post("/search", json={"query": "x"})
    assert reply.status_code == 415


def test_a_form_post_from_another_site_is_refused(client: TestClient) -> None:
    reply = client.post(
        "/search", content=b"query=x&range=24h", headers=FORM | {"origin": "http://evil.example"}
    )
    assert reply.status_code == 403


# --- output safety -------------------------------------------------------------------------------


def test_stored_markup_is_escaped_and_unprintables_are_shown(client: TestClient) -> None:
    html = _post(client, {"query": 'principal.ip = "10.0.0.1"', "range": "7d"}, htmx=True).text
    assert XSS not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert RLO not in html and "evil\\u202egpj.exe" in html


def test_the_event_page_shows_every_value_under_its_udm_path(client: TestClient) -> None:
    reply = client.get(f"/events/{IDS[0]}")
    assert reply.status_code == 200
    html = reply.text
    headings = re.findall(r"<h2>([^<]*)</h2>", html)
    # Block 9.3: the pivots come first (this event has principal IPs and a target user).
    assert headings == ["Pivot: search for", "metadata", "principal", "target", "security_result"]
    assert '<tr><th scope="row">principal.ip</th><td>10.0.0.1</td></tr>' in html
    assert '<tr><th scope="row">principal.ip</th><td>10.0.0.2</td></tr>' in html
    assert '<tr><th scope="row">security_result.action</th><td>BLOCK</td></tr>' in html
    assert '<tr><th scope="row">security_result.action</th><td>ALLOW</td></tr>' in html
    assert f'<a href="/api/events/{IDS[0]}">As JSON</a>' in html


def test_the_event_page_escapes_hostile_keys_and_values(client: TestClient) -> None:
    html = client.get(f"/events/{IDS[2]}").text
    assert ESC not in html and RLO not in html
    assert "additional.k\\x1b[31m" in html
    # A stored backslash-x-1-b is shown with its backslash doubled: it can't pass for an ESC.
    assert "<td>v\\\\x1b</td>" in html
    html = client.get(f"/events/{IDS[1]}").text
    assert XSS not in html and "&lt;img src=x onerror=alert(1)&gt;" in html


@pytest.mark.parametrize("event_id", ["0" * 64, "A" * 64, "x"])
def test_an_unknown_event_is_a_404_page(client: TestClient, event_id: str) -> None:
    reply = client.get(f"/events/{event_id}")
    assert reply.status_code == 404
    assert "No event has that id" in reply.text
    # A malformed id is refused before the database is asked, with a hint about the form.
    assert ("64 lowercase hex" in reply.text) is (event_id != "0" * 64)


def test_an_unreadable_event_page_names_the_file_to_reprocess(
    client: TestClient, con: duckdb.DuckDBPyConnection
) -> None:
    con.execute(
        "UPDATE events SET event = '[]', source_file = ? WHERE event_id = ?",
        ["a" + ESC + ".log", IDS[0]],
    )
    reply = client.get(f"/events/{IDS[0]}")
    assert reply.status_code == 409
    # shlex.quote wraps it in single quotes (the backslash would mean something to the shell);
    # Jinja escapes each quote as &#39;.
    assert "hunter-killer reprocess &#39;a\\x1b.log&#39; (record 1)" in reply.text
    assert ESC not in reply.text


HOSTILE_NAME = "x.log; touch /tmp/pwned"


def test_the_event_page_reprocess_hint_is_one_shell_word(
    client: TestClient, con: duckdb.DuckDBPyConnection
) -> None:
    # P6-fix (finding P6-1): pasted into a terminal, an unquoted name would run a second command.
    con.execute(
        "UPDATE events SET event = '[]', source_file = ? WHERE event_id = ?",
        [HOSTILE_NAME, IDS[0]],
    )
    reply = client.get(f"/events/{IDS[0]}")
    assert reply.status_code == 409
    assert "hunter-killer reprocess &#39;x.log; touch /tmp/pwned&#39; (record" in reply.text
    assert "reprocess x.log;" not in reply.text


def test_the_search_reprocess_hint_is_one_shell_word(
    client: TestClient, con: duckdb.DuckDBPyConnection
) -> None:
    con.execute(
        "UPDATE events SET event = '[]', source_file = ? WHERE event_id = ?",
        [HOSTILE_NAME, IDS[0]],
    )
    html = _post(client, {"query": 'principal.ip = "10.0.0.1"', "range": "24h"}, htmx=True).text
    assert "<code>hunter-killer reprocess &#39;x.log; touch /tmp/pwned&#39;</code>" in html


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("auth.log", "auth.log"),  # nothing the shell would split: no quotes
        ("a b.log", "'a b.log'"),
        ("$(id).log", "'$(id).log'"),
        ("it's.log", "'it'\"'\"'s.log'"),  # a quote inside: closed, escaped, reopened
        ("a" + ESC + ".log", "'a\\x1b.log'"),  # printable first, then quoted
        ("", "''"),
    ],
)
def test_shell_word_quotes_like_the_command_line(name: str, shown: str) -> None:
    from hunter_killer.api.pages import shell_word

    assert shell_word(name) == shown


def test_unreadable_search_rows_are_listed_with_the_reprocess_command(
    client: TestClient, con: duckdb.DuckDBPyConnection
) -> None:
    con.execute(
        "UPDATE events SET event = '[]', source_file = ? WHERE event_id = ?",
        [XSS + ESC + ".log", IDS[0]],
    )
    html = _post(client, {"query": 'principal.ip = "10.0.0.1"', "range": "24h"}, htmx=True).text
    assert "1 matching stored event can't be read" in html
    assert (
        "<code>hunter-killer reprocess &#39;&lt;img src=x onerror=alert(1)&gt;\\x1b.log&#39;</code>"
        in html
    )
    assert XSS not in html and ESC not in html
    assert _rows(html) == 1


def test_a_capped_search_says_so(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    import hunter_killer.search.run as run

    monkeypatch.setattr(run, "get_settings", lambda: Settings(max_search_results=1))
    html = _post(client, {"query": 'principal.ip = "10.0.0.1"', "range": "7d"}, htmx=True).text
    assert _rows(html) == 1
    assert "More events matched than are shown" in html


# --- health --------------------------------------------------------------------------------------


def test_the_health_page(client: TestClient, con: duckdb.DuckDBPyConnection) -> None:
    con.execute(
        "INSERT INTO ingest_runs (source_file, original_name, log_type, started_at, finished_at, "
        "records_read, stored, duplicates, failed, skipped, status, reason) "
        "VALUES ('x.gz', ?, 'NIX_SYSTEM', ?, ?, 3, 3, 0, 0, 0, 'ok', NULL)",
        [XSS, NOW - timedelta(hours=2), NOW - timedelta(hours=2)],
    )
    reply = client.get("/health")
    assert reply.status_code == 200
    html = reply.text
    assert "As of 2026-12-11T12:00:00Z" in html
    assert '<tr class="status-no-data-yet">' in html and '<tr class="status-receiving">' in html
    assert "<td>2026-12-11T10:00:00Z</td>" in html  # the run, in the last files read
    # Phase 9, Block 9.5: statuses as chips.
    assert '<td><span class="chip chip-allow">receiving</span></td>' in html
    assert '<td><span class="chip chip-allow">ok</span></td>' in html
    assert XSS not in html and "&lt;img src=x onerror=alert(1)&gt;" in html


# --- database trouble on the pages ---------------------------------------------------------------


class _Failing:
    def __init__(self, error: Exception) -> None:
        self.error = error

    async def read(self, fn: object) -> object:
        raise self.error


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (DatabaseBusy("busy now"), 503),
        (ReadTimeout("too slow"), 504),
        (StorageError("SECRET"), 500),
    ],
)
def test_database_trouble_on_every_page(settings: Settings, error: Exception, status: int) -> None:
    client = TestClient(create_app(_Failing(error), settings, clock=lambda: NOW), base_url=BASE)  # type: ignore[arg-type]
    for reply in (
        _post(client, {"query": "x", "range": "24h"}, htmx=True),
        client.get(f"/events/{'0' * 64}"),
        client.get("/health"),
    ):
        assert reply.status_code == status
        assert "SECRET" not in reply.text
        assert 'role="alert"' in reply.text


# --- static files and headers --------------------------------------------------------------------


def test_static_files_are_served_with_the_guard_headers(client: TestClient) -> None:
    js = client.get("/static/htmx.min.js")
    assert js.status_code == 200
    assert "javascript" in js.headers["content-type"]
    assert js.headers["content-security-policy"] == CSP
    assert client.get("/static/style.css").headers["content-type"].startswith("text/css")
    for path in ("/static/../config.py", "/static/%2e%2e/config.py", "/static/", "/static/nope.js"):
        assert client.get(path).status_code == 404


def test_every_page_carries_the_csp(client: TestClient) -> None:
    for path in ("/", "/health", f"/events/{IDS[0]}"):
        assert client.get(path).headers["content-security-policy"] == CSP


# --- the helpers ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("choice", "length"),
    [
        ("1h", timedelta(hours=1)),
        ("24h", timedelta(hours=24)),
        ("7d", timedelta(days=7)),
        ("30d", timedelta(days=30)),
    ],
)
def test_each_quick_range_is_exactly_its_length(choice: str, length: timedelta) -> None:
    form = read_form(f"range={choice}".encode(), NOW)
    assert (form.start, form.end) == (NOW - length, NOW)


def test_read_form_defaults_to_the_last_24_hours() -> None:
    form = read_form(b"query=x", NOW)
    assert (form.range, form.start, form.end) == ("24h", NOW - timedelta(hours=24), NOW)


def test_read_form_turns_another_zone_to_utc() -> None:
    form = read_form(
        b"range=custom&start=2026-12-11T08%3A00%2B05%3A00&end=2026-12-11T09%3A00Z", NOW
    )
    assert form.start == datetime(2026, 12, 11, 3, 0, tzinfo=UTC)
    assert form.start.utcoffset() == timedelta(0)


def test_read_form_refuses_a_time_past_the_calendar() -> None:
    with pytest.raises(FormError):
        read_form(b"range=custom&start=0001-01-01T00%3A00%2B05%3A00&end=2026-12-11T09%3A00", NOW)


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (None, ""),
        (0, "0 s"),
        (59, "59 s"),
        (60, "1 min"),
        (3_600, "1 h 0 min"),
        (90_061, "1 d 1 h"),
        (-1, "-1 s"),
    ],
)
def test_span_text(seconds: int | None, text: str) -> None:
    assert span_text(seconds) == text


def test_utc_text() -> None:
    assert utc_text(None) == ""
    assert utc_text(datetime(2026, 1, 1, 5, 0, tzinfo=UTC)) == "2026-01-01T05:00:00Z"


def test_visible_doubles_backslashes_then_escapes() -> None:
    assert visible("a\\b") == "a\\\\b"
    assert visible("x" + ESC) == "x\\x1b"
    assert printable(chr(0x1F600) + RLO + "\n") == chr(0x1F600) + "\\u202e\\x0a"
    assert visible(True) == "True"


def test_flatten_groups_by_noun_and_keeps_unknown_groups() -> None:
    groups = dict(flatten(EVENTS[2]))
    assert list(dict(flatten(EVENTS[2]))) == [
        "metadata",
        "principal",
        "target",
        "security_result",
        "additional",
    ]
    assert ("additional.k" + ESC + "[31m", "v\\x1b") in groups["additional"]
    assert ("principal.ip", "10.0.0.2") in groups["principal"]


def test_flatten_never_hides_a_group_it_does_not_know(monkeypatch: pytest.MonkeyPatch) -> None:
    import hunter_killer.display as display

    # As if `security_result` were a new top-level field the page has no place for yet.
    monkeypatch.setattr(display, "GROUPS", ("metadata", "principal", "target"))
    assert [name for name, _ in flatten(EVENTS[0])][-1] == "security_result"


def test_true_and_false_are_shown_as_json_writes_them() -> None:
    from hunter_killer.display import _walk

    rows: list[tuple[str, str]] = []
    _walk("x", {"a": True, "b": [False, 3]}, rows)
    assert rows == [("x.a", "true"), ("x.b", "false"), ("x.b", "3")]
