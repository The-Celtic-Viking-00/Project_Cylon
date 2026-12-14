"""Tests for the event panel and pivots: Phase 9, Block 9.3.

Rules: docs/build-plan.md, Phase 9, Block 9.3:

- Clicking a result's time opens the event in a side panel (`GET /events/{id}/panel`, an HTMX
  partial; the link still opens the full page without JavaScript).
- The panel and the event page show the summary line, the GeoIP and asset fields first, then
  every field by noun; an alert that holds this event is linked ("Alert #3 · rule").
- Pivot buttons start a new search for this event's `principal.ip`, `target.user.userid` or
  `principal.hostname` (form field `pivot`, same quoting) over the same time range.
"""

import re
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

import duckdb
import pytest
from fastapi.testclient import TestClient

from hunter_killer.api.app import create_app
from hunter_killer.api.db import Database, DatabaseBusy, ReadTimeout
from hunter_killer.api.pages import FormError, around, read_form
from hunter_killer.api.view import clause, more_addresses, pivots, split_context
from hunter_killer.config import Settings
from hunter_killer.display import flatten
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.detections import (
    ALERT_LINKS_MAX,
    AlertLink,
    Detection,
    alerts_with_event,
    record,
)
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import LogType, UdmEvent, make_event_id

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
BASE = "http://127.0.0.1:8000"
FORM = {"content-type": "application/x-www-form-urlencoded"}
XSS = "<img src=x onerror=alert(1)>"


def _event(i: int, *, minutes_ago: int = 5, **fields: object) -> UdmEvent:
    data: dict[str, object] = {
        "metadata": {
            "id": make_event_id(LogType.NIX_SYSTEM, f"panel event {i}", 1),
            "event_type": "USER_LOGIN",
            "event_timestamp": NOW - timedelta(minutes=minutes_ago),
            "log_type": "NIX_SYSTEM",
        },
    }
    return UdmEvent.model_validate(data | fields)


GEO = {
    "ip": "203.0.113.5",
    "location": {"country_or_region": "Germany"},
    "network": {"asn": "3320"},
}
ASSET = {
    "hostname": "web1",
    "category": "web server",
    "attribute": {"labels": [{"key": "owner", "value": "Don"}]},
}
HUNTED = _event(
    0,
    principal={"hostname": "kali", "ip": ["203.0.113.5"], "ip_geo_artifact": [GEO]},
    target={"hostname": "web1", "user": {"userid": "root"}, "asset": ASSET},
    security_result=[{"action": ["BLOCK"]}],
    # Keys a log may carry: they look like the context paths but are not a noun's fields.
    additional={"asset": "not a noun field", "asset.owner": "log text"},
)
OTHER = _event(
    1, minutes_ago=6, principal={"ip": ["198.51.100.7"]}, target={"user": {"userid": "root"}}
)
FAR = _event(2, minutes_ago=3 * 60, principal={"ip": ["203.0.113.5"]})  # 3 hours back
ODD = _event(
    3,
    minutes_ago=7,
    principal={"hostname": XSS, "ip": ["10.0.0.1", "10.0.0.1"]},
    target={"user": {"userid": "bad" + chr(0x1B)}},
)
EVENTS = [HUNTED, OTHER, FAR, ODD]


# --- pure helpers --------------------------------------------------------------------------------


def test_pivots_offer_the_events_own_values() -> None:
    assert pivots(HUNTED) == [
        ("principal.ip", "203.0.113.5"),
        ("principal.hostname", "kali"),
        ("target.user.userid", "root"),
    ]


def test_pivots_skip_values_that_cannot_be_read_back_and_repeat_none() -> None:
    assert pivots(ODD) == [("principal.ip", "10.0.0.1"), ("principal.hostname", XSS)]
    assert pivots(_event(9)) == []


def test_clause_is_one_quoted_comparison() -> None:
    assert clause("principal.hostname", 'a"b\\') == 'principal.hostname = "a\\"b\\\\"'


def test_split_context_moves_geoip_and_asset_rows_first_and_keeps_every_row_once() -> None:
    groups = flatten(HUNTED)
    context, rest = split_context(groups)
    assert [path for path, _ in context] == [
        "principal.ip_geo_artifact.ip",
        "principal.ip_geo_artifact.location.country_or_region",
        "principal.ip_geo_artifact.network.asn",
        "target.asset.hostname",
        "target.asset.category",
        "target.asset.attribute.labels.key",
        "target.asset.attribute.labels.value",
    ]
    assert ("additional.asset", "not a noun field") in dict(rest)["additional"]
    assert ("additional.asset.owner", "log text") in dict(rest)["additional"]
    every = Counter(row for _, rows in groups for row in rows)
    assert Counter(context) + Counter(row for _, rows in rest for row in rows) == every


def test_split_context_drops_a_group_left_empty() -> None:
    groups = [
        ("principal", [("principal.asset.hostname", "h")]),
        ("metadata", [("metadata.id", "x")]),
    ]
    assert split_context(groups) == (
        [("principal.asset.hostname", "h")],
        [("metadata", [("metadata.id", "x")])],
    )


def test_around_is_twelve_hours_either_side_in_form_time() -> None:
    assert around(datetime(2026, 12, 12, 8, 30, 5, 123456, tzinfo=UTC)) == (
        "2026-12-11T20:30:05",
        "2026-12-12T20:30:05",
    )


def test_around_turns_another_zone_to_utc() -> None:
    from zoneinfo import ZoneInfo

    moment = datetime(2026, 12, 12, 2, 0, tzinfo=ZoneInfo("America/Chicago"))
    assert around(moment) == ("2026-12-11T20:00:00", "2026-12-12T20:00:00")


@pytest.mark.parametrize(
    ("moment", "start", "end"),
    [
        (datetime(1, 1, 1, 3, tzinfo=UTC), "0001-01-01T00:00:00", "0001-01-01T15:00:00"),
        (datetime(9999, 12, 31, 20, tzinfo=UTC), "9999-12-31T08:00:00", "9999-12-31T23:59:59"),
    ],
)
def test_around_is_clamped_at_the_ends_of_the_calendar(
    moment: datetime, start: str, end: str
) -> None:
    assert around(moment) == (start, end)
    form = read_form(urlencode({"range": "custom", "start": start, "end": end}).encode(), NOW)
    assert form.start <= moment <= form.end  # and the search form reads it back


# --- the form field `pivot` ----------------------------------------------------------------------


def _body(**fields: str) -> bytes:
    return urlencode(fields).encode()


def test_read_form_pivot_replaces_the_query_and_keeps_the_range() -> None:
    form = read_form(
        _body(query='a = 1 OR b = "x"', range="7d", pivot="principal.ip=203.0.113.5"), NOW
    )
    assert form.query == 'principal.ip = "203.0.113.5"'
    assert form.rewritten is True
    assert form.start == NOW - timedelta(days=7)


@pytest.mark.parametrize(
    ("pivot", "words"),
    [
        ("security_result.action=BLOCK", "doesn't offer"),  # a facet path, not a pivot path
        ("principal.hostname", "doesn't offer"),
        ("principal.hostname=two\nlines", "can't be searched"),
    ],
)
def test_read_form_refuses_a_pivot_the_panel_never_sends(pivot: str, words: str) -> None:
    with pytest.raises(FormError, match=words):
        read_form(_body(query="", pivot=pivot), NOW)


def test_read_form_refuses_a_facet_and_a_pivot_together() -> None:
    with pytest.raises(FormError, match="both"):
        read_form(_body(add="target.user.userid=root", pivot="principal.hostname=kali"), NOW)


# --- the alerts that hold an event ---------------------------------------------------------------


def _detection(start_minute: int, ids: tuple[str, ...], rule: str = "brute") -> Detection:
    start = NOW - timedelta(hours=1) + timedelta(minutes=start_minute)
    return Detection(
        rule_name=rule,
        rule_version="v1",
        severity="HIGH",
        match_values=(("user", f"u{start_minute}"),),
        window_start=start,
        window_end=start + timedelta(minutes=15),
        outcomes={},
        event_ids=ids,
    )


@pytest.fixture
def app_settings(tmp_path: Path) -> Settings:
    return Settings(db_path=tmp_path / "hk.duckdb", inbox_dir=tmp_path / "inbox")


@pytest.fixture
def con(app_settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(app_settings.db_path)
    create_schema(c)
    write(
        c,
        [
            StoredEvent(event=e, source_file="p.log", record_index=i)
            for i, e in enumerate(EVENTS, 1)
        ],
    )
    record(c, [_detection(0, (HUNTED.metadata.id, OTHER.metadata.id))], now=NOW)
    record(c, [_detection(1, (HUNTED.metadata.id,), rule="other_rule")], now=NOW)
    yield c
    c.close()


def test_alerts_with_event_newest_first(con: duckdb.DuckDBPyConnection) -> None:
    assert alerts_with_event(con, HUNTED.metadata.id) == [
        AlertLink(2, "other_rule", "HIGH", "open"),
        AlertLink(1, "brute", "HIGH", "open"),
    ]
    assert alerts_with_event(con, OTHER.metadata.id) == [AlertLink(1, "brute", "HIGH", "open")]
    assert alerts_with_event(con, FAR.metadata.id) == []


def test_alerts_with_event_lists_an_alert_once_and_at_most_the_cap(
    con: duckdb.DuckDBPyConnection,
) -> None:
    eid = FAR.metadata.id
    # Two detections folded into one alert (same rule and match, overlapping windows): one link.
    same = [
        Detection("fold", "v1", "LOW", (("u", "x"),), NOW, NOW + timedelta(minutes=10), {}, (eid,)),
        Detection(
            "fold",
            "v1",
            "LOW",
            (("u", "x"),),
            NOW + timedelta(minutes=5),
            NOW + timedelta(minutes=20),
            {},
            (eid,),
        ),
    ]
    record(con, same, now=NOW)
    assert [link.rule_name for link in alerts_with_event(con, eid)] == ["fold"]
    record(
        con,
        [_detection(100 + i, (eid,), rule=f"r{i}") for i in range(ALERT_LINKS_MAX + 5)],
        now=NOW,
    )
    links = alerts_with_event(con, eid)
    assert len(links) == ALERT_LINKS_MAX
    assert links == sorted(links, key=lambda link: -link.alert_id)


# --- the pages -----------------------------------------------------------------------------------


@pytest.fixture
def client(con: duckdb.DuckDBPyConnection, app_settings: Settings) -> TestClient:
    db = Database(con, timeout_seconds=5, memory_mb=256)
    return TestClient(create_app(db, app_settings, clock=lambda: NOW), base_url=BASE)


def _search(client: TestClient, fields: dict[str, str], *, htmx: bool = False) -> tuple[int, str]:
    headers = FORM | ({"hx-request": "true"} if htmx else {})
    reply = client.post("/search", content=urlencode(fields).encode(), headers=headers)
    return reply.status_code, reply.text


def _rows(html: str) -> int:
    return len(re.findall(r'<a href="/events/[0-9a-f]{64}"', html))


def test_a_results_time_opens_the_panel_and_still_links_the_page(client: TestClient) -> None:
    _, html = _search(client, {"query": 'principal.hostname = "kali"'}, htmx=True)
    eid = HUNTED.metadata.id
    assert (
        f'<a href="/events/{eid}" hx-get="/events/{eid}/panel" hx-target="#panel" '
        'hx-swap="innerHTML">'
    ) in html
    assert '<aside id="panel" class="panel" aria-label="Event" aria-live="polite"></aside>' in html


def test_the_panel_is_a_fragment_with_context_alerts_and_pivots(client: TestClient) -> None:
    reply = client.get(f"/events/{HUNTED.metadata.id}/panel")
    assert reply.status_code == 200
    html = reply.text
    assert "<html" not in html and "<header" not in html
    assert 'hx-get="/static/blank.html" hx-target="#panel"' in html
    assert f'<a href="/events/{HUNTED.metadata.id}">Full page</a>' in html
    # The summary line, with the GeoIP place.
    assert '<span class="host">kali</span>' in html
    assert "Germany " + chr(0xB7) + " AS3320" in html
    assert '<span class="chip chip-block">BLOCK</span>' in html
    # The alerts, newest first.
    assert html.index('href="/alerts/2"') < html.index('href="/alerts/1"')
    assert '<a href="/alerts/1">Alert #1</a> brute' in html
    # The pivots go with the search form, so the search's range is kept.
    assert (
        '<button type="submit" form="search-form" name="pivot" value="principal.ip=203.0.113.5"'
    ) in html
    assert "pivot-form" not in html
    # GeoIP and asset first, then the rest; the context rows are not repeated below.
    context = html.index("<h3>GeoIP and asset</h3>")
    assert context < html.index("<h3>metadata</h3>")
    row = (
        '<tr><th scope="row">principal.ip_geo_artifact.location.country_or_region</th>'
        "<td>Germany</td></tr>"
    )
    assert html.count(row) == 1 and html.index(row) > context
    assert '<tr><th scope="row">target.asset.attribute.labels.value</th><td>Don</td></tr>' in html
    assert " style=" not in html


def test_the_event_page_has_the_same_parts_and_pivot_forms_around_the_event(
    client: TestClient,
) -> None:
    html = client.get(f"/events/{HUNTED.metadata.id}").text
    assert "<h2>GeoIP and asset</h2>" in html and '<a href="/alerts/1">Alert #1</a>' in html
    start, end = around(HUNTED.metadata.event_timestamp)
    assert (
        '<input type="hidden" name="range" value="custom"><input type="hidden" name="start" '
        f'value="{start}"><input type="hidden" name="end" value="{end}">'
    ) in html
    assert html.count('<form method="post" action="/search" class="pivot-form">') == 3
    assert "Full page" not in html


def test_a_pivot_from_the_full_page_finds_its_events(client: TestClient) -> None:
    start, end = around(HUNTED.metadata.event_timestamp)
    fields = {"range": "custom", "start": start, "end": end, "pivot": "principal.ip=203.0.113.5"}
    status, html = _search(client, fields)
    assert status == 200 and _rows(html) == 2  # HUNTED and FAR (3 hours back, inside 12)
    assert "principal.ip = &#34;203.0.113.5&#34;</textarea>" in html


def test_a_pivot_from_the_panel_keeps_the_search_range(client: TestClient) -> None:
    fields = {"query": "x = 1", "range": "1h", "pivot": "principal.ip=203.0.113.5"}
    status, html = _search(client, fields, htmx=True)
    assert status == 200 and _rows(html) == 1  # FAR is 3 hours back: outside the hour
    assert 'hx-swap-oob="true">principal.ip = &#34;203.0.113.5&#34;</textarea>' in html


def test_the_panel_escapes_stored_text(client: TestClient) -> None:
    html = client.get(f"/events/{ODD.metadata.id}/panel").text
    assert XSS not in html and "&lt;img src=x onerror=alert(1)&gt;" in html
    assert 'value="principal.hostname=&lt;img src=x onerror=alert(1)&gt;"' in html
    assert "bad\\x1b" in html and 'value="target.user.userid=' not in html
    assert "alert-links" not in html  # no alert holds it


@pytest.mark.parametrize("event_id", ["nope", "A" * 64, "0" * 64])
def test_an_unknown_event_in_the_panel_is_a_404_fragment(client: TestClient, event_id: str) -> None:
    reply = client.get(f"/events/{event_id}/panel")
    assert reply.status_code == 404
    assert "<html" not in reply.text
    assert '<div class="error" role="alert"><p>No event has that id' in reply.text
    assert 'hx-get="/static/blank.html"' in reply.text  # it can still be closed


def test_an_unreadable_event_in_the_panel_is_a_409_with_the_reprocess_hint(
    client: TestClient, con: duckdb.DuckDBPyConnection
) -> None:
    con.execute("UPDATE events SET event = '{}' WHERE event_id = ?", [OTHER.metadata.id])
    reply = client.get(f"/events/{OTHER.metadata.id}/panel")
    assert reply.status_code == 409 and "hunter-killer reprocess p.log (record 2)" in reply.text


class _Failing:
    def __init__(self, error: Exception) -> None:
        self.error = error

    async def read(self, fn: object) -> object:
        raise self.error


@pytest.mark.parametrize(
    ("error", "status"),
    [(DatabaseBusy("busy"), 503), (ReadTimeout("slow"), 504), (StorageError("boom"), 500)],
)
def test_database_trouble_in_the_panel(
    app_settings: Settings, error: Exception, status: int
) -> None:
    app = create_app(_Failing(error), app_settings, clock=lambda: NOW)  # type: ignore[arg-type]
    reply = TestClient(app, base_url=BASE).get(f"/events/{HUNTED.metadata.id}/panel")
    assert reply.status_code == status and "<html" not in reply.text


def test_a_broken_alerts_table_is_a_storage_error_not_a_crash(
    client: TestClient, con: duckdb.DuckDBPyConnection
) -> None:
    con.execute("DROP TABLE detections")
    reply = client.get(f"/events/{HUNTED.metadata.id}/panel")
    assert reply.status_code == 500
    assert "The database could not answer" in reply.text


# --- P9-fix F2 and N1 ----------------------------------------------------------------------------


def test_at_most_ten_address_pivots_and_the_rest_counted() -> None:
    many = _event(9, principal={"hostname": "h", "ip": [f"10.0.0.{i}" for i in range(1, 26)]})
    found = pivots(many)
    assert [v for p, v in found if p == "principal.ip"] == [f"10.0.0.{i}" for i in range(1, 11)]
    assert ("principal.hostname", "h") in found
    assert more_addresses(many) == 15
    assert more_addresses(HUNTED) == 0


def test_the_page_says_how_many_addresses_have_no_pivot(
    client: TestClient, con: duckdb.DuckDBPyConnection
) -> None:
    many = _event(9, principal={"ip": [f"10.0.1.{i}" for i in range(1, 26)]})
    write(con, [StoredEvent(event=many, source_file="p.log", record_index=99)])
    html = client.get(f"/events/{many.metadata.id}/panel").text
    assert html.count('name="pivot"') == 10
    assert "15 more addresses: pivot from the query box" in html
    page = client.get(f"/events/{many.metadata.id}").text
    assert page.count('class="pivot-form"') == 10
    # Every address is still listed among the fields.
    assert page.count('<th scope="row">principal.ip</th>') == 25
