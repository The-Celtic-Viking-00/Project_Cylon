"""Tests for the search page's results: Phase 9, Block 9.2 (`api/view.py`, `pages.py`, templates).

Rules: docs/build-plan.md, Phase 9, Block 9.2:

- Results regrouped without losing a field: Time, Event type, Principal (hostname, IP with
  "country · AS number" from `ip_geo_artifact`, user), Target (hostname, IP, user, application),
  Action as a colored chip, Log type.
- A side column counts `security_result.action`,
  `principal.ip_geo_artifact.location.country_or_region` and `target.user.userid` over the events
  shown (no extra query).
- Each value is a button that adds `AND <path> = "<value>"` to the query (form field `add`, the
  path from a fixed list, the value quoted with the grammar's two escapes, the old query kept in
  brackets); a result over 10,000 characters is the usual error.
"""

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

import duckdb
import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

from hunter_killer.api.app import create_app
from hunter_killer.api.db import Database
from hunter_killer.api.pages import FormError, read_form
from hunter_killer.api.view import (
    FACET_TOP,
    FACETS,
    addable,
    count_facets,
    facet_values,
    narrow,
    place,
    quote,
    result_row,
)
from hunter_killer.config import Settings
from hunter_killer.display import summary
from hunter_killer.search.parse import Comparison, Text, parse_query
from hunter_killer.storage.connection import connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import LogType, UdmEvent, make_event_id

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
BASE = "http://127.0.0.1:8000"
FORM = {"content-type": "application/x-www-form-urlencoded"}
XSS = "<img src=x onerror=alert(1)>"
DOT = chr(0xB7)  # the middle dot in "Germany · AS3320"
ACTION, COUNTRY, USER = (path for path, _ in FACETS)


def _event(i: int, *, minutes_ago: int = 5, **fields: object) -> UdmEvent:
    data: dict[str, object] = {
        "metadata": {
            "id": make_event_id(LogType.NIX_SYSTEM, f"view event {i}", 1),
            "event_type": "USER_LOGIN",
            "event_timestamp": NOW - timedelta(minutes=minutes_ago),
            "log_type": "NIX_SYSTEM",
        },
    }
    return UdmEvent.model_validate(data | fields)


def _geo(ip: str, country: str | None = "Germany", asn: str | None = "3320") -> dict[str, object]:
    entry: dict[str, object] = {"ip": ip}
    if country is not None:
        entry["location"] = {"country_or_region": country}
    if asn is not None:
        entry["network"] = {"asn": asn}
    return entry


EVENTS = [
    _event(
        0,
        principal={
            "hostname": "kali",
            "ip": ["203.0.113.5", "10.0.0.9"],
            "ip_geo_artifact": [_geo("203.0.113.5")],
        },
        target={"hostname": "web1", "ip": ["10.0.0.1"], "user": {"userid": "root"}},
        security_result=[{"action": ["BLOCK"]}],
    ),
    _event(
        1,
        minutes_ago=6,
        principal={"ip": ["198.51.100.7"], "ip_geo_artifact": [_geo("198.51.100.7", "France")]},
        target={"user": {"userid": "root"}, "application": "sshd"},
        security_result=[{"action": ["ALLOW"]}],
    ),
    _event(
        2,
        minutes_ago=7,
        principal={"ip": ["203.0.113.5"], "ip_geo_artifact": [_geo("203.0.113.5")]},
        target={"user": {"userid": 'a"b\\c'}},
        security_result=[{"action": ["BLOCK"]}, {"action": ["BLOCK"]}],
    ),
    _event(3, minutes_ago=8, target={"user": {"userid": XSS}}),
    _event(4, minutes_ago=9, target={"user": {"userid": "bad" + chr(0x1B) + "[31m"}}),
]


# --- quoting and narrowing -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "quoted"),
    [
        ("root", '"root"'),
        ('a"b', '"a\\"b"'),
        ("a\\b", '"a\\\\b"'),
        ('\\"', '"\\\\\\""'),  # backslash first: the quote's new backslash must not double
        ("", '""'),
    ],
)
def test_quote_uses_the_grammars_two_escapes(value: str, quoted: str) -> None:
    assert quote(value) == quoted


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("", 'target.user.userid = "root"'),
        ("   \n ", 'target.user.userid = "root"'),
        ('principal.ip = "1.2.3.4"', 'principal.ip = "1.2.3.4" AND target.user.userid = "root"'),
        ("a = 1 AND b = 2", 'a = 1 AND b = 2 AND target.user.userid = "root"'),
        ("a = 1 OR b = 2", '(a = 1 OR b = 2) AND target.user.userid = "root"'),
        ("NOT a = 1", '(NOT a = 1) AND target.user.userid = "root"'),
        ("(a = 1 OR b = 2)", '((a = 1 OR b = 2)) AND target.user.userid = "root"'),
        ("  a = 1\n", 'a = 1 AND target.user.userid = "root"'),
    ],
)
def test_narrow_adds_one_comparison(old: str, new: str) -> None:
    assert narrow(old, USER, "root") == new


@pytest.mark.parametrize("old", ['a = "x', "a = 1 AND b = 2 OR c = 3", "word", "a ="])
def test_narrow_leaves_a_broken_query_alone_so_its_error_shows_in_place(old: str) -> None:
    assert narrow(old, USER, "root") == old


def test_ten_clicks_stay_one_level_deep() -> None:
    query = ""
    for i in range(10):
        query = narrow(query, USER, f"u{i}")
    assert "(" not in query
    assert query.count(" AND ") == 9


@settings(max_examples=300, deadline=None)
@given(
    st.text(min_size=0, max_size=40).filter(addable),
    st.sampled_from(["", "a = 1", "a = 1 OR b = 2"]),
)
def test_a_narrowed_query_reads_back_the_exact_value(value: str, old: str) -> None:
    tree = parse_query(narrow(old, USER, value))
    last = tree if isinstance(tree, Comparison) else tree.items[-1]  # type: ignore[union-attr]
    assert last == Comparison(USER, None, "=", Text(value))


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        ("root", True),
        ('a"b\\c', True),
        (XSS, True),  # markup is fine: it is escaped on the page and quoted in the query
        ("", True),
        ("two\nlines", False),
        ("cr\rhere", False),
        ("esc" + chr(0x1B), False),
        ("rlo" + chr(0x202E), False),
    ],
)
def test_addable_only_for_values_a_person_can_read_back(value: str, ok: bool) -> None:
    assert addable(value) is ok


# --- the rows ------------------------------------------------------------------------------------


def test_place_reads_the_geo_entry_for_that_address() -> None:
    noun = EVENTS[0].principal
    assert place(noun, "203.0.113.5") == f"Germany {DOT} AS3320"
    assert place(noun, "10.0.0.9") == ""  # no entry for this address (private)


@pytest.mark.parametrize(
    ("country", "asn", "text"),
    [("Germany", None, "Germany"), (None, "64500", "AS64500"), (None, None, "")],
)
def test_place_with_part_of_the_answer(country: str | None, asn: str | None, text: str) -> None:
    event = _event(
        9, principal={"ip": ["1.1.1.1"], "ip_geo_artifact": [_geo("1.1.1.1", country, asn)]}
    )
    assert place(event.principal, "1.1.1.1") == text


def test_place_skips_an_entry_with_no_address() -> None:
    event = _event(
        9, principal={"ip": ["1.1.1.1"], "ip_geo_artifact": [{"location": {"name": "x"}}]}
    )
    assert place(event.principal, "1.1.1.1") == ""


def test_a_row_keeps_every_summary_field() -> None:
    for event in EVENTS:
        row = result_row(event)
        p, t = row.principal, row.target
        shown = [
            [p.hostname] if p.hostname is not None else [],
            [a.ip for a in p.addresses],
            [p.user] if p.user is not None else [],
            [t.hostname] if t.hostname is not None else [],
            [a.ip for a in t.addresses],
            [t.user] if t.user is not None else [],
            [t.application] if t.application is not None else [],
            [action for action, _ in row.actions],
        ]
        assert shown == summary(event)
        assert row.log_type == "NIX_SYSTEM"
        assert row.event_id == event.metadata.id


def test_actions_get_their_chip_class_from_a_fixed_table() -> None:
    event = _event(9, security_result=[{"action": ["ALLOW", "BLOCK", "QUARANTINE", "ALLOW"]}])
    assert result_row(event).actions == (
        ("ALLOW", "chip-allow"),
        ("BLOCK", "chip-block"),
        ("QUARANTINE", "chip-other"),
    )


# --- the facets ----------------------------------------------------------------------------------


def test_facet_values_each_once_per_event() -> None:
    assert facet_values(EVENTS[2], ACTION) == ["BLOCK"]  # two BLOCK results, one event
    assert facet_values(EVENTS[0], COUNTRY) == ["Germany"]
    assert facet_values(EVENTS[3], COUNTRY) == []
    assert facet_values(EVENTS[0], USER) == ["root"]
    assert facet_values(_event(9), USER) == []
    assert facet_values(_event(9, target={"user": {"email_addresses": ["a@b.c"]}}), USER) == []
    with pytest.raises(ValueError, match="not a facet path"):
        facet_values(EVENTS[0], "principal.ip")


def test_count_facets_ranks_by_count_then_value() -> None:
    action, country, user = count_facets(EVENTS)
    assert [(v.value, v.count) for v in action.values] == [("BLOCK", 2), ("ALLOW", 1)]
    assert [(v.value, v.count) for v in country.values] == [("Germany", 2), ("France", 1)]
    assert [(v.value, v.count) for v in user.values][0] == ("root", 2)
    assert [v.value for v in user.values][1:] == sorted([XSS, 'a"b\\c', "bad" + chr(0x1B) + "[31m"])
    assert [v.addable for v in user.values if v.value.startswith("bad")] == [False]
    assert (action.label, country.label, user.label) == (
        "Action",
        "Principal country",
        "Target user",
    )


def test_count_facets_shows_the_top_values_and_counts_the_rest() -> None:
    many = [_event(100 + i, target={"user": {"userid": f"u{i:02}"}}) for i in range(FACET_TOP + 3)]
    many.append(_event(200, target={"user": {"userid": "u12"}}))
    _, _, user = count_facets(iter(many))  # a generator works too
    assert len(user.values) == FACET_TOP
    assert user.values[0].value == "u12" and user.values[0].count == 2
    assert user.more == 3


def test_count_facets_of_nothing() -> None:
    assert all(f.values == () and f.more == 0 for f in count_facets([]))


# --- the form field `add` ------------------------------------------------------------------------


def _body(**fields: str) -> bytes:
    return urlencode(fields).encode()


def test_read_form_adds_a_facet_value_to_the_query() -> None:
    form = read_form(_body(query="a = 1", range="7d", add=f"{USER}=x=y"), NOW)
    assert form.query == 'a = 1 AND target.user.userid = "x=y"'  # only the first "=" splits
    assert form.rewritten is True
    assert form.start == NOW - timedelta(days=7)


def test_read_form_without_add_is_not_rewritten() -> None:
    assert read_form(_body(query="a = 1"), NOW).rewritten is False


@pytest.mark.parametrize(
    ("add", "words"),
    [
        ("principal.ip=1.2.3.4", "doesn't count"),  # not a facet path
        ("target.user.userid", "doesn't count"),  # no "="
        ("=root", "doesn't count"),
        (f"{USER}=two\nlines", "can't be added"),
        (f"{USER}=esc" + chr(0x1B), "can't be added"),
    ],
)
def test_read_form_refuses_an_add_the_page_never_sends(add: str, words: str) -> None:
    with pytest.raises(FormError, match=words):
        read_form(_body(query="a = 1", add=add), NOW)


def test_read_form_refuses_two_adds() -> None:
    body = _body(query="") + b"&add=target.user.userid%3Da&add=target.user.userid%3Db"
    with pytest.raises(FormError, match="twice"):
        read_form(body, NOW)


# --- the page ------------------------------------------------------------------------------------


@pytest.fixture
def app_settings(tmp_path: Path) -> Settings:
    return Settings(db_path=tmp_path / "hk.duckdb", inbox_dir=tmp_path / "inbox")


@pytest.fixture
def con(app_settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(app_settings.db_path)
    create_schema(c)
    stored = [
        StoredEvent(event=e, source_file="v.log", record_index=i)
        for i, e in enumerate(EVENTS, start=1)
    ]
    write(c, stored)
    yield c
    c.close()


@pytest.fixture
def client(con: duckdb.DuckDBPyConnection, app_settings: Settings) -> TestClient:
    db = Database(con, timeout_seconds=5, memory_mb=256)
    return TestClient(create_app(db, app_settings, clock=lambda: NOW), base_url=BASE)


def _post(client: TestClient, fields: dict[str, str], *, htmx: bool = False) -> tuple[int, str]:
    headers = FORM | ({"hx-request": "true"} if htmx else {})
    reply = client.post("/search", content=urlencode(fields).encode(), headers=headers)
    return reply.status_code, reply.text


def _rows(html: str) -> int:
    return len(re.findall(r'<a href="/events/[0-9a-f]{64}"', html))


ALL = 'metadata.log_type = "NIX_SYSTEM"'


def test_results_are_regrouped_with_the_geo_line_and_chips(client: TestClient) -> None:
    status, html = _post(client, {"query": ALL}, htmx=True)
    assert status == 200 and _rows(html) == 5
    assert (
        "<th>Time (UTC)</th><th>Event type</th><th>Principal</th><th>Target</th>"
        "<th>Action</th><th>Log type</th>"
    ) in html
    assert f'203.0.113.5 <span class="geo">Germany {DOT} AS3320</span>' in html
    assert '<div class="ip" title="ip">10.0.0.9</div>' in html  # private: no geo line
    assert '<div class="app" title="application">sshd</div>' in html
    assert '<span class="chip chip-block">BLOCK</span>' in html
    assert '<span class="chip chip-allow">ALLOW</span>' in html
    assert '<td class="log">NIX_SYSTEM</td>' in html
    assert " style=" not in html


def test_the_facets_count_the_events_shown(client: TestClient) -> None:
    _, html = _post(client, {"query": ALL}, htmx=True)
    assert "In these 5 events" in html
    assert (
        f'<button type="submit" form="search-form" name="add" value="{COUNTRY}=Germany"'
    ) in html
    assert '<span class="v">Germany</span> <span class="n">2</span>' in html
    assert '<span class="v">BLOCK</span> <span class="n">2</span>' in html
    # Markup and quotes are escaped inside the button's value, not dropped.
    assert f'value="{USER}=&lt;img src=x onerror=alert(1)&gt;"' in html
    assert f'value="{USER}=a&#34;b\\c"' in html
    assert XSS not in html
    # An unprintable value is shown as an escape, with no button.
    assert '<span class="facet-value"><span class="v">bad\\x1b[31m</span>' in html
    assert f'value="{USER}=bad' not in html


def test_a_facet_button_narrows_the_search_and_updates_the_box(client: TestClient) -> None:
    status, html = _post(client, {"query": ALL, "add": f"{COUNTRY}=Germany"}, htmx=True)
    assert status == 200 and _rows(html) == 2
    new = f'{ALL} AND {COUNTRY} = "Germany"'
    box = re.search(r"<textarea [^>]*hx-swap-oob=\"true\">(.*?)</textarea>", html, re.S)
    assert box is not None and box.group(1) == new.replace('"', "&#34;")
    assert 'id="query" name="query" form="search-form"' in html


def test_a_quoted_value_round_trips_through_the_page(client: TestClient) -> None:
    status, html = _post(client, {"query": ALL, "add": f'{USER}=a"b\\c'}, htmx=True)
    assert status == 200 and _rows(html) == 1


def test_a_plain_post_shows_the_new_query_in_the_whole_page(client: TestClient) -> None:
    status, html = _post(client, {"query": ALL, "add": f"{ACTION}=ALLOW"})
    assert status == 200 and "<html" in html and _rows(html) == 1
    assert html.count("<textarea") == 1  # no out-of-band copy in a whole page
    assert "hx-swap-oob" not in html
    assert f"{ACTION} = &#34;ALLOW&#34;</textarea>" in html


def test_no_out_of_band_box_without_a_facet_click(client: TestClient) -> None:
    _, html = _post(client, {"query": ALL}, htmx=True)
    assert "<textarea" not in html


def test_a_query_made_too_long_is_the_usual_error_and_the_box_shows_it(
    client: TestClient,
) -> None:
    long = ALL + " AND " + " AND ".join([ALL] * 269)
    assert 9_900 < len(long) <= 10_000
    status, html = _post(client, {"query": long, "add": f"{ACTION}=ALLOW"}, htmx=True)
    assert status == 400
    assert "the most is 10,000" in html
    assert 'hx-swap-oob="true"' in html and "&#34;ALLOW&#34;</textarea>" in html


def test_an_add_from_elsewhere_is_a_400(client: TestClient) -> None:
    status, html = _post(client, {"query": ALL, "add": "principal.ip=1.2.3.4"}, htmx=True)
    assert status == 400 and "doesn&#39;t count" in html


def test_the_search_page_has_pill_ranges_that_are_real_radios(client: TestClient) -> None:
    html = client.get("/").text
    assert '<main class="search">' in html
    assert 'id="search-form"' in html
    assert (
        '<label class="pill"><input type="radio" name="range" value="24h" checked> '
        "<span>Last 24 hours</span></label>"
    ) in html
    assert html.count('<label class="pill">') == 5


def test_no_facets_when_nothing_matched(client: TestClient) -> None:
    _, html = _post(client, {"query": 'principal.hostname = "nobody"'}, htmx=True)
    assert "0 events" in html and "In these" not in html


def test_a_facet_with_nothing_says_so(client: TestClient) -> None:
    _, html = _post(client, {"query": 'target.user.userid = "root"', "range": "1h"}, htmx=True)
    assert "In these 2 events" in html
    assert html.count("none in these events") == 0  # both events have every facet
    _, html = _post(
        client, {"query": 'target.application = "sshd" OR target.hostname = "web1"'}, htmx=True
    )
    assert "In these 2 events" in html
    _, html = _post(client, {"query": "target.user.userid = /^a/"}, htmx=True)
    assert "In these 1 event</h2>" in html  # one event: no "s"
    assert html.count("none in these events") == 0
    _, html = _post(client, {"query": "target.user.userid = /^bad/"}, htmx=True)
    assert html.count("none in these events") == 2  # no action, no country


# --- P9-fix N1: only the grammar's own spaces are trimmed ----------------------------------------


@pytest.mark.parametrize("junk", [chr(0x1F), chr(0x85), chr(0x2028), chr(0xA0)])
def test_narrow_trims_only_the_grammars_spaces(junk: str) -> None:
    # The grammar ignores only space, tab, CR and LF. Python's strip() also drops these
    # characters, which would quietly turn a query the search refuses into one it runs.
    old = "a = 1" + junk
    assert narrow(old, USER, "root") == old  # still refused by the search, at its own column
    assert narrow(" \t\r\na = 1 \n", USER, "root") == 'a = 1 AND target.user.userid = "root"'
