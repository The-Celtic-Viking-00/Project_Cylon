"""Tests for the alert page: Phase 9, Block 9.4 (`api/alert_view.py`, `alerts.py`, alert.html).

Rules: docs/build-plan.md, Phase 9, Block 9.4: the open alerts as a side list; the alert's
severity chip, status and times; the rule's description (from `rules/` when the rule still
loads); the match values and the latest detection's outcomes as cards; the match window as an SVG
timeline (one dot per stored event, failures and successes colored by `security_result.action`);
the events table (at most 50 read, the rest counted); the rule's source text; Close stays a plain
form.
"""

import re
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb
import pytest
from fastapi.testclient import TestClient

from hunter_killer.api.alert_view import (
    EVENTS_SHOWN,
    PAD,
    WIDTH,
    read_alert_events,
    rule_lines,
    severity_chip,
    timeline,
)
from hunter_killer.api.app import create_app
from hunter_killer.api.db import Database
from hunter_killer.config import Settings
from hunter_killer.detect import load_rules
from hunter_killer.storage.connection import connect
from hunter_killer.storage.detections import Detection, record
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import LogType, UdmEvent, make_event_id

ROOT = Path(__file__).resolve().parent.parent
BASE = "http://127.0.0.1:8000"
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
T0 = datetime(2026, 12, 12, 11, 0, tzinfo=UTC)
RULE = "ssh_bruteforce_then_success"
RLO = chr(0x202E)
XSS = "<img src=x onerror=alert(1)>"


def _event(i: int, seconds: int, action: str, **fields: object) -> UdmEvent:
    data: dict[str, object] = {
        "metadata": {
            "id": make_event_id(LogType.NIX_SYSTEM, f"alert page event {i}", 1),
            "event_type": "USER_LOGIN",
            "event_timestamp": T0 + timedelta(seconds=seconds),
            "log_type": "NIX_SYSTEM",
            "product_event_type": "sshd_failed_password" if action == "BLOCK" else "sshd_accepted",
        },
        "principal": {"hostname": "kali", "ip": ["203.0.113.5"]},
        "target": {"user": {"userid": "admin"}},
        "security_result": [{"action": [action]}],
    }
    return UdmEvent.model_validate(data | fields)


# --- pure helpers --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("severity", "chip"),
    [
        ("HIGH", "sev-high"),
        ("high", "sev-high"),
        ("CRITICAL", "sev-critical"),
        ("MEDIUM", "sev-medium"),
        ("Low", "sev-low"),
        ("INFORMATIONAL", "sev-other"),
        ('" onmouseover="x', "sev-other"),
    ],
)
def test_severity_chip_comes_from_a_fixed_table(severity: str, chip: str) -> None:
    assert severity_chip(severity) == chip


def test_the_timeline_places_dots_by_time_oldest_first() -> None:
    end = T0 + timedelta(minutes=10)
    events = (
        _event(1, 600, "ALLOW"),  # at the end
        _event(2, 0, "BLOCK"),  # at the start
        _event(3, 300, "BLOCK"),  # in the middle
    )
    dots = timeline(events, T0, end)
    assert [d.x for d in dots] == [PAD, WIDTH / 2, WIDTH - PAD]
    assert [d.css for d in dots] == ["dot-block", "dot-block", "dot-allow"]
    assert dots[0].event_id == events[1].metadata.id
    assert dots[2].label == "11:10:00 ALLOW"


def test_the_timeline_clamps_and_handles_a_window_of_no_length() -> None:
    events = (_event(1, -60, "BLOCK"), _event(2, 9999, "QUARANTINE"))
    dots = timeline(events, T0, T0 + timedelta(minutes=10))
    assert [d.x for d in dots] == [PAD, WIDTH - PAD]
    assert dots[1].css == "dot-other"
    assert [d.x for d in timeline(events, T0, T0)] == [WIDTH / 2, WIDTH / 2]


def test_a_dot_takes_the_first_action_it_has_a_colour_for() -> None:
    event = _event(1, 0, "BLOCK", security_result=[{"action": ["QUARANTINE", "ALLOW", "BLOCK"]}])
    (dot,) = timeline((event,), T0, T0 + timedelta(minutes=1))
    assert dot.css == "dot-allow"
    assert dot.label == "11:00:00 QUARANTINE ALLOW BLOCK"
    (bare,) = timeline((_event(2, 0, "BLOCK", security_result=[]),), T0, T0)
    assert (bare.css, bare.label) == ("dot-other", "11:00:00")


def test_rule_lines_keep_line_breaks_and_escape_the_rest() -> None:
    text = 'rule x {\r\n\tmeta:\n  a = "' + RLO + '"\n}'
    assert rule_lines(text) == 'rule x {\n    meta:\n  a = "\\u202e"\n}'


# --- reading the alert's events ------------------------------------------------------------------


@pytest.fixture
def plain(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(tmp_path / "plain.duckdb")
    create_schema(c)
    yield c
    c.close()


def test_read_alert_events_newest_first_at_most_fifty(plain: duckdb.DuckDBPyConnection) -> None:
    many = [_event(i, i, "BLOCK") for i in range(EVENTS_SHOWN + 7)]
    write(
        plain,
        [StoredEvent(event=e, source_file="a.log", record_index=i + 1) for i, e in enumerate(many)],
    )
    found = read_alert_events(plain, [e.metadata.id for e in many] + ["f" * 64])
    assert found.stored == EVENTS_SHOWN + 7  # the missing id is not counted
    assert len(found.events) == EVENTS_SHOWN
    assert found.events[0].metadata.id == many[-1].metadata.id
    assert found.unreadable == 0
    assert read_alert_events(plain, []) == read_alert_events(plain, ["f" * 64])


def test_read_alert_events_counts_unreadable_rows(plain: duckdb.DuckDBPyConnection) -> None:
    events = [_event(1, 0, "BLOCK"), _event(2, 1, "ALLOW")]
    write(
        plain,
        [
            StoredEvent(event=e, source_file="a.log", record_index=i + 1)
            for i, e in enumerate(events)
        ],
    )
    plain.execute("UPDATE events SET event = '{}' WHERE event_id = ?", [events[0].metadata.id])
    found = read_alert_events(plain, [e.metadata.id for e in events])
    assert (found.stored, len(found.events), found.unreadable) == (2, 1, 1)


# --- the page ------------------------------------------------------------------------------------

EVENTS = [_event(i, 20 * i, "BLOCK") for i in range(6)] + [_event(6, 130, "ALLOW")]
GONE = "e" * 64  # listed by the detection, removed by retention


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    rules = tmp_path / "rules"
    shutil.copytree(ROOT / "rules", rules)
    return Settings(db_path=tmp_path / "hk.duckdb", inbox_dir=tmp_path / "inbox", rules_dir=rules)


def _detection(
    rule: str, version: str, start_minute: int, ids: tuple[str, ...], **outcomes: object
) -> Detection:
    start = T0 + timedelta(minutes=start_minute)
    return Detection(
        rule_name=rule,
        rule_version=version,
        severity="HIGH",
        match_values=(("user", "admin"), ("ip", "203.0.113.5")),
        window_start=start,
        window_end=start + timedelta(minutes=15),
        outcomes=outcomes,
        event_ids=ids,
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    version = next(r for r in load_rules(settings.rules_dir).rules if r.name == RULE).version
    c = connect(settings.db_path)
    create_schema(c)
    write(
        c,
        [
            StoredEvent(event=e, source_file="auth.log", record_index=i + 1)
            for i, e in enumerate(EVENTS)
        ],
    )
    ids = tuple(e.metadata.id for e in EVENTS)
    # Alert 1: two detections folded (same match, overlapping windows); the latest outcomes win.
    record(c, [_detection(RULE, version, 0, ids[:4], failed_attempts=3)], now=NOW)
    record(
        c,
        [_detection(RULE, version, 1, (*ids[3:], GONE), failed_attempts=6, hosts=["web1"])],
        now=NOW,
    )
    # Alert 2: a rule that no longer loads, with hostile match text.
    gone_rule = Detection(
        "removed_rule", "0" * 64, "LOW", (("user", XSS + RLO),), T0, T0, {}, (GONE,)
    )
    record(c, [gone_rule], now=NOW)
    yield c
    c.close()


@pytest.fixture
def client(con: duckdb.DuckDBPyConnection, settings: Settings) -> TestClient:
    db = Database(con, timeout_seconds=5, memory_mb=256)
    return TestClient(create_app(db, settings, clock=lambda: NOW), base_url=BASE)


def test_the_alert_page_has_the_side_list_header_and_description(client: TestClient) -> None:
    reply = client.get("/alerts/1")
    assert reply.status_code == 200
    html = reply.text
    assert '<main class="alert">' in html
    assert '<a href="/alerts/1" aria-current="page">' in html and '<a href="/alerts/2">' in html
    assert (
        '<span class="chip sev-high">HIGH</span> Alert #1 · <span class="status-open">open</span>'
        in html
    )
    assert "5 or more failed SSH logins followed by a success" in html
    assert '<form method="post" action="/alerts/1/close">' in html
    assert " style=" not in html


def test_the_cards_hold_the_match_values_and_the_latest_outcomes(client: TestClient) -> None:
    html = client.get("/alerts/1").text
    assert (
        '<div class="card"><span class="k">$user</span><span class="v">&#34;admin&#34;</span></div>'
        in html
    )
    assert (
        '<div class="card outcome"><span class="k">$failed_attempts</span>'
        '<span class="v">6</span></div>' in html
    )
    assert '<span class="k">$hosts</span><span class="v">[&#34;web1&#34;]</span>' in html


def test_the_timeline_has_one_dot_per_stored_event(client: TestClient) -> None:
    html = client.get("/alerts/1").text
    circles = re.findall(r'<circle cx="([0-9.]+)" cy="32" r="7" class="(dot-[a-z]+)">', html)
    assert len(circles) == len(EVENTS)  # the removed one is not drawn
    assert [css for _, css in circles] == ["dot-block"] * 6 + ["dot-allow"]
    xs = [float(x) for x, _ in circles]
    assert xs == sorted(xs) and PAD <= xs[0] and xs[-1] <= WIDTH - PAD
    assert f'<a href="/events/{EVENTS[0].metadata.id}"><circle' in html
    assert 'class="legend"' in html


def test_the_events_table_and_its_count(client: TestClient) -> None:
    html = client.get("/alerts/1").text
    rows = re.findall(r'<td class="time"><a href="/events/([0-9a-f]{64})">', html)
    assert rows == [
        e.metadata.id
        for e in sorted(EVENTS, key=lambda e: e.metadata.event_timestamp, reverse=True)
    ]
    assert '<td class="log">sshd_accepted</td>' in html
    assert "Showing 7 of 7 stored events; 1 more listed but removed by retention." in html


def test_the_rule_text_is_shown_as_loaded(client: TestClient, settings: Settings) -> None:
    html = client.get("/alerts/1").text
    assert '<pre class="rule-text"><code>rule ssh_bruteforce_then_success {' in html
    assert "$user, $ip over 15m" in html
    assert "has changed since" not in html


def test_a_changed_rule_file_is_noted(client: TestClient, settings: Settings) -> None:
    path = settings.rules_dir / f"{RULE}.yaral"
    path.write_text(path.read_text(encoding="utf-8") + "\n// edited\n", encoding="utf-8")
    html = client.get("/alerts/1").text
    assert "The rule file has changed since some of these detections were made" in html
    assert "// edited" in html


def test_a_rule_that_no_longer_loads_is_named_and_hostile_text_escaped(client: TestClient) -> None:
    html = client.get("/alerts/2").text
    assert "The rule removed_rule does not load now" in html
    assert "rule-text" not in html
    assert '<span class="chip sev-low">LOW</span>' in html
    assert XSS not in html and RLO not in html and "\\u202e" in html
    assert "No stored event to draw." in html
    assert "Showing 0 of 0 stored events; 1 more listed but removed by retention." in html


def test_a_closed_alert_has_no_form_and_leaves_the_side_list(client: TestClient) -> None:
    assert client.post("/alerts/2/close", follow_redirects=False).status_code == 303
    html = client.get("/alerts/2").text
    assert "<form" not in html and '<span class="status-closed">closed</span>' in html
    assert '<a href="/alerts/2"' not in html  # only open alerts are listed
    assert '<a href="/alerts/1">' in html


def test_no_open_alerts_says_so(client: TestClient) -> None:
    client.post("/alerts/1/close")
    client.post("/alerts/2/close")
    assert "No open alerts." in client.get("/alerts/1").text


def test_a_broken_table_is_a_plain_500(client: TestClient, con: duckdb.DuckDBPyConnection) -> None:
    con.execute("DROP TABLE detections")
    reply = client.get("/alerts/1")
    assert reply.status_code == 500 and "The database could not answer" in reply.text
