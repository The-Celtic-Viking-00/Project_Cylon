"""Tests for the rule engine (`detect/engine.py`, `detect/values.py`), Phase 5, Blocks 5.3 to 5.7.

Rules: docs/architecture.md, "Detection (Phase 5)"; docs/build-plan.md, Phase 5 "Settled".

The events are real sshd lines run through the NIX_SYSTEM parser and stored like the runner
stores them, so a rule's filters go through the same SQL as a UDM Search. Every expected window
is worked out by hand in the test's comment: windows are 15 minutes, start on whole minutes, and
hold [start, start + 15m).
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer.config import Settings
from hunter_killer.detect import engine, load_rule
from hunter_killer.detect.engine import (
    GROUP_NOTE,
    HOP,
    MAX_GROUP_DETECTIONS,
    NEW_RULE_LOOKBACK,
    Ev,
    RuleRunError,
    _Pool,
    _shift,
    _starts,
    _supported,
    correlate,
    retrohunt,
    run_rule,
    run_rules,
    seconds,
)
from hunter_killer.detect.rules import RuleSet
from hunter_killer.detect.values import read_values
from hunter_killer.ingest.raw import RawLog
from hunter_killer.parsers.nix_system import parse_nix_system
from hunter_killer.search.fields import additional_field, find_field
from hunter_killer.storage.connection import connect
from hunter_killer.storage.detections import Detection, list_alerts, rule_runs
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import LogType

RULES = Path(__file__).resolve().parent.parent / "rules"
BRUTE = (RULES / "ssh_bruteforce_then_success.yaral").read_text(encoding="utf-8")
BASE = datetime(2026, 12, 9, 23, 0, tzinfo=UTC)  # the sample's first minute
INGEST = datetime(2026, 12, 10, 1, 0, tzinfo=UTC)
NOW = datetime(2026, 12, 10, 2, 0, tzinfo=UTC)
SEC = timedelta(seconds=1)
MIN = timedelta(minutes=1)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(db_path=tmp_path / "hk.duckdb", inbox_dir=tmp_path / "inbox")


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path)
    create_schema(c)
    yield c
    c.close()


_port = iter(range(40000, 60000))


def _line(at: timedelta, kind: str, user: str = "don", ip: str = "203.0.113.50") -> str:
    """One sshd line, `at` after 23:00:00 on Dec 9. Each line gets its own port, so its own ID."""
    moment = BASE + at
    stamp = f"{moment:%b} {moment.day:2d} {moment:%H:%M:%S}"
    verb = "Failed" if kind == "fail" else "Accepted"
    return f"{stamp} web1 sshd[5000]: {verb} password for {user} from {ip} port {next(_port)} ssh2"


def _store(
    con: duckdb.DuckDBPyConnection, lines: list[str], ingested: datetime = INGEST
) -> list[str]:
    records = []
    for index, text in enumerate(lines, start=1):
        raw = RawLog(
            text=text,
            log_type=LogType.NIX_SYSTEM,
            source_file=f"auth-{ingested:%H%M%S}.log",
            record_index=index,
            occurrence=1,
            received_at=ingested,
        )
        (event,) = parse_nix_system(raw)
        records.append(StoredEvent(event=event, source_file=raw.source_file, record_index=index))
    write(con, records)
    return [r.event.metadata.id for r in records]


def _brute(fails: int = 6, ok_at: timedelta = 90 * SEC) -> list[str]:
    """The sample: failures every 5 seconds from 23:00:05, then a success."""
    lines = [_line(5 * (n + 1) * SEC, "fail") for n in range(fails)]
    return [*lines, _line(ok_at, "ok")]


# --- the brute-force rule --------------------------------------------------------------------


def test_brute_force_then_success_fires_once(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    # Fails 23:00:05..23:00:30, success 23:01:30. Window starts tried: 22:46 (fails only),
    # 22:47 (all seven: fires), 23:01 (success only), 23:02 (nothing). Starts 22:48..23:00 hold
    # the same seven events and are not tried.
    _store(con, _brute())
    outcome = run_rule(con, load_rule(BRUTE), settings, now=NOW)
    assert outcome.error is None and outcome.new_events == 7
    (detection,) = outcome.detections
    assert detection.window_start == datetime(2026, 12, 9, 22, 47, tzinfo=UTC)
    assert detection.window_end == datetime(2026, 12, 9, 23, 2, tzinfo=UTC)
    assert detection.match_values == (("user", "don"), ("ip", "203.0.113.50"))
    assert detection.outcomes == {"failed_attempts": 6, "hosts": ["web1"], "risk_score": 80}
    assert detection.event_count == 7 and detection.severity == "HIGH"
    (alert,) = list_alerts(con)
    assert alert.rule_name == "ssh_bruteforce_then_success" and alert.status == "open"


def test_a_rerun_adds_nothing(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    _store(con, _brute())
    rule = load_rule(BRUTE)
    run_rule(con, rule, settings, now=NOW)
    again = run_rule(con, rule, settings, now=NOW + MIN)
    assert again.detections == () and again.new_events == 0
    assert len(list_alerts(con)) == 1


def test_four_failures_stay_quiet(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    _store(con, _brute(fails=4))
    assert run_rule(con, load_rule(BRUTE), settings, now=NOW).detections == ()


def test_a_success_before_the_failures_stays_quiet(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    # The comparison `$fail ... < $ok ...` prunes every failure: no failure comes before it.
    _store(con, [_line(0 * SEC, "ok"), *[_line((n + 1) * 5 * SEC, "fail") for n in range(6)]])
    assert run_rule(con, load_rule(BRUTE), settings, now=NOW).detections == ()


def test_a_success_in_the_same_second_stays_quiet(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    # `<` on whole seconds: a failure in the same second as the success is not before it.
    lines = [_line(30 * SEC, "fail") for _ in range(5)]
    _store(con, [*lines, _line(30 * SEC, "ok")])
    assert run_rule(con, load_rule(BRUTE), settings, now=NOW).detections == ()


def test_another_users_success_stays_quiet(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    lines = [_line((n + 1) * 5 * SEC, "fail") for n in range(6)]
    _store(con, [*lines, _line(90 * SEC, "ok", user="alice")])
    assert run_rule(con, load_rule(BRUTE), settings, now=NOW).detections == ()


def test_another_ips_success_stays_quiet(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    lines = [_line((n + 1) * 5 * SEC, "fail") for n in range(6)]
    _store(con, [*lines, _line(90 * SEC, "ok", ip="198.51.100.7")])
    assert run_rule(con, load_rule(BRUTE), settings, now=NOW).detections == ()


def test_the_window_edge(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    # Fails at 23:00:00..23:00:04. A success at 23:14:59 shares the window starting 23:00; one
    # at 23:15:00 shares none (a window holding 23:00:00 ends by 23:15:00).
    fails = [_line(n * SEC, "fail") for n in range(5)]
    _store(con, [*fails, _line(15 * MIN - SEC, "ok")])
    (detection,) = run_rule(con, load_rule(BRUTE), settings, now=NOW).detections
    assert detection.window_start == BASE


def test_a_success_one_window_later_stays_quiet(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    fails = [_line(n * SEC, "fail") for n in range(5)]
    _store(con, [*fails, _line(15 * MIN, "ok")])
    assert run_rule(con, load_rule(BRUTE), settings, now=NOW).detections == ()


def test_two_attackers_are_two_detections(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    lines = []
    for ip in ("203.0.113.50", "198.51.100.7"):
        lines += [_line((n + 1) * 5 * SEC, "fail", ip=ip) for n in range(5)]
        lines.append(_line(90 * SEC, "ok", ip=ip))
    _store(con, lines)
    detections = run_rule(con, load_rule(BRUTE), settings, now=NOW).detections
    assert sorted(dict(d.match_values)["ip"] for d in detections) == [
        "198.51.100.7",
        "203.0.113.50",
    ]
    assert len(list_alerts(con)) == 2


# --- what is new (Block 5.3) -----------------------------------------------------------------


def test_a_late_success_reads_the_earlier_failures(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    lines = _brute()
    rule = load_rule(BRUTE)
    _store(con, lines[:-1], ingested=INGEST)
    first = run_rule(con, rule, settings, now=NOW)
    assert first.detections == () and first.new_events == 6
    assert rule_runs(con)[rule.name].last_ingested == INGEST
    later = INGEST + 2 * timedelta(hours=1)
    _store(con, lines[-1:], ingested=later)
    second = run_rule(con, rule, settings, now=later + MIN)
    assert second.new_events == 1
    (detection,) = second.detections
    assert detection.outcomes["failed_attempts"] == 6
    assert rule_runs(con)[rule.name].last_ingested == later


def test_a_failure_after_the_success_adds_no_detection(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    rule = load_rule(BRUTE)
    _store(con, _brute())
    run_rule(con, rule, settings, now=NOW)
    # A failure after the success is pruned by `<`: the run sees it but the kept events are
    # the ones an earlier run already reported.
    later = NOW + timedelta(hours=1)
    _store(con, [_line(100 * SEC, "fail")], ingested=later)
    assert run_rule(con, rule, settings, now=later + MIN).detections == ()


def test_more_failures_in_a_new_window_fold_into_the_alert(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    rule = load_rule(BRUTE)
    _store(con, _brute())
    run_rule(con, rule, settings, now=NOW)
    later = NOW + timedelta(hours=1)
    # Five more failures and a success, two minutes on: a new window that overlaps the first.
    lines = [_line(2 * MIN + n * SEC, "fail") for n in range(5)]
    _store(con, [*lines, _line(3 * MIN, "ok")], ingested=later)
    outcome = run_rule(con, rule, settings, now=later + MIN)
    assert len(outcome.detections) >= 1
    assert outcome.stored is not None and outcome.stored.new_alerts == 0
    (alert,) = list_alerts(con)
    assert alert.detection_count == 1 + outcome.stored.detections


def test_a_new_rule_looks_back_one_day(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    _store(con, _brute(), ingested=NOW - NEW_RULE_LOOKBACK - MIN)
    outcome = run_rule(con, load_rule(BRUTE), settings, now=NOW)
    assert outcome.detections == () and outcome.new_events == 0
    # The marker starts at the lookback, so the next run still won't see those events.
    assert rule_runs(con)["ssh_bruteforce_then_success"].last_ingested == NOW - NEW_RULE_LOOKBACK


def test_a_new_rule_finds_events_inside_the_lookback(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    _store(con, _brute(), ingested=NOW - NEW_RULE_LOOKBACK + MIN)
    assert len(run_rule(con, load_rule(BRUTE), settings, now=NOW).detections) == 1


def test_events_ingested_after_now_wait_for_the_next_run(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    _store(con, _brute(), ingested=NOW + MIN)
    rule = load_rule(BRUTE)
    assert run_rule(con, rule, settings, now=NOW).detections == ()
    assert len(run_rule(con, rule, settings, now=NOW + 2 * MIN).detections) == 1


def _ids(con: duckdb.DuckDBPyConnection, action: str) -> list[str]:
    """The stored sshd events of one action, in the order a run reads them (ingest time, ID)."""
    rows = con.execute(
        "SELECT event_id FROM events WHERE list_contains(action, ?) "
        "ORDER BY ingested_timestamp, event_id",
        [action],
    ).fetchall()
    return [row[0] for row in rows]


def test_a_flood_is_worked_through_in_batches(
    con: duckdb.DuckDBPyConnection, tmp_path: Path
) -> None:
    # P5-fix (review F2, Don's card "work through it in batches"). Cap 5, seven events: batch 1
    # is the first five the rule's filters match, batch 2 the other two. $fail has six events
    # around them, one over the cap: the newest five are used (still five failures before the
    # success), and the run is partial but not failed.
    capped = Settings(db_path=tmp_path / "hk.duckdb", max_rule_events=5)
    rule = load_rule(BRUTE)
    _store(con, _brute())
    outcome = run_rule(con, rule, capped, now=NOW)
    assert outcome.error is None and outcome.new_events == 7
    assert outcome.note is not None and outcome.note.startswith("partial: $fail had more than 5")
    assert len(outcome.detections) == 1 and len(list_alerts(con)) == 1
    mark = rule_runs(con)[rule.name]
    assert mark.last_error == outcome.note
    # The marker is the last event read: every event is behind it.
    newest = max(_ids(con, "BLOCK") + _ids(con, "ALLOW"))
    assert (mark.last_ingested, mark.last_event_id) == (INGEST, newest)
    again = run_rule(con, rule, capped, now=NOW + MIN)
    assert again.new_events == 0 and again.note is None
    assert rule_runs(con)[rule.name].last_error is None


def test_single_event_batches_each_move_the_marker(
    con: duckdb.DuckDBPyConnection, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Six failures, cap 2: three batches. The second batch fails: the first batch's two
    # detections stay stored and the marker stays on its last event; the next run goes on from
    # there and finds the other four, once each.
    capped = Settings(db_path=tmp_path / "hk.duckdb", max_rule_events=2)
    rule = load_rule(_single_rule("one_fail", '$e.security_result.action = "BLOCK"'))
    _store(con, _brute())
    fails = _ids(con, "BLOCK")
    real = engine.correlate
    calls: list[int] = []

    def second_fails(*args: Any, **kwargs: Any) -> list[Detection]:
        calls.append(1)
        if len(calls) == 2:
            raise RuleRunError("disk trouble")
        return real(*args, **kwargs)

    monkeypatch.setattr(engine, "correlate", second_fails)
    outcome = run_rule(con, rule, capped, now=NOW)
    assert outcome.error == "disk trouble" and len(outcome.detections) == 2
    mark = rule_runs(con)[rule.name]
    assert (mark.last_ingested, mark.last_event_id, mark.last_error) == (
        INGEST,
        fails[1],
        "disk trouble",
    )
    monkeypatch.setattr(engine, "correlate", real)
    rest = run_rule(con, rule, capped, now=NOW + MIN)
    assert rest.error is None and rest.note is None and rest.new_events == 4
    found = sorted(d.event_ids[0] for d in (*outcome.detections, *rest.detections))
    assert found == sorted(fails)
    assert rest.stored is not None and rest.stored.detections == 4


def test_events_no_filter_wants_still_move_the_marker(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    rule = load_rule(_single_rule("one_fail", '$e.security_result.action = "BLOCK"'))
    _store(con, [_line(90 * SEC, "ok")])
    outcome = run_rule(con, rule, settings, now=NOW)
    assert outcome.detections == () and outcome.new_events == 0
    (ok,) = _ids(con, "ALLOW")
    mark = rule_runs(con)[rule.name]
    assert (mark.last_ingested, mark.last_event_id) == (INGEST, ok)


def test_the_default_cap_is_25000() -> None:
    assert Settings().max_rule_events == 25_000


def test_a_run_needs_a_time_zone(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    with pytest.raises(ValueError, match="time zone"):
        run_rule(con, load_rule(BRUTE), settings, now=NOW.replace(tzinfo=None))


def test_run_rules_goes_on_after_one_fails(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Any unexpected error in one rule (a bug) is recorded as an internal error for that rule,
    # its marker stays, and the next rule still runs (review F1).
    single = load_rule(
        _single_rule(
            "one_success", '$e.security_result.action = "ALLOW"', "$who = $e.target.user.userid"
        )
    )
    real = engine.correlate

    def broken(rule: Any, *args: Any, **kwargs: Any) -> list[Detection]:
        if rule.name == "ssh_bruteforce_then_success":
            raise RuntimeError("a bug")
        return real(rule, *args, **kwargs)

    monkeypatch.setattr(engine, "correlate", broken)
    _store(con, _brute())
    outcomes = run_rules(con, RuleSet((load_rule(BRUTE), single), (), False), settings, now=NOW)
    assert [o.rule for o in outcomes] == ["one_success", "ssh_bruteforce_then_success"]
    assert outcomes[0].error is None and len(outcomes[0].detections) == 1
    assert outcomes[1].error == "internal error: RuntimeError: a bug"
    mark = rule_runs(con)["ssh_bruteforce_then_success"]
    assert mark.last_error == outcomes[1].error and mark.last_ingested is None


@pytest.mark.parametrize(
    "moment",
    [
        datetime(1, 1, 1, tzinfo=UTC),
        datetime(1, 1, 1, 0, 10, tzinfo=UTC),
        datetime(9999, 12, 31, 23, 50, tzinfo=UTC),
        datetime(9999, 12, 31, 23, 59, 59, 999999, tzinfo=UTC),
    ],
)
def test_events_at_the_ends_of_the_calendar_do_not_crash_a_run(
    con: duckdb.DuckDBPyConnection, settings: Settings, moment: datetime
) -> None:
    # Review F1: a stored event dated year 1 or 9999 made `t - window` or `start + window`
    # overflow, and the rule failed on every run. The sums are now held to the calendar.
    _store(con, _brute())
    con.execute("UPDATE events SET event_timestamp = ?", [moment])
    outcome = run_rule(con, load_rule(BRUTE), settings, now=NOW)
    assert outcome.error is None and outcome.new_events == 7


@pytest.mark.parametrize("window", ["15m", "48h"])
@pytest.mark.parametrize(
    "first",
    [datetime(1, 1, 1, tzinfo=UTC), datetime(9999, 12, 31, 23, 58, tzinfo=UTC)],
)
def test_correlate_at_the_ends_of_the_calendar(first: datetime, window: str) -> None:
    rule = load_rule(GROUPED.replace("over 5m", f"over {window}"))
    events = [
        Ev(f"e{i}", first + i * SEC, INGEST, _login(i, 0 * SEC, ["10.0.0.1"], "don").doc)
        for i in range(3)
    ]
    (detection,) = correlate(rule, {"e": events})
    assert detection.event_count == 3 and detection.window_start <= first
    assert detection.window_end >= detection.window_start


def test_shift_holds_to_the_calendar() -> None:
    first, last = datetime.min.replace(tzinfo=UTC), datetime.max.replace(tzinfo=UTC)
    assert _shift(first + MIN, -2 * MIN) == first
    assert _shift(last - MIN, 2 * MIN) == last
    assert _shift(NOW, MIN) == NOW + MIN and _shift(NOW, -MIN) == NOW - MIN
    assert _shift(first, timedelta(0)) == first


def test_one_group_gives_at_most_100_detections_per_batch() -> None:
    # Review F3: pairs of logins 10 minutes apart, 5-minute windows: each pair is its own
    # detection in the one group (10.0.0.1, don). 150 pairs give 100 and a note.
    rule = load_rule(GROUPED)
    events = [
        _login(2 * n + k, n * 10 * MIN + k * SEC, ["10.0.0.1"], "don")
        for n in range(150)
        for k in range(2)
    ]
    notes: list[str] = []
    detections = correlate(rule, {"e": events}, notes=notes)
    assert len(detections) == MAX_GROUP_DETECTIONS == 100
    assert notes == [GROUP_NOTE]
    # The oldest are kept; exactly 100 makes no note.
    assert detections[0].window_start < detections[-1].window_start
    notes.clear()
    assert len(correlate(rule, {"e": events[:200]}, notes=notes)) == 100 and notes == []


def test_a_capped_group_makes_a_live_run_partial(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engine, "MAX_GROUP_DETECTIONS", 0)
    _store(con, _brute())
    outcome = run_rule(con, load_rule(BRUTE), settings, now=NOW)
    assert outcome.error is None and outcome.detections == ()
    assert outcome.note is not None and outcome.note.startswith("partial: a match group")


# --- retrohunt -------------------------------------------------------------------------------


def test_retrohunt_finds_history_without_moving_the_marker(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    rule = load_rule(BRUTE)
    _store(con, _brute())
    later = NOW + 10 * NEW_RULE_LOOKBACK
    assert run_rule(con, rule, settings, now=later).detections == ()  # live: too old
    marker = rule_runs(con)[rule.name].last_ingested
    found = retrohunt(con, rule, settings, start=BASE - MIN, end=BASE + MIN * 60, now=NOW)
    assert len(found.detections) == 1 and found.stored is not None
    assert found.stored.new_alerts == 1
    assert rule_runs(con)[rule.name].last_ingested == marker
    again = retrohunt(con, rule, settings, start=BASE - MIN, end=BASE + MIN * 60, now=NOW)
    assert again.stored is not None and again.stored.detections == 0


def test_retrohunt_only_reads_its_range(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    _store(con, _brute())
    # The success at 23:01:30 is outside [22:00, 23:01).
    found = retrohunt(
        con, load_rule(BRUTE), settings, start=BASE - 60 * MIN, end=BASE + MIN, now=NOW
    )
    assert found.detections == ()


def test_retrohunt_checks_its_range(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    rule = load_rule(BRUTE)
    with pytest.raises(ValueError, match="after start"):
        retrohunt(con, rule, settings, start=BASE, end=BASE, now=NOW)
    with pytest.raises(ValueError, match="time zone"):
        retrohunt(con, rule, settings, start=BASE.replace(tzinfo=None), end=NOW, now=NOW)


def test_retrohunt_reports_the_cap(con: duckdb.DuckDBPyConnection, tmp_path: Path) -> None:
    capped = Settings(db_path=tmp_path / "hk.duckdb", max_rule_events=2)
    _store(con, _brute())
    found = retrohunt(con, load_rule(BRUTE), capped, start=BASE, end=NOW, now=NOW)
    assert found.error is not None and found.detections == ()
    assert "more than 2 events" in found.error and "HK_MAX_RULE_EVENTS" in found.error


def test_retrohunt_reports_an_internal_error(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: Any, **kwargs: Any) -> list[Detection]:
        raise KeyError("x")

    monkeypatch.setattr(engine, "correlate", broken)
    _store(con, _brute())
    found = retrohunt(con, load_rule(BRUTE), settings, start=BASE, end=NOW, now=NOW)
    assert found.error == "internal error: KeyError: 'x'"


def test_retrohunt_notes_a_capped_group(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engine, "MAX_GROUP_DETECTIONS", 0)
    _store(con, _brute())
    found = retrohunt(con, load_rule(BRUTE), settings, start=BASE, end=NOW, now=NOW)
    assert found.error is None and found.note == GROUP_NOTE


# --- single-event rules ----------------------------------------------------------------------


def _single_rule(name: str, line: str, *outcomes: str) -> str:
    outcome = ("  outcome:\n" + "".join(f"    {o}\n" for o in outcomes)) if outcomes else ""
    return (
        f'rule {name} {{\n  meta:\n    author = "t"\n    description = "t"\n'
        f'    severity = "LOW"\n  events:\n    {line}\n{outcome}  condition:\n    $e\n}}\n'
    )


def test_a_single_event_rule_fires_once_per_event(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    rule = load_rule(
        _single_rule(
            "failed_login",
            '$e.security_result.action = "BLOCK"',
            "$who = $e.target.user.userid",
            "$ips = $e.principal.ip",
            "$risk_score = 10",
        )
    )
    ids = _store(con, _brute(fails=3))
    outcome = run_rule(con, rule, settings, now=NOW)
    assert [d.event_ids for d in outcome.detections] == [(i,) for i in ids[:3]]
    first = outcome.detections[0]
    assert first.window_start == first.window_end == BASE + 5 * SEC
    assert first.outcomes == {"who": "don", "ips": ["203.0.113.50"], "risk_score": 10}
    assert first.match_values == ()
    assert run_rule(con, rule, settings, now=NOW + MIN).detections == ()
    # One alert per event: single-event detections never overlap in time.
    assert len(list_alerts(con)) == 3


def test_a_single_event_outcome_with_no_value_is_null(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    rule = load_rule(
        _single_rule(
            "ok", '$e.security_result.action = "ALLOW"', "$agent = $e.network.http.user_agent"
        )
    )
    _store(con, _brute(fails=0))
    (detection,) = run_rule(con, rule, settings, now=NOW).detections
    assert detection.outcomes == {"agent": None}


# --- correlate on hand-made events (binding, grouping, outcomes) ------------------------------


def _ev(n: int, at: timedelta, **doc: Any) -> Ev:
    moment = BASE + at
    full = {"metadata": {"id": f"e{n}", "event_timestamp": moment.isoformat()}, **doc}
    return Ev(f"e{n}", moment, INGEST, json.loads(json.dumps(full)))


GROUPED = """
rule grouped {
  meta:
    author = "t"
    description = "t"
    severity = "MEDIUM"
  events:
    $e.metadata.event_type = "USER_LOGIN"
    $e.principal.ip = $ip
    $e.target.user.userid = $user
  match:
    $ip, $user over 5m
  outcome:
    $n = count($e.metadata.id)
    $distinct_ports = count_distinct($e.principal.port)
    $ports = array_distinct($e.principal.port)
    $total = sum($e.principal.port)
    $low = min($e.principal.port)
    $high = max($e.principal.port)
    $all = array($e.principal.port)
    $users = array_distinct($e.target.user.userid)
  condition:
    #e >= 2
}
"""


def _login(n: int, at: timedelta, ips: list[str], user: str | None, port: int = 22) -> Ev:
    target: dict[str, Any] = {"user": {"userid": user}} if user is not None else {}
    return _ev(n, at, principal={"ip": ips, "port": port}, target=target)


def test_each_ip_of_a_list_field_is_its_own_group() -> None:
    rule = load_rule(GROUPED)
    events = [
        _login(1, 0 * SEC, ["10.0.0.1", "10.0.0.2"], "don"),
        _login(2, 10 * SEC, ["10.0.0.1"], "don"),
        _login(3, 20 * SEC, ["10.0.0.2"], "don"),
    ]
    detections = correlate(rule, {"e": events})
    assert sorted(d.match_values for d in detections) == [
        (("ip", "10.0.0.1"), ("user", "don")),
        (("ip", "10.0.0.2"), ("user", "don")),
    ]
    assert all(d.event_count == 2 for d in detections)


def test_an_event_without_a_placeholder_value_drops_out() -> None:
    rule = load_rule(GROUPED)
    events = [
        _login(1, 0 * SEC, ["10.0.0.1"], "don"),
        _login(2, 10 * SEC, ["10.0.0.1"], None),
        _login(3, 20 * SEC, ["10.0.0.1"], ""),
    ]
    assert correlate(rule, {"e": events}) == []


def test_aggregate_outcomes() -> None:
    rule = load_rule(GROUPED)
    events = [
        _login(1, 0 * SEC, ["10.0.0.1"], "don", port=2222),
        _login(2, 10 * SEC, ["10.0.0.1"], "don", port=22),
        _login(3, 20 * SEC, ["10.0.0.1"], "don", port=22),
    ]
    (detection,) = correlate(rule, {"e": events})
    assert detection.outcomes == {
        "n": 3,
        "distinct_ports": 2,
        "ports": [22, 2222],
        "total": 2266,
        "low": 22,
        "high": 2222,
        "all": [2222, 22, 22],
        "users": ["don"],
    }
    assert detection.event_ids == ("e1", "e2", "e3")


def test_numeric_outcomes_with_no_numbers_are_zero() -> None:
    rule = load_rule(GROUPED)
    events = [
        _ev(n, n * SEC, principal={"ip": ["10.0.0.1"]}, target={"user": {"userid": "u"}})
        for n in (1, 2)
    ]
    (detection,) = correlate(rule, {"e": events})
    assert detection.outcomes["total"] == 0 and detection.outcomes["low"] == 0
    assert detection.outcomes["high"] == 0 and detection.outcomes["ports"] == []


def test_a_window_with_the_same_events_is_reported_once() -> None:
    # Two events 10 seconds apart: starts 22:56 (both), 22:57.. (both), 23:01 (none). Only the
    # first window with those two events is a detection.
    rule = load_rule(GROUPED)
    events = [_login(1, 0 * SEC, ["10.0.0.1"], "don"), _login(2, 10 * SEC, ["10.0.0.1"], "don")]
    (detection,) = correlate(rule, {"e": events})
    assert detection.window_start == BASE - 4 * MIN
    assert detection.window_end == BASE + MIN


def test_live_windows_need_a_new_event() -> None:
    rule = load_rule(GROUPED)
    events = [_login(1, 0 * SEC, ["10.0.0.1"], "don"), _login(2, 10 * SEC, ["10.0.0.1"], "don")]
    assert correlate(rule, {"e": events}, new_ids=set()) == []
    assert len(correlate(rule, {"e": events}, new_ids={"e2"})) == 1


SHARED = """
rule shared_ip {
  meta:
    author = "t"
    description = "t"
    severity = "LOW"
  events:
    $a.metadata.event_type = "USER_LOGIN"
    $a.target.user.userid = $user
    $a.principal.ip = $ip
    $b.metadata.event_type = "USER_LOGIN"
    $b.target.user.userid = $user
    $b.principal.ip = $ip
    $a.principal.port != $b.principal.port
  match:
    $user over 10m
  condition:
    $a and $b
}
"""


def test_a_placeholder_outside_match_still_joins() -> None:
    # $ip is not in `match`, but both variables bind it: their IPs must share a value.
    rule = load_rule(SHARED)
    a = _login(1, 0 * SEC, ["10.0.0.1"], "don", port=1)
    b_other = _login(2, 10 * SEC, ["10.0.0.9"], "don", port=2)
    assert correlate(rule, {"a": [a], "b": [b_other]}) == []
    b_same = _login(3, 20 * SEC, ["10.0.0.9", "10.0.0.1"], "don", port=2)
    (detection,) = correlate(rule, {"a": [a], "b": [b_other, b_same]})
    assert detection.event_ids == ("e1", "e3")


def test_not_equal_needs_a_different_value() -> None:
    rule = load_rule(SHARED)
    a = _login(1, 0 * SEC, ["10.0.0.1"], "don", port=7)
    b = _login(2, 10 * SEC, ["10.0.0.1"], "don", port=7)
    assert correlate(rule, {"a": [a], "b": [b]}) == []


ORDERED = """
rule ordered {
  meta:
    author = "t"
    description = "t"
    severity = "LOW"
  events:
    $a.target.user.userid = $user
    $b.target.user.userid = $user
    $a.principal.port OP $b.principal.port
  match:
    $user over 10m
  condition:
    $a and $b
}
"""


@pytest.mark.parametrize(
    ("op", "a_port", "b_port", "fires"),
    [
        ("<", 1, 2, True),
        ("<", 2, 2, False),
        ("<=", 2, 2, True),
        ("<=", 3, 2, False),
        (">", 3, 2, True),
        (">", 2, 2, False),
        (">=", 2, 2, True),
        (">=", 1, 2, False),
        ("=", 2, 2, True),
        ("=", 1, 2, False),
    ],
)
def test_two_event_comparisons(op: str, a_port: int, b_port: int, fires: bool) -> None:
    rule = load_rule(ORDERED.replace("OP", op))
    a = _login(1, 0 * SEC, ["10.0.0.1"], "don", port=a_port)
    b = _login(2, 10 * SEC, ["10.0.0.1"], "don", port=b_port)
    assert bool(correlate(rule, {"a": [a], "b": [b]})) is fires
    # Swapped sides: the same comparison read from the other variable.
    a2 = _login(3, 0 * SEC, ["10.0.0.1"], "don", port=a_port)
    b2 = _login(4, 10 * SEC, ["10.0.0.1"], "don", port=b_port)
    swapped = load_rule(
        ORDERED.replace(
            "$a.principal.port OP $b.principal.port",
            f"$b.principal.port {_mirror(op)} $a.principal.port",
        )
    )
    assert bool(correlate(swapped, {"a": [a2], "b": [b2]})) is fires


def _mirror(op: str) -> str:
    return {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "=": "="}[op]


def test_less_than_on_text_never_holds() -> None:
    # The loader refuses `<` on text fields; the engine still answers no rather than comparing.
    assert _supported(["a"], _Pool.of(["b"]), "<", True) is False
    assert _supported([1], _Pool.of(["b"]), ">", False) is False
    assert _supported([], _Pool.of([1]), "=", True) is False


def test_pruning_repeats_until_nothing_changes() -> None:
    # Pass 1, a < c keeps a=1, a=5 (both below c=7) and c=3, c=7; then c < b drops c=7 (not
    # below b=4). Pass 2: a=5 has no c above it left, so it goes too: #a is 1, not 2.
    rule = load_rule(
        """
rule chain {
  meta:
    author = "t"
    description = "t"
    severity = "LOW"
  events:
    $a.target.user.userid = $user
    $b.target.user.userid = $user
    $c.target.user.userid = $user
    $a.principal.port < $c.principal.port
    $c.principal.port < $b.principal.port
  match:
    $user over 10m
  condition:
    #a >= 2 and $b and $c
}
"""
    )
    a = [_login(1, 0 * SEC, ["10.0.0.1"], "u", port=1), _login(2, SEC, ["10.0.0.1"], "u", port=5)]
    c = [_login(3, SEC, ["10.0.0.1"], "u", port=3), _login(4, SEC, ["10.0.0.1"], "u", port=7)]
    b = [_login(5, 2 * SEC, ["10.0.0.1"], "u", port=4)]
    assert correlate(rule, {"a": a, "b": b, "c": c}) == []
    b_high = [_login(6, 2 * SEC, ["10.0.0.1"], "u", port=8)]
    (detection,) = correlate(rule, {"a": a, "b": b_high, "c": c})
    assert detection.event_count == 5


# --- hop windows and values -------------------------------------------------------------------


def test_window_starts_are_whole_minutes() -> None:
    t = BASE + 30 * SEC
    assert HOP == MIN
    assert _starts([t], 15 * MIN) == [BASE - 14 * MIN, BASE + MIN]
    assert _starts([BASE], 15 * MIN) == [BASE - 14 * MIN, BASE + MIN]


def test_read_values_skips_zero_values_and_floats() -> None:
    doc = {"principal": {"ip": ["10.0.0.1", "", None, "10.0.0.2"], "port": 1.5}}
    assert read_values(doc, find_field("principal.ip")) == ["10.0.0.1", "10.0.0.2"]
    assert read_values(doc, find_field("principal.port")) == []
    assert read_values({}, find_field("principal.ip")) == []


def test_read_values_seconds() -> None:
    doc = {"metadata": {"event_timestamp": "2026-12-10T05:16:00.900Z"}}
    field = find_field("metadata.event_timestamp.seconds")
    assert read_values(doc, field) == [seconds(datetime(2026, 12, 10, 5, 16, tzinfo=UTC))]
    assert read_values({"metadata": {"event_timestamp": "not a time"}}, field) == []


def test_read_values_additional_and_labels() -> None:
    doc = {
        "additional": {"k": "v", "n": 7},
        "principal": {
            "asset": {"attribute": {"labels": [{"key": "role", "value": "web"}, {"key": "x"}]}}
        },
    }
    assert read_values(doc, additional_field("k")) == ["v"]
    assert read_values(doc, additional_field("n")) == [7]
    assert read_values({"additional": "x"}, additional_field("k")) == []
    from hunter_killer.search.fields import label_field

    role = label_field("principal.asset.attribute.labels", "role")
    assert read_values(doc, role) == ["web"]


# --- the rest: conditions with `or`, literal arrays, unfiltered variables, broken rows ---------


def test_or_in_the_condition() -> None:
    rule = load_rule(GROUPED.replace("#e >= 2", "#e = 1 or #e >= 3"))
    one = [_login(1, 0 * SEC, ["10.0.0.1"], "don")]
    two = [*one, _login(2, SEC, ["10.0.0.1"], "don")]
    three = [*two, _login(3, 2 * SEC, ["10.0.0.1"], "don")]
    assert len(correlate(rule, {"e": one})) == 1
    assert correlate(rule, {"e": two}) == []
    # Three events: the first windows hold one, then two, then three (starts 22:56, 22:56..):
    # every window that holds all three holds the same set, so one detection with three.
    assert any(d.event_count == 3 for d in correlate(rule, {"e": three}))


def test_a_literal_array_outcome() -> None:
    rule = load_rule(GROUPED.replace("$n = count($e.metadata.id)", '$n = array_distinct("ssh")'))
    events = [_login(1, 0 * SEC, ["10.0.0.1"], "don"), _login(2, SEC, ["10.0.0.1"], "don")]
    (detection,) = correlate(rule, {"e": events})
    assert detection.outcomes["n"] == ["ssh"]


def test_a_variable_with_no_filter_reads_every_event_in_range(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    # ORDERED's variables only bind $user: their candidates are every event in the range.
    rule = load_rule(ORDERED.replace("OP", "<"))
    _store(con, _brute(fails=1))
    found = retrohunt(con, rule, settings, start=BASE, end=BASE + MIN * 60, now=NOW)
    assert found.error is None and len(found.detections) == 1


@pytest.mark.parametrize(("stored", "message"), [("[1]", "not a JSON object")])
def test_a_stored_event_that_is_not_an_object_is_an_error(
    con: duckdb.DuckDBPyConnection, settings: Settings, stored: str, message: str
) -> None:
    _store(con, _brute())
    con.execute("UPDATE events SET event = ?", [stored])
    outcome = run_rule(con, load_rule(BRUTE), settings, now=NOW)
    assert outcome.error is not None and message in outcome.error


def test_an_event_on_the_window_end_is_outside(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    # Fails at 22:59:30 and 23:00:00..04, success at 23:15:00. A window holding the success
    # starts after 23:00:00, so it holds no failure: quiet. (Start 23:00 is tried, because of
    # the failure at 22:59:30; [23:00, 23:15) ends just before the success.)
    fails = [_line(-30 * SEC, "fail"), *[_line(n * SEC, "fail") for n in range(5)]]
    _store(con, [*fails, _line(15 * MIN, "ok")])
    assert run_rule(con, load_rule(BRUTE), settings, now=NOW).detections == ()


def test_a_pruned_event_does_not_make_a_second_detection(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    # A failure at 23:03:30, after the success, adds the start 22:49. That window holds it, but
    # `<` prunes it: the kept events are the same as at 22:47, so still one detection.
    _store(con, [*_brute(), _line(210 * SEC, "fail")])
    (detection,) = run_rule(con, load_rule(BRUTE), settings, now=NOW).detections
    assert detection.window_start == datetime(2026, 12, 9, 22, 47, tzinfo=UTC)


def test_a_run_counts_only_events_ingested_by_now(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    _store(con, _brute())
    _store(con, [_line(100 * SEC, "fail")], ingested=NOW + MIN)
    assert run_rule(con, load_rule(BRUTE), settings, now=NOW).new_events == 7


def test_a_single_event_placeholder_drops_events_without_a_value() -> None:
    rule = load_rule(
        _single_rule("who", "$e.target.user.userid = $user", "$u = $e.target.user.userid")
    )
    events = [_ev(1, 0 * SEC, target={"user": {"userid": "don"}}), _ev(2, SEC, target={})]
    (detection,) = correlate(rule, {"e": events})
    assert detection.event_ids == ("e1",)
    assert correlate(rule, {"e": events}, new_ids={"e2"}) == []


@pytest.mark.parametrize(
    ("mine", "theirs", "op", "mine_left", "expected"),
    [
        # mine on the left: `mine OP theirs`
        ([2], {2}, "<", True, False),
        ([1], {2}, "<", True, True),
        ([2], {2}, "<=", True, True),
        ([3], {2}, "<=", True, False),
        ([2], {2}, ">", True, False),
        ([3], {2}, ">", True, True),
        ([2], {2}, ">=", True, True),
        ([1], {2}, ">=", True, False),
        # mine on the right: `theirs OP mine`
        ([2], {2}, "<", False, False),
        ([3], {2}, "<", False, True),
        ([2], {2}, "<=", False, True),
        ([1], {2}, "<=", False, False),
        ([2], {2}, ">", False, False),
        ([1], {2}, ">", False, True),
        ([2], {2}, ">=", False, True),
        ([3], {2}, ">=", False, False),
        ([5], {5}, "!=", True, False),
        ([5], {5, 6}, "!=", True, True),
    ],
)
def test_supported_on_the_boundaries(
    mine: list[int], theirs: set[int], op: str, mine_left: bool, expected: bool
) -> None:
    assert _supported(list(mine), _Pool.of(theirs), op, mine_left) is expected


# --- the speed layers: they skip work, never a detection --------------------------------------


def test_a_growing_window_is_a_new_detection_and_a_shrinking_one_is_not() -> None:
    # 5-minute windows. e1 23:00:00, e2 23:00:10, e3 23:02:00, e4 23:02:10. Starts: 22:56 holds
    # e1, e2 (detection); 22:58 holds all four (new events: detection); 23:01 holds e3, e4 (all
    # in the last detection: none); 23:03 holds nothing.
    rule = load_rule(GROUPED)
    events = [
        _login(1, 0 * SEC, ["10.0.0.1"], "don"),
        _login(2, 10 * SEC, ["10.0.0.1"], "don"),
        _login(3, 2 * MIN, ["10.0.0.1"], "don"),
        _login(4, 2 * MIN + 10 * SEC, ["10.0.0.1"], "don"),
    ]
    detections = correlate(rule, {"e": events})
    assert [d.event_ids for d in detections] == [("e1", "e2"), ("e1", "e2", "e3", "e4")]
    assert [d.window_start for d in detections] == [BASE - 4 * MIN, BASE - 2 * MIN]


def _counting_prune(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    from hunter_killer.detect import engine

    calls: list[int] = []
    real = engine._prune

    def counted(window: Any, links: Any) -> Any:
        calls.append(sum(len(items) for items in window.values()))
        return real(window, links)

    monkeypatch.setattr(engine, "_prune", counted)
    return calls


def test_a_long_window_prunes_once_while_events_leave(monkeypatch: pytest.MonkeyPatch) -> None:
    # 200 failures over 10 hours, one success after them, a 24-hour window: every start from the
    # success's entry to the first failure's exit holds a smaller set. One pruning, one detection.
    calls = _counting_prune(monkeypatch)
    rule = load_rule(BRUTE.replace("over 15m", "over 24h"))
    fails = [_login(n, n * 3 * MIN, ["10.0.0.1"], "don") for n in range(200)]
    ok = [_login(999, 601 * MIN, ["10.0.0.1"], "don")]
    for ev in fails:
        ev.doc["security_result"] = [{"action": "BLOCK"}]
    (detection,) = correlate(rule, {"fail": fails, "ok": ok})
    assert detection.event_count == 201 and len(calls) == 1


def test_windows_without_new_events_are_not_pruned(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _counting_prune(monkeypatch)
    rule = load_rule(BRUTE)
    # Old failures and success that would fire, and one new failure 90 minutes on: no window
    # holds both, so nothing is pruned (the old windows have no new event; the new one fails
    # the counts, with no success).
    fails = [_login(n, n * SEC, ["10.0.0.1"], "don") for n in range(6)]
    fails.append(_login(99, 90 * MIN, ["10.0.0.1"], "don"))
    ok = [_login(50, 60 * SEC, ["10.0.0.1"], "don")]
    assert correlate(rule, {"fail": fails, "ok": ok}, new_ids={"e99"}) == []
    assert calls == []
    assert len(correlate(rule, {"fail": fails, "ok": ok})) == 1


def test_a_smaller_kept_set_is_not_a_new_detection() -> None:
    # Fail f1 22:59:30, f2..f6 23:00:05..25, success 23:01:30, a late fail 23:14:40. Start 22:47
    # keeps f1..f6 and the success. Start 23:00 drops f1 and takes the late fail in, which `<`
    # prunes: its kept events are a strict part of the first detection's, so no second one.
    rule = load_rule(BRUTE)
    fails = [_login(1, -30 * SEC, ["10.0.0.1"], "don")]
    fails += [_login(n, (n * 5 - 5) * SEC, ["10.0.0.1"], "don") for n in range(2, 7)]
    fails.append(_login(7, 14 * MIN + 40 * SEC, ["10.0.0.1"], "don"))
    ok = [_login(50, 90 * SEC, ["10.0.0.1"], "don")]
    (detection,) = correlate(rule, {"fail": fails, "ok": ok})
    assert detection.event_count == 7


def test_a_condition_that_fewer_events_can_meet_is_still_pruned() -> None:
    # `#a = 1`: two candidates for $a, one pruned by `!=`, leaves one. The unpruned count (2)
    # fails `= 1`, so the counts shortcut must not skip this window.
    rule = load_rule(SHARED.replace("$a and $b", "#a = 1 and $b"))
    a = [
        _login(1, 0 * SEC, ["10.0.0.1"], "don", port=7),
        _login(2, SEC, ["10.0.0.1"], "don", port=8),
    ]
    b = [_login(3, 2 * SEC, ["10.0.0.1"], "don", port=8)]
    (detection,) = correlate(rule, {"a": a, "b": b})
    assert detection.event_ids == ("e1", "e3")
