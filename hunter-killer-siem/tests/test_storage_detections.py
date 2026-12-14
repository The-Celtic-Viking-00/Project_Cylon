"""Tests for detections, alerts and rule markers (`storage/detections.py`), Phase 5, Block 5.2.

Rules: docs/architecture.md, "Detection (Phase 5)". The dedupe key, the alert folding and the one
transaction are what make a rerun add nothing and a crash lose nothing.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb
import pytest

from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.detections import (
    MAX_EVENT_IDS,
    Detection,
    RuleMark,
    alert_detections,
    close_alert,
    get_alert,
    list_alerts,
    record,
    rule_runs,
    save_mark,
    stored_event_ids,
)
from hunter_killer.storage.schema import create_schema

T0 = datetime(2026, 12, 12, 8, 0, tzinfo=UTC)
NOW = datetime(2026, 12, 12, 9, 0, tzinfo=UTC)
MIN = timedelta(minutes=1)


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(tmp_path / "hk.duckdb")
    create_schema(c)
    yield c
    c.close()


def _det(
    start_minute: int = 0,
    *,
    length: int = 15,
    user: str = "root",
    rule: str = "r",
    ids: tuple[str, ...] = ("e1",),
) -> Detection:
    start = T0 + start_minute * MIN
    return Detection(
        rule_name=rule,
        rule_version="v1",
        severity="HIGH",
        match_values=(("user", user), ("ip", "203.0.113.5")),
        window_start=start,
        window_end=start + length * MIN,
        outcomes={"risk_score": 80, "hosts": ["web1"]},
        event_ids=ids,
    )


def _count(con: duckdb.DuckDBPyConnection, table: str) -> int:
    row = con.execute(f"SELECT count(*) FROM {table}").fetchone()  # noqa: S608 - test names
    assert row is not None
    return int(row[0])


def test_a_detection_is_stored_with_its_alert(con: duckdb.DuckDBPyConnection) -> None:
    result = record(con, [_det()], now=NOW)
    assert (result.detections, result.new_alerts, result.folded) == (1, 1, 0)
    (alert,) = list_alerts(con)
    assert alert.status == "open" and alert.rule_name == "r" and alert.severity == "HIGH"
    assert alert.match_values == [["user", "root"], ["ip", "203.0.113.5"]]
    assert (alert.first_start, alert.last_end) == (T0, T0 + 15 * MIN)
    assert alert.first_seen == alert.last_seen == NOW and alert.detection_count == 1
    (stored,) = alert_detections(con, alert.alert_id)
    assert stored.outcomes == {"risk_score": 80, "hosts": ["web1"]}
    assert stored.event_ids == ["e1"] and stored.event_count == 1
    assert stored.detection_id == _det().detection_id


def test_the_same_detection_twice_is_stored_once(con: duckdb.DuckDBPyConnection) -> None:
    record(con, [_det()], now=NOW)
    again = record(con, [_det(), _det()], now=NOW + MIN)
    assert (again.detections, again.new_alerts, again.folded) == (0, 0, 0)
    assert _count(con, "detections") == 1 and _count(con, "alerts") == 1


def test_the_key_is_rule_match_values_and_window_start() -> None:
    base = _det()
    assert _det(ids=("other",)).detection_id == base.detection_id  # same match, same window
    assert _det(start_minute=1).detection_id != base.detection_id
    assert _det(user="admin").detection_id != base.detection_id
    assert _det(rule="r2").detection_id != base.detection_id


def test_single_event_detections_are_told_apart_by_their_event() -> None:
    a = Detection("r", "v", "LOW", (), T0, T0, event_ids=("e1",))
    b = Detection("r", "v", "LOW", (), T0, T0, event_ids=("e2",))
    assert a.detection_id != b.detection_id


def test_overlapping_detections_fold_into_one_alert(con: duckdb.DuckDBPyConnection) -> None:
    # Hop windows: the same attack is in the windows starting at minute 0, 1 and 2.
    result = record(con, [_det(2), _det(0), _det(1)], now=NOW)
    assert (result.detections, result.new_alerts, result.folded) == (3, 1, 2)
    (alert,) = list_alerts(con)
    assert (alert.first_start, alert.last_end) == (T0, T0 + 17 * MIN)
    assert alert.detection_count == 3
    assert [d.window_start for d in alert_detections(con, alert.alert_id)] == [
        T0,
        T0 + MIN,
        T0 + 2 * MIN,
    ]


def test_a_later_overlapping_detection_grows_the_alert(con: duckdb.DuckDBPyConnection) -> None:
    record(con, [_det(0)], now=NOW)
    result = record(con, [_det(10)], now=NOW + MIN)
    assert result.folded == 1
    (alert,) = list_alerts(con)
    assert alert.last_end == T0 + 25 * MIN and alert.last_seen == NOW + MIN


def test_windows_that_only_touch_do_not_fold(con: duckdb.DuckDBPyConnection) -> None:
    # A window ends just before the next begins ([start, end) windows): two attacks.
    record(con, [_det(0), _det(15)], now=NOW)
    assert _count(con, "alerts") == 2


def test_other_match_values_or_rules_make_other_alerts(con: duckdb.DuckDBPyConnection) -> None:
    record(con, [_det(0), _det(0, user="admin"), _det(0, rule="r2")], now=NOW)
    assert _count(con, "alerts") == 3


def test_a_closed_alert_is_never_reopened(con: duckdb.DuckDBPyConnection) -> None:
    record(con, [_det(0)], now=NOW)
    (alert,) = list_alerts(con)
    assert close_alert(con, alert.alert_id, now=NOW) == "closed"
    record(con, [_det(5)], now=NOW + MIN)
    alerts = list_alerts(con)
    assert [a.status for a in alerts] == ["open", "closed"]
    assert get_alert(con, alert.alert_id).closed_at == NOW  # type: ignore[union-attr]


def test_closing_twice_and_closing_an_unknown_alert(con: duckdb.DuckDBPyConnection) -> None:
    record(con, [_det()], now=NOW)
    (alert,) = list_alerts(con)
    close_alert(con, alert.alert_id, now=NOW)
    assert close_alert(con, alert.alert_id, now=NOW + MIN) == "already closed"
    assert get_alert(con, alert.alert_id).closed_at == NOW  # type: ignore[union-attr]
    assert close_alert(con, 999, now=NOW) == "unknown"
    assert get_alert(con, 999) is None


def test_list_alerts_by_status_newest_first(con: duckdb.DuckDBPyConnection) -> None:
    record(con, [_det(0)], now=NOW)
    record(con, [_det(0, user="b")], now=NOW + MIN)
    record(con, [_det(0, user="c")], now=NOW + 2 * MIN)
    first = list_alerts(con)[-1]
    close_alert(con, first.alert_id, now=NOW)
    assert [a.match_values[0][1] for a in list_alerts(con)] == ["c", "b", "root"]
    assert [a.match_values[0][1] for a in list_alerts(con, status="open")] == ["c", "b"]
    assert [a.match_values[0][1] for a in list_alerts(con, status="closed")] == ["root"]
    assert len(list_alerts(con, limit=1)) == 1
    with pytest.raises(ValueError, match="status"):
        list_alerts(con, status="pending")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="limit"):
        list_alerts(con, limit=0)


def test_event_ids_are_capped_with_the_true_count_kept() -> None:
    ids = tuple(f"e{i}" for i in range(MAX_EVENT_IDS + 5))
    detection = _det(ids=ids)
    assert len(detection.event_ids) == MAX_EVENT_IDS and detection.event_count == MAX_EVENT_IDS + 5


def test_times_need_a_zone_and_end_after_start() -> None:
    with pytest.raises(ValueError, match="time zone"):
        Detection("r", "v", "LOW", (), datetime(2026, 1, 1), T0)  # noqa: DTZ001 - on purpose
    with pytest.raises(ValueError, match="before window_start"):
        Detection("r", "v", "LOW", (), T0, T0 - MIN)
    other_zone = T0.astimezone(__import__("zoneinfo").ZoneInfo("America/Chicago"))
    assert Detection("r", "v", "LOW", (), other_zone, other_zone).window_start.tzinfo is UTC


# --- rule markers ---------------------------------------------------------------------------------


def test_the_marker_moves_with_the_detections(con: duckdb.DuckDBPyConnection) -> None:
    record(con, [_det()], now=NOW, mark=RuleMark("r", "v1", T0, NOW))
    (run,) = rule_runs(con).values()
    assert (run.rule_name, run.last_ingested, run.last_run_at, run.last_error) == (
        "r",
        T0,
        NOW,
        None,
    )


def test_a_failed_run_keeps_the_marker_and_saves_the_error(
    con: duckdb.DuckDBPyConnection,
) -> None:
    save_mark(con, RuleMark("r", "v1", T0, NOW))
    save_mark(con, RuleMark("r", "v2", None, NOW + MIN, error="too many candidates " * 200))
    run = rule_runs(con)["r"]
    assert run.last_ingested == T0 and run.rule_version == "v2"
    assert run.last_error is not None and len(run.last_error) == 1_024
    save_mark(con, RuleMark("r", "v2", T0 + MIN, NOW + 2 * MIN))
    assert rule_runs(con)["r"].last_error is None


def test_the_marker_keeps_its_event_id_through_a_failed_run(
    con: duckdb.DuckDBPyConnection,
) -> None:
    # P5-fix: the marker is (ingest time, event ID). A failed run (no ingest time) keeps both
    # parts; a new ingest time brings its own event ID, or none.
    save_mark(con, RuleMark("r", "v1", T0, NOW, last_event_id="e5"))
    assert rule_runs(con)["r"].last_event_id == "e5"
    save_mark(con, RuleMark("r", "v1", None, NOW + MIN, error="boom", last_event_id="zz"))
    run = rule_runs(con)["r"]
    assert (run.last_ingested, run.last_event_id, run.last_error) == (T0, "e5", "boom")
    save_mark(con, RuleMark("r", "v1", T0 + MIN, NOW + 2 * MIN))
    run = rule_runs(con)["r"]
    assert (run.last_ingested, run.last_event_id) == (T0 + MIN, None)


def test_a_failure_stores_nothing_and_leaves_the_marker(con: duckdb.DuckDBPyConnection) -> None:
    save_mark(con, RuleMark("r", "v1", T0, NOW))
    bad = Detection(
        "r", "v1", "HIGH", (), T0, T0, outcomes={"x": 1}, event_ids=("e1",), event_count=2**40
    )  # too big for the INTEGER column: the insert fails
    with pytest.raises(StorageError):
        record(con, [_det(), bad], now=NOW, mark=RuleMark("r", "v1", T0 + MIN, NOW))
    assert _count(con, "detections") == 0 and _count(con, "alerts") == 0
    assert rule_runs(con)["r"].last_ingested == T0


def test_stored_event_ids_names_the_events_still_there(con: duckdb.DuckDBPyConnection) -> None:
    assert stored_event_ids(con, []) == set()
    assert stored_event_ids(con, ["gone", "x'); DROP TABLE events; --"]) == set()
    assert _count(con, "events") == 0


def test_hostile_text_is_stored_as_text(con: duckdb.DuckDBPyConnection) -> None:
    hostile = "x'); DROP TABLE alerts; --" + chr(0x202E) + "<script>"
    record(con, [_det(user=hostile)], now=NOW)
    (alert,) = list_alerts(con)
    assert alert.match_values[0] == ["user", hostile]


# --- retention (Phase 8, extended in Block 5.2) ---------------------------------------------------


def test_retention_deletes_old_detections_and_alerts(tmp_path: Path) -> None:
    from hunter_killer.config import Settings
    from hunter_killer.storage.retention import describe, prune

    settings = Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",
        rules_dir=tmp_path / "rules",
    )
    c = connect(settings.db_path)
    create_schema(c)
    old = NOW - timedelta(days=91)
    record(c, [_det(0)], now=old)  # alert 1: last seen 91 days ago
    record(c, [_det(0, user="b")], now=old)  # alert 2: its first detection is old ...
    record(c, [_det(5, user="b")], now=NOW)  # ... but a new one folded in keeps it
    result = prune(c, settings, now=NOW)
    assert (result.detections, result.alerts) == (2, 1)
    assert [a.match_values[0][1] for a in list_alerts(c)] == ["b"]
    assert "2 detections and 1 alerts from before then" in describe(result)
    c.close()


def test_an_earlier_detection_found_later_never_shrinks_the_alert(
    con: duckdb.DuckDBPyConnection,
) -> None:
    # A retrohunt can find an older window after a newer one: the span only ever grows.
    record(con, [_det(10)], now=NOW)
    record(con, [_det(0)], now=NOW + MIN)
    (alert,) = list_alerts(con)
    assert (alert.first_start, alert.last_end) == (T0, T0 + 25 * MIN)
