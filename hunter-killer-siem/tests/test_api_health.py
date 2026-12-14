"""Tests for `ingestion_health`: Phase 6, Block 6.2 (`api/health.py`).

Rules: docs/build-plan.md, Phase 6, Block 6.2; docs/architecture.md, "Health":

- One row per log type the SIEM reads (AWS_CLOUDTRAIL, AWS_VPC_FLOW and WINEVTLOG from Phase 7,
  NIX_SYSTEM),
  plus any other log type found in the database, sorted by name. No alerts: each row states
  what it sees in words.
- Status: "no data yet" (no file ever read), "receiving" (a file read in the last 24 hours),
  "quiet" (nothing read for 24 hours). Ages and windows are measured from `now`, given by the
  caller, so tests freeze the clock.
- Counts in the last 24 hours are by ingest time (events) and by received time (parse errors).
- Lag = newest ingest time minus newest event time. Future = events more than 5 minutes ahead.
- Waiting files: regular files in the log type's inbox folder (not hidden, not links).
- The last 20 ingest runs, newest first.

Expected values are worked out by hand from the rows each test stores.
"""

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import duckdb
import pytest

from hunter_killer.api import health
from hunter_killer.api.health import (
    FUTURE_MARGIN,
    RECENT_RUNS,
    WAITING_CAP,
    WINDOW,
    HealthReport,
    LogTypeHealth,
    ingestion_health,
)
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import LogType

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)
H = timedelta(hours=1)
_counter = iter(range(1, 10_000))


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(tmp_path / "hk.duckdb")
    create_schema(c)
    yield c
    c.close()


@pytest.fixture
def inbox(tmp_path: Path) -> Path:
    path = tmp_path / "inbox"
    path.mkdir()
    return path


def _event(
    con: duckdb.DuckDBPyConnection,
    log_type: str,
    *,
    event_at: datetime,
    ingested_at: datetime,
    event_type: str = "USER_LOGIN",
) -> None:
    n = next(_counter)
    con.execute(
        "INSERT INTO events VALUES "
        "(?, ?, ?, ?, ?, NULL, NULL, NULL, [], [], NULL, NULL, [], ?, ?, ?)",
        [f"{n:064x}", event_at, ingested_at, log_type, event_type, "f.log", n, "{}"],
    )


def _error(con: duckdb.DuckDBPyConnection, log_type: str, received_at: datetime) -> None:
    n = next(_counter)
    con.execute(
        "INSERT INTO parse_errors VALUES (?, ?, ?, ?, 'bad line', NULL)",
        [log_type, f"e{n}.log", n, received_at],
    )


def _run(
    con: duckdb.DuckDBPyConnection,
    log_type: str,
    finished_at: datetime,
    *,
    status: str = "ok",
    name: str = "f.log",
) -> None:
    con.execute(
        "INSERT INTO ingest_runs (source_file, original_name, log_type, started_at, finished_at, "
        "records_read, stored, duplicates, failed, skipped, status, reason) "
        "VALUES (?, ?, ?, ?, ?, 3, 2, 0, 1, 0, ?, NULL)",
        [f"abc_{name}.gz", name, log_type, finished_at - timedelta(seconds=1), finished_at, status],
    )


def _row(report: HealthReport, log_type: str) -> LogTypeHealth:
    [row] = [r for r in report.log_types if r.log_type == log_type]
    return row


# --- the rows ------------------------------------------------------------------------------------


def test_an_empty_database_lists_the_readable_log_types_with_no_data(
    con: duckdb.DuckDBPyConnection, inbox: Path
) -> None:
    report = ingestion_health(con, inbox_dir=inbox, now=NOW)
    assert report.generated_at == NOW
    assert [r.log_type for r in report.log_types] == [
        "AUDITD",  # Phase 10, Block 10.10
        "AWS_CLOUDTRAIL",
        "AWS_ROUTE_53",  # Phase 11, Block 11.2
        "AWS_VPC_FLOW",
        "BRO_JSON",  # Phase 12, Block 12.8
        "GUARDDUTY",  # Phase 13, Block 13.10
        "NIX_SYSTEM",
        "SURICATA_EVE",  # Phase 12, Block 12.4
        "VELOCIRAPTOR",  # Phase 12, Block 12.9
        "WAZUH",  # Phase 10, Block 10.11
        "WINDOWS_FIREWALL",  # Phase 12, Block 12.2
        "WINEVTLOG",
    ]
    for row in report.log_types:
        assert row == LogTypeHealth(
            log_type=row.log_type,
            status="no data yet",
            last_ingested=None,
            age_seconds=None,
            events_24h=0,
            parse_errors_24h=0,
            generic_share_24h=None,
            newest_event=None,
            lag_seconds=None,
            future_events=0,
            waiting_files=0,
        )
    assert report.recent_runs == []


def test_a_receiving_log_type_with_every_number_worked_out(
    con: duckdb.DuckDBPyConnection, inbox: Path
) -> None:
    # Three events ingested 2 hours ago (one GENERIC_EVENT), one ingested 30 hours ago.
    _event(con, "NIX_SYSTEM", event_at=NOW - 3 * H, ingested_at=NOW - 2 * H)
    _event(con, "NIX_SYSTEM", event_at=NOW - 4 * H, ingested_at=NOW - 2 * H)
    _event(
        con, "NIX_SYSTEM", event_at=NOW - 5 * H, ingested_at=NOW - 2 * H, event_type="GENERIC_EVENT"
    )
    _event(con, "NIX_SYSTEM", event_at=NOW - 31 * H, ingested_at=NOW - 30 * H)
    _error(con, "NIX_SYSTEM", NOW - 1 * H)  # in the window
    _error(con, "NIX_SYSTEM", NOW - 25 * H)  # out of it
    _run(con, "NIX_SYSTEM", NOW - 30 * H)
    _run(con, "NIX_SYSTEM", NOW - 2 * H)
    row = _row(ingestion_health(con, inbox_dir=inbox, now=NOW), "NIX_SYSTEM")
    assert row.status == "receiving"
    assert row.last_ingested == NOW - 2 * H  # the newest file read
    assert row.age_seconds == 7200
    assert row.events_24h == 3
    assert row.parse_errors_24h == 1
    assert row.generic_share_24h == pytest.approx(1 / 3)
    assert row.newest_event == NOW - 3 * H
    assert row.lag_seconds == 3600  # newest ingest (NOW-2h) minus newest event (NOW-3h)
    assert row.future_events == 0


def test_quiet_after_24_hours_and_the_edge(con: duckdb.DuckDBPyConnection, inbox: Path) -> None:
    _run(con, "AWS_CLOUDTRAIL", NOW - WINDOW)  # exactly 24 hours ago: still in the window
    _run(con, "NIX_SYSTEM", NOW - WINDOW - timedelta(seconds=1))
    report = ingestion_health(con, inbox_dir=inbox, now=NOW)
    assert _row(report, "AWS_CLOUDTRAIL").status == "receiving"
    assert _row(report, "NIX_SYSTEM").status == "quiet"
    assert _row(report, "NIX_SYSTEM").age_seconds == 86401


def test_a_file_of_only_errors_still_counts_as_received(
    con: duckdb.DuckDBPyConnection, inbox: Path
) -> None:
    _run(con, "AWS_CLOUDTRAIL", NOW - H, status="rejected")
    row = _row(ingestion_health(con, inbox_dir=inbox, now=NOW), "AWS_CLOUDTRAIL")
    assert (row.status, row.events_24h, row.generic_share_24h) == ("receiving", 0, None)


def test_events_dated_in_the_future_are_counted(
    con: duckdb.DuckDBPyConnection, inbox: Path
) -> None:
    assert FUTURE_MARGIN == timedelta(minutes=5)
    _event(con, "NIX_SYSTEM", event_at=NOW + FUTURE_MARGIN, ingested_at=NOW)  # on the edge: fine
    _event(con, "NIX_SYSTEM", event_at=NOW + FUTURE_MARGIN + timedelta(seconds=1), ingested_at=NOW)
    _event(con, "NIX_SYSTEM", event_at=NOW + 400 * 24 * H, ingested_at=NOW)  # a year off
    row = _row(ingestion_health(con, inbox_dir=inbox, now=NOW), "NIX_SYSTEM")
    assert row.future_events == 2
    assert row.lag_seconds == -400 * 24 * 3600  # negative: the newest event is in the future


def test_an_unknown_log_type_in_the_database_gets_a_row(
    con: duckdb.DuckDBPyConnection, inbox: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Every label has a reader since Phase 11 (AWS_ROUTE_53 was the last), so the health view's
    # list of readers loses one: its events in the database must still get a row.
    monkeypatch.setattr(health, "INGESTIBLE", health.INGESTIBLE - {LogType.AWS_ROUTE_53})
    _event(con, "AWS_ROUTE_53", event_at=NOW - H, ingested_at=NOW - H)
    report = ingestion_health(con, inbox_dir=inbox, now=NOW)
    assert [r.log_type for r in report.log_types] == [
        "AUDITD",
        "AWS_CLOUDTRAIL",
        "AWS_ROUTE_53",
        "AWS_VPC_FLOW",
        "BRO_JSON",
        "GUARDDUTY",
        "NIX_SYSTEM",
        "SURICATA_EVE",
        "VELOCIRAPTOR",
        "WAZUH",
        "WINDOWS_FIREWALL",
        "WINEVTLOG",
    ]
    # No ingest run for it, but its events were ingested an hour ago: it is receiving.
    assert _row(report, "AWS_ROUTE_53").status == "receiving"
    assert _row(report, "AWS_ROUTE_53").last_ingested == NOW - H
    assert _row(report, "AWS_ROUTE_53").events_24h == 1


# --- the inbox ----------------------------------------------------------------------------------


def test_waiting_files_count_regular_files_only(
    con: duckdb.DuckDBPyConnection, inbox: Path, tmp_path: Path
) -> None:
    folder = inbox / "NIX_SYSTEM"
    (folder / "sub").mkdir(parents=True)
    (folder / "a.log").write_text("x")
    (folder / "sub" / "b.log").write_text("x")
    (folder / ".hidden.log").write_text("x")  # hidden: the runner skips it
    (tmp_path / "outside.log").write_text("x")
    (folder / "link.log").symlink_to(tmp_path / "outside.log")  # a link: never read
    os.mkfifo(folder / "pipe")  # not a regular file
    (inbox / "AWS_CLOUDTRAIL").mkdir()
    report = ingestion_health(con, inbox_dir=inbox, now=NOW)
    assert _row(report, "NIX_SYSTEM").waiting_files == 2
    assert _row(report, "AWS_CLOUDTRAIL").waiting_files == 0


def test_a_missing_inbox_counts_nothing(con: duckdb.DuckDBPyConnection, tmp_path: Path) -> None:
    report = ingestion_health(con, inbox_dir=tmp_path / "nowhere", now=NOW)
    assert all(r.waiting_files == 0 for r in report.log_types)


def test_a_linked_log_type_folder_is_not_followed(
    con: duckdb.DuckDBPyConnection, inbox: Path, tmp_path: Path
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "a.log").write_text("x")
    (inbox / "NIX_SYSTEM").symlink_to(elsewhere)
    assert _row(ingestion_health(con, inbox_dir=inbox, now=NOW), "NIX_SYSTEM").waiting_files == 0


def test_the_waiting_count_stops_at_the_cap(
    con: duckdb.DuckDBPyConnection, inbox: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hunter_killer.api.health as health

    monkeypatch.setattr(health, "WAITING_CAP", 3)
    folder = inbox / "NIX_SYSTEM"
    folder.mkdir()
    for i in range(5):
        (folder / f"{i}.log").write_text("x")
    assert _row(ingestion_health(con, inbox_dir=inbox, now=NOW), "NIX_SYSTEM").waiting_files == 3
    assert WAITING_CAP == 10_000


# --- recent runs and the clock -------------------------------------------------------------------


def test_the_last_20_runs_newest_first(con: duckdb.DuckDBPyConnection, inbox: Path) -> None:
    assert RECENT_RUNS == 20
    for i in range(25):
        _run(con, "NIX_SYSTEM", NOW - timedelta(minutes=25 - i), name=f"{i}.log")
    runs = ingestion_health(con, inbox_dir=inbox, now=NOW).recent_runs
    assert [r.original_name for r in runs] == [f"{i}.log" for i in range(24, 4, -1)]
    first = runs[0]
    assert (first.source_file, first.log_type, first.status) == (
        "abc_24.log.gz",
        "NIX_SYSTEM",
        "ok",
    )
    assert (first.records_read, first.stored, first.duplicates, first.failed, first.skipped) == (
        3,
        2,
        0,
        1,
        0,
    )
    assert first.finished_at == NOW - timedelta(minutes=1)


@pytest.mark.parametrize("bad", [datetime(2026, 12, 11, 12, 0), "2026-12-11T12:00:00Z"])
def test_now_must_be_a_time_with_a_zone(
    con: duckdb.DuckDBPyConnection, inbox: Path, bad: object
) -> None:
    with pytest.raises(ValueError, match="now"):
        ingestion_health(con, inbox_dir=inbox, now=bad)  # type: ignore[arg-type]


def test_now_in_another_zone_means_the_same_moment(
    con: duckdb.DuckDBPyConnection, inbox: Path
) -> None:
    _run(con, "NIX_SYSTEM", NOW - 2 * H)
    chicago = NOW.astimezone(timezone(timedelta(hours=-6)))
    assert (
        _row(ingestion_health(con, inbox_dir=inbox, now=chicago), "NIX_SYSTEM").age_seconds == 7200
    )


def test_reading_health_changes_nothing(con: duckdb.DuckDBPyConnection, inbox: Path) -> None:
    _event(con, "NIX_SYSTEM", event_at=NOW - H, ingested_at=NOW - H)
    _run(con, "NIX_SYSTEM", NOW - H)
    before = con.execute("SELECT count(*) FROM events").fetchone()
    ingestion_health(con, inbox_dir=inbox, now=NOW)
    assert con.execute("SELECT count(*) FROM events").fetchone() == before
    assert not (inbox / "NIX_SYSTEM").exists()  # it never creates inbox folders


# --- Block 6.2 review: edges the first tests missed ----------------------------------------------


def test_an_event_ingested_exactly_24_hours_ago_is_in_the_window(
    con: duckdb.DuckDBPyConnection, inbox: Path
) -> None:
    _event(con, "NIX_SYSTEM", event_at=NOW - 2 * WINDOW, ingested_at=NOW - WINDOW)
    _error(con, "NIX_SYSTEM", NOW - WINDOW)
    row = _row(ingestion_health(con, inbox_dir=inbox, now=NOW), "NIX_SYSTEM")
    assert (row.events_24h, row.parse_errors_24h) == (1, 1)


def test_every_time_in_the_report_is_utc(con: duckdb.DuckDBPyConnection, inbox: Path) -> None:
    # A connection in another zone hands times back in that zone; the report turns them to UTC.
    con.execute("SET TimeZone = 'Asia/Tokyo'")
    _event(con, "NIX_SYSTEM", event_at=NOW - 2 * H, ingested_at=NOW - H)
    _run(con, "NIX_SYSTEM", NOW - H)
    tokyo = NOW.astimezone(timezone(timedelta(hours=9)))
    report = ingestion_health(con, inbox_dir=inbox, now=tokyo)
    row = _row(report, "NIX_SYSTEM")
    zero = timedelta(0)
    assert report.generated_at.utcoffset() == zero
    assert row.last_ingested is not None and row.last_ingested.utcoffset() == zero
    assert row.newest_event is not None and row.newest_event.utcoffset() == zero
    assert report.recent_runs[0].finished_at.utcoffset() == zero


def test_lag_rounds_down_so_a_half_second_ahead_is_minus_one(
    con: duckdb.DuckDBPyConnection, inbox: Path
) -> None:
    _event(con, "NIX_SYSTEM", event_at=NOW + timedelta(seconds=0.5), ingested_at=NOW)
    row = _row(ingestion_health(con, inbox_dir=inbox, now=NOW), "NIX_SYSTEM")
    assert row.lag_seconds == -1


def test_hidden_folders_in_the_inbox_are_not_counted(
    con: duckdb.DuckDBPyConnection, inbox: Path
) -> None:
    hidden = inbox / "NIX_SYSTEM" / ".work"  # the runner never looks inside a hidden folder
    hidden.mkdir(parents=True)
    (hidden / "a.log").write_text("x")
    assert _row(ingestion_health(con, inbox_dir=inbox, now=NOW), "NIX_SYSTEM").waiting_files == 0


@pytest.mark.parametrize("name", ["/", "../outside", "", "NIX_SYSTEM/../../outside", "x" * 5000])
def test_a_log_type_name_from_the_database_is_never_a_path(
    con: duckdb.DuckDBPyConnection, inbox: Path, tmp_path: Path, name: str
) -> None:
    # The database is outside text too: a stored name like "../outside" must not walk out of
    # the inbox, and a 5,000-character name must not crash the page (Block 6.2 review).
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.log").write_text("x")
    (inbox / "NIX_SYSTEM").mkdir()
    (inbox / "stray.log").write_text("x")
    _event(con, name, event_at=NOW - H, ingested_at=NOW - H)
    _event(con, str(outside), event_at=NOW - H, ingested_at=NOW - H)
    report = ingestion_health(con, inbox_dir=inbox, now=NOW)
    assert _row(report, name).waiting_files == 0
    assert _row(report, str(outside)).waiting_files == 0
    assert _row(report, name).events_24h == 1


@pytest.mark.parametrize(
    "edge",
    [
        datetime(1, 1, 1, tzinfo=UTC),
        datetime(1, 1, 1, 5, tzinfo=timezone(timedelta(hours=5))),
        datetime(9999, 12, 31, 23, 59, tzinfo=UTC),
        datetime(9999, 12, 31, 23, 30, tzinfo=timezone(timedelta(hours=-5))),
    ],
)
def test_now_at_the_edge_of_the_calendar_is_refused_cleanly(
    con: duckdb.DuckDBPyConnection, inbox: Path, edge: datetime
) -> None:
    with pytest.raises(ValueError, match="now"):
        ingestion_health(con, inbox_dir=inbox, now=edge)
