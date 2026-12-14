"""Tests for `storage.runs`: Phase 2, Block 5a.

`StoredParseError` and `IngestRun` are the checked input for Block 5b's `save_file()`. They refuse
wrong values before anything reaches the `parse_errors` and `ingest_runs` tables.
"""

from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import ValidationError

from hunter_killer.storage.runs import IngestRun, StoredParseError

T = datetime(2026, 12, 5, 14, 0, 1, tzinfo=UTC)
CST = timezone(timedelta(hours=-6))


def _error(**changes: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "log_type": "NIX_SYSTEM",
        "source_file": "3f9a_auth.log.gz",
        "record_index": 7,
        "received_at": T,
        "reason": "no syslog header",
        "raw_excerpt": "garbage line",
    }
    fields.update(changes)
    return fields


def _run(**changes: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "source_file": "3f9a_auth.log.gz",
        "original_name": "auth.log",
        "log_type": "NIX_SYSTEM",
        "started_at": T,
        "finished_at": T + timedelta(seconds=2),
        "records_read": 10,
        "skipped": 1,
        "status": "ok",
        "reason": None,
    }
    fields.update(changes)
    return fields


def _fails(model: type[StoredParseError | IngestRun], fields: dict[str, Any]) -> ValidationError:
    with pytest.raises(ValidationError) as caught:
        model(**fields)
    return caught.value


def _kinds(error: ValidationError) -> list[tuple[tuple[str | int, ...], str]]:
    """Each error's (place, kind), so a test checks WHERE and WHAT, not just "an error"."""
    return [(e["loc"], e["type"]) for e in error.errors()]


# --- StoredParseError: good input ------------------------------------------------------------


def test_a_good_parse_error_loads() -> None:
    error = StoredParseError(**_error())
    assert (error.record_index, error.reason, error.raw_excerpt) == (
        7,
        "no syslog header",
        "garbage line",
    )
    assert error.log_type == "NIX_SYSTEM"


def test_a_long_excerpt_is_cut_to_its_first_1024_characters() -> None:
    raw = "".join(chr(ord("a") + i % 26) for i in range(5000))
    error = StoredParseError(**_error(raw_excerpt=raw))
    assert error.raw_excerpt == raw[:1024]
    assert len(error.raw_excerpt) == 1024


def test_an_excerpt_of_exactly_1024_is_kept_whole() -> None:
    raw = "x" * 1024
    assert StoredParseError(**_error(raw_excerpt=raw)).raw_excerpt == raw


def test_no_excerpt_is_allowed() -> None:
    assert StoredParseError(**_error(raw_excerpt=None)).raw_excerpt is None


def test_record_index_0_means_the_whole_file() -> None:
    assert StoredParseError(**_error(record_index=0)).record_index == 0


def test_received_at_is_turned_into_utc() -> None:
    error = StoredParseError(**_error(received_at=datetime(2026, 12, 5, 8, 0, 1, tzinfo=CST)))
    assert error.received_at == T
    assert error.received_at.utcoffset() == timedelta(0)


# --- StoredParseError: refused input ---------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "place", "kind"),
    [
        ({"log_type": "SYSLOG"}, "log_type", "enum"),
        ({"source_file": ""}, "source_file", "string_too_short"),
        ({"reason": ""}, "reason", "string_too_short"),
        ({"record_index": -1}, "record_index", "greater_than_equal"),
        ({"record_index": True}, "record_index", "int_type"),
        ({"record_index": "7"}, "record_index", "int_type"),
        ({"received_at": "2026-12-05T14:00:01Z"}, "received_at", "datetime_type"),
        ({"raw_excerpt": 42}, "raw_excerpt", "string_type"),
        ({"occurrence": 1}, "occurrence", "extra_forbidden"),
    ],
)
def test_a_bad_parse_error_is_refused(changes: dict[str, Any], place: str, kind: str) -> None:
    assert ((place,), kind) in _kinds(_fails(StoredParseError, _error(**changes)))


def test_a_received_at_without_a_time_zone_is_refused() -> None:
    error = _fails(StoredParseError, _error(received_at=datetime(2026, 12, 5, 14, 0, 1)))
    assert (("received_at",), "value_error") in _kinds(error)
    assert "must include a timezone" in str(error)


def test_a_parse_error_cannot_be_changed() -> None:
    error = StoredParseError(**_error())
    with pytest.raises(ValidationError) as caught:
        error.reason = "other"  # type: ignore[misc]
    assert caught.value.errors()[0]["type"] == "frozen_instance"


# --- IngestRun: good input -------------------------------------------------------------------


def test_a_good_run_loads() -> None:
    run = IngestRun(**_run())
    assert (run.records_read, run.skipped, run.status, run.reason) == (10, 1, "ok", None)


@pytest.mark.parametrize("status", ["rejected", "skipped"])
def test_rejected_and_skipped_runs_load_with_a_reason(status: str) -> None:
    run = IngestRun(
        **_run(status=status, reason="file over HK_MAX_FILE_MB", records_read=0, skipped=0)
    )
    assert run.reason == "file over HK_MAX_FILE_MB"


def test_a_run_that_took_no_time_is_allowed() -> None:
    assert IngestRun(**_run(finished_at=T)).finished_at == T


def test_run_times_are_turned_into_utc() -> None:
    run = IngestRun(**_run(started_at=datetime(2026, 12, 5, 8, 0, 1, tzinfo=CST), finished_at=T))
    assert run.started_at == T
    assert run.started_at.utcoffset() == timedelta(0)


# --- IngestRun: refused input ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "place", "kind"),
    [
        ({"log_type": "SYSLOG"}, "log_type", "enum"),
        ({"source_file": ""}, "source_file", "string_too_short"),
        ({"original_name": ""}, "original_name", "string_too_short"),
        ({"records_read": -1}, "records_read", "greater_than_equal"),
        ({"skipped": -1}, "skipped", "greater_than_equal"),
        ({"records_read": True}, "records_read", "int_type"),
        ({"skipped": "1"}, "skipped", "int_type"),
        ({"started_at": "2026-12-05T14:00:01Z"}, "started_at", "datetime_type"),
        ({"status": "finished"}, "status", "literal_error"),
        ({"status": "rejected", "reason": ""}, "reason", "string_too_short"),
        ({"stored": 9}, "stored", "extra_forbidden"),
    ],
)
def test_a_bad_run_is_refused(changes: dict[str, Any], place: str, kind: str) -> None:
    assert ((place,), kind) in _kinds(_fails(IngestRun, _run(**changes)))


@pytest.mark.parametrize("field", ["started_at", "finished_at"])
def test_a_run_time_without_a_time_zone_is_refused(field: str) -> None:
    error = _fails(IngestRun, _run(**{field: datetime(2026, 12, 5, 14, 0, 1)}))
    assert ((field,), "value_error") in _kinds(error)


def test_finishing_before_starting_is_refused() -> None:
    error = _fails(IngestRun, _run(finished_at=T - timedelta(seconds=1)))
    assert ((), "value_error") in _kinds(error)
    assert "finished_at is before started_at" in str(error)


@pytest.mark.parametrize("status", ["rejected", "skipped"])
def test_rejected_or_skipped_without_a_reason_is_refused(status: str) -> None:
    error = _fails(IngestRun, _run(status=status, reason=None))
    assert ((), "value_error") in _kinds(error)
    assert f"a {status} run needs a reason" in str(error)


def test_an_ok_run_with_a_reason_is_refused() -> None:
    error = _fails(IngestRun, _run(status="ok", reason="looked odd"))
    assert ((), "value_error") in _kinds(error)
    assert "an ok run has no reason" in str(error)


def test_a_run_cannot_be_changed() -> None:
    run = IngestRun(**_run())
    with pytest.raises(ValidationError) as caught:
        run.status = "rejected"  # type: ignore[misc]
    assert caught.value.errors()[0]["type"] == "frozen_instance"
