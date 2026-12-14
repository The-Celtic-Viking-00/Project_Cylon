"""Tests for `metadata` in `docs/udm-subset.md`, "Every event (`metadata`)"."""

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from hunter_killer.udm import LogType, UdmEvent, make_event_id

RAW = '{"eventID":"11111111-2222-3333-4444-555555555555","eventName":"ConsoleLogin"}'
EVENT_ID = make_event_id("AWS_CLOUDTRAIL", RAW, 1)


def _event(**metadata: Any) -> dict[str, Any]:
    """A CloudTrail ConsoleLogin event. Keyword arguments replace or add metadata fields;
    passing a field as `None` removes it, to test what happens when it is missing."""
    base: dict[str, Any] = {
        "id": EVENT_ID,
        "event_type": "USER_LOGIN",
        "event_timestamp": datetime(2026, 12, 5, 14, 0, tzinfo=UTC),
        "log_type": "AWS_CLOUDTRAIL",
    }
    base.update(metadata)
    return {"metadata": {k: v for k, v in base.items() if v is not None}}


def _errors(data: dict[str, Any]) -> list[tuple[tuple[str | int, ...], str]]:
    with pytest.raises(ValidationError) as caught:
        UdmEvent.model_validate(data)
    return [(error["loc"], error["type"]) for error in caught.value.errors()]


def test_id_from_make_event_id_loads_unchanged() -> None:
    event = UdmEvent.model_validate(_event())
    assert event.metadata.id == EVENT_ID


def test_missing_id_is_rejected() -> None:
    """No random fallback: a parser that forgot make_event_id must fail loudly, or the same
    file read twice would be stored twice."""
    assert (("metadata", "id"), "missing") in _errors(_event(id=None))


def test_product_log_id_holds_the_sources_own_id() -> None:
    """CloudTrail's eventID goes here, never in metadata.id."""
    event = UdmEvent.model_validate(_event(product_log_id="11111111-2222-3333-4444-555555555555"))
    assert event.metadata.product_log_id == "11111111-2222-3333-4444-555555555555"


def test_product_log_id_is_empty_by_default() -> None:
    assert UdmEvent.model_validate(_event()).metadata.product_log_id is None


def test_log_type_is_a_fixed_list_member() -> None:
    event = UdmEvent.model_validate(_event(log_type="NIX_SYSTEM"))
    assert event.metadata.log_type is LogType.NIX_SYSTEM


@pytest.mark.parametrize("bad", ["LINUX_SYSLOG", "nix_system", ""])
def test_unknown_log_type_is_rejected(bad: str) -> None:
    """LINUX_SYSLOG is the old label we replaced with NIX_SYSTEM."""
    assert (("metadata", "log_type"), "enum") in _errors(_event(log_type=bad))


# ---- Hardening: metadata.id must look like what make_event_id returns ----


@pytest.mark.parametrize(
    "bad",
    [
        "11111111-2222-3333-4444-555555555555",  # a UUID: CloudTrail's eventID in the wrong field
        "abc",  # too short
        EVENT_ID.upper(),  # make_event_id always returns lowercase
        EVENT_ID + "0",  # 65 characters
        EVENT_ID[:-1] + "g",  # 64 characters, but "g" is not hex
        "",  # empty
        EVENT_ID + "\n",  # a trailing newline must not sneak through
    ],
)
def test_id_in_the_wrong_format_is_rejected(bad: str) -> None:
    assert (("metadata", "id"), "string_pattern_mismatch") in _errors(_event(id=bad))


# ---- Block P1-fix (Don, 2026-12-11): hostile times are rejected cleanly ----
# Before this block a time at the edge of the calendar crashed with OverflowError, which pydantic
# does not catch. One such line in a log held back the whole file (see the Phase 1 review).


@pytest.mark.parametrize("field", ["event_timestamp", "ingested_timestamp"])
@pytest.mark.parametrize(
    "edge",
    [
        "0001-01-01T00:00:00+05:00",  # year 0 once moved to UTC
        "9999-12-31T23:30:00-05:00",  # year 10000 once moved to UTC
        datetime.fromisoformat("0001-01-01T00:00:00+05:00"),  # the same as a Python object
        datetime.fromisoformat("9999-12-31T23:30:00-05:00"),
    ],
)
def test_a_time_beyond_the_calendar_in_utc_is_a_validation_error(field: str, edge: Any) -> None:
    assert (("metadata", field), "value_error") in _errors(_event(**{field: edge}))


@pytest.mark.parametrize(
    ("edge", "in_utc"),
    [
        ("0001-01-01T05:00:00+05:00", datetime(1, 1, 1, tzinfo=UTC)),  # the very first second
        ("9999-12-31T18:59:59-05:00", datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)),  # the last
    ],
)
def test_the_calendar_edges_themselves_still_load(edge: str, in_utc: datetime) -> None:
    event = UdmEvent.model_validate(_event(event_timestamp=edge))
    assert event.metadata.event_timestamp == in_utc


@pytest.mark.parametrize("field", ["event_timestamp", "ingested_timestamp"])
@pytest.mark.parametrize(
    "number",
    [1_700_000_000, 1_700_000_000.5, "1700000000", " 1700000000 ", "-5", "1700000000.5", True],
)
def test_a_unix_number_is_not_a_time(field: str, number: Any) -> None:
    """pydantic would quietly read 1700000000 as 2023-11-14. A parser that passes a number has a
    bug, and the bug must not be stored as a real time."""
    assert (("metadata", field), "value_error") in _errors(_event(**{field: number}))


def test_iso_text_is_still_a_time() -> None:
    """Storage and the tests hand times over as ISO text; that keeps working."""
    event = UdmEvent.model_validate(_event(event_timestamp="2026-12-05T14:00:00Z"))
    assert event.metadata.event_timestamp == datetime(2026, 12, 5, 14, 0, tzinfo=UTC)
