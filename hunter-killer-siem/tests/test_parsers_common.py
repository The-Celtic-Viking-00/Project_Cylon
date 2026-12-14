"""Tests for `parsers.common`: Phase 3, Block 7a.1.

Every parser builds its events through these helpers (docs/architecture.md, "Hand-off between
ingest and parsers"; Block 0 decision 4, Don 2026-12-08):

- `base_metadata(raw)` gives the three metadata fields every event shares, all from the RawLog:
  `id` (made with `make_event_id`), `log_type`, and `ingested_timestamp` (the file's received
  time, one per file, never "now").
- `to_event(raw, fields)` builds the `UdmEvent`. If pydantic refuses the fields (a value that
  does not fit UDM), that record can't be parsed: `ParseError` with a short reason. Any other
  error is a parser bug and passes through unchanged.
- `PARSERS` maps a log type to its parse function; the runner picks from it.
"""

from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import PARSERS, ParseError, base_metadata, to_event
from hunter_killer.udm import EventType, LogType, UdmEvent, make_event_id

T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
WHEN = datetime(2026, 12, 10, 3, 59, tzinfo=UTC)


def _raw(text: str = "Dec 10 web1 sshd[1]: hello", occurrence: int = 1) -> RawLog:
    return RawLog(
        text=text,
        log_type=LogType.NIX_SYSTEM,
        source_file="5891b5b522d5df08_auth.log.gz",
        record_index=7,
        occurrence=occurrence,
        received_at=T,
    )


def _fields(**extra: Any) -> dict[str, Any]:
    """The smallest set of fields a parser must give: event type and event time."""
    return {"metadata": {"event_type": EventType.GENERIC_EVENT, "event_timestamp": WHEN}, **extra}


# --- base_metadata ------------------------------------------------------------------------------


def test_base_metadata_gives_exactly_the_three_shared_fields() -> None:
    raw = _raw()
    assert base_metadata(raw) == {
        "id": make_event_id("NIX_SYSTEM", raw.text, 1),
        "log_type": LogType.NIX_SYSTEM,
        "ingested_timestamp": T,
    }


def test_base_metadata_id_uses_the_occurrence() -> None:
    first = base_metadata(_raw(occurrence=1))["id"]
    second = base_metadata(_raw(occurrence=2))["id"]
    assert first != second
    assert second == make_event_id("NIX_SYSTEM", _raw().text, 2)


def test_base_metadata_id_uses_the_text() -> None:
    assert base_metadata(_raw("a"))["id"] != base_metadata(_raw("b"))["id"]


# --- to_event -----------------------------------------------------------------------------------


def test_to_event_builds_the_event_with_shared_metadata() -> None:
    raw = _raw()
    event = to_event(raw, _fields(principal={"hostname": "web1"}))
    assert isinstance(event, UdmEvent)
    assert event.metadata.id == make_event_id("NIX_SYSTEM", raw.text, 1)
    assert event.metadata.log_type is LogType.NIX_SYSTEM
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.metadata.event_timestamp == WHEN
    assert event.principal.hostname == "web1"


def test_ingested_time_is_the_files_received_time_not_now() -> None:
    event = to_event(_raw(), _fields())
    assert event.metadata.ingested_timestamp == T  # 2026-12-10 04:00, not the clock


def test_to_event_does_not_change_the_callers_fields() -> None:
    fields = _fields()
    before = repr(fields)
    to_event(_raw(), fields)
    assert repr(fields) == before


@pytest.mark.parametrize("key", ["id", "log_type", "ingested_timestamp"])
def test_parser_setting_a_shared_field_is_a_bug_not_a_parse_error(key: str) -> None:
    fields = _fields()
    fields["metadata"][key] = "anything"
    with pytest.raises(ValueError, match=f"metadata.{key} is filled by base_metadata"):
        to_event(_raw(), fields)


def test_value_that_does_not_fit_udm_is_a_parse_error() -> None:
    with pytest.raises(ParseError) as caught:
        to_event(_raw(), _fields(principal={"ip": ["not-an-ip"]}))
    assert caught.value.reason.startswith("event does not fit UDM: principal.ip.0: ")


def test_missing_event_time_is_a_parse_error() -> None:
    fields = {"metadata": {"event_type": EventType.GENERIC_EVENT}}
    with pytest.raises(ParseError, match=r"^event does not fit UDM: metadata.event_timestamp: "):
        to_event(_raw(), fields)


def test_parse_error_counts_the_other_problems() -> None:
    fields = _fields(principal={"ip": ["bad1", "bad2", "bad3"]})
    with pytest.raises(ParseError) as caught:
        to_event(_raw(), fields)
    # The reason names the FIRST problem (item 0), then counts the rest.
    assert caught.value.reason.startswith("event does not fit UDM: principal.ip.0: ")
    assert caught.value.reason.endswith(" (and 2 more)")


def test_parse_error_reason_does_not_quote_the_bad_value() -> None:
    # Hostile input can be huge or hold secrets; the reason names the field, not the value.
    secret = "AKIA" + "Z" * 5000
    with pytest.raises(ParseError) as caught:
        to_event(_raw(), _fields(principal={"ip": [secret]}))
    assert "AKIA" not in caught.value.reason


def test_unknown_field_name_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="principal.hostnme"):
        to_event(_raw(), _fields(principal={"hostnme": "web1"}))


def test_non_pydantic_error_is_not_turned_into_parse_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # Only pydantic's ValidationError means "this record does not fit". Any other error while
    # building the event is a bug and must surface as itself.
    def broken(data: object) -> UdmEvent:
        raise ZeroDivisionError("a bug")

    monkeypatch.setattr(UdmEvent, "model_validate", broken)
    with pytest.raises(ZeroDivisionError, match="a bug"):
        to_event(_raw(), _fields())


def test_plain_value_error_is_not_turned_into_parse_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # ValidationError is a kind of ValueError; catching ValueError would hide bugs like this one.
    def broken(data: object) -> UdmEvent:
        raise ValueError("a bug")

    monkeypatch.setattr(UdmEvent, "model_validate", broken)
    with pytest.raises(ValueError, match="a bug"):
        to_event(_raw(), _fields())


# --- PARSERS ------------------------------------------------------------------------------------


def test_parsers_registry_is_a_dict_by_log_type() -> None:
    assert isinstance(PARSERS, dict)
    assert all(isinstance(key, LogType) for key in PARSERS)
