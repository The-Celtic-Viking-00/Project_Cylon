"""Tests for `ingest.raw.RawLog`: Phase 3, Block 2.

A `RawLog` is one record as ingest split it from a file: its text, log type, archived file name,
position, occurrence and the time the file was read. Parsers take it and build UDM from it.
"""

from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import ValidationError

from hunter_killer.ingest import RawLog
from hunter_killer.udm import LogType, make_event_id

LINE = "Dec  5 08:49:01 web1 sshd[1234]: Failed password for root from 203.0.113.5 port 52144 ssh2"
T = datetime(2026, 12, 5, 14, 0, 1, tzinfo=UTC)


def _fields(**changes: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "text": LINE,
        "log_type": "NIX_SYSTEM",
        "source_file": "3f9a0c1d2e3b4a59_auth.log.gz",
        "record_index": 1,
        "occurrence": 1,
        "received_at": T,
    }
    fields.update(changes)
    return fields


def _error_places(**changes: Any) -> list[tuple[Any, str]]:
    """Build a RawLog that must fail; return (place, kind) of every error."""
    with pytest.raises(ValidationError) as caught:
        RawLog(**_fields(**changes))
    return [(e["loc"], e["type"]) for e in caught.value.errors()]


# --- Valid records ---------------------------------------------------------------------------


def test_a_valid_record_keeps_every_value() -> None:
    raw = RawLog(**_fields())
    assert raw.text == LINE
    assert raw.log_type is LogType.NIX_SYSTEM
    assert raw.source_file == "3f9a0c1d2e3b4a59_auth.log.gz"
    assert (raw.record_index, raw.occurrence) == (1, 1)
    assert raw.received_at == T


def test_its_text_always_makes_an_event_id() -> None:
    # The text rules match make_event_id's, so every RawLog can be hashed.
    raw = RawLog(**_fields(occurrence=2))
    assert make_event_id(raw.log_type, raw.text, raw.occurrence) == make_event_id(
        "NIX_SYSTEM", LINE, 2
    )


def test_a_time_in_another_zone_becomes_utc() -> None:
    new_york = timezone(timedelta(hours=-5))
    raw = RawLog(**_fields(received_at=datetime(2026, 12, 5, 9, 0, 1, tzinfo=new_york)))
    assert raw.received_at == T  # the same moment
    assert raw.received_at.utcoffset() == timedelta(0)


@pytest.mark.parametrize(
    "text",
    [
        "bad byte � kept",  # what an invalid UTF-8 byte becomes (decision 5)
        "unit\x1fseparator",  # make_event_id's separator: the parser's problem, not ingest's
        "emoji 🔥 and é",
        "   leading spaces",
        "a lone \r in the middle",
    ],
)
def test_odd_text_is_kept_unchanged(text: str) -> None:
    assert RawLog(**_fields(text=text)).text == text


# --- Refused ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value", "kind"),
    [
        ("text", "", "string_too_short"),
        ("text", 123, "string_type"),
        ("log_type", "SYSLOG", "enum"),
        ("source_file", "", "string_too_short"),
        ("record_index", 0, "greater_than_equal"),  # 0 = whole file: only a parse error
        ("record_index", -1, "greater_than_equal"),
        ("record_index", True, "int_type"),  # strict: a bool is not a position
        ("record_index", "3", "int_type"),  # strict: text is not a number
        ("occurrence", 0, "greater_than_equal"),
        ("occurrence", True, "int_type"),
        ("occurrence", "1", "int_type"),
        ("received_at", "2026-12-05T14:00:01Z", "datetime_type"),  # strict: text is not a time
    ],
)
def test_a_bad_value_is_refused_at_its_field(field: str, value: Any, kind: str) -> None:
    found = _error_places(**{field: value})
    assert ((field,), kind) in found, found


@pytest.mark.parametrize("text", ["line\n", "line\r", "line\r\n"])
def test_text_ending_in_a_line_end_is_refused(text: str) -> None:
    with pytest.raises(ValidationError, match="must not end in a line end") as caught:
        RawLog(**_fields(text=text))
    assert [(e["loc"], e["type"]) for e in caught.value.errors()] == [(("text",), "value_error")]


def test_a_time_with_no_zone_is_refused() -> None:
    with pytest.raises(ValidationError, match="must include a time zone") as caught:
        RawLog(**_fields(received_at=datetime(2026, 12, 5, 14, 0, 1)))  # noqa: DTZ001 (on purpose)
    assert [(e["loc"], e["type"]) for e in caught.value.errors()] == [
        (("received_at",), "value_error")
    ]


def test_an_unknown_field_is_refused() -> None:
    assert (("line_number",), "extra_forbidden") in _error_places(line_number=1)


def test_a_record_cannot_be_changed() -> None:
    raw = RawLog(**_fields())
    with pytest.raises(ValidationError) as caught:
        raw.text = "something else"  # type: ignore[misc]
    assert caught.value.errors()[0]["type"] == "frozen_instance"
    assert raw.text == LINE


# --- Import direction (decision 3) -----------------------------------------------------------


def test_ingest_never_imports_from_parsers() -> None:
    # Parsers import RawLog from ingest. If ingest also imported parsers, each would need the
    # other loaded first (a "circular import"), and neither could be tested alone.
    import ast
    from pathlib import Path

    import hunter_killer.ingest as ingest

    folder = Path(ingest.__file__).parent
    files = sorted(folder.glob("*.py"))
    assert files, folder  # the check must have something to look at
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            elif isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            else:
                continue
            for name in names:
                assert not name.startswith("hunter_killer.parsers"), f"{path.name} imports {name}"
