"""Tests for the JSON-lines splitter: Phase 7, Block 7.5a.

Rules: docs/log-sources.md, "WINEVTLOG" (Splitting); docs/architecture.md, "Hand-off between ingest
and parsers" (JSON lines); docs/build-plan.md, Block 7.5a:

- One record per line; the record index is the line number; blank lines are skipped and counted.
- A line over HK_MAX_RECORD_BYTES is an error before it is read as JSON.
- Each line is strict JSON (the CloudTrail reader) and must be an object, else an error for it.
- The record text is canonical_json(object): key order and spacing never change the event ID.
"""

import json
from datetime import UTC, datetime

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from hunter_killer.ingest import RawLog, RecordError, split_json_lines
from hunter_killer.ingest.raw import EXCERPT_CHARS
from hunter_killer.udm import LogType, canonical_json

T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
CAP = 262_144
WIN = LogType.WINEVTLOG


def _split(data: bytes, cap: int = CAP):  # type: ignore[no-untyped-def]
    return split_json_lines(
        data, log_type=WIN, source_file="abc_events.log", received_at=T, max_record_bytes=cap
    )


def _reasons(data: bytes, cap: int = CAP) -> list[tuple[int, str]]:
    return [(e.record_index, e.reason) for e in _split(data, cap).errors]


# --- good lines --------------------------------------------------------------------------------


def test_each_line_is_one_record_with_canonical_text() -> None:
    data = b'{"EventID": 4624, "Hostname": "WS1"}\n{"b":1,"a":2}\n'
    result = _split(data)
    assert [r.record_index for r in result.records] == [1, 2]
    assert result.records[0] == RawLog(
        text='{"EventID":4624,"Hostname":"WS1"}',
        log_type=WIN,
        source_file="abc_events.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    assert result.records[1].text == '{"a":2,"b":1}'  # keys sorted, no spaces
    assert result.errors == () and result.skipped == 0


def test_key_order_and_spacing_do_not_change_the_text_so_occurrences_count_together() -> None:
    result = _split(b'{"a": 1, "b": 2}\n{"b":2,"a":1}\n')
    assert [r.text for r in result.records] == ['{"a":1,"b":2}'] * 2
    assert [r.occurrence for r in result.records] == [1, 2]


def test_blank_lines_are_skipped_and_counted_and_keep_line_numbers() -> None:
    result = _split(b'\n  \t\n{"a":1}\r\n\n')
    assert [r.record_index for r in result.records] == [3]
    assert result.skipped == 3


def test_a_bom_at_the_start_is_dropped_and_no_data_is_no_records() -> None:
    assert [r.text for r in _split(b'\xef\xbb\xbf{"a":1}').records] == ['{"a":1}']
    empty = _split(b"")
    assert (empty.records, empty.errors, empty.skipped) == ((), (), 0)


def test_the_last_line_needs_no_line_end() -> None:
    assert len(_split(b'{"a":1}\n{"a":2}').records) == 2


def test_bad_utf8_is_replaced_not_refused() -> None:
    [record] = _split(b'{"a":"x\xffy"}').records
    assert json.loads(record.text) == {"a": "x" + chr(0xFFFD) + "y"}


# --- bad lines: one error each, the rest kept --------------------------------------------------


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        (b"not json", "line is not valid JSON: Expecting value: line 1 column 1 (char 0)"),
        (b'{"a":1', "line is not valid JSON: Expecting ',' delimiter: line 1 column 7 (char 6)"),
        (b'{"a":1,"a":2}', "line is not valid JSON: duplicate key 'a'"),
        (b'{"a":NaN}', "line is not valid JSON: NaN is not allowed"),
        (b'{"a":-Infinity}', "line is not valid JSON: -Infinity is not allowed"),
        (b"[1,2]", "record is not a JSON object (got list)"),
        (b'"text"', "record is not a JSON object (got str)"),
        (b"9" * 5000, "record is not a JSON object (got number)"),
        (b'{"a":' + b"9" * 5000 + b"}", "record holds a number too large to read"),
        (b'{"a":1e400}', "record holds a number too large to read"),
        (b'{"a":"\\ud800"}', "record holds text that is not valid Unicode (a lone surrogate)"),
    ],
)
def test_a_bad_line_is_one_error_and_the_good_lines_are_kept(line: bytes, reason: str) -> None:
    result = _split(b'{"ok":1}\n' + line + b'\n{"ok":2}\n')
    assert [(e.record_index, e.reason) for e in result.errors] == [(2, reason)]
    assert [r.record_index for r in result.records] == [1, 3]


def test_nesting_too_deep_for_python_is_one_error() -> None:
    deep = b"[" * 100_000 + b"]" * 100_000
    assert _reasons(deep) == [(1, "line is not valid JSON: nested too deeply")]


def test_a_line_over_the_cap_is_refused_before_it_is_read() -> None:
    line = b'{"a":"' + b"x" * 100 + b'"}'
    assert _reasons(line, cap=50) == [(1, "record is larger than 50 bytes (HK_MAX_RECORD_BYTES)")]
    assert _reasons(line, cap=len(line)) == []


def test_the_cap_also_holds_for_the_canonical_text() -> None:
    """The cap is checked on what would be stored, which can be longer than the line itself:
    `1E2` (3 characters) is read as the number 100.0 and written back as `100.0` (5)."""
    line = b'{"a":1E2}'  # 9 bytes; canonical {"a":100.0} is 11
    assert _reasons(line, cap=10) == [(1, "record is larger than 10 bytes (HK_MAX_RECORD_BYTES)")]
    assert _split(line, cap=11).records[0].text == canonical_json({"a": 100.0})


def test_an_excerpt_is_cut_and_storable() -> None:
    [error] = _split(b"x" + b"\xed\xa0\x80" + b"y" * 5000).errors
    assert isinstance(error, RecordError)
    assert len(error.excerpt) <= EXCERPT_CHARS
    error.excerpt.encode("utf-8")  # storable: no lone surrogate


def test_a_cap_under_one_byte_is_a_programming_error() -> None:
    with pytest.raises(ValueError, match="max_record_bytes must be at least 1"):
        _split(b"{}", cap=0)


# --- property: any bytes are split without an unexpected error ---------------------------------


@settings(max_examples=500, deadline=None)
@given(st.binary(max_size=300), st.integers(1, 64))
def test_any_bytes_give_records_errors_or_skips(data: bytes, cap: int) -> None:
    result = _split(data, cap)
    for record in result.records:
        assert isinstance(json.loads(record.text), dict)
        assert len(record.text.encode("utf-8")) <= cap
    for error in result.errors:
        error.excerpt.encode("utf-8")


def test_one_cr_before_the_lf_is_not_part_of_the_line() -> None:
    """Windows line ends: a line of just CR is blank, and the CR doesn't count toward the cap."""
    result = _split(b'\r\n{"a":1}\r\n', cap=7)
    assert result.skipped == 1
    assert [r.record_index for r in result.records] == [2]
