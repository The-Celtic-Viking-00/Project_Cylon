"""Tests for `ingest.lines.split_lines`: Phase 3, Block 4.

`split_lines` turns a line file's bytes (from `read_file`) into one `RawLog` per line. Rules
(docs/architecture.md, "Line files in detail", Don 2026-12-08):

- split on `\\n` only, before decoding; every trailing `\\r` is dropped;
- a line holding only spaces and tabs (or nothing) is blank: skipped and counted;
- the record cap is measured on the line's bytes; a line over it becomes a `RecordError`;
- UTF-8, with bad bytes turned into `\\ufffd`; a BOM at the very start of the file is dropped;
- occurrences are counted on the decoded text, because that is what the event ID is made of.
"""

import dataclasses
import tracemalloc
from datetime import UTC, datetime

import pytest

from hunter_killer.ingest import RawLog, RecordError, SplitResult, split_lines
from hunter_killer.ingest.raw import EXCERPT_CHARS
from hunter_killer.storage.runs import EXCERPT_CHARS as STORED_EXCERPT_CHARS
from hunter_killer.udm import LogType

T = datetime(2026, 12, 8, 9, 30, tzinfo=UTC)
SOURCE = "3f9a0c1d2e3b4a59_auth.log.gz"
MIB = 1 << 20


def _split(data: bytes, cap: int = 1000) -> SplitResult:
    return split_lines(
        data,
        log_type=LogType.NIX_SYSTEM,
        source_file=SOURCE,
        received_at=T,
        max_record_bytes=cap,
    )


def _texts(result: SplitResult) -> list[str]:
    return [r.text for r in result.records]


def _places(result: SplitResult) -> list[tuple[int, int]]:
    """(record_index, occurrence) of every record."""
    return [(r.record_index, r.occurrence) for r in result.records]


# --- plain lines -----------------------------------------------------------------------------


def test_each_line_becomes_one_record() -> None:
    result = _split(b"Dec  5 web1 sshd[1]: one\nDec  5 web1 sshd[1]: two\n")
    assert result.records == (
        RawLog(
            text="Dec  5 web1 sshd[1]: one",
            log_type=LogType.NIX_SYSTEM,
            source_file=SOURCE,
            record_index=1,
            occurrence=1,
            received_at=T,
        ),
        RawLog(
            text="Dec  5 web1 sshd[1]: two",
            log_type=LogType.NIX_SYSTEM,
            source_file=SOURCE,
            record_index=2,
            occurrence=1,
            received_at=T,
        ),
    )
    assert result.errors == ()
    assert result.skipped == 0
    assert result.records_read == 2


def test_a_last_line_with_no_line_end_is_read() -> None:
    assert _texts(_split(b"one\ntwo")) == ["one", "two"]


def test_the_line_end_after_the_last_line_does_not_make_another_line() -> None:
    result = _split(b"one\ntwo\n")
    assert result.records_read == 2  # not 3: nothing follows the last \n
    assert result.skipped == 0


def test_an_empty_file_has_no_lines() -> None:
    result = _split(b"")
    assert (result.records, result.errors, result.skipped, result.records_read) == ((), (), 0, 0)


def test_a_file_of_one_line_end_is_one_blank_line() -> None:
    result = _split(b"\n")
    assert (result.records, result.skipped, result.records_read) == ((), 1, 1)


# --- line ends -------------------------------------------------------------------------------


def test_crlf_line_ends_are_removed() -> None:
    assert _texts(_split(b"one\r\ntwo\r\n")) == ["one", "two"]


def test_every_trailing_cr_is_removed() -> None:
    # Dropping just one would leave "one\r", which RawLog refuses: a whole file lost to one line.
    assert _texts(_split(b"one\r\r\ntwo\r")) == ["one", "two"]


def test_a_cr_inside_a_line_is_kept() -> None:
    assert _texts(_split(b"one\rtwo\n")) == ["one\rtwo"]


def test_other_line_break_characters_do_not_split_a_line() -> None:
    # str.splitlines() would break this into five "lines"; only \n ends a line here.
    line = "a\x0bb\x0cc\x1cd\u2028e\u0085f"
    result = _split(line.encode() + b"\n")
    assert _texts(result) == [line]
    assert result.records_read == 1


# --- blank lines -----------------------------------------------------------------------------


def test_blank_lines_are_skipped_counted_and_keep_their_line_number() -> None:
    result = _split(b"one\n\n   \n\t \n\r\ntwo\n")
    assert _texts(result) == ["one", "two"]
    assert _places(result) == [(1, 1), (6, 1)]  # "two" is still line 6
    assert result.skipped == 4
    assert result.records_read == 6


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("\x1c", id="file separator"),
        pytest.param("\x0c", id="form feed"),
        pytest.param("\x0b", id="vertical tab"),
        pytest.param("\u00a0", id="no-break space"),
        pytest.param("\u2028", id="line separator"),
        pytest.param("\u3000", id="ideographic space"),
    ],
)
def test_other_invisible_characters_are_not_blank(line: str) -> None:
    # Only spaces and tabs are blank (Don, 2026-12-08). Anything else goes to the parser,
    # which makes a visible parse error instead of the line vanishing.
    result = _split(line.encode() + b"\n")
    assert _texts(result) == [line]
    assert result.skipped == 0


# --- text decoding ---------------------------------------------------------------------------


def test_bad_bytes_become_the_replacement_character() -> None:
    assert _texts(_split(b"bad \xff\xfe byte\n")) == ["bad \ufffd\ufffd byte"]


def test_a_bom_at_the_start_of_the_file_is_dropped() -> None:
    bom = b"\xef\xbb\xbf"
    result = _split(bom + b"one\n" + bom + b"two\n")
    assert _texts(result) == ["one", "\ufefftwo"]  # only the very start; anywhere else is text


def test_a_file_holding_only_a_bom_has_no_lines() -> None:
    assert _split(b"\xef\xbb\xbf").records_read == 0


def test_a_nul_byte_is_kept_as_text() -> None:
    assert _texts(_split(b"a\x00b\n")) == ["a\x00b"]


# --- occurrences -----------------------------------------------------------------------------


def test_identical_lines_get_occurrences_1_2_3() -> None:
    result = _split(b"same\nother\nsame\nsame\nother\n")
    assert _places(result) == [(1, 1), (2, 1), (3, 2), (4, 3), (5, 2)]


def test_occurrences_are_counted_on_the_decoded_text() -> None:
    # Different bytes, same text after decoding. Counted on bytes, both would be occurrence 1,
    # so both would get the same event ID and storage would drop the second as a duplicate.
    result = _split(b"x\xff\nx\xfe\n")
    assert _texts(result) == ["x\ufffd", "x\ufffd"]
    assert _places(result) == [(1, 1), (2, 2)]


def test_crlf_and_lf_copies_of_a_line_are_the_same_line() -> None:
    assert _places(_split(b"same\r\nsame\n")) == [(1, 1), (2, 2)]


# --- the record cap --------------------------------------------------------------------------


def test_a_line_of_exactly_the_cap_is_kept() -> None:
    assert _texts(_split(b"x" * 1000 + b"\n")) == ["x" * 1000]


def test_the_line_end_does_not_count_toward_the_cap() -> None:
    assert _texts(_split(b"x" * 1000 + b"\r\n")) == ["x" * 1000]


def test_a_line_over_the_cap_is_an_error_and_the_rest_is_read() -> None:
    result = _split(b"first\n" + b"y" * 1001 + b"\nlast\n")
    assert result.errors == (
        RecordError(
            record_index=2,
            reason="record is larger than 1000 bytes (HK_MAX_RECORD_BYTES)",
            excerpt="y" * 1001,
        ),
    )
    assert _places(result) == [(1, 1), (3, 1)]
    assert result.records_read == 3


def test_the_cap_counts_bytes_not_characters() -> None:
    line = "é" * 600  # 600 characters, but 1,200 bytes in UTF-8
    result = _split(line.encode() + b"\n")
    assert result.records == ()
    assert [e.record_index for e in result.errors] == [1]


def test_a_blank_line_over_the_cap_is_an_error_not_a_skip() -> None:
    # The cap is checked first: nothing else looks at a line that is too big.
    result = _split(b" " * 1001 + b"\n")
    assert (len(result.errors), result.skipped) == (1, 0)


def test_the_excerpt_is_cut_to_1024_characters() -> None:
    assert EXCERPT_CHARS == STORED_EXCERPT_CHARS == 1024
    line = "Ω" * 3000  # 2 bytes each, so the excerpt can't be found by counting bytes
    result = _split(line.encode() + b"\n", cap=1000)
    assert result.errors[0].excerpt == "Ω" * 1024


def test_a_huge_line_is_not_decoded_just_to_make_its_excerpt() -> None:
    # Decoding all 16 MiB would add another 16 MiB of text; only the first few KiB are needed.
    data = b"z" * (16 * MIB) + b"\n"
    tracemalloc.start()
    try:
        result = _split(data, cap=MIB)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert len(result.errors) == 1
    assert peak < 24 * MIB  # the split's own copy of the line is 16 MiB


@pytest.mark.parametrize("cap", [0, -1])
def test_a_cap_below_one_byte_is_a_caller_bug(cap: int) -> None:
    with pytest.raises(ValueError, match="max_record_bytes must be at least 1"):
        _split(b"one\n", cap=cap)


# --- the sum the run row depends on ----------------------------------------------------------


def test_records_read_counts_every_line_once() -> None:
    data = b"a\n\n" + b"b" * 1001 + b"\na\n \nc"
    result = _split(data)
    # Counted by plain Python, not by the code under test: one line per \n, plus a last line
    # that has no \n after it ("c").
    lines = data.count(b"\n") + (0 if data.endswith(b"\n") else 1)
    assert lines == 6
    assert result.records_read == lines
    assert (len(result.records), len(result.errors), result.skipped) == (3, 1, 2)


# --- the result types ------------------------------------------------------------------------


def test_the_results_cannot_be_changed() -> None:
    result = _split(b"one\n" + b"x" * 1001 + b"\n")
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.skipped = 5  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.errors[0].reason = "changed"  # type: ignore[misc]
    assert isinstance(result.records, tuple)  # a tuple can't be appended to either
