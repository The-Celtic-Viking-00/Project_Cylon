"""Tests for the VPC Flow splitter: Phase 7, Block 7.2a (`ingest/vpcflow.py`).

Rules: docs/log-sources.md, "AWS_VPC_FLOW" (Splitting); docs/architecture.md, "How data moves"
(VPC Flow); docs/build-plan.md, Phase 7, Block 7.2a. Expected values are written by hand.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from hunter_killer.ingest import SplitResult
from hunter_killer.ingest.vpcflow import split_vpc_flow
from hunter_killer.udm import LogType, canonical_json

T = datetime(2026, 12, 11, 9, 0, tzinfo=UTC)
CAP = 4096
HEADER = (
    b"version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes "
    b"start end action log-status"
)
SSH = (
    b"2 123456789012 eni-REDACTED 10.0.1.15 10.0.2.20 49152 22 6 10 840 "
    b"1765443600 1765443660 ACCEPT OK"
)
NAMES = HEADER.decode().split()


def _split(data: bytes, cap: int = CAP) -> SplitResult:
    return split_vpc_flow(data, source_file="abc_flows.log.gz", received_at=T, max_record_bytes=cap)


def _fields(text: str) -> dict[str, str]:
    loaded: dict[str, str] = json.loads(text)
    return loaded


# --- records --------------------------------------------------------------------------------------


def test_each_row_becomes_one_record_named_by_the_header() -> None:
    result = _split(HEADER + b"\n" + SSH + b"\n")
    [record] = result.records
    assert _fields(record.text) == dict(zip(NAMES, SSH.decode().split(), strict=True))
    assert record.log_type is LogType.AWS_VPC_FLOW
    assert (record.source_file, record.record_index, record.occurrence) == (
        "abc_flows.log.gz",
        2,
        1,
    )
    assert record.received_at == T
    assert (result.errors, result.skipped) == ((), 0)


def test_the_text_is_canonical_json() -> None:
    [record] = _split(HEADER + b"\n" + SSH).records
    assert record.text == canonical_json(dict(zip(NAMES, SSH.decode().split(), strict=True)))
    assert " " not in record.text.replace("eni-REDACTED", "")  # no spaces between JSON parts


def test_the_column_order_does_not_change_the_text() -> None:
    """A custom-format flow log may order its fields any way: the record text is the same."""
    names = HEADER.split()
    values = SSH.split()
    order = list(reversed(range(len(names))))
    reordered = b" ".join(names[i] for i in order) + b"\n" + b" ".join(values[i] for i in order)
    assert _split(reordered).records[0].text == _split(HEADER + b"\n" + SSH).records[0].text


def test_record_index_is_the_line_number() -> None:
    other = SSH.replace(b"49152", b"49153")
    result = _split(HEADER + b"\n" + SSH + b"\n\n" + other + b"\n")
    assert [r.record_index for r in result.records] == [2, 4]
    assert result.skipped == 1


def test_identical_rows_count_occurrences() -> None:
    result = _split(HEADER + b"\n" + SSH + b"\n" + SSH + b"\n")
    assert [r.occurrence for r in result.records] == [1, 2]


def test_crlf_line_ends_and_a_bom_are_dropped() -> None:
    result = _split(b"\xef\xbb\xbf" + HEADER + b"\r\n" + SSH + b"\r\n")
    [record] = result.records
    assert _fields(record.text)["log-status"] == "OK"


def test_values_are_split_on_runs_of_spaces_and_tabs() -> None:
    result = _split(HEADER + b"\n" + SSH.replace(b" ", b" \t  "))
    assert _fields(result.records[0].text)["dstport"] == "22"


def test_other_control_characters_stay_inside_a_value() -> None:
    """Only spaces and tabs separate values: a vertical tab is the parser's to judge."""
    row = SSH.replace(b"eni-REDACTED", b"eni-0a\x0b1b")
    assert (
        _fields(_split(HEADER + b"\n" + row).records[0].text)["interface-id"]
        == "eni-0a" + chr(0x0B) + "1b"
    )


def test_tabs_and_spaces_around_a_row_are_not_values() -> None:
    result = _split(HEADER + b"\n\t " + SSH + b" \t\n")
    assert len(result.records) == 1


def test_dashes_are_kept_for_the_parser() -> None:
    row = SSH.replace(b"49152 22", b"- -")
    fields = _fields(_split(HEADER + b"\n" + row).records[0].text)
    assert (fields["srcport"], fields["dstport"]) == ("-", "-")


def test_bad_utf8_is_replaced() -> None:
    row = SSH.replace(b"eni-REDACTED", b"eni-\xff")
    assert _fields(_split(HEADER + b"\n" + row).records[0].text)["interface-id"] == "eni-" + chr(
        0xFFFD
    )


# --- rows that are not flows ----------------------------------------------------------------------


def test_nodata_rows_are_skipped_and_counted() -> None:
    nodata = b"2 123456789012 eni-REDACTED - - - - - - - 1765443600 1765443660 - NODATA"
    result = _split(HEADER + b"\n" + nodata + b"\n" + SSH + b"\n")
    assert [r.record_index for r in result.records] == [3]
    assert result.skipped == 1


def test_skipdata_rows_are_skipped_with_one_warning_per_file(
    caplog: pytest.LogCaptureFixture,
) -> None:
    skip = b"2 123456789012 eni-REDACTED - - - - - - - 1765443600 1765443660 - SKIPDATA"
    with caplog.at_level(logging.WARNING, logger="hunter_killer.ingest.vpcflow"):
        result = _split(
            HEADER
            + b"\n"
            + skip
            + b"\n"
            + skip.replace(b"1765443600", b"1765443601")
            + b"\n"
            + skip.replace(b"SKIPDATA", b"NODATA")  # counted as skipped, not as SKIPDATA
        )
    assert (result.records, result.skipped) == ((), 3)
    [record] = caplog.records
    assert "2 SKIPDATA rows" in record.getMessage()
    assert "abc_flows.log.gz" in record.getMessage()


def test_no_warning_without_skipdata(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="hunter_killer.ingest.vpcflow"):
        _split(HEADER + b"\n" + SSH)
    assert caplog.records == []


def test_a_file_without_log_status_keeps_every_row() -> None:
    result = _split(b"srcaddr dstaddr start\n10.0.0.1 10.0.0.2 1765443600\n")
    assert len(result.records) == 1


def test_log_status_is_matched_exactly() -> None:
    """Only the exact words: `nodata` or `NODATA2` are left for the parser to judge."""
    result = _split(b"srcaddr log-status\n10.0.0.1 nodata\n10.0.0.2 NODATA2\n")
    assert len(result.records) == 2


# --- errors ---------------------------------------------------------------------------------------


def test_a_row_with_the_wrong_number_of_values_is_an_error_for_that_row() -> None:
    short = b" ".join(SSH.split()[:-1])
    long = SSH + b" extra"
    result = _split(HEADER + b"\n" + short + b"\n" + long + b"\n" + SSH + b"\n")
    assert [(e.record_index, e.reason) for e in result.errors] == [
        (2, "the row has 13 values; the header names 14 fields"),
        (3, "the row has 15 values; the header names 14 fields"),
    ]
    assert result.errors[0].excerpt == short.decode()
    assert [r.record_index for r in result.records] == [4]


ROW = b"10.0.1.15 " + b"x" * 40  # longer than its header, so the header fits the cap


def test_a_row_over_the_record_cap_is_an_error() -> None:
    result = _split(b"srcaddr note\n" + ROW + b"\n", cap=len(ROW) - 1)
    [error] = result.errors
    assert error.record_index == 2
    assert "HK_MAX_RECORD_BYTES" in error.reason
    assert result.records == ()


def test_a_row_exactly_at_the_cap_is_read() -> None:
    assert len(_split(b"srcaddr note\n" + ROW, cap=len(ROW)).records) == 1


@pytest.mark.parametrize(
    "first",
    [
        SSH,  # a record, not a header: has dots
        b"srcaddr srcaddr",  # a name twice
        b"Srcaddr dstaddr",  # capital letters
        b"src_addr dstaddr",  # underscore
        b"srcaddr dst\xffaddr",  # a byte that is not a letter
        b"",  # an empty first line
        b"   \t ",  # only spaces
    ],
)
def test_a_first_line_that_is_not_a_header_is_one_file_error(first: bytes) -> None:
    result = _split(first + b"\n" + SSH + b"\n")
    [error] = result.errors
    assert error.record_index == 0
    assert error.reason.startswith("the first line is not a VPC Flow header")
    assert (result.records, result.skipped) == ((), 0)


def test_a_header_over_the_cap_is_one_file_error() -> None:
    result = _split(HEADER + b"\n" + SSH, cap=len(HEADER) - 1)
    [error] = result.errors
    assert error.record_index == 0
    assert "HK_MAX_RECORD_BYTES" in error.reason


def test_a_parquet_file_is_one_file_error() -> None:
    result = _split(b"PAR1\x15\x04\x15\x00binary stuff")
    [error] = result.errors
    assert error.record_index == 0
    assert "Parquet" in error.reason
    assert "text" in error.reason  # says what to do: switch the flow log to the text format


def test_an_empty_file_is_nothing() -> None:
    assert _split(b"") == SplitResult(records=(), errors=(), skipped=0)


def test_a_header_only_file_is_nothing() -> None:
    assert _split(HEADER + b"\n") == SplitResult(records=(), errors=(), skipped=0)


def test_the_cap_must_be_positive() -> None:
    with pytest.raises(ValueError, match="max_record_bytes"):
        _split(HEADER, cap=0)


def test_the_excerpt_of_a_long_bad_row_is_cut() -> None:
    row = b"x" * 5000
    [error] = _split(b"a b\n" + row).errors
    assert len(error.excerpt) == 1024


# --- a property: any bytes split cleanly ----------------------------------------------------------


@settings(max_examples=1500, deadline=None)
@given(
    body=st.lists(
        st.lists(
            st.sampled_from([b"-", b"1", b"10.0.0.1", b"OK", b"NODATA", b"SKIPDATA", b"\xff"])
        ).map(b" ".join),
        max_size=8,
    )
)
def test_any_rows_under_a_header_split_without_raising(body: list[bytes]) -> None:
    data = b"srcaddr dstaddr log-status\n" + b"\n".join(body)
    result = _split(data)
    assert result.records_read == len([line for line in body]) - _trailing_empty(body)
    for record in result.records:
        assert set(_fields(record.text)) == {"srcaddr", "dstaddr", "log-status"}


def _trailing_empty(body: list[bytes]) -> int:
    """The empty piece after a final newline is not a line (as in split_lines)."""
    return 1 if body and body[-1] == b"" else 0
