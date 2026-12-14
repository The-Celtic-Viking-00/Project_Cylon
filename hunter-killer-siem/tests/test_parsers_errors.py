"""Tests for `parsers.errors.ParseError`: Phase 3, Block 2.

A parser raises `ParseError(reason)` when a record can't be read. The runner (Block 9) catches
it and stores a `parse_errors` row; any other exception from a parser is a bug.
"""

from typing import Any

import pytest

from hunter_killer.parsers import ParseError
from hunter_killer.parsers.errors import REASON_CHARS
from hunter_killer.storage.runs import EXCERPT_CHARS


def test_the_reason_is_kept_and_is_the_message() -> None:
    error = ParseError("no syslog header")
    assert error.reason == "no syslog header"
    assert str(error) == "no syslog header"


def test_it_can_be_raised_and_caught_as_itself() -> None:
    with pytest.raises(ParseError, match="eventTime is missing"):
        raise ParseError("eventTime is missing")


def test_it_is_not_a_value_error() -> None:
    # A parser bug that raises ValueError must never be mistaken for an unreadable record.
    assert issubclass(ParseError, Exception)
    assert not issubclass(ParseError, ValueError)
    with pytest.raises(ValueError, match="a real bug"):  # noqa: PT012 (both lines matter)
        try:
            raise ValueError("a real bug")
        except ParseError:  # pragma: no cover (must not catch it)
            pytest.fail("ParseError caught a ValueError")


def test_a_long_reason_is_cut_to_1024_characters() -> None:
    reason = "bad eventTime " + "A" * 5000  # a parser that quoted hostile input
    error = ParseError(reason)
    assert REASON_CHARS == EXCERPT_CHARS == 1024  # one limit for both parts of a parse error
    assert error.reason == reason[:1024]
    assert len(error.reason) == 1024
    assert str(error) == error.reason


def test_a_reason_of_exactly_1024_characters_is_kept_whole() -> None:
    reason = "x" * 1024
    assert ParseError(reason).reason == reason


@pytest.mark.parametrize("reason", ["", "   ", "\n"])
def test_an_empty_reason_is_refused(reason: str) -> None:
    with pytest.raises(ValueError, match="a ParseError needs a reason"):
        ParseError(reason)


@pytest.mark.parametrize("reason", [None, 42, b"bytes"])
def test_a_reason_that_is_not_text_is_refused(reason: Any) -> None:
    with pytest.raises(TypeError, match="reason must be text"):
        ParseError(reason)
