"""Tests for the repeatable event ID recipe (`docs/architecture.md`, "Repeatable event IDs").

The promise being tested: the same record always gets the same ID, and anything different
gets a different one. Storage relies on this to skip duplicates when a file is read again.
"""

import json

import pytest

from hunter_killer.udm.event_id import canonical_json, make_event_id

# Split over two lines only to stay under 100 characters; Python joins the two pieces.
SSH_LINE = (
    "Dec  5 14:00:01 lab-web01 sshd[1234]: "
    "Failed password for root from 203.0.113.7 port 52144 ssh2"
)


def test_known_answer() -> None:
    """Pin the exact recipe. These values were worked out by hand from the doc's formula
    (SHA-256 of log type, raw text and occurrence joined by "\\x1f"). If the recipe ever changes,
    every stored ID would stop matching, so this test must fail loudly."""
    assert make_event_id("NIX_SYSTEM", SSH_LINE, 1) == (
        "fba2dc2427f195d67dcde454b7df92dbe96e6ad8bc62c49d6c66d478e82a709f"
    )
    assert make_event_id("NIX_SYSTEM", SSH_LINE, 2) == (
        "7588961a72cfe34843b95a5b76f4718d145217c35e36a6206e5b80c11fb2a7d4"
    )


def test_same_input_gives_same_id() -> None:
    assert make_event_id("NIX_SYSTEM", SSH_LINE, 1) == make_event_id("NIX_SYSTEM", SSH_LINE, 1)


def test_id_is_64_lowercase_hex_characters() -> None:
    event_id = make_event_id("NIX_SYSTEM", SSH_LINE, 1)
    assert len(event_id) == 64
    assert set(event_id) <= set("0123456789abcdef")


def test_each_input_changes_the_id() -> None:
    base = make_event_id("NIX_SYSTEM", SSH_LINE, 1)
    assert make_event_id("AUDITD", SSH_LINE, 1) != base  # different log type
    assert make_event_id("NIX_SYSTEM", SSH_LINE + "x", 1) != base  # different text
    assert make_event_id("NIX_SYSTEM", SSH_LINE, 2) != base  # second identical line


def test_canonical_json_ignores_key_order_and_spacing() -> None:
    """AWS may write the same record with keys in any order. The canonical text must not care."""
    a = json.loads('{"eventName": "ConsoleLogin", "awsRegion": "us-east-1"}')
    b = json.loads('{ "awsRegion" : "us-east-1",\n  "eventName" : "ConsoleLogin" }')
    expected = '{"awsRegion":"us-east-1","eventName":"ConsoleLogin"}'
    assert canonical_json(a) == canonical_json(b) == expected


def test_canonical_json_sorts_nested_keys_and_keeps_unicode() -> None:
    record = {"z": {"b": 1, "a": 2}, "user": "josé"}
    assert canonical_json(record) == '{"user":"josé","z":{"a":2,"b":1}}'


def test_same_cloudtrail_record_in_any_key_order_gets_same_id() -> None:
    """The whole recipe end to end, the way Phase 3 ingest will use it."""
    a = {"eventID": "11111111-2222-3333-4444-555555555555", "eventName": "ConsoleLogin"}
    b = {"eventName": "ConsoleLogin", "eventID": "11111111-2222-3333-4444-555555555555"}
    assert make_event_id("AWS_CLOUDTRAIL", canonical_json(a), 1) == make_event_id(
        "AWS_CLOUDTRAIL", canonical_json(b), 1
    )


# ---- Hardening: bad input is refused, hostile input never crashes ----


@pytest.mark.parametrize("bad_log_type", ["LINUX_SYSLOG", "nix_system", ""])
def test_unknown_log_type_is_rejected(bad_log_type: str) -> None:
    """An ID made under a wrong label would never match the same log under the right one."""
    with pytest.raises(ValueError):
        make_event_id(bad_log_type, SSH_LINE, 1)


@pytest.mark.parametrize("bad_occurrence", [0, -1])
def test_occurrence_below_one_is_rejected(bad_occurrence: int) -> None:
    """Counting starts at 1, so 0 or less means ingest has a bug."""
    with pytest.raises(ValueError):
        make_event_id("NIX_SYSTEM", SSH_LINE, bad_occurrence)


def test_occurrence_true_is_rejected() -> None:
    """In Python `True` counts as the number 1. Refuse it so a bug cannot hide as a valid count."""
    with pytest.raises(TypeError):
        make_event_id("NIX_SYSTEM", SSH_LINE, True)


def test_empty_raw_is_rejected() -> None:
    with pytest.raises(ValueError):
        make_event_id("NIX_SYSTEM", "", 1)


@pytest.mark.parametrize("ending", ["\n", "\r\n", "\r"])
def test_raw_ending_in_newline_is_rejected(ending: str) -> None:
    """The same line from a Windows file ("\\r\\n") must not get a second, different ID."""
    with pytest.raises(ValueError):
        make_event_id("NIX_SYSTEM", SSH_LINE + ending, 1)


def test_broken_unicode_does_not_crash() -> None:
    """A hostile record can hold a "lone surrogate", half of a two-part character.
    `json.loads` lets one through, and plain UTF-8 encoding would crash on it."""
    record = json.loads('{"userName": "\\ud800evil"}')
    first = make_event_id("AWS_CLOUDTRAIL", canonical_json(record), 1)
    assert first == make_event_id("AWS_CLOUDTRAIL", canonical_json(record), 1)


def test_separator_inside_raw_cannot_fake_another_id() -> None:
    """A hostile log may contain the separator itself. The log type never does and the
    occurrence is digits only, so the three parts still cannot be confused."""
    tricky = make_event_id("NIX_SYSTEM", "line\x1f1", 1)
    assert tricky != make_event_id("NIX_SYSTEM", "line", 1)
    assert tricky != make_event_id("NIX_SYSTEM", "line\x1f1\x1f1", 1)


def test_canonical_json_rejects_a_record_that_is_not_an_object() -> None:
    """A CloudTrail record is always a JSON object. A list or text in `Records` is a broken file."""
    with pytest.raises(TypeError):
        canonical_json(["not", "a", "record"])  # type: ignore[arg-type]


# ---- Block P1-fix (Don, 2026-12-11): raw must be text ----


@pytest.mark.parametrize("bad_raw", [5, b"line", None, ["line"]])
def test_raw_that_is_not_text_is_a_plain_type_error(bad_raw: object) -> None:
    with pytest.raises(TypeError, match="raw record must be text"):
        make_event_id("NIX_SYSTEM", bad_raw, 1)  # type: ignore[arg-type]
