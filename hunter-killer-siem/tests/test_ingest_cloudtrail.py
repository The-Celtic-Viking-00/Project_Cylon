"""Tests for `ingest.cloudtrail`: Phase 3, Block 5.

`split_cloudtrail` turns a CloudTrail file's bytes (from `read_file`) into one `RawLog` per entry
of its `Records` list. Rules (docs/architecture.md, "CloudTrail in detail", Don 2026-12-08):

- decoded as UTF-8 with bad bytes replaced; a BOM at the very start is dropped;
- strict JSON: a duplicate key, `NaN`, `Infinity` or `-Infinity` is refused;
- unreadable JSON (including very deep nesting) or a top level that is not an object with a
  `Records` list gives ONE `RecordError` at record index 0; extra top-level keys are ignored;
- each entry's text is `canonical_json(entry)`; the record index is its place in `Records`, from 1;
- an entry that is not an object, holds a lone surrogate, or is over the record cap (measured on
  the canonical text's UTF-8 bytes) is a `RecordError` at its own index;
- occurrences are counted on the canonical text.

`is_cloudtrail_digest` spots digest files by `CloudTrail-Digest` in the path below the inbox's
log-type folder.
"""

import json
from datetime import UTC, datetime
from pathlib import PurePosixPath, PureWindowsPath

import pytest

from hunter_killer.ingest import (
    RawLog,
    RecordError,
    SplitResult,
    is_cloudtrail_digest,
    split_cloudtrail,
)
from hunter_killer.ingest.raw import EXCERPT_CHARS
from hunter_killer.udm import LogType, canonical_json

T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
SOURCE = "3f9a0c1d2e3b4a59_123456789012_CloudTrail_us-east-1_20261210T0400Z_abc.json.gz"

# Two small entries, shaped like real CloudTrail records (keys deliberately out of order).
LOGIN = {"eventName": "ConsoleLogin", "eventID": "e-1", "eventTime": "2026-12-10T03:59:00Z"}
LIST = {"eventTime": "2026-12-10T03:59:30Z", "eventName": "ListBuckets", "eventID": "e-2"}


def _file(*entries: object, **extra: object) -> bytes:
    """A CloudTrail file holding `entries`, as AWS would write it (with spaces)."""
    return json.dumps({"Records": list(entries), **extra}, indent=2).encode()


def _split(data: bytes, cap: int = 262_144) -> SplitResult:
    return split_cloudtrail(data, source_file=SOURCE, received_at=T, max_record_bytes=cap)


def _file_error(result: SplitResult) -> RecordError:
    """Check the result is exactly one whole-file error, and return it."""
    assert result.records == ()
    assert result.skipped == 0
    assert len(result.errors) == 1
    error = result.errors[0]
    assert error.record_index == 0
    return error


# --- the happy path ---------------------------------------------------------------------------


def test_each_entry_becomes_one_record() -> None:
    result = _split(_file(LOGIN, LIST))
    assert result.records == (
        RawLog(
            text=canonical_json(LOGIN),
            log_type=LogType.AWS_CLOUDTRAIL,
            source_file=SOURCE,
            record_index=1,
            occurrence=1,
            received_at=T,
        ),
        RawLog(
            text=canonical_json(LIST),
            log_type=LogType.AWS_CLOUDTRAIL,
            source_file=SOURCE,
            record_index=2,
            occurrence=1,
            received_at=T,
        ),
    )
    assert result.errors == ()
    assert result.skipped == 0
    assert result.records_read == 2


def test_text_is_canonical_whatever_the_spacing_and_key_order() -> None:
    spaced = b'{ "Records" : [ { "b" : 1 ,\n  "a" : "x" } ] }'
    tight = b'{"Records":[{"a":"x","b":1}]}'
    assert _split(spaced).records[0].text == '{"a":"x","b":1}'
    assert _split(spaced).records == _split(tight).records


def test_letters_outside_ascii_are_kept_as_they_are() -> None:
    result = _split(b'{"Records":[{"userName":"Ren\\u00e9e"}]}')
    assert result.records[0].text == '{"userName":"Ren\u00e9e"}'


def test_empty_records_list_is_not_an_error() -> None:
    result = _split(b'{"Records": []}')
    assert result == SplitResult(records=(), errors=(), skipped=0)
    assert result.records_read == 0


def test_extra_top_level_keys_are_ignored() -> None:
    result = _split(_file(LOGIN, note="hello"))
    assert [r.text for r in result.records] == [canonical_json(LOGIN)]
    assert result.errors == ()


def test_bom_at_the_start_is_dropped() -> None:
    result = _split(b"\xef\xbb\xbf" + _file(LOGIN))
    assert [r.text for r in result.records] == [canonical_json(LOGIN)]


def test_bad_utf8_bytes_are_replaced_not_refused() -> None:
    result = _split(b'{"Records":[{"userName":"x\xffy"}]}')
    assert result.records[0].text == '{"userName":"x\ufffdy"}'


# --- occurrences --------------------------------------------------------------------------------


def test_same_entry_twice_gets_occurrences_one_and_two() -> None:
    result = _split(_file(LOGIN, LIST, LOGIN))
    places = [(r.record_index, r.occurrence) for r in result.records]
    assert places == [(1, 1), (2, 1), (3, 2)]


def test_occurrences_count_on_canonical_text_not_on_the_bytes() -> None:
    # Same entry written two ways: one event, so the second is occurrence 2.
    data = b'{"Records":[{"a":1,"b":2},{ "b" : 2, "a" : 1 }]}'
    assert [r.occurrence for r in _split(data).records] == [1, 2]


def test_occurrences_skip_entries_that_were_errors() -> None:
    # Entry 2 is not an object; the counting for entry 3 must not be disturbed by it.
    data = _file(LOGIN, "oops", LOGIN)
    result = _split(data)
    assert [(r.record_index, r.occurrence) for r in result.records] == [(1, 1), (3, 2)]
    assert [e.record_index for e in result.errors] == [2]
    assert result.records_read == 3


# --- whole-file errors (record index 0) --------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"", id="empty file"),
        pytest.param(b"not json at all", id="not json"),
        pytest.param(b'{"Records": [', id="cut off"),
        pytest.param(b'{"Records": []} trailing', id="text after the JSON"),
    ],
)
def test_unreadable_json_is_one_file_error(data: bytes) -> None:
    error = _file_error(_split(data))
    assert error.reason.startswith("file is not valid JSON")


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b'{"Records": [{"a": 1, "a": 2}]}', id="inside an entry"),
        pytest.param(b'{"Records": [], "Records": [{}]}', id="at the top"),
        pytest.param(b'{"Records": [{"x": {"k": 1, "k": 2}}]}', id="nested, different values"),
    ],
)
def test_a_conflicting_duplicate_key_is_one_file_error(data: bytes) -> None:
    # A key repeated with a *different* value is still refused: Python would keep the last silently,
    # which is how an attacker could hide a field. See strict_json._refuse_duplicate_keys.
    error = _file_error(_split(data))
    assert error.reason.startswith("file is not valid JSON: duplicate key ")


def test_duplicate_key_reason_names_the_key() -> None:
    error = _file_error(_split(b'{"Records": [{"eventName": 1, "eventName": 2}]}'))
    assert error.reason == "file is not valid JSON: duplicate key 'eventName'"


def test_a_same_value_duplicate_key_is_kept_once_not_refused() -> None:
    # Block 13.6: Suricata's SMB eve records write a key twice with the SAME value
    # (`"tree_id":1,"tree_id":1`). That hides nothing, so the record is kept (not an error) and the
    # key appears once. Reproduced here in CloudTrail's shape so the splitter path is covered too.
    result = _split(b'{"Records": [{"eventName": "RunInstances", "eventName": "RunInstances"}]}')
    assert not result.errors
    [record] = result.records
    assert '"eventName":"RunInstances"' in record.text
    assert record.text.count("eventName") == 1


@pytest.mark.parametrize("word", ["NaN", "Infinity", "-Infinity"])
def test_nan_and_infinity_are_one_file_error(word: str) -> None:
    error = _file_error(_split(f'{{"Records": [{{"n": {word}}}]}}'.encode()))
    assert error.reason == f"file is not valid JSON: {word} is not allowed"


def test_very_deep_nesting_is_one_file_error_not_a_crash() -> None:
    # Python's JSON reader gives up with RecursionError, which is not a ValueError.
    deep = b'{"Records": [' + b"[" * 100_000 + b"]" * 100_000 + b"]}"
    error = _file_error(_split(deep))
    assert error.reason == "file is not valid JSON: nested too deeply"


def test_huge_number_is_an_error_for_its_record_only() -> None:
    # Python refuses to read a whole number over 4,300 digits. Until P3-fix that made the whole
    # file one error; now only the record holding it is (Don, 2026-12-11).
    result = _split(b'{"Records": [{"n": ' + b"9" * 5000 + b"}]}")
    assert result.records == ()
    assert [(e.record_index, e.reason) for e in result.errors] == [
        (1, "record holds a number too large to read")
    ]


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"[]", id="a list"),
        pytest.param(b'"Records"', id="a string"),
        pytest.param(b"null", id="null"),
        pytest.param(b'{"records": []}', id="lower-case key"),
        pytest.param(b'{"Other": []}', id="no Records"),
        pytest.param(b'{"Records": {}}', id="Records is an object"),
        pytest.param(b'{"Records": null}', id="Records is null"),
        pytest.param(b'{"Records": "x"}', id="Records is text"),
    ],
)
def test_wrong_outer_shape_is_one_file_error(data: bytes) -> None:
    error = _file_error(_split(data))
    assert error.reason == 'file is not a CloudTrail file: expected {"Records": [...]}'


def test_file_error_excerpt_is_the_start_of_the_file() -> None:
    data = b"garbage " * 1000
    error = _file_error(_split(data))
    assert error.excerpt == data.decode()[:EXCERPT_CHARS]


def test_file_error_records_read_is_one() -> None:
    # The run row needs records_read = failed = 1 so its sum adds up (architecture.md).
    assert _split(b"nope").records_read == 1


# --- errors for one entry ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("entry", "kind"),
    [("text", "str"), (5, "int"), (None, "NoneType"), ([1], "list"), (True, "bool")],
)
def test_entry_that_is_not_an_object_is_an_error_at_its_index(entry: object, kind: str) -> None:
    result = _split(_file(LOGIN, entry))
    assert [r.record_index for r in result.records] == [1]
    assert result.errors == (
        RecordError(
            record_index=2,
            reason=f"record is not a JSON object (got {kind})",
            excerpt=json.dumps(entry),
        ),
    )


def test_entry_over_the_cap_is_an_error_at_its_index() -> None:
    big = {"eventName": "x" * 500}
    cap = len(canonical_json(big).encode()) - 1
    result = _split(_file(LOGIN, big, LIST), cap=cap)
    assert [r.record_index for r in result.records] == [1, 3]
    assert len(result.errors) == 1
    error = result.errors[0]
    assert error.record_index == 2
    assert error.reason == f"record is larger than {cap} bytes (HK_MAX_RECORD_BYTES)"
    assert error.excerpt == canonical_json(big)[:EXCERPT_CHARS]


def test_cap_is_measured_on_canonical_utf8_bytes() -> None:
    # "\u00e9" is one character but two UTF-8 bytes. The indented file adds spaces, which
    # must not count: the size is 8 bytes of punctuation and key, plus 20 bytes for ten \u00e9.
    entry = {"u": "\u00e9" * 10}
    size = len(canonical_json(entry).encode())
    assert size == 28
    assert len(_split(_file(entry), cap=size).records) == 1
    assert len(_split(_file(entry), cap=size - 1).errors) == 1


@pytest.mark.parametrize(
    "escape",
    [
        pytest.param("\\ud800", id="lone high surrogate"),
        pytest.param("\\udfff", id="lone low surrogate"),
    ],
)
def test_lone_surrogate_is_an_error_at_its_index(escape: str) -> None:
    data = ('{"Records":[{"a":1},{"u":"x' + escape + '"},{"b":2}]}').encode()
    result = _split(data)
    assert [r.record_index for r in result.records] == [1, 3]
    assert len(result.errors) == 1
    error = result.errors[0]
    assert error.record_index == 2
    assert error.reason == "record holds text that is not valid Unicode (a lone surrogate)"
    # The excerpt must be storable: no lone surrogate left in it.
    error.excerpt.encode("utf-8")


def test_lone_surrogate_in_a_key_is_caught_too() -> None:
    result = _split(b'{"Records":[{"\\ud800":1}]}')
    assert result.records == ()
    assert result.errors[0].record_index == 1


def test_a_proper_surrogate_pair_is_fine() -> None:
    # The two escapes below are for one emoji; Python joins the pair into one character.
    result = _split(b'{"Records":[{"u":"\\ud83d\\ude00"}]}')
    assert result.errors == ()
    assert result.records[0].text == '{"u":"\U0001f600"}'


def test_cap_below_one_is_refused() -> None:
    with pytest.raises(ValueError, match="max_record_bytes must be at least 1, got 0"):
        _split(_file(LOGIN), cap=0)


# --- digest files ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "AWSLogs/123456789012/CloudTrail-Digest/us-east-1/2026/12/10/x.json.gz",
        "123456789012_CloudTrail-Digest_us-east-1_trail_20261210T0400Z.json.gz",
        "CloudTrail-Digest/x.json",
    ],
)
def test_digest_paths_are_spotted(path: str) -> None:
    assert is_cloudtrail_digest(PurePosixPath(path)) is True


@pytest.mark.parametrize(
    "path",
    [
        "AWSLogs/123456789012/CloudTrail/us-east-1/2026/12/10/x.json.gz",
        "123456789012_CloudTrail_us-east-1_20261210T0400Z_abc.json.gz",
        "cloudtrail-digest/x.json",  # AWS always writes it with these capitals
        "CloudTrailDigest/x.json",
    ],
)
def test_ordinary_log_paths_are_not_digests(path: str) -> None:
    assert is_cloudtrail_digest(PurePosixPath(path)) is False


def test_windows_style_relative_path_works() -> None:
    assert is_cloudtrail_digest(PureWindowsPath(r"AWSLogs\123\CloudTrail-Digest\x.json")) is True


def test_absolute_path_is_refused() -> None:
    # Only the part below the inbox folder counts: a folder named CloudTrail-Digest *above* the
    # inbox must not turn every file into a digest. An absolute path means the caller forgot to
    # cut that part off.
    with pytest.raises(ValueError, match="must be relative to the log-type inbox folder"):
        is_cloudtrail_digest(PurePosixPath("/home/don/CloudTrail-Digest/inbox/AWS_CLOUDTRAIL/x"))
