"""Tests for reading AWS_ROUTE_53 files in the runner: Phase 11, Block 11.2.

Rules: docs/build-plan.md, Phase 11 (11.2); docs/architecture.md, "JSON lines". Resolver query
log files are gzipped JSON lines; the inbox reader undoes the gzip and `split_json_lines` reads
each line strictly. The parser comes in Block 11.3, so these tests stop at the split.
"""

import json
from datetime import UTC, datetime

from hunter_killer import runner
from hunter_killer.config import Settings
from hunter_killer.runner import _split
from hunter_killer.udm import LogType
from hunter_killer.udm.event_id import canonical_json

START = datetime(2026, 12, 13, 9, 0, tzinfo=UTC)
R53 = LogType.AWS_ROUTE_53
LINE = {
    "version": "1.100000",
    "account_id": "111122223333",
    "query_timestamp": "2021-02-04T17:51:55Z",
    "query_name": "example.com.",
    "query_type": "A",
}


def test_route53_is_readable_and_not_a_text_line_file() -> None:
    assert R53 in runner.INGESTIBLE
    assert R53 not in runner.LINE_FILES  # JSON lines, read strictly, not syslog-style lines


def test_every_log_type_now_has_a_reader() -> None:
    assert set(LogType) == set(runner.INGESTIBLE)


def test_json_lines_are_split_strictly() -> None:
    data = (
        json.dumps(LINE).encode()
        + b"\n"
        + b'{"a": 1, "a": 2}\n'  # a duplicate key: an error for that line only
        + b"[1, 2]\n"  # not an object
        + b"\n"  # blank: skipped
        + json.dumps({**LINE, "query_name": "b.example."}, indent=None).encode()
    )
    split = _split(R53, data, "q.log", START, Settings())
    assert [r.text for r in split.records] == [
        canonical_json(LINE),
        canonical_json({**LINE, "query_name": "b.example."}),
    ]
    assert {r.log_type for r in split.records} == {R53}
    assert [e.record_index for e in split.errors] == [2, 3]
    assert split.skipped == 1


def test_the_record_cap_applies() -> None:
    settings = Settings(max_record_bytes=50)
    split = _split(R53, json.dumps(LINE).encode() + b"\n", "q.log", START, settings)
    assert split.records == ()
    assert [e.record_index for e in split.errors] == [1]
