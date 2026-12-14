"""`split_json_lines`: turn a JSON-lines file's bytes into one `RawLog` per line (Phase 7, 7.5a).

Rules (docs/log-sources.md, "WINEVTLOG"; docs/architecture.md, "Hand-off between ingest and
parsers"):

- Lines as in `split_lines`: a BOM at the very start is dropped, the file is cut at each LF, one CR
  before it is dropped, the record index is the line number (from 1), and a line of only spaces
  and tabs (or nothing) is skipped and counted.
- A line longer than `max_record_bytes` is an error **before** it is read as JSON, so a huge line
  costs no parsing.
- Each line is read as **strict JSON** (`ingest/strict_json.py`, the CloudTrail reader) and must be
  a JSON object. Anything else is a `RecordError` for that line; the other lines are kept.
- The record text is `canonical_json(object)` (sorted keys, no spaces), so the same event gives the
  same text and event ID however its sender spaced or ordered it. Occurrences are counted on it.
  The cap is checked again on the canonical text, the text that is stored.

Like the other splitters, it never reads a field: what a record *means* is the parser's job.
"""

from collections import Counter
from datetime import datetime

from hunter_killer.ingest.lines import BOM, SplitResult
from hunter_killer.ingest.raw import RawLog, RecordError
from hunter_killer.ingest.strict_json import (
    RecordProblem,
    canonical_record,
    loads_strict,
    storable_excerpt,
)
from hunter_killer.udm import LogType


def split_json_lines(
    data: bytes,
    *,  # everything after `*` must be passed by name, as for split_lines
    log_type: LogType,
    source_file: str,
    received_at: datetime,
    max_record_bytes: int,
) -> SplitResult:
    """Split a JSON-lines file into records; see the module docstring for the rules."""
    if max_record_bytes < 1:
        raise ValueError(f"max_record_bytes must be at least 1, got {max_record_bytes}")
    lines = data.removeprefix(BOM).split(b"\n")
    if lines[-1] == b"":
        lines.pop()  # the empty piece after the last \n is not a line

    records: list[RawLog] = []
    errors: list[RecordError] = []
    skipped = 0
    seen: Counter[str] = Counter()  # a dict that counts: seen[text] starts at 0
    for index, raw_line in enumerate(lines, start=1):
        line = raw_line.removesuffix(b"\r")
        if len(line) > max_record_bytes:
            reason = f"record is larger than {max_record_bytes} bytes (HK_MAX_RECORD_BYTES)"
            errors.append(RecordError(index, reason, _excerpt(line)))
            continue
        if not line.strip(b" \t"):
            skipped += 1
            continue
        text = line.decode("utf-8", errors="replace")
        try:
            value = loads_strict(text)
        except ValueError as exc:  # JSONDecodeError and StrictJsonError are both ValueErrors
            errors.append(RecordError(index, f"line is not valid JSON: {exc}", _excerpt(line)))
            continue
        try:
            canonical = canonical_record(value, max_record_bytes)
        except RecordProblem as problem:
            errors.append(RecordError(index, problem.reason, problem.excerpt))
            continue
        seen[canonical] += 1
        records.append(
            RawLog(
                text=canonical,
                log_type=log_type,
                source_file=source_file,
                record_index=index,
                occurrence=seen[canonical],
                received_at=received_at,
            )
        )
    return SplitResult(records=tuple(records), errors=tuple(errors), skipped=skipped)


def _excerpt(line: bytes) -> str:
    """A storable excerpt of a raw line (bad UTF-8 replaced, then cut)."""
    return storable_excerpt(line[:8192].decode("utf-8", errors="replace"))
