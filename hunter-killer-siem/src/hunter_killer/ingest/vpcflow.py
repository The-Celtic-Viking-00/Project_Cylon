r"""`split_vpc_flow`: a VPC Flow Logs text file into one `RawLog` per flow. Phase 7, Block 7.2a.

Rules (docs/log-sources.md, "AWS_VPC_FLOW"; docs/architecture.md, "How data moves"):

- **The header names the columns.** A flow log can choose its own fields and order (a custom
  format), so the first line must be the header: one or more unique names made of `a` to `z`,
  `0` to `9` and `-`. Anything else (a record, a name twice, an empty line) makes the whole file
  one `RecordError` at index 0: reading values by position would put them in the wrong fields.
- **One row, one record.** Each other line needs exactly as many values as the header has names,
  else it is an error for that row. Its text is `canonical_json({name: value, ...})`, the same
  canonical JSON as CloudTrail, so the event ID doesn't depend on the column order. Values are
  kept as written (a `-` too); what they mean is the parser's job.
- **Lines are cut as in a line file** (`ingest/lines.py`): on `\n` before decoding, every trailing
  `\r` dropped, a BOM at the start dropped, blank lines skipped and counted, a line over the
  record cap an error. `record_index` is the line number an editor shows (the header is line 1).
- **Rows that hold no flow** are skipped and counted with the blank lines: `log-status` `NODATA`
  (no traffic in the window) and `SKIPDATA` (AWS dropped records). `SKIPDATA` also logs one
  warning per file with the count, because data was lost before it reached us.
- **Parquet** (a file starting with `PAR1`) is not read: one file error saying to switch the
  flow log to the text format.
"""

import logging
import re
from datetime import datetime

from hunter_killer.ingest.lines import BOM, SplitResult
from hunter_killer.ingest.raw import EXCERPT_CHARS, RawLog, RecordError
from hunter_killer.udm import LogType, canonical_json

log = logging.getLogger(__name__)

PARQUET_MAGIC = b"PAR1"  # the first four bytes of every Parquet file
NO_FLOW = frozenset({"NODATA", "SKIPDATA"})  # log-status values of rows that hold no flow
_NAME = re.compile(rb"[a-z0-9-]+")  # one header name; fullmatch() must match all of it
_GAP = re.compile(rb"[ \t]+")  # what separates two values: a run of spaces and tabs
_EXCERPT_BYTES = 4 * EXCERPT_CHARS  # a UTF-8 character is at most 4 bytes long
NOT_A_HEADER = (
    "the first line is not a VPC Flow header (unique field names made of a-z, 0-9 and -); "
    "the columns can't be named"
)
PARQUET = "a Parquet flow log can't be read; switch the flow log to the text format"


def split_vpc_flow(
    data: bytes,
    *,
    source_file: str,
    received_at: datetime,
    max_record_bytes: int,
) -> SplitResult:
    """Split `data` into records; see the module docstring for the rules."""
    if max_record_bytes < 1:
        raise ValueError(f"max_record_bytes must be at least 1, got {max_record_bytes}")
    if data.startswith(PARQUET_MAGIC):
        return _file_error(PARQUET, PARQUET_MAGIC)
    lines = data.removeprefix(BOM).split(b"\n")
    if lines[-1] == b"":
        lines.pop()  # the empty piece after the last \n is not a line
    if not lines:
        return SplitResult(records=(), errors=(), skipped=0)

    names = _header(lines[0].rstrip(b"\r"), max_record_bytes)
    if isinstance(names, SplitResult):  # not a header: the whole file is one error
        return names

    records: list[RawLog] = []
    errors: list[RecordError] = []
    skipped = 0
    skipdata = 0
    seen: dict[str, int] = {}
    for index, raw_line in enumerate(lines[1:], start=2):  # the header is line 1
        line = raw_line.rstrip(b"\r")
        if len(line) > max_record_bytes:
            errors.append(RecordError(index, _too_big(max_record_bytes), _excerpt(line)))
            continue
        values = _values(line)
        if not values:  # blank: empty, or only spaces and tabs
            skipped += 1
            continue
        if len(values) != len(names):
            reason = f"the row has {len(values)} values; the header names {len(names)} fields"
            errors.append(RecordError(index, reason, _excerpt(line)))
            continue
        row = {n: v.decode("utf-8", errors="replace") for n, v in zip(names, values, strict=True)}
        status = row.get("log-status")
        if status in NO_FLOW:
            skipped += 1
            skipdata += status == "SKIPDATA"  # True counts as 1, False as 0
            continue
        text = canonical_json(row)
        seen[text] = seen.get(text, 0) + 1
        records.append(
            RawLog(
                text=text,
                log_type=LogType.AWS_VPC_FLOW,
                source_file=source_file,
                record_index=index,
                occurrence=seen[text],
                received_at=received_at,
            )
        )
    if skipdata:
        log.warning(
            "%d SKIPDATA rows in %s: AWS dropped flow records in those windows (an internal "
            "error or a capacity limit), so some traffic was never logged",
            skipdata,
            source_file,
        )
    return SplitResult(records=tuple(records), errors=tuple(errors), skipped=skipped)


def _header(first: bytes, max_record_bytes: int) -> list[str] | SplitResult:
    """The column names from the first line, or the file error if it is not a header."""
    if len(first) > max_record_bytes:
        return _file_error(_too_big(max_record_bytes), first)
    raw_names = _values(first)
    unique = len(set(raw_names)) == len(raw_names)
    if not raw_names or not unique or not all(_NAME.fullmatch(n) for n in raw_names):
        return _file_error(NOT_A_HEADER, first)
    return [n.decode("ascii") for n in raw_names]  # safe: the pattern allows only ASCII


def _values(line: bytes) -> list[bytes]:
    """The line's values: split on runs of spaces and tabs, none for a blank line."""
    line = line.strip(b" \t")
    return _GAP.split(line) if line else []


def _file_error(reason: str, line: bytes) -> SplitResult:
    """The result for a file that can't be split at all: one error at index 0."""
    return SplitResult(records=(), errors=(RecordError(0, reason, _excerpt(line)),), skipped=0)


def _too_big(cap: int) -> str:
    return f"record is larger than {cap} bytes (HK_MAX_RECORD_BYTES)"


def _excerpt(line: bytes) -> str:
    """The first EXCERPT_CHARS characters, decoding only as many bytes as that can need."""
    return line[:_EXCERPT_BYTES].decode("utf-8", errors="replace")[:EXCERPT_CHARS]
