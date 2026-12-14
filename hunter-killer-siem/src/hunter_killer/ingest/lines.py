r"""`split_lines`: turn a line file's bytes into one `RawLog` per line.

Rules (docs/architecture.md, "Line files in detail"; Don, 2026-12-08):

- The bytes are split on `\n` only, *before* decoding. Byte 0x0A is never part of a multi-byte
  UTF-8 character, so this is safe, and it avoids `str.splitlines()`, which also breaks lines on
  `\x0b`, `\x1c`, the Unicode line separator and more: a hostile line must stay one record.
- Every trailing `\r` is dropped (`\r\n` is a line end; `RawLog` refuses text ending in `\r`).
- The record cap is checked first, on the line's bytes without its line end. A line over it
  becomes a `RecordError` and nothing else looks at it.
- A blank line (empty, or only spaces and tabs) is skipped and counted. Line numbers still count
  it, so `record_index` is the line number an editor shows.
- Text is UTF-8 with bad bytes replaced. A BOM at the very start of the file is dropped.
- Occurrences are counted on the decoded text, because the event ID is made from that text.

It never reads a field: what a line *means* is the parser's job.
"""

from dataclasses import dataclass
from datetime import datetime

from hunter_killer.ingest.raw import EXCERPT_CHARS, RawLog, RecordError
from hunter_killer.udm import LogType

BOM = b"\xef\xbb\xbf"  # the UTF-8 "byte order mark" some Windows editors put first
_EXCERPT_BYTES = 4 * EXCERPT_CHARS  # a UTF-8 character is at most 4 bytes long


@dataclass(frozen=True)
class SplitResult:
    """What one file split into. Tuples, not lists, so nothing can be added afterwards."""

    records: tuple[RawLog, ...]  # `tuple[X, ...]` means "a tuple of any length, all X"
    errors: tuple[RecordError, ...]
    skipped: int  # blank lines

    @property
    def records_read(self) -> int:
        """Every line, counted once. The run row needs this for its sum to add up."""
        return len(self.records) + len(self.errors) + self.skipped


def split_lines(
    data: bytes,
    *,  # everything after `*` must be passed by name: five arguments are easy to mix up
    log_type: LogType,
    source_file: str,
    received_at: datetime,
    max_record_bytes: int,
) -> SplitResult:
    """Split `data` into records; see the module docstring for the rules."""
    if max_record_bytes < 1:
        raise ValueError(f"max_record_bytes must be at least 1, got {max_record_bytes}")
    data = data.removeprefix(BOM)  # removes it only if the data starts with it
    lines = data.split(b"\n")
    if lines[-1] == b"":
        lines.pop()  # the empty piece after the last \n is not a line (and b"" is no lines)

    records: list[RawLog] = []
    errors: list[RecordError] = []
    skipped = 0
    seen: dict[str, int] = {}  # text -> how many times it has appeared so far
    # enumerate(..., start=1) gives (1, first line), (2, second line), ...
    for index, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip(b"\r")
        if len(line) > max_record_bytes:
            errors.append(
                RecordError(
                    record_index=index,
                    reason=f"record is larger than {max_record_bytes} bytes (HK_MAX_RECORD_BYTES)",
                    excerpt=_excerpt(line),
                )
            )
            continue
        if not line.strip(b" \t"):  # only spaces and tabs (or nothing) is left
            skipped += 1
            continue
        text = line.decode("utf-8", errors="replace")
        seen[text] = seen.get(text, 0) + 1
        records.append(
            RawLog(
                text=text,
                log_type=log_type,
                source_file=source_file,
                record_index=index,
                occurrence=seen[text],
                received_at=received_at,
            )
        )
    return SplitResult(records=tuple(records), errors=tuple(errors), skipped=skipped)


def _excerpt(line: bytes) -> str:
    """The first EXCERPT_CHARS characters, decoding only as many bytes as that can need."""
    return line[:_EXCERPT_BYTES].decode("utf-8", errors="replace")[:EXCERPT_CHARS]
