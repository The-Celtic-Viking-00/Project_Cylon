r"""`split_cloudtrail`: turn a CloudTrail file's bytes into one `RawLog` per entry of `Records`.

Rules (docs/architecture.md, "CloudTrail in detail"; Don, 2026-12-08):

- The bytes are decoded as UTF-8 with bad bytes replaced, and a BOM at the very start is dropped,
  the same as for line files.
- **Strict JSON.** A duplicate key *with a different value*, `NaN`, `Infinity` or `-Infinity` is
  refused. Python's reader would otherwise keep the *last* of two conflicting duplicate keys without
  a word (so an attacker could hide a field), and AWS never writes any of these. A key repeated with
  the *same* value hides nothing and is kept once (see `ingest/strict_json.py`).
- If the file can't be read as JSON (including nesting so deep that Python gives up with
  `RecursionError`, which is *not* a `ValueError`), or its top level is not an object with a
  `Records` list, the result is ONE `RecordError` at record index 0: "the whole file".
  Extra top-level keys are ignored.
- Each entry's text is `canonical_json(entry)`: sorted keys, no spaces, so the same record
  always gives the same text (and so the same event ID). The record index is its place in
  `Records`, from 1.
- An entry is a `RecordError` at its own index if it is not a JSON object, holds a lone
  surrogate (an escape such as `\ud800` that is half of a character: it can't be written as
  UTF-8, and DuckDB would refuse it and fail the whole file's transaction), or is over the
  record cap, measured on the canonical text's UTF-8 bytes.
- Occurrences are counted on the canonical text, because the event ID is made from that text.
- **Numbers JSON can't keep** (P3-fix, Don 2026-12-11): an integer Python refuses to read (over
  4,300 digits) or a number past a float's range (`1e400`, which would become infinity) does not
  stop the file. The reader keeps it as an `_Unreadable` marker holding the text as written; an
  entry holding one is a `RecordError` at its own index, and the other entries are kept. Before,
  the first case made the whole file one error, and the second let infinity in.

`is_cloudtrail_digest` spots CloudTrail's digest files (hash lists AWS writes to prove the logs
were not changed; they hold no events). The runner archives them unread.

The strict reading lives in `ingest/strict_json.py` (moved there in Phase 7, Block 7.5a, shared with
`split_json_lines`).

Like `split_lines`, it never reads a field: what an entry *means* is the parser's job.
"""

from collections import Counter
from datetime import datetime
from pathlib import PurePath

from hunter_killer.ingest.lines import BOM, SplitResult
from hunter_killer.ingest.raw import EXCERPT_CHARS, RawLog, RecordError
from hunter_killer.ingest.strict_json import RecordProblem, canonical_record, loads_strict
from hunter_killer.udm import LogType

DIGEST_MARKER = "CloudTrail-Digest"  # AWS puts this in every digest file's folder and name
_SHAPE_REASON = 'file is not a CloudTrail file: expected {"Records": [...]}'


def split_cloudtrail(
    data: bytes,
    *,  # everything after `*` must be passed by name, as for split_lines
    source_file: str,
    received_at: datetime,
    max_record_bytes: int,
) -> SplitResult:
    """Split one CloudTrail file into records; see the module docstring for the rules.

    There is no `log_type` argument: everything this returns is `AWS_CLOUDTRAIL`.
    """
    if max_record_bytes < 1:
        raise ValueError(f"max_record_bytes must be at least 1, got {max_record_bytes}")
    text = data.removeprefix(BOM).decode("utf-8", errors="replace")

    # try/except: run the `try` part; if it raises one of the named errors, run that `except`
    # part instead of crashing. Each error is named on purpose: a bare `except:` would also hide
    # our own bugs. loads_strict turns "nested too deeply" into a ValueError too.
    try:
        document = loads_strict(text)
    except ValueError as exc:  # JSONDecodeError and StrictJsonError are both ValueErrors
        return _file_error(f"file is not valid JSON: {exc}", text)

    # `isinstance(x, dict)` asks "is x a JSON object?". `.get` gives None if the key is missing.
    if not isinstance(document, dict) or not isinstance(document.get("Records"), list):
        return _file_error(_SHAPE_REASON, text)

    records: list[RawLog] = []
    errors: list[RecordError] = []
    seen: Counter[str] = Counter()  # a dict that counts: seen[text] starts at 0
    for index, entry in enumerate(document["Records"], start=1):
        try:
            canonical = canonical_record(entry, max_record_bytes)
        except RecordProblem as problem:
            errors.append(RecordError(index, problem.reason, problem.excerpt))
            continue
        seen[canonical] += 1
        records.append(
            RawLog(
                text=canonical,
                log_type=LogType.AWS_CLOUDTRAIL,
                source_file=source_file,
                record_index=index,
                occurrence=seen[canonical],
                received_at=received_at,
            )
        )
    return SplitResult(records=tuple(records), errors=tuple(errors), skipped=0)


def is_cloudtrail_digest(relative_path: PurePath) -> bool:
    """True if a file is a CloudTrail digest file, judged by its path below the inbox folder.

    Only the part below `inbox/AWS_CLOUDTRAIL/` counts. A folder named `CloudTrail-Digest`
    *above* the inbox must not turn every file into a digest, so a path with a root or drive
    (an absolute path) is refused: it means the caller forgot to cut that part off.
    """
    if relative_path.anchor:  # the "/" or "C:\" at the front; empty for a relative path
        raise ValueError(
            f"path must be relative to the log-type inbox folder, got {str(relative_path)!r}"
        )
    # `any(...)` is True if at least one part (folder or file name) contains the marker.
    return any(DIGEST_MARKER in part for part in relative_path.parts)


def _file_error(reason: str, text: str) -> SplitResult:
    """The result for a file that can't be split at all: one error at index 0."""
    error = RecordError(record_index=0, reason=reason, excerpt=text[:EXCERPT_CHARS])
    return SplitResult(records=(), errors=(error,), skipped=0)
