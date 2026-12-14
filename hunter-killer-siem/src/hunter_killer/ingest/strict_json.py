r"""Strict JSON reading, shared by the CloudTrail splitter and the JSON-lines splitter.

Moved here from `ingest/cloudtrail.py` in Phase 7, Block 7.5a, so both splitters use one copy.
The rules are the CloudTrail rules (docs/architecture.md, "CloudTrail in detail"):

- **Strict JSON.** A duplicate key *with a different value*, `NaN`, `Infinity` or `-Infinity` is
  refused. Python's reader would otherwise keep the *last* of two conflicting duplicate keys without
  a word (so an attacker could hide a field). A duplicate key whose value is the *same* both times
  hides nothing and is kept once (Suricata's SMB eve records write `"tree_id":1,"tree_id":1`); see
  `_refuse_duplicate_keys`. No log source we read writes `NaN`/`Infinity`.
- Nesting so deep that Python gives up raises `RecursionError`, which is *not* a `ValueError`:
  `loads_strict` turns it into a `StrictJsonError`, so callers catch one kind of error.
- **Numbers JSON can't keep** (P3-fix): an integer Python refuses (over 4,300 digits) or a number
  past a float's range (`1e400`) is kept as an `Unreadable` marker holding the text as written, so
  one bad number costs one record, never the whole file.
- `canonical_record(value)` checks one record and gives its canonical text: it must be a JSON
  object, hold no `Unreadable` number and no lone surrogate (an escape such as `\ud800` that can't
  be written as UTF-8; DuckDB would refuse it), and fit the record cap. Otherwise it raises
  `RecordProblem` with the reason and an excerpt that can be stored.
"""

import json
import math
from typing import Any

from hunter_killer.ingest.raw import EXCERPT_CHARS
from hunter_killer.udm import canonical_json

NUMBER_REASON = "record holds a number too large to read"
NOT_OBJECT = "record is not a JSON object (got {})"


class StrictJsonError(ValueError):
    """Raised by the reader's hooks below. A `ValueError`, so it is caught with the reader's own."""


class RecordProblem(Exception):
    """One record can't be kept: `reason` says why, `excerpt` is storable text to show."""

    def __init__(self, reason: str, excerpt: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.excerpt = excerpt


class Unreadable:
    """A JSON number Python can't keep, as it was written. `json.dumps` can't write this type,
    which is how `canonical_record` spots a record that holds one."""

    __slots__ = ("text",)  # only this one attribute: a smaller object

    def __init__(self, text: str) -> None:
        self.text = text


def _refuse_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build one JSON object from its (key, value) pairs, refusing a key that appears twice with a
    *different* value.

    `json.loads` calls this for every object it reads, instead of building a dict itself. The danger
    the strict reader guards against is a key repeated with two *different* values: Python keeps
    the last without a word, so an attacker could hide a field (`"action"` set to both `"ALLOW"`
    and `"BLOCK"`). A key repeated with the *same* value hides nothing, and real sources write
    it: Suricata's SMB eve records carry `"tree_id":1,"tree_id":1`. So an equal repeat is kept
    once (no data lost), and only a conflicting repeat is refused.
    """
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result and result[key] != value:
            # `!r` writes the key with quotes, so an empty or odd key is still visible.
            raise StrictJsonError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _refuse_constant(word: str) -> float:
    """`json.loads` calls this for `NaN`, `Infinity` and `-Infinity`; we accept none of them."""
    raise StrictJsonError(f"{word} is not allowed")


def _read_int(text: str) -> int | Unreadable:
    """`json.loads` calls this for every whole number, with its text."""
    try:
        return int(text)
    except ValueError:  # over Python's limit of 4,300 digits (the only way int() fails here)
        return Unreadable(text)


def _read_float(text: str) -> float | Unreadable:
    """`json.loads` calls this for every number with a point or an exponent, with its text."""
    value = float(text)  # never fails on JSON number text; too large gives infinity
    return value if math.isfinite(value) else Unreadable(text)


def loads_strict(text: str) -> Any:  # noqa: ANN401 - any JSON value can come back
    """Read JSON text by the rules above. Raises `ValueError` (often a `StrictJsonError`)."""
    try:
        return json.loads(
            text,
            object_pairs_hook=_refuse_duplicate_keys,
            parse_constant=_refuse_constant,
            parse_int=_read_int,
            parse_float=_read_float,
        )
    except RecursionError:
        raise StrictJsonError("nested too deeply") from None


def as_written(value: object) -> str:
    """For `json.dumps(default=...)`: write an `Unreadable` number back as its own text.

    `json.dumps` calls `default` only for a type it can't write, and `Unreadable` is the only one
    the reader above can make. The result is quoted text, so an excerpt shows the number.
    """
    if isinstance(value, Unreadable):
        return value.text
    raise TypeError(f"can't write {type(value).__name__} as JSON")  # never reached; a guard


def storable_excerpt(text: str) -> str:
    """The first EXCERPT_CHARS characters, with any lone surrogate turned into "?".

    The excerpt is stored in `parse_errors`, and DuckDB refuses a lone surrogate.
    """
    return text[:EXCERPT_CHARS].encode("utf-8", errors="replace").decode("utf-8")


def _shown(value: object) -> str:
    """Compact JSON text of any value the reader made, for an excerpt."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=as_written)


def canonical_record(value: object, max_record_bytes: int) -> str:
    """The canonical text of one record (a JSON object), or `RecordProblem` saying why not."""
    if isinstance(value, Unreadable):  # a bare number too large to read
        raise RecordProblem(NOT_OBJECT.format("number"), value.text[:EXCERPT_CHARS])
    if not isinstance(value, dict):
        # type(value).__name__ is the type's name as text, such as "str" or "list".
        reason = NOT_OBJECT.format(type(value).__name__)
        raise RecordProblem(reason, storable_excerpt(_shown(value)))
    try:
        canonical = canonical_json(value)
    except TypeError:  # json.dumps met an Unreadable number somewhere in the record
        raise RecordProblem(NUMBER_REASON, storable_excerpt(_shown(value))) from None
    try:
        # Plain UTF-8 encoding fails only on a lone surrogate, so this one step both finds them
        # and gives the byte count for the record cap.
        size = len(canonical.encode("utf-8"))
    except UnicodeEncodeError:
        reason = "record holds text that is not valid Unicode (a lone surrogate)"
        raise RecordProblem(reason, storable_excerpt(canonical)) from None
    if size > max_record_bytes:
        reason = f"record is larger than {max_record_bytes} bytes (HK_MAX_RECORD_BYTES)"
        raise RecordProblem(reason, storable_excerpt(canonical))
    return canonical
