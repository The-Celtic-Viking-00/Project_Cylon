"""Repeatable event IDs: the recipe in `docs/architecture.md` ("Repeatable event IDs").

Why an ID that is worked out, not random
----------------------------------------
If the SIEM reads the same log file twice (after a crash, or because a longer copy was dropped
in the inbox), every record must get the same ID both times. Storage then sees the ID is already
there and skips the copy. A random ID would store everything twice.

The recipe:  SHA-256 hex of  log_type + "\\x1f" + canonical raw + "\\x1f" + occurrence

SHA-256 is a "hash": it turns any text into a 64-character fingerprint. The same text always
gives the same fingerprint, and a change of even one letter gives a completely different one.
"""

import hashlib
import json
from typing import Any

from hunter_killer.udm.enums import LogType

# The "unit separator" control character. It keeps the three parts of the recipe apart.
_SEP = "\x1f"


def canonical_json(record: dict[str, Any]) -> str:
    """Turn one CloudTrail record into its one, fixed text form.

    AWS may write the same record with keys in a different order or with different spacing.
    Sorting the keys and removing spaces means the same record always gives the same text.
    `ensure_ascii=False` keeps letters such as "é" as they are instead of writing "\\u00e9".

    Raises TypeError if `record` is not a JSON object (a Python dict).
    """
    # `isinstance(x, dict)` asks "is x a dict?". A CloudTrail record is always a JSON object;
    # anything else in `Records` means a broken or hostile file, and ingest records a parse error.
    if not isinstance(record, dict):
        raise TypeError(f"a CloudTrail record must be a JSON object, got {type(record).__name__}")
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def make_event_id(log_type: str, raw: str, occurrence: int) -> str:
    """Return the repeatable `metadata.id` for one raw record.

    `raw` is the record's text exactly as ingest produced it: a syslog line without its newline,
    or `canonical_json(record)` for CloudTrail. `occurrence` is 1 the first time this exact text
    appears in the file, 2 the second time, and so on.

    Raises ValueError for an unknown log type, an occurrence below 1, empty text or text ending
    in a newline, and TypeError if occurrence is not a whole number. Each of these means a bug
    in the caller, and a wrong ID would quietly store duplicates or lose events.
    """
    # LogType("NIX_SYSTEM") returns the fixed-list member; an unknown label raises ValueError.
    # This also guarantees the log type never contains the separator.
    label = LogType(log_type)

    # `bool` is a kind of `int` in Python (True == 1), so check for it first.
    if isinstance(occurrence, bool) or not isinstance(occurrence, int):
        raise TypeError(f"occurrence must be a whole number, got {occurrence!r}")
    if occurrence < 1:
        raise ValueError(f"occurrence starts at 1, got {occurrence}")

    # Block P1-fix (Don, 2026-12-11): a number or bytes would otherwise fail later with a
    # confusing message (or, for bytes, be hashed as the text "b'...'").
    if not isinstance(raw, str):
        raise TypeError(f"raw record must be text, got {type(raw).__name__}")
    if not raw:
        raise ValueError("raw record text is empty")
    # `endswith` accepts a tuple: "does it end with any of these?"
    if raw.endswith(("\n", "\r")):
        raise ValueError("raw record text must not end in a newline (ingest strips it)")

    # An f-string (f"...") builds text from values: {raw} is replaced by its value.
    # Hostile text may contain the separator, but the label never does and the occurrence is
    # digits only, so the first and last separators still mark the parts exactly.
    text = f"{label.value}{_SEP}{raw}{_SEP}{occurrence}"
    # A hash works on bytes, not text, so the text is first encoded as UTF-8 bytes.
    # "surrogatepass" lets broken Unicode (a lone surrogate) through as fixed bytes instead of
    # crashing, so even a hostile record gets a stable ID.
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()
