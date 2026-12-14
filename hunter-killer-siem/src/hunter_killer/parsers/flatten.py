"""`flatten`: every value of a JSON object by its dotted path, as text (Phase 11, Block 11.3).

Moved here from the Wazuh parser (Block 10.11, P10-fix) so the Wazuh and Route 53 parsers share
one hardened copy. Rules (docs/log-sources.md, "Wazuh alerts" and "AWS_ROUTE_53"):

- `{"rule": {"id": "5710"}}` gives `{"rule.id": "5710"}`. A JSON `null` is left out. A list is
  kept whole, as compact JSON text; text stays as it is; `true`/`false` and numbers as JSON writes
  them; a number too large to read (`Unreadable`) as it was written.
- A value nested more than `max_nesting` levels below its top-level name is a `ParseError` with
  the caller's reason. The walk is a loop, not recursion: a hostile record can't reach Python's
  recursion limit.
- Two values can reach one path (`{"a.b": 1, "a": {"b": 2}}`). The first keeps the name and a
  later one is kept as `NAME#2`, `#3`... (P10-fix, F2): a hunting tool never hides a value. A
  counter per name keeps that linear even when many values clash.
"""

import json
from collections.abc import Iterable
from typing import Any

from hunter_killer.ingest.strict_json import Unreadable, as_written
from hunter_killer.parsers.errors import ParseError

MAX_NESTING = 8  # levels below the top a value may sit (the event XML rule)


def flatten(
    items: Iterable[tuple[str, Any]], *, too_deep: str, max_nesting: int = MAX_NESTING
) -> dict[str, str]:
    """Every value under `items` (pairs of top-level name and value) by its dotted path, as text.

    `too_deep` is the `ParseError` reason for a value nested deeper than `max_nesting`.
    """
    flat: dict[str, str] = {}
    clashes: dict[str, int] = {}  # per name, the last number tried: each clash starts after it
    waiting: list[tuple[str, Any, int]] = [(key, value, 0) for key, value in items]
    waiting.reverse()  # pop() takes from the end: reversed, the keys come out in their order
    while waiting:
        path, value, depth = waiting.pop()
        if isinstance(value, dict):
            if depth >= max_nesting:
                raise ParseError(too_deep)
            children = [(f"{path}.{key}", child, depth + 1) for key, child in value.items()]
            waiting.extend(reversed(children))
        elif value is not None:
            flat[free_name(flat, path, clashes)] = leaf_text(value)
    return flat


def free_name(flat: dict[str, str], path: str, clashes: dict[str, int]) -> str:
    """`path` if no value has it yet, else the first free `path#n` (n from 2)."""
    if path not in flat:
        return path
    number = clashes.get(path, 1)
    while True:  # ends: `flat` is finite. A real key that is already `path#n` is skipped
        number += 1
        name = f"{path}#{number}"
        if name not in flat:
            clashes[path] = number
            return name


def leaf_text(value: object) -> str:
    """One leaf as text: text as it is, true/false, a number as JSON writes it, a list as JSON."""
    if isinstance(value, str):
        return value
    if isinstance(value, Unreadable):  # a number too large to read: kept as written
        return value.text
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=as_written)
