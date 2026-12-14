"""Read a field's values from a stored event. Phase 5, Block 5.4.

The engine reads each candidate event's stored JSON (the `event` column, the whole `UdmEvent`) and
needs the values at a rule's paths: for placeholders (`$e.target.user.userid = $user`), for
comparisons of two events, and for outcomes. The search field map (Phase 4) already says where
each path's value lives in that JSON (`SearchField.json_path`), so this module walks the same
path. A path that crosses a list (`principal.ip`, `security_result.action`) gives every value
in it: UDM's "repeated field" rule.

Zero values: a missing value, JSON null and empty text are not values at all (YARA-L drops an
event whose placeholder would be empty). So the result is a list of real values, maybe empty.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from hunter_killer.search.fields import SearchField

Value = str | int
_ADDITIONAL = '$.additional."'


def read_values(doc: dict[str, Any], field: SearchField) -> list[Value]:
    """Every value of `field` in the stored event `doc`, in order, zero values left out."""
    if field.label_key is not None:
        labels = _walk(doc, field.json_path)
        found: list[object] = [
            label.get("value")
            for label in labels
            if isinstance(label, dict) and label.get("key") == field.label_key
        ]
    elif field.json_path.startswith(_ADDITIONAL):
        key = field.json_path[len(_ADDITIONAL) : -1]
        additional = doc.get("additional")
        found = [additional.get(key)] if isinstance(additional, dict) else []
    else:
        found = _walk(doc, field.json_path)
    values: list[Value] = []
    for value in found:
        if value is None or value == "" or isinstance(value, dict | list | bool | float):
            continue
        if field.seconds:
            # A stored time is ISO text with its zone ("2026-12-10T05:16:00Z"): whole seconds
            # since 1970, rounded down, as SecOps's `.seconds`.
            try:
                values.append(int(datetime.fromisoformat(str(value)).timestamp() // 1))
            except ValueError:
                continue
            continue
        values.append(value if isinstance(value, int) else str(value))
    return values


def _walk(doc: dict[str, Any], json_path: str) -> list[object]:
    """Follow `$.a.b[*].c` through dicts and lists; every list fans out to all its items."""
    level: list[object] = [doc]
    for part in json_path.removeprefix("$.").split("."):
        name = part.removesuffix("[*]")
        nxt: list[object] = []
        for item in level:
            if isinstance(item, dict):
                nxt.append(item.get(name))
        level = []
        for item in nxt:
            if isinstance(item, list):
                level.extend(item)
            elif item is not None:
                level.append(item)
    return level
