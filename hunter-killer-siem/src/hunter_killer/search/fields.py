"""The search field map: every UDM path a search can name, and where its value lives in DuckDB.

Phase 4, Block 4.1. Rules: docs/architecture.md, "The search field map".

Why this file exists
--------------------
A search such as `principal.ip = "203.0.113.5"` names a UDM *path*. Before any SQL can be built,
the search code must know three things about that path:

1. **What kind of value it holds** (text, IP, number, timestamp, or one of a fixed list), so it can
   refuse `target.port = "22"` or a regex on `metadata.event_type` with a clear message.
2. **Whether it sits inside a list** at any level, because a list field matches if *any* value
   matches (UDM's "repeated field" rule, settled with Don on 2026-12-10).
3. **Where the value is stored:** a fast "promoted" column of the `events` table when there is one,
   and always a JSON path into the stored `event` JSON.

This is the only place where field names turn into SQL text. Values never do (they go in as `?`),
and a JSON path is passed as a `?` value too, so text a user types can't change the SQL itself.

How it is built
---------------
The map is made once, when the module is imported, by walking the `UdmEvent` model class: each
pydantic model inside it is a group (such as `principal.user`), each plain field is a leaf. A field
type the walk does not recognize stops the import with a `TypeError`, so a new model field can never
end up quietly unsearchable.
"""

from __future__ import annotations

import difflib
import re
import types
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any, Union, get_args, get_origin

from pydantic import BaseModel, IPvAnyAddress

from hunter_killer.search.errors import SearchError
from hunter_killer.udm import UdmEvent


class Kind(StrEnum):
    """What kind of value a field holds. The search checks (Block 4.3) work from this."""

    TEXT = "text"
    IP = "ip"  # stored as text, in one form only (storage turns each address into str(ip))
    NUMBER = "number"
    TIMESTAMP = "timestamp"
    FIXED = "fixed"  # one of a fixed list of values, such as "USER_LOGIN"


# frozen=True: an entry can't be changed after it is made. slots=True: a little smaller and faster,
# and a misspelled attribute name is an error instead of a new attribute.
@dataclass(frozen=True, slots=True)
class SearchField:
    """One searchable UDM path."""

    path: str  # as typed in a search, such as "principal.ip"
    kind: Kind
    in_list: bool  # True if any level of the path is a list: then "any value matches"
    json_path: str  # where the value sits in the stored `event` JSON, such as "$.principal.ip[*]"
    column: str | None = None  # the promoted `events` column with the same value, if there is one
    values: frozenset[str] = frozenset()  # the allowed values, for a FIXED field only
    seconds: bool = False  # True for `<timestamp>.seconds`: the time as whole seconds since 1970
    # For `<noun>.asset.attribute.labels["key"]` only (Phase 8): the key whose values are read.
    label_key: str | None = None


class UnknownField(SearchError):
    """A search named a path that is not in the map. The message says what to write instead."""


# The 13 promoted columns of `events` (storage/schema.py). Searching them is faster than JSON.
_COLUMNS = {
    "metadata.id": "event_id",
    "metadata.event_timestamp": "event_timestamp",
    "metadata.ingested_timestamp": "ingested_timestamp",
    "metadata.log_type": "log_type",
    "metadata.event_type": "event_type",
    "metadata.product_event_type": "product_event_type",
    "principal.hostname": "principal_hostname",
    "target.hostname": "target_hostname",
    "principal.ip": "principal_ip",
    "target.ip": "target_ip",
    "principal.user.userid": "principal_userid",
    "target.user.userid": "target_userid",
    # Storage fills `action` from every `security_result` entry, so it holds exactly the values
    # that `security_result.action` "any value" matching looks at.
    "security_result.action": "action",
}

# Plain Python types to kinds. Enums (fixed lists) and models are checked separately.
_KINDS: dict[Any, Kind] = {
    str: Kind.TEXT,
    int: Kind.NUMBER,
    datetime: Kind.TIMESTAMP,
    IPvAnyAddress: Kind.IP,
}

# `additional` is a dict, not a model, so it isn't walked: it is searched one key at a time.
_ADDITIONAL = "additional"


def _unwrap_optional(annotation: Any) -> Any:
    """`X | None` -> `X`. Any other annotation is returned unchanged."""
    if get_origin(annotation) in (Union, types.UnionType):
        rest = [arg for arg in get_args(annotation) if arg is not type(None)]
        if len(rest) == 1:
            return rest[0]
    return annotation


def _walk(
    model: type[BaseModel], path: str, json_path: str, in_list: bool, out: dict[str, SearchField]
) -> None:
    """Add every leaf below `model` to `out`. Calls itself for each model inside a model."""
    for name, info in model.model_fields.items():
        if not path and name == _ADDITIONAL:
            continue
        field_path = f"{path}.{name}" if path else name
        field_json = f"{json_path}.{name}"
        annotation = _unwrap_optional(info.annotation)
        field_in_list = in_list
        if get_origin(annotation) is list:
            # A list level: the JSON path gets "[*]" (every item) and the field is "any value".
            (annotation,) = get_args(annotation)
            field_json += "[*]"
            field_in_list = True
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            _walk(annotation, field_path, field_json, field_in_list, out)
            continue
        out[field_path] = _leaf(annotation, field_path, field_json, field_in_list)


def _leaf(annotation: Any, path: str, json_path: str, in_list: bool) -> SearchField:
    column = _COLUMNS.get(path)
    if isinstance(annotation, type) and issubclass(annotation, StrEnum):
        allowed = frozenset(member.value for member in annotation)
        return SearchField(path, Kind.FIXED, in_list, json_path, column, values=allowed)
    kind = _KINDS.get(annotation)
    if kind is None:
        raise TypeError(f"the search field map does not know the type of {path}: {annotation!r}")
    return SearchField(path, kind, in_list, json_path, column)


def build_fields(root: type[BaseModel]) -> dict[str, SearchField]:
    """Walk `root` and return every leaf path, plus `.seconds` for each timestamp."""
    found: dict[str, SearchField] = {}
    _walk(root, "", "$", False, found)
    # Don, 2026-12-10 (as SecOps): a timestamp can be compared as whole seconds since 1970. The
    # bare timestamp stays in the map so the search can say "use .seconds" when it is compared.
    for field in list(found.values()):
        if field.kind is Kind.TIMESTAMP:
            path = f"{field.path}.seconds"
            found[path] = SearchField(
                path, Kind.NUMBER, field.in_list, field.json_path, field.column, seconds=True
            )
    return found


# MappingProxyType is a read-only view of a dict: `FIELDS["x"] = ...` raises TypeError, so no code
# can change the map after import.
FIELDS: types.MappingProxyType[str, SearchField] = types.MappingProxyType(build_fields(UdmEvent))

# P11-fix (2026-12-13): an `additional` key may hold any character but a quote, a backslash or a
# control character, so every key the parsers write can be hunted: Defender's `Threat Name`, a
# clash kept as `NAME#2`. Those three are the only ones that could end or bend the quoted JSON path;
# inside the quotes DuckDB reads every other character as itself (tests/test_search_fields.py), and
# the path reaches the SQL as a `?` value, never as SQL text. [\x00-\x1f\x7f-\x9f] are the
# control characters (C0, DEL and C1), spelled out.
_ADDITIONAL_KEY = re.compile(r'[^"\\\x00-\x1f\x7f-\x9f]{1,128}')
# Label keys (Phase 8) come from the asset CSV and keep the first rule: letters, digits, _ . : - @.
# The ranges are spelled out (A-Z, not \w), so only the English letters and digits match.
_LABEL_KEY = re.compile(r"[A-Za-z0-9_.:@-]{1,128}")


def additional_field(key: str) -> SearchField:
    """The entry for `additional.fields["key"]`: always text, read from `$.additional."key"`."""
    if not _ADDITIONAL_KEY.fullmatch(key):
        raise UnknownField(
            f"additional.fields key {key!r} can't be searched: use 1 to 128 characters, "
            'none of them " or \\ or a control character'
        )
    return SearchField(
        path=f'additional.fields["{key}"]',
        kind=Kind.TEXT,
        in_list=False,
        json_path=f'$.additional."{key}"',
    )


# The label lists that take a ["key"] (Phase 8, Block 8.1a), one per noun, found in the map itself:
# every path ending in `.asset.attribute.labels.key`, without the `.key`.
_LABEL_KEY_LEAF = ".asset.attribute.labels.key"
LABEL_LISTS = frozenset(
    path.removesuffix(".key") for path in FIELDS if path.endswith(_LABEL_KEY_LEAF)
)


def label_field(labels_path: str, key: str) -> SearchField:
    """The entry for `<noun>.asset.attribute.labels["key"]`: every value of a label with that key.

    A list of text, so "any value matches". The key goes to the SQL as a `?` value like any other;
    it is still held to the first key rule (`_LABEL_KEY`), so a typo such as a space gets a clear
    message.
    """
    if labels_path not in LABEL_LISTS:
        raise UnknownField(f"{labels_path} has no labels")
    if not _LABEL_KEY.fullmatch(key):
        raise UnknownField(
            f"labels key {key!r} can't be searched: use 1 to 128 letters, digits or _ . : - @"
        )
    return SearchField(
        path=f'{labels_path}["{key}"]',
        kind=Kind.TEXT,
        in_list=True,
        json_path=f"$.{labels_path}",
        label_key=key,
    )


def find_field(path: str) -> SearchField:
    """The entry for `path`, or `UnknownField` with a hint about what to write instead."""
    field = FIELDS.get(path)
    if field is not None:
        return field
    if path == _ADDITIONAL:
        raise UnknownField('unknown field additional; write additional.fields["key"]')
    # difflib finds the known path that looks most like the typed one (0.6 = at least 60% alike).
    close = difflib.get_close_matches(path, FIELDS.keys(), n=1, cutoff=0.6)
    if close:
        raise UnknownField(f"unknown field {path}; did you mean {close[0]}?")
    raise UnknownField(f"unknown field {path}")
