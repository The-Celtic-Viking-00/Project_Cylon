"""Turn one event into one `events` row, following the storage rules in `docs/architecture.md`.

`event_row()` is a plain function: no database, no SQL. `write()` (Block 4) calls it for each record
and inserts the result. The rules it keeps (settled in Phase 2, Block 0):

- **Lists are never None.** `principal_ip`, `target_ip` and `action` are `[]` when empty, because a
  NULL list would make `NOT field = "x"` searches drop events that lack the field.
- **IPs are `str(ip)`.** IPv4 as dotted digits, IPv6 lowercase and shortened (`2001:db8::1`), so a
  search always compares one form with one form.
- **`action` comes from every `security_result` entry**, in order, with repeats removed.
- **The whole event is kept as `model_dump_json()`**, which reads back into an identical event.

Values are otherwise passed through unchanged: storage keeps what the parser made.

Block P2-fix (Phase 2 security review, 2026-12-11): an event holding a lone surrogate (half of a
two-part Unicode character, which UTF-8 can't hold) is refused when its StoredEvent is made. Left
in, it either broke the write half-way (in a value) or was silently changed (in an `additional`
key). `record_index` fits the INTEGER column.
"""

import re
from ipaddress import IPv4Address, IPv6Address
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, InstanceOf, model_validator

from hunter_killer.storage.runs import INT_MAX
from hunter_killer.udm import UdmEvent

# The `events` columns in table order (storage.schema). A test compares this with the real table,
# so the two cannot drift apart. `write()` uses it to build its INSERT.
EVENT_COLUMNS = (
    "event_id",
    "event_timestamp",
    "ingested_timestamp",
    "log_type",
    "event_type",
    "product_event_type",
    "principal_hostname",
    "target_hostname",
    "principal_ip",
    "target_ip",
    "principal_userid",
    "target_userid",
    "action",
    "source_file",
    "record_index",
    "event",
)


class StoredEvent(BaseModel):
    """An event plus where it came from. `source_file` and `record_index` are storage columns,
    not UDM fields (the event model has no place for them); `reprocess` uses them."""

    # extra="forbid": a misspelled field is an error. frozen=True: a record cannot be changed
    # after it is made, so the row always matches what was checked here.
    model_config = ConfigDict(extra="forbid", frozen=True)

    # InstanceOf: only a real UdmEvent (already checked by Phase 1's model), never a dict that
    # pydantic would quietly turn into one. It keeps the same object and does not check it again.
    # (Field(strict=True) does NOT do this for a model-type field: a test caught that.)
    event: InstanceOf[UdmEvent]
    # The archived file name, such as "3f9a…_auth.log.gz". Never empty.
    source_file: str = Field(strict=True, min_length=1)
    # The record's position in the file, counted from 1. strict=True refuses True and "3".
    record_index: int = Field(strict=True, ge=1, le=INT_MAX)

    @model_validator(mode="after")
    def _no_lone_surrogate(self) -> Self:
        # model_dump() turns the event into plain dicts, lists and values, so one walk sees every
        # key and every text value, wherever it is.
        where = _lone_surrogate(self.event.model_dump(), "event")
        if where is not None:
            raise ValueError(
                f"{where} holds a lone surrogate (not valid Unicode), so it can't be stored"
            )
        return self


# Any surrogate code point (U+D800 to U+DFFF). In a Python str they are always lone: a real two-part
# character is one code point. chr() builds them, because typed escapes get turned into the real
# characters by the editing tools.
_SURROGATE = re.compile(f"[{chr(0xD800)}-{chr(0xDFFF)}]")


def _lone_surrogate(value: object, path: str) -> str | None:
    """The path of the first key or text value holding a lone surrogate, or None."""
    if isinstance(value, str):
        return path if _SURROGATE.search(value) else None
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and _SURROGATE.search(key):
                return f"a key in {path}"
            found = _lone_surrogate(item, f"{path}.{key}")
            if found is not None:
                return found
    if isinstance(value, list):
        for position, item in enumerate(value):
            found = _lone_surrogate(item, f"{path}[{position}]")
            if found is not None:
                return found
    return None


def _ips(ips: list[IPv4Address | IPv6Address]) -> list[str]:
    """IP addresses as text. str() gives the one standard form (IPv6 lowercase and shortened)."""
    return [str(ip) for ip in ips]


def _actions(event: UdmEvent) -> list[str]:
    """Every action from every security_result entry, first-seen order, no repeats.

    A dict keeps insertion order and its keys are unique, so dict.fromkeys() removes repeats
    while keeping the order the actions first appeared in.
    """
    every = [action.value for result in event.security_result for action in result.action]
    return list(dict.fromkeys(every))


def event_row(record: StoredEvent) -> tuple[object, ...]:
    """One value per column, in EVENT_COLUMNS order. Fixed lists go in as plain text (`.value`)."""
    e = record.event
    m = e.metadata
    return (
        m.id,
        m.event_timestamp,
        m.ingested_timestamp,
        m.log_type.value,
        m.event_type.value,
        m.product_event_type,
        e.principal.hostname,
        e.target.hostname,
        _ips(e.principal.ip),
        _ips(e.target.ip),
        e.principal.user.userid if e.principal.user else None,
        e.target.user.userid if e.target.user else None,
        _actions(e),
        record.source_file,
        record.record_index,
        e.model_dump_json(),
    )
