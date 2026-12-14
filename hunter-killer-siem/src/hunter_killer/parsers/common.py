"""Helpers every parser shares: the three common metadata fields, and building the event.

Rules (docs/architecture.md, "Hand-off between ingest and parsers"; Block 0 decision 4,
Don 2026-12-08; build-plan.md, Block 7a.1):

- `base_metadata(raw)` fills `metadata.id`, `metadata.log_type` and
  `metadata.ingested_timestamp`, all from the `RawLog`. The ID is always made with
  `make_event_id`, so no parser can get the recipe wrong. The ingested time is the file's
  received time (one per file), not "now", so reading the same file again gives equal events.
- `to_event(raw, fields)` adds those three to a parser's fields and builds the `UdmEvent`.
  If pydantic refuses the fields (a value that does not fit UDM, such as "not-an-ip" in
  `principal.ip`), the record can't be parsed: `ParseError`, whose reason names the field but
  never quotes the value (hostile input can be huge or hold secrets). Every other error is a
  parser bug and passes through unchanged, so it is seen.
- `split_zone(text)` cuts the zone off a link-local IPv6 address (`fe80::1%eth0`), so both
  parsers can keep the address in `principal.ip` and the zone in `additional` (P3-fix).
- `PARSERS` maps each log type to its parse function. Parsers add themselves (from Block 7a.2);
  the runner (Block 9) picks one by the inbox folder's log type.
"""

from collections.abc import Callable
from ipaddress import IPv6Address
from typing import Any

from pydantic import ValidationError

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.errors import ParseError
from hunter_killer.udm import LogType, UdmEvent, make_event_id

# A type alias: a name for a longer type. `Callable[[RawLog], list[UdmEvent]]` means
# "a function that takes one RawLog and returns a list of UdmEvents" (0 or 1 in Phase 3).
Parser = Callable[[RawLog], list[UdmEvent]]

PARSERS: dict[LogType, Parser] = {}

# Where a parser keeps the zone that `split_zone` cut off (P3-fix, Don 2026-12-11, choice B).
ZONE_KEY = "principal_ip_zone"

_SHARED = ("id", "log_type", "ingested_timestamp")


def base_metadata(raw: RawLog) -> dict[str, Any]:
    """The three metadata fields every event takes from its RawLog."""
    return {
        "id": make_event_id(raw.log_type, raw.text, raw.occurrence),
        "log_type": raw.log_type,
        "ingested_timestamp": raw.received_at,
    }


def to_event(raw: RawLog, fields: dict[str, Any]) -> UdmEvent:
    """Build one `UdmEvent` from a parser's `fields` plus the shared metadata.

    `fields` uses the UDM names as keys, for example
    {"metadata": {"event_type": ..., "event_timestamp": ...}, "principal": {"hostname": "web1"}}.
    It is not changed.
    """
    given = fields.get("metadata", {})
    for key in _SHARED:
        if key in given:
            # A parser that sets one of these has a bug: ValueError, not ParseError.
            raise ValueError(f"metadata.{key} is filled by base_metadata; a parser must not set it")
    # `{**a, **b}` makes a NEW dict holding a's items, then b's. The caller's dicts are untouched.
    data = {**fields, "metadata": {**given, **base_metadata(raw)}}
    try:
        return UdmEvent.model_validate(data)  # pydantic checks every field against the model
    except ValidationError as exc:
        raise ParseError(_reason(exc)) from exc


def _reason(exc: ValidationError) -> str:
    """A short reason from pydantic's error list: where the first problem is, and what it is.

    Example: "event does not fit UDM: principal.ip.0: value is not a valid IPv4 or IPv6 address"
    """
    problems = exc.errors(include_input=False)  # leave out the bad value itself
    first = problems[0]
    # `loc` is the path to the field, such as ("principal", "ip", 0); join it with dots.
    where = ".".join(str(part) for part in first["loc"])
    reason = f"event does not fit UDM: {where}: {first['msg']}"
    if len(problems) > 1:
        reason += f" (and {len(problems) - 1} more)"
    return reason


def split_zone(text: str) -> tuple[str, str | None]:
    """Split a link-local IPv6 address from its zone: "fe80::1%eth0" -> ("fe80::1", "eth0").

    The zone (after `%`) names the network card the address was seen on, and only means something
    on that one machine. UDM's `ip` fields refuse it (P1-fix), so before P3-fix a login from such
    an address was a parse error, hidden from login hunts. Anything that is not an IPv6 address
    with a non-empty zone comes back unchanged, with None.
    """
    # partition splits at the FIRST "%": (before, "%", after), or (text, "", "") if there is none.
    address, mark, zone = text.partition("%")
    if not mark or not zone:
        return text, None
    try:
        IPv6Address(address)  # raises ValueError if the part before "%" is not an IPv6 address
    except ValueError:
        return text, None
    return address, zone
