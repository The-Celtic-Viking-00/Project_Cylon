"""Helpers that read a flat Windows field dict (Phase 10, Block 10.2).

An event from Windows, whether an NXLog JSON line or event XML (`ingest/eventxml.py`), reaches a
parser as one flat dict: `{"EventID": "1", "Image": "C:\\...", ...}`. These helpers read it the
same way for `parsers/winevtlog.py` and its sub-parsers (`parsers/sysmon.py`, and later blocks),
so the rules live in one place (docs/architecture.md, "Sub-parsers"):

- `-` and empty text are Windows' "no value": `text` gives None for them, and `leftover` leaves
  them out of `additional`.
- A value of the wrong kind is a `ParseError` whose reason names the field but never quotes it
  (hostile input can be huge, or hold secrets).
- `used` is the set of field names already turned into UDM fields; `leftover` puts every other
  field in `additional`, so nothing the event says is lost.

Why a module of its own: `winevtlog.py` imports its sub-parsers to hand events to them. If the
sub-parsers imported these helpers from `winevtlog.py`, each module would import the other (a
"circular import"), and Python can fail to load one of them. A third module both can import
breaks the circle.
"""

import ipaddress
import json
import re
from typing import Any

from hunter_killer.parsers.errors import ParseError

MISSING = "-"

# Plain digits 0-9 spelled out: \d would also match other scripts' digits (Arabic ١٢).
_DIGITS = re.compile(r"[0-9]{1,5}")
# A Windows process ID: `0x` and 1 to 16 hex digits (64 bits; Windows uses 32). The cap also keeps
# the decimal text short.
_HEX_PID = re.compile(r"0x([0-9a-fA-F]{1,16})")
# A decimal process ID: 1 to 10 plain digits (32 bits fit in 10).
_DECIMAL_PID = re.compile(r"[0-9]{1,10}")


def text(record: dict[str, Any], name: str) -> str | None:
    """A text field: None when missing, null, `-` or empty. A whole number is taken as its digits
    (NXLog writes some numbers unquoted); any other kind of value is a `ParseError`."""
    value = record.get(name)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, str | int):
        raise ParseError(f"{name} is not text")
    shown = str(value)
    return None if shown in {"", MISSING} else shown


def whole(record: dict[str, Any], name: str, most: int) -> int | None:
    """A whole number 0 to `most`, as a JSON number or plain digits; None when missing."""
    value = record.get(name)
    if value is None or value in ("", MISSING):  # a tuple: `in` compares, never hashes
        return None
    if isinstance(value, str) and _DIGITS.fullmatch(value):
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= most:
        raise ParseError(f"{name} is not a whole number from 0 to {most}")
    return value


def put(fields: dict[str, Any], *path_and_value: Any) -> None:  # noqa: ANN401
    """Set fields[a][b]...[z] = value, making the dicts on the way; do nothing for None."""
    *path, last, value = path_and_value
    if value is None:
        return
    here = fields
    for key in path:
        here = here.setdefault(key, {})
    here[last] = value


def use(record: dict[str, Any], used: set[str], name: str) -> str | None:
    """`text`, and mark the field as used, so it doesn't go to `additional` too."""
    used.add(name)
    return text(record, name)


def unmapped(address: str) -> str:
    """An IPv4-mapped IPv6 address (`::ffff:203.0.113.50`) as its IPv4 address; anything else as
    it is. Windows writes an IPv4 client this way on a dual-stack port, and an IPv4 hunt must find
    it (P7W-fix). A bad address is left for the UDM model to refuse with its usual reason."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return address
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return str(parsed.ipv4_mapped)
    return address


def leftover(record: dict[str, Any], used: set[str]) -> dict[str, str]:
    """Every field not used, as text, under its own name (null, `-` and "" left out)."""
    additional: dict[str, str] = {}
    for name, value in record.items():
        if name in used or value is None or value in ("", MISSING):
            continue
        additional[name] = (
            value
            if isinstance(value, str)
            else json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        )
    return additional


def hex_pid(record: dict[str, Any], used: set[str], name: str) -> str | None:
    """A hex process ID (`0x1a4`) as decimal text (`"420"`), the form UDM stores."""
    value = use(record, used, name)
    if value is None:
        return None
    match = _HEX_PID.fullmatch(value)
    if match is None:
        raise ParseError(f"{name} is not a process ID (0x and hex digits)")
    return str(int(match[1], 16))


def decimal_pid(record: dict[str, Any], used: set[str], name: str) -> str | None:
    """A decimal process ID (`4708`), checked: 1 to 10 plain digits."""
    value = use(record, used, name)
    if value is not None and not _DECIMAL_PID.fullmatch(value):
        raise ParseError(f"{name} is not a process ID (1 to 10 digits)")
    return value


def user(fields: dict[str, Any], noun: str, value: str | None) -> None:
    """`DOMAIN\\name` -> `<noun>.user.userid` = name, `<noun>.administrative_domain` = DOMAIN."""
    if value is None:
        return
    # rpartition cuts at the LAST "\": ("LAB", "\\", "alice"); with none: ("", "", "alice").
    domain, _, userid = value.rpartition("\\")
    put(fields, noun, "user", "userid", userid or None)
    put(fields, noun, "administrative_domain", domain or None)
