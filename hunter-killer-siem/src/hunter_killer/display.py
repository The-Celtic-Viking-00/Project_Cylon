"""How stored log text is shown to a person: shared by the command line and the pages (Block 6.4).

Rules: docs/architecture.md, "Search results" and "API (Phase 6)".

Stored text is hostile. Escaping for HTML (Jinja's autoescape) stops markup, but not characters
that change how text *looks*: an ESC that recolours a terminal, or a RIGHT-TO-LEFT OVERRIDE
(U+202E) that makes `evil\\u202egpj.exe` read as `evilexe.jpg`. So every unprintable character is
written as a visible escape, the same way on the command line and on the pages.

- `printable(text)`: unprintable characters as `\\x1b`, `\\u202e`, `\\U0001f600`-style escapes.
- `visible(value)`: `printable`, after doubling every backslash, so a stored backslash-x-1-b
  (four characters) can never pass for an escaped ESC.
- `SUMMARY` and `summary(event)`: the fields on one search result line (or table row).
- `flatten(event)`: every value of an event under its UDM path, for the event page.

Moved from cli.py in Block 6.4; this docstring is the module contract.
"""

from __future__ import annotations

from typing import Any

from hunter_killer.udm import UdmEvent

# The fields shown on each search result, as UDM paths, in this order (docs/architecture.md).
SUMMARY = (
    "principal.hostname",
    "principal.ip",
    "principal.user.userid",
    "target.hostname",
    "target.ip",
    "target.user.userid",
    "target.application",
    "security_result.action",
)

# The event page's groups, in this order: the UDM nouns first (docs/build-plan.md, Block 6.4).
GROUPS = (
    "metadata",
    "principal",
    "target",
    "src",
    "observer",
    "network",
    "security_result",
    "extensions",
    "additional",
)


def printable(text: str) -> str:
    """`text` with every unprintable character written as a visible escape such as \\x1b."""
    out = []
    for ch in text:
        if ch.isprintable():  # False for control characters, direction marks, line breaks
            out.append(ch)
        else:
            code = ord(ch)  # the character's number: ESC is 27, which is 1b in hexadecimal
            if code <= 0xFF:
                out.append(f"\\x{code:02x}")
            elif code <= 0xFFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(f"\\U{code:08x}")
    return "".join(out)


def visible(value: object) -> str:
    """One stored value as a person should see it: backslashes doubled, then `printable`."""
    return printable(str(value).replace("\\", "\\\\"))


def summary(event: UdmEvent) -> list[list[str]]:
    """The values of each `SUMMARY` field, in the same order. A missing field gives []."""
    p, t = event.principal, event.target
    # dict.fromkeys keeps the first of each repeated action, in order.
    actions = dict.fromkeys(a.value for result in event.security_result for a in result.action)
    return [
        [p.hostname] if p.hostname is not None else [],
        [str(ip) for ip in p.ip],
        [p.user.userid] if p.user is not None and p.user.userid is not None else [],
        [t.hostname] if t.hostname is not None else [],
        [str(ip) for ip in t.ip],
        [t.user.userid] if t.user is not None and t.user.userid is not None else [],
        [t.application] if t.application is not None else [],
        list(actions),
    ]


def flatten(event: UdmEvent) -> list[tuple[str, list[tuple[str, str]]]]:
    """Every value of `event` as (UDM path, value text), grouped by top-level noun.

    A repeated field (a list) gives one row per value under the same path, as UDM Search treats
    it ("any value"). Lists of objects, such as `security_result`, are walked the same way. A
    top-level key outside `GROUPS` gets its own group at the end, so nothing is ever hidden.
    """
    # mode="json": plain values (times and IPs as text); exclude_none: leave out empty fields.
    data = event.model_dump(mode="json", exclude_none=True)
    order = [name for name in GROUPS if name in data] + sorted(set(data) - set(GROUPS))
    groups = []
    for name in order:
        rows: list[tuple[str, str]] = []
        _walk(name, data[name], rows)
        if rows:
            groups.append((name, rows))
    return groups


def _walk(path: str, value: Any, rows: list[tuple[str, str]]) -> None:
    if isinstance(value, dict):
        for key, inner in value.items():
            _walk(f"{path}.{key}", inner, rows)
    elif isinstance(value, list):
        for inner in value:
            _walk(path, inner, rows)
    elif isinstance(value, bool):  # before numbers: True is also an int in Python
        rows.append((path, "true" if value else "false"))
    else:
        rows.append((path, str(value)))
