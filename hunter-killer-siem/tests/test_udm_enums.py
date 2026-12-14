"""Tests that every fixed list in the code matches `docs/udm-subset.md` exactly.

Why read the doc from a test?
-----------------------------
The doc is the plan, and the code must follow it. If someone adds a value to one side only,
search and rules would quietly disagree with the doc. This test catches that the moment it
happens, whichever side changed.
"""

import re
from enum import StrEnum
from pathlib import Path

import pytest

from hunter_killer.udm import enums

# `Path(__file__)` is this test file. `.parents[1]` is the folder above `tests/`: the project root.
DOC = Path(__file__).parents[1] / "docs" / "udm-subset.md"

# Which Python class holds the fixed list for each UDM field in the doc's "Allowed values" table.
# The class names follow Google's own UDM type names.
FIELD_TO_CLASS = {
    "metadata.event_type": "EventType",
    "metadata.log_type": "LogType",
    "security_result.action": "Action",
    "security_result.severity": "Severity",
    "extensions.auth.type": "AuthType",
    "extensions.auth.mechanism": "Mechanism",
    "network.ip_protocol": "IpProtocol",
    "network.direction": "Direction",
    "network.application_protocol": "ApplicationProtocol",
    "resource.resource_type": "ResourceType",
}

# A fixed value in the doc is written in backticks, in capitals: `USER_LOGIN`.
# The pattern ignores lowercase backticked text such as `docs/log-sources.md`.
VALUE = re.compile(r"`([A-Z][A-Z0-9_]*)`")
# One table row whose first cell is a backticked field name: | `field.name` | ... |
ROW = re.compile(r"^\|\s*`([a-z_.]+)`\s*\|(.*)\|\s*$")


def _section(text: str, heading: str) -> str:
    """Return the doc text from `heading` up to the next heading of the same level."""
    start = text.index(heading)
    end = text.find("\n## ", start + len(heading))
    return text[start:] if end == -1 else text[start:end]


def _doc_lists() -> dict[str, set[str]]:
    """Read every fixed list from the doc, as {field name: set of allowed values}."""
    text = DOC.read_text(encoding="utf-8")

    # Event types live in their own table; its first column holds one value per row.
    event_types = {
        m.group(1)
        for line in _section(text, "## Event types").splitlines()
        if (m := re.match(r"^\|\s*`([A-Z][A-Z0-9_]*)`\s*\|", line))
    }

    lists: dict[str, set[str]] = {}
    for line in _section(text, "## Allowed values for every fixed list").splitlines():
        if m := ROW.match(line):
            field, values = m.group(1), m.group(2)
            lists[field] = set(VALUE.findall(values))
    # That table's event_type row points back to the event type table instead of listing values.
    lists["metadata.event_type"] = event_types
    return lists


def test_doc_lists_every_field_we_map() -> None:
    """Every list in the doc has a Python class, and we map no field the doc does not list."""
    assert set(_doc_lists()) == set(FIELD_TO_CLASS)


def test_doc_has_52_event_types() -> None:
    """The doc says 'These 52 values are the whole allowed list'. Guard the reader itself.

    Eleven since Phase 1; five more for WINEVTLOG (Phase 7, Block 7.4, 2026-12-12); 32 more for
    the lab sources (Phase 10, Block 10.1, 2026-12-13); three for firewall events (Block 12.1);
    NETWORK_HTTP for Suricata (Block 12.4).
    """
    assert len(_doc_lists()["metadata.event_type"]) == 52


@pytest.mark.parametrize("field", sorted(FIELD_TO_CLASS))
def test_fixed_list_matches_doc(field: str) -> None:
    """The Python class holds exactly the doc's values: none missing, none extra."""
    cls = getattr(enums, FIELD_TO_CLASS[field], None)
    assert cls is not None, f"no class {FIELD_TO_CLASS[field]} in udm/enums.py for {field}"
    assert issubclass(cls, StrEnum)
    code_values = {member.value for member in cls}
    doc_values = _doc_lists()[field]
    assert code_values == doc_values, (
        f"{field}: missing in code {sorted(doc_values - code_values)}, "
        f"not in doc {sorted(code_values - doc_values)}"
    )


@pytest.mark.parametrize("field", sorted(FIELD_TO_CLASS))
def test_member_names_equal_values(field: str) -> None:
    """`Severity.HIGH` must be the text "HIGH", so code and stored data read the same."""
    cls = getattr(enums, FIELD_TO_CLASS[field])
    assert all(member.name == member.value for member in cls)
