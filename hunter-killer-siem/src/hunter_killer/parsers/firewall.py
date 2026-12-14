"""`firewall_fields`: Windows Defender Firewall rule and setting events (Phase 12, Block 12.1).

Rules: docs/log-sources.md, "Windows Defender Firewall". In short:

- One channel, `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall`; the event ID
  picks the type (`TYPES`). Windows 10 and Server 2019 write 2004/2005/2006; Windows 11 and
  Server 2022 write 2071 or 2097 (added), 2073 or 2099 (changed), 2052 (deleted) for the same.
- The rule is the target: `RuleName` -> `target.resource.name`, its type `FIREWALL_RULE`. `RuleId`
  (a GUID) stays in `additional["RuleId"]`: our UDM subset has no resource ID field.
- Who changed it is the principal: `ModifyingUser` (a SID) -> `principal.user.windows_sid`,
  `ModifyingApplication` -> `principal.process.file.full_path`.
- The rule's own settings (`Action` 2 block / 3 allow, `Direction`, `LocalPorts`...) describe the
  rule, not what happened, so they stay in `additional` under their own names for a hunt to read.
- Like `defender.py` this is a sub-parser: it fills the UDM dict and marks what it used.
"""

from typing import Any

from hunter_killer.parsers.winfields import put, text, use
from hunter_killer.udm import EventType, ResourceType

FIREWALL_CHANNEL = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"

# Event ID -> event type (log-sources.md). Any other ID: GENERIC_EVENT.
TYPES: dict[int, EventType] = {
    2004: EventType.SETTING_CREATION,  # a rule was added
    2071: EventType.SETTING_CREATION,
    2097: EventType.SETTING_CREATION,
    2005: EventType.SETTING_MODIFICATION,  # a rule was changed
    2073: EventType.SETTING_MODIFICATION,
    2099: EventType.SETTING_MODIFICATION,
    2006: EventType.SETTING_DELETION,  # a rule was deleted
    2052: EventType.SETTING_DELETION,
    2033: EventType.SETTING_DELETION,  # every rule was deleted
    2059: EventType.SETTING_DELETION,
    2002: EventType.SETTING_MODIFICATION,  # a firewall setting changed
    2003: EventType.SETTING_MODIFICATION,  # a profile setting changed
    2082: EventType.SETTING_MODIFICATION,
    2083: EventType.SETTING_MODIFICATION,
    2010: EventType.STATUS_UPDATE,  # the network profile changed on an interface
}
SID_PREFIX = "S-"  # `ModifyingUser` is a SID; anything else stays in `additional`


def firewall_fields(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """Fill `fields` (the UDM dict being built) from one Firewall `record`; mark what was used."""
    fields["metadata"]["event_type"] = TYPES.get(event_id, EventType.GENERIC_EVENT)
    put(fields, "principal", "hostname", text(record, "Hostname"))
    sid = text(record, "ModifyingUser")
    if sid is not None and sid.startswith(SID_PREFIX):
        put(fields, "principal", "user", "windows_sid", use(record, used, "ModifyingUser"))
    app = use(record, used, "ModifyingApplication")
    put(fields, "principal", "process", "file", "full_path", app)
    name = use(record, used, "RuleName")
    if name is not None:
        put(fields, "target", "resource", "name", name)
        put(fields, "target", "resource", "resource_type", ResourceType.FIREWALL_RULE)
