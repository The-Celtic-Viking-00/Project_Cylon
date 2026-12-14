"""`rdp_fields`: Remote Desktop sessions and logins into UDM (Phase 10, Block 10.8).

Rules: docs/log-sources.md, "Remote Desktop, DNS client, and every other Windows event". In short:

- Two channels: TerminalServices-LocalSessionManager (sessions: 21 and 25 logons, 23 and 24 logoffs,
  22, 32, 39, 40, 41 other session events) and TerminalServices-RemoteConnectionManager (1149, a
  user passed network authentication). Any other ID never comes here: `winevtlog.py` keeps it a
  generic event.
- The mapped IDs have the login shape of 4624: the machine logged into is `target.hostname`, the
  user `target.user`, and the address it came from `principal.ip`.
- `Address` can be `LOCAL` (the console): only a real IP address becomes `principal.ip`; any other
  text stays in `additional`, so the event is never refused for it.
"""

import ipaddress
from typing import Any

from hunter_killer.parsers.common import ZONE_KEY, split_zone
from hunter_killer.parsers.winfields import put, text, unmapped, use, user
from hunter_killer.udm import Action, AuthType, EventType, Mechanism

SESSIONS = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
CONNECTIONS = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
# (channel, event ID) -> event type (log-sources.md). Others: GENERIC_EVENT.
TYPES: dict[tuple[str, int], EventType] = {
    (SESSIONS, 21): EventType.USER_LOGIN,
    (SESSIONS, 25): EventType.USER_LOGIN,
    (SESSIONS, 23): EventType.USER_LOGOUT,
    (SESSIONS, 24): EventType.USER_LOGOUT,
    (SESSIONS, 22): EventType.USER_UNCATEGORIZED,
    (SESSIONS, 32): EventType.USER_UNCATEGORIZED,
    (SESSIONS, 39): EventType.USER_UNCATEGORIZED,
    (SESSIONS, 40): EventType.USER_UNCATEGORIZED,
    (SESSIONS, 41): EventType.USER_UNCATEGORIZED,
    (CONNECTIONS, 1149): EventType.USER_LOGIN,
}
AUTHENTICATED = 1149  # its user, domain and address are Param1, Param2, Param3


def rdp_fields(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """Fill `fields` (the UDM dict being built) from one Remote Desktop `record` whose
    (channel, event ID) is in `TYPES`; mark what was used."""
    channel = text(record, "Channel") or ""
    event_type = TYPES[(channel, event_id)]  # winevtlog.py sends only the IDs in TYPES
    fields["metadata"]["event_type"] = event_type
    put(fields, "target", "hostname", text(record, "Hostname"))
    if channel == CONNECTIONS:
        name = use(record, used, "Param1")
        put(fields, "target", "user", "userid", name)
        if name is not None:  # a domain belongs to its user (as in security.py)
            put(fields, "target", "administrative_domain", use(record, used, "Param2"))
        _source(record, used, fields, "Param3")
    else:
        user(fields, "target", use(record, used, "User"))
        _source(record, used, fields, "Address")
    if event_type is EventType.USER_LOGIN:  # 21, 25 and 1149 all say it succeeded
        fields["security_result"] = [{"action": [Action.ALLOW]}]
        fields["extensions"] = {
            "auth": {
                "type": AuthType.AUTHTYPE_UNSPECIFIED,
                "mechanism": [Mechanism.REMOTE_INTERACTIVE],
            }
        }


def _source(record: dict[str, Any], used: set[str], fields: dict[str, Any], name: str) -> None:
    """An IP address -> `principal.ip` (mapped, zone kept); other text stays in `additional`."""
    value = text(record, name)
    if value is None:
        return
    address, zone = split_zone(value)
    try:
        ipaddress.ip_address(address)
    except ValueError:  # LOCAL, a name, or a broken address: kept as it is
        return
    used.add(name)
    put(fields, "principal", "ip", [unmapped(address)])
    put(fields, "additional", ZONE_KEY, zone)
