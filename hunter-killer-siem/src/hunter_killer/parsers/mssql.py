"""`mssql_fields`: SQL Server logins into UDM (Phase 13, Block 13.13).

Rules: docs/log-sources.md, "Web access logs and SQL Server logins". In short:

- SQL Server writes its logins to the Windows `Application` channel, under its own provider:
  `MSSQLSERVER` (the default instance) or `MSSQL$<instance>` (a named one, such as SQL01's
  `MSSQL$SQLEXPRESS`). 18453 and 18454 are logins that worked (Windows and SQL Server
  authentication), 18456 is one that failed. Any other ID never comes here: `winevtlog.py` keeps
  it a generic event.
- They have the login shape of 4624: the server is `target.hostname`, the login `target.user`, and
  the address it came from `principal.ip`.
- The values are unnamed `<Data>` items, kept as one list under `Data` (`eventxml._event_data`):
  the login name first, then ` Reason: ...` (18456 only) and ` [CLIENT: ...]`. `Data` is marked
  used only when every item was read, so a SQL Server version that writes another item keeps the
  whole list in `additional`.

Why a module of its own: like `rdp.py`, `winevtlog.py` only routes the event here.
"""

import ipaddress
import re
from typing import Any

from hunter_killer.parsers.common import ZONE_KEY, split_zone
from hunter_killer.parsers.winfields import put, text, unmapped, user
from hunter_killer.udm import Action, AuthType, EventType, Mechanism

APPLICATION = "Application"
# The default instance, or `MSSQL$` and an instance name (at most 16 letters, digits, `_` or `$`).
_PROVIDER = re.compile(r"MSSQLSERVER|MSSQL\$[A-Za-z0-9_$]{1,16}", re.ASCII)
WINDOWS_LOGIN, SQL_LOGIN, FAILED_LOGIN = 18453, 18454, 18456
LOGIN_IDS = frozenset({WINDOWS_LOGIN, SQL_LOGIN, FAILED_LOGIN})
_REASON = re.compile(r" *Reason: (?P<reason>.*)", re.DOTALL)
_CLIENT = re.compile(r" *\[CLIENT: (?P<client>[^\]]*)\]")


def is_sql_login(record: dict[str, Any], event_id: int) -> bool:
    """True for a login event (18453, 18454, 18456) of a SQL Server instance."""
    provider = text(record, "SourceName") or text(record, "ProviderName") or ""
    return (
        text(record, "Channel") == APPLICATION
        and event_id in LOGIN_IDS
        and _PROVIDER.fullmatch(provider) is not None
    )


def mssql_fields(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """Fill `fields` (the UDM dict being built) from one SQL Server login `record` (one that
    `is_sql_login` accepted); mark what was used."""
    fields["metadata"]["event_type"] = EventType.USER_LOGIN
    put(fields, "target", "hostname", text(record, "Hostname"))
    put(fields, "target", "application", text(record, "SourceName") or text(record, "ProviderName"))
    action = Action.BLOCK if event_id == FAILED_LOGIN else Action.ALLOW
    result: dict[str, Any] = {"action": [action]}
    fields["security_result"] = [result]
    auth: dict[str, Any] = {"type": AuthType.AUTHTYPE_UNSPECIFIED}
    if event_id == SQL_LOGIN:
        auth["mechanism"] = [Mechanism.USERNAME_PASSWORD]
    fields["extensions"] = {"auth": auth}
    # The header's SID is the Windows account that logged in (none for a SQL Server login).
    if (sid := text(record, "UserID")) is not None:
        put(fields, "target", "user", "windows_sid", sid)
        used.add("UserID")
    items = record.get("Data")
    if isinstance(items, str):  # one unnamed item is stored as text, not a list
        items = [items]
    if not isinstance(items, list) or not items:
        return
    if all(_item(fields, result, index, item) for index, item in enumerate(items)):
        used.add("Data")


def _item(fields: dict[str, Any], result: dict[str, Any], index: int, item: object) -> bool:
    """Map one Data item; False when it is not one this module knows (it stays in `additional`).
    Each item is mapped even after an unknown one, so a hunt still finds the login."""
    if not isinstance(item, str):
        return False
    if index == 0:  # the login: `DOMAIN\name` (Windows) or a SQL Server login name
        user(fields, "target", item or None)
        return True
    if reason := _REASON.fullmatch(item):
        result["description"] = reason["reason"]
        return True
    if client := _CLIENT.fullmatch(item):
        _client(fields, client["client"])
        return True
    return False


def _client(fields: dict[str, Any], value: str) -> None:
    """An IP address -> `principal.ip` (mapped, zone kept apart, as in rdp.py); any other text
    (`<local machine>`, a name) -> `additional["sql_client"]`."""
    address, zone = split_zone(value)
    try:
        ipaddress.ip_address(address)
    except ValueError:
        put(fields, "additional", "sql_client", value or None)
        return
    put(fields, "principal", "ip", [unmapped(address)])
    put(fields, "additional", ZONE_KEY, zone)
