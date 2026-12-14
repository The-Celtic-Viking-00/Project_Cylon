"""Wazuh alerts: one `alerts.json` line in, one event's fields out (Phase 10, Block 10.11).

Rules: docs/log-sources.md, "Wazuh alerts". In short:

- `read_alert(text)` reads the JSON strictly (`ingest/strict_json.py`) and checks it is an alert;
  `alert_fields(alert, raw_text)` maps it to UDM fields (without the shared three metadata fields,
  which `to_event` adds).
- An alert is a finding about an event: most stay `GENERIC_EVENT` with the finding in
  `security_result`; Wazuh's login groups give `USER_LOGIN`, its file integrity alerts
  (`syscheck`) give the file types.
- Reached two ways: from `NIX_SYSTEM` when the program is `wazuh-alerts` (the lab's imfile tag)
  and the message starts with `{`, and from `inbox/WAZUH/` (`parse_wazuh`, log type `WAZUH`).

Every value not mapped stays in `additional` by its dotted path, so nothing the alert says is lost.
"""

import ipaddress
import json
from datetime import UTC, datetime
from typing import Any

from hunter_killer.ingest import RawLog
from hunter_killer.ingest.strict_json import StrictJsonError, as_written, loads_strict
from hunter_killer.parsers.common import PARSERS, ZONE_KEY, split_zone, to_event
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.flatten import MAX_NESTING, flatten
from hunter_killer.udm import Action, AuthType, EventType, LogType, Severity, UdmEvent

VENDOR = "Wazuh"
WAZUH_PROGRAMS = frozenset({"wazuh-alerts"})  # the tag the lab's rsyslog imfile gives alerts.json
MAX_LEVEL = 15

FAILED_GROUPS = frozenset({"authentication_failed", "invalid_login"})
SUCCESS_GROUP = "authentication_success"
FILE_EVENTS = {
    "added": EventType.FILE_CREATION,
    "modified": EventType.FILE_MODIFICATION,
    "deleted": EventType.FILE_DELETION,
}
HASHES = (("md5_after", "md5"), ("sha1_after", "sha1"), ("sha256_after", "sha256"))
# The top of each band of Wazuh rule levels, and its UDM severity (log-sources.md).
LEVELS = (
    (3, Severity.INFORMATIONAL),
    (6, Severity.LOW),
    (11, Severity.MEDIUM),
    (14, Severity.HIGH),
    (15, Severity.CRITICAL),
)


def read_alert(text: str) -> dict[str, Any]:
    """The alert in `text`: a JSON object with a `rule` object, or a `ParseError` saying why not."""
    try:
        alert = loads_strict(text)
    except StrictJsonError:  # the reason would quote a key: hostile text stays out of reasons
        raise ParseError(
            "alert is not strict JSON (a duplicate key, NaN, or nested too deeply)"
        ) from None
    except ValueError:  # not JSON at all; the message would quote the text, so it is left out
        raise ParseError("alert is not JSON") from None
    if not isinstance(alert, dict) or not isinstance(alert.get("rule"), dict):
        raise ParseError("not a Wazuh alert (no rule object)")
    try:
        # Plain UTF-8 encoding fails only on a lone surrogate (`\ud800`), which DuckDB refuses.
        json.dumps(alert, ensure_ascii=False, default=as_written).encode("utf-8")
    except UnicodeEncodeError:
        raise ParseError("alert holds text that is not valid Unicode (a lone surrogate)") from None
    return alert


def alert_fields(alert: dict[str, Any], raw_text: str) -> dict[str, Any]:
    """The UDM fields of one alert. `raw_text` is the description when there is no `full_log`."""
    flat = _flatten(alert)  # every value by its dotted path, as text
    used: set[str] = set()

    def take(path: str) -> str | None:
        """The text at `path`, marked as mapped (so it leaves `additional`)."""
        value = flat.get(path)
        if value is not None:
            used.add(path)
        return value

    groups = _groups(alert, used)
    result: dict[str, Any] = {"category_details": groups}
    event_type = EventType.GENERIC_EVENT
    if FAILED_GROUPS.intersection(groups):
        event_type, result["action"] = EventType.USER_LOGIN, [Action.BLOCK]
    elif SUCCESS_GROUP in groups:
        event_type, result["action"] = EventType.USER_LOGIN, [Action.ALLOW]
    elif "syscheck" in groups and (change := FILE_EVENTS.get(flat.get("syscheck.event", ""))):
        event_type = change
        used.add("syscheck.event")
    if (rule_id := take("rule.id")) is not None:
        result["rule_id"] = rule_id
    if (summary := take("rule.description")) is not None:
        result["summary"] = summary
    if (severity := _severity(alert["rule"].get("level"))) is not None:
        result["severity"] = severity
        used.add("rule.level")

    principal: dict[str, Any] = {}
    target: dict[str, Any] = {}
    login = event_type is EventType.USER_LOGIN
    _source(flat, used, principal)
    # The watched host: logins happen on it, and an alert with a source address is about
    # something that came to it. Otherwise it is the one that did what the alert is about.
    watched = target if login or "ip" in principal else principal
    if (name := take("agent.name")) is not None:
        watched["hostname"] = name
    if (agent_ip := _address(flat.get("agent.ip"))) is not None:
        watched.setdefault("ip", []).append(agent_ip)
        used.add("agent.ip")
    source_user, target_user = flat.get("data.srcuser"), flat.get("data.dstuser")
    if target_user is not None:
        target["user"] = {"userid": take("data.dstuser")}
    elif login and source_user is not None:
        target["user"] = {"userid": take("data.srcuser")}
    if "data.srcuser" not in used and source_user is not None:
        principal["user"] = {"userid": take("data.srcuser")}
    if event_type in FILE_EVENTS.values():
        target["file"] = _file(flat, used)

    fields: dict[str, Any] = {
        "metadata": {
            "event_type": event_type,
            "event_timestamp": _time(alert.get("timestamp")),
            "vendor_name": VENDOR,
            "product_name": VENDOR,
            "product_event_type": rule_id,
            "description": take("full_log") or raw_text,
        },
        "security_result": [result],
    }
    used.add("timestamp")
    if login:
        fields["extensions"] = {"auth": {"type": AuthType.AUTHTYPE_UNSPECIFIED}}
    for noun, parts in (("principal", principal), ("target", target)):
        if parts:
            fields[noun] = parts
    if (manager := take("manager.name")) is not None:
        fields["observer"] = {"hostname": manager}
    additional = {path: value for path, value in flat.items() if path not in used}
    if (zone := principal.pop("zone", None)) is not None:
        additional[ZONE_KEY] = zone
    if additional:
        fields["additional"] = additional
    return fields


def _flatten(alert: dict[str, Any]) -> dict[str, str]:
    """Every value by its dotted path, as text (`parsers/flatten.py`, shared with Route 53)."""
    return flatten(alert.items(), too_deep=f"alert is nested more than {MAX_NESTING} levels")


def _groups(alert: dict[str, Any], used: set[str]) -> list[str]:
    """`rule.groups`, its text items only (a list of anything else is kept in additional)."""
    groups = alert["rule"].get("groups")
    if not isinstance(groups, list) or not all(isinstance(group, str) for group in groups):
        return []
    used.add("rule.groups")
    return groups


def _severity(level: object) -> Severity | None:
    """`rule.level` 0-15, a JSON whole number or its digits, to a UDM severity."""
    if isinstance(level, str) and level.isascii() and level.isdigit() and len(level) <= 2:  # noqa: PLR2004
        level = int(level)
    if isinstance(level, bool) or not isinstance(level, int) or not 0 <= level <= MAX_LEVEL:
        return None
    return next(severity for top, severity in LEVELS if level <= top)


def _time(value: object) -> datetime:
    """The alert's `timestamp`, in UTC; a `ParseError` when it is missing or has no zone."""
    if not isinstance(value, str):
        raise ParseError("alert has no timestamp")
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            raise ParseError("alert timestamp has no time zone")
        return stamp.astimezone(UTC)
    except (ValueError, OverflowError):  # not a time, or past the calendar's ends in UTC
        raise ParseError("alert timestamp is not a time") from None


def _address(value: str | None) -> str | None:
    """An IP address as Python writes it, or None (a zone is not accepted here)."""
    try:
        return None if value is None else str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _source(flat: dict[str, str], used: set[str], principal: dict[str, Any]) -> None:
    """`data.srcip` -> principal.ip (its zone kept apart), `data.srcport` -> principal.port."""
    source = flat.get("data.srcip")
    if source is None:
        return
    plain, zone = split_zone(source)
    if (address := _address(plain)) is None:
        return
    used.add("data.srcip")
    principal["ip"] = [address]
    if zone is not None:
        principal["zone"] = zone  # taken out again by alert_fields, into additional
    port = flat.get("data.srcport", "")
    if port.isascii() and port.isdigit() and len(port) <= 5 and 0 < int(port) <= 65535:  # noqa: PLR2004
        principal["port"] = int(port)
        used.add("data.srcport")


def _file(flat: dict[str, str], used: set[str]) -> dict[str, str]:
    """A syscheck alert's file: its path and the hashes it has now."""
    file: dict[str, str] = {}
    if (path := flat.get("syscheck.path")) is not None:
        file["full_path"] = path
        used.add("syscheck.path")
    for theirs, ours in HASHES:
        if value := flat.get(f"syscheck.{theirs}"):
            file[ours] = value
            used.add(f"syscheck.{theirs}")
    return file


# --- the WAZUH log type: alerts.json lines from inbox/WAZUH/ --------------------------------------


def parse_wazuh(raw: RawLog) -> list[UdmEvent]:
    """Parse one `alerts.json` line into a list holding one `UdmEvent`."""
    if raw.log_type is not LogType.WAZUH:
        raise ValueError(f"parse_wazuh got a {raw.log_type} record")  # the runner's bug
    return [to_event(raw, alert_fields(read_alert(raw.text), raw.text))]


PARSERS[LogType.WAZUH] = parse_wazuh
