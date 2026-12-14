"""`security_fields`: the Security channel's Phase 10 event IDs into UDM (Block 10.5).

Rules: docs/log-sources.md, "Security, more event IDs". In short:

- `TYPES` maps each new event ID to its event type; `security_fields` fills the rest by the table.
- `subject` and `target_user` read a user together with the SID and domain that sit beside it:
  `SubjectUserName`/`SubjectUserSid`/`SubjectDomainName` -> `principal`, `TargetUserName`/
  `TargetUserSid` (or `TargetSid`)/`TargetDomainName` -> `target`. `winevtlog.py` uses them for its
  own ten IDs too, so every Security event follows the same rule.
- Kerberos and NTLM (4768, 4769, 4771, 4776) are logins: `Status` `0x0` -> ALLOW, another hex
  code -> BLOCK, and the code stays in `additional` because it says why.
"""

import re
from typing import Any

from hunter_killer.parsers.common import ZONE_KEY, split_zone
from hunter_killer.parsers.winfields import decimal_pid, hex_pid, put, text, unmapped, use, whole
from hunter_killer.udm import (
    Action,
    AuthType,
    Direction,
    EventType,
    IpProtocol,
    Mechanism,
    ResourceType,
)

TYPES: dict[int, EventType] = {
    4672: EventType.USER_UNCATEGORIZED,
    4768: EventType.USER_LOGIN,
    4769: EventType.USER_LOGIN,
    4771: EventType.USER_LOGIN,
    4776: EventType.USER_LOGIN,
    4798: EventType.USER_RESOURCE_ACCESS,
    4799: EventType.USER_RESOURCE_ACCESS,
    4662: EventType.USER_RESOURCE_ACCESS,
    5379: EventType.USER_RESOURCE_ACCESS,
    5058: EventType.USER_RESOURCE_ACCESS,
    5059: EventType.USER_RESOURCE_ACCESS,
    5061: EventType.USER_RESOURCE_ACCESS,
    5140: EventType.USER_RESOURCE_ACCESS,
    5145: EventType.USER_RESOURCE_ACCESS,
    4689: EventType.PROCESS_TERMINATION,
    4696: EventType.PROCESS_UNCATEGORIZED,
    4697: EventType.SERVICE_CREATION,
    4698: EventType.SCHEDULED_TASK_CREATION,
    4699: EventType.SCHEDULED_TASK_DELETION,
    4700: EventType.SCHEDULED_TASK_ENABLE,
    4701: EventType.SCHEDULED_TASK_DISABLE,
    4702: EventType.SCHEDULED_TASK_MODIFICATION,
    4719: EventType.SETTING_MODIFICATION,
    4722: EventType.USER_CHANGE_PERMISSIONS,
    4725: EventType.USER_CHANGE_PERMISSIONS,
    4738: EventType.USER_CHANGE_PERMISSIONS,
    4740: EventType.USER_CHANGE_PERMISSIONS,
    4767: EventType.USER_CHANGE_PERMISSIONS,
    4723: EventType.USER_CHANGE_PASSWORD,
    4724: EventType.USER_CHANGE_PASSWORD,
    5156: EventType.NETWORK_CONNECTION,
    5157: EventType.NETWORK_CONNECTION,
    # Phase 12, Block 12.1: the rest of the Windows Filtering Platform audits.
    5152: EventType.NETWORK_CONNECTION,  # a packet was dropped
    5153: EventType.NETWORK_CONNECTION,  # a stricter filter dropped a packet
    5154: EventType.NETWORK_UNCATEGORIZED,  # a program was allowed to listen on a port
    5155: EventType.NETWORK_UNCATEGORIZED,  # ... was not allowed to listen
    5158: EventType.NETWORK_UNCATEGORIZED,  # a program was allowed to bind a local port
    5159: EventType.NETWORK_UNCATEGORIZED,  # ... was not allowed to bind
    4608: EventType.STATUS_STARTUP,
    # Phase 13, Block 13.11: IDs the domain audit GPO (13.3) brought, seen in the lab.
    1100: EventType.STATUS_SHUTDOWN,  # the event log service shut down
    4616: EventType.SETTING_MODIFICATION,  # the system time was changed
    # Phase 13, Block 13.15: the two events the 13.5 weaknesses need, seen generic in the proof.
    4742: EventType.USER_CHANGE_PERMISSIONS,  # a computer account was changed (delegation flag)
    5136: EventType.SETTING_MODIFICATION,  # a directory object was changed (SPN, member, ACL ...)
    4739: EventType.SETTING_MODIFICATION,  # the domain's password or lockout policy was changed
    4946: EventType.SETTING_CREATION,  # a firewall rule was added
    4947: EventType.SETTING_MODIFICATION,  # a firewall rule was changed
    4948: EventType.SETTING_DELETION,  # a firewall rule was deleted
    4950: EventType.SETTING_MODIFICATION,  # a firewall setting was changed
    4944: EventType.STATUS_UPDATE,  # the firewall policy active at startup
    4945: EventType.STATUS_UPDATE,  # a rule listed at startup
    4953: EventType.STATUS_UPDATE,  # a rule was ignored: it could not be parsed
    4954: EventType.STATUS_UPDATE,  # the firewall's Group Policy settings were applied
    4956: EventType.STATUS_UPDATE,  # the active profile changed
    4957: EventType.STATUS_UPDATE,  # a rule was not applied
    5142: EventType.USER_RESOURCE_CREATION,  # a network share was added
    5143: EventType.USER_RESOURCE_UPDATE_PERMISSIONS,  # a network share was changed
    5144: EventType.USER_RESOURCE_DELETION,  # a network share was deleted
    4826: EventType.STATUS_UPDATE,
    4902: EventType.STATUS_UPDATE,
    5024: EventType.STATUS_UPDATE,
    5033: EventType.STATUS_UPDATE,
    6417: EventType.STATUS_UPDATE,
}
KERBEROS_NTLM = frozenset({4768, 4769, 4771, 4776})
LOCKOUT = 4740  # its TargetDomainName is the caller's computer, not a domain
# Events whose Target user is `target.user` (the table's "Target user").
# 4742's "Target" is the computer account that was changed (Block 13.15), like 4738's user.
TARGET_USER_IDS = frozenset({4696, 4722, 4723, 4724, 4725, 4738, 4740, 4742, 4767, 4798})
RESOURCE_NAMES = {
    4662: "ObjectName",
    5379: "TargetName",
    5058: "KeyName",
    5059: "KeyName",
    5061: "KeyName",
    5140: "ShareName",
    5145: "ShareName",
    4698: "TaskName",
    4699: "TaskName",
    4700: "TaskName",
    4701: "TaskName",
    4702: "TaskName",
    4739: "DomainPolicyChanged",  # Block 13.11: "Password Policy" or "Lockout Policy"
    5136: "ObjectDN",  # Block 13.15: the directory object changed (its DN); attribute -> additional
    5142: "ShareName",
    5143: "ShareName",
    5144: "ShareName",
}
# Block 13.11: firewall rule events in the Security log (MPSSVC Rule-Level Policy Change). The rule
# is the target, as in the Firewall channel (`parsers/firewall.py`).
FIREWALL_RULE_IDS = frozenset({4945, 4946, 4947, 4948, 4953, 4957})
SHARE_IDS = frozenset({5142, 5143, 5144})
CLIENT_PID_IDS = frozenset({5379, 5058, 5059, 5061})  # ClientProcessId, already decimal
FIREWALL_IDS = frozenset({5152, 5153, 5156, 5157})  # a connection or packet: both ends
LISTEN_IDS = frozenset({5154, 5155, 5158, 5159})  # a local port only
ALLOWED_IDS = frozenset({5154, 5156, 5158})  # the others were blocked
PROTOCOLS = {6: IpProtocol.TCP, 17: IpProtocol.UDP, 1: IpProtocol.ICMP}
DIRECTIONS = {
    "%%14592": Direction.INBOUND,
    "inbound": Direction.INBOUND,
    "%%14593": Direction.OUTBOUND,
    "outbound": Direction.OUTBOUND,
}

_STATUS = re.compile(r"0x([0-9a-fA-F]{1,8})")


def subject(record: dict[str, Any], used: set[str], fields: dict[str, Any]) -> None:
    """`SubjectUserName` -> `principal.user.userid`, with its SID and domain."""
    name = use(record, used, "SubjectUserName")
    if name is None:
        return  # no name, no user: the SID and domain stay in additional
    put(fields, "principal", "user", "userid", name)
    put(fields, "principal", "user", "windows_sid", use(record, used, "SubjectUserSid"))
    put(fields, "principal", "administrative_domain", use(record, used, "SubjectDomainName"))


def target_user(
    record: dict[str, Any], used: set[str], fields: dict[str, Any], *, domain: bool = True
) -> None:
    """`TargetUserName` -> `target.user.userid`, with its SID and (unless `domain` is False)
    its domain."""
    name = use(record, used, "TargetUserName")
    if name is None:
        return
    put(fields, "target", "user", "userid", name)
    sid = use(record, used, "TargetUserSid") or use(record, used, "TargetSid")
    put(fields, "target", "user", "windows_sid", sid)
    if domain:
        put(fields, "target", "administrative_domain", use(record, used, "TargetDomainName"))


def security_fields(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """Fill `fields` from one Security `record` whose ID is in `TYPES`; mark what was used."""
    fields["metadata"]["event_type"] = TYPES[event_id]
    if event_id in KERBEROS_NTLM:
        _kerberos_ntlm(record, event_id, fields, used)
        return
    put(fields, "principal", "hostname", text(record, "Hostname"))
    subject(record, used, fields)
    if event_id in TARGET_USER_IDS:
        target_user(record, used, fields, domain=event_id != LOCKOUT)
    if event_id == 4799:  # noqa: PLR2004 - the group whose members were listed
        put(fields, "additional", "group_name", use(record, used, "TargetUserName"))
    if event_id in (4798, 4799):
        _process(record, used, fields, "principal", "CallerProcessId", "CallerProcessName")
    elif event_id == 4689:  # noqa: PLR2004
        _process(record, used, fields, "target", "ProcessId", "ProcessName")
    elif event_id in (4616, 4696, 6417):
        _process(record, used, fields, "principal", "ProcessId", "ProcessName")
        if event_id == 4696:  # noqa: PLR2004
            _process(record, used, fields, "target", "TargetProcessId", "TargetProcessName")
    if event_id in RESOURCE_NAMES:
        put(fields, "target", "resource", "name", use(record, used, RESOURCE_NAMES[event_id]))
    if event_id in CLIENT_PID_IDS:
        put(fields, "principal", "process", "pid", decimal_pid(record, used, "ClientProcessId"))
    if event_id in (5140, 5145):
        _address(record, used, fields, "IpAddress", "IpPort", "principal")
    if event_id == 5145:  # noqa: PLR2004
        put(fields, "target", "file", "full_path", use(record, used, "RelativeTargetName"))
    if event_id in SHARE_IDS:
        put(fields, "target", "file", "full_path", use(record, used, "ShareLocalPath"))
    if event_id in FIREWALL_RULE_IDS:
        name = use(record, used, "RuleName")
        if name is not None:
            put(fields, "target", "resource", "name", name)
            put(fields, "target", "resource", "resource_type", ResourceType.FIREWALL_RULE)
    if event_id == 4697:  # noqa: PLR2004
        put(fields, "target", "application", use(record, used, "ServiceName"))
        put(fields, "target", "process", "file", "full_path", use(record, used, "ServiceFileName"))
    if event_id in FIREWALL_IDS:
        _firewall(record, event_id, fields, used)
    elif event_id in LISTEN_IDS:
        _listen(record, event_id, fields, used)


def _kerberos_ntlm(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """4768, 4769, 4771 (Kerberos) and 4776 (NTLM): logins checked by the domain controller."""
    put(fields, "target", "hostname", text(record, "Hostname"))
    if event_id == 4776:  # noqa: PLR2004 - NTLM: the user and the machine it came from
        put(fields, "target", "user", "userid", use(record, used, "TargetUserName"))
        put(fields, "principal", "hostname", use(record, used, "Workstation"))
    else:
        target_user(record, used, fields)
        put(fields, "target", "application", use(record, used, "ServiceName"))
        _address(record, used, fields, "IpAddress", "IpPort", "principal")
    fields["extensions"] = {
        "auth": {"type": AuthType.AUTHTYPE_UNSPECIFIED, "mechanism": [Mechanism.NETWORK]}
    }
    status = text(record, "Status")  # read, never marked used: the code says why
    match = None if status is None else _STATUS.fullmatch(status)
    if match is not None:
        action = Action.ALLOW if int(match[1], 16) == 0 else Action.BLOCK
        fields["security_result"] = [{"action": [action]}]


def _process(
    record: dict[str, Any],
    used: set[str],
    fields: dict[str, Any],
    noun: str,
    pid_name: str,
    path_name: str,
) -> None:
    put(fields, noun, "process", "pid", hex_pid(record, used, pid_name))
    put(fields, noun, "process", "file", "full_path", use(record, used, path_name))


def _address(
    record: dict[str, Any],
    used: set[str],
    fields: dict[str, Any],
    address_name: str,
    port_name: str,
    noun: str,
) -> None:
    """An IP address and port, as for logons: `::ffff:` mapped, a zone kept, port 0 no value."""
    address = use(record, used, address_name)
    if address is not None:
        address, zone = split_zone(address)
        put(fields, noun, "ip", [unmapped(address)])
        if zone is not None and noun == "principal":
            put(fields, "additional", ZONE_KEY, zone)
    used.add(port_name)
    port = whole(record, port_name, 65535)
    put(fields, noun, "port", port or None)


def _firewall(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """5152, 5153, 5156, 5157: a connection or packet the Windows firewall allowed or blocked."""
    _address(record, used, fields, "SourceAddress", "SourcePort", "principal")
    _address(record, used, fields, "DestAddress", "DestPort", "target")
    _protocol(record, fields, used)
    direction = text(record, "Direction")
    mapped = None if direction is None else DIRECTIONS.get(direction.casefold())
    if mapped is not None:
        used.add("Direction")
        put(fields, "network", "direction", mapped)
    _program(record, fields, used)
    action = Action.ALLOW if event_id in ALLOWED_IDS else Action.BLOCK
    fields["security_result"] = [{"action": [action]}]


def _listen(record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]) -> None:
    """5154, 5155, 5158, 5159: a program listened on, or bound, a local port (or was stopped)."""
    _address(record, used, fields, "SourceAddress", "SourcePort", "principal")
    _protocol(record, fields, used)
    _program(record, fields, used)
    action = Action.ALLOW if event_id in ALLOWED_IDS else Action.BLOCK
    fields["security_result"] = [{"action": [action]}]


def _protocol(record: dict[str, Any], fields: dict[str, Any], used: set[str]) -> None:
    """`Protocol` 6, 17, 1 -> TCP, UDP, ICMP; another number stays in `additional`."""
    protocol = whole(record, "Protocol", 255)
    if protocol in PROTOCOLS:
        used.add("Protocol")
        put(fields, "network", "ip_protocol", PROTOCOLS[protocol])


def _program(record: dict[str, Any], fields: dict[str, Any], used: set[str]) -> None:
    """The program: `Application`, and its process ID. 5156/5157 write `ProcessID` (kept as
    `EventData.ProcessID` in event XML, beside the header's), the others `ProcessId`."""
    put(fields, "principal", "process", "file", "full_path", use(record, used, "Application"))
    pid = decimal_pid(record, used, "ProcessId") or decimal_pid(record, used, "EventData.ProcessID")
    put(fields, "principal", "process", "pid", pid)
