"""`channel_fields`: the Windows channels the lab began sending in Phase 12 (Block 12.5).

Rules: docs/log-sources.md, "More Windows channels". In short:

- DNS Client (`Microsoft-Windows-DNS-Client/Operational`): 3006 (a lookup started) and 3008 (a
  lookup finished) are `NETWORK_DNS`, read as Sysmon 22 is.
- NTLM (`Microsoft-Windows-NTLM/Operational`): the 8001-8004 audits and the newer 4020-4023 events.
  Only 4022/4023 (an inbound NTLM logon with its status) is a `USER_LOGIN`; the others say NTLM was
  used, not whether it worked, so they are `USER_UNCATEGORIZED`.
- WMI (`Microsoft-Windows-WMI-Activity/Operational`): 5857 provider loaded, 5858 a client's call
  failed, 5860 a temporary event subscription, 5861 a permanent one (a known persistence trick).
- BITS (`Microsoft-Windows-Bits-Client/Operational`): 3 a job created, 59/60 a transfer started or
  stopped (its `url` is what was fetched: `bitsadmin` downloads land here).
- Every other ID of these channels, and the other channels the lab sends (SMB client and server
  security, WinRM, DNS Server audit), stay generic until a real line shows their fields (the rule
  Don chose for Phase 10's unknown lines).

A value that does not read cleanly (a process ID that is not digits, an address that is not an
address) is never an error here: it stays in `additional`, so the event is kept.
"""

import ipaddress
import re
from typing import Any

from hunter_killer.parsers.common import ZONE_KEY, split_zone
from hunter_killer.parsers.sysmon import dns_query_fields
from hunter_killer.parsers.winfields import put, text, unmapped, use, user
from hunter_killer.udm import Action, ApplicationProtocol, AuthType, EventType, Mechanism

DNS_CLIENT = "Microsoft-Windows-DNS-Client/Operational"
NTLM = "Microsoft-Windows-NTLM/Operational"
WMI = "Microsoft-Windows-WMI-Activity/Operational"
BITS = "Microsoft-Windows-Bits-Client/Operational"

# (channel, event ID) -> event type. winevtlog.py sends only these here; others stay generic.
TYPES: dict[tuple[str, int], EventType] = {
    (DNS_CLIENT, 3006): EventType.NETWORK_DNS,
    (DNS_CLIENT, 3008): EventType.NETWORK_DNS,
    (NTLM, 8001): EventType.USER_UNCATEGORIZED,
    (NTLM, 8002): EventType.USER_UNCATEGORIZED,
    (NTLM, 8003): EventType.USER_UNCATEGORIZED,
    (NTLM, 8004): EventType.USER_UNCATEGORIZED,
    (NTLM, 4020): EventType.USER_UNCATEGORIZED,
    (NTLM, 4021): EventType.USER_UNCATEGORIZED,
    (NTLM, 4022): EventType.USER_LOGIN,
    (NTLM, 4023): EventType.USER_LOGIN,
    (WMI, 5857): EventType.PROCESS_MODULE_LOAD,
    (WMI, 5858): EventType.PROCESS_UNCATEGORIZED,
    (WMI, 5860): EventType.PROCESS_UNCATEGORIZED,
    (WMI, 5861): EventType.SETTING_CREATION,
    (BITS, 3): EventType.PROCESS_UNCATEGORIZED,
    (BITS, 59): EventType.NETWORK_HTTP,
    (BITS, 60): EventType.NETWORK_HTTP,
}
MAX_TYPE = 65535  # a DNS record type is 16 bits
_PID = re.compile(r"[0-9]{1,10}")
_STATUS = re.compile(r"0x[0-9a-fA-F]{1,8}")  # an NTSTATUS, such as 0x0 or 0xC000006D


def channel_fields(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str]
) -> None:
    """Fill `fields` (the UDM dict being built) from one event whose (channel, ID) is in `TYPES`;
    mark what was used."""
    channel = text(record, "Channel") or ""
    fields["metadata"]["event_type"] = TYPES[(channel, event_id)]
    host = text(record, "Hostname")  # the machine that logged the event (not marked: COMMON)
    if channel == DNS_CLIENT:
        _dns_client(record, event_id, fields, used, host)
    elif channel == NTLM:
        _ntlm(record, event_id, fields, used, host)
    elif channel == WMI:
        _wmi(record, event_id, fields, used, host)
    else:
        _bits(record, event_id, fields, used, host)


def _pid(record: dict[str, Any], used: set[str], name: str) -> str | None:
    """A decimal process ID; anything else stays in `additional` (None)."""
    value = text(record, name)
    if value is None or not _PID.fullmatch(value):
        return None
    used.add(name)
    return value


def _process(
    record: dict[str, Any], used: set[str], fields: dict[str, Any], noun: str, pid: str, path: str
) -> None:
    """`<noun>.process`: its ID and its program's path."""
    put(fields, noun, "process", "pid", _pid(record, used, pid))
    put(fields, noun, "process", "file", "full_path", use(record, used, path))


def _account(
    record: dict[str, Any],
    used: set[str],
    fields: dict[str, Any],
    noun: str,
    name: str,
    domain: str,
) -> None:
    """`<noun>.user.userid` and `<noun>.administrative_domain` from two fields."""
    userid = use(record, used, name)
    put(fields, noun, "user", "userid", userid)
    if userid is not None:  # a domain belongs to its user (as in security.py)
        put(fields, noun, "administrative_domain", use(record, used, domain))


def _address(
    record: dict[str, Any], used: set[str], fields: dict[str, Any], noun: str, name: str
) -> None:
    """An IP address -> `<noun>.ip` (IPv4-mapped as IPv4); other text stays in `additional`.

    A source with a zone (`fe80::1%eth0`) keeps its address and puts the zone in
    `additional["principal_ip_zone"]`, as for logons (P3-fix); a target's zone is not split, so
    that address stays in `additional` as written. `ip_address` itself accepts a zone (Python
    3.9+) but the UDM model refuses it, so a zone is never passed on.
    """
    value = text(record, name)
    if value is None:
        return
    address, zone = split_zone(value) if noun == "principal" else (value, None)
    if "%" in address:
        return
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return
    used.add(name)
    put(fields, noun, "ip", [unmapped(address)])
    put(fields, "additional", ZONE_KEY, zone)


def _dns_client(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str], host: str | None
) -> None:
    """3006 and 3008: a lookup by this machine, as Sysmon 22 (name, status, answers)."""
    put(fields, "principal", "hostname", host)
    dns_query_fields(record, fields, used)
    questions = fields.get("network", {}).get("dns", {}).get("questions")
    kind = text(record, "QueryType")
    if event_id == 3006 and questions and kind is not None and kind.isascii() and kind.isdigit():  # noqa: PLR2004
        if len(kind) <= 5 and int(kind) <= MAX_TYPE:  # noqa: PLR2004 - 65535 has 5 digits
            questions[0]["type"] = int(kind)
            used.add("QueryType")


def _ntlm(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str], host: str | None
) -> None:
    """NTLM audits: who used NTLM, from where, to reach what."""
    if event_id == 8001:  # noqa: PLR2004 - this machine, as a client, sent NTLM
        put(fields, "principal", "hostname", host)
        _process(record, used, fields, "principal", "CallerPID", "ProcessName")
        _account(record, used, fields, "principal", "ClientUserName", "ClientDomainName")
        _account(record, used, fields, "target", "UserName", "DomainName")
    elif event_id == 8002:  # noqa: PLR2004 - this machine, as a server, got NTLM
        put(fields, "target", "hostname", host)
        _process(record, used, fields, "target", "CallerPID", "ProcessName")
        _account(record, used, fields, "principal", "ClientUserName", "ClientDomainName")
    elif event_id == 8003:  # noqa: PLR2004 - a server checked an account with NTLM
        put(fields, "target", "hostname", host)
        _process(record, used, fields, "target", "CallerPID", "ProcessName")
        _account(record, used, fields, "target", "UserName", "DomainName")
        put(fields, "principal", "hostname", use(record, used, "Workstation"))
    elif event_id == 8004:  # noqa: PLR2004 - a domain controller checked an account
        put(fields, "observer", "hostname", host)
        _account(record, used, fields, "target", "UserName", "DomainName")
        put(fields, "principal", "hostname", use(record, used, "WorkstationName"))
        # Microsoft's pages name the server both ways; the first one given is read.
        server = use(record, used, "SChannelName") or use(record, used, "SecureChannelName")
        put(fields, "target", "hostname", server)
    elif event_id in (4020, 4021):  # this machine reached out with NTLM
        put(fields, "principal", "hostname", host)
        _process(record, used, fields, "principal", "ProcessPID", "ProcessName")
        _account(record, used, fields, "target", "Username", "DomainName")
        put(fields, "target", "hostname", use(record, used, "TargetMachine"))
        _address(record, used, fields, "target", "TargetIP")
    else:  # 4022, 4023: an NTLM logon came in, with its result
        put(fields, "target", "hostname", host)
        _process(record, used, fields, "target", "ProcessPID", "ProcessName")
        _account(record, used, fields, "target", "Username", "DomainName")
        put(fields, "principal", "hostname", use(record, used, "RemoteClientMachine"))
        _address(record, used, fields, "principal", "ClientIP")
        status = text(record, "Status")
        result: dict[str, Any] = {}
        if status is not None and _STATUS.fullmatch(status):
            # 0x0 is STATUS_SUCCESS; any other NTSTATUS is a failure. The code stays in additional.
            result["action"] = [Action.ALLOW if int(status, 16) == 0 else Action.BLOCK]
        fields["security_result"] = [result]
        fields["extensions"] = {
            "auth": {"type": AuthType.AUTHTYPE_UNSPECIFIED, "mechanism": [Mechanism.NETWORK]}
        }


def _wmi(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str], host: str | None
) -> None:
    """WMI activity. The `UserData` fields are flattened by the event XML reader."""
    if event_id == 5857:  # noqa: PLR2004 - a provider DLL was loaded into a host process
        put(fields, "principal", "hostname", host)
        _process(record, used, fields, "principal", "UserData.ProcessID", "HostProcess")
        put(fields, "target", "file", "full_path", use(record, used, "ProviderPath"))
    elif event_id in (5858, 5860):  # a client's call, from that client's machine and process
        put(fields, "target", "hostname", host)
        put(fields, "principal", "hostname", use(record, used, "ClientMachine"))
        user(fields, "principal", use(record, used, "User"))
        pid = "ClientProcessId" if event_id == 5858 else "Processid"  # noqa: PLR2004
        put(fields, "principal", "process", "pid", _pid(record, used, pid))
        if event_id == 5858:  # noqa: PLR2004 - "ClientFailure": the call failed
            fields["security_result"] = [{"action": [Action.FAIL]}]
    else:  # 5861: a permanent event consumer was bound to a filter
        put(fields, "principal", "hostname", host)
        put(fields, "target", "resource", "name", use(record, used, "CONSUMER"))


def _bits(
    record: dict[str, Any], event_id: int, fields: dict[str, Any], used: set[str], host: str | None
) -> None:
    """BITS jobs: who made one, and what address a transfer used."""
    put(fields, "principal", "hostname", host)
    if event_id == 3:  # noqa: PLR2004 - a job was created
        _process(record, used, fields, "principal", "processId", "processPath")
        user(fields, "principal", use(record, used, "jobOwner"))
    else:  # 59, 60: a transfer started or stopped
        put(fields, "target", "url", use(record, used, "url"))
        put(fields, "network", "application_protocol", _scheme(text(record, "url")))


def _scheme(url: str | None) -> ApplicationProtocol | None:
    """HTTP or HTTPS from the URL's scheme (BITS only speaks those, and SMB file paths)."""
    if url is None:
        return None
    lowered = url[:8].lower()
    if lowered.startswith("https://"):
        return ApplicationProtocol.HTTPS
    if lowered.startswith("http://"):
        return ApplicationProtocol.HTTP
    return None
