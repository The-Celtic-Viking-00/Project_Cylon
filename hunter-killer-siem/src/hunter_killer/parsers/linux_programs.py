"""Rules for more Linux programs in `NIX_SYSTEM` (Phase 10, Block 10.9).

Rules: docs/log-sources.md, "Linux programs". Each rule reads one message and returns the event's
fields (without the header, which `nix_system.py` adds), or None when its row does not fit, so the
next rule can try; a message no rule fits stays `generic`. Every pattern must match the WHOLE
message (`fullmatch`), and none can backtrack badly: no group with a quantifier holds another one.

- cron commands, systemd-logind sessions, systemd units, su, the shadow-utils account tools
  (useradd, userdel, groupadd, groupdel, usermod), pam password changes (any program) and kernel
  firewall lines get event types.
- velociraptor, the SSM agent, dockerd and containerd (logfmt), and opensearch-dashboards (JSON)
  stay generic, with their time, level, component and message in `additional`.

Why a module of its own: `nix_system.py` already holds the header readers and the 8b/8c rules;
these rules need none of that, and `nix_system.py` only asks `rules_for(program)` for them.
"""

import ipaddress
import json
import re
from collections.abc import Callable
from typing import Any

from hunter_killer.udm import (
    Action,
    ApplicationProtocol,
    AuthType,
    Direction,
    EventType,
    IpProtocol,
    Mechanism,
)

Rule = Callable[[str], dict[str, Any] | None]
GENERIC = "generic"  # the label of a message no rule maps (same as nix_system.GENERIC)


def _event(event_type: EventType, label: str, **parts: Any) -> dict[str, Any]:  # noqa: ANN401
    """The fields of one event: its type and label, plus the nouns and lists in `parts`."""
    fields: dict[str, Any] = {"metadata": {"event_type": event_type, "product_event_type": label}}
    fields.update({name: value for name, value in parts.items() if value})
    return fields


# --- cron ----------------------------------------------------------------------------------------

CRON_PROGRAMS = frozenset({"CRON", "cron", "crond", "/usr/sbin/cron"})
# `(?P<command>.*)` is greedy: it runs to the LAST ")", so a command holding ")" stays whole.
_CRON = re.compile(r"\((?P<user>[^()\s]+)\) CMD \((?P<command>.*)\)", re.ASCII)


def cron_command(message: str) -> dict[str, Any] | None:
    if not (match := _CRON.fullmatch(message)) or not match["command"].strip():
        return None
    target = {"user": {"userid": match["user"]}, "process": {"command_line": match["command"]}}
    return _event(EventType.PROCESS_LAUNCH, "cron_command", target=target)


# --- systemd-logind and systemd ------------------------------------------------------------------

# Older systemd: `New session 7 of user don.`; 256 and later quote both and add the class and type:
# `New session '7' of user 'don' with class 'user' and type 'tty'.` `'?` is an optional quote.
_NEW_SESSION = re.compile(
    r"New session '?(?P<session>[^'\s]+?)'? of user '?(?P<user>[^'\s]+?)'?(?: with class .*)?\.",
    re.ASCII,
)
_REMOVED_SESSION = re.compile(r"Removed session '?(?P<session>[^'\s]+?)'?\.", re.ASCII)
_UNIT = re.compile(r"(?P<verb>Started|Stopped) (?P<unit>.+)\.")


def logind_new_session(message: str) -> dict[str, Any] | None:
    if not (match := _NEW_SESSION.fullmatch(message)):
        return None
    return _event(
        EventType.USER_LOGIN,
        "logind_new_session",
        target={"user": {"userid": match["user"]}},
        security_result=[{"action": [Action.ALLOW]}],
        additional={"session_id": match["session"]},
    )


def logind_removed_session(message: str) -> dict[str, Any] | None:
    if not (match := _REMOVED_SESSION.fullmatch(message)):
        return None
    return _event(
        EventType.USER_LOGOUT,
        "logind_removed_session",
        additional={"session_id": match["session"]},
    )


def systemd_unit(message: str) -> dict[str, Any] | None:
    if not (match := _UNIT.fullmatch(message)):
        return None
    started = match["verb"] == "Started"
    return _event(
        EventType.SERVICE_START if started else EventType.SERVICE_STOP,
        "systemd_started" if started else "systemd_stopped",
        target={"application": match["unit"]},
    )


# --- su ------------------------------------------------------------------------------------------

_SU = re.compile(
    r"(?P<failed>FAILED SU )?\(to (?P<to>[^()\s]+)\) (?P<user>\S+) on (?P<tty>\S+)", re.ASCII
)


def su(message: str) -> dict[str, Any] | None:
    if not (match := _SU.fullmatch(message)):
        return None
    failed = match["failed"] is not None
    return _event(
        EventType.USER_LOGIN,
        "su_failed" if failed else "su",
        principal={"user": {"userid": match["user"]}},
        target={"user": {"userid": match["to"]}},
        security_result=[{"action": [Action.BLOCK if failed else Action.ALLOW]}],
        extensions={
            "auth": {"type": AuthType.AUTHTYPE_UNSPECIFIED, "mechanism": [Mechanism.LOCAL]}
        },
        additional={"tty": match["tty"]},
    )


# --- shadow-utils: useradd, userdel, groupadd, groupdel, usermod ---------------------------------

_NEW_USER = re.compile(r"new user: (?P<values>.*)")
_NEW_GROUP = re.compile(r"new group: (?P<values>.*)")
_GROUP_ADDED = re.compile(r"group added to (?P<file>\S+): (?P<values>.*)")
_DELETE_USER = re.compile(r"delete user '(?P<user>[^']+)'")
_REMOVED_GROUP = re.compile(
    r"removed (?:shadow )?group '(?P<group>[^']+)' owned by '(?P<owner>[^']+)'"
)
_GROUP_REMOVED = re.compile(r"group '(?P<group>[^']+)' removed(?: from (?P<file>\S+))?")
_MEMBER = re.compile(
    r"(?P<verb>add|delete) '(?P<user>[^']+)' (?:to|from) (?:shadow )?group '(?P<group>[^']+)'"
)
# The values useradd writes after `name=`, as they go to `additional`.
_USER_VALUES = {"UID": "uid", "GID": "gid", "home": "home", "shell": "shell", "from": "from"}


def _values(text: str) -> dict[str, str]:
    """`name=alice, UID=1001, GID=1001` -> {"name": "alice", "UID": "1001", ...}; first one wins."""
    values: dict[str, str] = {}
    for part in text.split(", "):
        key, equals, value = part.partition("=")
        if equals and key not in values:
            values[key] = value
    return values


def useradd_new_user(message: str) -> dict[str, Any] | None:
    if not (match := _NEW_USER.fullmatch(message)):
        return None
    values = _values(match["values"])
    if not values.get("name"):
        return None
    additional = {
        ours: values[theirs] for theirs, ours in _USER_VALUES.items() if values.get(theirs)
    }
    return _event(
        EventType.USER_CREATION,
        "useradd_new_user",
        target={"user": {"userid": values["name"]}},
        additional=additional,
    )


def new_group(message: str) -> dict[str, Any] | None:
    if (match := _NEW_GROUP.fullmatch(message)) is not None:
        label, file = "new_group", None
    elif (match := _GROUP_ADDED.fullmatch(message)) is not None:
        label, file = "group_added", match["file"]
    else:
        return None
    values = _values(match["values"])
    if not values.get("name"):
        return None
    additional = {"group_name": values["name"], "gid": values.get("GID"), "group_file": file}
    return _event(
        EventType.GROUP_CREATION,
        label,
        additional={key: value for key, value in additional.items() if value},
    )


def userdel_delete_user(message: str) -> dict[str, Any] | None:
    if not (match := _DELETE_USER.fullmatch(message)):
        return None
    return _event(
        EventType.USER_DELETION, "userdel_delete_user", target={"user": {"userid": match["user"]}}
    )


def userdel_removed_group(message: str) -> dict[str, Any] | None:
    if not (match := _REMOVED_GROUP.fullmatch(message)):
        return None
    return _event(
        EventType.GROUP_DELETION,
        "userdel_removed_group",
        additional={"group_name": match["group"], "group_owner": match["owner"]},
    )


def groupdel_removed(message: str) -> dict[str, Any] | None:
    if not (match := _GROUP_REMOVED.fullmatch(message)):
        return None
    additional = {"group_name": match["group"]}
    if match["file"] is not None:
        additional["group_file"] = match["file"]
    return _event(EventType.GROUP_DELETION, "groupdel_removed", additional=additional)


def usermod_member(message: str) -> dict[str, Any] | None:
    if not (match := _MEMBER.fullmatch(message)):
        return None
    added = match["verb"] == "add"
    return _event(
        EventType.GROUP_MODIFICATION,
        "usermod_add_to_group" if added else "usermod_delete_from_group",
        target={"user": {"userid": match["user"]}},
        additional={"group_name": match["group"]},
    )


# --- pam password changes (any program) ----------------------------------------------------------

_CHAUTHTOK = re.compile(
    r"pam_unix\([^:()]+:chauthtok\): password changed for (?P<user>\S+)", re.ASCII
)


def pam_password_changed(message: str) -> dict[str, Any] | None:
    if not (match := _CHAUTHTOK.fullmatch(message)):
        return None
    return _event(
        EventType.USER_CHANGE_PASSWORD,
        "pam_password_changed",
        target={"user": {"userid": match["user"]}},
    )


# --- kernel firewall lines -----------------------------------------------------------------------

_KERNEL_TIME = re.compile(r"\[ *[0-9]{1,10}\.[0-9]{1,9}\] ?", re.ASCII)
_PORT = re.compile(r"[0-9]{1,5}", re.ASCII)
PROTOCOLS = {"TCP": IpProtocol.TCP, "UDP": IpProtocol.UDP, "ICMP": IpProtocol.ICMP}
PREFIX_ACTIONS = {
    "[UFW BLOCK]": Action.BLOCK,
    "[UFW LIMIT BLOCK]": Action.BLOCK,
    "[UFW ALLOW]": Action.ALLOW,
}


def kernel_firewall(message: str) -> dict[str, Any] | None:
    if match := _KERNEL_TIME.match(message):  # .match: only at the start
        message = message[match.end() :]
    words = message.split(" ")
    # The prefix is everything before the first word that starts with "IN=".
    start = next((index for index, word in enumerate(words) if word.startswith("IN=")), None)
    if start is None:
        return None
    values: dict[str, str] = {}
    for word in words[start:]:
        key, equals, value = word.partition("=")
        if equals and key not in values:  # bare flags (DF, SYN) have no "="
            values[key] = value
    source, destination = _address(values.get("SRC")), _address(values.get("DST"))
    protocol = values.get("PROTO")
    if source is None or destination is None or not protocol:
        return None
    prefix = " ".join(words[:start]).strip()
    principal: dict[str, Any] = {"ip": [source]}
    target: dict[str, Any] = {"ip": [destination]}
    if (port := _port(values.get("SPT"))) is not None:
        principal["port"] = port
    if (port := _port(values.get("DPT"))) is not None:
        target["port"] = port
    network: dict[str, Any] = {}
    additional: dict[str, str] = {}
    if protocol in PROTOCOLS:
        network["ip_protocol"] = PROTOCOLS[protocol]
    else:
        additional["protocol"] = protocol
    inside, outside = values.get("IN", ""), values.get("OUT", "")
    if inside and not outside:
        network["direction"] = Direction.INBOUND
    elif outside and not inside:
        network["direction"] = Direction.OUTBOUND
    for key, name in (("IN", "in_interface"), ("OUT", "out_interface")):
        if values.get(key):
            additional[name] = values[key]
    if prefix:
        additional["log_prefix"] = prefix
    action = PREFIX_ACTIONS.get(prefix)
    return _event(
        EventType.NETWORK_CONNECTION,
        "kernel_firewall",
        principal=principal,
        target=target,
        network=network,
        security_result=None if action is None else [{"action": [action]}],
        additional=additional,
    )


def _address(value: str | None) -> str | None:
    """An IP address as written, or None when `value` is not one."""
    try:
        return None if value is None else str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _port(value: str | None) -> int | None:
    if value is None or not _PORT.fullmatch(value) or int(value) > 65535:  # noqa: PLR2004
        return None
    return int(value)


# --- structured messages: stay generic, parts in additional --------------------------------------

_VELOCIRAPTOR = re.compile(r"\[(?P<level>[A-Z]{1,10})\] (?P<time>\S+) (?P<message>.*)", re.ASCII)
_SSM = re.compile(
    r"(?P<time>[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?) "
    r"(?P<level>[A-Z]{1,10}) (?:\[(?P<component>[^\]]*)\] )?(?P<message>.*)",
)


def _generic(**parts: str | None) -> dict[str, Any]:
    """A generic event with `log_<name>` parts in additional (empty ones left out)."""
    additional = {f"log_{name}": value for name, value in parts.items() if value}
    return _event(EventType.GENERIC_EVENT, GENERIC, additional=additional)


def velociraptor(message: str) -> dict[str, Any] | None:
    if not (match := _VELOCIRAPTOR.fullmatch(message)):
        return None
    return _generic(level=match["level"], time=match["time"], message=match["message"])


def ssm_agent(message: str) -> dict[str, Any] | None:
    if not (match := _SSM.fullmatch(message)):
        return None
    return _generic(
        time=match["time"],
        level=match["level"],
        component=match["component"],
        message=match["message"],
    )


def logfmt(message: str) -> dict[str, Any] | None:
    values = _logfmt(message)
    if "msg" not in values and "level" not in values:
        return None
    return _generic(time=values.get("time"), level=values.get("level"), message=values.get("msg"))


def _logfmt(text: str) -> dict[str, str]:
    """`key=value key="quoted \\"value\\""` in one pass of plain Python (no regex to backtrack).

    A word without `=` is skipped; the first value of a key wins.
    """
    values: dict[str, str] = {}
    index, size = 0, len(text)
    while index < size:
        while index < size and text[index] == " ":
            index += 1
        start = index
        while index < size and text[index] not in " =":
            index += 1
        key = text[start:index]
        if index >= size or text[index] != "=":
            continue  # a bare word, or the end
        index += 1  # past "="
        if index < size and text[index] == '"':
            value, index = _quoted(text, index + 1)
        else:
            start = index
            while index < size and text[index] != " ":
                index += 1
            value = text[start:index]
        if key and key not in values:
            values[key] = value
    return values


def _quoted(text: str, index: int) -> tuple[str, int]:
    """The value of a quoted logfmt word starting after its `"`; `\\"` and `\\\\` escape."""
    out: list[str] = []
    size = len(text)
    while index < size and text[index] != '"':
        if text[index] == "\\" and index + 1 < size:
            index += 1
        out.append(text[index])
        index += 1
    return "".join(out), index + 1  # past the closing quote (or the end)


def opensearch_dashboards(message: str) -> dict[str, Any] | None:
    if not message.startswith("{"):
        return None
    try:
        record = json.loads(message)
    except (ValueError, RecursionError):  # not JSON, or nested too deep
        return None
    if not isinstance(record, dict) or not isinstance(record.get("message"), str):
        return None
    stamp = record.get("@timestamp")
    tags = record.get("tags")
    tag_text = None
    if isinstance(tags, list) and all(isinstance(tag, str) for tag in tags):
        tag_text = ",".join(tags)
    fields = _generic(time=stamp if isinstance(stamp, str) else None, message=record["message"])
    if tag_text:
        fields.setdefault("additional", {})["log_tags"] = tag_text
    return fields


# --- web access lines (Phase 13, Block 13.13) ----------------------------------------------------

# A quoted part: any character but `"` and `\`, or `\` and the character after it (Apache writes
# `\"` for a quote). The two choices start with different characters, so the group can't backtrack.
_QUOTED = r'(?:[^"\\]|\\.)*'
# The Common Log Format, and the Combined format (Common plus a quoted referrer and user agent).
# Two patterns, not one with an optional tail, so no quantified group holds another one.
_COMMON = (
    r"(?P<client>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<time>[^\]]{1,64})\] "
    rf'"(?P<request>{_QUOTED})" (?P<status>[0-9]{{3}}) (?P<size>[0-9]{{1,20}}|-)'
)
_ACCESS = (
    re.compile(_COMMON + rf' "(?P<referer>{_QUOTED})" "(?P<agent>{_QUOTED})"', re.ASCII),
    re.compile(_COMMON, re.ASCII),
)
_REQUEST = re.compile(
    r"(?P<method>[A-Za-z]{1,20}) (?P<url>\S+) (?P<version>HTTP/[0-9.]{1,5})", re.ASCII
)
WEB_PROGRAMS = frozenset({"nginx-access", "nginx", "httpd", "apache2", "apache-access"})
CONTAINER_PREFIX = "docker-"  # the lab's containers log as docker-<container>
MAX_BYTES = 2**63 - 1  # UDM's received_bytes is a 64-bit count (udm.models.MAX_COUNT)


def http_access(message: str) -> dict[str, Any] | None:
    """One line of a web server's access log (Common or Combined Log Format)."""
    match = next((found for pattern in _ACCESS if (found := pattern.fullmatch(message))), None)
    if match is None:
        return None
    additional: dict[str, str] = {"log_time": match["time"]}
    http: dict[str, Any] = {"response_code": int(match["status"])}
    network: dict[str, Any] = {"application_protocol": ApplicationProtocol.HTTP, "http": http}
    principal: dict[str, Any] = {}
    target: dict[str, Any] = {}
    if (client := _client(match["client"])) is not None:
        principal["ip"] = [client]
    else:
        additional["http_client"] = match["client"]
    if match["user"] != "-":
        principal["user"] = {"userid": match["user"]}
    if match["ident"] != "-":
        additional["http_ident"] = match["ident"]
    if request := _REQUEST.fullmatch(match["request"]):
        http["method"] = request["method"]
        target["url"] = request["url"]
        additional["http_version"] = request["version"]
    else:  # a scanner's junk, or an empty request: kept whole
        additional["http_request"] = match["request"]
    if match["size"] != "-":
        if int(match["size"]) <= MAX_BYTES:
            network["received_bytes"] = int(match["size"])
        else:
            additional["http_bytes"] = match["size"]
    for name, udm in (("referer", "referral_url"), ("agent", "user_agent")):
        if name in match.groupdict() and match[name] != "-":
            http[udm] = match[name]
    return _event(
        EventType.NETWORK_HTTP,
        "http_access",
        principal=principal,
        target=target,
        network=network,
        additional=additional,
    )


def _client(value: str) -> str | None:
    """The client as an IP address UDM takes (IPv4-mapped IPv6 as IPv4), or None. A scoped IPv6
    address (`fe80::1%eth0`) is not one (Python reads it, UDM refuses it): it stays as written."""
    if "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(address)


# --- which rules each program gets ---------------------------------------------------------------

PROGRAM_RULES: dict[str, tuple[Rule, ...]] = {
    **dict.fromkeys(CRON_PROGRAMS, (cron_command,)),
    "systemd-logind": (logind_new_session, logind_removed_session),
    "systemd": (systemd_unit,),
    "su": (su,),
    "useradd": (useradd_new_user, new_group),
    "groupadd": (new_group,),
    "userdel": (userdel_delete_user, userdel_removed_group),
    "groupdel": (groupdel_removed,),
    "usermod": (usermod_member,),
    "kernel": (kernel_firewall,),
    "velociraptor": (velociraptor,),
    "amazon-ssm-agent": (ssm_agent,),
    "amazon-ssm-agent.amazon-ssm-agent": (ssm_agent,),
    "dockerd": (logfmt,),
    "containerd": (logfmt,),
    "opensearch-dashboards": (opensearch_dashboards,),
    **dict.fromkeys(WEB_PROGRAMS, (http_access,)),  # Block 13.13
}
ANY_PROGRAM_RULES: tuple[Rule, ...] = (pam_password_changed,)


def rules_for(program: str) -> tuple[Rule, ...]:
    """This block's rules for one program, in order: its own, then the ones for any program.
    A Docker container (`docker-<name>`, Block 13.13) may be a web server: it gets that rule."""
    own = PROGRAM_RULES.get(program, ())
    if program.startswith(CONTAINER_PREFIX) and len(program) > len(CONTAINER_PREFIX):
        own = (*own, http_access)
    return (*own, *ANY_PROGRAM_RULES)
