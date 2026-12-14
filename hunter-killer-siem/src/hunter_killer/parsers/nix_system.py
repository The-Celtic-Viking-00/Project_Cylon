"""The NIX_SYSTEM parser: Linux syslog file lines into UDM. Block 8a: the header.

Rules (docs/log-sources.md, "NIX_SYSTEM"; docs/architecture.md, "Other rules"; build-plan.md,
Blocks 8a to 8c):

- Two header formats, each one small regex matched against the WHOLE line (`fullmatch`):
  classic `Dec  5 08:49:01 web1 sshd[1234]: message` (no year, no timezone) and ISO
  `2026-12-05T08:49:01.123456+00:00 web1 sshd[1234]: message` (fraction 1 to 6 digits, optional;
  offset `+HH:MM`, `-HH:MM` or `Z`). The pid is optional (`kernel:`).
- A line with no readable header (no `program:` part, `-- MARK --`, garbage) is a `ParseError`.
- 7.10: a tag of exactly 32 characters with no colon, then a space, is a tag rsyslog cut
  (`%syslogtag:1:32%`): read with `tag_cut`, marked `additional["syslog_tag_cut"] = "true"`.
  The reason never quotes the line: it may hold a password typed into the wrong prompt.
- Classic lines: the timezone is the `tz` keyword (the runner passes `HK_SYSLOG_TZ`, Don
  2026-12-10; default UTC). The year is the received time's year in that timezone, or the year
  before if that would put the event more than one day after the received time. A date that does
  not exist (Feb 29 in 2027, 24:00:00, a leap second) is a `ParseError`.
- ISO lines carry their own year and offset: neither `tz` nor the year rule applies.
- 8a turns every readable line into a `GENERIC_EVENT` labelled `generic`, with the header in
  `principal` (host, program, pid). sshd (8b) and pam, sudo and repeats (8c) add message rules.
- 8b, sshd (program exactly `sshd`): four rows become `USER_LOGIN` (`Failed password`, `Failed
  publickey`, `Invalid user`, `Accepted ...`). The header goes to `target`, the machine logged
  into; `<user>` to `target.user.userid`; the source to `principal.ip`, or to
  `principal.hostname` when sshd logged a name (UseDNS); the port to `principal.port`.
  The user is read greedily up to the LAST ` from `, so a user name can't fake the source; the
  port is optional; anything after `ssh2` is ignored (Don, 2026-12-10). Other sshd lines stay
  `generic`. The sshd rows also apply to `sshd-session` and `sshd-auth`, the programs newer
  OpenSSH (9.8+, 10) writes login lines under (Don, 2026-12-10, Block 8c).
- 8c: pam session lines (any program): `session opened` is a `GENERIC_EVENT` with the user and
  uid, `session closed` a `USER_LOGOUT` (header in `target`). sudo (program `sudo`): commands
  and denials are `PROCESS_LAUNCH`; sudo is the parent, so its header stays in `principal`, and
  the run-as user and command go to `target`. The KEY=value list is split on " ; " in plain
  Python; `COMMAND` is last and keeps any " ; " of its own. `message repeated N times: [ ...]` is
  unwrapped one level, with `additional["repeat_count"]`. N is 1 to 10 digits (P3-fix, Don
  2026-12-11): a longer count is not unwrapped, so the line stays `generic` with its full text.
  Before, `int()` of a count over 4,300 digits raised ValueError, and one line any user can write
  with `logger` hid the whole file.
- 7.1a (Phase 7): a line from the syslog listener starts with a `<PRI>`: `<` 1 to 3 digits `>`,
  0 to 191, before a classic or an ISO header (what rsyslog forwards). Facility (PRI // 8) and
  severity (PRI % 8) go to `additional["syslog_facility"]` and `["syslog_severity"]` as names,
  never to `security_result`. A PRI over 191 is a `ParseError`.
- 7.1b: RFC 5424, `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA [MSG]`. `-`
  (the NILVALUE) leaves a field out; a `-` time is a `ParseError`. APP-NAME is the program the
  rules use, PROCID goes to `process.pid` as text, MSGID to `additional["syslog_msgid"]`, the
  structured data as written to `additional["syslog_structured_data"]`. Field lengths follow the
  RFC (255, 48, 128, 32). The structured data is read by `_structured_data`, a one-pass scanner
  in plain Python (values may escape `"`, `\\` and `]`), so no regex can backtrack on it. A BOM
  before MSG is dropped.
- 10.3 (Phase 10): a `sysmon` line whose message starts with `<Event` is Sysmon for Linux. The
  message is read by `eventxml.read_event` and then exactly like a Windows event
  (`windows_fields`): the event's own time, `vendor_name` Microsoft, `product_name` Linux-Sysmon.
  The header's time goes to `additional["syslog_time"]`, its pid to `["syslog_pid"]`.
- 10.9 (Phase 10): more programs, in `parsers/linux_programs.py`: cron, systemd-logind, systemd, su,
  the shadow-utils account tools, pam password changes, kernel firewall lines (the header goes to
  `observer`), and the structured messages of velociraptor, the SSM agent, dockerd, containerd and
  opensearch-dashboards (still generic, parts in `additional`). Fix: the rules read the message
  without its leading spaces, which rsyslog's RFC 5424 output keeps (two spaces after `- -`).
- 10.10 (Phase 10): an audit record from the audit syslog plugin (programs in
  `auditd.AUDIT_PROGRAMS`, message starting `type=... msg=audit(...):`) is read by
  `parsers/auditd.py`: the record's own time, `product_name` auditd; the header's time and pid go to
  `additional`, its host fills a gap.
- 10.11 (Phase 10): a Wazuh alert (program in `wazuh.WAZUH_PROGRAMS`, message starting `{`) is
  read by `parsers/wazuh.py`: the alert's own time, `product_name` Wazuh; the header's time and
  pid go to `additional`, its host fills a gap in `observer`.
- 12.4 (Phase 12): a Suricata eve record (program in `suricata.SURICATA_PROGRAMS`, message
  starting `{`) is read by `parsers/suricata.py`: the record's own time, `product_name` Suricata;
  the header's time and pid go to `additional`, its host fills a gap in `observer` (the sensor).
- 12.8 (Phase 12): a Zeek JSON line (program `zeek` or `zeek-<log>`, message starting `{`) is read
  by `parsers/zeek.py` the same way; the tag's `<log>` names the log when the record has no `_path`.
- 12.9 (Phase 12): a Velociraptor row (program `velociraptor-rows`, message starting `{`) is read
  by `parsers/velociraptor.py`; the header's host is the server, kept as `syslog_host` only.
- P3-fix: a link-local IPv6 source with a zone (`fe80::1%eth0`) keeps its address in
  `principal.ip`; the zone goes to `additional["principal_ip_zone"]` (Don, choice B).
"""

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, tzinfo
from typing import Any

from hunter_killer.ingest import RawLog
from hunter_killer.ingest.eventxml import EventProblem, read_event
from hunter_killer.parsers.auditd import AUDIT_PROGRAMS, Record, add_host, audit_fields, read_record
from hunter_killer.parsers.common import PARSERS, ZONE_KEY, split_zone, to_event
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.linux_programs import rules_for as linux_rules_for
from hunter_killer.parsers.suricata import SURICATA_PROGRAMS, eve_fields, read_eve
from hunter_killer.parsers.velociraptor import VELOCIRAPTOR_PROGRAMS, read_row, row_fields
from hunter_killer.parsers.wazuh import WAZUH_PROGRAMS, alert_fields, read_alert
from hunter_killer.parsers.winevtlog import windows_fields
from hunter_killer.parsers.zeek import ZEEK_PROGRAM, log_name_from_program, read_zeek, zeek_fields
from hunter_killer.udm import Action, AuthType, EventType, LogType, Mechanism, UdmEvent

VENDOR = "Linux"
GENERIC = "generic"  # our own label for a message no rule knows (product_event_type)
FUTURE_SLACK = timedelta(days=1)  # how far ahead of the received time a classic line may be

# The part after the time is the same in both formats: " host program[pid]: message".
# - `\S+` is one or more characters that are not spaces: the host.
# - `[^\s\[\]:]+` is one or more characters that are not a space, `[`, `]` or `:`: the program.
#   It allows `-`, `/` and capitals (systemd-logind, /usr/sbin/cron, CRON).
# - `(?:\[(?P<pid>\d+)\])?` is an optional `[digits]`. `(?:...)` groups without capturing; the `?`
#   after it makes the whole group optional.
# - `: ?` is the colon and an optional space; `(?P<message>.*)` is everything left.
# No part can match the same character as its neighbour (a space ends the host, and the program
# can't hold a space, `[` or `:`), and nothing is repeated inside a repeat, so the regex engine
# never backtracks much: it stays fast on hostile lines (no ReDoS).
#
# Block 7.10: rsyslog's forward templates write only the first 32 characters of the tag
# ("program[pid]:"), so a long tag loses its colon. The second branch, after `|`, reads that one
# shape and nothing else:
# - `(?=[^\s:]{32} )` is a lookahead: it checks, without using them up, that exactly 32
#   characters that are not spaces or colons come next, then a space.
# - the program (`cutprog`) and an optional `[digits` with an optional `]` must then use up exactly
#   those 32 characters, because none of them can match the space after them.
# `(?:A|B)` tries A, then B. Group names must differ between the branches, so B's are `cut...`.
_REST = (
    r" (?P<host>\S+) "
    r"(?:(?P<program>[^\s\[\]:]+)(?:\[(?P<pid>\d+)\])?: ?"
    r"|(?=[^\s:]{32} )(?P<cutprog>[^\s\[\]:]+)(?:\[(?P<cutpid>\d*)(?P<cutclose>\])?)? )"
    r"(?P<message>.*)"
)

# An optional `<PRI>` in front (7.1a): `<`, 1 to 3 digits, `>`. Its value is checked in read_header.
_PRI = r"(?:<(?P<pri>\d{1,3})>)?"

# `(?P<name>...)` captures a part under a name, read back with match["name"].
_CLASSIC = re.compile(
    _PRI + r"(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r" (?P<day>[ \d]\d) (?P<clock>\d\d:\d\d:\d\d)" + _REST,
    # ASCII: `\d` means 0-9 only (in Python it would otherwise match digits of every script) and
    # `\s` only ASCII spaces. `.` matches any character but "\n", so a line end can't hide inside.
    re.ASCII,
)
_ISO = re.compile(
    _PRI + r"(?P<stamp>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d))" + _REST,
    re.ASCII,
)
# RFC 5424, section 6.2.1: the names of the 24 facilities and 8 severities, by number. These are
# the short names rsyslog and syslog-ng use.
FACILITIES = (
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
    "uucp", "cron", "authpriv", "ftp", "ntp", "security", "console", "solaris-cron",
    "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
)  # fmt: skip
SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
MAX_PRI = len(FACILITIES) * len(SEVERITIES) - 1  # 191: facility 23, severity 7
# RFC 5424 (7.1b), up to the structured data: "<PRI>1 TIME HOST APP PROCID MSGID rest". Each field
# is `-` or 1 to N characters that are not spaces, so no two parts can match the same character
# and the regex can't backtrack much. The rest (structured data, then the message) is read by
# _structured_data in plain Python.
_RFC5424 = re.compile(
    r"<(?P<pri>\d{1,3})>1 "
    r"(?P<stamp>-|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)) "
    r"(?P<host>\S{1,255}) (?P<app>\S{1,48}) (?P<procid>\S{1,128}) (?P<msgid>\S{1,32}) "
    r"(?P<rest>.*)",
    re.ASCII,
)
NIL = "-"  # RFC 5424's NILVALUE: "this field has no value"
BOM_TEXT = "\ufeff"  # a BOM as text: RFC 5424 lets a sender put one before a UTF-8 message
_BROKEN_SD = "broken structured data in the RFC 5424 header"
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


# A dataclass writes __init__, __eq__ and __repr__ for us from the fields below.
# frozen=True: no changes after creation. slots=True: a smaller object with no stray attributes.
@dataclass(frozen=True, slots=True)
class Header:
    """The header of one syslog line, and the message after it."""

    time: datetime  # always with a timezone
    host: str | None  # None only when an RFC 5424 sender wrote "-"
    program: str | None  # the same
    pid: str | None  # text, as UDM stores it; None when the line has no [pid]
    message: str
    pri: int | None = None  # the <PRI> of a line from the network (7.1a); None for file lines
    msgid: str | None = None  # RFC 5424 only (7.1b)
    structured_data: str | None = None  # RFC 5424 only, as written: "[id name=\"value\"]..."
    tag_cut: bool = False  # Block 7.10: the tag was cut at 32 characters (the program may be short)


def read_header(text: str, *, received_at: datetime, tz: tzinfo) -> Header:
    """Split one syslog line into its header and message; `ParseError` if it has no header."""
    # fullmatch: the pattern must cover the whole text, start to end. It is stricter than `^...$`,
    # where `$` would also accept a line end ("\n") at the very end.
    if match := _CLASSIC.fullmatch(text):
        time = _classic_time(match, received_at=received_at, tz=tz)
    elif match := _ISO.fullmatch(text):
        time = _iso_time(match["stamp"])
    elif match := _RFC5424.fullmatch(text):
        return _rfc5424(match)
    else:
        raise ParseError("no syslog header (time, host, program:) at the start of the line")
    if match["cutprog"] is None:
        program, pid, tag_cut = match["program"], match["pid"], False  # pid None if not there
    else:
        # A cut tag keeps its pid only when the whole "[digits]" survived the cut.
        whole_pid = match["cutclose"] is not None and match["cutpid"]
        program, pid, tag_cut = match["cutprog"], match["cutpid"] if whole_pid else None, True
    return Header(
        time=time,
        host=match["host"],
        program=program,
        pid=pid,
        message=match["message"],
        pri=_pri(match["pri"]),
        tag_cut=tag_cut,
    )


def _rfc5424(match: re.Match[str]) -> Header:
    """The header of an RFC 5424 line; see the module docstring."""
    pri = _pri(match["pri"])  # checked first: a bad PRI is the same error in every format
    if match["stamp"] == NIL:
        raise ParseError("no time in the RFC 5424 header")
    structured_data, message = _structured_data(match["rest"])
    return Header(
        time=_iso_time(match["stamp"]),
        host=_value(match["host"]),
        program=_value(match["app"]),
        pid=_value(match["procid"]),
        message=message.removeprefix(BOM_TEXT),
        pri=pri,
        msgid=_value(match["msgid"]),
        structured_data=structured_data,
    )


def _value(field: str) -> str | None:
    """An RFC 5424 header field, or None for the NILVALUE `-`."""
    return None if field == NIL else field


def _structured_data(rest: str) -> tuple[str | None, str]:
    """Split "STRUCTURED-DATA[ MSG]" into the structured data (None for `-`) and the message.

    The structured data is `-`, or one or more elements written next to each other:
    `[id name="value" ...][id2 ...]`. Inside a quoted value a backslash escapes the next
    character, so `\\]`, `\\"` and `\\\\` don't end anything. One pass from left to right, each
    character looked at once: it can't be made slow (no backtracking, unlike a regex).
    """
    if rest.startswith(NIL):
        end = len(NIL)
        found = None
    else:
        end = 0
        while end < len(rest) and rest[end] == "[":
            end = _element_end(rest, end)
        if end == 0:  # it doesn't start with "[" (or "-"): not structured data at all
            raise ParseError(_BROKEN_SD)
        found = rest[:end]
    after = rest[end:]
    if after == "":
        return found, ""  # no MSG: an empty message
    if not after.startswith(" "):  # "[a]x" or "-x": something glued to the structured data
        raise ParseError(_BROKEN_SD)
    return found, after[1:]


def _element_end(text: str, start: int) -> int:
    """The index just after the "]" that closes the element starting at text[start] ("[")."""
    position = start + 1
    # An element needs a name (its SD-ID): "[]" and "[ x]" are broken.
    if position >= len(text) or text[position] in ' ]="':
        raise ParseError(_BROKEN_SD)
    in_quotes = False
    while position < len(text):
        char = text[position]
        if in_quotes:
            if char == "\\":
                position += 2  # skip the backslash and the character it escapes
                continue
            if char == '"':
                in_quotes = False
        elif char == '"':
            in_quotes = True
        elif char == "]":
            return position + 1
        position += 1
    raise ParseError(_BROKEN_SD)  # the text ended inside the element


def _pri(digits: str | None) -> int | None:
    """The <PRI> number, checked: 0 to 191 (facility 0 to 23 times 8, plus severity 0 to 7)."""
    if digits is None:
        return None
    pri = int(digits)  # at most 3 ASCII digits (the regex), so int() is always safe here
    if pri > MAX_PRI:
        raise ParseError(f"syslog priority <{digits}> is over {MAX_PRI}")
    return pri


def _classic_time(match: re.Match[str], *, received_at: datetime, tz: tzinfo) -> datetime:
    """`Dec  5 08:49:01` in timezone `tz`, with the year picked by the year rule."""
    month = _MONTHS.index(match["month"]) + 1  # index 0 is January, month 1
    day = int(match["day"])  # int(" 5") is 5: int() ignores the leading space
    hour, minute, second = (int(part) for part in match["clock"].split(":"))
    # The received year as the machine that wrote the line saw it.
    year = received_at.astimezone(tz).year
    when = _make_time(year, month, day, hour, minute, second, tz, match)
    if when - received_at > FUTURE_SLACK:
        # More than a day ahead: the line was written last year (a Dec 31 line read in January).
        when = _make_time(year - 1, month, day, hour, minute, second, tz, match)
    return when


def _make_time(
    year: int,
    month: int,
    day: int,
    hour: int,
    minute: int,
    second: int,
    tz: tzinfo,
    match: re.Match[str],
) -> datetime:
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=tz)
    except ValueError:  # day 32, hour 24, second 60, or Feb 29 in a year without one
        stamp = f"{match['month']} {match['day'].strip()} {match['clock']}"
        raise ParseError(f"header time {stamp} is not a real date in {year}") from None


def _iso_time(stamp: str) -> datetime:
    try:
        # fromisoformat reads the date, time, fraction and offset; Python 3.11+ accepts "Z".
        return datetime.fromisoformat(stamp)
    except ValueError:  # month 13, offset +25:00 and the like: the shape was right, the value not
        raise ParseError("header time is not a real date and time") from None


# --- 8b: sshd logins ---------------------------------------------------------------------------

# Program names that write sshd login lines: classic sshd, and the split programs of OpenSSH 9.8+.
SSHD_PROGRAMS = frozenset({"sshd", "sshd-session", "sshd-auth"})

# The end of every sshd login line: " from <source>[ port <n>][ ssh2[: key details]]".
# The source is `\S+`: an IP, or a host name when sshd's UseDNS is on. `\d{1,5}` is 1 to 5 digits.
_FROM = r" from (?P<source>\S+)(?: port (?P<port>\d{1,5}))?(?: ssh2(?:: .*)?)?"
# `(?P<user>.*)` is greedy: it first takes the whole rest of the line, then gives characters back
# until the `_FROM` part fits. So it stops at the LAST " from ". The real source is always last,
# because sshd writes it after the user name, which the client chose.
_FAILED = re.compile(
    r"Failed (?P<method>password|publickey) for (?P<invalid>invalid user )?(?P<user>.*)" + _FROM,
    re.ASCII,
)
_INVALID_USER = re.compile(r"Invalid user (?P<user>.*)" + _FROM, re.ASCII)
_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>.*)" + _FROM,
    re.ASCII,
)
_MECHANISMS = {
    "password": Mechanism.USERNAME_PASSWORD,
    "keyboard-interactive/pam": Mechanism.USERNAME_PASSWORD,
    "publickey": Mechanism.MECHANISM_OTHER,
}


# Each rule reads one row of the table. It returns the event's fields, or None when its row
# does not fit the message, so the next rule can try.
def _failed(message: str) -> dict[str, Any] | None:
    if not (match := _FAILED.fullmatch(message)):
        return None
    method = match["method"]
    return _login(match, f"sshd_failed_{method}", Action.BLOCK, _MECHANISMS[method], method)


def _invalid_user(message: str) -> dict[str, Any] | None:
    if not (match := _INVALID_USER.fullmatch(message)):
        return None
    return _login(match, "sshd_invalid_user", Action.BLOCK, Mechanism.MECHANISM_UNSPECIFIED, None)


def _accepted(message: str) -> dict[str, Any] | None:
    if not (match := _ACCEPTED.fullmatch(message)):
        return None
    method = match["method"]
    return _login(match, "sshd_accepted", Action.ALLOW, _MECHANISMS[method], method)


_SSHD_RULES = (_failed, _invalid_user, _accepted)


def _login(
    match: re.Match[str], label: str, action: Action, mechanism: Mechanism, method: str | None
) -> dict[str, Any]:
    """The fields of one sshd login, except the header (the caller adds that to `target`)."""
    principal: dict[str, Any] = {}
    additional: dict[str, str] = {}
    # A link-local IPv6 source carries its zone ("%eth0"); UDM takes only the address (P3-fix).
    source, zone = split_zone(match["source"])
    try:
        ipaddress.ip_address(source)  # raises ValueError when it is not an IP
        principal["ip"] = [source]
    except ValueError:
        principal["hostname"] = source  # UseDNS: sshd wrote the client's name
    if zone is not None:
        additional[ZONE_KEY] = zone
    if match["port"] is not None:
        principal["port"] = int(match["port"])  # pydantic refuses 70000 -> ParseError
    target: dict[str, Any] = {}
    if match["user"]:  # "" when the client sent an empty name: leave the user out
        target["user"] = {"userid": match["user"]}
    if method is not None:
        additional["auth_method"] = method
    # .groupdict() gives every named group; "invalid" exists only in the Failed pattern.
    if match.groupdict().get("invalid"):
        additional["invalid_user"] = "true"
    return {
        "metadata": {"event_type": EventType.USER_LOGIN, "product_event_type": label},
        "principal": principal,
        "target": target,
        "security_result": [{"action": [action]}],
        "extensions": {"auth": {"type": AuthType.AUTHTYPE_UNSPECIFIED, "mechanism": [mechanism]}},
        "additional": additional,
    }


# --- 8c: pam sessions, sudo, repeated messages -------------------------------------------------

SUDO = "sudo"
SYSMON = "sysmon"  # Sysmon for Linux (Block 10.3): its message is one event XML element

# `[^:()]+` is the pam service name (sshd, sudo, cron, ...): anything but ":", "(" and ")".
# `[^\s(]+` is the user name: no spaces and no "(", so it stops at "(uid=".
_PAM_SESSION = re.compile(
    r"pam_unix\([^:()]+:session\): session (?P<kind>opened|closed) for user (?P<user>[^\s(]+)"
    r"(?:\(uid=(?P<uid>\d+)\))?(?: by .*)?",
    re.ASCII,
)
# sudo writes the user padded with spaces on the left, then " : ", then the KEY=value list.
_SUDO = re.compile(r" *(?P<user>\S+) : (?P<rest>.*)", re.ASCII)
_SUDO_DENIED = re.compile(r"\d+ incorrect password attempts?|user NOT in sudoers", re.ASCII)
_SUDO_SEPARATOR = " ; "
_COMMAND = "COMMAND="
# rsyslog writes "message repeated 5 times: [ <the message>]"; the space after "[" is optional.
# `\d{1,10}` is 1 to 10 digits: a 10-digit count is already in the billions, and an unbounded `\d+`
# let a hostile line make `int()` fail on a 5,000-digit number (P3-fix, Don 2026-12-11).
_REPEATED = re.compile(r"message repeated (?P<count>\d{1,10}) times: \[ ?(?P<inner>.*)\]", re.ASCII)


def _pam_session(message: str) -> dict[str, Any] | None:
    if not (match := _PAM_SESSION.fullmatch(message)):
        return None
    target = {"user": {"userid": match["user"]}}
    if match["kind"] == "closed":
        return {
            "metadata": {
                "event_type": EventType.USER_LOGOUT,
                "product_event_type": "pam_session_closed",
            },
            "target": target,
        }
    fields: dict[str, Any] = {
        "metadata": {
            "event_type": EventType.GENERIC_EVENT,
            "product_event_type": "pam_session_opened",
        },
        "target": target,
    }
    if match["uid"] is not None:
        fields["additional"] = {"uid": match["uid"]}
    return fields


def _sudo(message: str) -> dict[str, Any] | None:
    if not (match := _SUDO.fullmatch(message)):
        return None
    parts = match["rest"].split(_SUDO_SEPARATOR)
    denied: str | None = None
    if _SUDO_DENIED.fullmatch(parts[0]):
        denied, parts = parts[0], parts[1:]  # the reason comes first, then the usual list
    elif not parts[0].startswith(("TTY=", "PWD=")):
        # "a password is required" and others: not in the table. A command run with no terminal
        # (from SSM, cron or a script) has no TTY= and starts at PWD= (Block 10.9 fix).
        return None
    values: dict[str, str] = {}
    # enumerate() gives each part with its position, so we know where COMMAND starts.
    for index, part in enumerate(parts):
        if part.startswith(_COMMAND):
            # COMMAND is always last: glue the rest back together, " ; " and all.
            values["COMMAND"] = _SUDO_SEPARATOR.join(parts[index:]).removeprefix(_COMMAND)
            break
        # .partition("=") cuts at the first "=": "ENV=A=1" -> ("ENV", "=", "A=1").
        key, _, value = part.partition("=")
        values[key] = value
    runas = values.get("USER")
    command = values.get("COMMAND", "")
    if not runas or not command.strip():
        return None
    result: dict[str, Any] = {"action": [Action.BLOCK if denied else Action.ALLOW]}
    if denied:
        result["summary"] = denied
    return {
        "metadata": {
            "event_type": EventType.PROCESS_LAUNCH,
            "product_event_type": "sudo_denied" if denied else "sudo_command",
        },
        "principal": {"user": {"userid": match["user"]}},
        "target": {
            "user": {"userid": runas},
            # .split() with no argument cuts on any run of spaces; [0] is the program run.
            "process": {"command_line": command, "file": {"full_path": command.split()[0]}},
        },
        "security_result": [result],
    }


def _rules_for(program: str) -> list[Callable[[str], dict[str, Any] | None]]:
    """The rules to try for one program, in order. pam lines can come from any program."""
    rules: list[Callable[[str], dict[str, Any] | None]] = [_pam_session]
    if program in SSHD_PROGRAMS:
        rules.extend(_SSHD_RULES)
    if program == SUDO:
        rules.append(_sudo)
    rules.extend(linux_rules_for(program))  # Block 10.9: cron, logind, systemd, su, accounts ...
    return rules


def _message_fields(program: str, message: str, *, unwrap: bool = True) -> dict[str, Any]:
    """The fields of the first rule that knows this message, or those of a generic event."""
    if unwrap and (match := _REPEATED.fullmatch(message)):
        # One level only: the inner message is read with unwrap=False, so a "message repeated"
        # inside it is just an unknown message.
        fields = _message_fields(program, match["inner"], unwrap=False)
        # .setdefault gives the existing dict, or puts an empty one in first.
        fields.setdefault("additional", {})["repeat_count"] = str(int(match["count"]))
        return fields
    for rule in _rules_for(program):
        if (found := rule(message)) is not None:
            return found
    return {"metadata": {"event_type": EventType.GENERIC_EVENT, "product_event_type": GENERIC}}


def parse_nix_system(raw: RawLog, *, tz: tzinfo = UTC) -> list[UdmEvent]:
    """Parse one syslog line into a list holding one `UdmEvent`.

    `tz` is the timezone of classic lines (HK_SYSLOG_TZ). The `*` makes it keyword-only, so the
    runner must write `tz=...` and can't pass it by position by mistake.
    """
    if raw.log_type is not LogType.NIX_SYSTEM:
        # The runner picked the wrong parser: a bug, so not a ParseError.
        raise ValueError(f"parse_nix_system got a {raw.log_type} record")
    header = read_header(raw.text, received_at=raw.received_at, tz=tz)
    if header.program == SYSMON and header.message.lstrip(" ").startswith("<Event"):
        return [to_event(raw, _linux_sysmon(raw, header, tz))]  # Phase 10, Block 10.3
    # Phase 10, Block 10.10: an audit record sent by the audit syslog plugin. `:=` keeps the
    # record it read, so the message is read once.
    if header.program in AUDIT_PROGRAMS and (record := read_record(header.message.lstrip(" "))):
        return [to_event(raw, _linux_audit(raw, header, record))]
    # Phase 10, Block 10.11: a Wazuh alert, one alerts.json line sent by rsyslog's imfile.
    if header.program in WAZUH_PROGRAMS and header.message.lstrip(" ").startswith("{"):
        return [to_event(raw, _wazuh_alert(raw, header))]
    # Phase 12, Block 12.4: a Suricata eve record, one eve.json line sent by rsyslog's imfile.
    if header.program in SURICATA_PROGRAMS and header.message.lstrip(" ").startswith("{"):
        return [to_event(raw, _suricata_eve(raw, header))]
    # Phase 12, Block 12.8: a Zeek JSON line, sent by rsyslog's imfile as `zeek` or `zeek-<log>`.
    if _is_zeek(header.program) and header.message.lstrip(" ").startswith("{"):
        return [to_event(raw, _zeek(raw, header))]
    # Phase 12, Block 12.9: a Velociraptor row, sent by the server's rsyslog imfile.
    if header.program in VELOCIRAPTOR_PROGRAMS and header.message.lstrip(" ").startswith("{"):
        row = read_row(header.message.lstrip(" "))
        fields = row_fields(row, raw.text, raw.received_at)
        _header_facts(fields, header)  # the header's host is the server, not the client
        return [to_event(raw, fields)]
    noun: dict[str, Any] = {}
    if header.host is not None:
        noun["hostname"] = header.host
    if header.program is not None:
        noun["application"] = header.program
    if header.pid is not None:
        noun["process"] = {"pid": header.pid}
    # An RFC 5424 sender may name no program ("-"): then only the rules for any program apply.
    # Rules read the message without leading spaces (Block 10.9 fix): rsyslog's RFC 5424 output
    # keeps the space that followed the tag (`sshd 845 - -  Failed password ...`), so before this
    # no rule matched a line from the lab's relay, and its logins were stored as generic.
    fields = _message_fields(header.program or "", header.message.lstrip(" "))
    if wire := _wire(header):
        fields.setdefault("additional", {}).update(wire)
    # Logins and logouts happen ON the machine in the header, so it goes to target (so does a
    # web request: the machine answered it). For every other event it is the one that did it:
    # principal.
    login_or_logout = fields["metadata"]["event_type"] in (
        EventType.USER_LOGIN,
        EventType.USER_LOGOUT,
    )
    side = "target" if login_or_logout else "principal"
    if fields["metadata"]["event_type"] is EventType.NETWORK_CONNECTION:
        side = "observer"  # Block 10.9: the kernel that logged a firewall line only saw it
    if fields["metadata"]["event_type"] is EventType.NETWORK_HTTP:
        side = "target"  # Block 13.13: a web server's access line; the server answered
    # `{**a, **b}` makes a new dict with a's items, then b's (what the rule found, such as a user).
    fields[side] = {**noun, **fields.get(side, {})}
    fields["metadata"].update(
        {
            "event_timestamp": header.time,
            "vendor_name": VENDOR,
            "product_name": header.program,
            "description": raw.text,  # the whole line, header included
        }
    )
    return [to_event(raw, fields)]


def _wire(header: Header) -> dict[str, str]:
    """What the header says about the line itself, for `additional` (7.1a, 7.1b, 7.10)."""
    wire: dict[str, str] = {}
    if header.msgid is not None:
        wire["syslog_msgid"] = header.msgid
    if header.structured_data is not None:
        wire["syslog_structured_data"] = header.structured_data
    if header.tag_cut:
        wire["syslog_tag_cut"] = "true"  # additional holds text; "true" says the name may be short
    if header.pri is not None:
        # divmod(38, 8) is (4, 6): facility 4 (auth), severity 6 (info).
        facility, severity = divmod(header.pri, len(SEVERITIES))
        wire.update(
            {"syslog_facility": FACILITIES[facility], "syslog_severity": SEVERITIES[severity]}
        )
    return wire


def _linux_sysmon(raw: RawLog, header: Header, tz: tzinfo) -> dict[str, Any]:
    """Sysmon for Linux: the message is one Windows-style `<Event>`, read like a Windows event.

    The event's own time wins; the header's time and pid are kept in `additional` (log-sources.md,
    "Sysmon, Windows and Linux").
    """
    try:
        record = read_event(header.message.lstrip(" "))
    except EventProblem as problem:
        raise ParseError(str(problem)) from None
    fields = windows_fields(record, tz=tz)
    if header.host is not None:  # `Computer` wins; the header's host only fills a gap
        fields.setdefault("principal", {}).setdefault("hostname", header.host)
    _header_facts(fields, header)
    fields["metadata"]["description"] = raw.text  # the whole line, as for any syslog line
    return fields


def _linux_audit(raw: RawLog, header: Header, record: Record) -> dict[str, Any]:
    """An auditd record over syslog: read as in `AUDITD` files; the header fills gaps.

    The record's own time wins; the header's time and pid are kept in `additional`, as for
    Sysmon for Linux (log-sources.md, "auditd, the Linux audit system").
    """
    fields = audit_fields(record)
    add_host(fields, record.node)  # `node=` first: it names the machine the record is about
    add_host(fields, header.host)
    _header_facts(fields, header)
    fields["metadata"]["description"] = raw.text  # the whole line, as for any syslog line
    return fields


def _wazuh_alert(raw: RawLog, header: Header) -> dict[str, Any]:
    """A Wazuh alert over syslog: read as in `WAZUH` files; the header's host is the manager.

    The alert's own time wins; the header's time and pid are kept in `additional`, as for the
    other sub-parsers (log-sources.md, "Wazuh alerts").
    """
    fields = alert_fields(read_alert(header.message.lstrip(" ")), raw.text)
    if header.host is not None:  # `manager.name` wins; the header's host only fills a gap
        fields.setdefault("observer", {}).setdefault("hostname", header.host)
    _header_facts(fields, header)
    return fields


def _suricata_eve(raw: RawLog, header: Header) -> dict[str, Any]:
    """A Suricata eve record over syslog: read as in `SURICATA_EVE` files; the header's host is
    the sensor. The record's own time wins; the header's time and pid are kept in `additional`,
    as for the other sub-parsers (log-sources.md, "SURICATA_EVE").
    """
    fields = eve_fields(read_eve(header.message.lstrip(" ")), raw.text)
    if header.host is not None:  # eve's `host` wins; the header's host only fills a gap
        fields.setdefault("observer", {}).setdefault("hostname", header.host)
    _header_facts(fields, header)
    return fields


def _is_zeek(program: str | None) -> bool:
    return program is not None and (
        program == ZEEK_PROGRAM or program.startswith(f"{ZEEK_PROGRAM}-")
    )


def _zeek(raw: RawLog, header: Header) -> dict[str, Any]:
    """A Zeek JSON line over syslog: read as in `BRO_JSON` files; the tag's `<log>` names the log
    when the record has no `_path`, and the header's host is the sensor when Zeek names none
    (log-sources.md, "BRO_JSON")."""
    log = log_name_from_program(header.program or "")
    fields = zeek_fields(read_zeek(header.message.lstrip(" ")), raw.text, log)
    if header.host is not None:  # Zeek's own node name wins; the header's host fills a gap
        fields.setdefault("observer", {}).setdefault("hostname", header.host)
    _header_facts(fields, header)
    return fields


# The `additional` names that belong to the syslog header on the routes above.
HEADER_NAMES = (
    "syslog_host",
    "syslog_time",
    "syslog_pid",
    "syslog_msgid",
    "syslog_structured_data",
    "syslog_tag_cut",
    "syslog_facility",
    "syslog_severity",
)


def _header_facts(fields: dict[str, Any], header: Header) -> None:
    """The header's facts into `additional`, for a record read out of a syslog message.

    P10-fix (F1): the record names its own host (`Computer`, `node=`, `agent`), but any program
    can write that text; the header's host is the machine that sent the line, so it is always kept
    as `syslog_host`. The `syslog_*` names belong to the header: a value the record itself gives
    under one of them is kept as `NAME#2` (as a Wazuh name clash is), never mixed with the header's.
    """
    extra = fields.setdefault("additional", {})
    for name in HEADER_NAMES:
        if name in extra:
            value = extra.pop(name)
            number = 2
            while f"{name}#{number}" in extra:  # at most one step per key the record holds
                number += 1
            extra[f"{name}#{number}"] = value
    if header.host is not None:
        extra["syslog_host"] = header.host
    extra["syslog_time"] = header.time.isoformat()
    extra.update(_wire(header))
    if header.pid is not None:
        extra["syslog_pid"] = header.pid


# Register: the runner finds this parser by the inbox folder's log type. A function with an extra
# keyword that has a default still fits `Parser` (one RawLog in, a list of events out).
PARSERS[LogType.NIX_SYSTEM] = parse_nix_system
