"""Tests for more Linux programs in NIX_SYSTEM: Phase 10, Block 10.9.

Rules: docs/log-sources.md, "Linux programs". The sample file
(tests/samples/NIX_SYSTEM/programs.log) proves real lines and one of each row; these tests
check the edges one at a time.
"""

import time
from datetime import UTC, datetime

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.linux_programs import _logfmt
from hunter_killer.parsers.nix_system import parse_nix_system
from hunter_killer.udm import Action, Direction, EventType, IpProtocol, LogType, Mechanism, UdmEvent

T = datetime(2026, 12, 13, 9, 0, tzinfo=UTC)
STAMP = "2026-12-13T08:00:00+00:00 web1 "


def _one(rest: str, *, stamp: str = STAMP) -> UdmEvent:
    raw = RawLog(
        text=stamp + rest,
        log_type=LogType.NIX_SYSTEM,
        source_file="programs.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    [event] = parse_nix_system(raw)
    return event


def _label(event: UdmEvent) -> str | None:
    return event.metadata.product_event_type


def _userid(noun_user: object) -> str | None:
    return getattr(noun_user, "userid", None)


def _actions(event: UdmEvent) -> list[Action]:
    return [action for result in event.security_result for action in result.action]


# --- the fixes found on the way -------------------------------------------------------------------


def test_an_rfc5424_message_with_two_spaces_is_read() -> None:
    event = _one(
        "Failed password for root from 10.0.2.50 port 4 ssh2",
        stamp="<38>1 2026-12-13T08:00:00+00:00 web1 sshd 845 - -  ",
    )
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert event.metadata.description is not None
    assert "- -  Failed" in event.metadata.description  # the stored line is unchanged


def test_a_sudo_command_with_no_terminal_is_read() -> None:
    event = _one(
        "sudo:     root : PWD=/tmp ; USER=cylon ; COMMAND=/opt/cylon/feeder.sh backfill 30"
    )
    assert _label(event) == "sudo_command"
    assert event.target.process is not None
    assert event.target.process.command_line == "/opt/cylon/feeder.sh backfill 30"


def test_a_sudo_line_that_starts_elsewhere_stays_generic() -> None:
    assert _label(_one("sudo: root : USER=cylon ; COMMAND=/bin/ls")) == "generic"


# --- cron ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("program", ["CRON[1]", "cron[1]", "crond[1]", "/usr/sbin/cron[1]"])
def test_cron_command(program: str) -> None:
    event = _one(f"{program}: (root) CMD (run-parts /etc/cron.hourly)")
    assert event.metadata.event_type is EventType.PROCESS_LAUNCH
    assert _label(event) == "cron_command"
    assert _userid(event.target.user) == "root"
    assert event.target.process is not None
    assert event.target.process.command_line == "run-parts /etc/cron.hourly"
    assert event.principal.application == program.split("[")[0]  # cron, the parent


def test_a_cron_command_runs_to_the_last_bracket() -> None:
    event = _one("CRON[1]: (root) CMD (sh -c (echo) ) x)")
    assert event.target.process is not None
    assert event.target.process.command_line == "sh -c (echo) ) x"


@pytest.mark.parametrize(
    "message",
    [
        "(root) CMD ()",
        "(root) CMD (   )",
        "(CRON) INFO (Running @reboot jobs)",
        "(ro ot) CMD (x)",
        "(root) CMD (x",
    ],
)
def test_other_cron_lines_stay_generic(message: str) -> None:
    assert _label(_one(f"CRON[1]: {message}")) == "generic"


def test_cron_wording_from_another_program_is_not_cron() -> None:
    assert _label(_one("bash[1]: (root) CMD (id)")) == "generic"


# --- systemd-logind and systemd ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("message", "session", "user"),
    [
        ("New session 7 of user don.", "7", "don"),
        ("New session c1 of user lightdm.", "c1", "lightdm"),
        ("New session '12' of user 'jdoe' with class 'user' and type 'tty'.", "12", "jdoe"),
        ("New session 3 of user first.last.", "3", "first.last"),
    ],
)
def test_logind_new_session(message: str, session: str, user: str) -> None:
    event = _one(f"systemd-logind[601]: {message}")
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert _actions(event) == [Action.ALLOW]
    assert _userid(event.target.user) == user
    assert event.target.hostname == "web1"  # the machine logged into
    assert event.additional["session_id"] == session


@pytest.mark.parametrize("message", ["Removed session 7.", "Removed session '7'."])
def test_logind_removed_session(message: str) -> None:
    event = _one(f"systemd-logind[601]: {message}")
    assert event.metadata.event_type is EventType.USER_LOGOUT
    assert event.additional["session_id"] == "7"
    assert event.target.hostname == "web1"


@pytest.mark.parametrize(
    "message",
    [
        "New session 7 of user don",
        "New session of user don.",
        "Session 7 logged out.",
        "Removed session .",
    ],
)
def test_other_logind_lines_stay_generic(message: str) -> None:
    assert _label(_one(f"systemd-logind[601]: {message}")) == "generic"


@pytest.mark.parametrize(
    ("message", "expected", "unit"),
    [
        (
            "Started Daily apt download activities.",
            EventType.SERVICE_START,
            "Daily apt download activities",
        ),
        ("Stopped sysmon.service - Sysmon.", EventType.SERVICE_STOP, "sysmon.service - Sysmon"),
        ("Started x...", EventType.SERVICE_START, "x.."),
    ],
)
def test_systemd_units(message: str, expected: EventType, unit: str) -> None:
    event = _one(f"systemd[1]: {message}")
    assert event.metadata.event_type is expected
    assert event.target.application == unit
    assert event.principal.application == "systemd"


@pytest.mark.parametrize(
    "message", ["Starting ssh.service...", "Finished apt.service.", "Started job", "Stopped ."]
)
def test_other_systemd_lines_stay_generic(message: str) -> None:
    assert _label(_one(f"systemd[1]: {message}")) == "generic"


def test_systemd_wording_from_another_program_is_not_a_service() -> None:
    assert _label(_one("nginx[1]: Started worker.")) == "generic"


# --- su ------------------------------------------------------------------------------------------


def test_su_allowed_and_failed() -> None:
    event = _one("su[2101]: (to root) jdoe on pts/1")
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert _actions(event) == [Action.ALLOW]
    assert _userid(event.principal.user) == "jdoe"
    assert _userid(event.target.user) == "root"
    assert event.extensions is not None and event.extensions.auth is not None
    assert event.extensions.auth.mechanism == [Mechanism.LOCAL]
    assert event.additional["tty"] == "pts/1"
    failed = _one("su[2102]: FAILED SU (to root) jdoe on pts/1")
    assert _label(failed) == "su_failed"
    assert _actions(failed) == [Action.BLOCK]


@pytest.mark.parametrize(
    "message", ["(to root) jdoe", "FAILED su (to root) jdoe on pts/1", "(to ro ot) jdoe on pts/1"]
)
def test_other_su_lines_stay_generic(message: str) -> None:
    assert _label(_one(f"su[1]: {message}")) == "generic"


# --- accounts ------------------------------------------------------------------------------------


def test_useradd_new_user() -> None:
    event = _one(
        "useradd[1]: new user: name=bob, UID=1002, GID=1002, home=/home/bob, shell=/bin/sh"
    )
    assert event.metadata.event_type is EventType.USER_CREATION
    assert _userid(event.target.user) == "bob"
    assert event.additional["uid"] == "1002"
    assert event.additional["shell"] == "/bin/sh"
    assert "from" not in event.additional  # older useradd writes no from=


@pytest.mark.parametrize(
    "message", ["new user: UID=1002, GID=1002", "new user: name=, UID=1", "new user:"]
)
def test_a_new_user_without_a_name_stays_generic(message: str) -> None:
    assert _label(_one(f"useradd[1]: {message}")) == "generic"


def test_the_first_name_wins() -> None:
    event = _one("useradd[1]: new user: name=bob, UID=1, name=evil")
    assert _userid(event.target.user) == "bob"


@pytest.mark.parametrize("program", ["useradd", "groupadd"])
def test_new_group(program: str) -> None:
    event = _one(f"{program}[1]: new group: name=devs, GID=1003")
    assert event.metadata.event_type is EventType.GROUP_CREATION
    assert event.additional["group_name"] == "devs"
    assert event.additional["gid"] == "1003"
    assert event.target.user is None


def test_group_added_to_a_file_without_a_gid() -> None:
    event = _one("groupadd[1]: group added to /etc/gshadow: name=devs")
    assert _label(event) == "group_added"
    assert event.additional["group_file"] == "/etc/gshadow"
    assert "gid" not in event.additional


def test_userdel_and_groupdel() -> None:
    user = _one("userdel[1]: delete user 'bob'")
    assert user.metadata.event_type is EventType.USER_DELETION
    assert _userid(user.target.user) == "bob"
    group = _one("userdel[1]: removed shadow group 'bob' owned by 'bob'")
    assert group.metadata.event_type is EventType.GROUP_DELETION
    assert group.additional["group_owner"] == "bob"
    plain = _one("groupdel[1]: group 'devs' removed")
    assert plain.metadata.event_type is EventType.GROUP_DELETION
    assert "group_file" not in plain.additional


@pytest.mark.parametrize(
    ("message", "label"),
    [
        ("add 'bob' to group 'sudo'", "usermod_add_to_group"),
        ("add 'bob' to shadow group 'sudo'", "usermod_add_to_group"),
        ("delete 'bob' from group 'sudo'", "usermod_delete_from_group"),
        ("delete 'bob' from shadow group 'sudo'", "usermod_delete_from_group"),
    ],
)
def test_usermod_members(message: str, label: str) -> None:
    event = _one(f"usermod[1]: {message}")
    assert event.metadata.event_type is EventType.GROUP_MODIFICATION
    assert _label(event) == label
    assert _userid(event.target.user) == "bob"
    assert event.additional["group_name"] == "sudo"


@pytest.mark.parametrize(
    "message",
    [
        "add 'bob' to group sudo",
        "change user 'bob' shell",
        "add '' to group 'sudo'",
        "add 'b'ob' to group 'x'",
    ],
)
def test_other_usermod_lines_stay_generic(message: str) -> None:
    assert _label(_one(f"usermod[1]: {message}")) == "generic"


def test_account_lines_are_only_read_from_their_programs() -> None:
    assert _label(_one("bash[1]: delete user 'bob'")) == "generic"
    assert _label(_one("usermod[1]: new user: name=bob")) == "generic"


@pytest.mark.parametrize("program", ["passwd", "chpasswd", "sshd"])
def test_a_password_change_from_any_program(program: str) -> None:
    event = _one(f"{program}[1]: pam_unix({program}:chauthtok): password changed for bob")
    assert event.metadata.event_type is EventType.USER_CHANGE_PASSWORD
    assert _userid(event.target.user) == "bob"


# --- kernel firewall lines -----------------------------------------------------------------------

UFW = (
    "[UFW BLOCK] IN=ens5 OUT= MAC=0a:1b SRC=10.0.2.50 DST=10.0.2.30 LEN=60 TTL=64 ID=1 DF "
    "PROTO=TCP SPT=40312 DPT=3389 WINDOW=64240 SYN URGP=0"
)


def test_a_ufw_block() -> None:
    event = _one(f"kernel: {UFW}")
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION
    assert [str(ip) for ip in event.principal.ip] == ["10.0.2.50"]
    assert event.principal.port == 40312
    assert [str(ip) for ip in event.target.ip] == ["10.0.2.30"]
    assert event.target.port == 3389
    assert event.network is not None
    assert event.network.ip_protocol is IpProtocol.TCP
    assert event.network.direction is Direction.INBOUND
    assert _actions(event) == [Action.BLOCK]
    assert event.additional["log_prefix"] == "[UFW BLOCK]"
    assert event.observer is not None and event.observer.hostname == "web1"
    assert event.principal.hostname is None  # the header is the observer, not the source


@pytest.mark.parametrize(
    ("prefix", "actions"),
    [
        ("[UFW ALLOW]", [Action.ALLOW]),
        ("[UFW LIMIT BLOCK]", [Action.BLOCK]),
        ("[UFW AUDIT]", []),
        ("[ 12.5] [UFW BLOCK]", [Action.BLOCK]),  # a kernel time first
        ("[UFW BLOCKED]", []),
        ("my-rule", []),
    ],
)
def test_the_prefix_gives_the_action(prefix: str, actions: list[Action]) -> None:
    event = _one(f"kernel: {UFW.replace('[UFW BLOCK]', prefix)}")
    assert _actions(event) == actions


@pytest.mark.parametrize(
    ("change", "direction"),
    [
        (("IN=ens5 OUT=", "IN= OUT=ens5"), Direction.OUTBOUND),
        (("IN=ens5 OUT=", "IN=ens5 OUT=ens6"), None),
        (("IN=ens5 OUT=", "IN= OUT="), None),
    ],
)
def test_the_direction(change: tuple[str, str], direction: Direction | None) -> None:
    event = _one(f"kernel: {UFW.replace(*change)}")
    assert event.network is not None
    assert event.network.direction is direction


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (("SPT=40312", "SPT=70000"), None),
        (("SPT=40312", "SPT=-1"), None),
        (("SPT=40312", "SPT=123456"), None),
        (("SPT=40312 ", ""), None),
    ],
)
def test_a_bad_port_is_left_out(change: tuple[str, str], expected: int | None) -> None:
    event = _one(f"kernel: {UFW.replace(*change)}")
    assert event.principal.port is expected
    assert event.metadata.event_type is EventType.NETWORK_CONNECTION


def test_another_protocol_is_kept_as_text() -> None:
    event = _one(f"kernel: {UFW.replace('PROTO=TCP', 'PROTO=47')}")
    assert event.network is not None and event.network.ip_protocol is None
    assert event.additional["protocol"] == "47"


@pytest.mark.parametrize(
    "line",
    [
        UFW.replace("SRC=10.0.2.50", "SRC=10.0.2.500"),
        UFW.replace("DST=10.0.2.30 ", ""),
        UFW.replace("PROTO=TCP", "PROTO="),
        UFW.replace("IN=ens5", "XIN=ens5"),
        "Linux version 6.18.12",
    ],
)
def test_a_line_without_the_parts_stays_generic(line: str) -> None:
    assert _label(_one(f"kernel: {line}")) == "generic"


def test_the_first_value_of_a_key_wins() -> None:
    event = _one(f"kernel: {UFW} SRC=203.0.113.9")
    assert [str(ip) for ip in event.principal.ip] == ["10.0.2.50"]


def test_firewall_words_from_another_program_are_not_read() -> None:
    assert _label(_one(f"bash[1]: {UFW}")) == "generic"


def test_an_ipv6_firewall_line() -> None:
    event = _one(f"kernel: {UFW.replace('SRC=10.0.2.50', 'SRC=2001:db8::1')}")
    assert [str(ip) for ip in event.principal.ip] == ["2001:db8::1"]


# --- structured messages -------------------------------------------------------------------------


def test_velociraptor() -> None:
    event = _one("velociraptor[446]: [INFO] 2026-12-13T02:27:00Z Hello there")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.additional["log_level"] == "INFO"
    assert event.additional["log_time"] == "2026-12-13T02:27:00Z"
    assert event.additional["log_message"] == "Hello there"


def test_the_ssm_agent_without_a_component() -> None:
    event = _one("amazon-ssm-agent[827]: 2026-12-13 02:27:36 WARN No component here")
    assert event.additional["log_level"] == "WARN"
    assert "log_component" not in event.additional
    assert event.additional["log_message"] == "No component here"


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ('level=info msg="a \\"b\\" c"', {"level": "info", "msg": 'a "b" c'}),
        ('msg="ends with \\\\" level=warn', {"msg": "ends with \\", "level": "warn"}),
        ("time=1 bare level=debug", {"time": "1", "level": "debug"}),
        ('msg="no end', {"msg": "no end"}),
        ("=x level=a level=b", {"level": "a"}),
        ("", {}),
        ("a=", {"a": ""}),
    ],
)
def test_logfmt(message: str, expected: dict[str, str]) -> None:
    assert _logfmt(message) == expected


def test_logfmt_without_level_or_message_stays_plain() -> None:
    event = _one("dockerd[1]: just some text=here")
    assert event.additional.get("log_level") is None
    assert event.additional.get("log_message") is None


def test_a_logfmt_line_is_not_slow() -> None:
    hostile = 'msg="' + "\\" * 200_000 + " level=" * 50_000
    start = time.perf_counter()
    _logfmt(hostile)
    assert time.perf_counter() - start < 2  # noqa: PLR2004 - one pass, never quadratic


@pytest.mark.parametrize(
    "message",
    [
        '{"message": 5}',
        "[1, 2]",
        "{not json",
        "[" * 100_000 + "]" * 100_000,
        '{"msg": "x"}',
    ],
)
def test_opensearch_that_is_not_its_json_stays_plain(message: str) -> None:
    event = _one(f"opensearch-dashboards[1]: {message}")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert "log_message" not in event.additional


def test_opensearch_tags_that_are_not_text_are_left_out() -> None:
    event = _one('opensearch-dashboards[1]: {"message": "m", "tags": ["a", 1], "@timestamp": 5}')
    assert event.additional["log_message"] == "m"
    assert "log_tags" not in event.additional
    assert "log_time" not in event.additional


# --- Block 10.9 mutation checks: rows the first tests left open -----------------------------------


def test_a_logfmt_line_with_only_a_level_still_counts() -> None:
    event = _one("containerd[1]: level=warn")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.additional["log_level"] == "warn"


def test_a_kernel_time_only_counts_at_the_start() -> None:
    # A "[ 1.5]" later in the prefix is part of the prefix, not a time to cut off.
    event = _one(
        "kernel: MYLOG [ 1.5] IN=eth0 OUT= SRC=198.51.100.7 DST=10.0.2.60 PROTO=TCP SPT=1 DPT=22"
    )
    assert event.additional["log_prefix"] == "MYLOG [ 1.5]"


def test_pam_password_change_needs_the_chauthtok_part() -> None:
    event = _one("passwd[1]: pam_unix(passwd:session): password changed for bob")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
