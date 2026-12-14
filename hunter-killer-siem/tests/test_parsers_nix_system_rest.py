"""Tests for `parsers.nix_system`, third part: Phase 3, Block 8c.

What 8c maps (docs/log-sources.md, "NIX_SYSTEM" table and the 8c reading rules, Don 2026-12-10):
pam session lines (any program), sudo commands and denials (program `sudo`), `message repeated N
times` (unwrapped one level), and the sshd rows for the newer program names `sshd-session` and
`sshd-auth`.
"""

from datetime import UTC, datetime

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.nix_system import parse_nix_system
from hunter_killer.udm import Action, EventType, LogType, UdmEvent

T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
STAMP = "Dec  9 22:40:00 web1 "


def _one(rest: str) -> UdmEvent:
    raw = RawLog(
        text=STAMP + rest,
        log_type=LogType.NIX_SYSTEM,
        source_file="0123456789abcdef_auth.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    events = parse_nix_system(raw)
    assert len(events) == 1
    return events[0]


def _userid(noun_user: object) -> str | None:
    return getattr(noun_user, "userid", None)


# --- pam sessions -------------------------------------------------------------------------------


def test_pam_session_opened() -> None:
    event = _one(
        "sshd[4200]: pam_unix(sshd:session): session opened for user don(uid=1000) by (uid=0)"
    )
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.metadata.product_event_type == "pam_session_opened"
    assert _userid(event.target.user) == "don"
    assert event.additional == {"uid": "1000"}
    # Not a login or logout, so the header is the machine that did it: principal.
    assert event.principal.hostname == "web1"
    assert event.principal.application == "sshd"
    assert event.target.hostname is None


@pytest.mark.parametrize(
    "program", ["sudo", "CRON[3301]", "systemd-logind[512]", "sshd-session[9]"]
)
def test_pam_lines_match_any_program(program: str) -> None:
    event = _one(
        f"{program}: pam_unix(x:session): session opened for user root(uid=0) by don(uid=1000)"
    )
    assert event.metadata.product_event_type == "pam_session_opened"
    assert _userid(event.target.user) == "root"


def test_pam_session_closed_is_a_logout_with_the_header_in_target() -> None:
    event = _one("sshd[4200]: pam_unix(sshd:session): session closed for user don")
    assert event.metadata.event_type is EventType.USER_LOGOUT
    assert event.metadata.product_event_type == "pam_session_closed"
    assert _userid(event.target.user) == "don"
    assert event.target.hostname == "web1"
    assert event.target.application == "sshd"
    assert event.target.process is not None and event.target.process.pid == "4200"
    assert event.principal.hostname is None
    assert event.additional == {}


@pytest.mark.parametrize(
    "message",
    [
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=x",
        "pam_unix(sshd:session): session opened for user don(uid=1000) to (uid=0)",
        "pam_unix(sshd:session): session opened for user don(uid=abc) by (uid=0)",
        "pam_unix(sshd:session): session reopened for user don",
        "pam_unix(a:b:session): session opened for user don(uid=1000)",  # ":" in the service
    ],
)
def test_other_pam_lines_stay_generic(message: str) -> None:
    event = _one(f"sshd[1]: {message}")
    assert event.metadata.product_event_type == "generic"


# --- sudo ---------------------------------------------------------------------------------------


def test_sudo_command() -> None:
    event = _one(
        "sudo:      don : TTY=pts/0 ; PWD=/home/don ; USER=root ; COMMAND=/usr/bin/apt update"
    )
    assert event.metadata.event_type is EventType.PROCESS_LAUNCH
    assert event.metadata.product_event_type == "sudo_command"
    assert event.metadata.product_name == "sudo"
    assert _userid(event.principal.user) == "don"
    assert _userid(event.target.user) == "root"
    assert event.target.process is not None
    assert event.target.process.command_line == "/usr/bin/apt update"
    assert event.target.process.file is not None
    assert event.target.process.file.full_path == "/usr/bin/apt"
    assert [r.action for r in event.security_result] == [[Action.ALLOW]]
    assert event.security_result[0].summary is None
    # sudo is the parent: the header stays in principal.
    assert event.principal.hostname == "web1"
    assert event.principal.application == "sudo"
    assert event.target.hostname is None


def test_sudo_pid_stays_in_principal() -> None:
    event = _one("sudo[777]: don : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls")
    assert event.principal.process is not None and event.principal.process.pid == "777"
    assert event.target.process is not None and event.target.process.pid is None


def test_command_keeps_its_own_separators() -> None:
    # Rule 2: everything after COMMAND= is the command, even " ; " inside it.
    event = _one("sudo: don : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh -c echo a ; echo b")
    assert event.target.process is not None
    assert event.target.process.command_line == "/bin/sh -c echo a ; echo b"
    assert event.target.process.file is not None
    assert event.target.process.file.full_path == "/bin/sh"


def test_user_inside_the_command_does_not_change_the_run_as_user() -> None:
    # The command is the user's own text; a " ; USER=" inside it must not be read as a field.
    event = _one("sudo: don : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo x ; USER=evil")
    assert _userid(event.target.user) == "root"
    assert event.target.process is not None
    assert event.target.process.command_line == "/bin/echo x ; USER=evil"


def test_command_word_inside_pwd_does_not_confuse_it() -> None:
    event = _one("sudo: don : TTY=pts/0 ; PWD=/tmp/COMMAND=x ; USER=root ; COMMAND=/bin/ls -la")
    assert event.target.process is not None
    assert event.target.process.command_line == "/bin/ls -la"


def test_sudo_with_group_and_env_parts() -> None:
    line = (
        "sudo: don : TTY=pts/0 ; PWD=/ ; USER=www-data ; GROUP=www-data ; ENV=A=1 ; COMMAND=/bin/id"
    )
    event = _one(line)
    assert event.metadata.product_event_type == "sudo_command"
    assert _userid(event.target.user) == "www-data"


@pytest.mark.parametrize(
    "reason",
    ["3 incorrect password attempts", "1 incorrect password attempt", "user NOT in sudoers"],
)
def test_sudo_denied(reason: str) -> None:
    event = _one(
        f"sudo:    guest : {reason} ; TTY=pts/1 ; PWD=/home/guest ; USER=root ; COMMAND=/bin/bash"
    )
    assert event.metadata.event_type is EventType.PROCESS_LAUNCH
    assert event.metadata.product_event_type == "sudo_denied"
    assert [r.action for r in event.security_result] == [[Action.BLOCK]]
    assert event.security_result[0].summary == reason
    assert _userid(event.principal.user) == "guest"
    assert _userid(event.target.user) == "root"
    assert event.target.process is not None and event.target.process.command_line == "/bin/bash"


@pytest.mark.parametrize(
    "message",
    [
        "don : a password is required ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls",
        "don : TTY=pts/0 ; PWD=/ ; COMMAND=/bin/ls",  # no USER=
        "don : TTY=pts/0 ; PWD=/ ; USER=root",  # no COMMAND=
        "don : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=",  # empty command
        "don : TTY=pts/0 ; PWD=/ ; USER= ; COMMAND=/bin/ls",  # empty run-as user
        "unable to resolve host web1: Name or service not known",
    ],
)
def test_other_sudo_lines_stay_generic(message: str) -> None:
    event = _one(f"sudo: {message}")
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.metadata.product_event_type == "generic"


def test_sudo_rules_only_for_sudo() -> None:
    event = _one("notsudo: don : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls")
    assert event.metadata.product_event_type == "generic"


# --- message repeated ---------------------------------------------------------------------------


def test_repeated_sshd_line_is_parsed_inside() -> None:
    event = _one(
        "sshd[4101]: message repeated 5 times: "
        "[ Failed password for root from 203.0.113.5 port 52144 ssh2]"
    )
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert event.metadata.product_event_type == "sshd_failed_password"
    assert _userid(event.target.user) == "root"
    assert event.additional == {"auth_method": "password", "repeat_count": "5"}
    assert event.metadata.description is not None
    assert event.metadata.description.startswith(STAMP + "sshd[4101]: message repeated")


def test_repeated_without_the_space_after_the_bracket() -> None:
    event = _one(
        "sshd[1]: message repeated 2 times: [Failed password for root from 192.0.2.1 ssh2]"
    )
    assert event.metadata.product_event_type == "sshd_failed_password"


def test_repeated_unknown_message_is_generic_with_a_count() -> None:
    event = _one("kernel: message repeated 3 times: [ eth0: link down]")
    assert event.metadata.product_event_type == "generic"
    assert event.additional == {"repeat_count": "3"}
    assert event.principal.application == "kernel"


def test_repeated_is_unwrapped_one_level_only() -> None:
    inner = "message repeated 2 times: [ Failed password for root from 192.0.2.1 port 1 ssh2]"
    event = _one(f"sshd[1]: message repeated 3 times: [ {inner}]")
    assert event.metadata.product_event_type == "generic"
    assert event.additional == {"repeat_count": "3"}


def test_repeated_sudo_line() -> None:
    event = _one(
        "sudo: message repeated 2 times: "
        "[      don : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls]"
    )
    assert event.metadata.product_event_type == "sudo_command"
    assert event.additional == {"repeat_count": "2"}


# --- newer OpenSSH program names (Don, 2026-12-10) ----------------------------------------------


@pytest.mark.parametrize("program", ["sshd-session", "sshd-auth"])
def test_newer_sshd_program_names(program: str) -> None:
    event = _one(f"{program}[4500]: Accepted publickey for don from 198.51.100.7 port 40050 ssh2")
    assert event.metadata.product_event_type == "sshd_accepted"
    assert event.metadata.product_name == program
    assert event.target.application == program


def test_other_sshd_like_names_are_not_sshd() -> None:
    event = _one("sshd-keygen[1]: Failed password for root from 203.0.113.5 port 1 ssh2")
    assert event.metadata.product_event_type == "generic"
