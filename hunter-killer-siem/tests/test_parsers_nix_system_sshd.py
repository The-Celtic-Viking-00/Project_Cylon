"""Tests for `parsers.nix_system`, second part: Phase 3, Block 8b (sshd login messages).

What 8b maps (docs/log-sources.md, "NIX_SYSTEM" table and "sshd reading rules", Don 2026-12-10):
four sshd rows become `USER_LOGIN` events with the header in `target` (the machine logged into),
`<user>` in `target.user.userid`, the source in `principal.ip` (or `principal.hostname` when sshd
logged a name) and `principal.port`. Every other sshd line stays `generic`, header in `principal`.
"""

import time
from datetime import UTC, datetime

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.nix_system import parse_nix_system
from hunter_killer.udm import Action, AuthType, EventType, LogType, Mechanism, UdmEvent

T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
HEAD = "Dec  9 08:49:01 web1 sshd[1234]: "


def _one(message: str, head: str = HEAD) -> UdmEvent:
    raw = RawLog(
        text=head + message,
        log_type=LogType.NIX_SYSTEM,
        source_file="0123456789abcdef_auth.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    events = parse_nix_system(raw)
    assert len(events) == 1
    return events[0]


def _login(event: UdmEvent) -> tuple[str | None, Action, Mechanism]:
    """The label, the action and the one mechanism of a login event."""
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert len(event.security_result) == 1
    assert len(event.security_result[0].action) == 1
    assert event.extensions is not None and event.extensions.auth is not None
    assert event.extensions.auth.type is AuthType.AUTHTYPE_UNSPECIFIED
    assert len(event.extensions.auth.mechanism) == 1
    return (
        event.metadata.product_event_type,
        event.security_result[0].action[0],
        event.extensions.auth.mechanism[0],
    )


# --- the four rows ------------------------------------------------------------------------------


def test_failed_password() -> None:
    event = _one("Failed password for root from 203.0.113.5 port 52144 ssh2")
    assert _login(event) == ("sshd_failed_password", Action.BLOCK, Mechanism.USERNAME_PASSWORD)
    assert event.target.user is not None and event.target.user.userid == "root"
    assert [str(ip) for ip in event.principal.ip] == ["203.0.113.5"]
    assert event.principal.port == 52144
    assert event.additional == {"auth_method": "password"}


def test_failed_password_for_invalid_user() -> None:
    event = _one("Failed password for invalid user admin from 203.0.113.5 port 52144 ssh2")
    assert _login(event) == ("sshd_failed_password", Action.BLOCK, Mechanism.USERNAME_PASSWORD)
    assert event.target.user is not None and event.target.user.userid == "admin"
    assert event.additional == {"auth_method": "password", "invalid_user": "true"}


def test_failed_publickey_ignores_the_key_after_ssh2() -> None:
    event = _one(
        "Failed publickey for don from 198.51.100.7 port 40022 ssh2: ED25519 SHA256:abcDEF123"
    )
    assert _login(event) == ("sshd_failed_publickey", Action.BLOCK, Mechanism.MECHANISM_OTHER)
    assert event.target.user is not None and event.target.user.userid == "don"
    assert event.principal.port == 40022
    assert event.additional == {"auth_method": "publickey"}


def test_failed_publickey_for_invalid_user() -> None:
    event = _one("Failed publickey for invalid user git from 198.51.100.7 port 40022 ssh2")
    assert _login(event)[0] == "sshd_failed_publickey"
    assert event.additional == {"auth_method": "publickey", "invalid_user": "true"}


def test_invalid_user() -> None:
    event = _one("Invalid user oracle from 203.0.113.5 port 41234")
    assert _login(event) == ("sshd_invalid_user", Action.BLOCK, Mechanism.MECHANISM_UNSPECIFIED)
    assert event.target.user is not None and event.target.user.userid == "oracle"
    assert event.principal.port == 41234
    assert event.additional == {}  # no method is named on this line


@pytest.mark.parametrize(
    ("method", "mechanism"),
    [
        ("password", Mechanism.USERNAME_PASSWORD),
        ("publickey", Mechanism.MECHANISM_OTHER),
        ("keyboard-interactive/pam", Mechanism.USERNAME_PASSWORD),
    ],
)
def test_accepted(method: str, mechanism: Mechanism) -> None:
    event = _one(f"Accepted {method} for don from 198.51.100.7 port 40022 ssh2")
    assert _login(event) == ("sshd_accepted", Action.ALLOW, mechanism)
    assert event.target.user is not None and event.target.user.userid == "don"
    assert event.additional == {"auth_method": method}


def test_accepted_publickey_with_key_details() -> None:
    event = _one("Accepted publickey for don from 198.51.100.7 port 40022 ssh2: RSA SHA256:Zx9")
    assert _login(event) == ("sshd_accepted", Action.ALLOW, Mechanism.MECHANISM_OTHER)


# --- where the header goes ----------------------------------------------------------------------


def test_login_header_goes_to_target() -> None:
    event = _one("Accepted password for don from 198.51.100.7 port 40022 ssh2")
    assert event.target.hostname == "web1"
    assert event.target.application == "sshd"
    assert event.target.process is not None and event.target.process.pid == "1234"
    assert event.principal.hostname is None
    assert event.principal.application is None
    assert event.principal.process is None
    assert event.metadata.product_name == "sshd"
    assert event.metadata.vendor_name == "Linux"
    assert event.metadata.description == HEAD + (
        "Accepted password for don from 198.51.100.7 port 40022 ssh2"
    )


def test_login_without_pid() -> None:
    event = _one(
        "Invalid user oracle from 203.0.113.5 port 41234", head="Dec  9 08:49:01 web1 sshd: "
    )
    assert event.target.process is None


@pytest.mark.parametrize(
    "message",
    [
        "Connection closed by 203.0.113.5 port 52144 [preauth]",
        "Disconnected from user don 198.51.100.7 port 40022",
        "Failed keyboard-interactive/pam for root from 203.0.113.5 port 52144 ssh2",  # not tabled
        "Failed none for invalid user admin from 203.0.113.5 port 52144 ssh2",
        "Server listening on 0.0.0.0 port 22.",
        "Failed password for root",  # no "from"
    ],
)
def test_other_sshd_lines_stay_generic(message: str) -> None:
    event = _one(message)
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.metadata.product_event_type == "generic"
    assert event.principal.hostname == "web1"  # header back in principal
    assert event.target.user is None
    assert event.extensions is None
    assert event.security_result == []


def test_only_sshd_gets_the_sshd_rules() -> None:
    head = "Dec  9 08:49:01 web1 notsshd[1]: "
    event = _one("Failed password for root from 203.0.113.5 port 52144 ssh2", head=head)
    assert event.metadata.event_type is EventType.GENERIC_EVENT


# --- the three reading rules (Don, 2026-12-10) --------------------------------------------------


# The attacker chose the user name below. It copies the end of a real line, " ssh2: ...", so a
# pattern that stopped at the FIRST " from " would read the fake source and treat the rest as key
# details. Reading up to the LAST " from " gets the real one.
FAKE_USER = "x from 192.0.2.66 port 22 ssh2: y"


@pytest.mark.parametrize(
    "message",
    [
        f"Invalid user {FAKE_USER} from 203.0.113.5 port 41234",
        f"Failed password for invalid user {FAKE_USER} from 203.0.113.5 port 41234 ssh2",
        f"Failed publickey for {FAKE_USER} from 203.0.113.5 port 41234 ssh2: RSA SHA256:k",
        f"Accepted password for {FAKE_USER} from 203.0.113.5 port 41234 ssh2",
    ],
)
def test_user_name_cannot_fake_the_source(message: str) -> None:
    # Rule 1: the user is read up to the LAST " from ".
    event = _one(message)
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert event.target.user is not None
    assert event.target.user.userid == FAKE_USER
    assert [str(ip) for ip in event.principal.ip] == ["203.0.113.5"]
    assert event.principal.port == 41234


def test_user_name_with_spaces_on_failed_password() -> None:
    event = _one("Failed password for invalid user bad guy from 203.0.113.5 port 1 ssh2")
    assert event.target.user is not None and event.target.user.userid == "bad guy"


def test_empty_user_name_leaves_user_empty() -> None:
    # sshd writes "Invalid user  from ..." (two spaces) when the client sent an empty name.
    event = _one("Invalid user  from 203.0.113.5 port 41234")
    assert _login(event)[0] == "sshd_invalid_user"
    assert event.target.user is None


def test_host_name_instead_of_ip_goes_to_principal_hostname() -> None:
    # Rule 2: with UseDNS yes, sshd writes the client's host name.
    event = _one("Failed password for root from client.example.com port 52144 ssh2")
    assert _login(event)[0] == "sshd_failed_password"
    assert event.principal.ip == []
    assert event.principal.hostname == "client.example.com"
    assert event.target.hostname == "web1"  # the header still goes to target


def test_ipv6_source() -> None:
    event = _one("Accepted publickey for don from 2001:db8::5 port 40022 ssh2")
    assert [str(ip) for ip in event.principal.ip] == ["2001:db8::5"]


@pytest.mark.parametrize(
    "message",
    [
        "Invalid user oracle from 203.0.113.5",  # rule 3: older OpenSSH, no port
        "Failed password for root from 203.0.113.5 ssh2",
    ],
)
def test_port_is_optional(message: str) -> None:
    event = _one(message)
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert event.principal.port is None


def test_non_ascii_digits_in_the_port_are_not_a_port() -> None:
    # Without the ASCII flag, \d would accept Arabic-Indic digits and int() would read them.
    port = chr(0x0665) * 3
    for message in (
        f"Failed password for root from 203.0.113.5 port {port} ssh2",
        f"Invalid user root from 203.0.113.5 port {port}",
        f"Accepted password for root from 203.0.113.5 port {port} ssh2",
    ):
        assert _one(message).metadata.event_type is EventType.GENERIC_EVENT


def test_port_too_big_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="principal.port"):
        _one("Failed password for root from 203.0.113.5 port 70000 ssh2")


def test_sshd_patterns_stay_fast_on_hostile_input() -> None:
    hostile = "Failed password for " + " from x" * 40_000 + " ssh2 junk"
    started = time.perf_counter()
    event = _one(hostile)  # no match at all: a generic event
    assert time.perf_counter() - started < 1.0
    assert event.metadata.event_type is EventType.GENERIC_EVENT
