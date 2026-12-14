"""Tests for the login details, `extensions.auth`, in `docs/udm-subset.md`.

`extensions.auth.type` says what kind of system the login was to (one value).
`extensions.auth.mechanism` says how the user proved who they are (a list, as in UDM).
The values below are the ones settled in Phase 1, Block 0.
"""

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from hunter_killer.udm import AuthType, Mechanism, UdmEvent, make_event_id


def _login(extensions: Any) -> dict[str, Any]:
    return {
        "metadata": {
            "id": make_event_id("NIX_SYSTEM", "sshd login test line", 1),
            "event_type": "USER_LOGIN",
            "event_timestamp": datetime(2026, 12, 5, 14, 0, tzinfo=UTC),
            "log_type": "NIX_SYSTEM",
        },
        "extensions": extensions,
    }


# One row per line of the "`extensions.auth` values (settled 2026-12-05)" table.
@pytest.mark.parametrize(
    ("login", "auth_type", "mechanism"),
    [
        ("sshd password", "AUTHTYPE_UNSPECIFIED", ["USERNAME_PASSWORD"]),
        ("sshd public key", "AUTHTYPE_UNSPECIFIED", ["MECHANISM_OTHER"]),
        ("sshd Invalid user", "AUTHTYPE_UNSPECIFIED", ["MECHANISM_UNSPECIFIED"]),
        ("ConsoleLogin password", "AUTHTYPE_UNSPECIFIED", ["USERNAME_PASSWORD"]),
        ("ConsoleLogin federated", "AUTHTYPE_UNSPECIFIED", ["MECHANISM_OTHER"]),
    ],
)
def test_settled_login_values_load(login: str, auth_type: str, mechanism: list[str]) -> None:
    event = UdmEvent.model_validate(_login({"auth": {"type": auth_type, "mechanism": mechanism}}))
    assert event.extensions is not None and event.extensions.auth is not None
    assert event.extensions.auth.type is AuthType(auth_type)
    assert event.extensions.auth.mechanism == [Mechanism(m) for m in mechanism]


def test_extensions_are_empty_by_default() -> None:
    """Most events are not logins and carry no login details."""
    event = UdmEvent.model_validate({k: v for k, v in _login(None).items() if k != "extensions"})
    assert event.extensions is None


def test_mechanism_is_empty_by_default() -> None:
    event = UdmEvent.model_validate(_login({"auth": {"type": "AUTHTYPE_UNSPECIFIED"}}))
    assert event.extensions is not None and event.extensions.auth is not None
    assert event.extensions.auth.mechanism == []


@pytest.mark.parametrize(
    ("extensions", "error_at", "kind"),
    [
        # not a UDM auth type
        ({"auth": {"type": "MACHINE_LOGIN"}}, ("auth", "type"), "enum"),
        # plain text, not a list: rejected rather than quietly wrapped
        ({"auth": {"mechanism": "USERNAME_PASSWORD"}}, ("auth", "mechanism"), "list_type"),
        # not a UDM mechanism
        ({"auth": {"mechanism": ["PASSWORD"]}}, ("auth", "mechanism", 0), "enum"),
        # misspelled: the UDM name is `auth`
        ({"authentication": {"type": "SSO"}}, ("authentication",), "extra_forbidden"),
    ],
)
def test_bad_login_details_are_rejected(
    extensions: dict[str, Any], error_at: tuple[str | int, ...], kind: str
) -> None:
    with pytest.raises(ValidationError) as caught:
        UdmEvent.model_validate(_login(extensions))
    found = [(error["loc"], error["type"]) for error in caught.value.errors()]
    assert (("extensions", *error_at), kind) in found, found
