"""Tests for `parsers.cloudtrail`, who did it: Phase 3, Block 7b.

docs/log-sources.md, "Who did it" and "Login details for ConsoleLogin":

- the user ID comes from `userIdentity`, by its `type`; it goes to `principal.user.userid`,
  except for `ConsoleLogin`, where it goes to `target.user.userid`;
- `userIdentity.arn` -> `additional["userIdentity.arn"]`; for a role session the session name
  (end of the arn) -> `additional["session_name"]`; `AWSService` -> `principal.application`;
- `ConsoleLogin` gets `extensions.auth`: type `AUTHTYPE_UNSPECIFIED`, mechanism
  `USERNAME_PASSWORD`, or `MECHANISM_OTHER` for a federated login;
- gaps settled by Don (2026-12-10): no `userIdentity` -> no user fields; a part that is not a JSON
  object, or a value that is not text -> `ParseError`; a role session with no role name falls back
  to userName, arn, principalId.
"""

from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.cloudtrail import parse_cloudtrail
from hunter_killer.udm import AuthType, LogType, Mechanism, UdmEvent, canonical_json

T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
ACCOUNT = "111122223333"
USER_ARN = f"arn:aws:iam::{ACCOUNT}:user/alice"
ROLE_ARN = f"arn:aws:sts::{ACCOUNT}:assumed-role/OpsRole/ops-session"


def _parse(identity: Any = None, name: str = "DescribeInstances", **extra: Any) -> UdmEvent:
    entry: dict[str, Any] = {
        "eventName": name,
        "eventTime": "2026-12-10T03:59:00Z",
        "eventSource": "signin.amazonaws.com" if name == "ConsoleLogin" else "ec2.amazonaws.com",
        **extra,
    }
    if identity is not None:
        entry["userIdentity"] = identity
    raw = RawLog(
        text=canonical_json(entry),
        log_type=LogType.AWS_CLOUDTRAIL,
        source_file="x",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    return parse_cloudtrail(raw)[0]


def _role(issuer_name: str | None = "OpsRole", kind: str = "AssumedRole") -> dict[str, Any]:
    issuer: dict[str, Any] = {"type": "Role", "arn": f"arn:aws:iam::{ACCOUNT}:role/OpsRole"}
    if issuer_name is not None:
        issuer["userName"] = issuer_name
    return {
        "type": kind,
        "principalId": "AROAEXAMPLE:ops-session",
        "arn": ROLE_ARN,
        "sessionContext": {"sessionIssuer": issuer},
    }


# --- user ID by userIdentity.type ------------------------------------------------------------


def test_iam_user_uses_user_name() -> None:
    event = _parse({"type": "IAMUser", "userName": "alice", "arn": USER_ARN})
    assert event.principal.user is not None
    assert event.principal.user.userid == "alice"
    assert event.target.user is None


def test_root_uses_arn_not_the_word_root() -> None:
    arn = f"arn:aws:iam::{ACCOUNT}:root"
    event = _parse({"type": "Root", "arn": arn, "principalId": ACCOUNT})
    assert event.principal.user is not None
    assert event.principal.user.userid == arn


def test_root_uses_arn_even_when_a_user_name_is_there() -> None:
    # "root" as a user ID would clash with Linux's root user; the arn is never ambiguous.
    arn = f"arn:aws:iam::{ACCOUNT}:root"
    event = _parse({"type": "Root", "arn": arn, "userName": "root"})
    assert event.principal.user is not None
    assert event.principal.user.userid == arn


@pytest.mark.parametrize("kind", ["AssumedRole", "FederatedUser"])
def test_role_session_uses_role_name_and_keeps_session_name(kind: str) -> None:
    event = _parse(_role(kind=kind))
    assert event.principal.user is not None
    assert event.principal.user.userid == "OpsRole"
    assert event.additional["session_name"] == "ops-session"
    assert event.additional["userIdentity.arn"] == ROLE_ARN


def test_role_session_with_no_role_name_falls_back_to_the_chain() -> None:
    event = _parse(_role(issuer_name=None))
    assert event.principal.user is not None
    assert event.principal.user.userid == ROLE_ARN  # no userName, so the arn
    assert event.additional["session_name"] == "ops-session"


def test_role_session_with_no_session_context_falls_back() -> None:
    identity = _role()
    del identity["sessionContext"]
    event = _parse(identity)
    assert event.principal.user is not None
    assert event.principal.user.userid == ROLE_ARN


def test_aws_service_has_no_user_and_names_the_service() -> None:
    event = _parse({"type": "AWSService", "invokedBy": "ec2.amazonaws.com"})
    assert event.principal.user is None
    assert event.principal.application == "ec2.amazonaws.com"
    assert "userIdentity.arn" not in event.additional


def test_aws_service_never_gets_a_user_even_with_ids() -> None:
    identity = {
        "type": "AWSService",
        "invokedBy": "ec2.amazonaws.com",
        "principalId": "p",
        "arn": "a",
    }
    event = _parse(identity)
    assert event.principal.user is None
    assert event.additional == {"userIdentity.arn": "a"}


def test_aws_service_with_no_invoked_by() -> None:
    event = _parse({"type": "AWSService"})
    assert event.principal.user is None
    assert event.principal.application is None


@pytest.mark.parametrize(
    ("identity", "userid"),
    [
        (
            {"type": "IdentityCenterUser", "userName": "dave", "arn": "a", "principalId": "p"},
            "dave",
        ),
        ({"type": "AWSAccount", "arn": "a", "principalId": "p"}, "a"),
        ({"type": "AWSAccount", "principalId": "p"}, "p"),
        ({"userName": "erin"}, "erin"),  # no type at all
    ],
)
def test_other_types_use_user_name_then_arn_then_principal_id(
    identity: dict[str, Any], userid: str
) -> None:
    event = _parse(identity)
    assert event.principal.user is not None
    assert event.principal.user.userid == userid


def test_identity_with_nothing_usable_gives_no_user() -> None:
    event = _parse({"type": "AWSAccount"})
    assert event.principal.user is None


def test_iam_user_with_no_user_name_falls_back_to_arn() -> None:
    event = _parse({"type": "IAMUser", "arn": USER_ARN})
    assert event.principal.user is not None
    assert event.principal.user.userid == USER_ARN


# --- arn and session name ----------------------------------------------------------------------


def test_arn_goes_to_additional() -> None:
    event = _parse({"type": "IAMUser", "userName": "alice", "arn": USER_ARN})
    assert event.additional == {"userIdentity.arn": USER_ARN}


def test_no_arn_no_additional() -> None:
    assert _parse({"type": "IAMUser", "userName": "alice"}).additional == {}


def test_session_name_only_for_role_sessions() -> None:
    event = _parse({"type": "IAMUser", "userName": "alice", "arn": USER_ARN})
    assert "session_name" not in event.additional


def test_role_arn_without_a_slash_gives_no_session_name() -> None:
    identity = _role()
    identity["arn"] = "odd-arn"
    assert "session_name" not in _parse(identity).additional


# --- ConsoleLogin ------------------------------------------------------------------------------


def test_console_login_user_goes_to_target_not_principal() -> None:
    event = _parse({"type": "IAMUser", "userName": "alice", "arn": USER_ARN}, name="ConsoleLogin")
    assert event.target.user is not None
    assert event.target.user.userid == "alice"
    assert event.principal.user is None


def test_console_login_password_mechanism() -> None:
    event = _parse({"type": "IAMUser", "userName": "alice"}, name="ConsoleLogin")
    assert event.extensions is not None and event.extensions.auth is not None
    assert event.extensions.auth.type is AuthType.AUTHTYPE_UNSPECIFIED
    assert event.extensions.auth.mechanism == [Mechanism.USERNAME_PASSWORD]


@pytest.mark.parametrize(
    ("identity", "extra"),
    [
        (_role(), {}),  # AssumedRole
        ({"type": "IdentityCenterUser", "userName": "dave"}, {}),
        (
            {"type": "IAMUser", "userName": "alice"},
            {
                "additionalEventData": {
                    "SamlProviderArn": "arn:aws:iam::111122223333:saml-provider/x"
                }
            },
        ),
    ],
)
def test_console_login_federated_mechanism(identity: dict[str, Any], extra: dict[str, Any]) -> None:
    event = _parse(identity, name="ConsoleLogin", **extra)
    assert event.extensions is not None and event.extensions.auth is not None
    assert event.extensions.auth.mechanism == [Mechanism.MECHANISM_OTHER]


def test_hidden_user_is_kept_as_written() -> None:
    hidden = "HIDDEN_DUE_TO_SECURITY_REASONS"
    event = _parse({"type": "IAMUser", "userName": hidden}, name="ConsoleLogin")
    assert event.target.user is not None
    assert event.target.user.userid == hidden


def test_other_events_get_no_auth_details() -> None:
    assert _parse({"type": "IAMUser", "userName": "alice"}).extensions is None


# --- missing or broken userIdentity ------------------------------------------------------------


def test_no_user_identity_still_gives_the_event() -> None:
    event = _parse(None)
    assert event.principal.user is None
    assert event.target.user is None
    assert event.additional == {}


def test_console_login_with_no_user_identity_still_gets_auth() -> None:
    event = _parse(None, name="ConsoleLogin")
    assert event.target.user is None
    assert event.extensions is not None and event.extensions.auth is not None


@pytest.mark.parametrize(
    ("identity", "extra", "reason"),
    [
        ("alice", {}, "userIdentity is not a JSON object"),
        ([1], {}, "userIdentity is not a JSON object"),
        ({"type": 5}, {}, "userIdentity.type is not text"),
        ({"type": "IAMUser", "userName": 5}, {}, "userIdentity.userName is not text"),
        ({"type": "Root", "arn": ["x"]}, {}, "userIdentity.arn is not text"),
        ({"principalId": 9}, {}, "userIdentity.principalId is not text"),
        ({"type": "AWSService", "invokedBy": 1}, {}, "userIdentity.invokedBy is not text"),
        (
            {"type": "AssumedRole", "sessionContext": "x"},
            {},
            "userIdentity.sessionContext is not a JSON object",
        ),
        (
            {"type": "AssumedRole", "sessionContext": {"sessionIssuer": 3}},
            {},
            "userIdentity.sessionContext.sessionIssuer is not a JSON object",
        ),
        (
            {"type": "AssumedRole", "sessionContext": {"sessionIssuer": {"userName": 1}}},
            {},
            "userIdentity.sessionContext.sessionIssuer.userName is not text",
        ),
        (
            {"type": "IAMUser"},
            {"additionalEventData": "x"},
            "additionalEventData is not a JSON object",
        ),
    ],
)
def test_broken_parts_are_parse_errors(identity: Any, extra: dict[str, Any], reason: str) -> None:
    with pytest.raises(ParseError) as caught:
        _parse(identity, name="ConsoleLogin", **extra)
    assert caught.value.reason == reason
