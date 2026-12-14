"""Tests for `parsers.cloudtrail`, the rest, part 1: Phase 3, Block 7c.1.

docs/log-sources.md, "AWS_CLOUDTRAIL":

- `eventSource` -> `target.application`; `userAgent` -> `network.http.user_agent`;
  `awsRegion` -> `target.location.name`;
- the outcome (Don, 2026-12-10): a denial (a failed `ConsoleLogin`, or an `errorCode` containing
  `AccessDenied`, `Unauthorized` or `Forbidden`, any case) -> `BLOCK`; any other `errorCode` ->
  `FAIL`; no `errorCode` -> `ALLOW`. `security_result.summary` is `errorMessage`, else `errorCode`;
- `sourceIPAddress`: an IP -> `principal.ip`; `AWS Internal` -> `additional` only; anything else
  (a service name) -> `principal.hostname`.
"""

from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.cloudtrail import parse_cloudtrail
from hunter_killer.udm import Action, LogType, UdmEvent, canonical_json

T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
USER = {"type": "IAMUser", "userName": "alice"}


def _parse(**fields: Any) -> UdmEvent:
    entry: dict[str, Any] = {
        "eventName": "DescribeInstances",
        "eventTime": "2026-12-10T03:59:00Z",
        "userIdentity": USER,
        **fields,
    }
    entry = {k: v for k, v in entry.items() if v is not None}
    raw = RawLog(
        text=canonical_json(entry),
        log_type=LogType.AWS_CLOUDTRAIL,
        source_file="x",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    return parse_cloudtrail(raw)[0]


# --- the three simple fields ---------------------------------------------------------------------


def test_event_source_region_and_user_agent() -> None:
    event = _parse(eventSource="ec2.amazonaws.com", awsRegion="eu-west-2", userAgent="aws-cli/2")
    assert event.target.application == "ec2.amazonaws.com"
    assert event.target.location is not None
    assert event.target.location.name == "eu-west-2"
    assert event.network is not None and event.network.http is not None
    assert event.network.http.user_agent == "aws-cli/2"


def test_simple_fields_missing_give_nothing() -> None:
    event = _parse()
    assert event.target.application is None
    assert event.target.location is None
    assert event.network is None


def test_target_keeps_the_console_login_user() -> None:
    event = _parse(eventName="ConsoleLogin", eventSource="signin.amazonaws.com", awsRegion="x")
    assert event.target.user is not None
    assert event.target.user.userid == "alice"
    assert event.target.application == "signin.amazonaws.com"


@pytest.mark.parametrize("key", ["awsRegion", "userAgent", "errorCode", "errorMessage"])
def test_simple_field_that_is_not_text_is_a_parse_error(key: str) -> None:
    with pytest.raises(ParseError) as caught:
        _parse(**{key: 5})
    assert caught.value.reason == f"{key} is not text"


# --- the outcome -----------------------------------------------------------------------------


def _outcome(event: UdmEvent) -> tuple[list[Action], str | None]:
    assert len(event.security_result) == 1
    result = event.security_result[0]
    return result.action, result.summary


def test_no_error_is_allow_with_no_summary() -> None:
    assert _outcome(_parse()) == ([Action.ALLOW], None)


@pytest.mark.parametrize(
    "code",
    [
        "AccessDenied",
        "AccessDeniedException",
        "Client.UnauthorizedOperation",
        "UnauthorizedAccess",
        "Forbidden",
        "accessdenied",
        "FORBIDDEN",
    ],
)
def test_denials_are_block(code: str) -> None:
    assert _outcome(_parse(errorCode=code))[0] == [Action.BLOCK]


@pytest.mark.parametrize(
    "code",
    [
        "Client.RequestLimitExceeded",
        "ThrottlingException",
        "NoSuchEntity",
        "ValidationException",
        "InvalidParameterValue",
        "Unauthorize",  # close, but not one of the three words
        "",
    ],
)
def test_other_errors_are_fail(code: str) -> None:
    assert _outcome(_parse(errorCode=code))[0] == [Action.FAIL]


def test_summary_is_error_message() -> None:
    event = _parse(errorCode="AccessDenied", errorMessage="Access Denied")
    assert _outcome(event) == ([Action.BLOCK], "Access Denied")


def test_summary_falls_back_to_error_code() -> None:
    assert _outcome(_parse(errorCode="NoSuchEntity")) == ([Action.FAIL], "NoSuchEntity")


def test_failed_console_login_is_block_even_without_error_code() -> None:
    event = _parse(
        eventName="ConsoleLogin",
        responseElements={"ConsoleLogin": "Failure"},
        errorMessage="Failed authentication",
    )
    assert _outcome(event) == ([Action.BLOCK], "Failed authentication")


def test_failed_console_login_with_no_message_has_no_summary() -> None:
    event = _parse(eventName="ConsoleLogin", responseElements={"ConsoleLogin": "Failure"})
    assert _outcome(event) == ([Action.BLOCK], None)


def test_successful_console_login_is_allow() -> None:
    event = _parse(eventName="ConsoleLogin", responseElements={"ConsoleLogin": "Success"})
    assert _outcome(event) == ([Action.ALLOW], None)


def test_failure_marker_only_counts_on_console_login() -> None:
    event = _parse(eventName="GetUser", responseElements={"ConsoleLogin": "Failure"})
    assert _outcome(event)[0] == [Action.ALLOW]


def test_error_message_without_error_code_on_other_calls_is_still_allow() -> None:
    # Only errorCode (or a failed ConsoleLogin) decides; a message alone is kept as the summary.
    assert _outcome(_parse(errorMessage="odd")) == ([Action.ALLOW], "odd")


def test_empty_error_code_and_message_give_no_summary() -> None:
    assert _outcome(_parse(errorCode="", errorMessage="")) == ([Action.FAIL], None)


@pytest.mark.parametrize("response", [{}, {"ConsoleLogin": "Pending"}, {"Other": "Failure"}])
def test_only_the_exact_failure_marker_blocks_a_login(response: dict[str, Any]) -> None:
    event = _parse(eventName="ConsoleLogin", responseElements=response)
    assert _outcome(event)[0] == [Action.ALLOW]


def test_null_response_elements_is_fine() -> None:
    event = _parse(eventName="ConsoleLogin", responseElements=None)
    assert _outcome(event)[0] == [Action.ALLOW]


def test_response_elements_that_is_not_an_object_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="^responseElements is not a JSON object$"):
        _parse(eventName="ConsoleLogin", responseElements="Failure")


def test_console_login_marker_that_is_not_text_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match=r"^responseElements.ConsoleLogin is not text$"):
        _parse(eventName="ConsoleLogin", responseElements={"ConsoleLogin": 0})


# --- sourceIPAddress ---------------------------------------------------------------------------


@pytest.mark.parametrize("address", ["203.0.113.10", "2001:db8::5", "2001:DB8:0:0:0:0:0:5"])
def test_ip_source_goes_to_principal_ip(address: str) -> None:
    event = _parse(sourceIPAddress=address)
    assert event.principal.ip == [ip_address(address)]
    assert event.principal.hostname is None
    assert "sourceIPAddress" not in event.additional


def test_service_name_source_goes_to_principal_hostname() -> None:
    event = _parse(sourceIPAddress="s3.amazonaws.com")
    assert event.principal.hostname == "s3.amazonaws.com"
    assert event.principal.ip == []


def test_aws_internal_goes_to_additional_only() -> None:
    event = _parse(sourceIPAddress="AWS Internal")
    assert event.additional["sourceIPAddress"] == "AWS Internal"
    assert event.principal.ip == []
    assert event.principal.hostname is None


def test_source_keeps_the_principal_user() -> None:
    event = _parse(sourceIPAddress="203.0.113.10")
    assert event.principal.user is not None
    assert event.principal.user.userid == "alice"


def test_aws_service_gets_application_and_hostname() -> None:
    event = _parse(
        userIdentity={"type": "AWSService", "invokedBy": "ec2.amazonaws.com"},
        sourceIPAddress="ec2.amazonaws.com",
    )
    assert event.principal.application == "ec2.amazonaws.com"
    assert event.principal.hostname == "ec2.amazonaws.com"


def test_aws_internal_keeps_the_arn_in_additional() -> None:
    identity = {**USER, "arn": "arn:aws:iam::111122223333:user/alice"}
    event = _parse(userIdentity=identity, sourceIPAddress="AWS Internal")
    assert event.additional == {
        "userIdentity.arn": "arn:aws:iam::111122223333:user/alice",
        "sourceIPAddress": "AWS Internal",
    }


def test_no_source_gives_nothing() -> None:
    event = _parse()
    assert event.principal.ip == []
    assert event.principal.hostname is None


@pytest.mark.parametrize("value", [5, ["203.0.113.10"]])
def test_source_that_is_not_text_is_a_parse_error(value: Any) -> None:
    with pytest.raises(ParseError, match="^sourceIPAddress is not text$"):
        _parse(sourceIPAddress=value)
