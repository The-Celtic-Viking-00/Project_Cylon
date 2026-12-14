"""Tests for `parsers.cloudtrail`, first part: Phase 3, Block 7a.2.

What 7a.2 maps (docs/log-sources.md, "AWS_CLOUDTRAIL"): the fixed vendor and product names,
`eventID` -> `metadata.product_log_id`, `eventName` -> `metadata.product_event_type` and the event
type (five rules, first match wins), `eventTime` -> `metadata.event_timestamp`. A missing or
unreadable `eventTime`, or a missing `eventName` (Don, 2026-12-10), is a `ParseError`.
Who did it comes in 7b; the other fields in 7c.
"""

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import PARSERS, ParseError
from hunter_killer.parsers.cloudtrail import event_type_for, parse_cloudtrail
from hunter_killer.udm import EventType, LogType, canonical_json, make_event_id

T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
IAM = "iam.amazonaws.com"
BASE = {
    "eventName": "ConsoleLogin",
    "eventID": "e-1",
    "eventTime": "2026-12-10T03:59:00Z",
    "eventSource": "signin.amazonaws.com",
}


def _raw(entry: dict[str, Any] | None = None, text: str | None = None) -> RawLog:
    return RawLog(
        text=text if text is not None else canonical_json(entry if entry is not None else BASE),
        log_type=LogType.AWS_CLOUDTRAIL,
        source_file="5891b5b522d5df08_x.json.gz",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _with(**changes: Any) -> dict[str, Any]:
    """BASE with some keys changed; a value of None removes the key."""
    entry = {**BASE, **changes}
    return {k: v for k, v in entry.items() if v is not None}


# --- event type rules (log-sources.md, first match wins) ----------------------------------------


@pytest.mark.parametrize(
    ("name", "source", "expected"),
    [
        # 1. ConsoleLogin
        ("ConsoleLogin", "signin.amazonaws.com", EventType.USER_LOGIN),
        # 2. IAM permission changes, only when eventSource is IAM
        ("AttachUserPolicy", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        ("AttachRolePolicy", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        ("DetachGroupPolicy", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        ("PutUserPolicy", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        ("PutRolePolicy", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        ("DeleteRolePolicy", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        ("DeletePolicy", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        ("CreateAccessKey", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        ("CreatePolicyVersion", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        ("SetDefaultPolicyVersion", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        ("UpdateAssumeRolePolicy", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        ("AddUserToGroup", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        ("RemoveUserFromGroup", IAM, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
        # S3's PutBucketPolicy looks like Put*Policy but is not IAM: falls through to ACCESS.
        ("PutBucketPolicy", "s3.amazonaws.com", EventType.USER_RESOURCE_ACCESS),
        # The same IAM-looking names from another service are not permission changes.
        ("AttachUserPolicy", "s3.amazonaws.com", EventType.USER_RESOURCE_ACCESS),
        ("CreateAccessKey", "sts.amazonaws.com", EventType.USER_RESOURCE_CREATION),
        # Not on the IAM list: an IAM CreateUser is a creation, GetUser an access.
        ("CreateUser", IAM, EventType.USER_RESOURCE_CREATION),
        ("CreatePolicy", IAM, EventType.USER_RESOURCE_CREATION),
        ("GetUser", IAM, EventType.USER_RESOURCE_ACCESS),
        ("PutUserPermissionsBoundary", IAM, EventType.USER_RESOURCE_ACCESS),
        # 3. Create* or RunInstances
        ("CreateBucket", "s3.amazonaws.com", EventType.USER_RESOURCE_CREATION),
        ("RunInstances", "ec2.amazonaws.com", EventType.USER_RESOURCE_CREATION),
        # 4. Delete* or TerminateInstances
        ("DeleteBucket", "s3.amazonaws.com", EventType.USER_RESOURCE_DELETION),
        ("DeleteUser", IAM, EventType.USER_RESOURCE_DELETION),
        ("TerminateInstances", "ec2.amazonaws.com", EventType.USER_RESOURCE_DELETION),
        # 5. anything else
        ("DescribeInstances", "ec2.amazonaws.com", EventType.USER_RESOURCE_ACCESS),
        ("GetObject", "s3.amazonaws.com", EventType.USER_RESOURCE_ACCESS),
        ("StopInstances", "ec2.amazonaws.com", EventType.USER_RESOURCE_ACCESS),
        # Prefixes are case-sensitive and must be the start of the name.
        ("createBucket", "s3.amazonaws.com", EventType.USER_RESOURCE_ACCESS),
        ("ReCreateThing", "x.amazonaws.com", EventType.USER_RESOURCE_ACCESS),
        ("ConsoleLoginX", "signin.amazonaws.com", EventType.USER_RESOURCE_ACCESS),
        ("RunInstancesX", "ec2.amazonaws.com", EventType.USER_RESOURCE_ACCESS),
    ],
)
def test_event_type_rules(name: str, source: str | None, expected: EventType) -> None:
    assert event_type_for(name, source) is expected


def test_event_type_with_no_event_source() -> None:
    assert event_type_for("AttachUserPolicy", None) is EventType.USER_RESOURCE_ACCESS


# --- parse_cloudtrail: the event ------------------------------------------------------------------


def test_parse_gives_one_event_with_metadata() -> None:
    raw = _raw()
    events = parse_cloudtrail(raw)
    assert len(events) == 1
    meta = events[0].metadata
    assert meta.id == make_event_id("AWS_CLOUDTRAIL", raw.text, 1)
    assert meta.event_type is EventType.USER_LOGIN
    assert meta.event_timestamp == datetime(2026, 12, 10, 3, 59, tzinfo=UTC)
    assert meta.ingested_timestamp == T
    assert meta.log_type is LogType.AWS_CLOUDTRAIL
    assert meta.vendor_name == "AMAZON"
    assert meta.product_name == "AWS CloudTrail"
    assert meta.product_event_type == "ConsoleLogin"
    assert meta.product_log_id == "e-1"


def test_missing_event_id_is_fine() -> None:
    assert parse_cloudtrail(_raw(_with(eventID=None)))[0].metadata.product_log_id is None


def test_parser_is_registered() -> None:
    assert PARSERS[LogType.AWS_CLOUDTRAIL] is parse_cloudtrail


@pytest.mark.parametrize(
    ("text", "when"),
    [
        ("2026-12-10T03:59:00Z", datetime(2026, 12, 10, 3, 59, tzinfo=UTC)),
        ("2026-12-10T03:59:00.123Z", datetime(2026, 12, 10, 3, 59, 0, 123000, tzinfo=UTC)),
        ("2026-12-09T21:59:00-06:00", datetime(2026, 12, 10, 3, 59, tzinfo=UTC)),
    ],
)
def test_event_time_forms(text: str, when: datetime) -> None:
    assert parse_cloudtrail(_raw(_with(eventTime=text)))[0].metadata.event_timestamp == when


# --- ParseError -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        (_with(eventTime=None), "eventTime is missing"),
        (_with(eventTime=1765339140), "eventTime is not text"),
        (_with(eventTime="yesterday"), "eventTime is not an ISO 8601 time"),
        (_with(eventTime=""), "eventTime is not an ISO 8601 time"),
        (_with(eventTime="2026-12-10T03:59:00"), "eventTime has no time zone"),
        (_with(eventName=None), "eventName is missing"),
        (_with(eventName=5), "eventName is not text"),
        (_with(eventName=""), "eventName is empty"),
        (_with(eventSource=7), "eventSource is not text"),
    ],
)
def test_unreadable_fields_are_parse_errors(entry: dict[str, Any], reason: str) -> None:
    with pytest.raises(ParseError) as caught:
        parse_cloudtrail(_raw(entry))
    assert caught.value.reason == reason


def test_reason_never_quotes_the_bad_time() -> None:
    with pytest.raises(ParseError) as caught:
        parse_cloudtrail(_raw(_with(eventTime="SECRET" * 100)))
    assert "SECRET" not in caught.value.reason


@pytest.mark.parametrize("text", ["[1, 2]", '"text"', "not json"])
def test_record_that_is_not_a_json_object_is_a_parse_error(text: str) -> None:
    with pytest.raises(ParseError, match="^record is not a JSON object$"):
        parse_cloudtrail(_raw(text=text))


def test_event_id_that_is_not_text_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="metadata.product_log_id"):
        parse_cloudtrail(_raw(_with(eventID=12345)))


def test_wrong_log_type_is_a_bug_not_a_parse_error() -> None:
    raw = RawLog(
        text=json.dumps(BASE),
        log_type=LogType.NIX_SYSTEM,
        source_file="x",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    with pytest.raises(ValueError, match="parse_cloudtrail got a NIX_SYSTEM record"):
        parse_cloudtrail(raw)
