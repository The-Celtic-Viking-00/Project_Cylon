"""Tests for `parsers.cloudtrail`, the rest, part 2: Phase 3, Block 7c.2.

docs/log-sources.md, "AWS_CLOUDTRAIL" (Resource table, the `additional` row, and the gaps Don
settled on 2026-12-10):

- `target.resource` from `requestParameters`, first key found wins, in table order;
- an IAM `userName` key -> `target.user.userid`, only when `eventSource` is IAM;
- `requestParameters` -> `additional["requestParameters"]`: sorted keys, no spaces, first
  1,024 characters;
- seven more `additional` keys; non-text values written the JSON way; empty and null skipped;
- a part of the wrong JSON type, or a resource value that is not text -> `ParseError`.
"""

from datetime import UTC, datetime
from typing import Any

import pytest

from hunter_killer.ingest import RawLog
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.cloudtrail import parse_cloudtrail
from hunter_killer.udm import LogType, ResourceType, UdmEvent, canonical_json

T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
IAM = "iam.amazonaws.com"


def _parse(params: Any = None, source: str = "x.amazonaws.com", **fields: Any) -> UdmEvent:
    entry: dict[str, Any] = {
        "eventName": "GetThing",
        "eventTime": "2026-12-10T03:59:00Z",
        "eventSource": source,
        **fields,
    }
    if params is not None:
        entry["requestParameters"] = params
    raw = RawLog(
        text=canonical_json(entry),
        log_type=LogType.AWS_CLOUDTRAIL,
        source_file="x",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    return parse_cloudtrail(raw)[0]


def _resource(params: dict[str, Any]) -> tuple[str, ResourceType] | None:
    resource = _parse(params).target.resource
    if resource is None:
        return None
    assert resource.name is not None and resource.resource_type is not None
    return resource.name, resource.resource_type


# --- resource rules ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({"bucketName": "b", "key": "logs/a.txt"}, ("b/logs/a.txt", ResourceType.STORAGE_OBJECT)),
        ({"bucketName": "b"}, ("b", ResourceType.STORAGE_BUCKET)),
        ({"roleName": "R"}, ("R", ResourceType.SERVICE_ACCOUNT)),
        ({"policyArn": "arn:p"}, ("arn:p", ResourceType.ACCESS_POLICY)),
        ({"policyName": "P"}, ("P", ResourceType.ACCESS_POLICY)),
        ({"instanceId": "i-1"}, ("i-1", ResourceType.VIRTUAL_MACHINE)),
        (
            {"instancesSet": {"items": [{"instanceId": "i-2"}, {"instanceId": "i-3"}]}},
            ("i-2", ResourceType.VIRTUAL_MACHINE),
        ),
        ({"functionName": "f"}, ("f", ResourceType.FUNCTION)),
        ({"dBInstanceIdentifier": "db"}, ("db", ResourceType.DATABASE)),
        ({"groupId": "sg-1"}, ("sg-1", ResourceType.FIREWALL_RULE)),
        ({"vpcId": "vpc-1"}, ("vpc-1", ResourceType.VPC_NETWORK)),
        ({"Host": "x"}, None),
        ({}, None),
    ],
)
def test_resource_rules(params: dict[str, Any], expected: tuple[str, ResourceType] | None) -> None:
    assert _resource(params) == expected


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        # Table order decides when several keys are there.
        ({"vpcId": "v", "bucketName": "b"}, ("b", ResourceType.STORAGE_BUCKET)),
        ({"roleName": "R", "policyArn": "arn:p"}, ("R", ResourceType.SERVICE_ACCOUNT)),
        ({"policyName": "P", "policyArn": "arn:p"}, ("arn:p", ResourceType.ACCESS_POLICY)),
        ({"groupId": "sg", "functionName": "f"}, ("f", ResourceType.FUNCTION)),
        (
            {"instancesSet": {"items": [{"instanceId": "i-9"}]}, "instanceId": "i-1"},
            ("i-1", ResourceType.VIRTUAL_MACHINE),
        ),
        ({"dBInstanceIdentifier": "db", "vpcId": "v"}, ("db", ResourceType.DATABASE)),
    ],
)
def test_first_key_in_table_order_wins(
    params: dict[str, Any], expected: tuple[str, ResourceType]
) -> None:
    assert _resource(params) == expected


@pytest.mark.parametrize(
    "params",
    [
        {"instancesSet": {}},
        {"instancesSet": {"items": []}},
        {"instancesSet": {"items": [{}]}},
        {"bucketName": ""},
    ],
)
def test_empty_shapes_give_no_resource(params: dict[str, Any]) -> None:
    assert _resource(params) is None


def test_empty_key_gives_the_bucket() -> None:
    assert _resource({"bucketName": "b", "key": ""}) == ("b", ResourceType.STORAGE_BUCKET)


# --- IAM userName ------------------------------------------------------------------------------


def test_iam_user_name_goes_to_target_user() -> None:
    event = _parse({"userName": "bob", "policyArn": "arn:p"}, source=IAM)
    assert event.target.user is not None
    assert event.target.user.userid == "bob"
    assert event.target.resource is not None
    assert event.target.resource.name == "arn:p"


def test_user_name_from_another_service_is_not_a_user() -> None:
    assert _parse({"userName": "bob"}, source="s3.amazonaws.com").target.user is None


def test_iam_user_name_keeps_the_principal() -> None:
    event = _parse(
        {"userName": "bob"}, source=IAM, userIdentity={"type": "IAMUser", "userName": "a"}
    )
    assert event.principal.user is not None
    assert event.principal.user.userid == "a"
    assert event.target.user is not None
    assert event.target.user.userid == "bob"


# --- requestParameters text --------------------------------------------------------------------


def test_request_parameters_are_sorted_compact_json() -> None:
    event = _parse({"b": 1, "a": {"y": True, "x": None}})
    assert event.additional["requestParameters"] == '{"a":{"x":null,"y":true},"b":1}'


def test_request_parameters_are_sorted_even_if_the_record_text_is_not() -> None:
    # The splitter always hands over canonical text, but the parser must not rely on it.
    text = (
        '{"eventName":"GetThing","eventTime":"2026-12-10T03:59:00Z",'
        '"requestParameters":{"z":1,"a":2}}'
    )
    raw = RawLog(
        text=text,
        log_type=LogType.AWS_CLOUDTRAIL,
        source_file="x",
        record_index=1,
        occurrence=1,
        received_at=T,
    )
    event = parse_cloudtrail(raw)[0]
    assert event.additional["requestParameters"] == '{"a":2,"z":1}'


def test_request_parameters_are_cut_to_1024_characters() -> None:
    text = _parse({"k": "x" * 5000}).additional["requestParameters"]
    assert len(text) == 1024
    assert text.startswith('{"k":"xxx')


def test_empty_request_parameters_object_is_kept() -> None:
    assert _parse({}).additional["requestParameters"] == "{}"


def test_null_request_parameters_are_skipped() -> None:
    event = _parse(None, requestParameters=None)
    assert "requestParameters" not in event.additional


def test_letters_outside_ascii_are_kept() -> None:
    event = _parse({"n": "Ren\u00e9e"})
    assert event.additional["requestParameters"] == '{"n":"Ren\u00e9e"}'


# --- the other additional keys ------------------------------------------------------------------


def test_the_seven_additional_keys() -> None:
    event = _parse(
        userIdentity={"type": "IAMUser", "accountId": "111122223333", "accessKeyId": "AKIA1"},
        recipientAccountId="111122223333",
        readOnly=True,
        eventType="AwsApiCall",
        errorCode="AccessDenied",
        additionalEventData={"MFAUsed": "Yes"},
    )
    assert event.additional == {
        "userIdentity.accountId": "111122223333",
        "userIdentity.accessKeyId": "AKIA1",
        "recipientAccountId": "111122223333",
        "readOnly": "true",
        "eventType": "AwsApiCall",
        "errorCode": "AccessDenied",
        "additionalEventData.MFAUsed": "Yes",
    }


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (False, "false"),
        (True, "true"),
        (5, "5"),
        (1.5, "1.5"),
        ("x", "x"),
        ({"b": 1, "a": 2}, '{"a":2,"b":1}'),
    ],
)
def test_values_that_are_not_text_are_written_the_json_way(value: Any, text: str) -> None:
    assert _parse(recipientAccountId=value).additional["recipientAccountId"] == text


@pytest.mark.parametrize("value", ["", None])
def test_empty_and_null_values_are_skipped(value: Any) -> None:
    event = _parse(
        userIdentity={"type": "IAMUser", "accessKeyId": value},
        recipientAccountId=value,
        errorCode=value,
    )
    for key in ("userIdentity.accessKeyId", "recipientAccountId", "errorCode"):
        assert key not in event.additional


def test_no_extra_keys_when_nothing_is_there() -> None:
    assert _parse().additional == {}


# --- ParseError ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("params", "reason"),
    [
        ("text", "requestParameters is not a JSON object"),
        ([1], "requestParameters is not a JSON object"),
        ({"bucketName": 5}, "requestParameters.bucketName is not text"),
        ({"bucketName": "b", "key": 5}, "requestParameters.key is not text"),
        ({"roleName": ["R"]}, "requestParameters.roleName is not text"),
        ({"instancesSet": "x"}, "requestParameters.instancesSet is not a JSON object"),
        (
            {"instancesSet": {"items": {}}},
            "requestParameters.instancesSet.items is not a JSON list",
        ),
        (
            {"instancesSet": {"items": ["i-1"]}},
            "requestParameters.instancesSet.items[0] is not a JSON object",
        ),
        (
            {"instancesSet": {"items": [{"instanceId": 7}]}},
            "requestParameters.instancesSet.items[0].instanceId is not text",
        ),
        ({"vpcId": True}, "requestParameters.vpcId is not text"),
    ],
)
def test_wrong_types_are_parse_errors(params: Any, reason: str) -> None:
    with pytest.raises(ParseError) as caught:
        _parse(params)
    assert caught.value.reason == reason


def test_iam_user_name_not_text_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match=r"^requestParameters.userName is not text$"):
        _parse({"userName": 3}, source=IAM)


def test_additional_event_data_not_an_object_is_a_parse_error_on_any_event() -> None:
    with pytest.raises(ParseError, match="^additionalEventData is not a JSON object$"):
        _parse(additionalEventData="x")
