"""The AWS CloudTrail parser: one CloudTrail record (canonical JSON text) in, one UDM event out.

Built in three blocks, following the tables in docs/log-sources.md ("AWS_CLOUDTRAIL"):

- **7a.2 (this part):** the fixed names `AMAZON` / `AWS CloudTrail`; `eventID` ->
  `metadata.product_log_id`; `eventName` -> `metadata.product_event_type` and the event type;
  `eventTime` -> `metadata.event_timestamp`.
- **7b:** who did it (`userIdentity`, by its type) and, for `ConsoleLogin`, the login details.
- **7c.1:** `eventSource`, `userAgent`, `awsRegion`, the outcome (`errorCode`: denials `BLOCK`,
  other errors `FAIL`, Don 2026-12-10) and `sourceIPAddress`.
- **7c.2:** the resource (from `requestParameters`), an IAM `userName` as the target user,
  `requestParameters` as text, and the other `additional` keys (gaps settled by Don, 2026-12-10).
- **P3-fix (Don, 2026-12-11):** a link-local IPv6 `sourceIPAddress` with a zone (`fe80::1%en0`)
  keeps its address in `principal.ip`; the zone goes to `additional["principal_ip_zone"]`.

A missing or unreadable `eventTime` or `eventName` (Don, 2026-12-10) raises `ParseError`: the
record is stored as a parse error and the rest of the file goes on. Reasons never quote the bad
value, because hostile input can be huge or hold secrets.
"""

import json
from datetime import datetime
from ipaddress import ip_address
from typing import Any

from hunter_killer.ingest import RawLog
from hunter_killer.parsers.common import PARSERS, ZONE_KEY, split_zone, to_event
from hunter_killer.parsers.errors import ParseError
from hunter_killer.udm import (
    Action,
    AuthType,
    EventType,
    LogType,
    Mechanism,
    ResourceType,
    UdmEvent,
)

VENDOR = "AMAZON"  # the names Google's own CloudTrail parser uses (log-sources.md)
PRODUCT = "AWS CloudTrail"
IAM_SOURCE = "iam.amazonaws.com"
CONSOLE_LOGIN = "ConsoleLogin"
ROLE_SESSIONS = frozenset({"AssumedRole", "FederatedUser"})  # user ID is the role's name
FEDERATED_LOGINS = frozenset({"AssumedRole", "IdentityCenterUser"})  # signed in through SSO
AWS_INTERNAL = "AWS Internal"  # what AWS writes as the source of its own console actions
# An errorCode containing one of these (any case) means a policy said no (Don, 2026-12-10).
DENIAL_WORDS = ("accessdenied", "unauthorized", "forbidden")
REQUEST_PARAMETERS_CHARS = 1024  # requestParameters can be huge; keep the start (log-sources.md)

# Resource table (log-sources.md), in order; bucketName and instancesSet have their own rules.
_RESOURCE_KEYS_BEFORE_SET = (
    ("roleName", ResourceType.SERVICE_ACCOUNT),
    ("policyArn", ResourceType.ACCESS_POLICY),
    ("policyName", ResourceType.ACCESS_POLICY),
    ("instanceId", ResourceType.VIRTUAL_MACHINE),
)
_RESOURCE_KEYS_AFTER_SET = (
    ("functionName", ResourceType.FUNCTION),
    ("dBInstanceIdentifier", ResourceType.DATABASE),
    ("groupId", ResourceType.FIREWALL_RULE),
    ("vpcId", ResourceType.VPC_NETWORK),
)

# IAM calls that change who may do what, named in full (log-sources.md, rule 2).
_IAM_PERMISSION_CALLS = frozenset(
    {
        "CreateAccessKey",
        "CreatePolicyVersion",
        "SetDefaultPolicyVersion",
        "UpdateAssumeRolePolicy",
        "AddUserToGroup",
        "RemoveUserFromGroup",
    }
)


# --- the five event-type rules, one small function per row of the table -----------------------


def _is_console_login(name: str, source: str | None) -> bool:
    """Rule 1: a sign-in to the AWS web console."""
    return name == CONSOLE_LOGIN


def _is_iam_permission_change(name: str, source: str | None) -> bool:
    """Rule 2: an IAM call that changes permissions. Only IAM counts: S3's PutBucketPolicy
    looks like `Put*Policy` but is not an IAM permission change."""
    if source != IAM_SOURCE:
        return False
    return (
        name.startswith(("Attach", "Detach"))  # a tuple means "any of these"
        or (name.startswith("Put") and name.endswith("Policy"))
        or (name.startswith("Delete") and name.endswith("Policy"))
        or name in _IAM_PERMISSION_CALLS
    )


def _is_creation(name: str, source: str | None) -> bool:
    """Rule 3: something was made."""
    return name.startswith("Create") or name == "RunInstances"


def _is_deletion(name: str, source: str | None) -> bool:
    """Rule 4: something was removed."""
    return name.startswith("Delete") or name == "TerminateInstances"


# Tried in this order; the first rule that says True wins. Rule 5 is the fallback below.
_RULES = (
    (_is_console_login, EventType.USER_LOGIN),
    (_is_iam_permission_change, EventType.USER_RESOURCE_UPDATE_PERMISSIONS),
    (_is_creation, EventType.USER_RESOURCE_CREATION),
    (_is_deletion, EventType.USER_RESOURCE_DELETION),
)


def event_type_for(event_name: str, event_source: str | None) -> EventType:
    """The UDM event type for a CloudTrail `eventName` and `eventSource`."""
    for rule, event_type in _RULES:
        if rule(event_name, event_source):
            return event_type
    return EventType.USER_RESOURCE_ACCESS  # rule 5: anything else


# --- the parser -----------------------------------------------------------------------------------


def parse_cloudtrail(raw: RawLog) -> list[UdmEvent]:
    """Parse one CloudTrail record into a list holding one `UdmEvent`."""
    if raw.log_type is not LogType.AWS_CLOUDTRAIL:
        # The runner picked the wrong parser: a bug, so not a ParseError.
        raise ValueError(f"parse_cloudtrail got a {raw.log_type} record")
    record = _load(raw.text)
    name = _text(record, "eventName")
    if name is None:
        raise ParseError("eventName is missing")
    if not name:
        raise ParseError("eventName is empty")
    source = _text(record, "eventSource")
    fields: dict[str, Any] = {
        "metadata": {
            "event_type": event_type_for(name, source),
            "event_timestamp": _event_time(record),
            "vendor_name": VENDOR,
            "product_name": PRODUCT,
            "product_event_type": name,
            # .get gives None when there is no eventID; to_event refuses a non-text one.
            "product_log_id": record.get("eventID"),
        }
    }
    is_login = name == CONSOLE_LOGIN
    _add_who(fields, record, is_login=is_login)
    _add_where(fields, record, source)
    _add_outcome(fields, record, is_login=is_login)
    _add_source_address(fields, record)
    _add_request(fields, record, source)
    _add_additional(fields, record)
    return [to_event(raw, fields)]


# --- 7c.2: what was touched, and the rest of `additional` -------------------------------------


def _add_request(fields: dict[str, Any], record: dict[str, Any], source: str | None) -> None:
    """The resource, an IAM target user, and `requestParameters` as text, all from one object."""
    params = _object(record, "requestParameters", "requestParameters")
    if params is None:
        return  # often null in real logs, and that is normal
    resource = _resource(params)
    if resource is not None:
        fields.setdefault("target", {})["resource"] = resource
    if source == IAM_SOURCE:
        # In IAM calls, userName names the user being changed (Don, 2026-12-10: IAM only).
        user = _text_at(params, "userName", "requestParameters.userName")
        if user:
            fields.setdefault("target", {})["user"] = {"userid": user}
    text = _json_text(params)[:REQUEST_PARAMETERS_CHARS]  # [:n] keeps the first n characters
    fields.setdefault("additional", {})["requestParameters"] = text


def _resource(params: dict[str, Any]) -> dict[str, Any] | None:
    """`target.resource` from the first matching key, in the order of the table."""
    bucket = _param(params, "bucketName")
    if bucket:
        key = _param(params, "key")
        if key:
            return {"name": f"{bucket}/{key}", "resource_type": ResourceType.STORAGE_OBJECT}
        return {"name": bucket, "resource_type": ResourceType.STORAGE_BUCKET}
    for name_key, resource_type in _RESOURCE_KEYS_BEFORE_SET:
        name = _param(params, name_key)
        if name:
            return {"name": name, "resource_type": resource_type}
    instance = _first_instance_id(params)
    if instance:
        return {"name": instance, "resource_type": ResourceType.VIRTUAL_MACHINE}
    for name_key, resource_type in _RESOURCE_KEYS_AFTER_SET:
        name = _param(params, name_key)
        if name:
            return {"name": name, "resource_type": resource_type}
    return None


def _param(params: dict[str, Any], key: str) -> str | None:
    """One text value from requestParameters."""
    return _text_at(params, key, f"requestParameters.{key}")


def _first_instance_id(params: dict[str, Any]) -> str | None:
    """`requestParameters.instancesSet.items[0].instanceId`, the shape EC2 uses for a list."""
    where = "requestParameters.instancesSet"
    instances = _object(params, "instancesSet", where)
    if instances is None:
        return None
    items = instances.get("items")
    if items is None:
        return None
    if not isinstance(items, list):
        raise ParseError(f"{where}.items is not a JSON list")
    if not items:  # an empty list counts as False
        return None
    first = items[0]
    if not isinstance(first, dict):
        raise ParseError(f"{where}.items[0] is not a JSON object")
    return _text_at(first, "instanceId", f"{where}.items[0].instanceId")


def _add_additional(fields: dict[str, Any], record: dict[str, Any]) -> None:
    """The seven raw fields that have no UDM home, under their own dotted names."""
    identity = record.get("userIdentity") or {}  # already checked to be an object by _add_who
    extra = _object(record, "additionalEventData", "additionalEventData") or {}
    values = {
        "userIdentity.accountId": identity.get("accountId"),
        "userIdentity.accessKeyId": identity.get("accessKeyId"),
        "recipientAccountId": record.get("recipientAccountId"),
        "readOnly": record.get("readOnly"),
        "eventType": record.get("eventType"),
        "errorCode": record.get("errorCode"),
        "additionalEventData.MFAUsed": extra.get("MFAUsed"),
    }
    for key, value in values.items():  # .items() gives (key, value) pairs
        text = _as_text(value)
        if text:  # skip None and "" (Don, 2026-12-10)
            fields.setdefault("additional", {})[key] = text


def _as_text(value: Any) -> str | None:
    """A value as text for `additional`: text as it is, anything else the way JSON writes it."""
    if value is None or isinstance(value, str):
        return value
    return _json_text(value)  # True -> "true", 5 -> "5", {...} -> compact JSON


def _json_text(value: Any) -> str:
    """Compact JSON with sorted keys, like canonical_json, so the same value gives the same text."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# --- 7c.1: where, how it ended, and where from ------------------------------------------------


def _add_where(fields: dict[str, Any], record: dict[str, Any], source: str | None) -> None:
    """The AWS service called, its Region, and the caller's user agent."""
    if source is not None:
        fields.setdefault("target", {})["application"] = source
    region = _text(record, "awsRegion")
    if region is not None:
        fields.setdefault("target", {})["location"] = {"name": region}
    agent = _text(record, "userAgent")
    if agent is not None:
        fields["network"] = {"http": {"user_agent": agent}}


def _add_outcome(fields: dict[str, Any], record: dict[str, Any], *, is_login: bool) -> None:
    """`security_result`: was the call allowed, denied by a policy, or did it fail otherwise?"""
    code = _text(record, "errorCode")
    message = _text(record, "errorMessage")
    if (is_login and _console_login_failed(record)) or (code is not None and _is_denial(code)):
        action = Action.BLOCK
    elif code is not None:
        action = Action.FAIL  # throttled, not found, bad parameter: tried and failed, not denied
    else:
        action = Action.ALLOW
    result: dict[str, Any] = {"action": [action]}
    summary = message or code  # the message if there is one, else the code; "" counts as none
    if summary:
        result["summary"] = summary
    fields["security_result"] = [result]


def _is_denial(code: str) -> bool:
    """True if an errorCode says a policy refused the call, such as `AccessDenied`."""
    lowered = code.lower()  # compare in lower case, so "AccessDenied" and "ACCESSDENIED" match
    return any(word in lowered for word in DENIAL_WORDS)


def _console_login_failed(record: dict[str, Any]) -> bool:
    """True if `responseElements.ConsoleLogin` is "Failure": how AWS marks a failed sign-in."""
    response = _object(record, "responseElements", "responseElements")
    if response is None:
        return False
    return _text_at(response, "ConsoleLogin", "responseElements.ConsoleLogin") == "Failure"


def _add_source_address(fields: dict[str, Any], record: dict[str, Any]) -> None:
    """`sourceIPAddress`: an IP address, a service name, or the words "AWS Internal"."""
    source = _text(record, "sourceIPAddress")
    if source is None:
        return
    if source == AWS_INTERNAL:
        fields.setdefault("additional", {})["sourceIPAddress"] = source
        return
    # A link-local IPv6 address may carry a zone ("%en0"); UDM takes only the address (P3-fix).
    text, zone = split_zone(source)
    try:
        address = ip_address(text)  # raises ValueError if the text is not an IP address
    except ValueError:
        # Not an address: AWS writes the calling service's name here, such as s3.amazonaws.com.
        fields.setdefault("principal", {})["hostname"] = source
    else:
        # `else` on a try runs only when the try part raised nothing.
        fields.setdefault("principal", {})["ip"] = [address]
        if zone is not None:
            fields.setdefault("additional", {})[ZONE_KEY] = zone


# --- 7b: who did it -------------------------------------------------------------------------


def _add_who(fields: dict[str, Any], record: dict[str, Any], *, is_login: bool) -> None:
    """Add the user, the service, `additional` and (for ConsoleLogin) the login details to `fields`.

    `fields` is changed in place: this function adds keys to the dict it was given.
    """
    identity = _object(record, "userIdentity", "userIdentity")
    if identity is not None:
        kind = _text_at(identity, "type", "userIdentity.type")
        user_id = _user_id(identity, kind)
        # The account being logged INTO is the target of a login; for anything else the user
        # is the one doing it (the principal). The brute-force rule groups on target.user.
        side = "target" if is_login else "principal"
        if user_id is not None:
            # setdefault gives fields[side], first creating it as {} if it is not there yet,
            # so 7c can add more to the same noun without replacing this.
            fields.setdefault(side, {})["user"] = {"userid": user_id}
        if kind == "AWSService":
            service = _text_at(identity, "invokedBy", "userIdentity.invokedBy")
            if service is not None:
                fields.setdefault("principal", {})["application"] = service
        additional = _who_additional(identity, kind)
        if additional:  # an empty dict counts as False
            fields.setdefault("additional", {}).update(additional)
    else:
        kind = None  # no userIdentity: the event is still stored, with no user (Don, 2026-12-10)
    if is_login:
        fields["extensions"] = {
            "auth": {"type": AuthType.AUTHTYPE_UNSPECIFIED, "mechanism": [_mechanism(record, kind)]}
        }


def _user_id(identity: dict[str, Any], kind: str | None) -> str | None:
    """The user ID for this `userIdentity.type`, as tabled in log-sources.md."""
    if kind == "AWSService":
        return None  # a service, not a user: see principal.application
    first: str | None = None
    if kind == "IAMUser":
        first = _text_at(identity, "userName", "userIdentity.userName")
    elif kind == "Root":
        # Root has no userName; "root" would clash with Linux's root user, so use the arn.
        first = _text_at(identity, "arn", "userIdentity.arn")
    elif kind in ROLE_SESSIONS:
        first = _role_name(identity)
    # `or` gives the left value unless it is None (or empty); then the fallback chain.
    return first or _fallback_user_id(identity)


def _fallback_user_id(identity: dict[str, Any]) -> str | None:
    """userName, else arn, else principalId: the "anything else" row."""
    for key in ("userName", "arn", "principalId"):
        value = _text_at(identity, key, f"userIdentity.{key}")
        if value:
            return value
    return None


def _role_name(identity: dict[str, Any]) -> str | None:
    """`userIdentity.sessionContext.sessionIssuer.userName`: the role behind a session."""
    context = _object(identity, "sessionContext", "userIdentity.sessionContext")
    if context is None:
        return None
    issuer = _object(context, "sessionIssuer", "userIdentity.sessionContext.sessionIssuer")
    if issuer is None:
        return None
    return _text_at(issuer, "userName", "userIdentity.sessionContext.sessionIssuer.userName")


def _who_additional(identity: dict[str, Any], kind: str | None) -> dict[str, str]:
    """`userIdentity.arn`, and for a role session its session name (the end of the arn)."""
    additional: dict[str, str] = {}
    arn = _text_at(identity, "arn", "userIdentity.arn")
    if arn:
        additional["userIdentity.arn"] = arn
        if kind in ROLE_SESSIONS and "/" in arn:
            # rsplit("/", 1) splits once, from the right: "a/b/c" -> ["a/b", "c"].
            additional["session_name"] = arn.rsplit("/", 1)[1]
    return additional


def _mechanism(record: dict[str, Any], kind: str | None) -> Mechanism:
    """How a console login proved who it was: a password, or a federated (SSO/SAML) sign-in."""
    extra = _object(record, "additionalEventData", "additionalEventData")
    saml = extra is not None and extra.get("SamlProviderArn") is not None
    if saml or kind in FEDERATED_LOGINS:
        return Mechanism.MECHANISM_OTHER
    return Mechanism.USERNAME_PASSWORD


def _load(text: str) -> dict[str, Any]:
    """The record as a dict. The splitter already checked it, but a parser trusts nothing."""
    try:
        record = json.loads(text)
    except (ValueError, RecursionError):
        record = None
    if not isinstance(record, dict):
        raise ParseError("record is not a JSON object")
    return record


def _text(record: dict[str, Any], key: str) -> str | None:
    """`record[key]` if it is text, None if it is missing; a ParseError for anything else."""
    return _text_at(record, key, key)


def _text_at(container: dict[str, Any], key: str, where: str) -> str | None:
    """`container[key]` if it is text, None if missing; ParseError naming `where` otherwise."""
    value = container.get(key)
    if value is not None and not isinstance(value, str):
        raise ParseError(f"{where} is not text")
    return value


def _object(container: dict[str, Any], key: str, where: str) -> dict[str, Any] | None:
    """`container[key]` if it is a JSON object, None if missing; ParseError otherwise."""
    value = container.get(key)
    if value is not None and not isinstance(value, dict):
        raise ParseError(f"{where} is not a JSON object")
    return value


def _event_time(record: dict[str, Any]) -> datetime:
    """`eventTime` as a time with a time zone, such as "2026-12-10T03:59:00Z"."""
    text = _text(record, "eventTime")
    if text is None:
        raise ParseError("eventTime is missing")
    try:
        # fromisoformat reads ISO 8601 times; since Python 3.11 it also accepts the "Z" for UTC.
        when = datetime.fromisoformat(text)
    except ValueError:
        raise ParseError("eventTime is not an ISO 8601 time") from None
    if when.tzinfo is None:
        raise ParseError("eventTime has no time zone")
    return when


PARSERS[LogType.AWS_CLOUDTRAIL] = parse_cloudtrail  # the runner finds the parser here
