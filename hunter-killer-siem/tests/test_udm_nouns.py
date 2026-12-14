"""Tests for the noun fields (principal, target, src, observer) in `docs/udm-subset.md`, "Nouns"."""

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from hunter_killer.udm import ResourceType, UdmEvent, make_event_id


def _event(**nouns: Any) -> dict[str, Any]:
    """A minimal CloudTrail-like event. `**nouns` collects keyword arguments into a dict,
    so `_event(target={...})` adds a `target` section."""
    return {
        "metadata": {
            "id": make_event_id("AWS_CLOUDTRAIL", '{"eventName":"GetObject"}', 1),
            "event_type": "USER_RESOURCE_ACCESS",
            "event_timestamp": datetime(2026, 12, 5, 14, 0, tzinfo=UTC),
            "log_type": "AWS_CLOUDTRAIL",
        },
        **nouns,
    }


def test_cloudtrail_style_nouns_load() -> None:
    """The example from the Block 3 plan: what the CloudTrail parser will produce in Phase 3."""
    event = UdmEvent.model_validate(
        _event(
            target={
                "application": "s3.amazonaws.com",
                "location": {"name": "us-east-2"},
                "resource": {"name": "lab-logs-bucket", "resource_type": "STORAGE_BUCKET"},
            },
            principal={"ip_geo_artifact": [{"location": {"country_or_region": "United States"}}]},
        )
    )
    assert event.target.application == "s3.amazonaws.com"
    assert event.target.location is not None and event.target.location.name == "us-east-2"
    assert event.target.resource is not None
    assert event.target.resource.name == "lab-logs-bucket"
    assert event.target.resource.resource_type is ResourceType.STORAGE_BUCKET
    geo = event.principal.ip_geo_artifact
    assert len(geo) == 1 and geo[0].location is not None
    assert geo[0].location.country_or_region == "United States"


def test_new_nouns_are_empty_by_default() -> None:
    """A syslog event has no resource or region. Leaving them out must be fine."""
    event = UdmEvent.model_validate(_event())
    assert event.target.application is None
    assert event.target.resource is None
    assert event.target.location is None
    assert event.principal.ip_geo_artifact == []


def test_pid_is_text() -> None:
    """UDM stores a process ID as text, so `principal.process.pid = "1234"` finds it."""
    event = UdmEvent.model_validate(_event(principal={"process": {"pid": "1234"}}))
    assert event.principal.process is not None and event.principal.process.pid == "1234"


# Each case names the exact place the error must point at, and the kind of error. Both matter:
# before Block 3, `resource` itself was an unknown field, so a plain "it was rejected" test would
# have passed for the wrong reason.
@pytest.mark.parametrize(
    ("noun", "error_at", "kind"),
    [
        # not a UDM resource type
        (
            {"resource": {"name": "b", "resource_type": "BUCKET"}},
            ("resource", "resource_type"),
            "enum",
        ),
        # `type` is the deprecated UDM name; `resource_type` replaces it
        (
            {"resource": {"name": "b", "type": "STORAGE_BUCKET"}},
            ("resource", "type"),
            "extra_forbidden",
        ),
        # pid must be text, not a number
        ({"process": {"pid": 1234}}, ("process", "pid"), "string_type"),
        # one IP can have several geo results, so this must be a list
        (
            {"ip_geo_artifact": {"location": {"country_or_region": "US"}}},
            ("ip_geo_artifact",),
            "list_type",
        ),
        # misspelled field
        ({"location": {"region": "us-east-2"}}, ("location", "region"), "extra_forbidden"),
        # the country belongs under location
        (
            {"ip_geo_artifact": [{"country_or_region": "US"}]},
            ("ip_geo_artifact", 0, "country_or_region"),
            "extra_forbidden",
        ),
    ],
)
def test_bad_noun_is_rejected(
    noun: dict[str, Any], error_at: tuple[str | int, ...], kind: str
) -> None:
    with pytest.raises(ValidationError) as caught:
        UdmEvent.model_validate(_event(target=noun))
    # `caught.value.errors()` lists every problem pydantic found. `loc` is the path to the field
    # and `type` is the kind of problem, such as "enum" (not in the fixed list).
    found = [(error["loc"], error["type"]) for error in caught.value.errors()]
    assert (("target", *error_at), kind) in found, found


# ---- Block P1-fix (Don, 2026-12-11): a scoped IPv6 address is rejected ----
# Python accepts almost any text after the "%" of an IPv6 scope, even HTML. Don chose to reject
# the address (not strip the scope), so an `ip` field only ever holds a plain address.


@pytest.mark.parametrize("noun", ["principal", "target", "src", "observer", "intermediary"])
@pytest.mark.parametrize(
    "scoped", ["fe80::1%eth0", "fe80::1%<img src=x onerror=alert(1)>", "2001:db8::5%1"]
)
def test_a_scoped_ipv6_address_is_rejected(noun: str, scoped: str) -> None:
    with pytest.raises(ValidationError) as caught:
        UdmEvent.model_validate(_event(**{noun: {"ip": ["192.0.2.1", scoped]}}))
    found = [(error["loc"], error["type"]) for error in caught.value.errors()]
    assert ((noun, "ip"), "value_error") in found, found


def test_plain_addresses_still_load() -> None:
    event = UdmEvent.model_validate(
        _event(principal={"ip": ["192.0.2.1", "fe80::1", "::ffff:1.2.3.4"]})
    )
    assert [str(ip) for ip in event.principal.ip] == ["192.0.2.1", "fe80::1", "::ffff:1.2.3.4"]
