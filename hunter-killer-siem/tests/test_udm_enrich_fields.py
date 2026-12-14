"""Tests for the UDM fields that Phase 8 enrichment fills (Block 8.1a).

Rules: docs/udm-subset.md, "Nouns" (the `ip_geo_artifact` and `asset` rows). The expected values are
written by hand from that table.
"""

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from hunter_killer.udm import EventType, LogType, UdmEvent, make_event_id


def _event(**nouns: Any) -> UdmEvent:
    """A small valid event with the given nouns (such as principal={...})."""
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, "x", 1),
                "event_type": EventType.GENERIC_EVENT,
                "event_timestamp": datetime(2026, 12, 12, tzinfo=UTC),
                "log_type": LogType.NIX_SYSTEM,
            },
            **nouns,
        }
    )


GEO = {
    "ip": "203.0.113.5",
    "location": {
        "country_or_region": "Australia",
        "state": "Queensland",
        "city": "Brisbane",
    },
    "network": {"asn": "64500", "organization_name": "Example Net"},
}

ASSET = {
    "hostname": "web01",
    "asset_id": "i-0abc",
    "category": "web server",
    "attribute": {
        "labels": [
            {"key": "owner", "value": "Don"},
            {"key": "criticality", "value": "high"},
        ]
    },
}


@pytest.mark.parametrize("noun", ["principal", "target", "src", "observer", "intermediary"])
def test_every_noun_takes_a_full_geo_entry_and_an_asset(noun: str) -> None:
    event = _event(**{noun: {"ip_geo_artifact": [GEO], "asset": ASSET}})
    found = getattr(event, noun)
    (geo,) = found.ip_geo_artifact
    assert str(geo.ip) == "203.0.113.5"
    assert (geo.location.country_or_region, geo.location.state, geo.location.city) == (
        "Australia",
        "Queensland",
        "Brisbane",
    )
    assert (geo.network.asn, geo.network.organization_name) == ("64500", "Example Net")
    assert found.asset.hostname == "web01"
    assert found.asset.asset_id == "i-0abc"
    assert found.asset.category == "web server"
    labels = [(label.key, label.value) for label in found.asset.attribute.labels]
    assert labels == [("owner", "Don"), ("criticality", "high")]


def test_the_new_fields_are_all_optional() -> None:
    event = _event(principal={"ip_geo_artifact": [{}], "asset": {"attribute": {}}})
    (geo,) = event.principal.ip_geo_artifact
    assert (geo.ip, geo.location, geo.network) == (None, None, None)
    assert event.principal.asset is not None
    assert event.principal.asset.hostname is None
    assert event.principal.asset.attribute is not None
    assert event.principal.asset.attribute.labels == []
    # A noun with nothing keeps no asset at all.
    assert event.target.asset is None


def test_a_round_trip_through_json_keeps_every_new_value() -> None:
    event = _event(principal={"ip_geo_artifact": [GEO], "asset": ASSET})
    again = UdmEvent.model_validate_json(event.model_dump_json())
    assert again == event


def test_an_event_stored_before_phase_8_still_reads() -> None:
    # Old JSON has only location.country_or_region (or nothing): it must still load.
    old = _event(principal={"ip_geo_artifact": [{"location": {"country_or_region": "Peru"}}]})
    assert old.principal.ip_geo_artifact[0].location.city is None


@pytest.mark.parametrize(
    ("asn", "ok"),
    [
        ("64500", True),
        ("0", True),
        ("4294967295", True),  # the largest 32-bit ASN
        ("AS64500", False),  # UDM keeps the digits only
        ("", False),
        ("64 500", False),
        ("12345678901", False),  # more than 10 digits can't be an ASN
        ("６４５００", False),  # full-width digits are not ASCII digits
    ],
)
def test_asn_is_text_of_digits(asn: str, ok: bool) -> None:
    geo = {"network": {"asn": asn}}
    if ok:
        assert _event(principal={"ip_geo_artifact": [geo]}).principal.ip_geo_artifact[0]
    else:
        with pytest.raises(ValidationError):
            _event(principal={"ip_geo_artifact": [geo]})


def test_asn_must_be_text_not_a_number() -> None:
    with pytest.raises(ValidationError):
        _event(principal={"ip_geo_artifact": [{"network": {"asn": 64500}}]})


@pytest.mark.parametrize(
    "bad",
    [
        {"ip": "not an ip"},
        {"ip": "fe80::1%eth0"},  # a scoped address is refused, as in `ip` (Don, 2026-12-11)
        {"ip": ["203.0.113.5"]},  # one address per entry, not a list
        {"network": {"ip_protocol": "TCP"}},  # only asn and organization_name
        {"location": {"zip": "4000"}},
        {"country": "AU"},
    ],
)
def test_bad_geo_entries_are_refused(bad: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _event(principal={"ip_geo_artifact": [bad]})


@pytest.mark.parametrize(
    "bad",
    [
        {"owner": "Don"},  # the owner is a label, never its own field
        {"attribute": {"labels": [{"key": "owner"}]}},  # a label needs its value
        {"attribute": {"labels": [{"value": "Don"}]}},  # and its key
        {"attribute": {"labels": [{"key": "", "value": "Don"}]}},  # a key can't be empty
        {"attribute": {"labels": {"owner": "Don"}}},  # a list, not a map
        {"attribute": {"roles": ["admin"]}},
        {"hostname": 7},
    ],
)
def test_bad_assets_are_refused(bad: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _event(principal={"asset": bad})


def test_a_label_value_may_be_empty() -> None:
    # An empty CSV cell is still a value the person wrote down; the key is what must be there.
    event = _event(principal={"asset": {"attribute": {"labels": [{"key": "owner", "value": ""}]}}})
    assert event.principal.asset is not None
    assert event.principal.asset.attribute is not None
    assert event.principal.asset.attribute.labels[0].value == ""
