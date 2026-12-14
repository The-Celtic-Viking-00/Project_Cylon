"""Tests for the search field map: Phase 4, Block 4.1 (`search/fields.py`).

Rules: docs/architecture.md, "The search field map"; docs/udm-subset.md, "Fields and their
types" and "UDM Search grammar this SIEM implements".
The expected table below is written by hand from udm-subset.md, never generated from the
model, so a field that the walk gets wrong (or a model field added without a doc line)
fails here.
"""

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import duckdb
import pytest
from pydantic import BaseModel

from hunter_killer.search.fields import (
    FIELDS,
    Kind,
    UnknownField,
    additional_field,
    build_fields,
    find_field,
)
from hunter_killer.storage.connection import connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import (
    Action,
    ApplicationProtocol,
    AuthType,
    Direction,
    EventType,
    IpProtocol,
    LogType,
    Mechanism,
    ResourceType,
    Severity,
    UdmEvent,
    make_event_id,
)

T, IP, N, S, F = Kind.TEXT, Kind.IP, Kind.NUMBER, Kind.TIMESTAMP, Kind.FIXED

# path: (kind, in a list?, promoted column or None)
METADATA: dict[str, tuple[Kind, bool, str | None]] = {
    "metadata.id": (T, False, "event_id"),
    "metadata.product_log_id": (T, False, None),
    "metadata.event_type": (F, False, "event_type"),
    "metadata.event_timestamp": (S, False, "event_timestamp"),
    "metadata.ingested_timestamp": (S, False, "ingested_timestamp"),
    "metadata.log_type": (F, False, "log_type"),
    "metadata.vendor_name": (T, False, None),
    "metadata.product_name": (T, False, None),
    "metadata.product_event_type": (T, False, "product_event_type"),
    "metadata.description": (T, False, None),
}
# The same leaves under each of the four nouns (udm-subset.md, "Nouns").
NOUN_LEAVES: dict[str, tuple[Kind, bool]] = {
    "hostname": (T, False),
    "application": (T, False),
    "ip": (IP, True),
    "port": (N, False),
    "mac": (T, True),
    "user.userid": (T, False),
    "user.email_addresses": (T, True),
    "process.pid": (T, False),
    "process.command_line": (T, False),
    "process.file.full_path": (T, False),
    "process.file.sha256": (T, False),
    "resource.name": (T, False),
    "resource.resource_type": (F, False),
    "location.name": (T, False),
    "location.country_or_region": (T, False),
    "ip_geo_artifact.location.name": (T, True),
    "ip_geo_artifact.location.country_or_region": (T, True),
    # Phase 8, Block 8.1a: GeoIP and asset fields (udm-subset.md, "Nouns").
    "location.state": (T, False),
    "location.city": (T, False),
    "ip_geo_artifact.ip": (IP, True),
    "ip_geo_artifact.location.state": (T, True),
    "ip_geo_artifact.location.city": (T, True),
    "ip_geo_artifact.network.asn": (T, True),
    "ip_geo_artifact.network.organization_name": (T, True),
    "asset.hostname": (T, False),
    "asset.asset_id": (T, False),
    "asset.category": (T, False),
    "asset.attribute.labels.key": (T, True),
    "asset.attribute.labels.value": (T, True),
    # Phase 10, Block 10.1: Sysmon, Defender, auditd and Wazuh fields (udm-subset.md, "Nouns").
    "administrative_domain": (T, False),
    "user.windows_sid": (T, False),
    "process.file.md5": (T, False),
    "process.file.sha1": (T, False),
    "process.product_specific_process_id": (T, False),
    "process.parent_process.pid": (T, False),
    "process.parent_process.command_line": (T, False),
    "process.parent_process.product_specific_process_id": (T, False),
    "process.parent_process.file.full_path": (T, False),
    "process.parent_process.file.md5": (T, False),
    "process.parent_process.file.sha1": (T, False),
    "process.parent_process.file.sha256": (T, False),
    "file.full_path": (T, False),
    "file.md5": (T, False),
    "file.sha1": (T, False),
    "file.sha256": (T, False),
    "registry.registry_key": (T, False),
    "registry.registry_value_name": (T, False),
    "registry.registry_value_data": (T, False),
    # Phase 12, Block 12.4a (udm-subset.md, "Nouns").
    "url": (T, False),
}
NOUN_COLUMNS = {
    "principal.hostname": "principal_hostname",
    "target.hostname": "target_hostname",
    "principal.ip": "principal_ip",
    "target.ip": "target_ip",
    "principal.user.userid": "principal_userid",
    "target.user.userid": "target_userid",
}
REST: dict[str, tuple[Kind, bool, str | None]] = {
    "network.ip_protocol": (F, False, None),
    "network.application_protocol": (F, False, None),
    "network.direction": (F, False, None),
    "network.sent_bytes": (N, False, None),
    "network.received_bytes": (N, False, None),
    "network.sent_packets": (N, False, None),
    "network.http.user_agent": (T, False, None),
    "network.dns.questions.name": (T, True, None),
    "security_result.action": (F, True, "action"),
    "security_result.severity": (F, True, None),
    "security_result.summary": (T, True, None),
    # Phase 10, Block 10.1 (udm-subset.md, "Network" and "Result").
    "network.dns.answers.data": (T, True, None),
    "network.dns.response_code": (N, False, None),
    # Phase 11, Block 11.1: the first lists of numbers (udm-subset.md, "Network").
    "network.dns.questions.type": (N, True, None),
    "network.dns.answers.type": (N, True, None),
    "security_result.description": (T, True, None),
    "security_result.rule_name": (T, True, None),
    "security_result.rule_id": (T, True, None),
    "security_result.category_details": (T, True, None),
    "security_result.threat_name": (T, True, None),
    # Phase 12, Block 12.4a: Suricata's network details (udm-subset.md, "Network").
    "network.received_packets": (N, False, None),
    "network.session_id": (T, False, None),
    "network.community_id": (T, False, None),
    "network.http.method": (T, False, None),
    "network.http.referral_url": (T, False, None),
    "network.http.response_code": (N, False, None),
    "network.tls.version": (T, False, None),
    "network.tls.client.server_name": (T, False, None),
    "network.tls.client.ja3": (T, False, None),
    "network.tls.server.ja3s": (T, False, None),
    "network.tls.server.certificate.subject": (T, False, None),
    "network.tls.server.certificate.issuer": (T, False, None),
    "extensions.auth.type": (F, False, None),
    "extensions.auth.mechanism": (F, True, None),
    # Don, 2026-12-10: `.seconds` can be compared in search, as a number.
    "metadata.event_timestamp.seconds": (N, False, "event_timestamp"),
    "metadata.ingested_timestamp.seconds": (N, False, "ingested_timestamp"),
}


def _expected() -> dict[str, tuple[Kind, bool, str | None]]:
    table = dict(METADATA)
    for noun in ("principal", "target", "src", "observer", "intermediary"):
        for leaf, (kind, in_list) in NOUN_LEAVES.items():
            path = f"{noun}.{leaf}"
            table[path] = (kind, in_list, NOUN_COLUMNS.get(path))
    table.update(REST)
    return table


# --- the table -----------------------------------------------------------------------------------


def test_every_searchable_path_is_in_the_map_and_nothing_else() -> None:
    assert sorted(FIELDS) == sorted(_expected())
    # 91 leaf fields + 12 for each of the 4 nouns (Phase 8) + 2 `.seconds`, then Phase 10: 19 for
    # each noun and 7 more (dns, security_result), then Phase 11: the two DNS types, then
    # Phase 12: a fifth noun, `intermediary` (48 paths), then `url` on each noun and 12 network
    # fields (Block 12.4a); `additional` and `labels["key"]` are looked up by key.
    assert len(FIELDS) == 291


@pytest.mark.parametrize("path", sorted(_expected()))
def test_each_entry_has_the_right_kind_list_flag_and_column(path: str) -> None:
    kind, in_list, column = _expected()[path]
    field = FIELDS[path]
    assert field.path == path
    assert (field.kind, field.in_list, field.column) == (kind, in_list, column)
    assert field.seconds == path.endswith(".seconds")


def test_promoted_columns_are_the_13_real_columns_of_events() -> None:
    con = duckdb.connect()
    create_schema(con)
    real = {row[0] for row in con.execute("DESCRIBE events").fetchall()}
    used = {f.column for f in FIELDS.values() if f.column is not None}
    assert used <= real
    assert len(used) == 13
    con.close()


@pytest.mark.parametrize(
    ("path", "enum"),
    [
        ("metadata.event_type", EventType),
        ("metadata.log_type", LogType),
        ("principal.resource.resource_type", ResourceType),
        ("network.ip_protocol", IpProtocol),
        ("network.application_protocol", ApplicationProtocol),
        ("network.direction", Direction),
        ("security_result.action", Action),
        ("security_result.severity", Severity),
        ("extensions.auth.type", AuthType),
        ("extensions.auth.mechanism", Mechanism),
    ],
)
def test_fixed_list_fields_carry_their_allowed_values(path: str, enum: Any) -> None:
    assert FIELDS[path].values == frozenset(member.value for member in enum)


def test_only_fixed_list_fields_carry_values() -> None:
    for field in FIELDS.values():
        assert bool(field.values) == (field.kind is Kind.FIXED), field.path


def test_the_map_cannot_be_changed() -> None:
    with pytest.raises(TypeError):
        FIELDS["evil"] = FIELDS["metadata.id"]  # type: ignore[index]


def test_json_paths_mark_every_list_level() -> None:
    assert FIELDS["security_result.action"].json_path == "$.security_result[*].action[*]"
    assert FIELDS["security_result.summary"].json_path == "$.security_result[*].summary"
    assert FIELDS["principal.ip"].json_path == "$.principal.ip[*]"
    assert FIELDS["src.ip_geo_artifact.location.name"].json_path == (
        "$.src.ip_geo_artifact[*].location.name"
    )
    assert FIELDS["metadata.event_timestamp.seconds"].json_path == "$.metadata.event_timestamp"
    for field in FIELDS.values():
        assert field.in_list == ("[*]" in field.json_path), field.path


def test_a_field_type_the_walk_does_not_know_stops_the_build() -> None:
    class Odd(BaseModel):
        ratio: float | None = None

    with pytest.raises(TypeError, match=r"ratio.*float"):
        build_fields(Odd)


def test_only_the_top_level_additional_is_left_out() -> None:
    # The top-level `additional` dict is searched by key; a field of that name deeper down is
    # an ordinary field and must stay in the map.
    class Inner(BaseModel):
        additional: str | None = None

    class Outer(BaseModel):
        inner: Inner | None = None

    assert list(build_fields(Outer)) == ["inner.additional"]


# --- the paths really read the stored event ------------------------------------------------------


def _full_event() -> UdmEvent:
    """Every field filled with a value of its own, so a wrong path reads a wrong value."""
    noun: dict[str, Any] = {
        "hostname": "h",
        "application": "app",
        "url": "url",  # Phase 12, Block 12.4a
        "ip": ["192.0.2.1", "2001:db8::1"],
        "port": 22,
        "mac": ["00:00:5e:00:53:01"],
        "administrative_domain": "dom",
        "user": {
            "userid": "u",
            "email_addresses": ["u@example.com", "v@example.com"],
            "windows_sid": "sid",
        },
        "process": {
            "pid": "1234",
            "command_line": "cmd",
            "file": {"full_path": "/bin/x", "md5": "m5", "sha1": "s1", "sha256": "a" * 64},
            "product_specific_process_id": "guid",
            "parent_process": {
                "pid": "1",
                "command_line": "pcmd",
                "product_specific_process_id": "pguid",
                "file": {"full_path": "/bin/p", "md5": "pm5", "sha1": "ps1", "sha256": "ps256"},
            },
        },
        "file": {"full_path": "/f", "md5": "fm5", "sha1": "fs1", "sha256": "fs256"},
        "registry": {
            "registry_key": "key",
            "registry_value_name": "vname",
            "registry_value_data": "vdata",
        },
        "resource": {"name": "res", "resource_type": "STORAGE_BUCKET"},
        "location": {"name": "us-east-2", "country_or_region": "US", "state": "OH", "city": "c"},
        # Two geo entries and two labels, so a list path must read both (Phase 8, Block 8.1a).
        "ip_geo_artifact": [
            {
                "ip": "192.0.2.1",
                "location": {"name": "geo1", "country_or_region": "NL", "state": "NH", "city": "A"},
                "network": {"asn": "64500", "organization_name": "org1"},
            },
            {
                "ip": "2001:db8::1",
                "location": {"name": "geo2", "country_or_region": "DE", "state": "BE", "city": "B"},
                "network": {"asn": "64501", "organization_name": "org2"},
            },
        ],
        "asset": {
            "hostname": "ah",
            "asset_id": "aid",
            "category": "role",
            "attribute": {
                "labels": [{"key": "owner", "value": "don"}, {"key": "criticality", "value": "hi"}]
            },
        },
    }

    def tagged(tag: str) -> dict[str, Any]:
        # Prefix every text value so principal, target, src and observer differ.
        def walk(value: Any) -> Any:
            if isinstance(value, dict):
                return {k: walk(v) for k, v in value.items()}
            if isinstance(value, list):
                return [walk(v) for v in value]
            if isinstance(value, str) and not value[0].isdigit() and value != "STORAGE_BUCKET":
                return f"{tag}-{value}"
            return value

        return walk(noun)

    raw = "full event"
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, raw, 1),
                "product_log_id": "plid",
                "event_type": "USER_LOGIN",
                "event_timestamp": datetime(2026, 12, 9, 8, 0, 1, tzinfo=UTC),
                "ingested_timestamp": datetime(2026, 12, 10, 4, 0, tzinfo=UTC),
                "log_type": "NIX_SYSTEM",
                "vendor_name": "vendor",
                "product_name": "product",
                "product_event_type": "pet",
                "description": "desc",
            },
            "principal": tagged("p"),
            "target": tagged("t"),
            "src": tagged("s"),
            "observer": tagged("o"),
            "intermediary": tagged("i"),  # Phase 12, Block 12.3
            "network": {
                "ip_protocol": "TCP",
                "application_protocol": "SSH",
                "direction": "INBOUND",
                "sent_bytes": 10,
                "received_bytes": 20,
                "sent_packets": 3,
                # Phase 12, Block 12.4a: what Suricata fills.
                "received_packets": 4,
                "session_id": "sid",
                "community_id": "1:abc=",
                "http": {
                    "user_agent": "ua",
                    "method": "GET",
                    "referral_url": "ref",
                    "response_code": 404,
                },
                "tls": {
                    "version": "TLS 1.3",
                    "client": {"server_name": "sni", "ja3": "j3"},
                    "server": {"ja3s": "j3s", "certificate": {"subject": "subj", "issuer": "iss"}},
                },
                "dns": {
                    "questions": [
                        {"name": "a.example", "type": 1},
                        {"name": "b.example", "type": 28},
                    ],
                    "answers": [{"data": "192.0.2.7", "type": 1}, {"data": "c.example", "type": 5}],
                    "response_code": 3,
                },
            },
            "security_result": [
                {
                    "action": ["BLOCK", "ALLOW"],
                    "severity": "HIGH",
                    "summary": "first",
                    "description": "d1",
                    "rule_name": "rn1",
                    "rule_id": "ri1",
                    "category_details": ["c1", "c2"],
                    "threat_name": "tn1",
                },
                {
                    "action": ["FAIL"],
                    "severity": "LOW",
                    "summary": "second",
                    "description": "d2",
                    "rule_name": "rn2",
                    "rule_id": "ri2",
                    "category_details": ["c3"],
                    "threat_name": "tn2",
                },
            ],
            "extensions": {
                "auth": {"type": "MACHINE", "mechanism": ["USERNAME_PASSWORD", "MECHANISM_OTHER"]}
            },
            "additional": {"userIdentity.arn": "arn:aws:iam::1:user/x", "uid": "0"},
        }
    )


def _by_hand(event: UdmEvent, path: str) -> Any:
    """Read a path from the event's JSON form with plain dict walking (not the code under test).

    A list along the way gives every value below it, flattened, as the `[*]` paths do.
    """
    values: list[Any] = [event.model_dump(mode="json")]
    went_through_list = False
    for part in path.split("."):
        found: list[Any] = []
        for value in values:
            item = value.get(part) if isinstance(value, dict) else None
            if isinstance(item, list):
                went_through_list = True
                found.extend(item)
            elif item is not None:
                found.append(item)
        values = found
    if went_through_list:
        return [str(v) for v in values]
    return None if not values else str(values[0])


@pytest.fixture
def stored(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    con = connect(tmp_path / "hk.duckdb")
    create_schema(con)
    write(con, [StoredEvent(event=_full_event(), source_file="x_full.log", record_index=1)])
    yield con
    con.close()


def test_every_field_of_the_full_event_is_filled() -> None:
    # Guards the next test: a path that reads nothing would compare None with None and pass.
    event = _full_event()
    for path, field in FIELDS.items():
        assert _by_hand(event, path.removesuffix(".seconds")) not in (None, []), field.path


@pytest.mark.parametrize("path", sorted(_expected()))
def test_each_json_path_reads_the_value_back_from_the_stored_event(
    stored: duckdb.DuckDBPyConnection, path: str
) -> None:
    field = FIELDS[path]
    # The path goes in as a `?` value, exactly as the search compiler will pass it.
    (got,) = stored.execute(
        "SELECT json_extract_string(event, ?) FROM events", [field.json_path]
    ).fetchone() or (None,)
    assert got == _by_hand(_full_event(), path.removesuffix(".seconds"))


@pytest.mark.parametrize(
    "path", sorted(p for p, (_, _, column) in _expected().items() if column is not None)
)
def test_each_promoted_column_holds_the_same_value_as_the_json(
    stored: duckdb.DuckDBPyConnection, path: str
) -> None:
    field = FIELDS[path]
    assert field.column is not None
    (from_json, from_column) = stored.execute(
        f"SELECT json_extract_string(event, ?), {field.column}::VARCHAR FROM events",  # noqa: S608
        [field.json_path],
    ).fetchone() or (None, None)
    if field.kind is Kind.TIMESTAMP or field.seconds:
        # The JSON has "2026-12-09T08:00:01Z", the column "2026-12-09 08:00:01+00"; same moment.
        assert from_json is not None and from_column is not None
        json_time = datetime.fromisoformat(from_json)
        column_time = datetime.fromisoformat(from_column)
        assert json_time == column_time
    elif field.in_list:
        # The column is a list; its text form is "[a, b]". Compare value by value instead.
        (values,) = stored.execute(f"SELECT {field.column} FROM events").fetchone() or (None,)  # noqa: S608
        if path == "security_result.action":
            assert values == ["BLOCK", "ALLOW", "FAIL"]  # every entry's actions, in order
        assert values == from_json
    else:
        assert from_column == from_json


# --- additional.fields["key"] --------------------------------------------------------------------


def test_additional_key_becomes_a_quoted_json_path(stored: duckdb.DuckDBPyConnection) -> None:
    field = additional_field("userIdentity.arn")
    assert field.path == 'additional.fields["userIdentity.arn"]'
    assert field.json_path == '$.additional."userIdentity.arn"'
    assert (field.kind, field.in_list, field.column, field.values) == (T, False, None, frozenset())
    (got,) = stored.execute(
        "SELECT json_extract_string(event, ?) FROM events", [field.json_path]
    ).fetchone() or (None,)
    assert got == "arn:aws:iam::1:user/x"


def test_every_additional_key_our_parsers_write_is_allowed() -> None:
    for key in (
        "additionalEventData.MFAUsed",
        "auth_method",
        "errorCode",
        "repeat_count",
        "userIdentity.accessKeyId",
        "a:b-c",
        "k" * 128,
        # Block 8.0: Windows event XML keeps an attribute as `path@attr` (P7X-fix).
        "Outer@Attr",
        "UserData.Rule@Id",
    ):
        assert additional_field(key).json_path == f'$.additional."{key}"'


@pytest.mark.parametrize(
    "key",
    [
        "",
        'a"b',
        "a\\b",
        "k" * 129,
        "a\nb",
        "a\tb",
        "a" + chr(0) + "b",
        "a" + chr(0x7F) + "b",  # DEL
        "a" + chr(0x85) + "b",  # a C1 control character (next line)
        "a" + chr(0x9F) + "b",
        '"',
    ],
)
def test_keys_that_would_end_the_quoted_path_are_refused(key: str) -> None:
    # P11-fix: only a quote, a backslash, a control character or a bad length is refused.
    with pytest.raises(UnknownField, match=r"additional\.fields key"):
        additional_field(key)


KEYS_WITH_ANY_OTHER_CHARACTER = [
    "a b",
    "Threat Name",  # Defender (Block 10.7)
    "Initialization Duration (ms)",
    "srcids.resolver_endpoint#2",  # a clash kept by the flattener (P10-fix, Phase 11)
    "data.a.b#3",
    "caf" + chr(0xE9),
    "a'b",
    "$.x[0]",
    "a@b#",
    "@*",
    "k" * 128,
    " ",
    chr(0x1F600) + chr(0x65E5),
    "".join(chr(c) for c in range(32, 127) if chr(c) not in '"\\'),
]


@pytest.mark.parametrize("key", KEYS_WITH_ANY_OTHER_CHARACTER)
def test_any_other_key_reads_its_value_from_duckdb(key: str) -> None:
    # P11-fix (F1): such keys are stored by the parsers, so a hunt must reach them.
    field = additional_field(key)
    assert field.path == f'additional.fields["{key}"]'
    con = duckdb.connect()
    document = json.dumps({"additional": {key: "found", "a": "x", "b": "y", "x": "z"}})
    (got,) = con.execute(
        "SELECT json_extract_string(?::JSON, ?)", [document, field.json_path]
    ).fetchone() or (None,)
    assert got == "found"


def _sample_keys() -> list[str]:
    keys: set[str] = set()
    for path in sorted((Path(__file__).parent / "samples").rglob("*.udm.json")):
        for event in json.loads(path.read_text(encoding="utf-8")):
            keys.update(event.get("additional", {}))
    return sorted(keys)


def test_every_additional_key_in_the_samples_can_be_searched() -> None:
    # P11-fix (F1): every name a parser writes for a sample, read back through DuckDB.
    keys = _sample_keys()
    assert len(keys) > 400  # a guard: the walk found the samples (482 keys on 2026-12-13)
    con = duckdb.connect()
    document = json.dumps({"additional": {key: f"v{i}" for i, key in enumerate(keys)}})
    for i, key in enumerate(keys):
        (got,) = con.execute(
            "SELECT json_extract_string(?::JSON, ?)", [document, additional_field(key).json_path]
        ).fetchone() or (None,)
        assert got == f"v{i}", key


def test_an_at_sign_key_reads_its_value_from_duckdb() -> None:
    # Inside the double quotes of a JSON path `@` is a plain character, so the key reads its value.
    field = additional_field("Outer@Attr")
    con = duckdb.connect()
    (got,) = con.execute(
        "SELECT json_extract_string(?::JSON, ?)",
        ['{"additional": {"Outer@Attr": "7", "Outer": "x"}}', field.json_path],
    ).fetchone() or (None,)
    assert got == "7"


# --- finding a field -----------------------------------------------------------------------------


def test_find_field_returns_the_entry() -> None:
    assert find_field("principal.ip") is FIELDS["principal.ip"]


def test_an_unknown_field_suggests_the_closest_one() -> None:
    with pytest.raises(UnknownField) as caught:
        find_field("principal.hostnme")
    assert str(caught.value) == (
        "unknown field principal.hostnme; did you mean principal.hostname?"
    )


def test_an_unknown_field_with_nothing_close() -> None:
    with pytest.raises(UnknownField) as caught:
        find_field("zzz")
    assert str(caught.value) == "unknown field zzz"


def test_a_group_of_fields_is_not_a_field() -> None:
    with pytest.raises(UnknownField, match=r"^unknown field principal\.user;"):
        find_field("principal.user")


def test_bare_additional_points_to_the_key_form() -> None:
    with pytest.raises(UnknownField) as caught:
        find_field("additional")
    assert str(caught.value) == 'unknown field additional; write additional.fields["key"]'


# --- the database refuses file access (Block 4.0, architecture.md) -------------------------------


def test_sql_cannot_read_files(tmp_path: Path) -> None:
    secret = tmp_path / "secret.csv"
    secret.write_text("a\n1\n", encoding="utf-8")
    con = connect(tmp_path / "hk.duckdb")
    try:
        with pytest.raises(duckdb.PermissionException):
            con.execute("SELECT * FROM read_csv(?)", [str(secret)]).fetchall()
        # And it can't be switched back on from SQL.
        with pytest.raises(duckdb.Error):
            con.execute("SET enable_external_access = true")
    finally:
        con.close()
