"""Tests for Wazuh alerts: Phase 10, Block 10.11.

Rules: docs/log-sources.md, "Wazuh alerts". The sample files (tests/samples/WAZUH/alerts.json and
tests/samples/NIX_SYSTEM/wazuh.log) prove real lines and one of each row; these tests check the
edges one at a time.
"""

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from hunter_killer.config import Settings
from hunter_killer.ingest import RawLog
from hunter_killer.parsers import PARSERS, ParseError
from hunter_killer.parsers.nix_system import parse_nix_system
from hunter_killer.parsers.wazuh import _flatten, _severity, parse_wazuh, read_alert
from hunter_killer.runner import INGESTIBLE, LINE_FILES, ingest_file
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import Action, EventType, LogType, Severity, UdmEvent

T = datetime(2026, 12, 13, 9, 0, tzinfo=UTC)
STAMP = "2026-12-13T09:00:00.000+0000"
HEADER = "<174>1 2026-12-13T09:05:00.000001+00:00 ip-10-0-2-50 wazuh-alerts - - - "


def _raw(text: str, log_type: LogType) -> RawLog:
    return RawLog(
        text=text,
        log_type=log_type,
        source_file="alerts.json",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _alert(**parts: Any) -> str:  # noqa: ANN401
    alert = {"timestamp": STAMP, "rule": {"level": 3, "id": "1", "groups": []}, **parts}
    return json.dumps(alert)


def _file(text: str) -> UdmEvent:
    [event] = parse_wazuh(_raw(text, LogType.WAZUH))
    return event


def _syslog(message: str, *, header: str = HEADER) -> UdmEvent:
    [event] = parse_nix_system(_raw(header + message, LogType.NIX_SYSTEM))
    return event


def _with(groups: list[str], **parts: Any) -> UdmEvent:  # noqa: ANN401
    return _file(_alert(rule={"level": 5, "id": "9", "groups": groups}, **parts))


# --- reading the JSON ---------------------------------------------------------------------------


def test_wazuh_is_registered_and_ingestible() -> None:
    assert PARSERS[LogType.WAZUH] is parse_wazuh
    assert LogType.WAZUH in LINE_FILES
    assert LogType.WAZUH in INGESTIBLE


def test_parse_wazuh_refuses_another_log_type() -> None:
    with pytest.raises(ValueError, match="parse_wazuh got"):
        parse_wazuh(_raw(_alert(), LogType.NIX_SYSTEM))


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ('{"rule": {"level": 1}, "rule": {"level": 2}}', "not strict JSON"),
        ('{"rule": {"level": NaN}}', "not strict JSON"),
        ("[" * 100_000 + "]" * 100_000, "not strict JSON"),
        ("{", "not JSON"),
        ("", "not JSON"),
        ("[]", "no rule object"),
        ('{"rule": []}', "no rule object"),
        ('"text"', "no rule object"),
        ('{"rule": {}, "x": "\\udc00"}', "lone surrogate"),
    ],
)
def test_text_that_is_not_an_alert(text: str, reason: str) -> None:
    with pytest.raises(ParseError, match=reason):
        read_alert(text)


def test_a_reason_never_quotes_the_alert() -> None:
    with pytest.raises(ParseError) as caught:
        read_alert('{"secret-key": 1, "secret-key": 2, "rule": {}}')
    assert "secret" not in caught.value.reason


@pytest.mark.parametrize(
    ("stamp", "reason"),
    [
        (None, "no timestamp"),
        (5, "no timestamp"),
        ("2026-12-13T09:00:00", "no time zone"),
        ("2026-12-13", "no time zone"),
        ("yesterday", "not a time"),
        ("0001-01-01T00:00:00+05:00", "not a time"),  # before year 1 in UTC
        ("9999-12-31T23:30:00-05:00", "not a time"),  # after year 9999 in UTC
    ],
)
def test_a_bad_timestamp_is_a_parse_error(stamp: object, reason: str) -> None:
    alert = {"rule": {}} if stamp is None else {"timestamp": stamp, "rule": {}}
    with pytest.raises(ParseError, match=reason):
        _file(json.dumps(alert))


def test_the_timestamp_is_turned_into_utc() -> None:
    event = _file(_alert(timestamp="2026-12-13T03:00:00.250-0600"))
    assert event.metadata.event_timestamp == datetime(2026, 12, 13, 9, 0, 0, 250000, tzinfo=UTC)


# --- flattening ---------------------------------------------------------------------------------


def test_flatten_by_dotted_path() -> None:
    assert _flatten({"a": {"b": "x", "c": 1, "d": True, "e": None, "f": [1, "z"]}, "g": 0.5}) == {
        "a.b": "x",
        "a.c": "1",
        "a.d": "true",
        "a.f": '[1,"z"]',
        "g": "0.5",
    }


def test_a_clashing_path_keeps_both_values() -> None:
    # P10-fix (F2): the first keeps the name, a later one is kept as NAME#2, never dropped.
    assert _flatten({"a.b": "first", "a": {"b": "second"}}) == {"a.b": "first", "a.b#2": "second"}


def test_three_clashing_paths_count_up() -> None:
    flat = _flatten({"a.b.c": "0", "a.b": {"c": "1"}, "a": {"b.c": "2", "b": {"c": "3"}}})
    assert flat == {"a.b.c": "0", "a.b.c#2": "1", "a.b.c#3": "2", "a.b.c#4": "3"}


def test_a_clash_skips_a_real_name_that_is_taken() -> None:
    # A real key already called "a.b#2" keeps it; the clash moves on to #3.
    flat = _flatten({"a.b#2": "real", "a.b": "first", "a": {"b": "second"}})
    assert flat == {"a.b#2": "real", "a.b": "first", "a.b#3": "second"}


def test_a_real_name_after_a_clash_is_kept_too() -> None:
    flat = _flatten({"a.b": "first", "a": {"b": "second", "b#2": "real"}})
    assert flat == {"a.b": "first", "a.b#2": "second", "a.b#2#2": "real"}


def test_a_null_clash_takes_no_name() -> None:
    assert _flatten({"a.b": "first", "a": {"b": None}}) == {"a.b": "first"}


def _every_split(parts: list[str]) -> dict[str, Any]:
    """Every way to write the dotted name of `parts` as nested keys: 2 ** (len - 1) values."""
    tree: dict[str, Any] = {}
    for cut in range(1, len(parts) + 1):
        key = ".".join(parts[:cut])
        tree[key] = "v" if cut == len(parts) else _every_split(parts[cut:])
    return tree


def test_many_clashes_of_one_name_are_all_kept() -> None:
    # 8 parts: 128 values that all flatten to "a.b.c.d.e.f.g.h"; one keeps it, 127 count up.
    flat = _flatten(_every_split(list("abcdefgh")))
    name = "a.b.c.d.e.f.g.h"
    assert sorted(flat) == sorted([name] + [f"{name}#{n}" for n in range(2, 129)])


def test_a_clash_after_many_real_names_goes_to_the_next_free_one() -> None:
    # 5,000 real names k.y#2..k.y#5001 keep their names; the clash on "k.y" takes #5002.
    real = {f"k.y#{n}": "real" for n in range(2, 5_002)}
    flat = _flatten({"k.y": "first", **real, "k": {"y": "second"}})
    assert flat["k.y"] == "first"
    assert flat["k.y#5002"] == "second"
    assert len(flat) == 5_002


def test_eight_levels_are_kept_and_nine_are_refused() -> None:
    eight: dict[str, Any] = {"leaf": "x"}
    for _ in range(8):
        eight = {"n": eight}
    assert _flatten(eight) == {"n." * 8 + "leaf": "x"}
    with pytest.raises(ParseError, match="nested more than 8"):
        _flatten({"n": eight})


def test_a_huge_number_is_kept_as_written() -> None:
    # 5,000 digits: more than Python reads as an int, so strict_json keeps the text as written.
    text = '{"timestamp": "' + STAMP + '", "rule": {}, "data": {"big": ' + "9" * 5000 + "}}"
    assert _file(text).additional["data.big"] == "9" * 5000


# --- the finding ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("level", "severity"),
    [
        (0, Severity.INFORMATIONAL),
        (3, Severity.INFORMATIONAL),
        (4, Severity.LOW),
        (6, Severity.LOW),
        (7, Severity.MEDIUM),
        (11, Severity.MEDIUM),
        (12, Severity.HIGH),
        (14, Severity.HIGH),
        (15, Severity.CRITICAL),
        ("7", Severity.MEDIUM),
        (16, None),
        (-1, None),
        ("abc", None),
        ("٣", None),  # an Arabic-Indic digit
        ("007", None),
        (True, None),
        (7.0, None),
        (None, None),
    ],
)
def test_severity(level: object, severity: Severity | None) -> None:
    assert _severity(level) is severity


def test_the_finding() -> None:
    event = _file(
        _alert(
            rule={
                "level": 12,
                "id": 5710,
                "description": "sshd: bad",
                "groups": ["a", "b"],
                "mitre": {"id": ["T1110"]},
            }
        )
    )
    [result] = event.security_result
    assert result.rule_id == "5710"
    assert result.summary == "sshd: bad"
    assert result.severity is Severity.HIGH
    assert result.category_details == ["a", "b"]
    assert event.metadata.product_event_type == "5710"
    assert event.metadata.vendor_name == event.metadata.product_name == "Wazuh"
    assert event.additional["rule.mitre.id"] == '["T1110"]'
    assert "rule.level" not in event.additional


def test_every_text_group_is_kept() -> None:
    event = _file(_alert(rule={"groups": ["", "a"]}))
    assert event.security_result[0].category_details == ["", "a"]


def test_groups_that_are_not_all_text_stay_in_additional() -> None:
    event = _file(_alert(rule={"groups": ["a", 1]}))
    assert event.security_result[0].category_details == []
    assert event.additional["rule.groups"] == '["a",1]'


def test_a_level_that_is_no_severity_stays_in_additional() -> None:
    event = _file(_alert(rule={"level": 99}))
    assert event.security_result[0].severity is None
    assert event.additional["rule.level"] == "99"


# --- event types ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("groups", "action"),
    [
        (["authentication_failed"], Action.BLOCK),
        (["invalid_login"], Action.BLOCK),
        (["authentication_success"], Action.ALLOW),
        (["authentication_success", "authentication_failed"], Action.BLOCK),  # a failure wins
    ],
)
def test_login_groups(groups: list[str], action: Action) -> None:
    event = _with(groups)
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert event.security_result[0].action == [action]
    assert event.extensions is not None
    assert event.extensions.auth is not None


def test_other_groups_stay_generic() -> None:
    event = _with(["authentication_failures", "sshd"])
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.security_result[0].action == []
    assert event.extensions is None


@pytest.mark.parametrize(
    ("change", "event_type"),
    [
        ("added", EventType.FILE_CREATION),
        ("modified", EventType.FILE_MODIFICATION),
        ("deleted", EventType.FILE_DELETION),
    ],
)
def test_file_integrity_changes(change: str, event_type: EventType) -> None:
    event = _with(["syscheck"], syscheck={"event": change, "path": "/etc/x", "md5_after": "ab"})
    assert event.metadata.event_type is event_type
    assert event.target.file is not None
    assert event.target.file.full_path == "/etc/x"
    assert event.target.file.md5 == "ab"
    assert "syscheck.event" not in event.additional


@pytest.mark.parametrize(
    ("groups", "syscheck"),
    [
        (["syscheck"], {"event": "renamed", "path": "/x"}),
        (["syscheck"], {"path": "/x"}),
        (["other"], {"event": "added", "path": "/x"}),
    ],
)
def test_other_syscheck_alerts_stay_generic(groups: list[str], syscheck: dict[str, str]) -> None:
    event = _with(groups, syscheck=syscheck)
    assert event.metadata.event_type is EventType.GENERIC_EVENT
    assert event.target.file is None
    assert event.additional["syscheck.path"] == "/x"


def test_a_file_change_without_a_path_has_only_hashes() -> None:
    event = _with(["syscheck"], syscheck={"event": "added", "sha1_after": "ab", "md5_after": ""})
    assert event.target.file is not None
    assert event.target.file.full_path is None
    assert event.target.file.sha1 == "ab"
    assert event.target.file.md5 is None


# --- hosts, addresses and users -------------------------------------------------------------------


def test_the_watched_host_is_the_principal_of_a_plain_alert() -> None:
    event = _with(["x"], agent={"name": "web1", "ip": "10.0.0.5", "id": "008"})
    assert event.principal.hostname == "web1"
    assert [str(ip) for ip in event.principal.ip] == ["10.0.0.5"]
    assert event.additional["agent.id"] == "008"


def test_the_watched_host_is_the_target_of_a_login() -> None:
    event = _with(["authentication_success"], agent={"name": "web1", "ip": "10.0.0.5"})
    assert event.target.hostname == "web1"
    assert event.principal.hostname is None


def test_the_watched_host_is_the_target_when_there_is_a_source_address() -> None:
    event = _with(["web"], agent={"name": "web1"}, data={"srcip": "203.0.113.9", "srcport": "443"})
    assert event.target.hostname == "web1"
    assert [str(ip) for ip in event.principal.ip] == ["203.0.113.9"]
    assert event.principal.port == 443  # noqa: PLR2004


@pytest.mark.parametrize(
    ("source", "ip", "zone"),
    [
        ("fe80::1%eth0", ["fe80::1"], "eth0"),
        ("10.0.0.1%eth0", [], None),
        ("not-an-ip", [], None),
        ("", [], None),
    ],
)
def test_the_source_address(source: str, ip: list[str], zone: str | None) -> None:
    event = _with(["x"], data={"srcip": source})
    assert [str(a) for a in event.principal.ip] == ip
    assert event.additional.get("principal_ip_zone") == zone
    if not ip and source:
        assert event.additional["data.srcip"] == source


@pytest.mark.parametrize("port", ["0", "65536", "99999", "-1", "x", "١", "123456"])
def test_a_port_out_of_range_stays_in_additional(port: str) -> None:
    event = _with(["x"], data={"srcip": "203.0.113.9", "srcport": port})
    assert event.principal.port is None
    assert event.additional["data.srcport"] == port


def test_a_source_port_without_a_source_address_is_not_read() -> None:
    event = _with(["x"], data={"srcport": "22"})
    assert event.principal.port is None


def test_an_agent_ip_that_is_not_an_address_stays_in_additional() -> None:
    event = _with(["x"], agent={"name": "web1", "ip": "any"})
    assert event.principal.ip == []
    assert event.additional["agent.ip"] == "any"


@pytest.mark.parametrize(
    ("groups", "data", "principal", "target"),
    [
        (["x"], {"srcuser": "a", "dstuser": "b"}, "a", "b"),
        (["x"], {"srcuser": "a"}, "a", None),
        (["x"], {"dstuser": "b"}, None, "b"),
        (["invalid_login"], {"srcuser": "a"}, None, "a"),  # sshd's decoder: the one who tried
        (["invalid_login"], {"srcuser": "a", "dstuser": "b"}, "a", "b"),
    ],
)
def test_users(
    groups: list[str], data: dict[str, str], principal: str | None, target: str | None
) -> None:
    event = _with(groups, data=data)
    assert (event.principal.user.userid if event.principal.user else None) == principal
    assert (event.target.user.userid if event.target.user else None) == target


def test_the_manager_is_the_observer() -> None:
    assert _with(["x"], manager={"name": "siem01"}).observer.hostname == "siem01"


def test_full_log_is_the_description_and_the_line_is_otherwise() -> None:
    line = _alert(full_log="Dec 13 sshd[1]: hello")
    assert _file(line).metadata.description == "Dec 13 sshd[1]: hello"
    plain = _alert()
    assert _file(plain).metadata.description == plain


def test_reserved_names_cannot_be_forged() -> None:
    event = _file(_alert(principal_ip_zone="forged", data={"srcip": "fe80::1%eth0"}))
    assert event.additional["principal_ip_zone"] == "eth0"


# --- over syslog ----------------------------------------------------------------------------------


def test_an_alert_over_syslog() -> None:
    event = _syslog(_alert(manager={"name": "siem01"}))
    assert event.metadata.log_type is LogType.NIX_SYSTEM
    assert event.metadata.product_name == "Wazuh"
    assert event.metadata.event_timestamp == datetime(2026, 12, 13, 9, 0, tzinfo=UTC)
    assert event.additional["syslog_time"] == "2026-12-13T09:05:00.000001+00:00"
    assert event.observer.hostname == "siem01"  # manager.name wins over the header


def test_the_sender_is_always_kept() -> None:
    # P10-fix (F1): any program can send a `wazuh-alerts` line, so the header's host is kept.
    event = _syslog(_alert(manager={"name": "SIEM01"}, agent={"name": "DC01"}))
    assert event.additional["syslog_host"] == "ip-10-0-2-50"
    assert event.observer.hostname == "SIEM01"
    assert event.principal.hostname == "DC01"


def test_a_payload_sender_is_kept_apart() -> None:
    event = _syslog(_alert(syslog_host="SIEM01", syslog_pid="7"))
    assert event.additional["syslog_host"] == "ip-10-0-2-50"
    assert event.additional["syslog_host#2"] == "SIEM01"
    assert event.additional["syslog_pid#2"] == "7"  # the header has no pid: the name is still its
    assert "syslog_pid" not in event.additional


def test_a_payload_sender_skips_names_that_are_taken() -> None:
    parts = {"syslog_host": "A", "syslog_host#2": "B", "syslog_host#3": "C"}
    event = _syslog(_alert(**parts))
    assert event.additional["syslog_host"] == "ip-10-0-2-50"
    assert [event.additional[f"syslog_host#{n}"] for n in (2, 3, 4)] == ["B", "C", "A"]


def test_no_header_host_means_no_sender() -> None:
    header = HEADER.replace(" ip-10-0-2-50 ", " - ")
    event = _syslog(_alert(syslog_host="SIEM01"), header=header)
    assert "syslog_host" not in event.additional
    assert event.additional["syslog_host#2"] == "SIEM01"
    assert event.observer is None


def test_a_file_alert_has_no_sender() -> None:
    assert "syslog_host" not in _file(_alert()).additional


def test_an_alert_after_two_spaces_is_still_read() -> None:
    # rsyslog's RFC 5424 output can keep the space after the tag (the Block 10.9 fix).
    assert _syslog(" " + _alert()).metadata.product_name == "Wazuh"


def test_the_header_host_fills_the_observer_gap() -> None:
    assert _syslog(_alert()).observer.hostname == "ip-10-0-2-50"


def test_the_header_pid_is_kept() -> None:
    header = HEADER.replace(" wazuh-alerts - ", " wazuh-alerts 77 ")
    assert _syslog(_alert(), header=header).additional["syslog_pid"] == "77"


def test_a_message_that_is_not_json_is_an_ordinary_line() -> None:
    event = _syslog("imfile: rotated")
    assert event.metadata.product_name == "wazuh-alerts"
    assert event.metadata.product_event_type == "generic"


def test_broken_json_over_syslog_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="not JSON"):
        _syslog("{broken")


def test_another_program_sending_json_is_an_ordinary_line() -> None:
    header = HEADER.replace(" wazuh-alerts ", " myapp ")
    event = _syslog(_alert(), header=header)
    assert event.metadata.product_name == "myapp"


# --- an alerts.json in inbox/WAZUH/ ---------------------------------------------------------------


def test_an_alerts_file_in_the_inbox_is_read_and_stored(tmp_path: Path) -> None:
    settings = Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        inbox_settle_seconds=5,
    )
    path = settings.inbox_dir / "WAZUH" / "alerts.json"
    path.parent.mkdir(parents=True)
    path.write_text(_alert() + "\nnot json\n", encoding="utf-8")
    stamp = (T - timedelta(minutes=5)).timestamp()
    os.utime(path, (stamp, stamp))
    con = connect(settings.db_path)
    create_schema(con)
    try:
        result = ingest_file(path, LogType.WAZUH, settings=settings, con=con, started_at=T)
        assert (result.stored, result.failed) == (1, 1)
        assert con.execute("SELECT log_type FROM events").fetchone() == ("WAZUH",)
    finally:
        con.close()
