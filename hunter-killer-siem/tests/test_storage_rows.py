"""Tests for `storage.rows`: Phase 2, Block 3.

`event_row()` turns one `StoredEvent` (a `UdmEvent` plus where it came from) into one `events` row,
following the Block 0 rules in `docs/architecture.md`: lists are `[]` never None, IPs are `str(ip)`,
`action` comes from every `security_result` entry, and the event is kept as `model_dump_json()`.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

# The faithful sshd event from Phase 1: exactly what the Phase 3 NIX_SYSTEM parser must make.
# Reusing it (instead of a copy) means both tests always talk about the same event.
from test_udm_models import _ssh_failed_login

from hunter_killer.storage.connection import connect
from hunter_killer.storage.rows import EVENT_COLUMNS, StoredEvent, event_row
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import UdmEvent

INGESTED = datetime(2026, 12, 5, 14, 0, 3, tzinfo=UTC)


def _event(**changes: Any) -> UdmEvent:
    """The sshd event with a fixed ingest time, plus any top-level changes."""
    data = _ssh_failed_login()
    data["metadata"]["ingested_timestamp"] = INGESTED
    data.update(changes)
    return UdmEvent.model_validate(data)


def _record(event: UdmEvent | None = None) -> StoredEvent:
    return StoredEvent(event=event or _event(), source_file="abc_auth.log.gz", record_index=1)


def _row(event: UdmEvent | None = None) -> dict[str, Any]:
    """The row as {column: value}, so a test can name the column it checks."""
    return dict(zip(EVENT_COLUMNS, event_row(_record(event)), strict=True))


# --- The main example -------------------------------------------------------------------------


def test_the_sshd_event_gives_the_expected_row() -> None:
    event = _event()
    assert _row(event) == {
        "event_id": "fba2dc2427f195d67dcde454b7df92dbe96e6ad8bc62c49d6c66d478e82a709f",
        "event_timestamp": datetime(2026, 12, 5, 14, 0, 1, tzinfo=UTC),
        "ingested_timestamp": INGESTED,
        "log_type": "NIX_SYSTEM",
        "event_type": "USER_LOGIN",
        "product_event_type": "sshd_failed_password",
        "principal_hostname": None,
        "target_hostname": "lab-web01",
        "principal_ip": ["203.0.113.7"],
        "target_ip": [],
        "principal_userid": None,
        "target_userid": "root",
        "action": ["BLOCK"],
        "source_file": "abc_auth.log.gz",
        "record_index": 1,
        "event": event.model_dump_json(),
    }


def test_text_values_are_plain_strings_not_enum_members() -> None:
    # StrEnum members compare equal to their text, so `==` above can't tell them apart.
    # The database driver should get plain `str`, so check the type itself.
    row = _row()
    assert type(row["log_type"]) is str
    assert type(row["event_type"]) is str
    assert all(type(a) is str for a in row["action"])
    assert all(type(ip) is str for ip in row["principal_ip"])


# --- The Block 0 rules, one at a time ---------------------------------------------------------


def test_action_comes_from_every_entry_in_order_without_repeats() -> None:
    event = _event(security_result=[{"action": ["BLOCK", "ALLOW"]}, {"action": ["BLOCK"]}])
    assert _row(event)["action"] == ["BLOCK", "ALLOW"]


def test_action_from_a_later_entry_is_kept() -> None:
    # The old rule used only security_result[0]; this is what it would have lost.
    event = _event(security_result=[{"summary": "first has no action"}, {"action": ["ALLOW"]}])
    assert _row(event)["action"] == ["ALLOW"]


def test_no_security_result_gives_an_empty_list() -> None:
    assert _row(_event(security_result=[]))["action"] == []


def test_no_ips_give_empty_lists_not_none() -> None:
    row = _row(_event(principal={}, target={}))
    assert row["principal_ip"] == []
    assert row["target_ip"] == []


def test_ipv6_is_stored_lowercase_and_shortened() -> None:
    row = _row(_event(principal={"ip": ["2001:DB8::0001", "10.0.0.5"]}))
    assert row["principal_ip"] == ["2001:db8::1", "10.0.0.5"]


def test_no_user_gives_none_userid() -> None:
    row = _row(_event(target={"hostname": "lab-web01"}))
    assert row["target_userid"] is None
    assert row["target_hostname"] == "lab-web01"


# --- Fits the real table (Block 2) ------------------------------------------------------------


def test_event_columns_match_the_real_table(tmp_path: Path) -> None:
    con = connect(tmp_path / "hk.duckdb")
    try:
        create_schema(con)
        names = con.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = 'events' ORDER BY ordinal_position"
        ).fetchall()
    finally:
        con.close()
    assert tuple(n for (n,) in names) == EVENT_COLUMNS


def test_the_row_inserts_and_the_json_reads_back_identical(tmp_path: Path) -> None:
    event = _event(principal={"ip": ["2001:DB8::1"]})
    con = connect(tmp_path / "hk.duckdb")
    try:
        create_schema(con)
        names = ", ".join(EVENT_COLUMNS)  # fixed names from rows.py, values via `?`
        marks = ", ".join("?" for _ in EVENT_COLUMNS)
        con.execute(f"INSERT INTO events ({names}) VALUES ({marks})", event_row(_record(event)))  # noqa: S608
        stored = con.execute(
            "SELECT event, event_timestamp, principal_ip, action FROM events"
        ).fetchone()
    finally:
        con.close()
    assert stored is not None
    assert UdmEvent.model_validate_json(stored[0]) == event
    assert stored[1:] == (datetime(2026, 12, 5, 14, 0, 1, tzinfo=UTC), ["2001:db8::1"], ["BLOCK"])


# --- StoredEvent refuses bad input ------------------------------------------------------------


def _errors(**fields: Any) -> list[tuple[tuple[str | int, ...], str]]:
    """Make a StoredEvent that must fail; return each error's (place, kind)."""
    with pytest.raises(ValidationError) as caught:
        StoredEvent(**fields)
    return [(e["loc"], e["type"]) for e in caught.value.errors()]


GOOD: dict[str, Any] = {"source_file": "abc_auth.log.gz", "record_index": 1}


def test_a_good_record_loads() -> None:
    record = StoredEvent(event=_event(), **GOOD)
    assert (record.source_file, record.record_index) == ("abc_auth.log.gz", 1)


def test_empty_source_file_is_rejected() -> None:
    errors = _errors(event=_event(), source_file="", record_index=1)
    assert (("source_file",), "string_too_short") in errors


@pytest.mark.parametrize(
    ("value", "kind"),
    [(0, "greater_than_equal"), (-1, "greater_than_equal"), (True, "int_type"), ("3", "int_type")],
)
def test_bad_record_index_is_rejected(value: object, kind: str) -> None:
    errors = _errors(event=_event(), source_file="abc_auth.log.gz", record_index=value)
    assert (("record_index",), kind) in errors


def test_a_plain_dict_is_not_an_event() -> None:
    # A first version used Field(strict=True), which still turned this dict into a UdmEvent.
    errors = _errors(event=_ssh_failed_login(), **GOOD)
    assert (("event",), "is_instance_of") in errors


def test_the_record_keeps_the_same_event_object() -> None:
    event = _event()
    assert StoredEvent(event=event, **GOOD).event is event


def test_an_extra_field_is_rejected() -> None:
    errors = _errors(event=_event(), occurrence=1, **GOOD)
    assert (("occurrence",), "extra_forbidden") in errors


def test_a_record_cannot_be_changed_after_it_is_made() -> None:
    record = StoredEvent(event=_event(), **GOOD)
    with pytest.raises(ValidationError) as caught:
        record.record_index = 2  # type: ignore[misc]
    assert caught.value.errors()[0]["type"] == "frozen_instance"
