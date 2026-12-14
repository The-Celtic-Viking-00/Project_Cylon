"""Tests for the asset list and asset enrichment: Phase 8, Blocks 8.2a and 8.2b.

Code: `enrich/assets.py`.

Rules: docs/architecture.md, "Enrichment (Phase 8)", "Assets":

- `HK_ASSETS_CSV` is a hand-kept CSV whose header names the columns `ip`, `hostname`, `owner`,
  `role` and `criticality` (any order, any letter case). Each row needs an `ip` or a `hostname`.
- At most 10,000 rows and 1 MB. UTF-8 (a byte-order mark is fine).
- A bad row is skipped with a problem naming its line; a bad file (header, encoding, size, too
  many rows) is an `AssetsError` and nothing from it is used.
- A noun whose hostname (any letter case) or IP matches a row gets `asset.hostname`,
  `asset.category` (the role) and the labels `owner` and `criticality`. Empty cells add nothing.
  The CSV never changes `hostname`, `ip` or `user`, and a noun that has an asset keeps it.

Expected values are written by hand from the CSV text in each test.
"""

from __future__ import annotations

from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import pytest

from hunter_killer.enrich.assets import (
    MAX_BYTES,
    MAX_ROWS,
    AssetsError,
    add_assets,
    load_assets,
)
from hunter_killer.udm import EventType, LogType, UdmEvent, make_event_id

GOOD = """ip,hostname,owner,role,criticality
10.0.0.5,web01,Don,web server,high
203.0.113.9,,ISP,upstream router,low
,DC01.lab.example,Don,domain controller,critical
2001:db8::7,,,,
"""


def _csv(tmp_path: Path, text: str, name: str = "assets.csv") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _event(**nouns: Any) -> UdmEvent:
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, "assets", 1),
                "event_type": EventType.GENERIC_EVENT,
                "event_timestamp": datetime(2026, 12, 12, tzinfo=UTC),
                "log_type": LogType.NIX_SYSTEM,
            },
            **nouns,
        }
    )


def _asset(event: UdmEvent, noun: str) -> dict[str, Any] | None:
    found = getattr(event, noun)
    if found is None or found.asset is None:
        return None
    dumped: dict[str, Any] = found.asset.model_dump(mode="json", exclude_none=True)
    return dumped


def _labels(**pairs: str) -> dict[str, Any]:
    return {"labels": [{"key": k, "value": v} for k, v in pairs.items()]}


WEB01 = {
    "hostname": "web01",
    "category": "web server",
    "attribute": _labels(owner="Don", criticality="high"),
}


# --- reading the file --------------------------------------------------------------------------


def test_a_good_file_loads_every_row(tmp_path: Path) -> None:
    assets = load_assets(_csv(tmp_path, GOOD))
    assert assets.problems == ()
    assert len(assets) == 4


def test_columns_may_come_in_any_order_and_letter_case(tmp_path: Path) -> None:
    text = "Criticality, Role ,HOSTNAME,Owner,IP\nhigh,web server,web01,Don,10.0.0.5\n"
    assets = load_assets(_csv(tmp_path, text))
    event = add_assets(_event(principal={"hostname": "web01"}), assets)
    assert _asset(event, "principal") == WEB01


def test_a_byte_order_mark_is_fine(tmp_path: Path) -> None:
    # Excel's "CSV UTF-8" starts the file with one.
    path = tmp_path / "assets.csv"
    path.write_bytes(b"\xef\xbb\xbf" + GOOD.encode())
    assert len(load_assets(path)) == 4


@pytest.mark.parametrize(
    ("header", "reason"),
    [
        ("ip,hostname,owner,role", "criticality"),  # a column missing
        ("ip,hostname,owner,role,criticality,notes", "notes"),  # an unknown column
        ("ip,hostname,owner,role,criticality,ip", "ip"),  # a column twice
        ("ip;hostname;owner;role;criticality", "ip;hostname"),  # semicolons, not commas
        ("", "header"),  # an empty file
    ],
)
def test_a_bad_header_refuses_the_file(tmp_path: Path, header: str, reason: str) -> None:
    path = _csv(tmp_path, header + "\n10.0.0.5,web01,Don,web server,high\n" if header else "")
    with pytest.raises(AssetsError, match="assets.csv") as caught:
        load_assets(path)
    assert reason in str(caught.value)


def test_text_that_is_not_utf8_refuses_the_file(tmp_path: Path) -> None:
    path = tmp_path / "assets.csv"
    path.write_bytes(b"ip,hostname,owner,role,criticality\n10.0.0.5,caf\xe9,Don,web,high\n")
    with pytest.raises(AssetsError, match="not UTF-8 text"):
        load_assets(path)


def test_a_file_over_the_size_cap_is_refused(tmp_path: Path) -> None:
    assert MAX_BYTES == 1024 * 1024
    path = _csv(tmp_path, GOOD)
    size = path.stat().st_size
    with pytest.raises(AssetsError, match="larger than"):
        load_assets(path, max_bytes=size - 1)


def test_more_rows_than_the_cap_refuses_the_file(tmp_path: Path) -> None:
    assert MAX_ROWS == 10_000
    rows = "".join(f"10.1.{i // 256}.{i % 256},,,,\n" for i in range(4))
    path = _csv(tmp_path, "ip,hostname,owner,role,criticality\n" + rows)
    assert len(load_assets(path, max_rows=4)) == 4
    with pytest.raises(AssetsError, match="more than 3 rows"):
        load_assets(path, max_rows=3)


@pytest.mark.parametrize(
    ("row", "problem"),
    [
        ("10.0.0.5,web01,Don,web server", "4 values, not 5"),
        ("10.0.0.5,web01,Don,web server,high,extra", "6 values, not 5"),
        (",,Don,web server,high", "needs an ip or a hostname"),
        ("10.0.0.0/24,,Don,web,high", "'10.0.0.0/24' is not an IP address"),
        ("fe80::1%eth0,,Don,web,high", "not an IP address"),  # scoped, as everywhere (P1-fix)
        ("web01,,Don,web,high", "'web01' is not an IP address"),  # columns swapped
        ("10.0.0.6,has space,Don,web,high", "'has space' is not a hostname"),
        ("10.0.0.6,web02," + "o" * 257 + ",web,high", "owner is longer than 256 characters"),
    ],
)
def test_a_bad_row_is_skipped_with_its_line_and_the_rest_load(
    tmp_path: Path, row: str, problem: str
) -> None:
    text = "ip,hostname,owner,role,criticality\n" + row + "\n203.0.113.9,,ISP,router,low\n"
    assets = load_assets(_csv(tmp_path, text))
    assert len(assets) == 1  # the good row on line 3
    (found,) = assets.problems
    assert found.startswith("line 2: ") and problem in found, found


def test_a_repeated_ip_or_hostname_keeps_the_first_row(tmp_path: Path) -> None:
    text = (
        "ip,hostname,owner,role,criticality\n"
        "10.0.0.5,web01,Don,web server,high\n"
        "10.0.0.5,,Eve,other,low\n"
        ",WEB01,Eve,other,low\n"
    )
    assets = load_assets(_csv(tmp_path, text))
    assert assets.problems == (
        "line 3: ip 10.0.0.5 is already on line 2; this row is skipped",
        "line 4: hostname 'WEB01' is already on line 2; this row is skipped",
    )
    event = add_assets(_event(principal={"ip": ["10.0.0.5"]}), assets)
    assert _asset(event, "principal") == WEB01


def test_blank_lines_and_comment_lines_are_skipped(tmp_path: Path) -> None:
    text = (
        "ip,hostname,owner,role,criticality\n"
        "\n"
        "   \n"  # only spaces is blank too
        "# the lab's web tier\n"
        "10.0.0.5,web01,Don,web server,high\n"
    )
    assets = load_assets(_csv(tmp_path, text))
    assert (len(assets), assets.problems) == (1, ())


def test_quoted_values_may_hold_commas(tmp_path: Path) -> None:
    text = 'ip,hostname,owner,role,criticality\n10.0.0.5,web01,"Don, the lab owner",web,high\n'
    event = add_assets(_event(principal={"ip": ["10.0.0.5"]}), load_assets(_csv(tmp_path, text)))
    labels = (_asset(event, "principal") or {})["attribute"]["labels"]
    assert labels[0] == {"key": "owner", "value": "Don, the lab owner"}


def test_a_broken_quote_refuses_the_file_with_its_line(tmp_path: Path) -> None:
    text = 'ip,hostname,owner,role,criticality\n10.0.0.5,web01,"Don,web,high\n'
    with pytest.raises(AssetsError, match=r"assets\.csv.*line"):
        load_assets(_csv(tmp_path, text, "assets.csv"))


def test_a_nul_character_refuses_the_file(tmp_path: Path) -> None:
    path = tmp_path / "assets.csv"
    path.write_bytes(b"ip,hostname,owner,role,criticality\n10.0.0.5,web\x0001,Don,web,high\n")
    with pytest.raises(AssetsError, match="NUL"):
        load_assets(path)


@pytest.mark.parametrize("name", ["missing.csv", ""])
def test_a_missing_file_or_folder_is_an_assets_error(tmp_path: Path, name: str) -> None:
    with pytest.raises(AssetsError):
        load_assets(tmp_path / name if name else tmp_path)


# --- adding assets to events -------------------------------------------------------------------


def test_a_hostname_match_ignores_letter_case_and_a_final_dot(tmp_path: Path) -> None:
    assets = load_assets(_csv(tmp_path, GOOD))
    event = add_assets(_event(target={"hostname": "dc01.LAB.example."}), assets)
    assert _asset(event, "target") == {
        "hostname": "DC01.lab.example",
        "category": "domain controller",
        "attribute": _labels(owner="Don", criticality="critical"),
    }


def test_a_final_dot_in_the_csv_is_dropped_from_the_stored_hostname(tmp_path: Path) -> None:
    text = "ip,hostname,owner,role,criticality\n,web01.lab.example.,Don,web,high\n"
    assets = load_assets(_csv(tmp_path, text))
    event = add_assets(_event(principal={"hostname": "web01.lab.example"}), assets)
    assert (_asset(event, "principal") or {}).get("hostname") == "web01.lab.example"


def test_an_ip_match_fills_what_the_row_has(tmp_path: Path) -> None:
    assets = load_assets(_csv(tmp_path, GOOD))
    event = add_assets(_event(src={"ip": ["192.0.2.1", "203.0.113.9"]}), assets)
    # No hostname in that row, so none in the asset.
    assert _asset(event, "src") == {
        "category": "upstream router",
        "attribute": _labels(owner="ISP", criticality="low"),
    }


def test_a_row_with_only_an_address_adds_nothing(tmp_path: Path) -> None:
    assets = load_assets(_csv(tmp_path, GOOD))
    event = _event(principal={"ip": ["2001:db8::7"]})
    assert add_assets(event, assets) is event


def test_a_mapped_address_matches_its_ipv4_row(tmp_path: Path) -> None:
    assets = load_assets(_csv(tmp_path, GOOD))
    event = add_assets(_event(principal={"ip": ["::ffff:10.0.0.5"]}), assets)
    assert _asset(event, "principal") == WEB01


def test_an_ipv6_row_matches_any_written_form(tmp_path: Path) -> None:
    text = "ip,hostname,owner,role,criticality\n2001:DB8:0:0::9,,Don,v6 box,low\n"
    assets = load_assets(_csv(tmp_path, text))
    event = add_assets(_event(principal={"ip": [str(ip_address("2001:db8::9"))]}), assets)
    assert (_asset(event, "principal") or {}).get("category") == "v6 box"


def test_the_hostname_is_tried_before_the_addresses(tmp_path: Path) -> None:
    text = (
        "ip,hostname,owner,role,criticality\n"
        "10.0.0.5,,Eve,by address,low\n"
        ",web01,Don,by name,high\n"
    )
    assets = load_assets(_csv(tmp_path, text))
    event = add_assets(_event(principal={"hostname": "web01", "ip": ["10.0.0.5"]}), assets)
    assert (_asset(event, "principal") or {})["category"] == "by name"


@pytest.mark.parametrize("noun", ["principal", "src", "target", "observer"])
def test_every_noun_is_matched(tmp_path: Path, noun: str) -> None:
    # Unlike GeoIP, assets describe our own machines, so the observer (the sensor) is matched too.
    assets = load_assets(_csv(tmp_path, GOOD))
    event = add_assets(_event(**{noun: {"hostname": "web01"}}), assets)
    assert _asset(event, noun) == WEB01


def test_nothing_the_parser_wrote_changes(tmp_path: Path) -> None:
    assets = load_assets(_csv(tmp_path, GOOD))
    event = _event(
        principal={"hostname": "WEB01", "ip": ["10.0.0.5"], "user": {"userid": "root"}},
        target={"hostname": "web01", "asset": {"hostname": "from the log"}},
    )
    enriched = add_assets(event, assets)
    assert enriched.principal.hostname == "WEB01"  # never replaced by the CSV's spelling
    assert enriched.principal.user is not None and enriched.principal.user.userid == "root"
    assert _asset(enriched, "target") == {"hostname": "from the log"}  # kept as it was
    before = event.model_dump(mode="json")
    after = enriched.model_dump(mode="json")
    after["principal"]["asset"] = None
    assert after == before
    assert event.principal.asset is None  # the event passed in is not changed


def test_an_unmatched_event_comes_back_as_it_was(tmp_path: Path) -> None:
    assets = load_assets(_csv(tmp_path, GOOD))
    event = _event(principal={"hostname": "elsewhere", "ip": ["198.51.100.1"]})
    assert add_assets(event, assets) is event


def test_the_enriched_event_is_still_a_valid_event(tmp_path: Path) -> None:
    assets = load_assets(_csv(tmp_path, GOOD))
    enriched = add_assets(_event(principal={"hostname": "web01"}), assets)
    assert UdmEvent.model_validate_json(enriched.model_dump_json()) == enriched
