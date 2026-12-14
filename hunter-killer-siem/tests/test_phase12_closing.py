"""The Phase 12 closing check (Blocks 12.7 and 12.10): firewall, network sensor, Windows channel,
Zeek and Velociraptor sources, through the real commands.

Rules: build-plan.md, Phase 12, and docs/log-sources.md ("Windows Defender Firewall",
"WINDOWS_FIREWALL", "AWS_VPC_FLOW", "SURICATA_EVE", "More Windows channels", "BRO_JSON",
"VELOCIRAPTOR").

The way Don will use it: every Phase 12 sample goes into its inbox folder, the real
`hunter-killer ingest` runs once with the clock frozen, and the real `hunter-killer search` hunts
it.

- Every sample event is stored exactly as its hand-written `.udm.json` file says, field for field.
- Each hunt finds the right events. The answer is picked from the `.udm.json` files by plain Python,
  never by the parser or the search code, and each hunt must find something and miss something.
- The hunts that matter most join one connection across sources: the `community_id` that Suricata
  and Zeek both write (Block 12.10), Suricata's `flow_id` and Zeek's `uid`, and the attacker's
  address seen by Suricata, Zeek, both firewalls, NTLM and a Velociraptor socket list.
"""

import json
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from hunter_killer import cli, runner

SAMPLES = Path(__file__).parent / "samples"
T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)  # the T of the other closing checks
RANGE = ["--start", "2000-01-01T00:00:00Z", "--end", "2100-01-01T00:00:00Z"]

PHASE12 = (
    "WINEVTLOG/firewall.xml",  # 12.1
    "WINDOWS_FIREWALL/pfirewall.log",  # 12.2
    "AWS_VPC_FLOW/custom_order.log",  # 12.3 (version 5 fields)
    "SURICATA_EVE/eve.json",  # 12.4
    "NIX_SYSTEM/suricata.log",  # 12.4, over syslog
    "WINEVTLOG/channels.xml",  # 12.5
    "WINDOWS_FIREWALL/forged.log",  # P12-fix: rows the relay stamped with their real sender
    "BRO_JSON/conn.log",  # 12.8, a file named after its log
    "BRO_JSON/streaming.log",  # 12.8, records that carry `_path`
    "NIX_SYSTEM/zeek.log",  # 12.8, over syslog
    "VELOCIRAPTOR/rows.json",  # 12.9
    "NIX_SYSTEM/velociraptor_rows.log",  # 12.9, over syslog
    "NIX_SYSTEM/zeek_real.log",  # 12.11, real lines from LNX01's Zeek
    "NIX_SYSTEM/velociraptor_real.log",  # 12.11, real rows from the lab's Velociraptor
)
# The parse errors the hand-written `.errors.json` files name: (file, record number).
ERRORS = sorted(
    [("pfirewall.log", n) for n in (11, 12, 14)]
    + [("eve.json", n) for n in (10, 11, 12, 13, 14)]
    + [("conn.log", n) for n in (4, 5, 6, 7)]
    + [("streaming.log", 8)]
    + [("rows.json", n) for n in (6, 7, 8, 9)]
)
ATTACKER = "10.0.1.10"
COMMUNITY = "1:Xn3Jd2c8vZr1Q0b8mUe0aYv3k1s="
FLOW = "1123581321345589"
JA3 = "e7d705a3286e19ea42f587b344ee6865"
ZEEK_UID = "CsWbRg3xKtCvd4Fqj5"
SHA256 = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


class _FrozenClock(datetime):
    """A datetime whose now() is always T. Only now() changes; everything else is the real one."""

    @classmethod
    def now(cls, tz: Any = None) -> "_FrozenClock":  # noqa: ANN401
        return cls.fromtimestamp(T.timestamp(), tz=tz)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A temporary home with the Phase 12 samples in its inbox (each test runs `ingest`)."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HK_DB_PATH", str(tmp_path / "hk.duckdb"))
    monkeypatch.setenv("HK_INBOX_DIR", str(tmp_path / "inbox"))
    monkeypatch.setenv("HK_ARCHIVE_DIR", str(tmp_path / "archive"))
    monkeypatch.setenv("HK_REJECTED_DIR", str(tmp_path / "rejected"))
    monkeypatch.setenv("HK_INBOX_SETTLE_SECONDS", "0")
    monkeypatch.setenv("HK_SYSLOG_TZ", "UTC")  # the timezone the expected files were written in
    monkeypatch.setattr(runner, "datetime", _FrozenClock)
    monkeypatch.setattr(cli, "datetime", _FrozenClock)
    for relative in PHASE12:
        target = tmp_path / "inbox" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((SAMPLES / relative).read_bytes())
        stamp = T.timestamp() - 60  # back-dated, so the settle check passes at T
        os.utime(target, (stamp, stamp))
    return tmp_path


def _expected() -> list[dict[str, Any]]:
    """Every event the Phase 12 samples should give, from their hand-written `.udm.json` files."""
    events: list[dict[str, Any]] = []
    for relative in PHASE12:
        raw = SAMPLES / relative
        expected = raw.with_name(raw.name.rsplit(".", 1)[0] + ".udm.json")
        events.extend(json.loads(expected.read_text(encoding="utf-8")))
    return events


def _search(capsys: pytest.CaptureFixture[str], query: str) -> list[dict[str, Any]]:
    """The real `search --json`, its events in the `.udm.json` form (no ID, no read time)."""
    assert cli.main(["search", query, *RANGE, "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["capped"] is False
    found = []
    for event in document["events"]:
        del event["metadata"]["id"]
        del event["metadata"]["ingested_timestamp"]
        found.append(_without_empty(event))
    return found


def _without_empty(value: Any) -> Any:  # noqa: ANN401
    """The event without empty lists and dicts, as the `.udm.json` files are written."""
    if isinstance(value, dict):
        kept = {key: _without_empty(item) for key, item in value.items()}
        return {key: item for key, item in kept.items() if item not in ({}, [], None)}
    if isinstance(value, list):
        return [_without_empty(item) for item in value]
    return value


def _key(event: dict[str, Any]) -> str:
    return json.dumps(event, sort_keys=True)


def _ingest(capsys: pytest.CaptureFixture[str]) -> None:
    # 0 although some sample lines are meant to be parse errors: they are stored as errors.
    assert cli.main(["ingest"]) == 0
    capsys.readouterr()


def _get(event: dict[str, Any], path: str) -> Any:  # noqa: ANN401
    """The value at a dotted path, or None."""
    value: Any = event
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _ips(event: dict[str, Any], noun: str) -> list[str]:
    return list(_get(event, f"{noun}.ip") or [])


def _actions(event: dict[str, Any]) -> list[str]:
    return [a for r in event.get("security_result", []) for a in r.get("action", [])]


def _rule_ids(event: dict[str, Any]) -> list[str]:
    return [r["rule_id"] for r in event.get("security_result", []) if "rule_id" in r]


def _questions(event: dict[str, Any]) -> list[str]:
    return [q["name"] for q in _get(event, "network.dns.questions") or []]


# Each hunt, and the same question asked in plain Python over the expected files.
HUNTS: list[tuple[str, str, Callable[[dict[str, Any]], bool]]] = [
    (
        "one connection across suricata and zeek (community id)",
        f'network.community_id = "{COMMUNITY}"',
        lambda e: _get(e, "network.community_id") == COMMUNITY,
    ),
    (
        "one flow on one sensor, file and syslog (flow id)",
        f'network.session_id = "{FLOW}"',
        lambda e: _get(e, "network.session_id") == FLOW,
    ),
    (
        "the attacker as the source, every source",
        f'principal.ip = "{ATTACKER}"',
        lambda e: ATTACKER in _ips(e, "principal"),
    ),
    (
        "the attacker on ssh: suricata and the firewalls",
        f'principal.ip = "{ATTACKER}" AND target.port = 22',
        lambda e: ATTACKER in _ips(e, "principal") and _get(e, "target.port") == 22,  # noqa: PLR2004
    ),
    (
        "one signature's hits",
        'security_result.rule_id = "2001219"',
        lambda e: "2001219" in _rule_ids(e),
    ),
    (
        "one tls client fingerprint",
        f'network.tls.client.ja3 = "{JA3}"',
        lambda e: _get(e, "network.tls.client.ja3") == JA3,
    ),
    (
        "sqlmap on the wire",
        "network.http.user_agent = /sqlmap/ nocase",
        lambda e: "sqlmap" in (_get(e, "network.http.user_agent") or "").lower(),
    ),
    (
        "web errors",
        "network.http.response_code >= 400",
        lambda e: (_get(e, "network.http.response_code") or 0) >= 400,  # noqa: PLR2004
    ),
    (
        "one name, looked up on the wire and by the windows dns client",
        'network.dns.questions.name = "updates.example.org"',
        lambda e: "updates.example.org" in _questions(e),
    ),
    (
        "blocked anywhere",
        'security_result.action = "BLOCK"',
        lambda e: "BLOCK" in _actions(e),
    ),
    (
        "ntlmv1 still in use",
        'metadata.product_name = "Microsoft-Windows-NTLM" AND '
        'additional.fields["NtlmVersion"] = "1"',
        lambda e: (
            _get(e, "metadata.product_name") == "Microsoft-Windows-NTLM"
            and e.get("additional", {}).get("NtlmVersion") == "1"
        ),
    ),
    (
        "wmi persistence",
        'metadata.event_type = "SETTING_CREATION" AND '
        'metadata.product_name = "Microsoft-Windows-WMI-Activity"',
        lambda e: (
            _get(e, "metadata.event_type") == "SETTING_CREATION"
            and _get(e, "metadata.product_name") == "Microsoft-Windows-WMI-Activity"
        ),
    ),
    (
        "bits downloads over plain http",
        'metadata.product_name = "Microsoft-Windows-Bits-Client" AND target.url = /^http:/',
        lambda e: (
            _get(e, "metadata.product_name") == "Microsoft-Windows-Bits-Client"
            and (_get(e, "target.url") or "").startswith("http:")
        ),
    ),
    (
        "the real address behind the nat",
        'intermediary.ip = "198.51.100.23"',
        lambda e: "198.51.100.23" in _ips(e, "intermediary"),
    ),
    (
        "a sensor's records, whichever way they came",
        'observer.hostname = "lnx01-sensor"',
        lambda e: _get(e, "observer.hostname") == "lnx01-sensor",
    ),
    (
        "firewall rows that claim dc01 but came from another machine",
        'metadata.log_type = "WINDOWS_FIREWALL" AND observer.hostname = "DC01"'
        ' AND NOT observer.ip = "10.0.2.20"',
        lambda e: (
            _get(e, "metadata.log_type") == "WINDOWS_FIREWALL"
            and _get(e, "observer.hostname") == "DC01"
            and "10.0.2.20" not in _ips(e, "observer")
        ),
    ),
    # Block 12.10: Zeek and Velociraptor
    (
        "one zeek connection's records, file and syslog (uid)",
        f'network.session_id = "{ZEEK_UID}"',
        lambda e: _get(e, "network.session_id") == ZEEK_UID,
    ),
    (
        "failed ssh logins seen on the wire",
        'metadata.product_name = "Zeek" AND network.application_protocol = "SSH" '
        'AND security_result.action = "BLOCK"',
        lambda e: (
            _get(e, "metadata.product_name") == "Zeek"
            and _get(e, "network.application_protocol") == "SSH"
            and "BLOCK" in _actions(e)
        ),
    ),
    (
        "zeek's scan notices",
        'metadata.product_name = "Zeek" AND security_result.rule_name = /^Scan::/',
        lambda e: (
            _get(e, "metadata.product_name") == "Zeek"
            and any(
                r.get("rule_name", "").startswith("Scan::") for r in e.get("security_result", [])
            )
        ),
    ),
    (
        "the attacker as the far end, every source",
        f'target.ip = "{ATTACKER}"',
        lambda e: ATTACKER in _ips(e, "target"),
    ),
    (
        "which process on which host talks to the attacker",
        f'metadata.vendor_name = "Velocidex" AND target.ip = "{ATTACKER}"',
        lambda e: _get(e, "metadata.vendor_name") == "Velocidex" and ATTACKER in _ips(e, "target"),
    ),
    (
        "one binary by its hash",
        f'principal.process.file.sha256 = "{SHA256}"',
        lambda e: _get(e, "principal.process.file.sha256") == SHA256,
    ),
    (
        "who listens for ssh (velociraptor socket lists)",
        'metadata.event_type = "NETWORK_UNCATEGORIZED" AND principal.port = 22',
        lambda e: (
            _get(e, "metadata.event_type") == "NETWORK_UNCATEGORIZED"
            and _get(e, "principal.port") == 22  # noqa: PLR2004
        ),
    ),
    (
        "rows with no time of their own (not a row that claims the mark)",
        'additional.fields["cylon_time_source"] = "received"',
        lambda e: e.get("additional", {}).get("cylon_time_source") == "received",
    ),
]


def test_every_phase12_sample_is_stored_as_written(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _ingest(capsys)
    found = _search(
        capsys,
        'metadata.log_type = "WINEVTLOG" OR metadata.log_type = "WINDOWS_FIREWALL" '
        'OR metadata.log_type = "AWS_VPC_FLOW" OR metadata.log_type = "SURICATA_EVE" '
        'OR metadata.log_type = "NIX_SYSTEM" OR metadata.log_type = "BRO_JSON" '
        'OR metadata.log_type = "VELOCIRAPTOR"',
    )
    assert sorted(map(_key, found)) == sorted(map(_key, _expected()))


def test_the_bad_lines_are_kept_as_parse_errors(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import duckdb

    _ingest(capsys)
    con = duckdb.connect(str(home / "hk.duckdb"), read_only=True)
    rows = con.execute("SELECT source_file, record_index FROM parse_errors").fetchall()
    con.close()
    # The archive names a file `<hash>_<name>.gz`: the sample's own name is what is compared.
    named = [(Path(name).name.split("_", 1)[1].removesuffix(".gz"), i) for name, i in rows]
    assert sorted(named) == ERRORS


def test_every_hunt_finds_something_and_misses_something() -> None:
    # A guard: a hunt that matched nothing (or everything) would prove little.
    events = _expected()
    for name, _, pick in HUNTS:
        count = sum(1 for e in events if pick(e))
        assert 0 < count < len(events), name


def test_the_cross_source_hunts_really_cross_sources() -> None:
    # The point of Phase 12: one question, answered from more than one kind of log.
    events = _expected()
    cross = {
        "one connection across suricata and zeek (community id)",
        "one flow on one sensor, file and syslog (flow id)",
        "one zeek connection's records, file and syslog (uid)",
        "the attacker as the source, every source",
        "the attacker on ssh: suricata and the firewalls",
        "one tls client fingerprint",
        "sqlmap on the wire",
        "one name, looked up on the wire and by the windows dns client",
        "blocked anywhere",
        "the attacker as the far end, every source",
    }
    for name, _, pick in HUNTS:
        if name not in cross:
            continue
        kinds = {
            (_get(e, "metadata.log_type"), _get(e, "metadata.product_name"))
            for e in events
            if pick(e)
        }
        assert len(kinds) > 1, name


@pytest.mark.parametrize(("query", "pick"), [h[1:] for h in HUNTS], ids=[h[0] for h in HUNTS])
def test_hunt(
    home: Path,
    capsys: pytest.CaptureFixture[str],
    query: str,
    pick: Callable[[dict[str, Any]], bool],
) -> None:
    _ingest(capsys)
    expected = [e for e in _expected() if pick(e)]
    assert sorted(map(_key, _search(capsys, query))) == sorted(map(_key, expected))
