"""The Phase 4 closing check (Block 4.10): UDM Search on real data, through the real commands.

Rules: roadmap.md, Phase 4 "done when": example queries from udm-subset.md return the right events.
build-plan.md, Block 4.10.

The way Don will use it: every sample goes into an inbox, the real `hunter-killer ingest` runs once
(clock frozen, as in the Phase 3 closing check), then the real `hunter-killer search` runs.

- Queries 1 to 3 run on the sample data. Each expected answer is picked from the hand-written
  `.udm.json` files by plain Python, never by the search code.
- Query 4 needs enrichment (Phase 8), so its events are stored with the country already filled in.
- Query 5 (`target.port`) waits for Phase 7: no current source sets `target.port`.
- Hostile user names go through the real inbox and parsers, are stored as plain text and found
  again by `=`, and never change what is in the database.
"""

import json
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer import cli, runner
from hunter_killer.storage.connection import connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.writer import write
from hunter_killer.udm import LogType, UdmEvent, make_event_id

SAMPLES = Path(__file__).parent / "samples"
T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)  # the same T as the Phase 3 closing check
EXPECTED_SUFFIXES = (".udm.json", ".errors.json")
RANGE = ["--start", "2000-01-01T00:00:00Z", "--end", "2100-01-01T00:00:00Z"]

QUERY_1 = 'metadata.event_type = "USER_LOGIN" AND security_result.action = "BLOCK"'
QUERY_2 = 'principal.ip = "203.0.113.5" AND target.application = "sshd"'
QUERY_3 = (
    'metadata.event_type = "USER_RESOURCE_UPDATE_PERMISSIONS" AND '
    "principal.user.userid = /admin/ nocase"
)
QUERY_4 = (
    'metadata.product_event_type = "ConsoleLogin" AND '
    'NOT principal.ip_geo_artifact.location.country_or_region = "United States"'
)

# Hostile user names (log text is written by whoever sends the log). ESC is built with chr(),
# because the editing tools turn typed backslash-u escapes into real characters.
DROP = "x'); DROP TABLE events; --"
OR_TRUE = "' OR '1'='1"
DELETE = '"; DELETE FROM events; --'
CLEAR = "eve" + chr(0x1B) + "[2J"  # ESC [2J clears the whole terminal screen


class _FrozenClock(datetime):
    """A datetime whose now() is always T. Only now() changes; everything else is the real one."""

    @classmethod
    def now(cls, tz: Any = None) -> "_FrozenClock":
        return cls.fromtimestamp(T.timestamp(), tz=tz)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # The same setup as test_phase3_closing.py: HK_ variables point at a temporary folder.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HK_DB_PATH", str(tmp_path / "hk.duckdb"))
    monkeypatch.setenv("HK_INBOX_DIR", str(tmp_path / "inbox"))
    monkeypatch.setenv("HK_ARCHIVE_DIR", str(tmp_path / "archive"))
    monkeypatch.setenv("HK_REJECTED_DIR", str(tmp_path / "rejected"))
    monkeypatch.setenv("HK_INBOX_SETTLE_SECONDS", "0")
    monkeypatch.setenv("HK_SYSLOG_TZ", "UTC")  # the timezone the expected files were written in
    monkeypatch.setattr(runner, "datetime", _FrozenClock)
    monkeypatch.setattr(cli, "datetime", _FrozenClock)

    def no_sleep(seconds: float) -> None:
        raise AssertionError("only watch sleeps")

    monkeypatch.setattr(cli, "_sleep", no_sleep)
    return tmp_path


# --- helpers -------------------------------------------------------------------------------------


def _raw_samples() -> list[Path]:
    return [
        path
        for path in sorted(SAMPLES.rglob("*"))
        if path.is_file()
        and not path.name.startswith(".")
        and not path.name.endswith(EXPECTED_SUFFIXES)
    ]


def _put(home: Path, relative: Path | str, data: bytes) -> None:
    target = home / "inbox" / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    # Back-date the file so the settle check passes with the clock frozen at T.
    old = T.timestamp() - 60
    os.utime(target, (old, old))


def _ingest_samples(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for path in _raw_samples():
        _put(home, path.relative_to(SAMPLES), path.read_bytes())
    assert cli.main(["ingest"]) == 0
    capsys.readouterr()  # the ingest report is not what this test checks


def _expected_events() -> list[dict[str, Any]]:
    """Every event the samples should give, from the hand-written `.udm.json` files."""
    events: list[dict[str, Any]] = []
    for path in sorted(SAMPLES.rglob("*.udm.json")):
        events.extend(json.loads(path.read_text(encoding="utf-8")))
    return events


def _search_json(capsys: pytest.CaptureFixture[str], query: str) -> list[UdmEvent]:
    """Run the real `search --json` and read its events back."""
    assert cli.main(["search", query, *RANGE, "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["capped"] is False
    return [UdmEvent.model_validate(e) for e in document["events"]]


def _comparable(event: UdmEvent) -> dict[str, Any]:
    """An event in the form the `.udm.json` files use: no ID, no read time, no empty fields."""
    dumped = event.model_dump(mode="json", exclude_none=True, exclude_defaults=True)
    del dumped["metadata"]["id"]
    del dumped["metadata"]["ingested_timestamp"]
    return dumped


def _key(event: dict[str, Any]) -> str:
    return json.dumps(event, sort_keys=True)


def _newest_first(events: list[UdmEvent]) -> bool:
    times = [e.metadata.event_timestamp for e in events]
    return times == sorted(times, reverse=True)


# --- queries 1 to 3: the sample data ------------------------------------------------------------


def _actions(event: dict[str, Any]) -> list[str]:
    return [a for result in event.get("security_result", []) for a in result.get("action", [])]


def _userid(noun: dict[str, Any]) -> str | None:
    userid: str | None = noun.get("user", {}).get("userid")
    return userid


# Each example query, and the same question asked in plain Python over the expected files.
PICKS: list[tuple[str, Callable[[dict[str, Any]], bool]]] = [
    (
        QUERY_1,
        lambda e: e["metadata"]["event_type"] == "USER_LOGIN" and "BLOCK" in _actions(e),
    ),
    (
        QUERY_2,
        lambda e: (
            "203.0.113.5" in e.get("principal", {}).get("ip", [])
            and e.get("target", {}).get("application") == "sshd"
        ),
    ),
    (
        QUERY_3,
        lambda e: (
            e["metadata"]["event_type"] == "USER_RESOURCE_UPDATE_PERMISSIONS"
            and "admin" in (_userid(e.get("principal", {})) or "").lower()
        ),
    ),
]


@pytest.mark.parametrize(("query", "pick"), PICKS, ids=["query 1", "query 2", "query 3"])
def test_example_query_returns_the_right_events(
    home: Path,
    capsys: pytest.CaptureFixture[str],
    query: str,
    pick: Callable[[dict[str, Any]], bool],
) -> None:
    _ingest_samples(home, capsys)
    expected = [e for e in _expected_events() if pick(e)]
    found = _search_json(capsys, query)
    # The same events (compared whole, every field), each once, newest first.
    assert sorted(_key(_comparable(e)) for e in found) == sorted(_key(e) for e in expected)
    assert _newest_first(found)


def test_every_example_query_matches_some_events_and_misses_others() -> None:
    # A guard: a query that matched nothing (or everything) would prove little.
    events = _expected_events()
    # 60, plus the two link-local IPv6 poison records P3-fix now keeps, plus the Phase 7 wire
    # samples: 5 events (RFC 3164) and 6 (RFC 5424), one failed sshd login in each, so query 1
    # finds 15; plus the 11 VPC Flow events (Block 7.2c: 4 + 2 + 2 + 1 + 2, no logins); plus the
    # 23 Windows events (Block 7.5d: 8 + 2 + 4 + 1 + 2 + 4 + 2), three of them failed logons;
    # plus the 11 Windows event XML events (Block 7.8b: 6 + 3 + 1 + 1), one failed logon;
    # plus the 19 Sysmon events (Block 10.2), 9 Sysmon for Linux lines (Block 10.3) and 12
    # PowerShell events (Block 10.4), no logins; plus 24 more Security events (Block 10.5), five of
    # them Kerberos or NTLM logins, two failed (4771, 4776), so query 1 finds 21; plus 30 task,
    # service and boot events (Block 10.6) and 14 Defender events (Block 10.7), no logins; plus
    # 23 Remote Desktop, DNS client and generic events (Block 10.8), four logins, all allowed;
    # plus 39 more Linux program lines (Block 10.9), one failed su and one failed sshd login, so
    # query 1 finds 23 (the logind session that Block 10.9 turned into a login was allowed); plus
    # 23 audit records over syslog and 17 from an audit.log (Block 10.10), three of them logins,
    # one failed (sshd's "(unknown user)"), so query 1 finds 24; plus 10 Wazuh lines over syslog
    # and 8 alerts from an alerts.json (Block 10.11), four logins, one failed, so query 1 finds 25;
    # plus a hand-written Sysmon Run key event (Block 10.12), a Wazuh name-clash alert and a forged
    # Wazuh alert (P10-fix), none a login; plus 6 Route 53 lookups (Block 11.3), none a login;
    # plus 5 Windows firewall events (Block 12.1) and 5 pfirewall.log rows (Block 12.2), no logins;
    # plus 9 eve.json records and 4 Suricata lines over syslog (Block 12.4), no logins; plus 13
    # DNS Client, NTLM, WMI, BITS and WinRM events (Block 12.5), two NTLM logins (4023, 4022), the
    # 4022 one failed, so query 1 finds 26; plus 2 forged pfirewall.log rows (P12-fix), no logins;
    # plus 10 Zeek records from files and 3 Zeek lines over syslog (Block 12.8), and 5 Velociraptor
    # rows from a file and 2 over syslog (Block 12.9), no logins (a failed ssh in Zeek's ssh.log is
    # a blocked NETWORK_CONNECTION, not a USER_LOGIN: Zeek sees the session, not the account);
    # plus a Zeek notice with a bad dst and a row claiming Cylon's time mark (P12b-fix), no logins;
    # plus 8 real Zeek lines and 6 real Velociraptor rows over syslog (Block 12.11), no logins;
    # plus 12 real Security events from the domain audit GPO (Block 13.11), no logins;
    # plus 3 + 8 real GuardDuty findings (Block 13.10), no logins;
    # plus 20 real web server lines (7 access lines) and 11 real SQL Server events (Block 13.13),
    # six of them logins, one failed (18456 for `sa`), so query 1 finds 27;
    # plus 2 real INFO-EVENTS-LOST firewall rows (Block 13.14), no logins;
    # plus 6 real events that the 13.5 weaknesses raise (Block 13.15: two 4738, a 4720, a 4742, a
    # 5136 and a 5140), no logins (account changes, a creation, an object change, a share read).
    assert len(events) == 491
    assert [sum(1 for e in events if pick(e)) for _, pick in PICKS] == [27, 4, 1]


def test_the_range_covers_every_sample_event(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _ingest_samples(home, capsys)
    found = _search_json(
        capsys,
        'metadata.log_type = "NIX_SYSTEM" OR metadata.log_type = "AWS_CLOUDTRAIL" '
        'OR metadata.log_type = "AWS_VPC_FLOW" OR metadata.log_type = "WINEVTLOG" '
        'OR metadata.log_type = "AUDITD" OR metadata.log_type = "WAZUH" '  # Blocks 10.10, 10.11
        'OR metadata.log_type = "AWS_ROUTE_53" '  # Block 11.3
        'OR metadata.log_type = "WINDOWS_FIREWALL" '  # Block 12.2
        'OR metadata.log_type = "SURICATA_EVE" '  # Block 12.4
        'OR metadata.log_type = "BRO_JSON" OR metadata.log_type = "VELOCIRAPTOR" '  # 12.8, 12.9
        'OR metadata.log_type = "GUARDDUTY"',  # Block 13.10
    )
    assert sorted(_key(_comparable(e)) for e in found) == sorted(
        _key(e) for e in _expected_events()
    )


def test_query_1_on_screen(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _ingest_samples(home, capsys)
    assert cli.main(["search", QUERY_1, *RANGE]) == 0
    lines = capsys.readouterr().out.splitlines()
    # 25 events (Block 10.5 added two failed logins, Block 10.9 a failed su and sshd, Blocks 10.10
    # and 10.11 a failed audit login and a Wazuh one, Block 12.5 a failed NTLM one) and the count
    assert len(lines) == 28  # noqa: PLR2004 (27 events + the count; Block 13.13 added a SQL one)
    assert lines[-1] == "27 events"
    assert all(
        " USER_LOGIN " in line and "security_result.action=BLOCK" in line for line in lines[:-1]
    )


# --- query 4: country filled in by hand (enrichment is Phase 8) ---------------------------------


def _console_login(n: int, country: str | None) -> UdmEvent:
    principal: dict[str, Any] = {"ip": [f"198.51.100.{n}"]}
    if country is not None:
        principal["ip_geo_artifact"] = [{"location": {"country_or_region": country}}]
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.AWS_CLOUDTRAIL, f"closing geo {n}", 1),
                "event_type": "USER_LOGIN",
                "event_timestamp": datetime(2026, 12, 10, 5, n, tzinfo=UTC),
                "log_type": "AWS_CLOUDTRAIL",
                "product_event_type": "ConsoleLogin",
            },
            "principal": principal,
        }
    )


def test_query_4_with_the_country_filled_in(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _ingest_samples(home, capsys)
    usa, germany, unknown = (
        _console_login(1, "United States"),
        _console_login(2, "Germany"),
        _console_login(3, None),
    )
    con = connect(home / "hk.duckdb")
    write(
        con,
        [
            StoredEvent(event=e, source_file="geo.json", record_index=i + 1)
            for i, e in enumerate([usa, germany, unknown])
        ],
    )
    con.close()
    found = _search_json(capsys, QUERY_4)
    # Not from the United States: Germany, the login with no location (a missing field is "not
    # United States" too), and every sample console login (samples carry no location yet).
    samples = [
        e for e in _expected_events() if e["metadata"].get("product_event_type") == "ConsoleLogin"
    ]
    assert len(samples) == 7  # P3-fix: the link-local IPv6 poison ConsoleLogin is stored now
    by_hand = {e.metadata.id for e in (usa, germany, unknown)}
    assert {e.metadata.id for e in found} & by_hand == {germany.metadata.id, unknown.metadata.id}
    from_samples = [_key(_comparable(e)) for e in found if e.metadata.id not in by_hand]
    assert sorted(from_samples) == sorted(_key(e) for e in samples)
    assert _newest_first(found)


# --- injection attempts: stored and found as plain text -----------------------------------------


def _cloudtrail(n: int, user: str) -> dict[str, Any]:
    return {
        "eventVersion": "1.09",
        "userIdentity": {"type": "IAMUser", "accountId": "111122223333", "userName": user},
        "eventTime": f"2026-12-10T03:5{n}:00Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "ListUsers",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.20",
        "eventID": f"cccccccc-0000-0000-0000-00000000000{n}",
    }


def _ingest_hostile(home: Path, capsys: pytest.CaptureFixture[str]) -> int:
    """The samples plus hostile names through the real inbox. Returns the events stored."""
    line = f"Dec 10 03:30:00 web1 sshd[999]: Invalid user {DROP} from 198.51.100.7 port 4242\n"
    _put(home, "NIX_SYSTEM/hostile.log", line.encode())
    records = [_cloudtrail(1, OR_TRUE), _cloudtrail(2, DELETE), _cloudtrail(3, CLEAR)]
    _put(home, "AWS_CLOUDTRAIL/hostile.json", json.dumps({"Records": records}).encode())
    _ingest_samples(home, capsys)
    return _count(home)


def _count(home: Path) -> int:
    con = duckdb.connect(str(home / "hk.duckdb"))
    try:
        row = con.execute("SELECT count(*) FROM events").fetchone()
    finally:
        con.close()
    assert row is not None
    count: int = row[0]
    return count


HOSTILE = [
    pytest.param('target.user.userid = "x\'); DROP TABLE events; --"', DROP, "target", id="drop"),
    pytest.param("principal.user.userid = \"' OR '1'='1\"", OR_TRUE, "principal", id="or true"),
    pytest.param(
        'principal.user.userid = "\\"; DELETE FROM events; --"', DELETE, "principal", id="delete"
    ),
    pytest.param("principal.user.userid = /DELETE FROM/", DELETE, "principal", id="regex"),
]


@pytest.mark.parametrize(("query", "name", "noun"), HOSTILE)
def test_a_hostile_name_is_found_as_plain_text(
    home: Path, capsys: pytest.CaptureFixture[str], query: str, name: str, noun: str
) -> None:
    stored = _ingest_hostile(home, capsys)
    assert stored == 491 + 4  # the samples and the four hostile records, nothing lost
    found = _search_json(capsys, query)
    assert len(found) == 1  # its own event, not everything
    user = getattr(found[0], noun).user
    assert user is not None and user.userid == name  # stored byte for byte
    assert _count(home) == stored  # the search changed nothing


def test_a_hostile_name_cannot_clear_the_screen(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _ingest_hostile(home, capsys)
    assert cli.main(["search", "principal.user.userid = /^eve/", *RANGE]) == 0
    out = capsys.readouterr().out
    assert chr(0x1B) not in out
    assert "principal.user.userid=eve\\x1b[2J" in out
    assert out.splitlines()[-1] == "1 event"
