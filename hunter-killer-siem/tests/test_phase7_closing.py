"""The Phase 7 closing check (Blocks 7.3 and 7.6): syslog over the network, VPC Flow Logs and
Windows event logs, then search.

Rules: roadmap.md, Phase 7 "done when"; build-plan.md, Block 7.3: syslog over UDP and TCP (RFC 3164
and RFC 5424) goes through the listener, the spool and one inbox pass, then search finds it;
every VPC Flow sample goes through the inbox, then example query 5 and a `BLOCK` hunt find what
they should. Block 7.6 (WINEVTLOG, Don 2026-12-12): every Windows sample goes through the inbox in
the same pass, then the three check queries from log-sources.md ("WINEVTLOG") find RDP logons,
the brute force (success last) and the encoded PowerShell. Block 7.9 (event XML, Don chose "Both"
2026-12-12): the Windows event XML samples go through the same folder in the same pass, and the
brute-force hunt finds the XML logons, whose `::ffff:` address is stored as plain IPv4.

The way Don will use it: `hunter-killer serve` (or `listen`) is running; his lab machines send
syslog to it with rsyslog; AWS flow log files are dropped into `inbox/AWS_VPC_FLOW/`; NXLog on the
Windows machines writes JSON lines (or `wevtutil` exports XML) that land in `inbox/WINEVTLOG/`;
the watcher's next pass stores
everything; he hunts on the search page or through the JSON API.

Here, with the real pieces:
1. The real listener is bound to free ports. The RFC 3164 sample lines go over UDP (one datagram per
   line) and the RFC 5424 sample lines over TCP (both RFC 6587 framings: octet counting and LF).
2. Stopping the listener renames the spool file into `inbox/NIX_SYSTEM/`.
3. Every VPC Flow sample is copied into `inbox/AWS_VPC_FLOW/`, Parquet and broken files included,
   and every Windows sample into `inbox/WINEVTLOG/`, the bad lines included.
4. ONE inbox pass (`ingest_once`, the function the watcher calls on every pass) reads it all. Its
   start time is fixed (10 Dec 2026, 04:00 UTC, the time the samples' hand-written files use), so a
   classic syslog line without a year gets the same year on any day the test runs.
5. The real app answers the hunts through `TestClient`.

The expected events and errors come from the hand-written `.udm.json` and `.errors.json` files, read
by plain Python here, never by the search code.
"""

import asyncio
import json
import os
import shutil
import socket
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest
from fastapi.testclient import TestClient

from hunter_killer.api.app import create_app
from hunter_killer.api.db import Database
from hunter_killer.config import Settings
from hunter_killer.ingest.listener import Counts, Listener
from hunter_killer.runner import InboxState, PassResult, bind_listener, ingest_once, run_listener
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import UdmEvent

SAMPLES = Path(__file__).parent / "samples"
RFC3164 = SAMPLES / "NIX_SYSTEM" / "wire_rfc3164.log"
RFC5424 = SAMPLES / "NIX_SYSTEM" / "wire_rfc5424.log"
VPC = SAMPLES / "AWS_VPC_FLOW"
VPC_FILES = sorted(p for p in VPC.iterdir() if not p.name.endswith(".json"))
WIN = SAMPLES / "WINEVTLOG"
WIN_FILES = sorted(p for p in WIN.iterdir() if not p.name.endswith(".json"))
STARTED = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
WIDE = {"start": "2000-01-01T00:00:00Z", "end": "2100-01-01T00:00:00Z"}


def _free_port() -> int:
    """A port number free for both TCP and UDP on 127.0.0.1."""
    for _ in range(50):
        with socket.socket() as tcp:
            tcp.bind(("127.0.0.1", 0))
            port = int(tcp.getsockname()[1])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                try:
                    udp.bind(("127.0.0.1", port))
                except OSError:
                    continue
            return port
    raise AssertionError("no free port")


def _lines(sample: Path) -> list[bytes]:
    """The sample's lines as a sender would send them: no line ends."""
    return sample.read_bytes().removesuffix(b"\n").split(b"\n")


def _json_beside(sample: Path, suffix: str) -> list[Any]:
    """The hand-written file beside `sample` (`flows.parquet` -> `flows.udm.json`)."""
    name = sample.name.split(".")[0] + suffix
    loaded: list[Any] = json.loads((sample.parent / name).read_text("utf-8"))
    return loaded


def _key(event: dict[str, Any]) -> str:
    """One text per event, to compare two lists of events in any order."""
    return json.dumps(event, sort_keys=True)


def _comparable(event: dict[str, Any]) -> dict[str, Any]:
    """An event from the API in the hand-written files' form: no id, no ingest time (only the run
    knows those), and no empty or default fields."""
    dumped = UdmEvent.model_validate(event).model_dump(
        mode="json", exclude_none=True, exclude_defaults=True
    )
    del dumped["metadata"]["id"]
    del dumped["metadata"]["ingested_timestamp"]
    return dumped


SYSLOG_EVENTS = _json_beside(RFC3164, ".udm.json") + _json_beside(RFC5424, ".udm.json")
VPC_EVENTS = [event for path in VPC_FILES for event in _json_beside(path, ".udm.json")]
WIN_EVENTS = [event for path in WIN_FILES for event in _json_beside(path, ".udm.json")]
ALL_EVENTS = SYSLOG_EVENTS + VPC_EVENTS + WIN_EVENTS


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",  # Phase 8: serve backs up daily
        inbox_settle_seconds=0,
        syslog_tz="UTC",
        syslog_port=_free_port(),
    )


async def _until_received(listener: Listener, count: int) -> None:
    for _ in range(500):
        if listener.counts.received >= count:
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"the listener got {listener.counts.received} of {count} messages")


def _send_syslog(settings: Settings) -> Counts:
    """Run the real listener; send RFC 3164 over UDP, then RFC 5424 over TCP; stop it.

    Returns the listener's counts just before it stopped (stopping reports them and starts over).
    """
    listener = bind_listener(settings)
    classic, modern = _lines(RFC3164), _lines(RFC5424)
    counts: list[Counts] = []

    async def scenario() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(run_listener(listener, stop))
        await asyncio.sleep(0.05)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            for line in classic:
                udp.sendto(line, ("127.0.0.1", settings.syslog_port))
        await _until_received(listener, len(classic))
        # TCP: the first half with octet counting ("<length> <message>"), the rest with a line end.
        half = len(modern) // 2
        framed = b"".join(b"%d " % len(line) + line for line in modern[:half])
        framed += b"".join(line + b"\n" for line in modern[half:])
        _, writer = await asyncio.open_connection("127.0.0.1", settings.syslog_port)
        writer.write(framed)
        await writer.drain()
        writer.close()
        await writer.wait_closed()
        await _until_received(listener, len(classic) + len(modern))
        counts.append(replace(listener.counts))  # a copy: close() resets the counts
        stop.set()
        await asyncio.wait_for(task, timeout=10)

    asyncio.run(scenario())
    return counts[0]


@pytest.fixture
def run(settings: Settings) -> Iterator[tuple[PassResult, Counts, duckdb.DuckDBPyConnection]]:
    counts = _send_syslog(settings)
    vpc_folder = settings.inbox_dir / "AWS_VPC_FLOW"
    vpc_folder.mkdir(parents=True)
    for path in VPC_FILES:
        shutil.copy(path, vpc_folder / path.name)
    win_folder = settings.inbox_dir / "WINEVTLOG"
    win_folder.mkdir(parents=True)
    for path in WIN_FILES:
        shutil.copy(path, win_folder / path.name)
    # Every file was last changed a minute before the pass starts: settled.
    before = (STARTED - timedelta(minutes=1)).timestamp()
    for folder in (settings.inbox_dir / "NIX_SYSTEM", vpc_folder, win_folder):
        for path in folder.iterdir():
            os.utime(path, (before, before))
    con = connect(settings.db_path)
    create_schema(con)
    result = ingest_once(settings, con, state=InboxState(), started_at=STARTED)
    yield result, counts, con
    con.close()


@pytest.fixture
def client(run: tuple[PassResult, Counts, duckdb.DuckDBPyConnection], settings: Settings) -> Any:
    _, _, con = run
    db = Database(con, timeout_seconds=30, memory_mb=256)
    return TestClient(create_app(db, settings), base_url="http://127.0.0.1:8000")


def _hunt(client: TestClient, query: str) -> list[dict[str, Any]]:
    reply = client.post("/api/search", json={"query": query, **WIDE})
    assert reply.status_code == 200, reply.text
    events: list[dict[str, Any]] = reply.json()["events"]
    return events


def test_the_listener_got_every_line_and_the_pass_read_every_file(
    run: tuple[PassResult, Counts, duckdb.DuckDBPyConnection],
) -> None:
    result, counts, _ = run
    sent = len(_lines(RFC3164)) + len(_lines(RFC5424))
    assert counts == Counts(received=sent)  # nothing cut, dropped, refused or failed
    by_name = {path.name: file for path, file in result.files}
    [spooled] = [name for name in by_name if name.startswith("listener-")]
    assert by_name[spooled].status == "ok"
    assert by_name[spooled].stored == len(SYSLOG_EVENTS)
    assert sorted(n for n in by_name if n != spooled) == sorted(
        p.name for p in VPC_FILES + WIN_FILES
    )
    assert sum(file.stored for file in by_name.values()) == len(ALL_EVENTS)


def test_syslog_over_udp_and_tcp_is_found_by_search(client: TestClient) -> None:
    found = _hunt(client, 'metadata.log_type = "NIX_SYSTEM"')
    # The same events, field for field, as the hand-written files for the two wire samples.
    assert sorted(_key(_comparable(e)) for e in found) == sorted(map(_key, SYSLOG_EVENTS))
    # RFC 3164 came over UDP and RFC 5424 over TCP: a hunt finds one from each.
    hunt = (
        'metadata.log_type = "NIX_SYSTEM" AND '
        '(principal.ip = "203.0.113.77" OR principal.ip = "203.0.113.88")'
    )
    ips = sorted(ip for e in _hunt(client, hunt) for ip in e["principal"]["ip"])
    assert set(ips) == {"203.0.113.77", "203.0.113.88"}
    assert ips == sorted(
        ip
        for e in SYSLOG_EVENTS
        for ip in e.get("principal", {}).get("ip", [])
        if ip in {"203.0.113.77", "203.0.113.88"}
    )


def test_syslog_lines_that_cannot_be_read_are_listed_with_their_reason(
    run: tuple[PassResult, Counts, duckdb.DuckDBPyConnection],
) -> None:
    _, _, con = run
    rows = con.execute(
        "SELECT record_index, reason FROM parse_errors WHERE log_type = 'NIX_SYSTEM' "
        "ORDER BY record_index"
    ).fetchall()
    # The spool file holds the UDP lines first, then the TCP lines: the 5424 numbers move down.
    offset = len(_lines(RFC3164))
    expected = [(index, reason) for index, reason in _json_beside(RFC3164, ".errors.json")]
    later = _json_beside(RFC5424, ".errors.json")
    expected += [(index + offset, reason) for index, reason in later]
    assert rows == expected


def test_every_vpc_flow_sample_is_stored_or_listed(
    client: TestClient, run: tuple[PassResult, Counts, duckdb.DuckDBPyConnection]
) -> None:
    found = _hunt(client, 'metadata.log_type = "AWS_VPC_FLOW"')
    assert sorted(_key(_comparable(e)) for e in found) == sorted(map(_key, VPC_EVENTS))
    _, _, con = run
    rows = con.execute(
        "SELECT source_file, record_index, reason FROM parse_errors "
        "WHERE log_type = 'AWS_VPC_FLOW' ORDER BY ALL"
    ).fetchall()
    expected = sorted(
        (path.name, index, reason)
        for path in VPC_FILES
        if (VPC / (path.name.split(".")[0] + ".errors.json")).exists()
        for index, reason in _json_beside(path, ".errors.json")
    )
    assert _as_written(rows) == [
        (name.removesuffix(".gz"), index, reason) for name, index, reason in expected
    ]


def _as_written(rows: list[tuple[str, int, str]]) -> list[tuple[str, int, str]]:
    """Error rows with the sample's own name. The errors name the archived copy:
    "<first 16 hex of its SHA-256>_<name>.gz"."""
    return sorted(
        (Path(source).name.split("_", 1)[1].removesuffix(".gz"), index, reason)
        for source, index, reason in rows
    )


def test_example_query_5_finds_the_ssh_flow(client: TestClient) -> None:
    found = _hunt(client, 'principal.ip = "10.0.1.15" AND target.port = 22')
    expected = [
        e
        for e in SYSLOG_EVENTS + VPC_EVENTS
        if "10.0.1.15" in e.get("principal", {}).get("ip", [])
        and e.get("target", {}).get("port") == 22  # noqa: PLR2004
    ]
    assert expected  # the hand-written files hold at least one
    assert sorted(_key(_comparable(e)) for e in found) == sorted(map(_key, expected))


def test_a_block_hunt_finds_every_rejected_flow(client: TestClient) -> None:
    found = _hunt(client, 'metadata.log_type = "AWS_VPC_FLOW" AND security_result.action = "BLOCK"')
    expected = [
        e
        for e in VPC_EVENTS
        if any("BLOCK" in r.get("action", []) for r in e.get("security_result", []))
    ]
    assert expected
    assert sorted(_key(_comparable(e)) for e in found) == sorted(map(_key, expected))


# --- Windows event logs (Block 7.6) ---------------------------------------------------------------


def test_every_windows_sample_is_stored_or_listed(
    client: TestClient, run: tuple[PassResult, Counts, duckdb.DuckDBPyConnection]
) -> None:
    found = _hunt(client, 'metadata.log_type = "WINEVTLOG"')
    assert sorted(_key(_comparable(e)) for e in found) == sorted(map(_key, WIN_EVENTS))
    _, _, con = run
    rows = con.execute(
        "SELECT source_file, record_index, reason FROM parse_errors WHERE log_type = 'WINEVTLOG'"
    ).fetchall()
    expected = sorted(
        (path.name, index, reason)
        for path in WIN_FILES
        if (WIN / f"{path.stem}.errors.json").exists()
        for index, reason in _json_beside(path, ".errors.json")
    )
    assert expected  # bad_lines.log has its errors written down
    assert _as_written(rows) == expected


def _expected(pick: Any) -> list[dict[str, Any]]:  # noqa: ANN401
    """The hand-written events `pick` says yes to, from every sample this pass read."""
    chosen = [e for e in ALL_EVENTS if pick(e)]
    assert chosen  # a hunt that should find nothing would prove little
    return chosen


def test_the_rdp_hunt_finds_remote_interactive_logons(client: TestClient) -> None:
    query = 'metadata.log_type = "WINEVTLOG" AND extensions.auth.mechanism = "REMOTE_INTERACTIVE"'
    expected = _expected(
        lambda e: (
            "REMOTE_INTERACTIVE" in e.get("extensions", {}).get("auth", {}).get("mechanism", [])
        )
    )
    found = _hunt(client, query)
    assert sorted(_key(_comparable(e)) for e in found) == sorted(map(_key, expected))


def test_the_brute_force_hunt_ends_with_the_success(client: TestClient) -> None:
    found = _hunt(client, 'principal.ip = "203.0.113.50" AND metadata.event_type = "USER_LOGIN"')
    expected = _expected(
        lambda e: (
            "203.0.113.50" in e.get("principal", {}).get("ip", [])
            and e["metadata"]["event_type"] == "USER_LOGIN"
        )
    )
    assert sorted(_key(_comparable(e)) for e in found) == sorted(map(_key, expected))
    # Newest first: the success, then the three failures before it.
    actions = [e["security_result"][0]["action"][0] for e in found]
    assert actions == ["ALLOW", "BLOCK", "BLOCK", "BLOCK"]


def test_both_windows_forms_were_read_in_the_one_pass(
    run: tuple[PassResult, Counts, duckdb.DuckDBPyConnection],
) -> None:
    result, _, _ = run
    stored = {path.name: file.stored for path, file in result.files}
    xml = [p.name for p in WIN_FILES if p.suffix == ".xml"]
    json_lines = [p.name for p in WIN_FILES if p.suffix == ".log"]
    # 10 XML files since Phase 10 added sysmon.xml, powershell.xml, security_more.xml,
    # tasks_services.xml, defender.xml and rdp_dns.xml; 11 since Block 12.1 added firewall.xml;
    # 12 since Block 12.5 added channels.xml; 13 since Block 13.11 added gpo_audit_real.xml;
    # 14 since Block 13.13 added mssql_real.xml; 15 since Block 13.15 added gpo_weakness_real.xml.
    assert len(xml) == 15 and len(json_lines) == 7  # noqa: PLR2004
    # Every file of either form gave at least one event (the broken XML keeps its first one).
    assert all(stored[name] > 0 for name in xml + json_lines)


def test_the_xml_brute_force_hunt_ends_with_the_success(client: TestClient) -> None:
    # wevtutil wrote IpAddress as ::ffff:198.51.100.44; the plain IPv4 hunt must find both logons.
    found = _hunt(client, 'principal.ip = "198.51.100.44" AND metadata.event_type = "USER_LOGIN"')
    expected = _expected(
        lambda e: (
            "198.51.100.44" in e.get("principal", {}).get("ip", [])
            and e["metadata"]["event_type"] == "USER_LOGIN"
        )
    )
    assert sorted(_key(_comparable(e)) for e in found) == sorted(map(_key, expected))
    # Newest first: the success, then the failure before it.
    assert [e["security_result"][0]["action"][0] for e in found] == ["ALLOW", "BLOCK"]
    assert all(e["metadata"]["product_event_type"] in {"4624", "4625"} for e in found)


def test_the_encoded_powershell_hunt(client: TestClient) -> None:
    found = _hunt(client, r"target.process.command_line = /\s-enc(odedcommand)?\s/ nocase")
    expected = _expected(
        lambda e: (
            " -encodedcommand "
            in e.get("target", {}).get("process", {}).get("command_line", "").lower()
        )
    )
    assert sorted(_key(_comparable(e)) for e in found) == sorted(map(_key, expected))
