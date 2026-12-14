"""Tests for the Phase 7 security fixes (Block P7-fix).

Rules: docs/build-plan.md, "Security fixes from the Phase 7 review"; report:
https://claude.ai/artifact/LPeTrMmBgcRRumxJB5VjMP.

- P7-1: a count search can't compare (over 2^63 - 1, DuckDB's BIGINT) is never stored. The UDM model
  refuses it, and the VPC parser names it, so the row is listed as a parse error, not hidden.
- P7-2: a syslog listener that fails while `serve` runs is reported at once, and `serve` stops
  cleanly with one line and exit 2, instead of looking healthy while every message is lost.
"""

import asyncio
import logging
import os
import signal
import socket
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import duckdb
import pytest
from pydantic import ValidationError

import hunter_killer.ingest.listener as listener_module
from hunter_killer import cli
from hunter_killer.api.serve import ServeError, serve
from hunter_killer.config import Settings
from hunter_killer.ingest import RawLog
from hunter_killer.parsers import ParseError
from hunter_killer.parsers.vpc_flow import parse_vpc_flow
from hunter_killer.runner import InboxState, bind_listener, ingest_once, run_listener
from hunter_killer.search import search
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import LogType, canonical_json
from hunter_killer.udm.models import Network

BIGINT_MAX = 2**63 - 1
T = datetime(2026, 12, 11, 9, 0, tzinfo=UTC)
ROW = {
    "version": "2",
    "srcaddr": "10.0.1.15",
    "dstaddr": "10.0.2.20",
    "srcport": "50000",
    "dstport": "22",
    "protocol": "6",
    "packets": "10",
    "bytes": "840",
    "start": "1796878800",
    "end": "1796878860",
    "action": "ACCEPT",
    "log-status": "OK",
}


def _raw(**changes: str) -> RawLog:
    return RawLog(
        text=canonical_json({**ROW, **changes}),
        log_type=LogType.AWS_VPC_FLOW,
        source_file="abc_flows.log",
        record_index=2,
        occurrence=1,
        received_at=T,
    )


# --- P7-1: the UDM model --------------------------------------------------------------------------


@pytest.mark.parametrize("field", ["sent_bytes", "received_bytes", "sent_packets"])
def test_the_model_takes_the_largest_count_search_can_compare(field: str) -> None:
    assert getattr(Network(**{field: BIGINT_MAX}), field) == BIGINT_MAX


@pytest.mark.parametrize("field", ["sent_bytes", "received_bytes", "sent_packets"])
@pytest.mark.parametrize("value", [BIGINT_MAX + 1, 10**19 - 1, 10**100])
def test_the_model_refuses_a_count_search_cannot_compare(field: str, value: int) -> None:
    with pytest.raises(ValidationError, match="less than or equal to 9223372036854775807"):
        Network(**{field: value})


# --- P7-1: the VPC parser -------------------------------------------------------------------------


@pytest.mark.parametrize("column", ["bytes", "packets"])
def test_the_parser_takes_the_largest_count(column: str) -> None:
    [event] = parse_vpc_flow(_raw(**{column: str(BIGINT_MAX)}))
    assert event.network is not None
    counts = {"bytes": event.network.sent_bytes, "packets": event.network.sent_packets}
    assert counts[column] == BIGINT_MAX


@pytest.mark.parametrize("column", ["bytes", "packets"])
@pytest.mark.parametrize("value", [str(BIGINT_MAX + 1), "9999999999999999999"])
def test_the_parser_names_a_count_too_big_to_search(column: str, value: str) -> None:
    with pytest.raises(ParseError) as caught:
        parse_vpc_flow(_raw(**{column: value}))
    assert str(caught.value) == f"{column} is larger than {BIGINT_MAX}"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",  # Phase 8: serve backs up daily
        inbox_settle_seconds=0,
        inbox_poll_seconds=1,
        api_port=_free_port(),
        syslog_port=_free_port(),
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path, backup_dir=settings.backup_dir)
    create_schema(c)
    yield c
    c.close()


def test_a_huge_count_is_listed_and_every_stored_flow_is_found_by_a_number_hunt(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    """The report's lab proof: the flow with the huge count was stored, but no hunt found it."""
    folder = settings.inbox_dir / "AWS_VPC_FLOW"
    folder.mkdir(parents=True)
    header = " ".join(ROW)
    rows = [
        " ".join({**ROW, "bytes": "9999999999999999999"}.values()),
        " ".join({**ROW, "srcaddr": "10.0.1.17", "bytes": "5000"}.values()),
    ]
    path = folder / "huge.log"
    path.write_text("\n".join([header, *rows]) + "\n", "utf-8")
    old = time.time() - 60
    os.utime(path, (old, old))
    [(_, result)] = ingest_once(settings, con, state=InboxState()).files
    assert (result.stored, result.failed) == (1, 1)
    row = con.execute("SELECT record_index, reason FROM parse_errors").fetchone()
    assert row == (2, f"bytes is larger than {BIGINT_MAX}")
    window = (datetime(2026, 12, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))
    every = search(con, 'metadata.log_type = "AWS_VPC_FLOW"', *window).events
    big = search(con, "network.sent_bytes > 1000", *window).events
    assert len(every) == len(big) == 1  # nothing stored is out of a number hunt's reach


# --- P7-2: a failed listener stops serve ----------------------------------------------------------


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


def _break_open(monkeypatch: pytest.MonkeyPatch) -> None:
    """The real `open` fails where the system would: taking over the UDP socket."""

    async def fails(*args: object, **kwargs: object) -> None:
        raise OSError(24, "Too many open files")

    monkeypatch.setattr(asyncio.base_events.BaseEventLoop, "create_datagram_endpoint", fails)


def _break_tick(monkeypatch: pytest.MonkeyPatch) -> None:
    def fails(self: listener_module.Listener) -> None:
        raise ValueError("a bug in the tick")

    monkeypatch.setattr(listener_module.Listener, "tick", fails)


@pytest.mark.parametrize(
    ("breaks", "cause"),
    [(_break_open, "Too many open files"), (_break_tick, "a bug in the tick")],
)
def test_a_failed_listener_stops_serve_at_once_with_one_clear_error(
    settings: Settings,
    con: duckdb.DuckDBPyConnection,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    breaks: object,
    cause: str,
) -> None:
    breaks(monkeypatch)  # type: ignore[operator]

    async def main() -> None:
        # Before the fix, serve ran on until stopped: here a stop after 8 seconds ends it, with
        # no error, and the test fails. After the fix, serve stops by itself long before.
        stop = asyncio.Event()
        asyncio.get_running_loop().call_later(8, stop.set)
        await serve(con, settings, stop=stop)

    began = time.monotonic()
    with caplog.at_level(logging.ERROR), pytest.raises(ServeError) as caught:
        asyncio.run(main())
    assert time.monotonic() - began < 5  # at once (a tick comes each second), not at the stop
    message = str(caught.value)
    assert message.startswith("the syslog listener stopped (")
    assert cause in message
    assert message.endswith("serve stopped too, so no message is lost without notice")
    assert any(
        r.levelno == logging.ERROR and "the syslog listener failed" in r.getMessage()
        for r in caplog.records
    )
    # serve closed the database and both ports on the way out.
    with pytest.raises(duckdb.ConnectionException):
        con.execute("SELECT 1")
    for port in (settings.api_port, settings.syslog_port):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))


def test_the_command_line_serve_exits_2_with_one_line(
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _break_open(monkeypatch)
    con = connect(settings.db_path, backup_dir=settings.backup_dir)
    create_schema(con)
    # Before the fix serve ran on: a Ctrl-C after 8 seconds ends it (exit 0), and the test fails.
    ctrl_c = threading.Timer(8, os.kill, (os.getpid(), signal.SIGINT))
    ctrl_c.start()
    began = time.monotonic()
    try:
        code = cli._serve(settings, con)
    finally:
        ctrl_c.cancel()
    assert code == 2
    assert time.monotonic() - began < 5
    err = capsys.readouterr().err.strip().splitlines()
    assert err[-1].startswith("hunter-killer: the syslog listener stopped (")


def test_a_failed_tick_ends_run_listener_at_once_and_releases_the_spool_file(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Before the fix, run_listener waited for stop with a dead ticker, and then skipped close()."""
    listener = bind_listener(settings)
    _break_tick(monkeypatch)
    line = b"<38>Dec 10 04:00:00 lab1 sshd[811]: Accepted password for alice from 203.0.113.9"

    async def scenario() -> None:
        stop = asyncio.Event()  # never set
        task = asyncio.create_task(run_listener(listener, stop))
        await asyncio.sleep(0.05)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto(line, ("127.0.0.1", settings.syslog_port))
        began = time.monotonic()
        with pytest.raises(ValueError, match="a bug in the tick"):
            await asyncio.wait_for(task, timeout=10)
        assert time.monotonic() - began < 5  # the first tick fails after 1 second

    asyncio.run(scenario())
    [released] = (settings.inbox_dir / "NIX_SYSTEM").glob("listener-*.log")
    assert released.read_bytes() == line + b"\n"
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET, kind) as probe:
            probe.bind(("127.0.0.1", settings.syslog_port))  # let go


def test_a_failed_open_lets_both_ports_go(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    listener = bind_listener(settings)
    _break_open(monkeypatch)

    async def scenario() -> None:
        with pytest.raises(OSError, match="Too many open files"):
            await run_listener(listener, asyncio.Event())

    asyncio.run(scenario())
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET, kind) as probe:
            probe.bind(("127.0.0.1", settings.syslog_port))


def test_the_command_line_listen_exits_2_with_one_line(
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _break_tick(monkeypatch)
    ctrl_c = threading.Timer(8, os.kill, (os.getpid(), signal.SIGINT))  # before the fix: ran on
    ctrl_c.start()
    began = time.monotonic()
    try:
        code = cli._listen(settings)
    finally:
        ctrl_c.cancel()
    assert code == 2
    assert time.monotonic() - began < 5
    err = capsys.readouterr().err.strip().splitlines()
    assert err[-1] == (
        "hunter-killer: the syslog listener stopped (a bug in the tick); listen stopped too"
    )
