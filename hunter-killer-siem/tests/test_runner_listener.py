"""Tests for the listener wiring: Phase 7, Block 7.1e.

Rules: docs/architecture.md, "The syslog listener" (where it runs, wiring); docs/build-plan.md,
Phase 7, Block 7.1e:

- `runner.bind_listener` binds the UDP and TCP sockets first (a port in use is one plain
  `ListenError`), and only then releases hidden spool files left by a crash.
- `runner.run_listener` serves until `stop` is set, then closes the sockets and renames the
  spool file into the inbox.
- `serve` runs the listener as a third task; its ports are bound before anything starts.
- `hunter-killer listen` runs the listener alone, never opens the database, and stops on Ctrl-C.
"""

import asyncio
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import duckdb
import pytest

import hunter_killer.api.serve as serve_module
from hunter_killer import cli
from hunter_killer.api.serve import ServeError, serve
from hunter_killer.config import Settings
from hunter_killer.ingest.listener import Listener
from hunter_killer.runner import (
    InboxState,
    ListenError,
    bind_listener,
    ingest_once,
    run_listener,
)
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema

LINE = (
    b"<38>Dec 10 04:00:00 lab1 sshd[811]: Accepted password for alice from 203.0.113.9 port 22 ssh2"
)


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


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    api = _free_port()
    syslog = _free_port()
    while syslog == api:
        syslog = _free_port()
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",  # Phase 8: serve backs up daily
        inbox_settle_seconds=0,
        inbox_poll_seconds=1,
        api_port=api,
        syslog_port=syslog,
    )


def _folder(settings: Settings) -> Path:
    return settings.inbox_dir / "NIX_SYSTEM"


def _leftover(settings: Settings) -> Path:
    """A hidden spool file as a crashed listener would leave it."""
    folder = _folder(settings)
    folder.mkdir(parents=True, exist_ok=True)
    ended = subprocess.Popen([sys.executable, "-c", "pass"])
    ended.wait()  # its process id now belongs to no running program
    path = folder / f".spool-20261210T0400Z-{ended.pid}-1.log"
    path.write_bytes(LINE + b"\n")
    old = time.time() - 3600
    os.utime(path, (old, old))
    return path


def _send_udp(port: int, data: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(data, ("127.0.0.1", port))


async def _until_received(listener: Listener, count: int) -> None:
    for _ in range(500):
        if listener.counts.received >= count:
            return
        await asyncio.sleep(0.01)
    raise AssertionError("the listener got nothing")


def _visible(settings: Settings) -> list[Path]:
    return sorted(p for p in _folder(settings).iterdir() if not p.name.startswith("."))


# --- bind_listener --------------------------------------------------------------------------------


def test_bind_listener_binds_the_configured_ports(settings: Settings) -> None:
    listener = bind_listener(settings)
    try:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(socket.AF_INET, kind) as probe, pytest.raises(OSError):
                probe.bind(("127.0.0.1", settings.syslog_port))  # taken: by the listener
    finally:
        asyncio.run(listener.close())


def test_bind_listener_releases_leftovers_after_binding(settings: Settings) -> None:
    hidden = _leftover(settings)
    listener = bind_listener(settings)
    asyncio.run(listener.close())
    assert not hidden.exists()
    [visible] = _visible(settings)
    assert visible.name.startswith("listener-") and visible.read_bytes() == LINE + b"\n"


def test_a_port_in_use_is_one_clear_error_and_leaves_leftovers_alone(settings: Settings) -> None:
    """Another listener may hold the port and still be writing that hidden file."""
    hidden = _leftover(settings)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as taken:
        taken.bind(("127.0.0.1", settings.syslog_port))
        with pytest.raises(ListenError) as caught:
            bind_listener(settings)
    message = str(caught.value)
    assert message.startswith(f"can't listen for syslog on 127.0.0.1:{settings.syslog_port} (")
    assert "HK_SYSLOG_PORT" in message
    assert "\n" not in message
    assert hidden.exists()
    # Neither socket was left open: both kinds bind again.
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET, kind) as probe:
            probe.bind(("127.0.0.1", settings.syslog_port))


def test_the_spool_uses_the_inbox_and_the_size_caps(settings: Settings) -> None:
    small = settings.model_copy(update={"max_record_bytes": 20})
    listener = bind_listener(small)

    async def scenario() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(run_listener(listener, stop))
        await asyncio.sleep(0.05)
        _send_udp(small.syslog_port, b"<13>" + b"x" * 50)
        await _until_received(listener, 1)
        stop.set()
        await asyncio.wait_for(task, timeout=10)

    asyncio.run(scenario())
    [visible] = _visible(small)
    assert visible.read_bytes() == (b"<13>" + b"x" * 50)[:20] + b"\n"


# --- run_listener ---------------------------------------------------------------------------------


def test_run_listener_serves_until_stop_then_releases_the_file(settings: Settings) -> None:
    listener = bind_listener(settings)

    async def scenario() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(run_listener(listener, stop))
        await asyncio.sleep(0.05)
        _send_udp(settings.syslog_port, LINE)
        _, writer = await asyncio.open_connection("127.0.0.1", settings.syslog_port)
        writer.write(LINE.replace(b"alice", b"bob") + b"\n")
        await writer.drain()
        await _until_received(listener, 2)
        assert _visible(settings) == []  # still hidden while the minute lasts
        stop.set()
        await asyncio.wait_for(task, timeout=10)
        writer.close()

    asyncio.run(scenario())
    [visible] = _visible(settings)
    assert sorted(visible.read_bytes().splitlines()) == sorted(
        [LINE, LINE.replace(b"alice", b"bob")]
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", settings.syslog_port))  # the port is free again


def test_the_released_file_is_ingested_like_any_other(settings: Settings) -> None:
    listener = bind_listener(settings)

    async def scenario() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(run_listener(listener, stop))
        await asyncio.sleep(0.05)
        _send_udp(settings.syslog_port, LINE)
        await _until_received(listener, 1)
        stop.set()
        await asyncio.wait_for(task, timeout=10)

    asyncio.run(scenario())
    con = connect(settings.db_path, backup_dir=settings.backup_dir)
    try:
        create_schema(con)
        result = ingest_once(settings, con, state=InboxState())
        [(_, file)] = result.files
        assert (file.status, file.stored) == ("ok", 1)
        row = con.execute("SELECT event_type FROM events WHERE target_userid = 'alice'").fetchone()
    finally:
        con.close()
    assert row is not None and row[0] == "USER_LOGIN"


# --- serve runs the listener as a third task ------------------------------------------------------


def _con(settings: Settings) -> duckdb.DuckDBPyConnection:
    con = connect(settings.db_path, backup_dir=settings.backup_dir)
    create_schema(con)
    return con


def test_serve_receives_syslog_and_releases_the_file_when_it_stops(settings: Settings) -> None:
    con = _con(settings)

    async def main() -> None:
        stop = asyncio.Event()
        ready = asyncio.Event()
        task = asyncio.create_task(serve(con, settings, stop=stop, started=ready.set))
        await asyncio.wait_for(ready.wait(), timeout=10)
        _, writer = await asyncio.open_connection("127.0.0.1", settings.syslog_port)
        writer.write(b"%d " % len(LINE) + LINE)
        await writer.drain()
        writer.close()
        for _ in range(200):
            if any(_folder(settings).glob(".spool-*")):
                break
            await asyncio.sleep(0.02)
        stop.set()
        await asyncio.wait_for(task, timeout=20)

    asyncio.run(main())
    [visible] = _visible(settings)
    assert visible.read_bytes() == LINE + b"\n"


def test_serve_with_the_syslog_port_in_use_is_one_clear_error(settings: Settings) -> None:
    con = _con(settings)
    try:
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", settings.syslog_port))
            taken.listen()
            with pytest.raises(ServeError, match="can't listen for syslog on 127.0.0.1:"):
                asyncio.run(serve(con, settings))
        assert con.execute("SELECT 1").fetchone() == (1,)  # nothing started, nothing closed
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", settings.api_port))  # the web port was let go again
    finally:
        con.close()


def test_the_command_line_serve_names_the_syslog_address(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    real_serve = serve_module.serve

    async def serve_then_ctrl_c(*args: Any, **kwargs: Any) -> None:
        given = kwargs["started"]

        def started() -> None:
            given()
            os.kill(os.getpid(), signal.SIGINT)

        kwargs["started"] = started
        await real_serve(*args, **kwargs)

    monkeypatch.setattr(serve_module, "serve", serve_then_ctrl_c)
    assert cli.main(["serve"]) == 0
    first = capsys.readouterr().out.splitlines()[0]
    assert f"syslog on 127.0.0.1:{settings.syslog_port}" in first


# --- hunter-killer listen -------------------------------------------------------------------------


def test_listen_runs_until_ctrl_c_and_never_opens_the_database(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    real_run = cli.run_listener

    async def run_then_ctrl_c(listener: Listener, stop: asyncio.Event) -> None:
        async def poke() -> None:
            await asyncio.sleep(0.05)
            _send_udp(settings.syslog_port, LINE)
            await _until_received(listener, 1)
            os.kill(os.getpid(), signal.SIGINT)  # what Ctrl-C does

        poking = asyncio.create_task(poke())
        await real_run(listener, stop)
        await poking

    monkeypatch.setattr(cli, "run_listener", run_then_ctrl_c)
    before = signal.getsignal(signal.SIGINT)
    assert cli.main(["listen"]) == 0
    assert signal.getsignal(signal.SIGINT) is before
    out = capsys.readouterr().out
    assert out.startswith(f"listening for syslog on 127.0.0.1:{settings.syslog_port} (UDP and TCP)")
    assert out.rstrip().endswith("stopped")
    assert not settings.db_path.exists()  # listen runs beside watch, which holds the database
    [visible] = _visible(settings)
    assert visible.read_bytes() == LINE + b"\n"


def test_listen_stops_on_sigterm_too(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    real_run = cli.run_listener

    async def run_then_term(listener: Listener, stop: asyncio.Event) -> None:
        asyncio.get_running_loop().call_later(0.1, os.kill, os.getpid(), signal.SIGTERM)
        await real_run(listener, stop)

    monkeypatch.setattr(cli, "run_listener", run_then_term)
    assert cli.main(["listen"]) == 0
    assert capsys.readouterr().out.rstrip().endswith("stopped")


def test_listen_with_the_port_in_use_exits_2_with_one_line(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", settings.syslog_port))
        taken.listen()
        assert cli.main(["listen"]) == 2
    err = capsys.readouterr().err
    assert err.startswith(
        f"hunter-killer: can't listen for syslog on 127.0.0.1:{settings.syslog_port}"
    )
    assert err.count("\n") == 1
    assert not settings.db_path.exists()


def test_listen_with_a_bad_setting_exits_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("HK_SYSLOG_HOST", "0.0.0.0")  # noqa: S104 - refused, the point
    assert cli.main(["listen"]) == 2
    assert "HK_SYSLOG_HOST" in capsys.readouterr().err


def test_a_failed_release_of_leftovers_is_one_clear_error_with_the_ports_let_go(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(_: Path) -> list[Path]:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("hunter_killer.runner.recover_spools", refuse)
    with pytest.raises(
        ListenError, match="can't release the spool files left in .*Permission denied"
    ):
        bind_listener(settings)
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET, kind) as probe:
            probe.bind(("127.0.0.1", settings.syslog_port))


def test_a_spool_file_is_released_before_it_passes_the_file_cap(settings: Settings) -> None:
    """HK_MAX_FILE_MB is the spool's file cap too: four 300,000-byte messages need two files."""
    big = settings.model_copy(update={"max_file_mb": 1, "max_record_bytes": 300_000})
    listener = bind_listener(big)
    body = b"<13>" + b"m" * (300_000 - 4)

    async def scenario() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(run_listener(listener, stop))
        await asyncio.sleep(0.05)
        _, writer = await asyncio.open_connection("127.0.0.1", big.syslog_port)
        for _ in range(4):
            writer.write(b"%d " % len(body) + body)
        await writer.drain()
        await _until_received(listener, 4)
        stop.set()
        await asyncio.wait_for(task, timeout=10)
        writer.close()

    asyncio.run(scenario())
    files = _visible(big)
    assert len(files) == 2
    assert all(f.stat().st_size <= 1024 * 1024 for f in files)
