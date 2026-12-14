"""Tests for `serve`: Phase 6, Block 6.5 (`api/serve.py`, `hunter-killer serve`).

Rules: docs/build-plan.md, Phase 6, Block 6.5; docs/architecture.md, "API (Phase 6)":

- One program: the watcher (an inbox pass every HK_INBOX_POLL_SECONDS through Database.write)
  and uvicorn on HK_API_HOST:HK_API_PORT, sharing one connection.
- Stopping (Ctrl-C, SIGTERM or `stop`): the server stops, the watcher finishes the pass it is in
  (never cut short), then the database closes.
- A failed pass is logged and the watcher keeps going.
- A port in use is one clear error before anything starts (exit 2 from the command line).
- uvicorn: limit_concurrency, short keep-alive, no Server header, no proxy headers, no WebSockets.

These tests open a real port on 127.0.0.1 (a free one picked at random) and talk to it with
httpx, as a browser would.
"""

import asyncio
import os
import shutil
import signal
import socket
import threading
import time
from collections.abc import Iterator
from datetime import UTC
from pathlib import Path
from typing import Any

import duckdb
import httpx
import pytest

import hunter_killer.api.serve as serve_module
from hunter_killer import cli
from hunter_killer.api.db import Database
from hunter_killer.api.serve import (
    KEEP_ALIVE_SECONDS,
    MAX_CONNECTIONS,
    ServeError,
    build_server,
    maintain,
    open_socket,
    serve,
    watch_inbox,
)
from hunter_killer.config import Settings
from hunter_killer.runner import InboxState, PassResult, ingest_once
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema

SAMPLE = Path(__file__).parent / "samples" / "NIX_SYSTEM" / "brute_force_then_success.log"
QUERY = {
    "query": 'principal.ip = "203.0.113.50"',
    "start": "2026-01-01T00:00:00Z",
    "end": "2028-01-01T00:00:00Z",
}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))  # port 0: the system picks a free one
        return int(s.getsockname()[1])


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    api_port = _free_port()
    syslog_port = _free_port()
    while syslog_port == api_port:  # the two must differ (a setting check)
        syslog_port = _free_port()
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        backup_dir=tmp_path / "backups",  # Phase 8: serve backs up daily
        inbox_settle_seconds=0,
        inbox_poll_seconds=1,
        api_port=api_port,
        syslog_port=syslog_port,  # Phase 7: serve binds the syslog ports too
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path, backup_dir=settings.backup_dir)
    create_schema(c)
    yield c
    c.close()


def _drop_sample(settings: Settings) -> None:
    folder = settings.inbox_dir / "NIX_SYSTEM"
    folder.mkdir(parents=True, exist_ok=True)
    shutil.copy(SAMPLE, folder / "auth.log")
    old = time.time() - 60  # well settled
    os.utime(folder / "auth.log", (old, old))


async def _run_until(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    body: Any,
    **kwargs: Any,
) -> list[PassResult]:
    """Run serve(); once it listens, run `body(client)`, then stop it. Returns the passes seen."""
    passes: list[PassResult] = []
    stop = asyncio.Event()
    ready = asyncio.Event()
    task = asyncio.create_task(
        serve(con, settings, report=passes.append, stop=stop, started=ready.set, **kwargs)
    )
    await asyncio.wait_for(ready.wait(), timeout=10)
    try:
        base = f"http://127.0.0.1:{settings.api_port}"
        async with httpx.AsyncClient(base_url=base) as client:
            await body(client, passes)
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=20)
    return passes


async def _until(check: Any, seconds: float = 10) -> None:
    deadline = time.monotonic() + seconds
    while not await check():
        assert time.monotonic() < deadline, "timed out"
        await asyncio.sleep(0.05)


# --- the watcher and the server together -------------------------------------------------------


def test_a_dropped_file_is_found_through_the_running_server(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    _drop_sample(settings)

    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        async def found() -> bool:
            reply = await client.post("/api/search", json=QUERY)
            return reply.status_code == 200 and len(reply.json()["events"]) == 7

        await _until(found)
        health = (await client.get("/api/health")).json()
        row = next(r for r in health["log_types"] if r["log_type"] == "NIX_SYSTEM")
        assert row["status"] == "receiving"
        page = await client.get("/")
        assert page.status_code == 200 and "UDM Search" in page.text
        assert "server" not in page.headers  # no Server header

    passes = asyncio.run(_run_until(con, settings, body))
    assert any(result.files for result in passes)
    assert (settings.archive_dir).exists()


def test_serve_shows_the_credit_of_the_database_its_watcher_opened(
    con: duckdb.DuckDBPyConnection, settings: Settings, tmp_path: Path
) -> None:
    # Phase 8, Block 8.1c: the watcher opens HK_GEOIP_DB; the pages show its licence's credit.
    from geoip_test_db import write_city

    with_geo = settings.model_copy(update={"geoip_db": write_city(tmp_path / "city.mmdb")})

    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        await _until(lambda: _true_when(len(passes) >= 1))
        page = await client.get("/")
        link = '<a href="https://db-ip.com" rel="noreferrer">IP Geolocation by DB-IP</a>'
        assert link in page.text

    asyncio.run(_run_until(con, with_geo, body))


def test_the_watcher_keeps_polling(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        await _until(lambda: _true_when(len(passes) >= 2), seconds=10)

    passes = asyncio.run(_run_until(con, settings, body))
    assert len(passes) >= 2


async def _true_when(value: bool) -> bool:
    return value


def test_a_failed_pass_is_logged_and_the_watcher_goes_on(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    real = serve_module.ingest_once
    calls: list[int] = []

    def flaky(*args: Any, **kwargs: Any) -> PassResult:
        calls.append(1)
        if len(calls) == 1:
            raise OSError("disk went away")
        return real(*args, **kwargs)

    monkeypatch.setattr(serve_module, "ingest_once", flaky)

    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        await _until(lambda: _true_when(len(passes) >= 1), seconds=10)

    passes = asyncio.run(_run_until(con, settings, body))
    assert len(calls) >= 2 and len(passes) >= 1
    assert "an inbox pass failed; trying again in 1 seconds" in caplog.text
    assert "disk went away" in caplog.text


def test_stopping_lets_the_current_pass_finish_before_the_database_closes(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = serve_module.ingest_once
    events: list[str] = []
    in_pass = threading.Event()

    def slow(*args: Any, **kwargs: Any) -> PassResult:
        events.append("pass started")
        in_pass.set()
        time.sleep(1.0)  # stop arrives while this pass runs
        result = real(*args, **kwargs)
        events.append("pass finished")
        return result

    monkeypatch.setattr(serve_module, "ingest_once", slow)
    _drop_sample(settings)

    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        await _until(lambda: _true_when(in_pass.is_set()), seconds=10)

    passes = asyncio.run(_run_until(con, settings, body))
    assert events[-1] == "pass finished"
    assert passes[-1].files  # the last pass was waited for and reported, not dropped
    # The pass stored the sample, and the connection is closed now.
    with pytest.raises(duckdb.ConnectionException):
        con.execute("SELECT 1")
    check = connect(settings.db_path)
    try:
        assert check.execute("SELECT count(*) FROM events").fetchone() == (7,)
    finally:
        check.close()


def test_ctrl_c_stops_serve_cleanly(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    before = signal.getsignal(signal.SIGINT)

    async def main() -> None:
        ready = asyncio.Event()
        task = asyncio.create_task(serve(con, settings, started=ready.set))
        await asyncio.wait_for(ready.wait(), timeout=10)
        os.kill(os.getpid(), signal.SIGINT)  # what Ctrl-C does
        await asyncio.wait_for(task, timeout=20)  # returns normally: no KeyboardInterrupt

    asyncio.run(main())
    assert signal.getsignal(signal.SIGINT) is before  # our handler is gone again


def test_sigterm_stops_serve_cleanly(con: duckdb.DuckDBPyConnection, settings: Settings) -> None:
    async def main() -> None:
        ready = asyncio.Event()
        task = asyncio.create_task(serve(con, settings, started=ready.set))
        await asyncio.wait_for(ready.wait(), timeout=10)
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.wait_for(task, timeout=20)

    asyncio.run(main())


# --- start-up ----------------------------------------------------------------------------------


def test_a_port_in_use_is_one_clear_error(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", settings.api_port))
        taken.listen()
        with pytest.raises(ServeError, match=f"can't listen on 127.0.0.1:{settings.api_port}"):
            asyncio.run(serve(con, settings))
    assert con.execute("SELECT 1").fetchone() == (1,)  # nothing started, nothing closed


def test_the_command_line_serve_exits_2_on_a_port_in_use(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", settings.api_port))
        taken.listen()
        assert cli.main(["serve"]) == 2
    err = capsys.readouterr().err
    assert err.startswith(f"hunter-killer: can't listen on 127.0.0.1:{settings.api_port}")
    assert err.count("\n") == 1


def test_the_command_line_serve_runs_until_ctrl_c(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    real_started: list[bool] = []
    real_serve = serve_module.serve

    async def serve_then_ctrl_c(*args: Any, **kwargs: Any) -> None:
        given = kwargs["started"]

        def started() -> None:
            given()
            real_started.append(True)
            os.kill(os.getpid(), signal.SIGINT)

        kwargs["started"] = started
        await real_serve(*args, **kwargs)

    monkeypatch.setattr(serve_module, "serve", serve_then_ctrl_c)
    assert cli.main(["serve"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"serving http://127.0.0.1:{settings.api_port}/, syslog on ")
    assert out.rstrip().endswith("stopped")
    assert real_started == [True]


def test_open_socket_binds_the_configured_address(settings: Settings) -> None:
    sock = open_socket(settings)
    try:
        assert sock.getsockname() == ("127.0.0.1", settings.api_port)
    finally:
        sock.close()


# --- uvicorn settings --------------------------------------------------------------------------


def test_the_server_settings(settings: Settings) -> None:
    config = build_server(object(), settings).config
    assert (config.host, config.port) == ("127.0.0.1", settings.api_port)
    assert config.limit_concurrency == MAX_CONNECTIONS == 32
    assert config.timeout_keep_alive == KEEP_ALIVE_SECONDS == 5
    assert config.server_header is False
    assert config.proxy_headers is False
    assert config.ws == "none"
    assert config.lifespan == "off"


def test_uvicorn_does_not_take_over_ctrl_c(settings: Settings) -> None:
    server = build_server(object(), settings)
    before = signal.getsignal(signal.SIGINT)
    with server.capture_signals():
        assert signal.getsignal(signal.SIGINT) is before


def test_the_watcher_ends_when_the_database_is_closed(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    db = Database(con, timeout_seconds=5, memory_mb=256)
    db.close()

    async def main() -> None:
        # Not stopped, but nothing can be written any more: it ends instead of retrying forever.
        await asyncio.wait_for(watch_inbox(db, settings, asyncio.Event()), timeout=5)

    asyncio.run(main())


# --- Phase 8, Block 8.3: daily maintenance (retention) -----------------------------------------


def test_serve_runs_retention_at_start(
    con: duckdb.DuckDBPyConnection, settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    _drop_sample(settings)
    ingest_once(settings, con, state=InboxState())
    con.execute("UPDATE events SET ingested_timestamp = ingested_timestamp - INTERVAL 40 DAY")

    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        async def gone() -> bool:
            reply = await client.post("/api/search", json=QUERY)
            return reply.status_code == 200 and reply.json()["events"] == []

        await _until(gone)

    with caplog.at_level("INFO"):
        asyncio.run(_run_until(con, settings, body))
    assert "retention: deleted 7 events and 0 parse errors" in caplog.text


def test_maintenance_repeats(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []
    real = serve_module.retention.prune

    def counted(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(serve_module.retention, "prune", counted)
    monkeypatch.setattr(serve_module, "MAINTENANCE_SECONDS", 0.05)
    db = Database(con, timeout_seconds=5, memory_mb=256)

    async def main() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(maintain(db, settings, stop))
        await _until(lambda: _true_when(len(calls) >= 3), seconds=10)
        stop.set()
        await asyncio.wait_for(task, timeout=5)

    asyncio.run(main())
    assert len(calls) >= 3


def test_maintenance_waits_a_day_between_runs() -> None:
    assert serve_module.MAINTENANCE_SECONDS == 24 * 60 * 60


def test_a_failed_maintenance_is_logged_and_tried_again(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[int] = []
    real = serve_module.retention.prune

    def flaky(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        if len(calls) == 1:
            raise OSError("disk went away")
        return real(*args, **kwargs)

    monkeypatch.setattr(serve_module.retention, "prune", flaky)
    monkeypatch.setattr(serve_module, "MAINTENANCE_SECONDS", 0.05)
    db = Database(con, timeout_seconds=5, memory_mb=256)

    async def main() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(maintain(db, settings, stop))
        await _until(lambda: _true_when(len(calls) >= 2), seconds=10)
        stop.set()
        await asyncio.wait_for(task, timeout=5)

    with caplog.at_level("INFO"):
        asyncio.run(main())
    assert "retention failed; trying again in 0.05 seconds" in caplog.text
    assert "disk went away" in caplog.text
    assert "retention: deleted" in caplog.text  # the second run worked


def test_maintenance_ends_when_the_database_is_closed(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    db = Database(con, timeout_seconds=5, memory_mb=256)
    db.close()

    async def main() -> None:
        await asyncio.wait_for(maintain(db, settings, asyncio.Event()), timeout=5)

    asyncio.run(main())


def test_maintenance_uses_a_utc_clock(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[Any] = []

    def spy(cursor: Any, s: Settings, *, now: Any) -> Any:
        seen.append(now)
        stop.set()
        return serve_module.retention.PruneResult(0, 0, 0, 0, 0, now, now)

    monkeypatch.setattr(serve_module.retention, "prune", spy)
    db = Database(con, timeout_seconds=5, memory_mb=256)
    stop = asyncio.Event()

    async def main() -> None:
        await asyncio.wait_for(maintain(db, settings, stop), timeout=5)

    asyncio.run(main())
    assert seen[0].tzinfo is UTC


def test_stopping_lets_maintenance_finish_before_the_database_closes(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    real = serve_module.retention.prune
    events: list[str] = []
    running = threading.Event()

    def slow(*args: Any, **kwargs: Any) -> Any:
        events.append("prune started")
        running.set()
        time.sleep(1.0)  # stop arrives while it runs
        result = real(*args, **kwargs)
        events.append("prune finished")
        return result

    monkeypatch.setattr(serve_module.retention, "prune", slow)

    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        await _until(lambda: _true_when(running.is_set()), seconds=10)

    with caplog.at_level("INFO"):
        asyncio.run(_run_until(con, settings, body))
    assert events == ["prune started", "prune finished"]
    assert "retention: deleted" in caplog.text  # waited for and reported, not dropped
    with pytest.raises(duckdb.ConnectionException):
        con.execute("SELECT 1")  # closed only after prune finished


def test_serve_writes_a_backup_after_retention_at_start(
    con: duckdb.DuckDBPyConnection, settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    # Block 8.4: a backup follows each retention pass.
    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        await _until(lambda: _true_when(settings.backup_dir.exists() and _backups(settings)))

    with caplog.at_level("INFO"):
        asyncio.run(_run_until(con, settings, body))
    assert len(_backups(settings)) == 1
    retention_at = caplog.text.index("retention: deleted")
    assert caplog.text.index("backup: wrote ") > retention_at  # retention first


def _backups(settings: Settings) -> list[Path]:
    return [p for p in settings.backup_dir.iterdir() if p.name.startswith("hk-")]


def test_a_failed_retention_still_backs_up(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken(*args: Any, **kwargs: Any) -> Any:
        raise OSError("disk went away")

    monkeypatch.setattr(serve_module.retention, "prune", broken)
    db = Database(con, timeout_seconds=5, memory_mb=256)
    stop = asyncio.Event()

    async def main() -> None:
        task = asyncio.create_task(maintain(db, settings, stop))
        await _until(lambda: _true_when(settings.backup_dir.exists() and bool(_backups(settings))))
        stop.set()
        await asyncio.wait_for(task, timeout=5)

    with caplog.at_level("INFO"):
        asyncio.run(main())
    assert "retention failed; trying again in 86400 seconds" in caplog.text
    assert "backup: wrote " in caplog.text


def test_a_failed_backup_is_logged_and_tried_again(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[int] = []
    real = serve_module.backups.backup

    def flaky(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        if len(calls) == 1:
            raise serve_module.backups.BackupError("backup to x failed: No space left on device")
        return real(*args, **kwargs)

    monkeypatch.setattr(serve_module.backups, "backup", flaky)
    monkeypatch.setattr(serve_module, "MAINTENANCE_SECONDS", 0.05)
    db = Database(con, timeout_seconds=5, memory_mb=256)

    async def main() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(maintain(db, settings, stop))
        await _until(lambda: _true_when(len(calls) >= 2), seconds=10)
        stop.set()
        await asyncio.wait_for(task, timeout=5)

    with caplog.at_level("INFO"):
        asyncio.run(main())
    assert "backup failed; trying again in 0.05 seconds" in caplog.text
    assert "No space left on device" in caplog.text
    assert "backup: wrote " in caplog.text


# --- Block 6.5 review: connections that never send a whole request -----------------------------


def _closed_within(port: int, seconds: float, *, dribble: bool, first: bool = False) -> bool:
    """Open a connection that never completes a request; True if the server closes it in time.

    first=True sends one whole request first and reads its answer, so the dribble is the
    connection's second request (kept alive).
    """
    with socket.create_connection(("127.0.0.1", port)) as sock:
        if first:
            sock.sendall(f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
            sock.settimeout(5)
            answer = b""
            while b"}" not in answer:  # the JSON body ends with }
                answer += sock.recv(65536)
            assert answer.startswith(b"HTTP/1.1 200")
        sock.settimeout(0.1)
        deadline = time.monotonic() + seconds
        if dribble:
            sock.sendall(b"GET /api/health HTTP/1.1\r\n")
        while time.monotonic() < deadline:
            try:
                if sock.recv(100) == b"":
                    return True  # the server closed it
            except TimeoutError:
                pass
            if dribble:
                try:
                    sock.sendall(b"X")  # one more byte of a header that never ends
                except OSError:
                    return True
    return False


@pytest.mark.parametrize(("dribble", "first"), [(False, False), (True, False), (True, True)])
def test_a_connection_that_sends_no_whole_request_is_closed(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    dribble: bool,
    first: bool,
) -> None:
    assert serve_module.HEADER_SECONDS == 10
    monkeypatch.setattr(serve_module, "HEADER_SECONDS", 0.5)

    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        closed = await asyncio.to_thread(
            _closed_within, settings.api_port, 5, dribble=dribble, first=first
        )
        assert closed

    asyncio.run(_run_until(con, settings, body))


def test_idle_connections_can_t_lock_out_the_pages(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(serve_module, "HEADER_SECONDS", 0.5)

    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        idle = [
            await asyncio.to_thread(socket.create_connection, ("127.0.0.1", settings.api_port))
            for _ in range(MAX_CONNECTIONS + 10)
        ]
        try:
            await asyncio.sleep(1.5)  # past the header deadline: the idle ones are gone
            assert (await client.get("/api/health")).status_code == 200
        finally:
            for sock in idle:
                sock.close()

    asyncio.run(_run_until(con, settings, body))


def test_a_slow_answer_is_not_cut_by_the_header_deadline(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hunter_killer.api.app as app_module

    monkeypatch.setattr(serve_module, "HEADER_SECONDS", 0.3)
    real = app_module.ingestion_health

    def slow(*args: Any, **kwargs: Any) -> Any:
        time.sleep(1.0)  # longer than the header deadline
        return real(*args, **kwargs)

    monkeypatch.setattr(app_module, "ingestion_health", slow)

    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        assert (await client.get("/api/health")).status_code == 200
        await asyncio.sleep(0.1)
        # The same kept-alive connection serves a second request after the first.
        assert (await client.get("/api/health")).status_code == 200

    asyncio.run(_run_until(con, settings, body))


def test_a_slow_pipelined_request_is_not_cut(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Two requests sent in one go ("pipelined"): the clock restarts when the first answer is
    # sent, while the second is already being answered. That one must not be cut off.
    import hunter_killer.api.app as app_module

    monkeypatch.setattr(serve_module, "HEADER_SECONDS", 0.3)
    real = app_module.ingestion_health
    calls: list[int] = []

    def second_is_slow(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        if len(calls) == 2:
            time.sleep(1.0)
        return real(*args, **kwargs)

    monkeypatch.setattr(app_module, "ingestion_health", second_is_slow)

    def pipelined(port: int) -> bytes:
        one = f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode()
        with socket.create_connection(("127.0.0.1", port)) as sock:
            sock.sendall(one + one)
            sock.settimeout(5)
            answer = b""
            while answer.count(b"HTTP/1.1 200") < 2 or not answer.endswith(b"}"):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                answer += chunk
            return answer

    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        answer = await asyncio.to_thread(pipelined, settings.api_port)
        assert answer.count(b"HTTP/1.1 200") == 2

    asyncio.run(_run_until(con, settings, body))


def test_the_header_clock_restarts_after_each_answer(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The first request takes longer than the deadline, so only a clock restarted after its
    # answer can catch a second request that dribbles in on the same connection.
    import hunter_killer.api.app as app_module

    monkeypatch.setattr(serve_module, "HEADER_SECONDS", 0.3)
    real = app_module.ingestion_health

    def slow(*args: Any, **kwargs: Any) -> Any:
        time.sleep(0.8)
        return real(*args, **kwargs)

    monkeypatch.setattr(app_module, "ingestion_health", slow)

    async def body(client: httpx.AsyncClient, passes: list[PassResult]) -> None:
        closed = await asyncio.to_thread(
            _closed_within, settings.api_port, 3, dribble=True, first=True
        )
        assert closed

    asyncio.run(_run_until(con, settings, body))
