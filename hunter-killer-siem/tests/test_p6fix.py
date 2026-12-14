"""Tests for Block P6-fix: the Phase 6 security review's notes on untested paths.

Report: https://claude.ai/artifact/9DW7TxbAsAaBxwt4MqomVx. Finding P6-1 (the `reprocess` hint on
the pages, now one shell word) is tested in `test_api_pages.py`. These tests close note N3: lines
no test reached, each a path that only runs when something goes wrong.
"""

from __future__ import annotations

import asyncio
import os
import signal
import socket
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import duckdb
import pytest
from fastapi.testclient import TestClient

import hunter_killer.api.db as db_module
import hunter_killer.api.serve as serve_module
from hunter_killer.api.app import MAX_BODY_BYTES, _Guard, create_app
from hunter_killer.api.db import MAX_READS, Database
from hunter_killer.api.serve import _signals_call, serve
from hunter_killer.config import Settings
from hunter_killer.display import printable
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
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


# --- display: characters past U+FFFF --------------------------------------------------------------


def test_an_unprintable_character_past_ffff_gets_the_long_escape() -> None:
    # U+E0001 LANGUAGE TAG is invisible. Past U+FFFF, \\u (four hex digits) is too short, so the
    # escape is \\U with eight digits, as Python writes it.
    assert printable("a" + chr(0xE0001)) == "a\\U000e0001"
    assert printable(chr(0x10FFFF)) == "\\U0010ffff"  # the last code point there is


# --- the request guard ----------------------------------------------------------------------------


def test_start_up_and_shut_down_pass_through_the_guard(
    con: duckdb.DuckDBPyConnection, settings: Settings
) -> None:
    # `with TestClient(...)` sends the ASGI "lifespan" messages (start, stop). The guard has no
    # Host header to check there and must hand them straight to the app.
    db = Database(con, timeout_seconds=5, memory_mb=256)
    base = f"http://127.0.0.1:{settings.api_port}"
    with TestClient(create_app(db, settings), base_url=base) as client:
        assert client.get("/api/health").status_code == 200


def test_after_the_held_body_the_route_reads_the_real_stream() -> None:
    # The guard reads the body first, then replays it. A route that asks again must get what the
    # server would send next ("the client went away"), never the body a second time.
    seen: list[dict[str, Any]] = []

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        seen.append(await receive())
        seen.append(await receive())
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    stream = [
        {"type": "http.request", "body": b"abc", "more_body": False},
        {"type": "http.disconnect"},
    ]

    async def receive() -> dict[str, Any]:
        return stream.pop(0)

    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": [(b"host", b"127.0.0.1:8080")],
    }
    guard = _Guard(inner, hosts=frozenset({"127.0.0.1"}), port=8080)
    asyncio.run(guard(scope, receive, send))
    assert seen == [
        {"type": "http.request", "body": b"abc", "more_body": False},
        {"type": "http.disconnect"},
    ]
    assert sent[0]["status"] == 204
    assert len(b"abc") < MAX_BODY_BYTES


# --- the database: a cursor that can't be made ----------------------------------------------------


def test_a_cursor_whose_setup_fails_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    closed: list[bool] = []

    class Cursor:
        def execute(self, sql: str) -> None:
            raise duckdb.Error("setup failed")

        def close(self) -> None:
            closed.append(True)

    class Connection:
        def cursor(self) -> Cursor:
            return Cursor()

    with pytest.raises(duckdb.Error, match="setup failed"):
        db_module._cursor(Connection())  # type: ignore[arg-type]
    assert closed == [True]  # not left open


def test_a_read_whose_cursor_fails_gives_its_slot_back(
    con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = Database(con, timeout_seconds=5, memory_mb=256)
    real = db_module._cursor

    def broken(c: duckdb.DuckDBPyConnection) -> duckdb.DuckDBPyConnection:
        raise duckdb.Error("no cursor")

    async def main() -> None:
        monkeypatch.setattr(db_module, "_cursor", broken)
        for _ in range(MAX_READS + 1):  # more failures than slots: each one gave its slot back
            with pytest.raises(duckdb.Error, match="no cursor"):
                await db.read(lambda cur: 1)
        monkeypatch.setattr(db_module, "_cursor", real)
        assert await db.read(lambda cur: cur.execute("SELECT 42").fetchone()) == (42,)

    asyncio.run(main())
    db.close()


def test_a_write_whose_cursor_fails_raises_and_the_next_write_works(
    con: duckdb.DuckDBPyConnection, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = Database(con, timeout_seconds=5, memory_mb=256)
    real = db_module._cursor

    def broken(c: duckdb.DuckDBPyConnection) -> duckdb.DuckDBPyConnection:
        raise duckdb.Error("no cursor")

    monkeypatch.setattr(db_module, "_cursor", broken)
    with pytest.raises(duckdb.Error, match="no cursor"):
        db.write(lambda cur: 1)
    monkeypatch.setattr(db_module, "_cursor", real)
    assert db.write(lambda cur: cur.execute("SELECT 7").fetchone()) == (7,)  # the lock was freed
    db.close()


# --- serve: a second Ctrl-C, and signals off the main thread --------------------------------------


def test_a_second_ctrl_c_drops_open_connections(
    con: duckdb.DuckDBPyConnection, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    servers: list[Any] = []
    real_build = serve_module.build_server

    def recording_build(app: Any, s: Settings) -> Any:
        server = real_build(app, s)
        servers.append(server)
        return server

    monkeypatch.setattr(serve_module, "build_server", recording_build)

    async def main() -> None:
        ready = asyncio.Event()
        task = asyncio.create_task(serve(con, settings, started=ready.set))
        await asyncio.wait_for(ready.wait(), timeout=10)
        os.kill(os.getpid(), signal.SIGINT)  # the first: finish what is open, then stop
        os.kill(os.getpid(), signal.SIGINT)  # the second: stop now
        await asyncio.wait_for(task, timeout=20)

    asyncio.run(main())
    assert servers[0].should_exit is True
    assert servers[0].force_exit is True


def test_off_the_main_thread_signals_are_left_alone() -> None:
    # Python only lets the main thread set signal handlers; elsewhere _signals_call does nothing.
    before = signal.getsignal(signal.SIGINT)
    during: list[object] = []

    def worker() -> None:
        with _signals_call(lambda: None):
            during.append(signal.getsignal(signal.SIGINT))

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()
    assert during == [before]
