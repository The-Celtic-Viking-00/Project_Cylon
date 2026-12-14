"""Tests for `Database`, the one owner of the database while `serve` runs (Phase 6, Block 6.1).

Rules: docs/build-plan.md, Phase 6, Block 6.1; docs/architecture.md, "API (Phase 6)":

- Each read runs on its own cursor in a worker thread, so a slow search never stops the server.
- At most 2 reads at once; a third is refused at once with `DatabaseBusy` (HTTP 503 in 6.3).
- A read past the time limit is stopped with `cursor.interrupt()` and raises `ReadTimeout`
  (HTTP 504). Its slot is freed only once its thread has really stopped.
- Writes (only the inbox watcher) take a thread lock, one at a time, on their own cursor.
- `memory_limit` is set for the whole database.

`asyncio.run(...)` runs one async function to the end; no test plugin is needed.
"""

import asyncio
import gc
import logging
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import duckdb
import pytest

from hunter_killer.api.db import MAX_READS, Database, DatabaseBusy, DatabaseClosed, ReadTimeout
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema

# A query that runs for minutes unless it is interrupted: it counts 100 billion numbers.
ENDLESS = "SELECT count(*) FROM range(100000000000)"


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(tmp_path / "hk.duckdb")
    create_schema(c)
    yield c
    c.close()


def _db(con: duckdb.DuckDBPyConnection, timeout: float = 5.0) -> Database:
    return Database(con, timeout_seconds=timeout, memory_mb=256)


def _count(cursor: duckdb.DuckDBPyConnection) -> int:
    row = cursor.execute("SELECT count(*) FROM ingest_runs").fetchone()
    assert row is not None
    return int(row[0])


# --- reads ---------------------------------------------------------------------------------------


def test_a_read_runs_on_its_own_cursor(con: duckdb.DuckDBPyConnection) -> None:
    seen: list[duckdb.DuckDBPyConnection] = []

    def work(cursor: duckdb.DuckDBPyConnection) -> int:
        seen.append(cursor)
        return _count(cursor)

    assert asyncio.run(_db(con).read(work)) == 0
    assert seen[0] is not con  # a cursor: a second connection to the same database


def test_a_read_runs_in_a_worker_thread(con: duckdb.DuckDBPyConnection) -> None:
    threads: list[threading.Thread] = []
    asyncio.run(_db(con).read(lambda cursor: threads.append(threading.current_thread())))
    assert threads[0] is not threading.main_thread()


def test_an_error_in_a_read_reaches_the_caller(con: duckdb.DuckDBPyConnection) -> None:
    def broken(cursor: duckdb.DuckDBPyConnection) -> None:
        raise ValueError("bad query")

    with pytest.raises(ValueError, match="bad query"):
        asyncio.run(_db(con).read(broken))


def test_two_reads_at_once_and_a_third_is_busy(con: duckdb.DuckDBPyConnection) -> None:
    assert MAX_READS == 2
    db = _db(con)
    started = threading.Barrier(MAX_READS + 1)  # the two reads and this test meet here
    release = threading.Event()

    def slow(cursor: duckdb.DuckDBPyConnection) -> int:
        started.wait(timeout=5)
        release.wait(timeout=5)
        return _count(cursor)

    async def scenario() -> tuple[list[int], str]:
        first = asyncio.create_task(db.read(slow))
        second = asyncio.create_task(db.read(slow))
        await asyncio.to_thread(started.wait, 5)  # both reads are now inside `slow`
        try:
            await db.read(_count)
        except DatabaseBusy as busy:
            message = str(busy)
        else:
            message = "not busy"
        release.set()
        return [await first, await second], message

    results, message = asyncio.run(scenario())
    assert results == [0, 0]
    assert message == "the database is busy with 2 searches; try again in a moment"
    assert asyncio.run(db.read(_count)) == 0  # both slots were given back


def test_a_slow_read_is_interrupted_and_times_out(con: duckdb.DuckDBPyConnection) -> None:
    db = _db(con, timeout=0.3)
    began = time.monotonic()
    stopped = r"^the search took longer than 0.3 seconds and was stopped$"
    with pytest.raises(ReadTimeout, match=stopped):
        asyncio.run(db.read(lambda cursor: cursor.execute(ENDLESS).fetchone()))
    assert time.monotonic() - began < 5  # interrupted, not left to run for minutes
    # The slots are free again and the database still works.
    assert asyncio.run(db.read(_count)) == 0
    assert asyncio.run(db.read(_count)) == 0


def test_a_stopped_read_leaves_no_never_retrieved_error_in_the_log(
    con: duckdb.DuckDBPyConnection, caplog: pytest.LogCaptureFixture
) -> None:
    db = _db(con, timeout=0.2)

    async def scenario() -> None:
        with pytest.raises(ReadTimeout):
            await db.read(lambda cursor: cursor.execute(ENDLESS).fetchone())
        await asyncio.sleep(0.3)  # the interrupted thread finishes

    with caplog.at_level(logging.ERROR, logger="asyncio"):
        asyncio.run(scenario())
        gc.collect()  # asyncio reports an unseen error when the task is thrown away
    assert "never retrieved" not in caplog.text


def test_slow_python_work_still_times_out_and_frees_its_slot_when_done(
    con: duckdb.DuckDBPyConnection,
) -> None:
    # interrupt() can't stop Python code, only a DuckDB query: the late answer is dropped.
    db = _db(con, timeout=0.2)
    finished = threading.Event()

    def slow(cursor: duckdb.DuckDBPyConnection) -> str:
        time.sleep(0.6)
        finished.set()
        return "late result"

    async def scenario() -> None:
        with pytest.raises(ReadTimeout):
            await db.read(slow)
        with pytest.raises(ReadTimeout):
            await db.read(slow)
        # Both threads are still sleeping: no slot is free until they finish.
        with pytest.raises(DatabaseBusy):
            await db.read(_count)
        await asyncio.to_thread(finished.wait, 5)
        await asyncio.sleep(0.3)
        assert await db.read(_count) == 0

    asyncio.run(scenario())


def test_a_cancelled_read_stops_its_query_and_frees_its_slot(
    con: duckdb.DuckDBPyConnection,
) -> None:
    # A browser that gives up on a search: the request's task is cancelled.
    db = _db(con, timeout=60)
    inside = threading.Event()

    def endless(cursor: duckdb.DuckDBPyConnection) -> object:
        inside.set()
        return cursor.execute(ENDLESS).fetchone()

    async def scenario() -> None:
        tasks = [asyncio.create_task(db.read(endless)) for _ in range(MAX_READS)]
        await asyncio.to_thread(inside.wait, 5)
        await asyncio.sleep(0.2)  # let both queries start
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        # The slots come back once the interrupted threads have really stopped.
        for _ in range(50):
            try:
                await db.read(_count)
                return
            except DatabaseBusy:
                await asyncio.sleep(0.1)
        raise AssertionError("the slots never came back")

    began = time.monotonic()
    asyncio.run(scenario())
    assert time.monotonic() - began < 10


def test_reads_see_only_committed_writes(con: duckdb.DuckDBPyConnection) -> None:
    db = _db(con)
    inside = threading.Event()
    finish = threading.Event()

    def half_done_write(cursor: duckdb.DuckDBPyConnection) -> None:
        cursor.execute("BEGIN TRANSACTION")
        cursor.execute(
            "INSERT INTO ingest_runs (source_file, original_name, log_type, started_at, "
            "finished_at, records_read, stored, duplicates, failed, skipped, status) "
            "VALUES ('a', 'a', 'NIX_SYSTEM', now(), now(), 0, 0, 0, 0, 0, 'ok')"
        )
        inside.set()
        finish.wait(timeout=5)
        cursor.execute("COMMIT")

    writer = threading.Thread(target=db.write, args=(half_done_write,))
    writer.start()
    inside.wait(timeout=5)
    assert asyncio.run(db.read(_count)) == 0  # the write isn't committed yet
    finish.set()
    writer.join(timeout=5)
    assert asyncio.run(db.read(_count)) == 1


# --- writes --------------------------------------------------------------------------------------


def test_writes_take_turns(con: duckdb.DuckDBPyConnection) -> None:
    db = _db(con)
    inside = 0
    most = 0
    guard = threading.Lock()

    def write(cursor: duckdb.DuckDBPyConnection) -> None:
        nonlocal inside, most
        with guard:
            inside += 1
            most = max(most, inside)
        time.sleep(0.05)
        with guard:
            inside -= 1

    threads = [threading.Thread(target=db.write, args=(write,)) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
    assert most == 1


def test_a_write_returns_its_result_on_its_own_cursor(con: duckdb.DuckDBPyConnection) -> None:
    seen: list[duckdb.DuckDBPyConnection] = []

    def work(cursor: duckdb.DuckDBPyConnection) -> int:
        seen.append(cursor)
        return 7

    assert _db(con).write(work) == 7
    assert seen[0] is not con


def test_a_failed_write_frees_the_lock(con: duckdb.DuckDBPyConnection) -> None:
    db = _db(con)

    def broken(cursor: duckdb.DuckDBPyConnection) -> None:
        raise OSError("disk full")

    with pytest.raises(OSError, match="disk full"):
        db.write(broken)
    assert db.write(lambda cursor: 1) == 1  # would hang forever if the lock were still held


# --- settings and closing ------------------------------------------------------------------------


def test_the_memory_limit_is_set(con: duckdb.DuckDBPyConnection) -> None:
    Database(con, timeout_seconds=5, memory_mb=256)
    row = con.execute("SELECT current_setting('memory_limit')").fetchone()
    assert row == ("244.1 MiB",)  # DuckDB counts 256 MB (256,000,000 bytes) in MiB


@pytest.mark.parametrize("bad", [0, -1, 63, True])
def test_a_bad_memory_limit_is_refused(con: duckdb.DuckDBPyConnection, bad: int) -> None:
    with pytest.raises(ValueError, match="memory_mb"):
        Database(con, timeout_seconds=5, memory_mb=bad)


def test_nothing_runs_after_close(con: duckdb.DuckDBPyConnection) -> None:
    db = _db(con)
    db.close()
    with pytest.raises(DatabaseClosed):
        asyncio.run(db.read(_count))
    with pytest.raises(DatabaseClosed):
        db.write(_count)


def test_every_cursor_works_in_utc(con: duckdb.DuckDBPyConnection) -> None:
    # A cursor is a new connection and starts in the machine's zone, not the UTC that connect()
    # set; Database sets UTC on each one (Block 6.2 review).
    con.execute("SET TimeZone = 'Asia/Tokyo'")  # stands in for any zone that isn't UTC
    db = _db(con)

    def zone(cursor: duckdb.DuckDBPyConnection) -> object:
        row = cursor.execute("SELECT current_setting('TimeZone')").fetchone()
        return row[0] if row else None

    assert asyncio.run(db.read(zone)) == "UTC"
    assert db.write(zone) == "UTC"


def test_close_waits_for_a_running_read(con: duckdb.DuckDBPyConnection) -> None:
    # Block 6.5: closing the connection under a running cursor is never wanted.
    db = _db(con)
    order: list[str] = []

    def slow(cursor: duckdb.DuckDBPyConnection) -> int:
        time.sleep(0.5)
        result = _count(cursor)  # still works: the connection is not closed yet
        order.append("read done")
        return result

    async def main() -> None:
        reading = asyncio.ensure_future(db.read(slow))
        await asyncio.sleep(0.1)
        await asyncio.to_thread(db.close)
        order.append("closed")
        assert await reading == 0

    asyncio.run(main())
    assert order == ["read done", "closed"]


def test_close_gives_up_on_a_stuck_read_after_the_limit(
    con: duckdb.DuckDBPyConnection, caplog: pytest.LogCaptureFixture
) -> None:
    db = Database(con, timeout_seconds=0.2, memory_mb=256)
    release = threading.Event()

    def stuck(cursor: duckdb.DuckDBPyConnection) -> int:
        release.wait(30)  # Python work no interrupt can stop
        return 0

    async def main() -> None:
        with pytest.raises(ReadTimeout):
            await db.read(stuck)
        started = time.monotonic()
        await asyncio.to_thread(db.close)
        assert time.monotonic() - started < 8  # the limit (0.2 s) plus 5 s, not forever
        release.set()

    asyncio.run(main())
    assert "closing the database with 1 read(s) still running" in caplog.text
