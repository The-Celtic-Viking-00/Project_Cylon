"""The one owner of the database while `serve` runs. Phase 6, Block 6.1.

Rules: docs/build-plan.md, Phase 6, Block 6.1; docs/architecture.md, "API (Phase 6)".

Why one owner? DuckDB lets only one process open the file for writing, so the web server and the
inbox watcher must share one connection inside one program. Sharing needs three rules:

1. **Each read gets its own cursor.** A cursor (`con.cursor()`) is a second connection to the same
   database, with its own transaction. Two searches on one cursor would trip over each other.
   Each cursor starts with `SET TimeZone = 'UTC'`, because a new cursor does not inherit it.
2. **Reads run in a worker thread** (`asyncio.to_thread`). The web server runs on one event loop:
   anything slow done on it directly would freeze every other request. At most `MAX_READS` run at
   once; one more is refused at once (`DatabaseBusy`, HTTP 503), never queued without end.
3. **A read has a time limit.** Past `timeout_seconds`, `cursor.interrupt()` stops the query
   (`ReadTimeout`, HTTP 504). Just waiting less (`asyncio.wait_for`) would leave the query running
   in its thread. The read's slot is given back only once that thread has really finished.

Writes come only from the inbox watcher. They take a `threading.Lock`, so two can never overlap.
(An `asyncio.Lock` would not do: it guards code on the event loop, not work done in threads.)
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections.abc import Callable
from typing import Any, TypeVar

import duckdb

log = logging.getLogger(__name__)

MAX_READS = 2  # searches running at once (Block 6.1); one more gets HTTP 503
_MEMORY_MB = (64, 65_536)  # the same range as the HK_DB_MEMORY_MB setting

# A TypeVar is a stand-in type: `read(fn)` returns whatever type `fn` returns.
T = TypeVar("T")


class DatabaseBusy(Exception):
    """Too many searches are running; this one was not started."""


class ReadTimeout(Exception):
    """A search ran past the time limit and was stopped."""


class DatabaseClosed(Exception):
    """The server is shutting down: the database is closed."""


class Database:
    """Shares one DuckDB connection between the web server's reads and the watcher's writes."""

    def __init__(
        self, con: duckdb.DuckDBPyConnection, *, timeout_seconds: float, memory_mb: int
    ) -> None:
        # (True counts as 1 in Python, so the range refuses it too.)
        low, high = _MEMORY_MB
        if not low <= memory_mb <= high:
            raise ValueError(f"memory_mb must be {low} to {high:,}, got {memory_mb!r}")
        self._con = con
        self._timeout = timeout_seconds
        # A semaphore is a counter of free slots. acquire(blocking=False) takes one if any is
        # free and says False otherwise. BoundedSemaphore also complains if one is given back twice.
        self._slots = threading.BoundedSemaphore(MAX_READS)
        self._write_lock = threading.Lock()
        self._closed = False
        # The limit is a whole number checked above, so writing it into the SQL text is safe
        # (DuckDB's SET takes no ? values). It covers the whole database: reads and writes.
        con.execute(f"SET memory_limit = '{int(memory_mb)}MB'")

    async def read(self, fn: Callable[[duckdb.DuckDBPyConnection], T]) -> T:
        """Run `fn(cursor)` in a worker thread and return its result.

        Raises `DatabaseBusy` at once if `MAX_READS` reads are running, and `ReadTimeout` if `fn`
        runs past the time limit (its query is interrupted). Any error from `fn` reaches the caller.
        """
        if self._closed:
            raise DatabaseClosed("the server is shutting down")
        if not self._slots.acquire(blocking=False):
            raise DatabaseBusy(
                f"the database is busy with {MAX_READS} searches; try again in a moment"
            )
        try:
            cursor = _cursor(self._con)
        except BaseException:
            self._slots.release()
            raise
        # ensure_future starts the thread's work as a task we can watch. The cleanup runs when the
        # thread is really done, however the waiting below ends: result, timeout or cancellation.
        work = asyncio.ensure_future(asyncio.to_thread(fn, cursor))
        work.add_done_callback(lambda done: self._finish(done, cursor))
        try:
            # asyncio.wait (unlike wait_for) never cancels `work`; it only stops waiting.
            done, _ = await asyncio.wait({work}, timeout=self._timeout)
        except asyncio.CancelledError:
            # The request was cancelled (say the browser gave up): stop its query too.
            cursor.interrupt()
            raise
        if not done:
            # interrupt() stops a running DuckDB query. Python work in `fn` (such as rebuilding
            # events after the query) can't be stopped from outside, so the answer is late either
            # way: it is always a ReadTimeout, never a late result (Block 6.1 review).
            cursor.interrupt()
            raise ReadTimeout(
                f"the search took longer than {self._timeout:g} seconds and was stopped"
            )
        return work.result()  # re-raises fn's own error, if it had one

    def _finish(self, done: asyncio.Future[Any], cursor: duckdb.DuckDBPyConnection) -> None:
        """Close the read's cursor and give its slot back (runs once its thread is done)."""
        # A read that timed out or was cancelled ends in an error nobody waits for. Looking at it
        # here marks it as seen; otherwise asyncio logs a "never retrieved" traceback for every
        # stopped search, which would bury real errors in the log (Block 6.1 review).
        if not done.cancelled():
            done.exception()
        try:
            cursor.close()
        finally:
            self._slots.release()

    def write(self, fn: Callable[[duckdb.DuckDBPyConnection], T]) -> T:
        """Run `fn(cursor)` on its own cursor, one writer at a time. Called from a worker thread."""
        # `with lock:` takes the lock and always gives it back, even after an error.
        with self._write_lock:
            if self._closed:
                raise DatabaseClosed("the server is shutting down")
            cursor = _cursor(self._con)
            try:
                return fn(cursor)
            finally:
                cursor.close()

    def close(self) -> None:
        """Refuse new work, let running work end, then close the connection.

        A write in progress always finishes (the lock). A read still in its thread (one that
        timed out runs on until its Python work ends) gets up to the time limit plus 5 seconds
        to give its slot back; closing the connection under a running cursor is never wanted
        (Block 6.5). Blocks the calling thread: from async code, run it with asyncio.to_thread.
        """
        with self._write_lock:
            self._closed = True  # read() and write() refuse from here on
        deadline = time.monotonic() + self._timeout + 5
        taken = 0
        for _ in range(MAX_READS):
            # Taking every slot means no read is running. timeout= stops a stuck one from
            # holding the shutdown forever.
            if self._slots.acquire(timeout=max(0.0, deadline - time.monotonic())):
                taken += 1
        if taken < MAX_READS:
            log.warning("closing the database with %d read(s) still running", MAX_READS - taken)
        with self._write_lock:
            self._con.close()


def _cursor(con: duckdb.DuckDBPyConnection) -> duckdb.DuckDBPyConnection:
    """A new cursor that keeps the storage rule "times are UTC" (Block 6.2 review).

    `SET TimeZone` belongs to one connection, and a cursor is a new connection: it starts in the
    machine's own zone. `SET enable_external_access = false` is for the whole database, so every
    cursor keeps that one.
    """
    cursor = con.cursor()
    try:
        cursor.execute("SET TimeZone = 'UTC'")  # fixed text, no outside values
    except BaseException:
        cursor.close()
        raise
    return cursor
