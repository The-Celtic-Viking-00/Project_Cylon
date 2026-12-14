"""`hunter-killer serve`: the inbox watcher, the web server and the syslog listener in one program.

Phase 6, Block 6.5; the listener joined in Phase 7, Block 7.1e.

Rules: docs/build-plan.md, Phase 6, Block 6.5; docs/architecture.md, "API (Phase 6)".

DuckDB lets one process write a database file, so the watcher (the only writer) and the web
server (readers) must live in one process and share one connection: `Database` (Block 6.1).
This module runs both on one `asyncio` event loop (Python's way of running many waiting jobs in
one thread, switching whenever one of them waits):

- **The watcher** runs one inbox pass (`ingest_once`, Phase 3) every `HK_INBOX_POLL_SECONDS`, in a
  worker thread through `Database.write`. A pass that fails is logged and tried again next time:
  a crashed watcher behind a running web page would hide missing data, the worst failure for a
  hunting tool.
- **The web server** is `uvicorn` on `HK_API_HOST:HK_API_PORT`, with `limit_concurrency`
  (connections past it get 503), a short keep-alive, a 10-second deadline for each request's
  headers (so idle or dribbling connections can't fill that limit), no `Server` header, no
  proxy headers trusted (every client here is 127.0.0.1, so any of them could fake one) and no
  WebSockets.
- **Maintenance** (Phase 8, Blocks 8.3 and 8.4): retention (`storage/retention.py`), then a backup
  (`storage/backup.py`, only when one is due: P8-fix), once at start and then every
  `MAINTENANCE_SECONDS` (a day), each through `Database.write` like a pass, so neither runs beside
  one. A failure is logged and tried again next time (a failed retention does not stop the
  backup); neither is ever cut short.
- **The rule loop** (Phase 5, Block 5.9): every `HK_RULE_INTERVAL_SECONDS` it reads the rules
  folder again (an edited rule takes effect at the next run) and runs every rule once
  (`detect.run_rules`) through `Database.write`, taking turns with the watcher's passes. A new
  detection is logged; a failed rule is logged as a warning and recorded in `rule_runs`; a rule
  file that won't load is logged once, until the folder's errors change. A failed run is logged
  and tried again next time; a run is never cut short.
- **The syslog listener** (Phase 7) reads UDP and TCP on `HK_SYSLOG_HOST:HK_SYSLOG_PORT` and writes
  inbox files (`runner.run_listener`); the watcher reads them like any other file. It never
  touches the database.

**Stopping (Ctrl-C or SIGTERM):** the web server stops taking requests and finishes the ones it
has; the listener closes its sockets and renames its spool file into the inbox (read at the next
start); then the watcher finishes the pass it is in, and maintenance the run it is in (neither is
ever cancelled half way: a pass cut in half could leave a file neither archived nor stored); then
the database closes. A second Ctrl-C makes the web server drop its open connections at once, but
the pass still finishes.

The web port, then the syslog ports, are opened before anything else starts, so "port in use" is
one clear error (`ServeError`).
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
import os
import signal
import socket
import threading
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from types import FrameType

import duckdb
import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

from hunter_killer.api.app import create_app
from hunter_killer.api.db import Database, DatabaseClosed
from hunter_killer.config import Settings
from hunter_killer.detect import RuleSet, load_rules
from hunter_killer.detect.engine import RuleOutcome, run_rules
from hunter_killer.detect.report import detection_line
from hunter_killer.display import printable
from hunter_killer.runner import (
    InboxState,
    ListenError,
    PassResult,
    bind_listener,
    ingest_once,
    run_listener,
)
from hunter_killer.storage import backup as backups
from hunter_killer.storage import retention

log = logging.getLogger(__name__)

MAX_CONNECTIONS = 32  # uvicorn's limit_concurrency: more than this at once get HTTP 503
KEEP_ALIVE_SECONDS = 5  # an idle connection is closed after this long
HEADER_SECONDS = 10  # a request's headers must arrive within this long (Block 6.5 review)
MAINTENANCE_SECONDS: float = 24 * 60 * 60  # retention and a backup, once a day (Blocks 8.3, 8.4)


class ServeError(Exception):
    """`serve` could not start, such as when the port is already in use."""


class _Server(uvicorn.Server):
    """uvicorn's server without its own Ctrl-C handling: `serve()` below handles the signals.

    uvicorn catches Ctrl-C itself and raises it again once it has stopped, which would land in
    the middle of our shutdown (while the watcher finishes its pass). So it gets none.
    """

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


class _GuardedH11(H11Protocol):
    """uvicorn's HTTP reader, plus a deadline for each request's headers (Block 6.5 review).

    uvicorn closes a connection that sits idle *between* requests, but not one that never sends
    a request, or sends its headers a byte at a time. 32 such connections would fill
    `limit_concurrency` and every real request would get 503. So from the moment a connection
    is ready for a request (opened, or the last answer sent), its headers must be in within
    `HEADER_SECONDS`, or the connection is closed. A request being answered is never cut.
    """

    _header_timer: asyncio.TimerHandle | None = None

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        self._arm_header_timer()

    def on_response_complete(self) -> None:
        super().on_response_complete()
        self._arm_header_timer()  # ready for the next request: its clock starts now

    def connection_lost(self, exc: Exception | None) -> None:
        self._cancel_header_timer()
        super().connection_lost(exc)

    def _arm_header_timer(self) -> None:
        self._cancel_header_timer()
        if not self.transport.is_closing():
            # call_later runs a function after a delay, on the event loop.
            self._header_timer = self.loop.call_later(HEADER_SECONDS, self._header_timeout)

    def _cancel_header_timer(self) -> None:
        if self._header_timer is not None:
            self._header_timer.cancel()
            self._header_timer = None

    def _header_timeout(self) -> None:
        self._header_timer = None
        # A request being answered (its headers are in) is left alone, however long it takes;
        # the search time limit (Block 6.1) covers that.
        if self.cycle is None or self.cycle.response_complete:
            self.transport.close()


def build_server(app: object, settings: Settings) -> uvicorn.Server:
    """The uvicorn server for `app`, with the settings this module's docstring explains."""
    config = uvicorn.Config(
        app,  # type: ignore[arg-type]
        host=settings.api_host,
        port=settings.api_port,
        http=_GuardedH11,  # uvicorn's pure-Python HTTP reader, with a header deadline
        ws="none",  # no WebSockets: nothing here uses them
        lifespan="off",  # the app has no start-up or shut-down hooks
        proxy_headers=False,
        server_header=False,
        limit_concurrency=MAX_CONNECTIONS,
        timeout_keep_alive=KEEP_ALIVE_SECONDS,
        log_level="info",
    )
    return _Server(config)


def open_socket(settings: Settings) -> socket.socket:
    """Open and bind the listening socket now, so a port in use is a clear error at start."""
    family = socket.AF_INET6 if ":" in settings.api_host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if os.name == "posix":  # allows a quick restart; on Windows the option means something else
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((settings.api_host, settings.api_port))
    except OSError as error:
        sock.close()
        raise ServeError(
            f"can't listen on {settings.api_host}:{settings.api_port} ({error.strerror}); "
            "is serve already running, or is the port used by another program? "
            "Set HK_API_PORT to use another one."
        ) from None
    sock.set_inheritable(True)
    return sock


async def watch_inbox(
    db: Database,
    settings: Settings,
    stop: asyncio.Event,
    report: Callable[[PassResult], None] | None = None,
    *,
    state: InboxState | None = None,
) -> None:
    """One inbox pass every `inbox_poll_seconds` until `stop` is set; a pass is never cut short.

    `state` is the memory between passes; `serve` passes its own so the pages can read which
    GeoIP database is open (Phase 8). Without one, a fresh one is made.
    """
    state = state if state is not None else InboxState()  # one memory for the whole run
    while not stop.is_set():
        try:
            # to_thread: the pass reads files and writes the database without holding up the
            # web server. Nothing cancels it: shutdown waits for it (see the module docstring).
            result = await asyncio.to_thread(
                db.write, lambda cursor: ingest_once(settings, cursor, state=state)
            )
        except DatabaseClosed:
            return
        except Exception:  # noqa: BLE001 - any failure: log it, keep watching (module docstring)
            log.exception(
                "an inbox pass failed; trying again in %d seconds", settings.inbox_poll_seconds
            )
        else:
            if report is not None:
                report(result)
        # Wait for the next pass, or less if `stop` is set first.
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=settings.inbox_poll_seconds)


async def maintain(db: Database, settings: Settings, stop: asyncio.Event) -> None:
    """Retention, then a backup, now and then every `MAINTENANCE_SECONDS` until `stop` is set.

    Each goes through `Database.write`, so it takes turns with the watcher's passes: a file is
    never deleted from the archive while a pass could be reading it, and a backup is one
    consistent snapshot. Neither is ever cut short.
    """

    def prune(cursor: duckdb.DuckDBPyConnection) -> str:
        # The clock is read when each one starts, in UTC (never the local time zone).
        return retention.describe(retention.prune(cursor, settings, now=datetime.now(UTC)))

    def backup(cursor: duckdb.DuckDBPyConnection) -> str:
        now = datetime.now(UTC)
        # P8-fix: only when due, so restarts can't push a week of daily backups out.
        if not backups.due(settings, now=now, every=timedelta(seconds=MAINTENANCE_SECONDS)):
            return f"backup: not due; the newest is {backups.newest_name(settings)}"
        return backups.describe(backups.backup(cursor, settings, now=now))

    while not stop.is_set():
        for name, job in (("retention", prune), ("backup", backup)):
            try:
                line = await asyncio.to_thread(db.write, job)
            except DatabaseClosed:
                return
            except Exception:  # noqa: BLE001 - any failure: log it, go on (module docstring)
                log.exception("%s failed; trying again in %s seconds", name, MAINTENANCE_SECONDS)
            else:
                # Files or backups that could not be deleted were logged as warnings already.
                log.info("%s", line)
        with contextlib.suppress(TimeoutError):
            # Read at each wait (not once at import), so a test can shorten it.
            await asyncio.wait_for(stop.wait(), timeout=MAINTENANCE_SECONDS)


async def run_detection(db: Database, settings: Settings, stop: asyncio.Event) -> None:
    """Every rule once, every `rule_interval_seconds` until `stop` is set (module docstring)."""
    reported: tuple[tuple[str, str], ...] = ()  # the load errors logged last, said once each
    while not stop.is_set():
        try:
            rules = await asyncio.to_thread(load_rules, settings.rules_dir)
            errors = tuple((error.file, error.message) for error in rules.errors)
            if errors != reported:
                for file, message in errors:
                    # printable(): a file name or message can hold control characters (a
                    # forged log line ending); the log shows them as escapes (review F5).
                    log.warning("rule file not loaded: %s", printable(f"{file}: {message}"))
                reported = errors
            if rules.rules:
                # partial() fixes the arguments now; the writer calls it with its cursor.
                job = functools.partial(_run_all, rules=rules, settings=settings)
                for outcome in await asyncio.to_thread(db.write, job):
                    _log_outcome(outcome)
        except DatabaseClosed:
            return
        except Exception:  # noqa: BLE001 - any failure: log it, try again (module docstring)
            log.exception(
                "a rule run failed; trying again in %d seconds", settings.rule_interval_seconds
            )
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=settings.rule_interval_seconds)


def _run_all(
    cursor: duckdb.DuckDBPyConnection, *, rules: RuleSet, settings: Settings
) -> list[RuleOutcome]:
    # The clock is read inside the writer's turn: events a pass stored while this run waited
    # for it are before "now", not left past it.
    return run_rules(cursor, rules, settings, now=datetime.now(UTC))


def _log_outcome(outcome: RuleOutcome) -> None:
    # Errors and notes can quote stored text: printable() keeps one log line one line (F5).
    if outcome.error is not None:
        log.warning("rule %s failed: %s", outcome.rule, printable(outcome.error))
        return
    if outcome.note is not None:
        log.warning("rule %s: %s", outcome.rule, printable(outcome.note))
    if outcome.stored is None:
        return
    alert_of = dict(outcome.stored.stored)
    for detection in outcome.detections:
        if detection.detection_id in alert_of:
            log.info("detection: %s", detection_line(detection, alert_of[detection.detection_id]))


async def serve(
    con: duckdb.DuckDBPyConnection,
    settings: Settings,
    *,
    report: Callable[[PassResult], None] | None = None,
    stop: asyncio.Event | None = None,
    started: Callable[[], None] | None = None,
) -> None:
    """Run the watcher and the web server until Ctrl-C, SIGTERM or `stop`; then close `con`.

    `started` is called once the server is listening. `stop` lets a test end the run.
    """
    sock = open_socket(settings)  # first: a port in use fails before anything else starts
    try:
        listener = bind_listener(settings)  # then the syslog ports (Phase 7)
    except ListenError as error:
        sock.close()
        raise ServeError(str(error)) from None
    stop = stop if stop is not None else asyncio.Event()
    db = Database(
        con, timeout_seconds=settings.search_timeout_seconds, memory_mb=settings.db_memory_mb
    )
    state = InboxState()  # shared: the watcher opens the context files, the pages show the credit
    app = create_app(db, settings, credits=lambda: state.context.credits)
    server = build_server(app, settings)
    loop = asyncio.get_running_loop()

    def request_stop() -> None:
        if stop.is_set():
            server.force_exit = True  # a second Ctrl-C: drop open connections now
        stop.set()
        server.should_exit = True

    async def stop_server_when_asked() -> None:
        await stop.wait()
        server.should_exit = True

    reported: list[BaseException] = []  # the listener's error, once it has been logged

    def listener_ended(task: asyncio.Task[None]) -> None:
        """Called as soon as the listener task ends (P7-fix): a failure is said at once and stops
        serve, instead of a healthy-looking SIEM that silently receives nothing."""
        if task.cancelled():
            return  # stopped on purpose
        error = task.exception()
        if error is None:
            return  # ended cleanly, after stop
        reported.append(error)
        log.error("the syslog listener failed; stopping serve", exc_info=error)
        # Like a first Ctrl-C (the asker task tells the server), never a forced exit: the
        # watcher's pass and the requests in flight finish.
        stop.set()

    watcher = asyncio.create_task(watch_inbox(db, settings, stop, report, state=state))
    maintenance = asyncio.create_task(maintain(db, settings, stop))
    detection = asyncio.create_task(run_detection(db, settings, stop))
    asker = asyncio.create_task(stop_server_when_asked())
    listening = asyncio.create_task(run_listener(listener, stop))
    listening.add_done_callback(listener_ended)
    try:
        with _signals_call(lambda: loop.call_soon_threadsafe(request_stop)):
            serving = asyncio.create_task(server.serve(sockets=[sock]))
            if started is not None:
                while not server.started and not serving.done():
                    await asyncio.sleep(0.02)
                if server.started:
                    started()
            await serving  # returns once the server has stopped and finished its requests
    finally:
        stop.set()
        asker.cancel()
        # It ends once `stop` is set: sockets closed, spool file renamed in. An error in it was
        # logged by listener_ended; the watcher and the database still close first.
        with contextlib.suppress(Exception):
            await listening
        # shield(): even if this wait is cancelled, the pass itself goes on to its end.
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.shield(watcher)
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.shield(maintenance)  # the same for a retention run in progress
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.shield(detection)  # and for a rule run
        await asyncio.to_thread(db.close)
        sock.close()
    if reported:
        raise ServeError(
            f"the syslog listener stopped ({reported[0]}); "
            "serve stopped too, so no message is lost without notice"
        )


@contextlib.contextmanager
def _signals_call(callback: Callable[[], object]) -> Iterator[None]:
    """While inside, Ctrl-C (SIGINT) and SIGTERM call `callback` instead of stopping Python.

    Signal handlers can only be set from the main thread; elsewhere (some tests) nothing changes.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def handler(signum: int, frame: FrameType | None) -> None:
        callback()

    wanted = [signal.SIGINT, signal.SIGTERM]
    previous = {sig: signal.signal(sig, handler) for sig in wanted}
    try:
        yield
    finally:
        for sig, old in previous.items():
            signal.signal(sig, old)
