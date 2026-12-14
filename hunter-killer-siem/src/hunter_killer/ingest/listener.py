"""The syslog receivers: UDP and TCP into the spool. Phase 7, Block 7.1d.

Rules (docs/architecture.md, "The syslog listener"; docs/build-plan.md, Phase 7):

- **UDP:** one datagram is one message.
- **TCP (RFC 6587):** the framing is decided per frame. A frame that starts with a digit is
  *octet counting*: `LEN SP MSG`, where LEN (at most 10 digits) says how many bytes MSG has.
  Anything else is *non-transparent framing*: a line that ends at LF (the LF, and a CR just before
  it, are dropped). Digits not followed by a space within 10 digits (`2024-...`) make the frame a
  line after all, as rsyslog does.
- **Bounded memory.** A frame longer than the record cap is cut to it; the rest is read and thrown
  away. TCP is read in pieces of at most `PIECE_BYTES`, and the framer never keeps more than one
  record, so a sender can't fill memory however much it sends.
- **Connections:** at most `max_connections` at once (more are closed at once and counted); one
  idle for `IDLE_SECONDS` is closed. A frame half sent when a connection ends is kept.
- **Rate cap:** a token bucket lets `rate` messages a second through (UDP and TCP together, with a
  burst of the same size). Over it, a TCP connection **waits** for the next token (Block 10.1b): it
  stops reading, so TCP's flow control slows the sender, whose queue keeps the messages. UDP can't
  wait, so a datagram over the cap is dropped and counted.
- **Counts:** received, cut, dropped, refused connections and failed writes are logged once a
  minute when any is not zero: at ERROR if a write failed, WARNING if anything was cut, dropped or
  refused, else INFO.

`Framer` and `TokenBucket` are plain classes with no sockets, so they are tested byte by byte;
`Listener` joins them to real sockets with asyncio. It never touches the database: it only
writes inbox files through the `Spool`.
"""

import asyncio
import collections
import contextlib
import logging
import os
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass, fields

from hunter_killer.ingest.spool import Spool

log = logging.getLogger(__name__)

MAX_COUNT_DIGITS = 10  # an octet count longer than this is not a count (RFC 6587 sizes fit in 10)
PIECE_BYTES = 64 * 1024  # TCP is read in pieces of at most this many bytes
IDLE_SECONDS = 120.0  # a TCP connection that sends nothing this long is closed
WAIT_STEP = 0.1  # Block 10.1b: a TCP connection over the cap looks again at least this often
REPORT_SECONDS = 60.0  # how often the counts are logged
_DIGITS = b"0123456789"

# The framer's states: what the next byte belongs to.
_START = 0  # nothing of the next frame read yet
_COUNT = 1  # reading the digits of an octet count
_OCTETS = 2  # reading the `LEN` bytes of an octet-counted frame
_LINE = 3  # reading a line, up to its LF

Frame = tuple[bytes, bool]  # (message, cut): cut is True when the message is not whole


class Framer:
    """RFC 6587 framing as a state machine: `feed` bytes in, get whole messages out."""

    def __init__(self, max_bytes: int) -> None:
        if max_bytes < 1:
            raise ValueError("the record cap must be at least 1 byte")
        self._max = max_bytes
        self._state = _START
        self._digits = b""  # the octet count read so far (_COUNT)
        self._left = 0  # bytes of the frame still to come (_OCTETS)
        self._kept = bytearray()  # the frame's bytes kept so far (_OCTETS, _LINE)
        self._over = False  # the frame had more bytes than the cap (_OCTETS, _LINE)

    @property
    def buffered(self) -> int:
        """How many bytes the framer holds now: never more than the cap plus a count."""
        return len(self._digits) + len(self._kept)

    def feed(self, data: bytes) -> list[Frame]:
        """Read `data` (any piece of the stream); return the messages it completed."""
        out: list[Frame] = []
        pos = 0
        while pos < len(data):
            if self._state == _START:
                # A digit starts an octet count; anything else starts a line.
                self._state = _COUNT if data[pos] in _DIGITS else _LINE
            elif self._state == _COUNT:
                pos = self._count(data, pos)
            elif self._state == _OCTETS:
                pos = self._octets(data, pos, out)
            else:
                pos = self._line(data, pos, out)
        return out

    def finish(self) -> list[Frame]:
        """The stream ended: return the frame in progress, if any."""
        out: list[Frame] = []
        if self._state == _COUNT:  # digits and no space: a line without its LF
            self._kept += self._digits
            self._state = _LINE
        if self._state == _OCTETS:  # the sender promised more bytes than it sent
            self._emit(out, cut=True)
        elif self._state == _LINE:
            self._emit(out, cut=self._over)
        self._reset()
        return out

    def _count(self, data: bytes, pos: int) -> int:
        byte = data[pos]
        if byte in _DIGITS and len(self._digits) < MAX_COUNT_DIGITS:
            self._digits += data[pos : pos + 1]
            return pos + 1
        if byte == ord(" ") and self._digits:
            self._left = int(self._digits)
            self._digits = b""
            self._state = _OCTETS  # "0 " is an empty frame: _octets ends it at once
            return pos + 1
        # Not a count after all: the digits start a line, and this byte is read as part of it.
        self._kept += self._digits
        self._digits = b""
        self._state = _LINE
        return pos

    def _octets(self, data: bytes, pos: int, out: list[Frame]) -> int:
        take = min(self._left, len(data) - pos)
        room = self._max - len(self._kept)
        self._kept += data[pos : pos + min(take, room)]
        if take > room:
            self._over = True
        self._left -= take
        if self._left == 0:
            self._emit(out, cut=self._over)
            self._reset()
        return pos + take

    def _line(self, data: bytes, pos: int, out: list[Frame]) -> int:
        end = data.find(b"\n", pos)
        stop = len(data) if end < 0 else end
        # Keep one byte past the cap: it may be the CR of a CRLF, which is not content. max(0, ...):
        # the digits of a failed count can already pass a tiny cap, and a negative room would
        # make the slice below keep almost everything (block 7.1d review).
        room = max(0, self._max + 1 - len(self._kept))
        piece = data[pos:stop]
        self._kept += piece[:room]
        if len(piece) > room:
            self._over = True
        if end < 0:
            return len(data)
        if not self._over and self._kept.endswith(b"\r"):
            del self._kept[-1]
        if len(self._kept) > self._max:
            del self._kept[self._max :]
            self._over = True
        self._emit(out, cut=self._over)
        self._reset()
        return end + 1  # past the LF

    def _emit(self, out: list[Frame], *, cut: bool) -> None:
        if len(self._kept) > self._max:  # only a line can hold the extra byte
            del self._kept[self._max :]
            cut = True
        if self._kept:
            out.append((bytes(self._kept), cut))

    def _reset(self) -> None:
        self._state = _START
        self._digits = b""
        self._left = 0
        self._kept = bytearray()
        self._over = False


class TokenBucket:
    """Lets `rate` events a second through, with a burst of `rate`."""

    def __init__(self, rate: int, *, clock: Callable[[], float] = time.monotonic) -> None:
        if rate < 1:
            raise ValueError("the rate must be at least 1 a second")
        self._rate = float(rate)
        self._tokens = float(rate)  # starts full
        self._clock = clock
        self._last = clock()

    def take(self) -> bool:
        """True if one more event may pass now."""
        now = self._clock()
        # max(0, ...): a clock that went backwards adds nothing. min(...): never past the burst.
        self._tokens = min(self._rate, self._tokens + max(0.0, now - self._last) * self._rate)
        self._last = now
        if self._tokens >= 1.0:
            self._tokens -= 1.0
            return True
        return False

    def delay(self) -> float:
        """Seconds until one whole token, as of the last `take` (0.0 when one is there)."""
        return max(0.0, (1.0 - self._tokens) / self._rate)


@dataclass
class Counts:
    """What happened since the last report."""

    received: int = 0
    cut: int = 0
    dropped: int = 0
    refused: int = 0
    failed: int = 0


class _Datagrams(asyncio.DatagramProtocol):
    """UDP: each datagram is one message."""

    def __init__(self, listener: "Listener") -> None:
        self._listener = listener

    def datagram_received(self, data: bytes, addr: tuple[str | int, ...]) -> None:  # noqa: ARG002
        self._listener.accept(data)

    def error_received(self, exc: Exception) -> None:
        log.debug("syslog UDP socket error: %s", exc)


class Listener:
    """The syslog receivers: UDP and TCP on one port number, into one spool."""

    def __init__(
        self,
        spool: Spool,
        *,
        rate: int,
        max_connections: int,
        max_record_bytes: int,
        idle_seconds: float = IDLE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._spool = spool
        self._bucket = TokenBucket(rate, clock=clock)
        self._max_connections = max_connections
        self._max_record = max_record_bytes
        self._idle = idle_seconds
        self._clock = clock
        self._last_report = clock()
        self._last_error = ""
        self.counts = Counts()
        self._udp: asyncio.DatagramTransport | None = None
        self._tcp: asyncio.Server | None = None
        self._connections: set[asyncio.Task[None]] = set()
        self._bound: tuple[socket.socket, socket.socket] | None = None  # bound, not yet read

    @property
    def udp_port(self) -> int:
        if self._udp is None:
            raise RuntimeError("the listener is not started")
        port: int = self._udp.get_extra_info("sockname")[1]
        return port

    @property
    def tcp_port(self) -> int:
        if self._tcp is None:
            raise RuntimeError("the listener is not started")
        port: int = self._tcp.sockets[0].getsockname()[1]
        return port

    def accept(self, message: bytes, *, cut: bool = False) -> None:
        """One UDP message in: through the rate cap (or dropped), into the spool, counted."""
        if not message:
            return
        if not self._bucket.take():
            self.counts.dropped += 1
            return
        self._store(message, cut=cut)

    async def accept_waiting(self, message: bytes, *, cut: bool = False) -> None:
        """One TCP message in: wait for the rate cap instead of dropping (Block 10.1b).

        While this waits, the connection is not read, so unread bytes stay in the kernel and the
        sender is slowed by TCP itself: memory stays bounded and nothing is lost. The wait is
        checked at least every `WAIT_STEP` seconds, so a clock moved by a test is seen soon.
        """
        if not message:
            return
        while not self._bucket.take():
            await asyncio.sleep(min(self._bucket.delay(), WAIT_STEP))
        self._store(message, cut=cut)

    def _store(self, message: bytes, *, cut: bool) -> None:
        """Into the spool, counted; a failed write is counted and that message is lost."""
        if not message:
            return
        self.counts.received += 1
        try:
            cut = self._spool.write(message) or cut
        except OSError as error:  # a full disk, a missing folder: this message is lost
            self._failed(error)
            return
        if cut:
            self.counts.cut += 1

    def tick(self) -> None:
        """Once a second: release the spool file when its minute ends; report once a minute."""
        try:
            self._spool.tick()
        except OSError as error:
            self._failed(error)
        now = self._clock()
        if now - self._last_report >= REPORT_SECONDS:
            self.report()
            self._last_report = now

    def report(self) -> None:
        """Log the counts (if any is not zero), then start them again from zero."""
        c = self.counts
        if not any(getattr(c, f.name) for f in fields(c)):
            return
        if c.failed:
            level = logging.ERROR
        elif c.cut or c.dropped or c.refused:
            level = logging.WARNING
        else:
            level = logging.INFO
        cause = f" (last error: {self._last_error})" if c.failed else ""
        log.log(
            level,
            "syslog listener, last minute: %d received, %d cut, %d dropped, "
            "%d connections refused, %d failed%s",
            c.received,
            c.cut,
            c.dropped,
            c.refused,
            c.failed,
            cause,
        )
        self.counts = Counts()

    def bind(self, host: str, port: int) -> None:
        """Bind the UDP and TCP sockets now, so a port in use is a clear error before anything
        starts (Block 7.1e). Raises OSError with neither socket left open. Nothing is read yet."""
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        udp = socket.socket(family, socket.SOCK_DGRAM)
        tcp = socket.socket(family, socket.SOCK_STREAM)
        try:
            udp.bind((host, port))
            if os.name == "posix":  # a quick restart, as for the web port; Windows differs
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind((host, port))
            tcp.listen(socket.SOMAXCONN)
        except OSError:
            udp.close()
            tcp.close()
            raise
        udp.setblocking(False)  # asyncio needs sockets that never make it wait
        tcp.setblocking(False)
        self._bound = (udp, tcp)

    def unbind(self) -> None:
        """Close sockets that `bind` opened and `open` never took over (nothing else)."""
        if self._bound is not None:
            for sock in self._bound:
                sock.close()
            self._bound = None

    async def open(self) -> None:
        """Start reading the sockets `bind` opened."""
        if self._bound is None:
            raise RuntimeError("bind the listener first")
        udp, tcp = self._bound
        self._bound = None
        loop = asyncio.get_running_loop()
        try:
            self._udp, _ = await loop.create_datagram_endpoint(lambda: _Datagrams(self), sock=udp)
        except BaseException:
            # Neither socket is anyone's yet (P7-fix): close both, so the ports are let go.
            udp.close()
            tcp.close()
            raise
        try:
            self._tcp = await asyncio.start_server(self._serve, sock=tcp, limit=PIECE_BYTES)
        except BaseException:
            self._udp.close()
            self._udp = None
            tcp.close()
            raise

    async def start(self, host: str, port: int) -> None:
        """`bind`, then `open`."""
        self.bind(host, port)
        await self.open()

    async def run(self, every: float = 1.0) -> None:
        """Tick every `every` seconds until cancelled."""
        while True:
            await asyncio.sleep(every)
            self.tick()

    async def close(self) -> None:
        """Close the sockets and every connection, then release the spool file into the inbox."""
        self.unbind()
        if self._udp is not None:
            self._udp.close()
            self._udp = None
        if self._tcp is not None:
            self._tcp.close()
        tasks = list(self._connections)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if self._tcp is not None:
            await self._tcp.wait_closed()
            self._tcp = None
        try:
            self._spool.close()
        except OSError as error:
            self._failed(error)
        self.report()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """One TCP connection, from its first byte to its end."""
        if len(self._connections) >= self._max_connections:
            self.counts.refused += 1
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
            return
        task = asyncio.current_task()
        assert task is not None  # a handler always runs in a task
        self._connections.add(task)
        framer = Framer(self._max_record)
        # Framed but not yet stored: kept here so a shutdown during a wait still writes them.
        pending: collections.deque[Frame] = collections.deque()
        try:
            while True:
                try:
                    data = await asyncio.wait_for(reader.read(PIECE_BYTES), self._idle)
                except TimeoutError:
                    break  # idle too long
                if not data:
                    break  # the sender closed the connection
                pending = collections.deque(framer.feed(data))
                while pending:
                    message, cut = pending[0]
                    await self.accept_waiting(message, cut=cut)
                    pending.popleft()  # no `await` between the store and this: never stored twice
        except OSError:  # reset by the sender
            pass
        finally:
            # Ended, idle, reset or shut down: what was framed (at most one read's worth) and a
            # frame half sent are still kept, past the cap, so a shutdown never loses them.
            for message, cut in [*pending, *framer.finish()]:
                self._store(message, cut=cut)
            self._connections.discard(task)
            writer.close()
            with contextlib.suppress(OSError, asyncio.CancelledError):
                await writer.wait_closed()

    def _failed(self, error: OSError) -> None:
        self.counts.failed += 1
        self._last_error = str(error)
