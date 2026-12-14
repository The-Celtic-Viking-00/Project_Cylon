"""Tests for the syslog receivers: Phase 7, Block 7.1d (`ingest/listener.py`).

Rules: docs/architecture.md, "The syslog listener" (framing, rate cap, counts);
docs/build-plan.md, Phase 7, Block 7.1d. Expected values are written by hand from those rules.

The framing (`Framer`) and the rate cap (`TokenBucket`) are plain classes with no sockets, so
most tests feed them bytes directly. The last group opens real sockets on 127.0.0.1 (port 0:
the system picks a free one) to prove the pieces are joined up. Async code runs inside
`asyncio.run(...)`, as in the Phase 6 `serve` tests.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
import struct
from datetime import UTC, datetime
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from hunter_killer.ingest.listener import (
    IDLE_SECONDS,
    MAX_COUNT_DIGITS,
    PIECE_BYTES,
    Framer,
    Listener,
    TokenBucket,
)
from hunter_killer.ingest.spool import Spool

CAP = 16  # the record cap for the Framer tests: small, so cutting is easy to see
T = datetime(2026, 12, 10, 4, 0, 30, tzinfo=UTC)


class Ticker:
    """A monotonic clock (seconds) the test moves by hand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _frames(framer: Framer, *pieces: bytes, end: bool = False) -> list[tuple[bytes, bool]]:
    out: list[tuple[bytes, bool]] = []
    for piece in pieces:
        out += framer.feed(piece)
    if end:
        out += framer.finish()
    return out


# --- Framer: newline framing (non-transparent, RFC 6587 3.4.2) ------------------------------------


def test_a_line_ends_at_lf_and_the_lf_is_dropped() -> None:
    assert _frames(Framer(CAP), b"<13>hello\n") == [(b"<13>hello", False)]


def test_a_cr_just_before_the_lf_is_dropped_too() -> None:
    assert _frames(Framer(CAP), b"<13>a\r\n") == [(b"<13>a", False)]


def test_a_cr_inside_a_line_is_kept_for_the_spool_to_escape() -> None:
    assert _frames(Framer(CAP), b"<13>a\rb\n") == [(b"<13>a\rb", False)]


def test_several_lines_in_one_piece() -> None:
    assert _frames(Framer(CAP), b"<1>a\n<2>b\n<3>c\n") == [
        (b"<1>a", False),
        (b"<2>b", False),
        (b"<3>c", False),
    ]


def test_a_line_split_over_pieces_byte_by_byte() -> None:
    data = b"<13>split me\n"
    assert _frames(Framer(CAP), *[data[i : i + 1] for i in range(len(data))]) == [
        (b"<13>split me", False)
    ]


def test_empty_lines_give_no_message() -> None:
    assert _frames(Framer(CAP), b"\n\r\n\n<1>x\n") == [(b"<1>x", False)]


def test_a_line_longer_than_the_cap_is_cut_and_the_rest_thrown_away() -> None:
    long = b"<1>" + b"x" * 40
    assert _frames(Framer(CAP), long + b"\n<2>next\n") == [
        (long[:CAP], True),
        (b"<2>next", False),
    ]


def test_a_line_exactly_at_the_cap_is_not_cut() -> None:
    line = b"<1>" + b"y" * (CAP - 3)
    assert _frames(Framer(CAP), line + b"\n") == [(line, False)]


def test_a_line_at_the_cap_with_crlf_is_not_cut() -> None:
    """The CR is the line end, not content: it doesn't count towards the cap."""
    line = b"<1>" + b"y" * (CAP - 3)
    assert _frames(Framer(CAP), line + b"\r\n") == [(line, False)]


def test_a_cr_just_past_the_cap_with_more_after_it_is_still_cut() -> None:
    line = b"<1>" + b"y" * (CAP - 3)
    assert _frames(Framer(CAP), line + b"\rTAIL\n") == [(line, True)]


def test_a_line_one_over_the_cap_is_cut() -> None:
    line = b"<1>" + b"y" * (CAP - 2)
    assert _frames(Framer(CAP), line + b"\n") == [(line[:CAP], True)]


def test_a_long_line_over_many_pieces_is_cut_once() -> None:
    framer = Framer(CAP)
    out = _frames(framer, b"<1>", *([b"z" * 7] * 20), b"\n")
    assert out == [((b"<1>" + b"z" * 20)[:CAP], True)]


def test_a_line_without_lf_at_the_end_of_the_stream_is_kept() -> None:
    assert _frames(Framer(CAP), b"<1>last", end=True) == [(b"<1>last", False)]


def test_finish_with_nothing_pending_gives_nothing() -> None:
    assert _frames(Framer(CAP), b"<1>a\n", end=True) == [(b"<1>a", False)]


# --- Framer: octet counting (RFC 6587 3.4.1) ------------------------------------------------------


def test_an_octet_counted_frame() -> None:
    assert _frames(Framer(CAP), b"9 <13>hello") == [(b"<13>hello", False)]


def test_an_octet_counted_frame_keeps_lf_inside() -> None:
    """The length decides the end, so an LF inside is content (the spool writes it as #012)."""
    assert _frames(Framer(CAP), b"6 <1>a\nb\n") == [(b"<1>a\nb", False)]


def test_frames_of_both_kinds_one_after_another() -> None:
    """The kind is decided per frame: a digit starts octet counting, anything else is a line."""
    assert _frames(Framer(CAP), b"4 <1>a<2>b\n6 <3>cde") == [
        (b"<1>a", False),
        (b"<2>b", False),
        (b"<3>cde", False),
    ]


def test_an_octet_counted_frame_split_byte_by_byte() -> None:
    data = b"12 <13>abcdefgh3 <1>"
    assert _frames(Framer(CAP), *[data[i : i + 1] for i in range(len(data))]) == [
        (b"<13>abcdefgh", False),
        (b"<1>", False),
    ]


def test_a_zero_length_frame_gives_no_message() -> None:
    assert _frames(Framer(CAP), b"0 3 <1>") == [(b"<1>", False)]


def test_an_octet_counted_frame_over_the_cap_is_cut_and_the_rest_skipped() -> None:
    body = b"<1>" + b"q" * 37  # 40 bytes
    assert _frames(Framer(CAP), b"40 " + body + b"3 <2>") == [
        (body[:CAP], True),
        (b"<2>", False),
    ]


def test_skipping_works_across_many_pieces() -> None:
    framer = Framer(CAP)
    out = _frames(framer, b"100 ", *([b"r" * 9] * 11), b"r", b"2 ok")
    assert out == [(b"r" * CAP, True), (b"ok", False)]


def test_a_frame_cut_short_by_the_end_of_the_stream_is_kept_and_marked() -> None:
    """The sender promised more than it sent: keep what came, and count it as cut."""
    assert _frames(Framer(CAP), b"10 <1>ab", end=True) == [(b"<1>ab", True)]


def test_digits_followed_by_something_else_make_a_line() -> None:
    """`2024-...` is a line, not a length (rsyslog falls back the same way)."""
    assert _frames(Framer(64), b"2024-12-10T04:00:00Z host app: hi\n") == [
        (b"2024-12-10T04:00:00Z host app: hi", False)
    ]


def test_more_than_ten_digits_make_a_line() -> None:
    digits = b"11111111111"  # 11 digits, written out: the constant must stay 10
    assert MAX_COUNT_DIGITS == 10
    assert _frames(Framer(64), digits + b" x\n") == [(digits + b" x", False)]


def test_ten_digits_are_still_a_length() -> None:
    framer = Framer(CAP)
    out = _frames(framer, b"0000000003 abc")
    assert out == [(b"abc", False)]


def test_digits_alone_at_the_end_of_the_stream_are_a_line() -> None:
    assert _frames(Framer(CAP), b"123", end=True) == [(b"123", False)]


def test_digits_then_lf_are_a_line() -> None:
    assert _frames(Framer(CAP), b"42\n") == [(b"42", False)]


def test_a_huge_length_does_not_make_the_framer_keep_more_than_the_cap() -> None:
    framer = Framer(CAP)
    framer.feed(b"9999999999 ")
    for _ in range(50):
        assert framer.feed(b"a" * 4096) == []
        assert framer.buffered <= CAP + MAX_COUNT_DIGITS + 1


def test_a_huge_line_does_not_make_the_framer_keep_more_than_the_cap() -> None:
    framer = Framer(CAP)
    for _ in range(50):
        assert framer.feed(b"b" * 4096) == []
        assert framer.buffered <= CAP + MAX_COUNT_DIGITS + 1


def test_digits_longer_than_a_tiny_cap_do_not_unbound_the_line() -> None:
    """Block 7.1d review: with a cap under 10, the digits of a failed count already passed it,
    and a negative room made the slice keep almost everything after them."""
    framer = Framer(1)
    framer.feed(b"000")
    for _ in range(20):
        assert framer.feed(b"\x00" * 100) == []
        assert framer.buffered <= 1 + MAX_COUNT_DIGITS + 1
    assert framer.feed(b"\n") == [(b"0", True)]


def test_the_framer_cap_must_be_positive() -> None:
    with pytest.raises(ValueError, match="cap"):
        Framer(0)


# --- Framer: a property (any frames, any chopping, the same messages back) -----------------------

_line_body = st.binary(min_size=1, max_size=40).filter(
    lambda b: b"\n" not in b and not b.endswith(b"\r")
)


@st.composite
def _stream(draw: st.DrawFn) -> tuple[list[bytes], bytes]:
    messages: list[bytes] = []
    wire = b""
    for _ in range(draw(st.integers(0, 8))):
        if draw(st.booleans()):  # octet counting: any bytes at all
            body = draw(st.binary(min_size=1, max_size=40))
            wire += str(len(body)).encode() + b" " + body
        else:  # a line: starts with "<" like real syslog, no LF inside
            body = b"<" + draw(_line_body)
            wire += body + draw(st.sampled_from([b"\n", b"\r\n"]))
        messages.append(body)
    return messages, wire


@settings(max_examples=500, deadline=None)
@given(stream=_stream(), cuts=st.lists(st.integers(0, 400), max_size=10))
def test_any_chopping_gives_the_same_messages(
    stream: tuple[list[bytes], bytes], cuts: list[int]
) -> None:
    messages, wire = stream
    framer = Framer(64)
    out: list[tuple[bytes, bool]] = []
    start = 0
    for at in sorted(c % (len(wire) + 1) for c in cuts):
        out += framer.feed(wire[start:at])
        start = at
    out += framer.feed(wire[start:])
    out += framer.finish()
    assert out == [(m, False) for m in messages]


# --- TokenBucket: the rate cap --------------------------------------------------------------------


def test_the_bucket_starts_full_with_a_burst_of_the_rate() -> None:
    tick = Ticker()
    bucket = TokenBucket(5, clock=tick)
    assert [bucket.take() for _ in range(6)] == [True] * 5 + [False]


def test_the_bucket_refills_at_the_rate() -> None:
    tick = Ticker()
    bucket = TokenBucket(5, clock=tick)
    for _ in range(5):
        bucket.take()
    tick.now += 0.5  # 0.5 s at 5 a second: 2.5 tokens, so 2 whole ones
    assert [bucket.take() for _ in range(3)] == [True, True, False]


def test_the_bucket_never_holds_more_than_its_burst() -> None:
    tick = Ticker()
    bucket = TokenBucket(3, clock=tick)
    tick.now += 3600  # an hour of quiet
    assert [bucket.take() for _ in range(4)] == [True, True, True, False]


def test_a_clock_going_backwards_adds_nothing() -> None:
    tick = Ticker()
    bucket = TokenBucket(2, clock=tick)
    bucket.take()
    bucket.take()
    tick.now -= 50
    assert bucket.take() is False
    tick.now += 0.5  # half a second after the jump back: one token at 2 a second
    assert bucket.take() is True


def test_delay_is_the_wait_for_the_next_whole_token() -> None:
    """Block 10.1b: how long a TCP connection waits before it may try again."""
    tick = Ticker()
    bucket = TokenBucket(4, clock=tick)
    assert bucket.delay() == 0.0  # full: no wait
    for _ in range(4):
        bucket.take()
    assert bucket.delay() == pytest.approx(0.25)  # 1 token at 4 a second
    tick.now += 0.1
    assert bucket.take() is False
    assert bucket.delay() == pytest.approx(0.15)


def test_the_rate_must_be_positive() -> None:
    with pytest.raises(ValueError, match="rate"):
        TokenBucket(0)


# --- Listener.accept and the counts ---------------------------------------------------------------


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    return tmp_path / "inbox" / "NIX_SYSTEM"


def _listener(
    folder: Path, *, rate: int = 100, max_connections: int = 4, idle: float = IDLE_SECONDS
) -> tuple[Listener, Ticker]:
    tick = Ticker()
    spool = Spool(folder, max_record_bytes=CAP, max_file_bytes=10_000, clock=lambda: T)
    listener = Listener(
        spool,
        rate=rate,
        max_connections=max_connections,
        max_record_bytes=CAP,
        idle_seconds=idle,
        clock=tick,
    )
    return listener, tick


def _lines(folder: Path) -> list[bytes]:
    out: list[bytes] = []
    for path in sorted(folder.iterdir()):
        out += path.read_bytes().splitlines()
    return out


def test_accept_writes_and_counts(folder: Path) -> None:
    listener, _ = _listener(folder)
    listener.accept(b"<1>one")
    listener.accept(b"<1>" + b"x" * 40)  # cut by the spool
    listener.accept(b"<1>two", cut=True)  # already cut by the framer
    counts = listener.counts
    assert (counts.received, counts.cut, counts.dropped) == (3, 2, 0)
    asyncio.run(listener.close())
    assert _lines(folder) == [b"<1>one", (b"<1>" + b"x" * 40)[:CAP], b"<1>two"]


def test_an_empty_message_is_not_counted(folder: Path) -> None:
    listener, _ = _listener(folder)
    listener.accept(b"")
    assert listener.counts.received == 0
    asyncio.run(listener.close())


def test_messages_over_the_rate_are_dropped_and_counted(folder: Path) -> None:
    listener, tick = _listener(folder, rate=2)
    for n in range(5):
        listener.accept(b"<1>m%d" % n)
    tick.now += 1.0
    listener.accept(b"<1>later")
    assert (listener.counts.received, listener.counts.dropped) == (3, 3)
    asyncio.run(listener.close())
    assert _lines(folder) == [b"<1>m0", b"<1>m1", b"<1>later"]


def test_a_failed_write_is_counted_and_the_listener_goes_on(folder: Path) -> None:
    folder.parent.mkdir(parents=True)
    folder.write_text("a file where the folder should be")  # mkdir and open now fail
    listener, _ = _listener(folder)
    listener.accept(b"<1>lost")
    assert (listener.counts.received, listener.counts.failed) == (1, 1)
    folder.unlink()
    listener.accept(b"<1>kept")
    assert listener.counts.failed == 1
    asyncio.run(listener.close())
    assert _lines(folder) == [b"<1>kept"]


def test_report_logs_nothing_when_all_counts_are_zero(
    folder: Path, caplog: pytest.LogCaptureFixture
) -> None:
    listener, _ = _listener(folder)
    with caplog.at_level(logging.INFO, logger="hunter_killer.ingest.listener"):
        listener.report()
    assert caplog.records == []
    asyncio.run(listener.close())


def test_report_is_info_when_only_received(folder: Path, caplog: pytest.LogCaptureFixture) -> None:
    listener, _ = _listener(folder)
    listener.accept(b"<1>a")
    with caplog.at_level(logging.INFO, logger="hunter_killer.ingest.listener"):
        listener.report()
    [record] = caplog.records
    assert record.levelno == logging.INFO
    assert "1 received, 0 cut, 0 dropped, 0 connections refused, 0 failed" in record.getMessage()
    assert listener.counts.received == 0  # reset after each report
    asyncio.run(listener.close())


@pytest.mark.parametrize("what", ["cut", "dropped", "refused"])
def test_report_is_a_warning_when_something_was_cut_dropped_or_refused(
    folder: Path, caplog: pytest.LogCaptureFixture, what: str
) -> None:
    listener, _ = _listener(folder)
    setattr(listener.counts, what, 1)
    with caplog.at_level(logging.INFO, logger="hunter_killer.ingest.listener"):
        listener.report()
    assert [r.levelno for r in caplog.records] == [logging.WARNING]
    asyncio.run(listener.close())


def test_report_is_an_error_naming_the_cause_when_a_write_failed(
    folder: Path, caplog: pytest.LogCaptureFixture
) -> None:
    folder.parent.mkdir(parents=True)
    folder.write_text("not a folder")
    listener, _ = _listener(folder)
    listener.accept(b"<1>lost")
    with caplog.at_level(logging.INFO, logger="hunter_killer.ingest.listener"):
        listener.report()
    [record] = caplog.records
    assert record.levelno == logging.ERROR
    assert "1 failed" in record.getMessage()
    assert "last error:" in record.getMessage()
    folder.unlink()
    asyncio.run(listener.close())


def test_tick_reports_once_a_minute(folder: Path, caplog: pytest.LogCaptureFixture) -> None:
    listener, tick = _listener(folder)
    listener.accept(b"<1>a")
    with caplog.at_level(logging.INFO, logger="hunter_killer.ingest.listener"):
        tick.now += 59
        listener.tick()
        assert caplog.records == []
        tick.now += 1
        listener.tick()
        assert len(caplog.records) == 1
    asyncio.run(listener.close())


def test_tick_releases_the_spool_when_the_minute_ends(folder: Path) -> None:
    now = [T]
    spool = Spool(folder, max_record_bytes=CAP, max_file_bytes=10_000, clock=lambda: now[0])
    listener = Listener(spool, rate=10, max_connections=1, max_record_bytes=CAP)
    listener.accept(b"<1>a")
    now[0] = T.replace(minute=1)
    listener.tick()
    assert [p.name for p in folder.iterdir()] == ["listener-20261210T0400Z-1.log"]
    asyncio.run(listener.close())


def test_a_failed_release_at_tick_is_counted_not_raised(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [T]
    spool = Spool(folder, max_record_bytes=CAP, max_file_bytes=10_000, clock=lambda: now[0])
    listener = Listener(spool, rate=10, max_connections=1, max_record_bytes=CAP)
    listener.accept(b"<1>a")

    def refuse(*_: object) -> None:
        raise PermissionError("rename refused")

    monkeypatch.setattr("hunter_killer.ingest.spool.os.replace", refuse)
    now[0] = T.replace(minute=1)
    listener.tick()  # must not raise: the listener keeps going
    assert listener.counts.failed == 1
    monkeypatch.undo()
    asyncio.run(listener.close())


# --- Spool: a release that fails leaves the spool usable (found while building 7.1d) -------------


def test_a_failed_rename_leaves_the_spool_writing_to_a_new_file(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spool = Spool(folder, max_record_bytes=CAP, max_file_bytes=10_000, clock=lambda: T)
    spool.write(b"<1>first")

    def refuse(*_: object) -> None:
        raise PermissionError("rename refused")

    monkeypatch.setattr("hunter_killer.ingest.spool.os.replace", refuse)
    with pytest.raises(PermissionError):
        spool.release()
    monkeypatch.undo()
    spool.write(b"<1>second")  # a closed file used to raise ValueError here
    spool.close()
    names = sorted(p.name for p in folder.iterdir())
    assert len(names) == 2  # the hidden one left for recover_spools, and the released one
    assert sum(n.startswith(".spool-") for n in names) == 1


# --- Real sockets ---------------------------------------------------------------------------------


async def _started(listener: Listener) -> tuple[int, int]:
    await listener.start("127.0.0.1", 0)
    return listener.udp_port, listener.tcp_port


async def _send_udp(port: int, *datagrams: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for datagram in datagrams:
            sock.sendto(datagram, ("127.0.0.1", port))
    await asyncio.sleep(0.05)


async def _settle(listener: Listener, received: int) -> None:
    for _ in range(200):
        if listener.counts.received >= received:
            return
        await asyncio.sleep(0.01)


def test_udp_one_datagram_is_one_message(folder: Path) -> None:
    async def scenario() -> None:
        listener, _ = _listener(folder)
        udp, _tcp = await _started(listener)
        await _send_udp(udp, b"<13>one\n", b"<13>two")
        await _settle(listener, 2)
        await listener.close()

    asyncio.run(scenario())
    assert sorted(_lines(folder)) == [b"<13>one", b"<13>two"]


def test_tcp_both_framings_on_one_connection(folder: Path) -> None:
    async def scenario() -> None:
        listener, _ = _listener(folder)
        _udp, tcp = await _started(listener)
        _, writer = await asyncio.open_connection("127.0.0.1", tcp)
        writer.write(b"<13>line\n7 <1>a\nbc<2>tail")
        await writer.drain()
        writer.close()
        await writer.wait_closed()
        await _settle(listener, 3)
        await listener.close()

    asyncio.run(scenario())
    assert _lines(folder) == [b"<13>line", b"<1>a#012bc", b"<2>tail"]


def test_tcp_over_the_rate_waits_instead_of_dropping(folder: Path) -> None:
    """Block 10.1b: over the cap a TCP sender is slowed, never dropped. The lab lost 2,033
    messages at one boot when TCP dropped: rsyslog had already counted them as delivered."""

    async def scenario() -> tuple[int, int]:
        listener, tick = _listener(folder, rate=2)
        _udp, tcp = await _started(listener)
        _, writer = await asyncio.open_connection("127.0.0.1", tcp)
        writer.write(b"".join(b"<1>m%d\n" % n for n in range(5)))
        await writer.drain()
        await _settle(listener, 2)
        await asyncio.sleep(0.2)
        early = (listener.counts.received, listener.counts.dropped)  # 2 in, 3 waiting
        tick.now += 2.0  # two seconds of tokens at 2 a second: room for the other 3 (burst 2 + 1)
        await _settle(listener, 4)
        tick.now += 1.0
        await _settle(listener, 5)
        writer.close()
        await writer.wait_closed()
        await listener.close()
        return early

    assert asyncio.run(scenario()) == (2, 0)
    assert _lines(folder) == [b"<1>m%d" % n for n in range(5)]


def test_udp_over_the_rate_is_still_dropped(folder: Path) -> None:
    """A datagram can't be told to wait, so UDP keeps dropping and counting."""

    async def scenario() -> tuple[int, int]:
        listener, _ = _listener(folder, rate=2)
        udp, _tcp = await _started(listener)
        await _send_udp(udp, b"<1>a", b"<1>b", b"<1>c")
        await _settle(listener, 2)
        await asyncio.sleep(0.05)
        counts = (listener.counts.received, listener.counts.dropped)
        await listener.close()
        return counts

    assert asyncio.run(scenario()) == (2, 1)


def test_close_keeps_messages_waiting_for_the_bucket(folder: Path) -> None:
    """Shutdown while a TCP connection waits: the framed messages are written, not lost."""

    async def scenario() -> None:
        listener, _ = _listener(folder, rate=1)
        _udp, tcp = await _started(listener)
        _, writer = await asyncio.open_connection("127.0.0.1", tcp)
        writer.write(b"<1>a\n<1>b\n<1>c\n")
        await writer.drain()
        await _settle(listener, 1)
        await asyncio.sleep(0.1)
        await listener.close()
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()

    asyncio.run(scenario())
    assert _lines(folder) == [b"<1>a", b"<1>b", b"<1>c"]


def test_tcp_connections_over_the_cap_are_closed_and_counted(folder: Path) -> None:
    async def scenario() -> int:
        listener, _ = _listener(folder, max_connections=1)
        _udp, tcp = await _started(listener)
        _, first = await asyncio.open_connection("127.0.0.1", tcp)
        first.write(b"<1>held\n")
        await first.drain()
        await _settle(listener, 1)
        reader2, second = await asyncio.open_connection("127.0.0.1", tcp)
        closed = await asyncio.wait_for(reader2.read(), timeout=2)  # b"": the server hung up
        refused = listener.counts.refused
        for writer in (first, second):
            writer.close()
        await listener.close()
        assert closed == b""
        return refused

    assert asyncio.run(scenario()) == 1


def test_an_idle_tcp_connection_is_closed_and_its_partial_frame_kept(folder: Path) -> None:
    async def scenario() -> bytes:
        listener, _ = _listener(folder, idle=0.2)
        _udp, tcp = await _started(listener)
        reader, writer = await asyncio.open_connection("127.0.0.1", tcp)
        writer.write(b"<1>no newline yet")
        await writer.drain()
        closed = await asyncio.wait_for(reader.read(), timeout=3)
        writer.close()
        await listener.close()
        return closed

    assert asyncio.run(scenario()) == b""
    assert _lines(folder) == [b"<1>no newline yet"[:CAP]]


def test_close_ends_open_connections_and_releases_the_spool(folder: Path) -> None:
    async def scenario() -> None:
        listener, _ = _listener(folder)
        _udp, tcp = await _started(listener)
        _, writer = await asyncio.open_connection("127.0.0.1", tcp)
        writer.write(b"<1>before close\n<1>half")
        await writer.drain()
        await _settle(listener, 1)
        await listener.close()
        writer.close()

    asyncio.run(scenario())
    assert [p.name for p in folder.iterdir()] == ["listener-20261210T0400Z-1.log"]
    assert _lines(folder) == [b"<1>before close", b"<1>half"]


def test_a_port_in_use_raises_and_leaves_no_socket_open(folder: Path) -> None:
    """The TCP port is taken after the UDP one opened: the UDP socket must be closed again."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]

        async def scenario() -> None:
            listener, _ = _listener(folder)
            with pytest.raises(OSError):
                await listener.start("127.0.0.1", port)
            # The UDP port of the same number is free again: the listener let it go.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind(("127.0.0.1", port))
            await listener.close()

        asyncio.run(scenario())  # -W error turns a leaked socket's ResourceWarning into a failure


def test_run_ticks_until_cancelled(folder: Path) -> None:
    async def scenario() -> None:
        listener, _ = _listener(folder)
        runner = asyncio.create_task(listener.run(every=0.01))
        await asyncio.sleep(0.05)
        runner.cancel()
        with pytest.raises(asyncio.CancelledError):
            await runner
        await listener.close()

    asyncio.run(scenario())


def test_the_pieces_read_from_tcp_are_64_kib_at_most() -> None:
    assert PIECE_BYTES == 64 * 1024


def test_the_ports_are_unknown_before_start(folder: Path) -> None:
    listener, _ = _listener(folder)
    with pytest.raises(RuntimeError, match="not started"):
        _ = listener.udp_port
    with pytest.raises(RuntimeError, match="not started"):
        _ = listener.tcp_port
    asyncio.run(listener.close())


def test_a_failed_release_at_close_is_counted_and_reported(
    folder: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    listener, _ = _listener(folder)
    listener.accept(b"<1>kept in the hidden file")

    def refuse(*_: object) -> None:
        raise PermissionError("rename refused")

    monkeypatch.setattr("hunter_killer.ingest.spool.os.replace", refuse)
    with caplog.at_level(logging.INFO, logger="hunter_killer.ingest.listener"):
        asyncio.run(listener.close())  # must not raise
    [record] = caplog.records
    assert record.levelno == logging.ERROR
    assert "rename refused" in record.getMessage()
    assert [p.name.startswith(".spool-") for p in folder.iterdir()] == [True]  # for recovery


def test_a_connection_reset_by_the_sender_keeps_its_half_frame(folder: Path) -> None:
    async def scenario() -> None:
        listener, _ = _listener(folder)
        _udp, tcp = await _started(listener)
        sock = socket.create_connection(("127.0.0.1", tcp))
        sock.sendall(b"<1>whole\n<1>half")
        await _settle(listener, 1)
        # SO_LINGER with a zero timeout: close() sends a reset (RST) instead of a normal end.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.close()
        await _settle(listener, 2)
        await listener.close()

    asyncio.run(scenario())
    assert _lines(folder) == [b"<1>whole", b"<1>half"]
