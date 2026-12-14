"""Tests for the spool writer: Phase 7, Block 7.1c (`ingest/spool.py`).

Rules: docs/architecture.md, "The syslog listener" (spool files, what a line holds);
docs/build-plan.md, Phase 7, Block 7.1c. Expected values are written by hand from those rules.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from hunter_killer.ingest import split_lines
from hunter_killer.ingest.spool import Spool, escape, recover_spools
from hunter_killer.udm import LogType

T = datetime(2026, 12, 10, 4, 0, 30, tzinfo=UTC)
MAX_RECORD = 64
MAX_FILE = 10_000


class Clock:
    """A clock the test moves by hand."""

    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock(T)


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    return tmp_path / "inbox" / "NIX_SYSTEM"


def _spool(
    folder: Path, clock: Clock, *, max_file: int = MAX_FILE, max_record: int = MAX_RECORD
) -> Spool:
    return Spool(folder, max_record_bytes=max_record, max_file_bytes=max_file, clock=clock)


def _visible(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir() if not p.name.startswith("."))


def _hidden(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir() if p.name.startswith("."))


# --- escape: one message is always one line ------------------------------------------------------


@pytest.mark.parametrize(
    ("message", "line"),
    [
        (b"plain text", b"plain text"),
        (b"two\nlines", b"two#012lines"),  # a sender can't forge a second log line
        (b"cr\rhere", b"cr#015here"),
        (b"nul\x00here", b"nul#000here"),
        (b"esc\x1b[2J", b"esc#033[2J"),
        (b"del\x7f", b"del#177"),
        (b"tab\tkept", b"tab\tkept"),  # tab is not a line end, and syslog lines use it
        (b"ends\n", b"ends"),  # one trailing line end is dropped...
        (b"ends\r\n", b"ends"),
        (b"ends\x00", b"ends"),
        (b"two\n\n", b"two#012"),  # ...only one
        (b"a\x00\n", b"a#000"),  # only one, even of two different kinds
        (("caf" + chr(0xE9) + chr(0x202E)).encode(), ("caf" + chr(0xE9) + chr(0x202E)).encode()),
        (b"#012 typed by hand", b"#012 typed by hand"),
    ],
)
def test_escape(message: bytes, line: bytes) -> None:
    assert escape(message) == line


def test_every_control_byte_but_tab_is_escaped() -> None:
    for code in [*range(0x20), 0x7F]:
        if code == 0x09:
            continue
        assert escape(b"a" + bytes([code]) + b"b") == b"a#" + f"{code:03o}".encode() + b"b"


# --- the hidden file and its release ------------------------------------------------------------


def test_messages_go_to_a_hidden_file_first(folder: Path, clock: Clock) -> None:
    spool = _spool(folder, clock)
    spool.write(b"<13>one")
    spool.write(b"<13>two")
    assert _visible(folder) == []  # the inbox walk skips names starting with "."
    (hidden,) = _hidden(folder)
    assert hidden.startswith(".spool-") and hidden.endswith(".log")
    assert (folder / hidden).read_bytes() == b"<13>one\n<13>two\n"
    spool.close()


def test_the_hidden_file_is_for_this_user_only(folder: Path, clock: Clock) -> None:
    spool = _spool(folder, clock)
    spool.write(b"x")
    (hidden,) = _hidden(folder)
    assert stat.S_IMODE((folder / hidden).stat().st_mode) == 0o600
    spool.close()


def test_the_file_is_released_when_its_minute_ends(folder: Path, clock: Clock) -> None:
    spool = _spool(folder, clock)
    spool.write(b"<13>one")
    clock.now = T + timedelta(seconds=20)  # 04:00:50, the same minute
    assert spool.tick() is None
    clock.now = T + timedelta(seconds=30)  # 04:01:00, the next minute
    released = spool.tick()
    assert released == folder / "listener-20261210T0400Z-1.log"
    assert _visible(folder) == ["listener-20261210T0400Z-1.log"]
    assert _hidden(folder) == []
    assert released.read_bytes() == b"<13>one\n"


def test_a_write_in_a_new_minute_releases_the_old_file_first(folder: Path, clock: Clock) -> None:
    spool = _spool(folder, clock)
    spool.write(b"a")
    clock.now = T + timedelta(minutes=1)
    spool.write(b"b")
    assert _visible(folder) == ["listener-20261210T0400Z-1.log"]
    spool.close()
    assert _visible(folder) == ["listener-20261210T0400Z-1.log", "listener-20261210T0401Z-1.log"]
    assert (folder / "listener-20261210T0401Z-1.log").read_bytes() == b"b\n"


def test_a_file_never_grows_past_the_file_cap(folder: Path, clock: Clock) -> None:
    spool = _spool(folder, clock, max_file=10, max_record=4)
    for message in (b"aaaa", b"bbbb", b"cccc"):  # 5 bytes each with the line end
        spool.write(message)
    spool.close()
    assert _visible(folder) == ["listener-20261210T0400Z-1.log", "listener-20261210T0400Z-2.log"]
    assert (folder / "listener-20261210T0400Z-1.log").read_bytes() == b"aaaa\nbbbb\n"
    assert (folder / "listener-20261210T0400Z-2.log").read_bytes() == b"cccc\n"


def test_a_name_already_in_the_inbox_is_never_overwritten(folder: Path, clock: Clock) -> None:
    folder.mkdir(parents=True)
    (folder / "listener-20261210T0400Z-1.log").write_bytes(b"older\n")
    spool = _spool(folder, clock)
    spool.write(b"newer")
    spool.close()
    assert (folder / "listener-20261210T0400Z-1.log").read_bytes() == b"older\n"
    assert (folder / "listener-20261210T0400Z-2.log").read_bytes() == b"newer\n"


def test_close_without_messages_leaves_nothing(folder: Path, clock: Clock) -> None:
    spool = _spool(folder, clock)
    assert spool.tick() is None
    spool.close()
    assert not folder.exists() or list(folder.iterdir()) == []


def test_an_empty_message_is_not_written(folder: Path, clock: Clock) -> None:
    spool = _spool(folder, clock)
    assert spool.write(b"") is False
    assert spool.write(b"\n") is False
    spool.close()
    assert not folder.exists() or list(folder.iterdir()) == []


def test_a_long_message_is_cut_to_the_record_cap(folder: Path, clock: Clock) -> None:
    spool = _spool(folder, clock)
    assert spool.write(b"x" * (MAX_RECORD + 5)) is True  # True: it was cut
    assert spool.write(b"y" * MAX_RECORD) is False
    # 18 LFs: one is the line end, 17 become "#012", 68 bytes: the cap counts the escapes.
    assert spool.write(b"\n" * (MAX_RECORD // 4 + 2)) is True
    spool.close()
    lines = (folder / "listener-20261210T0400Z-1.log").read_bytes().split(b"\n")
    assert [len(line) for line in lines[:3]] == [MAX_RECORD, MAX_RECORD, MAX_RECORD]


def test_the_spooled_file_reads_back_as_one_record_per_message(folder: Path, clock: Clock) -> None:
    spool = _spool(folder, clock)
    messages = [b"<13>a\nb", b"<13>c\rd", b"<13>e", b"<13>e"]
    for message in messages:
        spool.write(message)
    released = spool.release()
    assert released is not None
    result = split_lines(
        released.read_bytes(),
        log_type=LogType.NIX_SYSTEM,
        source_file=released.name,
        received_at=T,
        max_record_bytes=MAX_RECORD,
    )
    assert [r.text for r in result.records] == ["<13>a#012b", "<13>c#015d", "<13>e", "<13>e"]
    assert [r.occurrence for r in result.records] == [1, 1, 1, 2]


# --- leftovers from a crash ---------------------------------------------------------------------


def test_leftover_hidden_files_are_released_at_start(folder: Path, clock: Clock) -> None:
    folder.mkdir(parents=True)
    leftover = folder / ".spool-20261210T035900-123-1.log"
    leftover.write_bytes(b"from before the crash\n")
    old = (T - timedelta(minutes=5)).timestamp()
    os.utime(leftover, (old, old))
    (folder / ".DS_Store").write_bytes(b"not ours")
    target = folder / "elsewhere.log"
    target.write_bytes(b"secret\n")
    (folder / ".spool-link.log").symlink_to(target)  # never followed, never moved
    released = recover_spools(folder)
    assert released == [folder / "listener-20261210T0355Z-1.log"]
    assert released[0].read_bytes() == b"from before the crash\n"
    assert sorted(_hidden(folder)) == [".DS_Store", ".spool-link.log"]


def _dead_pid() -> int:
    """The process id of a program that has just ended."""
    done = subprocess.Popen([sys.executable, "-c", "pass"])
    done.wait()
    return done.pid


def test_a_hidden_file_of_a_listener_still_running_is_left_alone(folder: Path) -> None:
    """Block 7.1e review: a second listener (another port, the same inbox) would otherwise rename
    the first one's open file; it would be archived and deleted while still being written."""
    folder.mkdir(parents=True)
    alive = folder / f".spool-20261210T0400Z-{os.getppid()}-1.log"  # pytest's parent: running
    mine = folder / f".spool-20261210T0400Z-{os.getpid()}-1.log"
    dead = folder / f".spool-20261210T0400Z-{_dead_pid()}-1.log"
    for path in (alive, mine, dead):
        path.write_bytes(b"x\n")
    released = recover_spools(folder)
    assert [p.read_bytes() for p in released] == [b"x\n"]
    assert sorted(_hidden(folder)) == sorted([alive.name, mine.name])


def test_a_pid_of_zero_or_too_long_is_not_a_running_listener(folder: Path) -> None:
    folder.mkdir(parents=True)
    (folder / ".spool-20261210T0400Z-0-1.log").write_bytes(b"a\n")
    (folder / ".spool-20261210T0400Z-99999999999999999999-1.log").write_bytes(b"b\n")
    assert len(recover_spools(folder)) == 2


def test_recovering_a_folder_that_does_not_exist_is_nothing(tmp_path: Path) -> None:
    assert recover_spools(tmp_path / "missing") == []


def test_the_file_cap_must_hold_one_whole_record(folder: Path, clock: Clock) -> None:
    with pytest.raises(ValueError, match="whole record"):
        _spool(folder, clock, max_file=MAX_RECORD, max_record=MAX_RECORD)  # no room for the LF
    with pytest.raises(ValueError, match="whole record"):
        _spool(folder, clock, max_record=0)
    _spool(folder, clock, max_file=MAX_RECORD + 1)  # exactly enough


def test_the_cap_counts_the_line_end(folder: Path, clock: Clock) -> None:
    spool = _spool(folder, clock, max_file=9, max_record=4)
    spool.write(b"aaaa")  # 5 bytes with its LF
    spool.write(b"bbbb")  # 5 more would make 10, one past the cap: a new file
    spool.close()
    assert _visible(folder) == ["listener-20261210T0400Z-1.log", "listener-20261210T0400Z-2.log"]


def test_a_link_with_the_next_name_is_never_replaced(folder: Path, clock: Clock) -> None:
    folder.mkdir(parents=True)
    (folder / "listener-20261210T0400Z-1.log").symlink_to(folder / "nowhere")  # a broken link
    spool = _spool(folder, clock)
    spool.write(b"x")
    spool.close()
    assert (folder / "listener-20261210T0400Z-1.log").is_symlink()
    assert (folder / "listener-20261210T0400Z-2.log").read_bytes() == b"x\n"


def test_a_hidden_name_already_taken_is_skipped(folder: Path, clock: Clock) -> None:
    # Block 7.1c review: a file or link left at the next hidden name made every write fail.
    folder.mkdir(parents=True)
    victim = folder.parent / "victim"
    victim.write_bytes(b"keep")
    (folder / f".spool-20261210T0400Z-{os.getpid()}-1.log").symlink_to(victim)
    spool = _spool(folder, clock)
    spool.write(b"x")
    spool.close()
    assert victim.read_bytes() == b"keep"  # never written through the link
    assert (folder / "listener-20261210T0400Z-1.log").read_bytes() == b"x\n"


def test_no_free_hidden_name_is_an_os_error(
    folder: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hunter_killer.ingest.spool as spool_module

    monkeypatch.setattr(spool_module, "MAX_NAME_TRIES", 2)
    folder.mkdir(parents=True)
    for n in (1, 2):
        (folder / f".spool-20261210T0400Z-{os.getpid()}-{n}.log").write_bytes(b"")
    with pytest.raises(OSError, match="no free spool file name"):
        _spool(folder, clock).write(b"x")
