r"""The spool writer: syslog messages from the listener into inbox files. Phase 7, Block 7.1c.

Rules (docs/architecture.md, "The syslog listener"; docs/build-plan.md, Phase 7):

- **One message, one line.** `escape` drops one trailing line end (`\r\n`, `\n` or a NUL), then
  writes every other control byte (below 0x20 except tab, and 0x7F) as `#` and three octal
  digits, as rsyslog does: LF is `#012`, CR `#015`, NUL `#000`. A message can never become two
  lines, so a sender can't forge a second, fake log line. Every other byte is kept as sent; the
  splitter decodes UTF-8 later, as for every file.
- **The record cap** (`HK_MAX_RECORD_BYTES`) is checked after escaping: a longer line is cut to
  it, and `write` returns True so the listener can count it. An empty message is not written.
- **Hidden first, then renamed in.** Lines are appended to a hidden file,
  `<inbox>/NIX_SYSTEM/.spool-<minute>Z-<pid>-<n>.log`; the inbox walk skips names starting with
  `.`, so the watcher never reads a file still being written. `release` renames it with
  `os.replace` (atomic inside one folder) to `listener-<YYYYMMDDTHHMM>Z-<n>.log`, `<n>` being the
  first number not already taken, so nothing is overwritten. It happens when the file's UTC
  minute ends (`tick`, called by the listener every second, and every `write`), before a write
  would take the file past the file cap, and at `close`.
- **Leftovers** from a crash are released by `recover_spools` when the listener starts, named by
  their last-change minute. Symbolic links are never followed or moved. A hidden file whose name
  holds the process id of a program still running is left alone (block 7.1e review): another
  listener, on another port but the same inbox, may still be writing it.
- The hidden file is created new (`O_EXCL`), for this user only (mode 0600), and never through a
  symbolic link (`O_NOFOLLOW`): logs can hold secrets typed into the wrong prompt.

Writes are small and local, so they run on the listener's event loop; each line is flushed at
once, so a crash loses at most the line being written.
"""

import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

SPOOL_PREFIX = ".spool-"  # hidden: the inbox walk skips names starting with "."
NAME_PREFIX = "listener-"
SUFFIX = ".log"
MAX_NAME_TRIES = 1000  # hidden names tried before giving up (each try is one number up)
_LINE_ENDS = (b"\r\n", b"\n", b"\x00")  # one of these at the very end is dropped, longest first
# Every control byte but tab (0x09): 0x00 to 0x08, 0x0a to 0x1f, and DEL (0x7f). `rb"..."` is a
# bytes pattern, matched against bytes.
_CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
# O_NOFOLLOW is missing on Windows; 0 there leaves the flags unchanged (the SIEM runs on Linux).
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
# The hidden name's parts: minute, process id (at most 7 digits: Linux ids stay under 4,194,304)
# and number. fullmatch() must match the whole name.
_HIDDEN_NAME = re.compile(r"\.spool-\d{8}T\d{4}Z-(?P<pid>\d{1,7})-\d+\.log")


def _now() -> datetime:
    return datetime.now(UTC)


def escape(message: bytes) -> bytes:
    """One message as one line: see the module docstring."""
    for end in _LINE_ENDS:
        if message.endswith(end):
            message = message[: -len(end)]
            break  # only one
    # b"#%03o" % 10 is b"#012": the byte's number in octal, three digits.
    return _CONTROL.sub(lambda match: b"#%03o" % match.group()[0], message)


class Spool:
    """Appends messages to a hidden file in one inbox folder and renames it in when it is done."""

    def __init__(
        self,
        folder: Path,
        *,
        max_record_bytes: int,
        max_file_bytes: int,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        if max_record_bytes < 1 or max_file_bytes < max_record_bytes + 1:
            raise ValueError("the file cap must hold at least one whole record and its line end")
        self._folder = folder
        self._max_record = max_record_bytes
        self._max_file = max_file_bytes
        self._clock = clock
        self._file: BinaryIO | None = None  # None while no hidden file is open
        self._path: Path | None = None
        self._minute: datetime | None = None  # the UTC minute the open file belongs to
        self._size = 0
        self._opened = 0  # how many hidden files this spool has made: keeps their names apart

    def write(self, message: bytes) -> bool:
        """Append one message as one line. Returns True when it had to be cut to the record cap."""
        line = escape(message)
        if not line:
            return False
        cut = len(line) > self._max_record
        if cut:
            line = line[: self._max_record]
        self.tick()  # a new minute: the old file goes first
        if self._file is not None and self._size + len(line) + 1 > self._max_file:
            self.release()  # this line would take the file past the cap
        if self._file is None:
            self._open()
        assert self._file is not None  # _open always sets it; this tells mypy so
        self._file.write(line + b"\n")
        self._file.flush()  # to the operating system now: a crash loses at most this line
        self._size += len(line) + 1
        return cut

    def tick(self) -> Path | None:
        """Release the open file if its minute has ended; returns the new visible path, if any."""
        if self._file is not None and _minute(self._clock()) != self._minute:
            return self.release()
        return None

    def release(self) -> Path | None:
        """Close the hidden file and rename it into the inbox. None when nothing is open."""
        if self._file is None or self._path is None or self._minute is None:
            return None
        file, path, minute = self._file, self._path, self._minute
        # Forget the file before renaming it: if the rename fails (block 7.1d), the next write
        # opens a new hidden file instead of writing to this closed one, and this one is left for
        # recover_spools to release at the next start.
        self._file = self._path = self._minute = None
        self._size = 0
        file.close()
        visible = _free_name(self._folder, minute)
        os.replace(path, visible)
        return visible

    def close(self) -> None:
        """Release whatever is open (at shutdown)."""
        self.release()

    def _open(self) -> None:
        self._folder.mkdir(parents=True, exist_ok=True)
        minute = _minute(self._clock())
        # O_EXCL: fail if the name exists (a file or a link someone left there): never append to
        # someone else's file. Then the next number is tried (block 7.1c review: a name already
        # taken made every later message fail).
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | _NOFOLLOW
        for _ in range(MAX_NAME_TRIES):
            self._opened += 1
            path = self._folder / (
                f"{SPOOL_PREFIX}{minute:%Y%m%dT%H%M}Z-{os.getpid()}-{self._opened}{SUFFIX}"
            )
            try:
                fd = os.open(path, flags, 0o600)
                break
            except FileExistsError:
                continue
        else:  # the loop ran out without a break
            raise OSError(f"no free spool file name in {self._folder} after {MAX_NAME_TRIES} tries")
        self._file = os.fdopen(fd, "ab")
        self._path = path
        self._minute = minute
        self._size = 0


def recover_spools(folder: Path) -> list[Path]:
    """Rename hidden spool files left by a crash into the inbox; returns their new paths.

    Call it once when the listener starts, before it writes: a hidden file found then belongs to
    no running listener.
    """
    if not folder.is_dir():
        return []
    released = []
    for path in sorted(folder.iterdir()):
        name = path.name
        if not (name.startswith(SPOOL_PREFIX) and name.endswith(SUFFIX)):
            continue
        if path.is_symlink() or not path.is_file():  # is_symlink first: never follow a link
            continue
        if _still_written(name):
            continue
        changed = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
        visible = _free_name(folder, _minute(changed))
        os.replace(path, visible)
        released.append(visible)
    return released


def _still_written(name: str) -> bool:
    """True if the hidden file's name holds the id of a program that is still running."""
    match = _HIDDEN_NAME.fullmatch(name)
    if match is None or os.name != "posix":  # on Windows os.kill(pid, 0) would end the program
        return False
    pid = int(match["pid"])
    if pid < 1:  # 0 means "my whole process group" to os.kill: never a listener's id
        return False
    try:
        os.kill(pid, 0)  # signal 0 sends nothing: it only asks whether the program exists
    except ProcessLookupError:
        return False  # no such program: the file is a leftover
    except PermissionError:
        return True  # it exists, but belongs to another user
    return True


def _minute(when: datetime) -> datetime:
    """The UTC minute `when` falls in: 04:00:59 gives 04:00:00."""
    return when.astimezone(UTC).replace(second=0, microsecond=0)


def _free_name(folder: Path, minute: datetime) -> Path:
    """`listener-<minute>Z-<n>.log` with the first `n` (from 1) that no file has yet."""
    n = 1
    while True:
        candidate = folder / f"{NAME_PREFIX}{minute:%Y%m%dT%H%M}Z-{n}{SUFFIX}"
        if not os.path.lexists(candidate):  # lexists: a broken link counts as taken too
            return candidate
        n += 1
