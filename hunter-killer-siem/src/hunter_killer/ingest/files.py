"""`read_file`: read one inbox file safely, unzipping it if it is a gzip.

- Gzip is spotted by the file's first two bytes (`1f 8b`), never by a `.gz` name: a name is
  only a claim (Don, 2026-12-08).
- The size cap is checked while reading, after unzipping. Reading stops as soon as the cap is
  passed, so a small gzip that unpacks to gigabytes (a "gzip bomb") is never unpacked in full.
- An oversize file or broken gzip raises `FileRejected`; the runner (Block 9) moves the file to
  `rejected/` and stores a rejected run with the reason.
- Any other `OSError` (missing file, a folder, no permission) is passed through unchanged. That
  is not the file's fault, so the file must not be filed under `rejected/`.
- **Only regular files** (P3-fix, Don 2026-12-11): the file is opened without waiting
  (`O_NONBLOCK`) and checked with `fstat` once open. A named pipe, socket or device raises
  `NotRegularFile`, an `OSError`. Before, opening a named pipe waited forever for a writer and
  froze `ingest` and `watch`.
- It returns bytes and does not decode, split, move or archive: the splitters (Blocks 4-5) and
  the archive (Block 6) do those. The caller passes the cap in bytes (`max_file_mb * 1_048_576`).
"""

import gzip
import os
import stat
import zlib
from dataclasses import dataclass
from io import BufferedIOBase
from pathlib import Path

GZIP_MAGIC = b"\x1f\x8b"  # the first two bytes of every gzip file
CHUNK_BYTES = 1 << 20  # read 1 MiB at a time: `1 << 20` is 2 to the power 20

# The three ways Python's gzip reader reports a broken file. Named one by one, never as
# `OSError`: gzip.BadGzipFile is a kind of OSError, and so is "file not found".
_BROKEN_GZIP = (gzip.BadGzipFile, EOFError, zlib.error)


class NotRegularFile(OSError):
    """The path is a named pipe, socket or device, not a file that holds bytes. Never read."""


class FileRejected(Exception):
    """This file can't be read as a log file. `reason` says why, for the rejected run."""

    def __init__(self, reason: str) -> None:
        if not isinstance(reason, str):
            raise TypeError(f"reason must be text, got {type(reason).__name__}")
        if not reason.strip():
            raise ValueError("a FileRejected needs a reason")
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class FileData:
    """A file's bytes (unzipped) and whether the file on disk was a gzip."""

    data: bytes
    gzipped: bool  # the archive (Block 6) keeps an already-gzipped file as it is


def read_file(path: Path, max_bytes: int) -> FileData:
    """Read `path`, unzipping a gzip, and refuse it if it holds more than `max_bytes`."""
    if max_bytes < 1:
        raise ValueError(f"max_bytes must be at least 1, got {max_bytes}")
    with _open_regular(path) as raw:  # bytes, with no decoding
        gzipped = raw.read(len(GZIP_MAGIC)) == GZIP_MAGIC
        raw.seek(0)  # back to the start: the magic bytes are part of the gzip
        if not gzipped:
            return FileData(data=_read_capped(raw, max_bytes), gzipped=False)
        try:
            with gzip.GzipFile(fileobj=raw) as unzipped:
                data = _read_capped(unzipped, max_bytes)
        except _BROKEN_GZIP as error:
            # `from error` keeps the original exception as __cause__, for debugging.
            raise FileRejected(f"broken gzip: {error}") from error
    return FileData(data=data, gzipped=True)


def _open_regular(path: Path) -> BufferedIOBase:
    """Open `path` for reading bytes, only if it is a regular file; never wait to open it.

    `os.open` with O_NONBLOCK returns at once even for a named pipe (a plain open would wait for
    a writer). `os.fstat` then asks about the file that is OPEN, so a file swapped for a pipe
    between a check and the open is still caught. `os.fdopen` wraps the number in a Python file.
    """
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise NotRegularFile(f"{path} is not a regular file")
        # A regular file ignores O_NONBLOCK, so reads behave as usual.
        handle: BufferedIOBase = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)  # never leak the open file number, whatever went wrong
        raise
    return handle


def _read_capped(stream: BufferedIOBase, max_bytes: int) -> bytes:
    """Read `stream` to its end one piece at a time; stop once it passes `max_bytes`."""
    data = bytearray()  # a bytearray can grow in place; bytes can't
    # `:=` reads a piece and tests it in one step; an empty piece (b"") means the end.
    while piece := stream.read(CHUNK_BYTES):
        data += piece
        if len(data) > max_bytes:
            raise FileRejected(
                f"file is larger than {max_bytes} bytes after unzipping (HK_MAX_FILE_MB)"
            )
    return bytes(data)
