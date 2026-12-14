"""Reading a context file safely: Phase 8 (shared by GeoIP, Block 8.1b, and assets, Block 8.2a).

A context file is named by a setting, so it could be anything: a folder, a device, a named pipe, a
huge file. `read_capped` opens it once, checks that one open file, and reads at most the cap.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path


class ContextFileError(Exception):
    """A context file could not be used. The message names the file and the reason."""


def read_capped(path: Path, max_bytes: int, error: type[ContextFileError]) -> bytes:
    """The bytes of the regular file at `path`, at most `max_bytes`; else `error`, with why."""
    try:
        # One open, then every check on that same open file (fstat), so the file can't be swapped
        # between the check and the read. O_NONBLOCK: opening a named pipe for reading would
        # otherwise wait until something writes to it, and hang the SIEM at start. For a regular
        # file the flag changes nothing. (Windows has no such flag, and no named pipes in folders.)
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise error(f"{path} is not a regular file")
            if info.st_size > max_bytes:
                raise error(f"{path} is {info.st_size:,} bytes, larger than {max_bytes:,} bytes")
            # Read one byte more than the cap: a file that grew after fstat is still caught.
            data = handle.read(max_bytes + 1)
    except FileNotFoundError:
        raise error(f"{path}: no such file") from None
    except IsADirectoryError:
        raise error(f"{path} is not a regular file") from None
    except OSError as exc:
        raise error(f"{path} can't be read: {exc.strerror or exc}") from None
    if len(data) > max_bytes:
        raise error(f"{path} grew larger than {max_bytes:,} bytes while it was read")
    return data
