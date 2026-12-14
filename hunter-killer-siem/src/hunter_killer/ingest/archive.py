r"""Move a file out of the inbox once it is done: to `archive/` (read) or `rejected/` (unreadable).

Rules (docs/architecture.md, "Archive" and "Rejected files"; build-plan.md, Block 6;
Don, 2026-12-10):

- **Archive name:** `<first 16 hex of the SHA-256 of the unzipped content>_<base name>.gz`. The
  name comes from the content, so two different files can't collide, and one log always gets one
  name whether it arrived plain or gzipped. A name already ending in `.gz` gets no second one.
- **Archive bytes:** the unzipped content is always gzipped again, with the gzip timestamp set to
  0 and no file name in the header, so one log also gives the *same bytes* however it arrived.
- **Rejected files** keep their bytes exactly as they arrived (a broken gzip has no unzipped
  content to rebuild), so their name uses the hash of the bytes on disk, with no `.gz` added.
- **Hostile names:** only the base name is used, never the folders in front of it, so a name like
  `../../x` can't leave the archive folder. The whole name is cut to fit in 255 bytes (the limit
  for one file name on macOS and Linux), never in the middle of a character.
- **Names that are not UTF-8** (P3-fix, Don 2026-12-11): Linux allows any bytes in a file name,
  and Python shows a byte that is not valid UTF-8 as a lone surrogate (`\udcff`), which the
  database can't store. `readable_name` writes each such byte as the text `\xff`, so every name
  this module makes is valid text. Before, such a name crashed the whole ingest pass.
- **Crash safety:** the new file is written under a temporary name *in the same folder*, flushed
  to disk, and then renamed into place with `os.replace`. A rename inside one folder is atomic:
  it either happened or it didn't, so a crash never leaves half a file under the real name. Only
  after that is the inbox file deleted. If anything fails, the temporary file is removed and the
  inbox file is left where it was, to be read again.

The runner (Block 9) calls `archive_file` only after `save_file` has committed the file's results,
and `reject_file` after `read_file` raised `FileRejected`. This module never reads log content.
"""

import gzip
import hashlib
import os
import tempfile
from collections.abc import Callable
from pathlib import Path, PurePath
from typing import BinaryIO

from hunter_killer.udm import LogType

HASH_HEX = 16  # how many hex characters of the SHA-256 go in front of the name
MAX_NAME_BYTES = 255  # longest single file name macOS and Linux allow
CHUNK_BYTES = 1 << 20  # copy rejected files 1 MiB at a time, so a huge one never fills memory
_GZ = ".gz"


def archive_name(content: bytes, original_name: str) -> str:
    """The archive file name for `content` that arrived as `original_name`.

    Example: archive_name(b"hello\\n", "auth.log") -> "5891b5b522d5df08_auth.log.gz"
    """
    stem = _base_name(original_name)
    # str.removesuffix drops ".gz" only if the name ends with it; we add it back once below.
    stem = stem.removesuffix(_GZ)
    return _content_name(hashlib.sha256(content).hexdigest(), stem, _GZ)


def archive_file(
    inbox_path: Path,
    content: bytes,
    *,
    archive_dir: Path,
    log_type: LogType,
) -> Path:
    """Gzip `content` into `archive_dir/<log type>/`, then delete `inbox_path`; return the new path.

    `content` is the file's unzipped bytes, as `read_file` returned them.
    """
    folder = archive_dir / log_type.value
    folder.mkdir(parents=True, exist_ok=True)  # make it (and its parents) if missing; fine if there
    name = archive_name(content, inbox_path.name)

    def fill(out: BinaryIO) -> str:
        # `with` opens something and closes it again at the end of the block, even after an
        # error. filename="" and mtime=0 keep the name and time out of the gzip header.
        with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as packed:
            packed.write(content)
        return name

    final = _write_then_rename(folder, fill)
    inbox_path.unlink()  # only now, when the archive copy is safely in place
    return final


def reject_file(inbox_path: Path, *, rejected_dir: Path, log_type: LogType) -> Path:
    """Move `inbox_path` unchanged into `rejected_dir/<log type>/`; return the new path."""
    folder = rejected_dir / log_type.value
    folder.mkdir(parents=True, exist_ok=True)

    def fill(out: BinaryIO) -> str:
        # Copy in chunks and hash as we go: the file may be far over the size cap, which is
        # often why it was rejected, so it must never be read into memory all at once.
        digest = hashlib.sha256()
        with inbox_path.open("rb") as source:
            # `iter(f, b"")` calls f again and again until it returns b"" (the end of the file).
            for chunk in iter(lambda: source.read(CHUNK_BYTES), b""):
                digest.update(chunk)
                out.write(chunk)
        return _content_name(digest.hexdigest(), _base_name(inbox_path.name), "")

    final = _write_then_rename(folder, fill)
    inbox_path.unlink()
    return final


def readable_name(name: str) -> str:
    r"""`name` as valid text: each byte that is not UTF-8 becomes the four characters `\xff`.

    `os.fsencode` gives back the bytes the disk holds; decoding them with "backslashreplace"
    writes every bad byte as a visible escape. A lone surrogate that did not come from the disk
    (only possible if code builds one) is kept as its own bytes ("surrogatepass") the same way.
    """
    try:
        raw = os.fsencode(name)
    except UnicodeEncodeError:
        raw = name.encode("utf-8", "surrogatepass")
    return raw.decode("utf-8", "backslashreplace")


def _base_name(original_name: str) -> str:
    """The last part of a path as valid text, refusing one that names no file ("", ".", "..")."""
    base = PurePath(original_name).name  # PurePath only reads the text; it never touches the disk
    if base in ("", ".", ".."):
        raise ValueError(f"{original_name!r} has no usable file name")
    return readable_name(base)


def _content_name(hex_digest: str, stem: str, suffix: str) -> str:
    """`<16 hex>_<stem><suffix>`, with the stem cut so the whole name fits in MAX_NAME_BYTES."""
    prefix = f"{hex_digest[:HASH_HEX]}_"
    budget = MAX_NAME_BYTES - len(prefix) - len(suffix)  # both are plain ASCII: 1 byte a letter
    return f"{prefix}{_cut(stem, budget)}{suffix}"


def _cut(text: str, max_bytes: int) -> str:
    """`text` cut to at most `max_bytes` bytes of UTF-8, never leaving half a character at the end.

    `text` is always valid text here (`readable_name` made it so). A UTF-8 character is 1 to 4
    bytes; after a cut by bytes only the last character can be broken, and decoding with
    "ignore" drops exactly those leftover bytes.
    """
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", "ignore")


def _write_then_rename(folder: Path, fill: Callable[[BinaryIO], str]) -> Path:
    """Write through `fill` to a temporary file in `folder`, then rename it to the name it returns.

    `fill` is a function passed in as a value: it writes the bytes and says what the final
    name is (for a rejected file, the name is only known after reading it all).
    """
    # mkstemp makes a new file with a unique name that no other process can have, readable only
    # by this user. It starts with "." so tools that list the folder skip it.
    handle, temp_name = tempfile.mkstemp(prefix=".tmp-", dir=folder)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(handle, "wb") as out:
            name = fill(out)
            out.flush()
            os.fsync(out.fileno())  # ask the disk to really store it before the rename
        final = folder / name
        os.replace(temp_path, final)  # atomic; replaces an older copy of the same log
    except BaseException:
        # BaseException also covers Ctrl+C. Whatever happened, remove the half-done file and
        # let the error carry on up: the inbox file is untouched and will be read again.
        temp_path.unlink(missing_ok=True)
        raise
    return final
