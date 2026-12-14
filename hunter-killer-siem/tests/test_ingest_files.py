"""Tests for `ingest.files.read_file`: Phase 3, Block 3.

`read_file(path, max_bytes)` reads one inbox file and returns its bytes, unzipped if it is a gzip.
Gzip is spotted by the first two bytes, never by the name. Reading stops as soon as the cap is
passed, so a small gzip that unpacks to gigabytes is refused without being unpacked.
A file over the cap or with broken gzip raises `FileRejected`; any other `OSError` (a missing
file, a folder) is passed through for the runner.
"""

import dataclasses
import gzip
import tracemalloc
import zlib
from pathlib import Path
from typing import Any

import pytest

from hunter_killer.ingest import FileData, FileRejected, NotRegularFile, read_file
from hunter_killer.ingest.files import CHUNK_BYTES, GZIP_MAGIC

LINES = b"line one\nline two\n"
MIB = 1 << 20


def _write(tmp_path: Path, name: str, content: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(content)
    return path


# --- files that are read ---------------------------------------------------------------------


def test_a_plain_file_is_read_as_it_is(tmp_path: Path) -> None:
    path = _write(tmp_path, "auth.log", LINES)
    assert read_file(path, max_bytes=MIB) == FileData(data=LINES, gzipped=False)


def test_a_gzip_file_is_unzipped(tmp_path: Path) -> None:
    path = _write(tmp_path, "auth.log.gz", gzip.compress(LINES))
    assert read_file(path, max_bytes=MIB) == FileData(data=LINES, gzipped=True)


def test_a_gzip_with_a_plain_name_is_still_unzipped(tmp_path: Path) -> None:
    # The name is only a claim; the first two bytes decide.
    path = _write(tmp_path, "auth.log", gzip.compress(LINES))
    assert read_file(path, max_bytes=MIB) == FileData(data=LINES, gzipped=True)


def test_a_plain_file_with_a_gz_name_is_read_as_plain(tmp_path: Path) -> None:
    path = _write(tmp_path, "auth.log.gz", LINES)
    assert read_file(path, max_bytes=MIB) == FileData(data=LINES, gzipped=False)


def test_the_magic_bytes_are_1f_8b() -> None:
    assert GZIP_MAGIC == b"\x1f\x8b"


def test_an_empty_file_gives_no_bytes(tmp_path: Path) -> None:
    path = _write(tmp_path, "empty.log", b"")
    assert read_file(path, max_bytes=MIB) == FileData(data=b"", gzipped=False)


def test_an_empty_gzip_gives_no_bytes(tmp_path: Path) -> None:
    path = _write(tmp_path, "empty.log.gz", gzip.compress(b""))
    assert read_file(path, max_bytes=MIB) == FileData(data=b"", gzipped=True)


def test_a_file_holding_only_the_first_magic_byte_is_plain(tmp_path: Path) -> None:
    path = _write(tmp_path, "one.log", b"\x1f")
    assert read_file(path, max_bytes=MIB) == FileData(data=b"\x1f", gzipped=False)


def test_two_gzips_joined_together_are_read_as_one(tmp_path: Path) -> None:
    # `cat a.gz b.gz > both.gz` is a valid gzip; logrotate setups can make these.
    path = _write(tmp_path, "both.gz", gzip.compress(LINES) + gzip.compress(b"line three\n"))
    assert read_file(path, max_bytes=MIB).data == LINES + b"line three\n"


def test_padding_zeros_after_a_gzip_are_allowed(tmp_path: Path) -> None:
    path = _write(tmp_path, "padded.gz", gzip.compress(LINES) + b"\x00" * 8)
    assert read_file(path, max_bytes=MIB).data == LINES


@pytest.mark.parametrize("zipped", [False, True])
def test_a_file_bigger_than_one_piece_is_read_whole(tmp_path: Path, zipped: bool) -> None:
    # 3.5 pieces: proves the read loop goes round, not just once.
    content = bytes(range(256)) * (CHUNK_BYTES * 7 // 2 // 256)
    path = _write(tmp_path, "big.log", gzip.compress(content) if zipped else content)
    assert read_file(path, max_bytes=4 * MIB) == FileData(data=content, gzipped=zipped)


# --- the size cap ----------------------------------------------------------------------------


@pytest.mark.parametrize("zipped", [False, True])
def test_exactly_the_cap_is_allowed(tmp_path: Path, zipped: bool) -> None:
    content = b"x" * 1000
    path = _write(tmp_path, "cap.log", gzip.compress(content) if zipped else content)
    assert read_file(path, max_bytes=1000).data == content


@pytest.mark.parametrize("zipped", [False, True])
def test_one_byte_over_the_cap_is_rejected(tmp_path: Path, zipped: bool) -> None:
    content = b"x" * 1001
    path = _write(tmp_path, "over.log", gzip.compress(content) if zipped else content)
    with pytest.raises(FileRejected) as caught:
        read_file(path, max_bytes=1000)
    assert caught.value.reason == (
        "file is larger than 1000 bytes after unzipping (HK_MAX_FILE_MB)"
    )


def test_a_gzip_bomb_is_refused_without_unpacking_it(tmp_path: Path) -> None:
    # 64 MiB of zeros squeezes into about 64 KB. A reader that unpacks it all and only then
    # checks the size would still refuse it, so the proof is the memory used, not the refusal.
    path = _write(tmp_path, "bomb.log.gz", gzip.compress(b"\x00" * (64 * MIB)))
    tracemalloc.start()
    try:
        with pytest.raises(FileRejected, match="larger than 1048576 bytes"):
            read_file(path, max_bytes=MIB)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 8 * MIB


@pytest.mark.parametrize("max_bytes", [0, -1])
def test_a_cap_below_one_byte_is_a_caller_bug(tmp_path: Path, max_bytes: int) -> None:
    path = _write(tmp_path, "auth.log", LINES)
    with pytest.raises(ValueError, match="max_bytes must be at least 1"):
        read_file(path, max_bytes=max_bytes)


# --- broken gzip -----------------------------------------------------------------------------

_GOOD = gzip.compress(LINES)
_HEADER = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff"  # a valid 10-byte gzip header


@pytest.mark.parametrize(
    ("content", "cause"),
    [
        pytest.param(_GOOD[: len(_GOOD) // 2], EOFError, id="cut in half"),
        pytest.param(b"\x1f\x8b", EOFError, id="only the magic bytes"),
        pytest.param(b"\x1f\x8b" + b"not gzip at all" * 3, gzip.BadGzipFile, id="magic + garbage"),
        pytest.param(
            _GOOD[:-8] + bytes([_GOOD[-8] ^ 0xFF]) + _GOOD[-7:], gzip.BadGzipFile, id="bad CRC"
        ),
        pytest.param(_GOOD + b"garbage after", gzip.BadGzipFile, id="trailing garbage"),
        pytest.param(_HEADER + b"\x07" + b"\x00" * 20, zlib.error, id="invalid block type"),
    ],
)
def test_broken_gzip_is_rejected(tmp_path: Path, content: bytes, cause: type) -> None:
    path = _write(tmp_path, "broken.log.gz", content)
    with pytest.raises(FileRejected) as caught:
        read_file(path, max_bytes=MIB)
    assert caught.value.reason.startswith("broken gzip: ")
    # Each of the three gzip failures is caught by name; `from error` keeps the original.
    assert type(caught.value.__cause__) is cause


# --- problems that are not the file's fault pass through -------------------------------------


def test_a_missing_file_is_not_a_rejected_file(tmp_path: Path) -> None:
    # gzip.BadGzipFile is an OSError, so `except OSError` would wrongly turn this into "rejected".
    with pytest.raises(FileNotFoundError):
        read_file(tmp_path / "gone.log", max_bytes=MIB)


def test_a_folder_is_not_a_rejected_file(tmp_path: Path) -> None:
    # Since P3-fix the open checks for a regular file first: an OSError, never FileRejected.
    with pytest.raises(NotRegularFile, match="is not a regular file"):
        read_file(tmp_path, max_bytes=MIB)


def test_a_disk_error_while_unzipping_is_not_a_rejected_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The open happens before the `try`, so the missing-file test can't see what the `except`
    # catches. This read fails *inside* it, the way a failing disk would.
    class _FailingGzip:
        def __init__(self, fileobj: object) -> None:
            pass

        def __enter__(self) -> "_FailingGzip":
            return self

        def __exit__(self, *exc: object) -> None:
            pass

        def read(self, size: int) -> bytes:
            raise OSError(5, "Input/output error")

    monkeypatch.setattr(gzip, "GzipFile", _FailingGzip)
    path = _write(tmp_path, "auth.log.gz", gzip.compress(LINES))
    with pytest.raises(OSError, match="Input/output error"):
        read_file(path, max_bytes=MIB)


# --- FileRejected and FileData ---------------------------------------------------------------


def test_file_rejected_keeps_its_reason_as_the_message() -> None:
    error = FileRejected("broken gzip: CRC check failed")
    assert error.reason == "broken gzip: CRC check failed"
    assert str(error) == "broken gzip: CRC check failed"


def test_file_rejected_is_not_an_os_error() -> None:
    # The runner must tell "bad file" (move to rejected/) from "can't open it" (leave it).
    assert issubclass(FileRejected, Exception)
    assert not issubclass(FileRejected, OSError)


@pytest.mark.parametrize("reason", ["", "   "])
def test_file_rejected_needs_a_reason(reason: str) -> None:
    with pytest.raises(ValueError, match="a FileRejected needs a reason"):
        FileRejected(reason)


@pytest.mark.parametrize("reason", [None, 42])
def test_file_rejected_reason_must_be_text(reason: Any) -> None:
    with pytest.raises(TypeError, match="reason must be text"):
        FileRejected(reason)


def test_file_data_cannot_be_changed() -> None:
    data = FileData(data=LINES, gzipped=False)
    with pytest.raises(dataclasses.FrozenInstanceError):
        data.gzipped = True  # type: ignore[misc]
