"""Tests for `ingest.archive`: Phase 3, Block 6.

After a file's results are saved, the runner moves it out of the inbox (docs/architecture.md,
"Archive" and "Rejected files"; build-plan.md, Block 6; Don, 2026-12-10):

- `archive_name(content, original_name)`: first 16 hex of the SHA-256 of the unzipped content,
  "_", the base name, ".gz" (no second ".gz"); cut to fit in 255 bytes on a whole character.
- `archive_file(...)`: always gzips the unzipped content again, timestamp 0, so one log gives the
  same archive bytes however it arrived; written to a temporary name, renamed into place with
  `os.replace`, then the inbox file is deleted.
- `reject_file(...)`: the same into `rejected/`, not gzipped, named by the hash of the bytes
  on disk.
"""

import gzip
import hashlib
import os
from pathlib import Path

import pytest

from hunter_killer.ingest import archive as archive_module
from hunter_killer.ingest import archive_file, archive_name, reject_file
from hunter_killer.udm import LogType

HELLO = b"hello\n"
HELLO_HASH = "5891b5b522d5df08"  # first 16 hex of sha256(b"hello\n"), worked out by hand


def _sha16(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


@pytest.fixture
def dirs(tmp_path: Path) -> tuple[Path, Path, Path]:
    """inbox/NIX_SYSTEM, archive and rejected folders in a fresh temporary folder."""
    inbox = tmp_path / "inbox" / "NIX_SYSTEM"
    inbox.mkdir(parents=True)
    return inbox, tmp_path / "archive", tmp_path / "rejected"


def _only_files(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir())


# --- archive_name -------------------------------------------------------------------------------


def test_name_is_hash_underscore_name_gz() -> None:
    assert archive_name(HELLO, "auth.log") == f"{HELLO_HASH}_auth.log.gz"


def test_name_hash_matches_hashlib() -> None:
    data = b"x" * 1000
    assert archive_name(data, "a.log") == f"{_sha16(data)}_a.log.gz"


def test_name_already_ending_in_gz_gets_no_second_gz() -> None:
    assert archive_name(HELLO, "x.json.gz") == f"{HELLO_HASH}_x.json.gz"


def test_name_ending_in_capital_gz_gets_lower_gz_added() -> None:
    # Only the exact ".gz" ending counts; ".GZ" is kept as part of the name.
    assert archive_name(HELLO, "x.GZ") == f"{HELLO_HASH}_x.GZ.gz"


def test_different_content_gives_different_name() -> None:
    assert archive_name(b"a", "f.log") != archive_name(b"b", "f.log")


@pytest.mark.parametrize(
    ("given", "base"),
    [
        ("../../etc/passwd", "passwd"),
        ("/abs/path/auth.log", "auth.log"),
        ("AWSLogs/123/CloudTrail/x.json.gz", "x.json"),
    ],
)
def test_only_the_base_name_is_used(given: str, base: str) -> None:
    assert archive_name(HELLO, given) == f"{HELLO_HASH}_{base}.gz"


@pytest.mark.parametrize("bad", ["", ".", "..", "a/..", "/"])
def test_name_with_no_usable_base_is_refused(bad: str) -> None:
    with pytest.raises(ValueError, match="has no usable file name"):
        archive_name(HELLO, bad)


def test_long_name_is_cut_to_255_bytes() -> None:
    name = archive_name(HELLO, "a" * 400 + ".log")
    assert len(name.encode()) == 255
    assert name.startswith(f"{HELLO_HASH}_aaa")
    assert name.endswith("a.gz")


def test_long_gz_name_keeps_its_gz_ending_after_cutting() -> None:
    name = archive_name(HELLO, "b" * 400 + ".gz")
    assert len(name.encode()) == 255
    assert name.endswith("b.gz")
    assert not name.endswith(".gz.gz")


def test_cut_never_splits_a_character() -> None:
    # "\u00e9" is 2 bytes in UTF-8. Cutting at an odd byte would leave half a character.
    for extra in range(4):
        name = archive_name(HELLO, "x" * extra + "\u00e9" * 300)
        encoded = name.encode("utf-8")  # raises if half a character (a surrogate) were left
        assert len(encoded) <= 255
        assert len(encoded) >= 254  # cut no more than needed


def test_short_name_is_not_cut() -> None:
    name = "\u00e9" * 10 + ".log"
    assert archive_name(HELLO, name) == f"{HELLO_HASH}_{name}.gz"


# --- archive_file -------------------------------------------------------------------------------


def test_archive_moves_file_gzipped(dirs: tuple[Path, Path, Path]) -> None:
    inbox, archive, _ = dirs
    src = inbox / "auth.log"
    src.write_bytes(HELLO)
    final = archive_file(src, HELLO, archive_dir=archive, log_type=LogType.NIX_SYSTEM)
    assert final == archive / "NIX_SYSTEM" / f"{HELLO_HASH}_auth.log.gz"
    assert gzip.decompress(final.read_bytes()) == HELLO
    assert not src.exists()
    assert _only_files(archive / "NIX_SYSTEM") == [final.name]  # no temporary file left


def test_plain_and_gzipped_arrival_give_identical_archives(tmp_path: Path) -> None:
    # The same log zipped by someone else carries a different timestamp in its header; the
    # archive is built from the content, so both arrivals give the same name AND the same bytes.
    finals = []
    for i, raw in enumerate([HELLO, gzip.compress(HELLO, mtime=1_700_000_000)]):
        inbox = tmp_path / f"in{i}"
        inbox.mkdir()
        src = inbox / "auth.log"
        src.write_bytes(raw)
        finals.append(
            archive_file(src, HELLO, archive_dir=tmp_path / f"arc{i}", log_type=LogType.NIX_SYSTEM)
        )
    assert finals[0].name == finals[1].name
    assert finals[0].read_bytes() == finals[1].read_bytes()


def test_archive_bytes_hold_no_timestamp_or_name(dirs: tuple[Path, Path, Path]) -> None:
    inbox, archive, _ = dirs
    src = inbox / "auth.log"
    src.write_bytes(HELLO)
    data = archive_file(src, HELLO, archive_dir=archive, log_type=LogType.NIX_SYSTEM).read_bytes()
    assert data[4:8] == b"\x00\x00\x00\x00"  # gzip header bytes 4-7: the timestamp
    assert data[3] & 0x08 == 0  # flag bit 3: a file name is stored in the header


def test_archive_of_same_log_twice_overwrites_with_same_bytes(
    dirs: tuple[Path, Path, Path],
) -> None:
    inbox, archive, _ = dirs
    for _ in range(2):
        src = inbox / "auth.log"
        src.write_bytes(HELLO)
        final = archive_file(src, HELLO, archive_dir=archive, log_type=LogType.NIX_SYSTEM)
    assert _only_files(archive / "NIX_SYSTEM") == [final.name]
    assert gzip.decompress(final.read_bytes()) == HELLO


def test_archive_folder_per_log_type(dirs: tuple[Path, Path, Path]) -> None:
    inbox, archive, _ = dirs
    src = inbox / "x.json"
    src.write_bytes(b"{}")
    final = archive_file(src, b"{}", archive_dir=archive, log_type=LogType.AWS_CLOUDTRAIL)
    assert final.parent == archive / "AWS_CLOUDTRAIL"


def test_failed_write_leaves_inbox_file_and_no_temp(
    dirs: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    inbox, archive, _ = dirs
    src = inbox / "auth.log"
    src.write_bytes(HELLO)

    def broken_replace(a: object, b: object) -> None:
        raise OSError("disk full (test)")

    monkeypatch.setattr(archive_module.os, "replace", broken_replace)
    with pytest.raises(OSError, match="disk full"):
        archive_file(src, HELLO, archive_dir=archive, log_type=LogType.NIX_SYSTEM)
    assert src.read_bytes() == HELLO  # the log is still safe in the inbox
    assert _only_files(archive / "NIX_SYSTEM") == []  # the half-done temporary file is gone


def test_inbox_file_deleted_only_after_rename(
    dirs: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    inbox, archive, _ = dirs
    src = inbox / "auth.log"
    src.write_bytes(HELLO)
    real_replace = os.replace
    seen: list[bool] = []

    def watching_replace(a: str, b: str) -> None:
        seen.append(src.exists())
        real_replace(a, b)

    monkeypatch.setattr(archive_module.os, "replace", watching_replace)
    archive_file(src, HELLO, archive_dir=archive, log_type=LogType.NIX_SYSTEM)
    assert seen == [True]


# --- reject_file --------------------------------------------------------------------------------


def test_reject_moves_bytes_as_they_are(dirs: tuple[Path, Path, Path]) -> None:
    inbox, _, rejected = dirs
    broken = b"\x1f\x8bnot really gzip"
    src = inbox / "bad.log.gz"
    src.write_bytes(broken)
    final = reject_file(src, rejected_dir=rejected, log_type=LogType.NIX_SYSTEM)
    assert final == rejected / "NIX_SYSTEM" / f"{_sha16(broken)}_bad.log.gz"
    assert final.read_bytes() == broken
    assert not src.exists()
    assert _only_files(rejected / "NIX_SYSTEM") == [final.name]


def test_reject_adds_no_gz(dirs: tuple[Path, Path, Path]) -> None:
    inbox, _, rejected = dirs
    src = inbox / "huge.log"
    src.write_bytes(HELLO)
    final = reject_file(src, rejected_dir=rejected, log_type=LogType.NIX_SYSTEM)
    assert final.name == f"{HELLO_HASH}_huge.log"


def test_reject_hashes_a_file_bigger_than_one_chunk(dirs: tuple[Path, Path, Path]) -> None:
    inbox, _, rejected = dirs
    data = os.urandom(3 * archive_module.CHUNK_BYTES + 17)
    src = inbox / "big.log"
    src.write_bytes(data)
    final = reject_file(src, rejected_dir=rejected, log_type=LogType.NIX_SYSTEM)
    assert final.name == f"{_sha16(data)}_big.log"
    assert final.read_bytes() == data


def test_reject_long_name_fits_255_bytes(dirs: tuple[Path, Path, Path]) -> None:
    inbox, _, rejected = dirs
    src = inbox / ("r" * 250)
    src.write_bytes(HELLO)
    final = reject_file(src, rejected_dir=rejected, log_type=LogType.NIX_SYSTEM)
    assert len(final.name.encode()) == 255


def test_failed_reject_leaves_inbox_file_and_no_temp(
    dirs: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    inbox, _, rejected = dirs
    src = inbox / "bad.log"
    src.write_bytes(HELLO)

    def broken_replace(a: object, b: object) -> None:
        raise OSError("disk full (test)")

    monkeypatch.setattr(archive_module.os, "replace", broken_replace)
    with pytest.raises(OSError, match="disk full"):
        reject_file(src, rejected_dir=rejected, log_type=LogType.NIX_SYSTEM)
    assert src.read_bytes() == HELLO
    assert _only_files(rejected / "NIX_SYSTEM") == []
