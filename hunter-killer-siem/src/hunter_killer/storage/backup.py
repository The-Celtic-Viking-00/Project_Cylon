"""Backups: one consistent copy of the whole database, kept for a week. Phase 8, Block 8.4.

Rules: docs/architecture.md, "Backups (Phase 8)".

- DuckDB's `EXPORT DATABASE` writes every table as a Parquet file (a compact column file format)
  plus two SQL files that rebuild them (`schema.sql`, `load.sql`). It reads one consistent snapshot,
  which copying the open `.duckdb` file would not.
- It writes into `.tmp-hk-<UTC time>` and that folder is renamed to `hk-<UTC time>` only once it is
  complete, so a folder named `hk-...` is always a whole backup. A rename inside one folder is
  atomic: it happens all at once or not at all.
- Then only the newest `HK_BACKUP_KEEP` `hk-...` folders are kept. Old ones are deleted only after
  a new one succeeded, and nothing else is ever deleted: only real folders (never a link) whose
  name is exactly `hk-` + 8 digits + `T` + 6 digits + `Z`. The names sort by time, so the newest
  are the last.
- The backup folder holds every stored log. A folder `backup` creates is made readable by its owner
  only; one that already exists is never changed (P8-fix: `HK_BACKUP_DIR=/tmp` must not lock
  everyone else out), and a warning says so if others can read it.
- `serve` asks `due()` first and backs up only when the newest backup is a day old or more, so
  restarts can't push a week of daily backups out (P8-fix). `hunter-killer backup` always writes
  one.
- `restore()` imports a backup into a NEW database file with SQL limited to the backup folder:
  `IMPORT DATABASE` runs the folder's `schema.sql` and `load.sql`, and a tampered copy could hold
  any SQL (P8-fix).
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import stat
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb

from hunter_killer.config import Settings
from hunter_killer.storage.connection import StorageError

log = logging.getLogger(__name__)

# re.ASCII: \d means 0-9 only (not other scripts' digits). Used with fullmatch: the whole name.
BACKUP_NAME = re.compile(r"hk-\d{8}T\d{6}Z", re.ASCII)
_TEMP_PREFIX = ".tmp-"
_PRIVATE = 0o700  # rwx for the owner, nothing for anyone else
_NAME_TIME = "hk-%Y%m%dT%H%M%SZ"  # strftime/strptime codes: year, month, day, T, hour, min, sec


class BackupError(StorageError):
    """The backup could not be written. Nothing was deleted; the message says why."""


@dataclass(frozen=True, slots=True)
class BackupResult:
    """What one `backup` wrote and deleted."""

    folder: Path  # the new backup
    events: int  # events in it
    removed: tuple[Path, ...]  # older backups deleted
    failures: int  # older backups that could not be deleted, or 1 if the folder can't be listed


def backup(con: duckdb.DuckDBPyConnection, settings: Settings, *, now: datetime) -> BackupResult:
    """Write a new backup, then keep only the newest `backup_keep`; see the module docstring.

    `con` must come from `connect(..., backup_dir=settings.backup_dir)`, or DuckDB refuses to
    write the files.
    """
    if now.tzinfo is None:
        raise ValueError("now must carry a time zone")
    folder = settings.backup_dir.resolve()
    _make_private(folder)
    name = now.astimezone(UTC).strftime(_NAME_TIME)
    final = folder / name
    if final.exists() or final.is_symlink():
        raise BackupError(f"{final} already exists; wait a second and run backup again")
    _remove_half_done(folder)
    temp = folder / f"{_TEMP_PREFIX}{name}"
    row = con.execute("SELECT count(*) FROM events").fetchone()
    events = int(row[0]) if row is not None else 0
    try:
        # DuckDB takes no `?` value in EXPORT, so the path goes into the text. It is our own
        # setting (not log text), and a ' inside it is doubled, which is how SQL writes a quote
        # inside a quoted string.
        quoted = str(temp).replace("'", "''")
        con.execute(f"EXPORT DATABASE '{quoted}' (FORMAT parquet)")
        os.rename(temp, final)
    except (duckdb.Error, OSError) as exc:
        shutil.rmtree(temp, ignore_errors=True)  # never leave half a backup behind
        message = str(exc).partition("\n")[0]
        raise BackupError(f"backup to {final} failed, nothing was deleted: {message}") from exc
    removed, failures = _keep_newest(folder, settings.backup_keep)
    return BackupResult(folder=final, events=events, removed=removed, failures=failures)


def due(settings: Settings, *, now: datetime, every: timedelta) -> bool:
    """True when `serve` should back up: no backup yet, or the newest is `every` old or more.

    The time is read from the newest backup's name (its UTC start). A newest backup dated after
    `now` (the clock went back) is not due: a new one would sort before it and be the first to go.
    """
    if now.tzinfo is None:
        raise ValueError("now must carry a time zone")
    newest = _newest(settings.backup_dir.resolve())
    if newest is None:
        return True
    return newest <= now - every


def newest_name(settings: Settings) -> str | None:
    """The name of the newest backup, for the "not due" log line; None if there is none."""
    newest = _newest(settings.backup_dir.resolve())
    return newest.strftime(_NAME_TIME) if newest is not None else None


def _newest(folder: Path) -> datetime | None:
    if not folder.is_dir():
        return None
    times: list[datetime] = []
    for entry in _entries(folder) or []:
        if not (BACKUP_NAME.fullmatch(entry.name) and _real_folder(entry)):
            continue
        try:
            times.append(datetime.strptime(entry.name, _NAME_TIME).replace(tzinfo=UTC))
        except ValueError:
            continue  # the right shape but not a real time (month 13): not a backup of ours
    return max(times, default=None)


def restore(folder: Path, new_db: Path) -> int:
    """Import the backup in `folder` into the new database file `new_db`; return its events.

    Refuses a `new_db` that exists (never overwrites the live database). SQL may reach only
    `folder` while the backup's own SQL runs. On any failure the half-made file is deleted.
    """
    if not folder.is_dir() or folder.is_symlink():
        raise BackupError(f"{folder} is not a backup folder")
    if new_db.exists() or new_db.is_symlink():
        raise BackupError(f"{new_db} already exists; restore into a new file")
    source = folder.resolve()
    try:
        con = duckdb.connect(str(new_db))
    except duckdb.Error as exc:
        raise BackupError(f"can't create {new_db}: {str(exc).partition(chr(10))[0]}") from exc
    try:
        con.execute("SET TimeZone = 'UTC'")
        # The same two settings, in the same order, as connect() (Block 8.4).
        con.execute("SET allowed_directories = ?", [[str(source)]])
        con.execute("SET enable_external_access = false")
        quoted = str(source).replace("'", "''")
        con.execute(f"IMPORT DATABASE '{quoted}'")
        row = con.execute("SELECT count(*) FROM events").fetchone()
    except duckdb.Error as exc:
        con.close()
        for leftover in (new_db, new_db.with_name(new_db.name + ".wal")):
            leftover.unlink(missing_ok=True)
        message = str(exc).partition("\n")[0]
        raise BackupError(f"restore from {folder} failed, nothing was kept: {message}") from exc
    con.close()
    return int(row[0]) if row is not None else 0


def describe(result: BackupResult) -> str:
    """The one line `backup` prints and `serve` logs."""
    line = (
        f"backup: wrote {result.folder} ({result.events} events); "
        f"deleted {len(result.removed)} older backups"
    )
    if result.failures:
        line += (
            f"; {result.failures} older backups could not be deleted or listed (the log names them)"
        )
    return line


def _make_private(folder: Path) -> None:
    """Make the backup folder owner-only if this call creates it; never change one that exists."""
    try:
        folder.parent.mkdir(parents=True, exist_ok=True)
        folder.mkdir(mode=_PRIVATE)  # exist_ok left False: FileExistsError says it was there
    except FileExistsError:
        _warn_if_shared(folder)
        return
    except OSError as exc:
        raise BackupError(f"can't prepare the backup folder {folder}: {exc}") from exc
    try:
        folder.chmod(_PRIVATE)  # mkdir's mode is cut by the umask; this sets it exactly
    except OSError as exc:
        raise BackupError(f"can't prepare the backup folder {folder}: {exc}") from exc


def _warn_if_shared(folder: Path) -> None:
    """An existing backup folder: refuse a non-folder, warn if other users can read it."""
    try:
        info = folder.stat()
    except OSError as exc:
        raise BackupError(f"can't prepare the backup folder {folder}: {exc}") from exc
    if not stat.S_ISDIR(info.st_mode):
        raise BackupError(f"can't prepare the backup folder {folder}: it is not a folder")
    if info.st_mode & 0o077:  # any permission for the group or for others
        log.warning(
            "backup: %s can be read by other users; run chmod 700 %s to keep the logs in it "
            "private",
            folder,
            folder,
        )


def _remove_half_done(folder: Path) -> None:
    """Delete `.tmp-hk-...` folders a crashed backup left behind (only that exact pattern)."""
    for entry in _entries(folder) or []:
        rest = entry.name.removeprefix(_TEMP_PREFIX)
        if rest != entry.name and BACKUP_NAME.fullmatch(rest) and _real_folder(entry):
            shutil.rmtree(entry, ignore_errors=True)


def _keep_newest(folder: Path, keep: int) -> tuple[tuple[Path, ...], int]:
    """Delete all but the newest `keep` backups; return (deleted, could not be deleted).

    A folder that can't be listed counts as one failure (Block 8.4 review): old backups would
    pile up unseen otherwise.
    """
    entries = _entries(folder)
    if entries is None:
        return (), 1
    backups = sorted(
        entry for entry in entries if BACKUP_NAME.fullmatch(entry.name) and _real_folder(entry)
    )
    removed: list[Path] = []
    failures = 0
    for old in backups[: max(0, len(backups) - keep)]:
        try:
            shutil.rmtree(old)  # never follows a link inside the folder
        except OSError as exc:
            failures += 1
            log.warning("backup: %s can't be deleted: %s", old, exc.strerror or exc)
        else:
            removed.append(old)
    return tuple(removed), failures


def _entries(folder: Path) -> list[Path] | None:
    """What is in `folder`, or None (logged) if it can't be listed."""
    try:
        return list(folder.iterdir())
    except OSError as exc:
        log.warning("backup: the folder %s can't be listed: %s", folder, exc.strerror or exc)
        return None


def _real_folder(path: Path) -> bool:
    """True for a folder itself, False for a link (even one to a folder) or a file."""
    return path.is_dir() and not path.is_symlink()
