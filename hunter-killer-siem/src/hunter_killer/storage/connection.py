"""Open the one DuckDB database file that holds everything the SIEM stores.

`connect()` is the only place that opens the database, so the rules every later block relies on
are set here once:

- **UTC.** A `TIMESTAMPTZ` is one exact moment. The connection's time zone only decides how
  that moment is handed back to Python. Without `SET TimeZone = 'UTC'`, DuckDB uses this
  machine's zone (America/Chicago here), and times would come back in local time.
- **No files from SQL** (Phase 4), except the backup folder (Phase 8, Block 8.4): given
  `backup_dir`, DuckDB's `allowed_directories` lists that one folder, by its full path, and is set
  **before** `enable_external_access = false`, because DuckDB refuses to change it afterwards (and
  so nothing can widen it later). `EXPORT DATABASE` can then write there, and nowhere else.
- **Clear errors.** DuckDB raises the same `IOException` for a locked file, a folder and a
  missing folder. `connect()` sorts them out and says what to do in plain words.

It creates no tables (that is `storage.schema`, Block 2).
"""

from pathlib import Path

import duckdb

from hunter_killer.config import get_settings

# DuckDB's own wording when another process holds the file. There is no separate exception
# type for it, so the message text is the only way to tell it apart.
_LOCK_TEXT = "Could not set lock"


class StorageError(Exception):
    """The database could not be opened or used. The message says which file and why."""


class DatabaseLockedError(StorageError):
    """Another process has the database open. DuckDB allows only one writing process."""


def connect(
    db_path: Path | None = None, *, backup_dir: Path | None = None
) -> duckdb.DuckDBPyConnection:
    """Open the database at `db_path` (default: the `HK_DB_PATH` setting), in UTC.

    `backup_dir`, when given, is the one folder SQL may write to (backups, Block 8.4).

    Makes the parent folder if it is missing, so a fresh checkout works without setup.
    Raises `DatabaseLockedError` if another process holds the file, and `StorageError` if the
    path is a folder or the file cannot be opened for another reason.
    """
    path = db_path if db_path is not None else get_settings().db_path

    # DuckDB cuts a path at a NUL character and would open a different file (P2-fix).
    if "\x00" in str(path):
        raise StorageError(f"{str(path)!r} holds a NUL character; HK_DB_PATH must be a plain path")
    # Check first: DuckDB's own error for a folder ("Could not read from file") is confusing.
    if path.is_dir():
        raise StorageError(f"{path} is a folder; HK_DB_PATH must name a database file")

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise StorageError(f"cannot create the folder for {path}: {exc}") from exc

    try:
        con = duckdb.connect(str(path))
    except duckdb.IOException as exc:
        # `from exc` keeps DuckDB's original error as __cause__, so nothing is lost for debugging.
        if _LOCK_TEXT in str(exc):
            raise DatabaseLockedError(
                f"{path} is in use by another Hunter-Killer process (DuckDB allows one "
                "writer). Stop the other process, or wait for it to finish, and try again."
            ) from exc
        raise StorageError(f"cannot open {path}: {exc}") from exc

    # A fixed SQL text with no outside values in it, so no placeholder is needed.
    con.execute("SET TimeZone = 'UTC'")
    # Phase 4 (Block 4.0): no SQL may read or write files (read_csv, COPY, ATTACH ...). Search is
    # the first place where outside text shapes SQL, so this is a second wall behind the `?`
    # values. DuckDB refuses to switch it back on while the database is open.
    if backup_dir is not None:
        # The one value here is a path, sent as a `?` value, never pasted into the SQL text.
        # resolve(): the full path, links followed, the same path `backup` writes to. DuckDB
        # treats it as a whole folder, so "backups-evil" is not inside "backups".
        con.execute("SET allowed_directories = ?", [[str(backup_dir.resolve())]])
    con.execute("SET enable_external_access = false")
    return con
