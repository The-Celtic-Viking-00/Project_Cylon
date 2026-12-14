"""Write events, parse errors and run rows, each call in one transaction (all or nothing).

- `write(con, records)` stores events and reports how many were inserted and skipped (Block 4).
- `save_file(con, run, events, errors)` saves one whole file: its events, its parse errors and its
  `ingest_runs` row (Block 5b). Phase 3's ingest calls it once per file, then moves the file.
- `replace_file(con, run, events, errors)` deletes a file's events and parse errors, then saves
  it again, all in one transaction (Block 7). Phase 3's `reprocess` calls it.

All use `_transaction(con)` and the same insert step, `_insert_events(con, records)`, which has
no transaction of its own.

How the counts stay exact:

- Repeats inside the batch are removed here first: the first copy of each `event_id` is kept.
- `INSERT ... ON CONFLICT DO NOTHING RETURNING event_id` hands back only the rows it really
  inserted, so an ID already in the table is simply not returned.
- So `inserted` = rows returned, and `skipped` = everything else that was passed in.

Speed: rows go in 500 per INSERT. One row per statement took 12.5 s for 10k events; 500 per
statement took 0.66 s (measured in Block 4).

The SQL text is built only from EVENT_COLUMNS and "?" marks. Every value goes through a `?`.
"""

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Literal, get_args

import duckdb

from hunter_killer.storage.connection import StorageError
from hunter_killer.storage.rows import EVENT_COLUMNS, StoredEvent, event_row
from hunter_killer.storage.runs import IngestRun, StoredParseError

_CHUNK = 500  # rows per INSERT: 500 x 16 columns = 8,000 placeholders per statement

_NAMES = ", ".join(EVENT_COLUMNS)
_ONE_ROW = "(" + ", ".join("?" for _ in EVENT_COLUMNS) + ")"  # "(?, ?, ..., ?)", one per column


@dataclass(frozen=True)
class WriteResult:
    """What one write did. `inserted + skipped` always equals the number of records passed in."""

    inserted: int
    skipped: int


# @contextmanager turns this generator into something `with` can use: the code before `yield`
# runs when the `with` block starts, and the code after it when the block ends without an error.
@contextmanager
def _transaction(con: duckdb.DuckDBPyConnection) -> Iterator[None]:
    """`with _transaction(con): ...` commits everything in the block, or nothing at all."""
    con.execute("BEGIN TRANSACTION")
    try:
        yield
    except duckdb.Error as exc:
        # After an error DuckDB refuses every statement until ROLLBACK, so roll back first.
        con.execute("ROLLBACK")
        raise StorageError(f"write failed, nothing was stored: {exc}") from exc
    except BaseException:
        # Anything else (a bug, Ctrl-C): still undo, then let it through unchanged.
        con.execute("ROLLBACK")
        raise
    con.execute("COMMIT")


def _insert_sql(row_count: int) -> str:
    """The INSERT for `row_count` rows: one "(?, ..., ?)" group per row, values supplied later."""
    groups = ", ".join([_ONE_ROW] * row_count)
    return (
        f"INSERT INTO events ({_NAMES}) VALUES {groups} "  # noqa: S608 (names and ? marks only)
        "ON CONFLICT DO NOTHING RETURNING event_id"
    )


def _first_of_each_id(records: list[StoredEvent]) -> list[StoredEvent]:
    """Drop later copies of an event_id already seen in this batch, keeping the order.

    A safeguard: DuckDB 2.0.1 also keeps the first copy inside one INSERT (checked in Block 4),
    but that is not documented and could change. Doing it here makes "the first wins" our rule.
    """
    seen: set[str] = set()
    kept: list[StoredEvent] = []
    for record in records:
        event_id = record.event.metadata.id
        if event_id not in seen:
            seen.add(event_id)
            kept.append(record)
    return kept


def _insert_events(con: duckdb.DuckDBPyConnection, records: list[StoredEvent]) -> WriteResult:
    """Insert the records, skipping stored IDs. No transaction of its own: the caller runs one."""
    unique = _first_of_each_id(records)
    inserted = 0
    for start in range(0, len(unique), _CHUNK):
        chunk = unique[start : start + _CHUNK]
        values = [value for record in chunk for value in event_row(record)]
        inserted += len(con.execute(_insert_sql(len(chunk)), values).fetchall())
    return WriteResult(inserted=inserted, skipped=len(records) - inserted)


def write(con: duckdb.DuckDBPyConnection, records: list[StoredEvent]) -> WriteResult:
    """Store the records in one transaction. Raises StorageError (and stores nothing) on failure.

    Every item is checked before anything is written, so a wrong item can't leave half a batch.
    """
    for position, record in enumerate(records):
        if not isinstance(record, StoredEvent):
            kind = type(record).__name__
            raise TypeError(f"records: position {position} is a {kind}, not a StoredEvent")
    if not records:
        return WriteResult(inserted=0, skipped=0)

    with _transaction(con):
        return _insert_events(con, records)


# --- Saving a whole file (Block 5b) ----------------------------------------------------------

_ERROR_COLUMNS = ("log_type", "source_file", "record_index", "received_at", "reason", "raw_excerpt")
_ERROR_ROW = "(" + ", ".join("?" for _ in _ERROR_COLUMNS) + ")"


@dataclass(frozen=True)
class SaveResult:
    """What saving one file did: the new run row's ID and the counts written into it."""

    run_id: int
    stored: int
    duplicates: int
    failed: int


# Sequence, not list: a list[StoredEvent] is not a list[object] to mypy (a list can be changed, so
# code holding it as list[object] could add any object). A read-only Sequence[object] is safe.
def _check_types(run: object, events: Sequence[object], errors: Sequence[object]) -> None:
    """Refuse a wrong type before anything is written, naming where it is."""
    if not isinstance(run, IngestRun):
        raise TypeError(f"run is a {type(run).__name__}, not an IngestRun")
    for name, items, kind in (
        ("events", events, StoredEvent),
        ("errors", errors, StoredParseError),
    ):
        for position, item in enumerate(items):
            if not isinstance(item, kind):
                raise TypeError(
                    f"{name}: position {position} is a {type(item).__name__}, not a {kind.__name__}"
                )


def _check_belongs(
    run: IngestRun, events: list[StoredEvent], errors: list[StoredParseError]
) -> None:
    """Every row must come from this run's file and log type, and the counts must add up.

    `reprocess` deletes by source_file, so a row filed under the wrong file would be deleted (or
    kept) by mistake later. The sum catches a caller that lost records on the way.
    """
    if run.status != "ok" and (events or errors):
        raise ValueError(f"a {run.status} run cannot carry events or errors")
    # (where it came from, its log type) for every row, labelled for the error message.
    sources = [
        ("events", position, e.source_file, e.event.metadata.log_type)
        for position, e in enumerate(events)
    ] + [("errors", position, e.source_file, e.log_type) for position, e in enumerate(errors)]
    for name, position, source_file, log_type in sources:
        if source_file != run.source_file:
            raise ValueError(
                f"{name}: position {position} is from {source_file}, "
                f"not this run's {run.source_file}"
            )
        if log_type != run.log_type:
            raise ValueError(
                f"{name}: position {position} is {log_type.value}, "
                f"not this run's {run.log_type.value}"
            )
    total = len(events) + len(errors) + run.skipped
    if run.records_read != total:
        raise ValueError(
            f"records_read is {run.records_read}, but events ({len(events)}) + errors "
            f"({len(errors)}) + skipped ({run.skipped}) = {total}"
        )


def _insert_parse_errors(con: duckdb.DuckDBPyConnection, errors: list[StoredParseError]) -> None:
    """Insert parse errors 500 at a time. ON CONFLICT DO NOTHING: an error already stored for the
    same (source_file, record_index), from an earlier read of this file, is not stored twice."""
    names = ", ".join(_ERROR_COLUMNS)
    for start in range(0, len(errors), _CHUNK):
        chunk = errors[start : start + _CHUNK]
        groups = ", ".join([_ERROR_ROW] * len(chunk))
        values = [
            value
            for e in chunk
            for value in (
                e.log_type.value,
                e.source_file,
                e.record_index,
                e.received_at,
                e.reason,
                e.raw_excerpt,
            )
        ]
        con.execute(
            f"INSERT INTO parse_errors ({names}) VALUES {groups} ON CONFLICT DO NOTHING",  # noqa: S608
            values,
        )


def _insert_run(
    con: duckdb.DuckDBPyConnection, run: IngestRun, result: WriteResult, failed: int
) -> int:
    """Insert the run row with the counts save_file worked out; return its new run_id."""
    row = con.execute(
        "INSERT INTO ingest_runs (source_file, original_name, log_type, started_at, finished_at, "
        "records_read, stored, duplicates, failed, skipped, status, reason) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING run_id",
        [
            run.source_file,
            run.original_name,
            run.log_type.value,
            run.started_at,
            run.finished_at,
            run.records_read,
            result.inserted,  # stored: what the database really inserted
            result.skipped,  # duplicates: already stored, or repeated in this file
            failed,
            run.skipped,
            run.status,
            run.reason,
        ],
    ).fetchone()
    if row is None:  # RETURNING always gives the new row; this guards against a DuckDB change
        raise StorageError("the ingest_runs insert returned no run_id")
    return int(row[0])


def save_file(
    con: duckdb.DuckDBPyConnection,
    run: IngestRun,
    events: list[StoredEvent],
    errors: list[StoredParseError],
) -> SaveResult:
    """Save one file's events, parse errors and run row in one transaction, or nothing at all.

    Checks before writing (TypeError / ValueError, nothing written): the types, that every row is
    from this run's file and log type, that a rejected or skipped run carries no rows, and that
    records_read = events + errors + skipped. A DuckDB error rolls back and raises StorageError.
    """
    _check_types(run, events, errors)
    _check_belongs(run, events, errors)
    with _transaction(con):
        return _save_rows(con, run, events, errors)


def _save_rows(
    con: duckdb.DuckDBPyConnection,
    run: IngestRun,
    events: list[StoredEvent],
    errors: list[StoredParseError],
) -> SaveResult:
    """The inserts save_file and replace_file share. No transaction of its own."""
    result = _insert_events(con, events)
    _insert_parse_errors(con, errors)
    run_id = _insert_run(con, run, result, failed=len(errors))
    return SaveResult(
        run_id=run_id, stored=result.inserted, duplicates=result.skipped, failed=len(errors)
    )


# --- Replacing a file, for `reprocess` (Block 7) ---------------------------------------------


@dataclass(frozen=True)
class ReplaceResult:
    """What replacing one file did: the rows deleted first, then what was saved in their place."""

    deleted_events: int
    deleted_errors: int
    saved: SaveResult


# Literal: the type checker allows only these two texts. get_args() gives them back as a tuple, so
# the run-time check below uses the very same list.
_DeletableTable = Literal["events", "parse_errors"]


def _delete_file_rows(
    con: duckdb.DuckDBPyConnection, table: _DeletableTable, source_file: str
) -> int:
    """Delete one file's rows from `table` and return how many went.

    RETURNING hands back one row per deleted row, so the count is exactly what was removed.
    `table` goes into the SQL text, so it is checked against the two names (P2-fix); the file name
    goes through a `?`.
    """
    if table not in get_args(_DeletableTable):
        raise ValueError(f"{table!r} is not a table reprocess may delete from")
    sql = f"DELETE FROM {table} WHERE source_file = ? RETURNING source_file"  # noqa: S608
    return len(con.execute(sql, [source_file]).fetchall())


def replace_file(
    con: duckdb.DuckDBPyConnection,
    run: IngestRun,
    events: list[StoredEvent],
    errors: list[StoredParseError],
) -> ReplaceResult:
    """Delete everything stored from run.source_file, then save the new read of it: one transaction.

    For `reprocess` after a parser fix: without the delete, the fixed events would have the same
    event_id as the old ones and be skipped as duplicates. Only `events` and `parse_errors` rows
    are deleted; `ingest_runs` rows are history and stay, so the file gets a second run row.
    An event_id stored by a *different* file is not touched, and counts as a duplicate.

    Same checks as save_file, run before anything is deleted. Any failure undoes the deletes too.
    Only an `ok` run may replace a file (Don, 2026-12-08): a `rejected` or `skipped` re-read
    carries no rows, so it would wipe the old ones and put nothing back. It raises ValueError.
    """
    _check_types(run, events, errors)
    if run.status != "ok":
        raise ValueError(
            f"a {run.status} run cannot replace a file's stored rows ({run.reason}); "
            "the old rows are kept"
        )
    _check_belongs(run, events, errors)
    with _transaction(con):
        deleted_events = _delete_file_rows(con, "events", run.source_file)
        deleted_errors = _delete_file_rows(con, "parse_errors", run.source_file)
        saved = _save_rows(con, run, events, errors)
    return ReplaceResult(deleted_events=deleted_events, deleted_errors=deleted_errors, saved=saved)
