"""Read from the database: `query(con, sql, params)` runs one parameterized SELECT.

Phase 4's UDM Search and Phase 6's health view read through here.

- **Values only through `?`.** `params` fills the `?` marks, so a value such as
  `'; DROP TABLE events; --` is only ever data, never SQL. `params` must be a list or tuple: a
  string would be read one character per `?`.
- **Exactly one SELECT.** Before anything runs, DuckDB's own parser (`extract_statements`) says how
  many statements the text holds and what kind each is. Anything but one SELECT is refused. A text
  check such as "starts with SELECT" would be fooled by `SELECT 1; DROP TABLE events`; the parser
  sees both statements.
- **Always rolled back** (Block P2-fix, after the Phase 2 security review). A SELECT can still hide
  a change: `WITH d AS (DELETE FROM events RETURNING *) SELECT count(*) FROM d` is a SELECT to
  DuckDB, and it deletes. So every query runs inside a transaction that is rolled back at the end,
  whatever happened: a read gives the same answer, and any change is undone. That is why query()
  can never change data, and why it must not be called inside a transaction that is already open.
- **Rows as dicts** (`{"target_hostname": "lab-web03", ...}`), so callers use column names, not
  positions that break when a SELECT list changes.

Reading files from SQL (`read_csv`, `COPY`, `ATTACH`) is switched off for the whole connection in
`connect()` (Phase 4).
"""

from collections.abc import Sequence
from typing import Any

import duckdb

from hunter_killer.storage.connection import StorageError


def _one_select(con: duckdb.DuckDBPyConnection, sql: str) -> duckdb.Statement:
    """Parse `sql` without running it; return its one statement if it is a SELECT."""
    try:
        statements = con.extract_statements(sql)
    except duckdb.Error as exc:
        raise StorageError(f"query could not be read: {exc}") from exc
    if len(statements) != 1:
        raise ValueError(f"query must be exactly one statement, got {len(statements)}")
    statement = statements[0]
    if statement.type != duckdb.StatementType.SELECT:
        raise ValueError(f"only SELECT is allowed, got {statement.type.name}")
    return statement


def query(
    con: duckdb.DuckDBPyConnection, sql: str, params: Sequence[object] = ()
) -> list[dict[str, Any]]:
    """Run one SELECT with `?` values from `params`; return each row as {column: value}.

    Raises TypeError for text as `params`, ValueError (nothing runs) for anything but exactly one
    SELECT, and StorageError for a DuckDB error such as an unknown column, or when called inside an
    open transaction. Whatever the statement does is rolled back.
    """
    # isinstance(x, (A, B)) is True if x is either type. str and bytes are sequences too, so the
    # type hint alone does not stop them.
    if isinstance(params, (str, bytes)):
        raise TypeError("params must be a list or tuple of values, not text")
    statement = _one_select(con, sql)
    try:
        con.execute("BEGIN TRANSACTION")
    except duckdb.Error as exc:
        # Not rolled back here: that would undo the caller's work. DuckDB has marked their
        # transaction as failed, so they must roll it back themselves.
        raise StorageError(f"query() can't run inside an open transaction: {exc}") from exc
    try:
        # Run the statement DuckDB already parsed, so what runs is exactly what was checked.
        cursor = con.execute(statement, list(params))
        # description: one entry per result column; its first item is the column's name.
        names = [column[0] for column in cursor.description or []]
        rows = cursor.fetchall()
    except duckdb.Error as exc:
        raise StorageError(f"query failed: {exc}") from exc
    finally:
        # `finally` runs however the `try` ends: after a good read, an error, or Ctrl-C.
        con.execute("ROLLBACK")
    return [dict(zip(names, row, strict=True)) for row in rows]
