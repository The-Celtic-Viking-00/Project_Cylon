"""Create the storage tables: `events`, `parse_errors`, `ingest_runs`, and (Phase 5) `rule_runs`,
`alerts` and `detections`.

The columns are exactly those in `docs/architecture.md` ("Storage (DuckDB)");
`tests/test_storage_schema.py` writes them out by hand and compares. The database itself enforces
the storage rules, so a bug in the Python code cannot store a bad row:

- `NOT NULL` on every column that must always have a value. That includes the three list columns,
  which hold `[]` when empty: a NULL list would make `NOT field = "x"` searches drop events.
- The `JSON` type refuses text that is not JSON.
- `CHECK` keeps `ingest_runs.status` to its three values, and `alerts.status` to its two.

`CREATE ... IF NOT EXISTS` makes it safe to run on every start. It checks names only, not shapes: an
existing table with old columns is left as it is (changing a column later needs a migration).

All SQL here is fixed text written in this file; no outside value is ever put into it.
"""

import duckdb

_STATEMENTS = [
    # The event as the SIEM searches it: common fields as columns, the whole event as JSON.
    """
    CREATE TABLE IF NOT EXISTS events (
        event_id           VARCHAR PRIMARY KEY,
        event_timestamp    TIMESTAMPTZ NOT NULL,
        ingested_timestamp TIMESTAMPTZ NOT NULL,
        log_type           VARCHAR NOT NULL,
        event_type         VARCHAR NOT NULL,
        product_event_type VARCHAR,
        principal_hostname VARCHAR,
        target_hostname    VARCHAR,
        principal_ip       VARCHAR[] NOT NULL,
        target_ip          VARCHAR[] NOT NULL,
        principal_userid   VARCHAR,
        target_userid      VARCHAR,
        action             VARCHAR[] NOT NULL,
        source_file        VARCHAR NOT NULL,
        record_index       INTEGER NOT NULL,
        event              JSON NOT NULL
    )
    """,
    # One row per record that could not be parsed. The two-column key means a file read twice
    # cannot store the same error twice.
    """
    CREATE TABLE IF NOT EXISTS parse_errors (
        log_type     VARCHAR NOT NULL,
        source_file  VARCHAR NOT NULL,
        record_index INTEGER NOT NULL,
        received_at  TIMESTAMPTZ NOT NULL,
        reason       VARCHAR NOT NULL,
        raw_excerpt  VARCHAR,
        PRIMARY KEY (source_file, record_index)
    )
    """,
    # A sequence is a counter kept in the database: nextval() gives 1, then 2, then 3 ...
    "CREATE SEQUENCE IF NOT EXISTS ingest_runs_run_id",
    # One row per file read. `run_id` is the key because the same file can be read again
    # (`reprocess`), so `source_file` repeats.
    """
    CREATE TABLE IF NOT EXISTS ingest_runs (
        run_id        BIGINT PRIMARY KEY DEFAULT nextval('ingest_runs_run_id'),
        source_file   VARCHAR NOT NULL,
        original_name VARCHAR NOT NULL,
        log_type      VARCHAR NOT NULL,
        started_at    TIMESTAMPTZ NOT NULL,
        finished_at   TIMESTAMPTZ NOT NULL,
        records_read  INTEGER NOT NULL,
        stored        INTEGER NOT NULL,
        duplicates    INTEGER NOT NULL,
        failed        INTEGER NOT NULL,
        skipped       INTEGER NOT NULL,
        status        VARCHAR NOT NULL CHECK (status IN ('ok', 'rejected', 'skipped')),
        reason        VARCHAR
    )
    """,
    # --- Phase 5 (restored by Don, 2026-12-12): detections and alerts (storage/detections.py) ---
    # One row per rule: how far it has read (its marker), and how its last run went.
    """
    CREATE TABLE IF NOT EXISTS rule_runs (
        rule_name     VARCHAR PRIMARY KEY,
        rule_version  VARCHAR NOT NULL,
        last_ingested TIMESTAMPTZ,
        last_event_id VARCHAR,
        last_run_at   TIMESTAMPTZ NOT NULL,
        last_error    VARCHAR
    )
    """,
    "CREATE SEQUENCE IF NOT EXISTS alerts_alert_id",
    # What Don looks at: detections of one rule and match values, folded while their windows
    # overlap. Closing is final.
    """
    CREATE TABLE IF NOT EXISTS alerts (
        alert_id        BIGINT PRIMARY KEY DEFAULT nextval('alerts_alert_id'),
        rule_name       VARCHAR NOT NULL,
        severity        VARCHAR NOT NULL,
        match_values    JSON NOT NULL,
        first_start     TIMESTAMPTZ NOT NULL,
        last_end        TIMESTAMPTZ NOT NULL,
        status          VARCHAR NOT NULL CHECK (status IN ('open', 'closed')),
        first_seen      TIMESTAMPTZ NOT NULL,
        last_seen       TIMESTAMPTZ NOT NULL,
        detection_count INTEGER NOT NULL,
        closed_at       TIMESTAMPTZ
    )
    """,
    # One row per match. The key is the SHA-256 of (rule name, match values, window start), so
    # the same match found twice is stored once.
    """
    CREATE TABLE IF NOT EXISTS detections (
        detection_id VARCHAR PRIMARY KEY,
        rule_name    VARCHAR NOT NULL,
        rule_version VARCHAR NOT NULL,
        severity     VARCHAR NOT NULL,
        match_values JSON NOT NULL,
        window_start TIMESTAMPTZ NOT NULL,
        window_end   TIMESTAMPTZ NOT NULL,
        outcomes     JSON NOT NULL,
        event_ids    VARCHAR[] NOT NULL,
        event_count  INTEGER NOT NULL,
        created_at   TIMESTAMPTZ NOT NULL,
        alert_id     BIGINT NOT NULL
    )
    """,
]


def create_schema(con: duckdb.DuckDBPyConnection) -> None:
    """Create any of the three tables that do not exist yet. Safe to run again: rows are kept.

    All statements run in one transaction, so if one fails, none of them stays (DuckDB can undo
    CREATE TABLE as well as data changes).
    """
    con.execute("BEGIN TRANSACTION")
    try:
        for statement in _STATEMENTS:
            con.execute(statement)
    except BaseException:
        # BaseException also covers Ctrl-C, so even an interrupt leaves no half-made schema.
        con.execute("ROLLBACK")
        raise
    con.execute("COMMIT")
