"""Tests for the VPC Flow wiring: Phase 7, Block 7.2c.

Rules: docs/build-plan.md, Phase 7, Block 7.2c (AWS_VPC_FLOW joins the readable log types with its
own splitter branch, never falling through to another format's splitter); docs/log-sources.md,
"AWS_VPC_FLOW" (the sample files and check queries).
"""

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer.config import Settings
from hunter_killer.runner import (
    INGESTIBLE,
    InboxState,
    _split,
    find_archived,
    ingest_file,
    ingest_once,
    reprocess_file,
)
from hunter_killer.search import search
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import LogType

SAMPLES = Path(__file__).parent / "samples" / "AWS_VPC_FLOW"
START = datetime(2026, 12, 10, 6, 0, tzinfo=UTC)
VPC = LogType.AWS_VPC_FLOW
WINDOW = (datetime(2026, 12, 10, tzinfo=UTC), datetime(2026, 12, 11, tzinfo=UTC))


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        inbox_settle_seconds=5,
    )


@pytest.fixture
def con(settings: Settings) -> Iterator[duckdb.DuckDBPyConnection]:
    c = connect(settings.db_path)
    create_schema(c)
    yield c
    c.close()


def _drop(settings: Settings, name: str) -> Path:
    path = settings.inbox_dir / VPC.value / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((SAMPLES / name).read_bytes())
    stamp = (START - timedelta(minutes=5)).timestamp()
    os.utime(path, (stamp, stamp))
    return path


def _one(con: duckdb.DuckDBPyConnection, sql: str) -> Any:
    row = con.execute(sql).fetchone()
    assert row is not None
    return row[0] if len(row) == 1 else row


def test_vpc_flow_is_readable() -> None:
    assert VPC in INGESTIBLE


def test_a_flow_log_is_read_stored_and_archived(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = _drop(settings, "default_v2.log")
    result = ingest_file(path, VPC, settings=settings, con=con, started_at=START)
    assert (result.status, result.stored, result.duplicates, result.failed) == ("ok", 4, 0, 0)
    assert not path.exists()
    assert (
        result.moved_to is not None
        and result.moved_to.parent == settings.archive_dir / "AWS_VPC_FLOW"
    )
    # The run row: 6 rows read (the header is not a record), 4 stored, NODATA + SKIPDATA skipped.
    assert _one(con, "SELECT records_read, stored, skipped FROM ingest_runs") == (6, 4, 2)
    assert _one(con, "SELECT count(*) FROM events WHERE log_type = 'AWS_VPC_FLOW'") == 4


def test_a_gzipped_flow_log_is_read(settings: Settings, con: duckdb.DuckDBPyConnection) -> None:
    path = _drop(settings, "gzipped.log.gz")
    assert ingest_file(path, VPC, settings=settings, con=con, started_at=START).stored == 1


def test_a_flow_log_without_a_header_is_one_parse_error(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = _drop(settings, "no_header.log")
    result = ingest_file(path, VPC, settings=settings, con=con, started_at=START)
    assert (result.status, result.stored, result.failed) == ("ok", 0, 1)
    reason = _one(con, "SELECT reason FROM parse_errors")
    assert reason.startswith("the first line is not a VPC Flow header")


def test_a_vpc_file_never_reaches_another_splitter() -> None:
    """Before 7.2c, `_split` sent every log type that wasn't a line file to CloudTrail."""
    data = (SAMPLES / "default_v2.log").read_bytes()
    settings = Settings()
    split = _split(VPC, data, "f.log", START, settings)
    assert len(split.records) == 4
    # Phase 11 gave the last real label a splitter, so a made-up label stands in for "no branch".
    with pytest.raises(ValueError, match="no splitter for NOT_A_SOURCE"):
        _split(_Unread.NOT_A_SOURCE, data, "f.log", START, settings)  # type: ignore[arg-type]


class _Unread(StrEnum):
    NOT_A_SOURCE = "NOT_A_SOURCE"


def test_the_inbox_pass_reads_the_vpc_folder(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    _drop(settings, "default_v2.log")
    _drop(settings, "custom_order.log")
    result = ingest_once(settings, con, state=InboxState(), started_at=START)
    assert sorted((p.name, f.stored) for p, f in result.files) == [
        ("custom_order.log", 2),
        ("default_v2.log", 4),
    ]


def test_the_check_queries_find_the_flows(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    for name in ("default_v2.log", "custom_order.log", "ipv6.log"):
        ingest_file(_drop(settings, name), VPC, settings=settings, con=con, started_at=START)
    ssh = search(con, 'principal.ip = "10.0.1.15" AND target.port = 22', *WINDOW)
    assert [str(e.target.ip[0]) for e in ssh.events] == ["10.0.2.20"]
    blocked = search(
        con, 'metadata.log_type = "AWS_VPC_FLOW" AND security_result.action = "BLOCK"', *WINDOW
    )
    assert sorted(e.target.port for e in blocked.events) == [22, 3389]  # IPv6 SSH and RDP
    # Block 12.3: the address behind the NAT is in intermediary now, as Google maps it.
    natted = search(con, 'intermediary.ip = "198.51.100.23"', *WINDOW)
    assert len(natted.events) == 1


def test_an_archived_flow_log_can_be_reprocessed(
    settings: Settings, con: duckdb.DuckDBPyConnection
) -> None:
    path = _drop(settings, "default_v2.log")
    moved = ingest_file(path, VPC, settings=settings, con=con, started_at=START).moved_to
    assert moved is not None
    again = reprocess_file(
        find_archived(moved.name, settings), settings=settings, con=con, started_at=START
    )
    assert (again.deleted_events, again.saved.stored) == (4, 4)
