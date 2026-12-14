"""The checked input for saving a file: one record per parse error, one per ingest run.

Block 5b's `save_file(con, run, events, errors)` takes these. They refuse wrong values here, before
anything reaches the `parse_errors` and `ingest_runs` tables, and cannot be changed once made.

- `StoredParseError` is one `parse_errors` row. It is not called `ParseError`, because the Phase 3
  parsers raise an exception with that name.
- `IngestRun` is what the caller knows about one run. `save_file` adds the rest of the row: `run_id`
  (from the database), and `stored`, `duplicates` and `failed`, which it counts itself so the row
  always matches what the database did.

All times must carry a time zone and are turned into UTC (the same rule as the UDM event's times).

Block P2-fix (Phase 2 security review, 2026-12-11): a time at the calendar's edge is a validation
error; counts and positions fit the tables' INTEGER columns; `reason` is cut at 1,024 characters
like the excerpt (Don: cut); a lone surrogate in the excerpt is kept as a visible escape (Don).
"""

from datetime import UTC, datetime
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from hunter_killer.udm import LogType

# "Never the whole thing": logs are hostile input, and one bad line can be megabytes long.
EXCERPT_CHARS = 1024
REASON_CHARS = 1024
# The most a DuckDB INTEGER column holds (2**31 - 1). A bigger number would fail the whole save.
INT_MAX = 2_147_483_647


def _to_utc(value: datetime) -> datetime:
    """Refuse a time with no time zone (it is ambiguous), and turn the rest into UTC."""
    if value.tzinfo is None:
        raise ValueError("timestamp must include a timezone (use UTC)")
    try:
        return value.astimezone(UTC)
    except OverflowError:
        # 0001-01-01T00:00:00+05:00 is before year 1 in UTC. Pydantic turns only ValueError into a
        # validation error, so the OverflowError is changed into one (as in the UDM models).
        raise ValueError("timestamp is outside the years 1 to 9999 once moved to UTC") from None


class _Record(BaseModel):
    # extra="forbid": a misspelled field is an error. frozen=True: no changes after checking.
    model_config = ConfigDict(extra="forbid", frozen=True)


class StoredParseError(_Record):
    """One record that could not be parsed: where it was, when it came in, and why it failed."""

    log_type: LogType
    source_file: str = Field(strict=True, min_length=1)
    # Position in the file, from 1. 0 means the whole file was unreadable (ingest rules).
    record_index: int = Field(strict=True, ge=0, le=INT_MAX)
    # strict=True: a real datetime only, never text that pydantic would quietly read as a time.
    received_at: datetime = Field(strict=True)
    reason: str = Field(strict=True, min_length=1)
    raw_excerpt: str | None = Field(default=None, strict=True)

    @field_validator("received_at")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        return _to_utc(value)

    @field_validator("raw_excerpt")
    @classmethod
    def _cut(cls, value: str | None) -> str | None:
        """Keep only the first EXCERPT_CHARS characters. The record cuts it, so every caller
        keeps the promise without having to remember it.

        Then any lone surrogate (half of a two-part character, which UTF-8 can't hold and DuckDB
        refuses) is written as a visible escape such as \\ud800, so the evidence is kept and the
        file's save can't fail on it. "backslashreplace" does exactly that, and leaves every other
        character as it is.
        """
        if value is None:
            return None
        cut = value[:EXCERPT_CHARS]
        return cut.encode("utf-8", "backslashreplace").decode("utf-8")

    @field_validator("reason")
    @classmethod
    def _short_reason(cls, value: str) -> str:
        return value[:REASON_CHARS]


class IngestRun(_Record):
    """What the caller knows about reading one file. `save_file` adds run_id and the counts."""

    source_file: str = Field(strict=True, min_length=1)
    original_name: str = Field(strict=True, min_length=1)
    log_type: LogType
    started_at: datetime = Field(strict=True)
    finished_at: datetime = Field(strict=True)
    records_read: int = Field(strict=True, ge=0, le=INT_MAX)
    # Records ignored on purpose, such as blank lines.
    skipped: int = Field(strict=True, ge=0, le=INT_MAX)
    # Literal: exactly one of these three texts (the same list as the table's CHECK).
    status: Literal["ok", "rejected", "skipped"]
    reason: str | None = Field(default=None, strict=True, min_length=1)

    @field_validator("started_at", "finished_at")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        return _to_utc(value)

    @field_validator("reason")
    @classmethod
    def _short_reason(cls, value: str | None) -> str | None:
        return None if value is None else value[:REASON_CHARS]

    # mode="after" runs once every field has passed its own checks, so it can compare fields.
    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.finished_at < self.started_at:
            raise ValueError("finished_at is before started_at")
        # Every row must mean something in the health view: a rejected or skipped file says
        # why, and an ok file has nothing to explain.
        if self.status != "ok" and self.reason is None:
            raise ValueError(f"a {self.status} run needs a reason")
        if self.status == "ok" and self.reason is not None:
            raise ValueError("an ok run has no reason")
        return self
