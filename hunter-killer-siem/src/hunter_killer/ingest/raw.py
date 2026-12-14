"""`RawLog`: one record as ingest split it from a file, before any parsing.

Ingest makes these (the syslog splitter in Block 4, the CloudTrail splitter in Block 5) and the
parsers read them (Blocks 7 and 8). It holds only what ingest knows without reading any field:
the text, the log type (from the inbox folder name), where it came from, and when.

Rules (docs/architecture.md, "Hand-off between ingest and parsers"):

- `text` is never empty and never ends in a line end: the same rules as `make_event_id`, so every
  `RawLog` can be hashed into its event ID. Any other character is kept as it is; odd text is for
  the parser to judge, not ingest.
- `record_index` and `occurrence` start at 1. Index 0 means "the whole file", which only a parse
  error can be about, so a `RawLog` never has it.
- `received_at` is one time per file (the run's start), and must carry a time zone. A time that
  falls outside the years 1 to 9999 once moved to UTC is a validation error (P3-fix, like P1-fix
  and P2-fix), not an `OverflowError` that pydantic would let escape.

`RecordError` is the other thing a splitter hands on: a record it could not make into a `RawLog`
(a line over the record cap; in Block 5, a CloudTrail file whose outer shape is unreadable). The
runner (Block 9) turns it into a `parse_errors` row. It is not `ParseError` (the parsers'
exception) or `StoredParseError` (storage's row), because ingest imports neither.
"""

from dataclasses import dataclass
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from hunter_killer.udm import LogType

EXCERPT_CHARS = 1024  # the same limit as storage's raw_excerpt (a test checks they match)


class RawLog(BaseModel):
    """One record, its place in the file, and when the file was read."""

    # extra="forbid": a misspelled field is an error. frozen=True: no changes after checking.
    model_config = ConfigDict(extra="forbid", frozen=True)

    # strict=True: real text and real whole numbers only. Without it pydantic would quietly turn
    # "3" into 3, or True into 1, and a bug in a splitter would go unnoticed.
    text: str = Field(strict=True, min_length=1)
    log_type: LogType
    source_file: str = Field(strict=True, min_length=1)  # the archived name, as storage keeps it
    record_index: int = Field(strict=True, ge=1)
    occurrence: int = Field(strict=True, ge=1)
    received_at: datetime = Field(strict=True)

    @field_validator("text")
    @classmethod
    def _no_line_end(cls, value: str) -> str:
        """The splitter removes the line end; one left over means it has a bug."""
        if value.endswith(("\n", "\r")):
            raise ValueError("record text must not end in a line end (the splitter removes it)")
        return value

    @field_validator("received_at")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        """Refuse a time with no time zone (it is ambiguous), and turn the rest into UTC."""
        if value.tzinfo is None:
            raise ValueError("received_at must include a time zone (use UTC)")
        try:
            return value.astimezone(UTC)
        except OverflowError:  # pydantic turns only ValueError into a validation error
            raise ValueError(
                "received_at is outside the years 1 to 9999 once moved to UTC"
            ) from None


@dataclass(frozen=True)
class RecordError:
    """A record a splitter could not hand to a parser, where it was, and why."""

    record_index: int  # from 1; 0 means the whole file (CloudTrail, Block 5)
    reason: str
    excerpt: str  # the start of the record, at most EXCERPT_CHARS characters
