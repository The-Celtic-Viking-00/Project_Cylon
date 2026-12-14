r"""`split_w3c`: a W3C extended log file (Windows Firewall's `pfirewall.log`) into one `RawLog` per
row. Phase 12, Block 12.2.

Rules (docs/log-sources.md, "WINDOWS_FIREWALL"):

- **`#` lines are directives.** `#Fields: a b c` names the columns of the rows after it; a file
  may repeat it (Windows writes the header again after a restart), and the newest one counts.
  Its names must be unique and made of `a` to `z`, `0` to `9` and `-`, else the directive is an
  error for that line and the rows after it have no names until a good one comes.
  `#Computer: <name>` is ours: the Cylon forwarder writes it, because `pfirewall.log` doesn't say
  which machine wrote it; its value goes into every row after it as `#Computer`. Every other
  `#Sender: <ip>` is ours too (P12-fix): the relay on CYLON01 writes it before every line it stores,
  with the address that really connected, which the sender cannot choose (`#Computer` is only what
  the sender says). It must be one IP address with no zone; its value goes into every row after it
  as `#Sender`. A bad `#Computer:` or `#Sender:` line is an error for that line, and the rows after
  it carry no name or no sender until a good line comes. Every other
  directive (`#Version`, `#Software`, `#Time Format`) is skipped and counted.
- **One row, one record.** A row needs exactly as many values as the newest `#Fields` has
  names, else it is an error for that row; a row before any good `#Fields` is an error too.
  One exception (Block 13.14, from real lines): Windows writes an `INFO-EVENTS-LOST` row with no
  `pid` at all, one value short, so a row whose `action` is that word and that is exactly one value
  short gets `-` for the last column.
  Its text is `canonical_json({name: value, ...})`, as for VPC Flow. Values are kept as written
  (a `-` too).
- **Lines are cut as in a line file** (`ingest/lines.py`): on `\n` before decoding, every trailing
  `\r` dropped, a BOM at the start dropped, blank lines skipped and counted, a line over the
  record cap an error. `record_index` is the line number an editor shows.
"""

import re
from datetime import datetime
from ipaddress import ip_address

from hunter_killer.ingest.lines import BOM, SplitResult
from hunter_killer.ingest.raw import EXCERPT_CHARS, RawLog, RecordError
from hunter_killer.udm import LogType, canonical_json

FIELDS = b"#Fields:"
COMPUTER = b"#Computer:"
ACTION = "action"
EVENTS_LOST = b"INFO-EVENTS-LOST"  # Windows lost log rows (Block 13.14)
MISSING = b"-"
COMPUTER_KEY = "#Computer"  # can't clash with a column: names have no `#`
SENDER = b"#Sender:"
SENDER_KEY = "#Sender"
_NAME = re.compile(rb"[a-z0-9-]+")  # one column name; fullmatch() must match all of it
_GAP = re.compile(rb"[ \t]+")  # what separates two values: a run of spaces and tabs
_EXCERPT_BYTES = 4 * EXCERPT_CHARS  # a UTF-8 character is at most 4 bytes long
BAD_FIELDS = "the #Fields line does not name unique columns made of a-z, 0-9 and -"
NO_FIELDS = "the row comes before any good #Fields line, so its columns have no names"
BAD_COMPUTER = "the #Computer line does not name a computer (1 to 255 characters, no spaces)"
BAD_SENDER = "the #Sender line does not name one IP address"
MAX_COMPUTER = 255


def split_w3c(
    data: bytes,
    *,
    log_type: LogType,
    source_file: str,
    received_at: datetime,
    max_record_bytes: int,
) -> SplitResult:
    """Split `data` into records; see the module docstring for the rules."""
    if max_record_bytes < 1:
        raise ValueError(f"max_record_bytes must be at least 1, got {max_record_bytes}")
    lines = data.removeprefix(BOM).split(b"\n")
    if lines[-1] == b"":
        lines.pop()  # the empty piece after the last \n is not a line

    records: list[RawLog] = []
    errors: list[RecordError] = []
    skipped = 0
    names: list[str] | None = None
    computer: str | None = None
    sender: str | None = None
    seen: dict[str, int] = {}
    for index, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip(b"\r")
        if len(line) > max_record_bytes:
            errors.append(RecordError(index, _too_big(max_record_bytes), _excerpt(line)))
            continue
        if line.startswith(FIELDS):
            names = _names(line.removeprefix(FIELDS))
            if names is None:
                errors.append(RecordError(index, BAD_FIELDS, _excerpt(line)))
            continue
        if line.startswith(COMPUTER):
            computer = _computer(line.removeprefix(COMPUTER))
            if computer is None:
                errors.append(RecordError(index, BAD_COMPUTER, _excerpt(line)))
            continue
        if line.startswith(SENDER):
            sender = _sender(line.removeprefix(SENDER))
            if sender is None:
                errors.append(RecordError(index, BAD_SENDER, _excerpt(line)))
            continue
        values = _values(line)
        if not values or line.startswith(b"#"):  # blank, or another directive
            skipped += 1
            continue
        if names is None:
            errors.append(RecordError(index, NO_FIELDS, _excerpt(line)))
            continue
        if _events_lost_short(names, values):
            values = [*values, MISSING]  # Block 13.14: Windows leaves out the last column
        if len(values) != len(names):
            reason = f"the row has {len(values)} values; #Fields names {len(names)} columns"
            errors.append(RecordError(index, reason, _excerpt(line)))
            continue
        row = {n: v.decode("utf-8", errors="replace") for n, v in zip(names, values, strict=True)}
        if computer is not None:
            row[COMPUTER_KEY] = computer
        if sender is not None:
            row[SENDER_KEY] = sender
        text = canonical_json(row)
        seen[text] = seen.get(text, 0) + 1
        records.append(
            RawLog(
                text=text,
                log_type=log_type,
                source_file=source_file,
                record_index=index,
                occurrence=seen[text],
                received_at=received_at,
            )
        )
    return SplitResult(records=tuple(records), errors=tuple(errors), skipped=skipped)


def _events_lost_short(names: list[str], values: list[bytes]) -> bool:
    """True for a real `INFO-EVENTS-LOST` row: its `action` is that word and it is exactly one value
    short (Windows writes no `pid` for it, not even `-`). Any other short row stays an error."""
    if len(values) + 1 != len(names) or ACTION not in names:
        return False
    where = names.index(ACTION)
    return where < len(values) and values[where] == EVENTS_LOST


def _names(rest: bytes) -> list[str] | None:
    """The column names after `#Fields:`, or None when they are not unique, safe names."""
    raw_names = _values(rest)
    unique = len(set(raw_names)) == len(raw_names)
    if not raw_names or not unique or not all(_NAME.fullmatch(n) for n in raw_names):
        return None
    return [n.decode("ascii") for n in raw_names]  # safe: the pattern allows only ASCII


def _computer(rest: bytes) -> str | None:
    """The name after `#Computer:`: one value of 1 to 255 characters, else None."""
    values = _values(rest)
    if len(values) != 1:
        return None
    name = values[0].decode("utf-8", errors="replace")
    return name if len(name) <= MAX_COMPUTER else None


def _sender(rest: bytes) -> str | None:
    """The address after `#Sender:`: one IP address with no zone (`%eth0`), else None.

    The relay writes rsyslog's `%fromhost-ip%`. Kept as written: the parser's `::ffff:` rule and the
    model check it again.
    """
    values = _values(rest)
    if len(values) != 1 or b"%" in values[0]:
        return None
    text = values[0].decode("ascii", errors="replace")
    try:
        ip_address(text)
    except ValueError:
        return None
    return text


def _values(line: bytes) -> list[bytes]:
    """The line's values: split on runs of spaces and tabs, none for a blank line."""
    line = line.strip(b" \t")
    return _GAP.split(line) if line else []


def _too_big(cap: int) -> str:
    return f"record is larger than {cap} bytes (HK_MAX_RECORD_BYTES)"


def _excerpt(line: bytes) -> str:
    """The first EXCERPT_CHARS characters, decoding only as many bytes as that can need."""
    return line[:_EXCERPT_BYTES].decode("utf-8", errors="replace")[:EXCERPT_CHARS]
