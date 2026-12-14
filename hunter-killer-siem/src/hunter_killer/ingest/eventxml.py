"""`split_event_xml`: Windows event XML into one `RawLog` per event (Phase 7, Block 7.8a).

Rules (docs/log-sources.md, "Event XML"; Don chose "Both" on the format card, 2026-12-12):

- **Reading.** `defusedxml` with DTDs forbidden: a file with a DTD (where entity bombs and external
  entities live) is refused before anything is expanded. A UTF-16 file (its BOM says so, as
  PowerShell writes it) is decoded as UTF-16; any other as UTF-8 with bad bytes replaced. One XML
  declaration at the start of a record or file is dropped.
- **One event per line** when the first line that is not blank starts with `<Event`, ends with
  `</Event>` and holds one event: each line is a record (index = line number; blank lines skipped
  and counted; a line over the record cap, measured as UTF-8, is an error before it is read).
- **A whole document** otherwise: the text is read as the children of an `<Events>` element (added
  when the file has none); each child is a record (index = its position from 1). A broken document
  is one error at index 0 naming the line and column; the events before the break are kept.
- **Fields.** Each event becomes the flat object an NXLog JSON line holds (`EventID`, `EventTime`,
  `Hostname`, `SourceName`, `Channel`, `RecordNumber`, `Message`, and the event's own data by
  name), so `parse_winevtlog` reads both forms. The record text is the object's `canonical_json`.
- **Nothing is dropped (P7X-fix).** A nested value (`ComplexData`, a deeper `UserData` child, a
  part these rules don't name such as `ProcessingErrorData`) is kept under a dotted name built
  from its path (`y.a`, `Outer.Inner`), its attributes as `path@attribute`. More than
  `MAX_NESTING` levels below its part is an error for that event; in a document, an element more
  than `MAX_DEPTH` levels below the root is refused while it is read, before `tostring` (which
  recurses once per level) ever sees it.
- **Names that clash (P7X-fix).** `System` fields and `Message` are read first and keep their
  names; a data value named like one of them is kept as `EventData.<Name>` (5156's `ProcessID`).
  Any other name given twice is an error for that event, as a duplicate JSON key is.

Like the other splitters it never interprets a value: what an event *means* is the parser's job.
`read_event(text)` (Phase 10, Block 10.3) reads one event given as text, such as Sysmon for
Linux's syslog message, with the same reader and rules.
"""

import io
import re
from collections import Counter
from collections.abc import Iterator
from datetime import datetime
from typing import Any

# The standard library's Element is imported for its type only: every parse uses defusedxml.
from xml.etree.ElementTree import Element  # nosec B405

from defusedxml import ElementTree as SafeElementTree
from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import ParseError, tostring

from hunter_killer.ingest.jsonlines import split_json_lines
from hunter_killer.ingest.lines import BOM, SplitResult
from hunter_killer.ingest.raw import RawLog, RecordError
from hunter_killer.ingest.strict_json import RecordProblem, canonical_record, storable_excerpt
from hunter_killer.udm import LogType

UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")
REFUSED = "XML with a DTD or entities is refused (they can expand without end)"
# `<?xml version="1.0" encoding="UTF-16"?>` at the start: dropped, because the text is already
# decoded and the parser would otherwise trust the encoding it names.
_DECLARATION = re.compile(r"\s*<\?xml[^>]*\?>")
_EVENT_LINE = re.compile(r"<Event[\s>].*</Event>", re.DOTALL)
_EVENT_START = re.compile(r"<Event[\s>]")
_EVENTS_ROOT = re.compile(r"<Events[\s>]")
NAME_SHOWN = 100  # characters of a sender's name quoted in a reason
MAX_NESTING = 8  # levels below its part a value may sit and still get a dotted name
# Root (1), Event (2), part (3), and the deepest legal value: UserData's holder (4) then 8 levels.
MAX_DEPTH = 4 + MAX_NESTING
NESTED = f"a value is nested more than {MAX_NESTING} levels deep"

# `System` children whose text is kept, by the name an NXLog JSON line gives them.
_SYSTEM_TEXT = {
    "EventID": "EventID",
    "Version": "Version",
    "Level": "Level",
    "Task": "Task",
    "Opcode": "Opcode",
    "Keywords": "Keywords",
    "EventRecordID": "RecordNumber",
    "Channel": "Channel",
    "Computer": "Hostname",
}
# `System` children whose attributes are kept: element -> ((attribute, field), ...).
_SYSTEM_ATTRIBUTES = {
    "Provider": (("Name", "SourceName"), ("Guid", "ProviderGuid")),
    "TimeCreated": (("SystemTime", "EventTime"),),
    "Correlation": (("ActivityID", "ActivityID"),),
    "Execution": (("ProcessID", "ProcessID"), ("ThreadID", "ThreadID")),
    # Sysmon for Linux writes `UserId` (Block 10.3): the same field, so it gets the same name.
    "Security": (("UserID", "UserID"), ("UserId", "UserID")),
}


class EventProblem(Exception):
    """One event can't become a record; the reason says why."""


def is_event_xml(data: bytes) -> bool:
    """True when a WINEVTLOG file holds XML: `<` first, after a BOM and spaces."""
    return _decode(data[:4096]).lstrip().startswith("<")  # the start is enough


def split_winevtlog(
    data: bytes, *, source_file: str, received_at: datetime, max_record_bytes: int
) -> SplitResult:
    """A WINEVTLOG file in either form: event XML or NXLog JSON lines, found per file."""
    split = split_event_xml if is_event_xml(data) else split_json_lines
    return split(
        data,
        log_type=LogType.WINEVTLOG,
        source_file=source_file,
        received_at=received_at,
        max_record_bytes=max_record_bytes,
    )


def split_event_xml(
    data: bytes,
    *,  # everything after `*` must be passed by name, as for the other splitters
    log_type: LogType,
    source_file: str,
    received_at: datetime,
    max_record_bytes: int,
) -> SplitResult:
    """Split a Windows event XML file into records; see the module docstring for the rules."""
    if max_record_bytes < 1:
        raise ValueError(f"max_record_bytes must be at least 1, got {max_record_bytes}")
    text = _decode(data)
    collected = _Collected(log_type, source_file, received_at, max_record_bytes)
    lines = text.split("\n")
    first = next((line.strip() for line in lines if line.strip()), "")
    # One event per line only when the first line holds exactly one: wevtutil can also write
    # many events on one line, and that is a document.
    if _EVENT_LINE.fullmatch(first) and len(_EVENT_START.findall(first)) == 1:
        _by_line(lines, collected)
    else:
        _as_document(text, collected)
    return SplitResult(
        records=tuple(collected.records), errors=tuple(collected.errors), skipped=collected.skipped
    )


class _Collected:
    """The records and errors of one file, and the counts that make each event ID."""

    def __init__(
        self, log_type: LogType, source_file: str, received_at: datetime, cap: int
    ) -> None:
        self.log_type, self.source_file, self.received_at, self.cap = (
            log_type,
            source_file,
            received_at,
            cap,
        )
        self.records: list[RawLog] = []
        self.errors: list[RecordError] = []
        self.skipped = 0
        self.seen: Counter[str] = Counter()

    def error(self, index: int, reason: str, raw: str) -> None:
        self.errors.append(RecordError(index, reason, storable_excerpt(raw[:8192])))

    def event(self, index: int, element: Element, raw: str) -> None:
        """Flatten one `Event` element and keep it, or record why not."""
        try:
            fields = _flatten(element)
            canonical = canonical_record(fields, self.cap)
        except EventProblem as problem:
            self.error(index, str(problem), raw)
            return
        except RecordProblem as problem:
            self.errors.append(RecordError(index, problem.reason, problem.excerpt))
            return
        self.seen[canonical] += 1
        self.records.append(
            RawLog(
                text=canonical,
                log_type=self.log_type,
                source_file=self.source_file,
                record_index=index,
                occurrence=self.seen[canonical],
                received_at=self.received_at,
            )
        )

    def too_big(self, raw: str) -> bool:
        return len(raw.encode("utf-8", errors="replace")) > self.cap

    def too_big_reason(self) -> str:
        return f"record is larger than {self.cap} bytes (HK_MAX_RECORD_BYTES)"


def read_event(text: str) -> dict[str, Any]:
    """One `<Event>` element, as text, into the flat object (Phase 10, Block 10.3).

    For Sysmon for Linux, whose syslog message is one event. The same reader and rules as a line of
    an event XML file: DTDs refused, the same nesting limit, the same names. `EventProblem` (whose
    reason never quotes the text) when it is not one well-formed `Event` element.
    """
    try:
        element = SafeElementTree.fromstring(_without_declaration(text), forbid_dtd=True)
    except DefusedXmlException:
        raise EventProblem(REFUSED) from None
    except ParseError as exc:
        raise EventProblem(f"message is not well-formed XML: {exc}") from None
    if _local(element.tag) != "Event":
        raise EventProblem("message is not an Event element")
    return _flatten(element)


def _decode(data: bytes) -> str:
    if data.startswith(UTF16_BOMS):
        return data.decode("utf-16", errors="replace")  # the BOM says which byte order
    return data.removeprefix(BOM).decode("utf-8", errors="replace")


def _by_line(lines: list[str], collected: _Collected) -> None:
    """One event per line (Bindplane `raw: true`, `ToXml()` per line)."""
    if lines and lines[-1] == "":
        lines.pop()  # the empty piece after the last line end is not a line
    for index, raw_line in enumerate(lines, start=1):
        line = raw_line.removesuffix("\r")
        if collected.too_big(line):
            collected.error(index, collected.too_big_reason(), line)
            continue
        if not line.strip(" \t"):
            collected.skipped += 1
            continue
        try:
            element = SafeElementTree.fromstring(_without_declaration(line), forbid_dtd=True)
        except DefusedXmlException:
            collected.error(index, REFUSED, line)
            continue
        except ParseError as exc:
            collected.error(index, f"line is not well-formed XML: {exc}", line)
            continue
        if _local(element.tag) != "Event":
            collected.error(index, "line is not an Event element", line)
            continue
        collected.event(index, element, line)


def _as_document(text: str, collected: _Collected) -> None:
    """A whole document (`wevtutil qe /f:xml`): every child of the root is one record."""
    body = _without_declaration(text)
    start = body.lstrip()
    # Not wrapped: a file with its own `<Events>` root, or one with a DTD, which must stay first
    # so that defusedxml sees it and refuses it.
    wrapped = not (_EVENTS_ROOT.match(start) or start.startswith("<!DOCTYPE"))
    if wrapped:
        body = f"<Events>{body}</Events>"  # wevtutil writes events with no outer element
    index = 0
    try:
        for element, too_deep in _children_of_root(body):
            index += 1
            if too_deep:  # tostring would recurse once per level: show the element alone
                bare = Element(element.tag, element.attrib)
                collected.error(index, NESTED, tostring(bare, encoding="unicode"))
                continue
            raw = tostring(element, encoding="unicode")
            if collected.too_big(raw):
                collected.error(index, collected.too_big_reason(), raw)
            elif _local(element.tag) != "Event":
                collected.error(index, "element is not an Event", raw)
            else:
                collected.event(index, element, raw)
    except DefusedXmlException:
        collected.error(0, REFUSED, text)
    except ParseError as exc:
        collected.error(0, f"the file is not well-formed XML: {_position(exc, wrapped)}", text)


def _children_of_root(body: str) -> Iterator[tuple[Element, bool]]:
    """Each child of the root element, complete, then dropped, so memory stays one event; with
    True when something inside it sat deeper than `MAX_DEPTH` below the root."""
    depth = 0
    too_deep = False
    root: Element | None = None
    stream = io.BytesIO(body.encode("utf-8", errors="replace"))
    for kind, element in SafeElementTree.iterparse(
        stream, events=("start", "end"), forbid_dtd=True
    ):
        if kind == "start":
            depth += 1
            too_deep = too_deep or depth > MAX_DEPTH
            if depth == 1:
                root = element
            continue
        depth -= 1
        if depth == 1 and root is not None:
            yield element, too_deep
            too_deep = False
            root.remove(element)  # done with it: free its memory


def _position(exc: ParseError, wrapped: bool) -> str:  # noqa: FBT001
    """expat's message, with the column moved back when `<Events>` was added on line 1."""
    line, column = exc.position
    if wrapped and line == 1:
        column = max(column - len("<Events>"), 0)
    return re.sub(r"line \d+, column \d+", f"line {line}, column {column}", str(exc))


def _without_declaration(text: str) -> str:
    match = _DECLARATION.match(text)
    return text[match.end() :] if match else text


def _local(tag: Any) -> str:  # noqa: ANN401 - ElementTree types a tag as Any
    """An element name without its namespace: `{http://...}Event` -> `Event`."""
    return str(tag).rsplit("}", 1)[-1]


def _flatten(event: Element) -> dict[str, Any]:
    """One `Event` element as the flat object an NXLog JSON line holds (log-sources.md)."""
    fields: dict[str, Any] = {}

    def put(name: str, value: Any) -> None:  # noqa: ANN401 - text or a list of text
        if value is None:
            return  # a missing attribute or element is left out
        if name in fields:
            raise EventProblem(f"{name[:NAME_SHOWN]!r} is given twice")
        fields[name] = value

    parts = [(_local(part.tag), part) for part in event]
    # The event's own fields first, whatever order the XML uses, so data can't take their names.
    for kind, part in parts:
        if kind == "System":
            for item in part:
                tag = _local(item.tag)
                if tag in _SYSTEM_TEXT:
                    put(_SYSTEM_TEXT[tag], item.text)
                for attribute, name in _SYSTEM_ATTRIBUTES.get(tag, ()):
                    put(name, item.get(attribute))
        elif kind == "RenderingInfo":
            for item in part:
                if _local(item.tag) == "Message":
                    put("Message", item.text)
    own = set(fields)
    for kind, part in parts:
        if kind in ("System", "RenderingInfo"):
            continue
        if kind == "EventData":
            values = _event_data(part)
        elif kind == "UserData":
            values = (pair for holder in part for item in holder for pair in _leaves(item))
        else:  # a part these rules don't name, such as ProcessingErrorData: kept, never dropped
            values = _leaves(part)
        for name, value in values:
            # A clash with the event's own field keeps both: 5156 has a System and a Data ProcessID.
            put(f"{kind}.{name}" if name in own else name, value)
    return fields


def _event_data(part: Element) -> Iterator[tuple[str, Any]]:
    """`EventData`: named `Data` by name, unnamed `Data` as one list, the rest by path."""
    unnamed: list[str] = []
    for item in part:
        tag = _local(item.tag)
        name = item.get("Name")
        if tag == "Data" and len(item) == 0:  # len(): its child elements
            if name:
                yield name, item.text or ""
            else:
                unnamed.append(item.text or "")
        elif tag == "Binary" and len(item) == 0:
            yield "Binary", item.text or ""
        else:  # ComplexData, or anything with elements inside
            yield from _leaves(item)
    if unnamed:
        yield "Data", unnamed


def _leaves(top: Element) -> Iterator[tuple[str, str]]:
    """Every value at or below `top` by its dotted path, attributes as `path@name`. A loop with
    its own stack, not recursion, so depth can't crash it; deeper than `MAX_NESTING` is refused."""
    stack = [(top, _step(top), 1)]
    while stack:
        element, path, level = stack.pop()
        if level > MAX_NESTING:
            raise EventProblem(NESTED)
        for attribute, value in element.attrib.items():
            if attribute != "Name":  # Name is already the step's name
                yield f"{path}@{_local(attribute)}", value
        children = list(element)
        if not children:
            yield path, element.text or ""
        # reversed: the stack pops the last pushed first, so this keeps document order.
        stack.extend((child, f"{path}.{_step(child)}", level + 1) for child in reversed(children))


def _step(element: Element) -> str:
    """One step of a dotted name: the element's `Name` attribute, or else its element name."""
    return element.get("Name") or _local(element.tag)
