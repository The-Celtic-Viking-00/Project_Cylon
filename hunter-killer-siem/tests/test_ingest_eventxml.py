"""Tests for the Windows event XML splitter: Phase 7, Block 7.8a.

Rules: docs/log-sources.md, "Event XML" (Don chose "Both" on the format card, 2026-12-12). Each
test hands the splitter the bytes of a file and checks the records (flattened to the JSON-lines
field names, as canonical JSON) and the errors (index, reason).
"""

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from hunter_killer.ingest import (
    SplitResult,
    is_event_xml,
    split_event_xml,
    split_json_lines,
    split_winevtlog,
)
from hunter_killer.ingest.eventxml import REFUSED
from hunter_killer.udm import LogType, canonical_json

T = datetime(2026, 12, 10, 5, 0, tzinfo=UTC)
NS = "http://schemas.microsoft.com/win/2004/08/events/event"
CAP = 262_144

LOGON = (
    f'<Event xmlns="{NS}"><System>'
    '<Provider Name="Microsoft-Windows-Security-Auditing" '
    'Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>'
    "<EventID>4624</EventID><Version>2</Version><Level>0</Level><Task>12544</Task>"
    "<Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords>"
    '<TimeCreated SystemTime="2026-12-10T04:00:09.1234567Z"/>'
    "<EventRecordID>5004</EventRecordID>"
    '<Correlation ActivityID="{11111111-2222-3333-4444-555555555555}"/>'
    '<Execution ProcessID="636" ThreadID="700"/>'
    "<Channel>Security</Channel><Computer>WS1.lab.example</Computer><Security/>"
    "</System><EventData>"
    '<Data Name="TargetUserName">alice</Data>'
    '<Data Name="LogonType">10</Data>'
    '<Data Name="IpAddress">203.0.113.50</Data>'
    '<Data Name="IpPort">50420</Data>'
    '<Data Name="WorkstationName"></Data>'
    "</EventData></Event>"
)
LOGON_FIELDS = {
    "SourceName": "Microsoft-Windows-Security-Auditing",
    "ProviderGuid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
    "EventID": "4624",
    "Version": "2",
    "Level": "0",
    "Task": "12544",
    "Opcode": "0",
    "Keywords": "0x8020000000000000",
    "EventTime": "2026-12-10T04:00:09.1234567Z",
    "RecordNumber": "5004",
    "ActivityID": "{11111111-2222-3333-4444-555555555555}",
    "ProcessID": "636",
    "ThreadID": "700",
    "Channel": "Security",
    "Hostname": "WS1.lab.example",
    "TargetUserName": "alice",
    "LogonType": "10",
    "IpAddress": "203.0.113.50",
    "IpPort": "50420",
    "WorkstationName": "",
}


def _event(system: str = "<EventID>1</EventID>", rest: str = "") -> str:
    return f'<Event xmlns="{NS}"><System>{system}</System>{rest}</Event>'


def _split(data: bytes | str, cap: int = CAP) -> SplitResult:
    raw = data.encode() if isinstance(data, str) else data
    return split_event_xml(
        raw, log_type=LogType.WINEVTLOG, source_file="f.xml", received_at=T, max_record_bytes=cap
    )


def _fields(result: SplitResult) -> list[dict[str, Any]]:
    return [json.loads(record.text) for record in result.records]


def _errors(result: SplitResult) -> list[tuple[int, str]]:
    return [(error.record_index, error.reason) for error in result.errors]


# --- which form --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "xml"),
    [
        (b"<Event/>", True),
        (b"\xef\xbb\xbf \r\n\t<Events>", True),
        ("<Event/>".encode("utf-16"), True),  # with its BOM, as PowerShell writes it
        (b'{"EventID":4624}', False),
        (b"  {", False),
        (b"", False),
        (b"Event", False),
    ],
)
def test_the_form_is_found_by_the_first_character(data: bytes, xml: bool) -> None:  # noqa: FBT001
    assert is_event_xml(data) is xml


def test_split_winevtlog_reads_either_form() -> None:
    kwargs: Any = {"source_file": "f", "received_at": T, "max_record_bytes": CAP}
    from_xml = split_winevtlog(LOGON.encode(), **kwargs)
    as_json = json.dumps(LOGON_FIELDS).encode()
    from_json = split_winevtlog(as_json, **kwargs)
    expected = split_json_lines(as_json, log_type=LogType.WINEVTLOG, **kwargs)
    # The same event in both forms is the same record text, so the same event ID.
    assert [r.text for r in from_xml.records] == [r.text for r in from_json.records]
    assert from_json == expected
    assert all(r.log_type is LogType.WINEVTLOG for r in from_xml.records)


# --- fields ------------------------------------------------------------------------------------


def test_an_event_becomes_the_json_lines_fields() -> None:
    result = _split(LOGON)
    assert _fields(result) == [LOGON_FIELDS]
    assert result.records[0].text == canonical_json(LOGON_FIELDS)
    assert _errors(result) == []


def test_unnamed_data_binary_userdata_and_the_message() -> None:
    rest = (
        "<EventData><Data>report.exe</Data><Data>1.0.0.0</Data><Data Name=''>x</Data>"
        "<Binary>00FF</Binary></EventData>"
        "<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"
        "<SubjectUserName>admin1</SubjectUserName><SubjectDomainName>LAB</SubjectDomainName>"
        "</LogFileCleared></UserData>"
        "<RenderingInfo Culture='en-US'><Message>The audit log was cleared.</Message>"
        "<Level>Information</Level></RenderingInfo>"
    )
    [fields] = _fields(_split(_event(rest=rest)))
    assert fields == {
        "EventID": "1",
        "Data": ["report.exe", "1.0.0.0", "x"],  # an empty Name counts as no name
        "Binary": "00FF",
        "SubjectUserName": "admin1",
        "SubjectDomainName": "LAB",
        "Message": "The audit log was cleared.",
    }


def test_missing_attributes_and_empty_elements_are_left_out() -> None:
    system = "<Provider/><EventID>7</EventID><TimeCreated/><Execution ProcessID='4'/><Channel/>"
    [fields] = _fields(_split(_event(system)))
    assert fields == {"EventID": "7", "ProcessID": "4"}


def test_elements_without_a_namespace_are_read_too() -> None:
    [fields] = _fields(_split("<Event><System><EventID>9</EventID></System></Event>"))
    assert fields == {"EventID": "9"}


def test_unknown_system_children_are_left_out_and_unknown_parts_are_kept() -> None:
    # P7X-fix: a part of the event that the rules don't name is kept under dotted names; only
    # `System` schema details are left out.
    rest = "<Other><Data Name='x'>1</Data><Code>7</Code></Other>"
    [fields] = _fields(_split(_event("<EventID>1</EventID><Unknown>2</Unknown>", rest)))
    assert fields == {"EventID": "1", "Other.x": "1", "Other.Code": "7"}


@pytest.mark.parametrize(
    ("system", "rest", "name"),
    [
        (
            "<EventID>1</EventID>",
            "<EventData><Data Name='a'>1</Data><Data Name='a'>2</Data></EventData>",
            "a",
        ),
        ("<EventID>1</EventID><EventID>2</EventID>", "", "EventID"),
        (
            "<EventID>1</EventID>",
            "<EventData><Data Name='Data'>x</Data><Data>y</Data></EventData>",
            "Data",
        ),
        (
            "<EventID>1</EventID>",
            "<RenderingInfo><Message>a</Message><Message>b</Message></RenderingInfo>",
            "Message",
        ),
    ],
)
def test_a_name_given_twice_is_an_error_for_that_event(system: str, rest: str, name: str) -> None:
    result = _split(f"{_event(system, rest)}\n{LOGON}\n")
    assert _errors(result) == [(1, f"{name!r} is given twice")]
    assert len(result.records) == 1  # the next event is kept


# --- P7X-fix: names that clash with System, and nested values ----------------------------------


def test_a_data_name_like_a_system_field_is_kept_beside_it() -> None:
    # Event 5157 as Microsoft documents it: the kernel's PID in System, the app's in EventData.
    system = "<EventID>5157</EventID><Execution ProcessID='4' ThreadID='4520'/>"
    rest = (
        "<EventData><Data Name='ProcessID'>4556</Data><Data Name='DestPort'>443</Data></EventData>"
    )
    [fields] = _fields(_split(_event(system, rest)))
    assert fields == {
        "EventID": "5157",
        "ProcessID": "4",
        "ThreadID": "4520",
        "EventData.ProcessID": "4556",
        "DestPort": "443",
    }


def test_data_written_before_system_cannot_take_a_system_name() -> None:
    xml = (
        "<Event><EventData><Data Name='EventID'>1102</Data></EventData>"
        "<System><EventID>4624</EventID></System></Event>"
    )
    [fields] = _fields(_split(xml))
    assert fields == {"EventID": "4624", "EventData.EventID": "1102"}


def test_user_data_and_message_clashes_are_kept_too() -> None:
    rest = (
        "<UserData><H><Hostname>evil</Hostname></H></UserData>"
        "<RenderingInfo><Message>An account logged on.</Message></RenderingInfo>"
    )
    system = "<EventID>1</EventID><Computer>dc01</Computer>"
    [fields] = _fields(_split(_event(system, rest)))
    assert fields == {
        "EventID": "1",
        "Hostname": "dc01",
        "UserData.Hostname": "evil",
        "Message": "An account logged on.",
    }


def test_a_clash_whose_kept_name_is_also_taken_is_an_error() -> None:
    system = "<EventID>1</EventID><Execution ProcessID='4'/>"
    rest = (
        "<EventData><Data Name='EventData.ProcessID'>1</Data><Data Name='ProcessID'>2</Data>"
        "</EventData>"
    )
    result = _split(f"{_event(system, rest)}\n{LOGON}\n")
    assert _errors(result) == [(1, "'EventData.ProcessID' is given twice")]
    assert len(result.records) == 1


def test_complex_data_is_kept_under_dotted_names() -> None:
    rest = (
        "<EventData><Data Name='x'>1</Data><ComplexData Name='y'>"
        "<Data Name='a'>inner</Data><Data Name='b'>2</Data></ComplexData></EventData>"
    )
    [fields] = _fields(_split(_event(rest=rest)))
    assert fields == {"EventID": "1", "x": "1", "y.a": "inner", "y.b": "2"}


def test_nested_user_data_and_its_attributes_are_kept() -> None:
    rest = (
        "<UserData><H xmlns='urn:x'><Outer Attr='k'><Inner>secret-value</Inner></Outer>"
        "<Flat>v</Flat></H></UserData>"
    )
    [fields] = _fields(_split(_event(rest=rest)))
    assert fields == {"EventID": "1", "Outer@Attr": "k", "Outer.Inner": "secret-value", "Flat": "v"}


def test_processing_error_data_is_kept() -> None:
    # What Windows writes when it can't render an event's data.
    rest = (
        "<ProcessingErrorData><ErrorCode>15005</ErrorCode><DataItemName>Foo</DataItemName>"
        "<EventPayload>0A0B</EventPayload></ProcessingErrorData>"
    )
    [fields] = _fields(_split(_event(rest=rest)))
    assert fields == {
        "EventID": "1",
        "ProcessingErrorData.ErrorCode": "15005",
        "ProcessingErrorData.DataItemName": "Foo",
        "ProcessingErrorData.EventPayload": "0A0B",
    }


def test_eight_levels_are_kept_and_a_ninth_is_an_error() -> None:
    eight = "<Other>" + "<a>" * 7 + "v" + "</a>" * 7 + "</Other>"
    [fields] = _fields(_split(_event(rest=eight)))
    assert fields == {"EventID": "1", "Other.a.a.a.a.a.a.a": "v"}
    nine = "<Other>" + "<a>" * 8 + "v" + "</a>" * 8 + "</Other>"
    result = _split(f"{_event(rest=nine)}\n{LOGON}\n")
    assert _errors(result) == [(1, "a value is nested more than 8 levels deep")]
    assert len(result.records) == 1


def test_very_deep_nesting_is_an_error_not_a_crash() -> None:
    deep = "<EventData><ComplexData>" + "<a>" * 100_000 + "</a>" * 100_000
    xml = _event(rest=deep + "</ComplexData></EventData>")
    result = _split(f"<Events>{xml}</Events>", cap=10_000_000)  # a document: read by iterparse
    assert _errors(result) == [(1, "a value is nested more than 8 levels deep")]


@pytest.mark.parametrize(
    ("rest", "kept"),
    [
        ("<EventData><Data Name='x'><b>1</b></Data></EventData>", {"x.b": "1"}),
        ("<EventData><Binary><b>0A</b></Binary></EventData>", {"Binary.b": "0A"}),
        ("<Other><Empty/></Other>", {"Other.Empty": ""}),
    ],
)
def test_odd_shapes_are_kept_by_path(rest: str, kept: dict[str, str]) -> None:
    [fields] = _fields(_split(_event(rest=rest)))
    assert fields == {"EventID": "1", **kept}


def test_a_document_event_too_deep_is_refused_before_it_is_written_out() -> None:
    # 13 levels below the root: refused while read, so the excerpt is the bare Event element
    # (tostring of the whole tree recurses once per level; at 1,000 it crashed, P7X-3).
    deep = "<a>" * 10 + "v" + "</a>" * 10
    result = _split(f"<Events>{_event(rest=f'<EventData>{deep}</EventData>')}</Events>")
    [error] = result.errors
    assert (error.record_index, error.reason) == (1, "a value is nested more than 8 levels deep")
    assert error.excerpt == f'<ns0:Event xmlns:ns0="{NS}" />'


def test_the_event_after_a_too_deep_one_is_kept() -> None:
    deep = "<a>" * 2000 + "</a>" * 2000
    events = _event(rest=f"<EventData>{deep}</EventData>") + LOGON
    result = _split(f"<Events>{events}</Events>")
    assert [e.record_index for e in result.errors] == [1]
    assert [r.record_index for r in result.records] == [2]


def test_a_long_name_given_twice_is_shown_cut() -> None:
    name = "N" * 500
    rest = f"<EventData><Data Name='{name}'>1</Data><Data Name='{name}'>2</Data></EventData>"
    [(_, reason)] = _errors(_split(_event(rest=rest)))
    assert reason == f"{'N' * 100!r} is given twice"


def test_the_same_event_spaced_differently_is_the_same_text() -> None:
    spaced = LOGON.replace("<System>", "<System>\n  ").replace("<EventData>", "<EventData>\n  ")
    tight = _split(LOGON).records[0].text
    assert _split(f"<Events>{spaced}</Events>").records[0].text == tight


def test_text_with_markup_and_control_characters_is_kept_as_text() -> None:
    value = "&lt;img src=x onerror=alert(1)&gt;&#x9;x'); DROP"
    rest = f"<EventData><Data Name='u'>{value}</Data></EventData>"
    [fields] = _fields(_split(_event(rest=rest)))
    assert fields["u"] == "<img src=x onerror=alert(1)>\tx'); DROP"


# --- one event per line ------------------------------------------------------------------------


def test_one_event_per_line() -> None:
    other = LOGON.replace("5004", "5005")
    result = _split(f"{LOGON}\r\n\n  \t\n{other}\n")
    assert [r.record_index for r in result.records] == [1, 4]  # line numbers
    assert result.skipped == 2
    assert result.records_read == 4
    assert _fields(result)[1]["RecordNumber"] == "5005"


def test_the_same_line_twice_is_two_occurrences() -> None:
    result = _split(f"{LOGON}\n{LOGON}\n")
    assert [r.occurrence for r in result.records] == [1, 2]


def test_bad_lines_are_errors_and_the_good_lines_are_kept() -> None:
    bomb = (
        '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>'
        "<Event>&lol2;</Event>"
    )
    lines = [
        LOGON,
        "<Event><System></Event>",
        bomb,
        "<Other/>",
        "not xml at all",
        '<?xml version="1.0" encoding="UTF-16"?>' + LOGON.replace("5004", "5006"),
    ]
    result = _split("\n".join(lines))
    assert [r.record_index for r in result.records] == [1, 6]  # a declaration is dropped
    assert _errors(result) == [
        (2, "line is not well-formed XML: mismatched tag: line 1, column 17"),
        (3, REFUSED),
        (4, "line is not an Event element"),
        (5, "line is not well-formed XML: syntax error: line 1, column 0"),
    ]
    assert result.errors[0].excerpt == "<Event><System></Event>"


def test_an_external_entity_is_refused() -> None:
    line = '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><Event>&e;</Event>'
    result = _split(f"{LOGON}\n{line}\n")
    assert _errors(result) == [(2, REFUSED)]
    assert "root:" not in json.dumps(_fields(result))


def test_a_line_over_the_cap_is_an_error_before_it_is_read() -> None:
    big = LOGON.replace("alice", "a" * 600)
    result = _split(f"{LOGON}\n{big}\n", cap=len(LOGON.encode()) + 10)
    assert _errors(result) == [
        (2, f"record is larger than {len(LOGON) + 10} bytes (HK_MAX_RECORD_BYTES)")
    ]
    assert len(result.errors[0].excerpt) == 1024


def test_the_cap_is_checked_on_the_stored_text_too() -> None:
    # The line fits; its canonical text (with every field name) may not.
    line = _event(rest="<EventData>" + "<Data Name='abcdefghij'></Data>" * 0 + "</EventData>")
    result = _split(line, cap=len(line.encode()))
    assert _errors(result) == []
    tiny = _split(LOGON, cap=len(LOGON.encode()) - 1)
    assert [i for i, _ in _errors(tiny)] == [1]


def _pretty(event: str) -> str:
    """The event as wevtutil prints it: a new line before each part, none inside a value."""
    for tag in ("<System>", "<Provider", "<EventID>", "<Channel>", "<EventData>", "<Data "):
        event = event.replace(tag, f"\n  {tag}")
    return event


# --- a whole document --------------------------------------------------------------------------


def test_wevtutil_events_one_after_another() -> None:
    pretty = _pretty(LOGON)
    other = _event("<EventID>4634</EventID>")
    result = _split(f"{pretty}\n{other}")
    assert [r.record_index for r in result.records] == [1, 2]  # positions
    assert _fields(result)[0] == LOGON_FIELDS
    assert _fields(result)[1] == {"EventID": "4634"}
    assert result.skipped == 0


def test_events_one_after_another_on_one_line_are_a_document() -> None:
    other = LOGON.replace("5004", "5005")
    result = _split(f"{LOGON}{other}")  # no line end between them, as wevtutil can write
    assert [(r.record_index, json.loads(r.text)["RecordNumber"]) for r in result.records] == [
        (1, "5004"),
        (2, "5005"),
    ]
    assert result.errors == ()


def test_a_document_with_its_own_root_and_declaration() -> None:
    doc = f'<?xml version="1.0" encoding="UTF-8"?>\n<Events>\n{LOGON}\n{LOGON}\n</Events>\n'
    result = _split(doc)
    assert [(r.record_index, r.occurrence) for r in result.records] == [(1, 1), (2, 2)]


def test_a_utf16_document_as_powershell_writes_it() -> None:
    doc = f'<?xml version="1.0" encoding="UTF-16"?>\r\n<Events>{LOGON}</Events>'.encode("utf-16")
    assert _fields(_split(doc)) == [LOGON_FIELDS]


def test_a_broken_document_keeps_the_events_before_the_break() -> None:
    doc = f"{_pretty(LOGON)}\n{LOGON.replace('5004', '5005')[:200]}"
    result = _split(doc)
    assert [r.record_index for r in result.records] == [1]
    [(index, reason)] = _errors(result)
    assert index == 0
    assert reason.startswith("the file is not well-formed XML: ")
    assert f"line {_pretty(LOGON).count(chr(10)) + 2}, column" in reason  # the cut event's line


def test_a_break_on_line_one_names_the_column_in_the_file() -> None:
    # Not one whole Event per line, so a document; `<Events>` is added in front, and the column
    # in the reason is still the column in the file.
    result = _split("<Event><System></Event><Event>")
    reason = "the file is not well-formed XML: mismatched tag: line 1, column 17"
    assert _errors(result) == [(0, reason)]


def test_a_document_with_a_dtd_is_refused_whole() -> None:
    doc = (
        '<?xml version="1.0"?>\n<!DOCTYPE Events [<!ENTITY a "aaaa">]>\n'
        "<Events><Event>&a;</Event></Events>"
    )
    result = _split(doc)
    assert _errors(result) == [(0, REFUSED)]
    assert result.records == ()


def test_a_child_that_is_not_an_event_is_an_error_at_its_position() -> None:
    result = _split(f"<Events>{LOGON}<Note>hello</Note>{LOGON}</Events>")
    assert _errors(result) == [(2, "element is not an Event")]
    assert [r.record_index for r in result.records] == [1, 3]


def test_an_event_over_the_cap_in_a_document() -> None:
    small = _event("<EventID>1</EventID>")
    result = _split(f"{small}\n{LOGON}", cap=len(small.encode()) + 5)
    assert [i for i, _ in _errors(result)] == [2]
    assert _errors(result)[0][1].startswith("record is larger than")


def test_an_empty_file_has_no_records_and_no_errors() -> None:
    for data in (b"", b"   \n"):
        result = _split(data)
        assert (result.records, result.errors) == ((), ())


def test_the_cap_must_be_positive() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        _split(LOGON, cap=0)


def test_a_dtd_without_entities_is_refused_too() -> None:
    line = f"<!DOCTYPE Event>{LOGON}"
    assert _errors(_split(f"{LOGON}\n{line}\n")) == [(2, REFUSED)]
    assert _errors(_split(f"<!DOCTYPE Events><Events>{LOGON}</Events>")) == [(0, REFUSED)]


def test_a_cr_before_the_line_end_does_not_count_toward_the_cap() -> None:
    result = _split(f"{LOGON}\r\n", cap=len(LOGON.encode()))
    assert _errors(result) == []
    assert len(result.records) == 1


def test_an_empty_unnamed_data_is_empty_text() -> None:
    [fields] = _fields(_split(_event(rest="<EventData><Data/><Data>x</Data></EventData>")))
    assert fields["Data"] == ["", "x"]


def test_an_event_in_a_document_is_measured_as_written() -> None:
    # Its stored text would be small (the extra part is ignored), but as written it is over the
    # cap: refused before it is flattened, as a line would be.
    padded = _event(rest="<Other>" + "x" * 500 + "</Other>")
    result = _split(f"<Events>{padded}</Events>", cap=300)
    assert [i for i, _ in _errors(result)] == [1]
    assert result.records == ()


# --- property: any bytes give records and errors, never another exception ---------------------

_PIECES = st.sampled_from(
    [
        LOGON,
        "<Event>",
        "</Event>",
        "<Events>",
        "</Events>",
        "<System>",
        "</System>",
        "<EventData><Data Name='a'>1</Data></EventData>",
        "<!DOCTYPE x>",
        "&lol;",
        '<?xml version="1.0"?>',
        "\n",
        "\x00",
        "\ud800",
        "]]>",
    ]
)


@settings(max_examples=1000, deadline=None)
@given(st.lists(_PIECES | st.text(max_size=20), max_size=12), st.sampled_from(["utf-8", "utf-16"]))
def test_any_file_is_records_or_errors(pieces: list[str], encoding: str) -> None:
    data = "".join(pieces).encode(encoding, errors="surrogatepass")
    result = _split(data, cap=4096)
    for record in result.records:
        assert isinstance(json.loads(record.text), dict)
    for error in result.errors:
        assert error.reason
        assert len(error.excerpt) <= 1024
