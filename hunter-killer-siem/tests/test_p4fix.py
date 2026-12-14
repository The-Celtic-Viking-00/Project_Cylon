"""Tests for Block P4-fix: the fixes from the Phase 4 security review (Don, 2026-12-11).

Report: https://claude.ai/artifact/CAyUaf64GQuJTnCWHjegh8. Rules: docs/architecture.md ("The
`search` command", "Reading search text", "Checking a query", "Time in searches", "Settings") and
docs/udm-subset.md ("UDM Search grammar this SIEM implements"). Every finding of the review has a
test here that failed before the fix:

- F1: a stored row that no longer reads is listed in `unreadable`, never fatal (Don: choice A).
- F2: a bare word or a lone field name is a clean error, not `IndexError`.
- F3: at most 20 regexes per query (Don: choice B); each distinct pattern is checked once.
- F4: a lone surrogate is refused with its line and column, before anything else.
- F5: `HK_MAX_SEARCH_RESULTS` is at most 100,000 (Don: choice C); storage errors print as one line.
"""

import json
import logging
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import duckdb
import pytest

from hunter_killer import cli
from hunter_killer.config import Settings, get_settings
from hunter_killer.search import SearchResult, UnreadableRow, search
from hunter_killer.search import check as check_module
from hunter_killer.search.check import QueryError, check_query
from hunter_killer.search.parse import QuerySyntaxError, _expected, parse_query
from hunter_killer.storage.connection import StorageError, connect
from hunter_killer.storage.rows import StoredEvent
from hunter_killer.storage.schema import create_schema
from hunter_killer.storage.writer import write
from hunter_killer.udm import LogType, UdmEvent, make_event_id

# Typed backslash-u escapes become real characters in the editing tools, so build them with chr().
LONE = chr(0xDCFF)  # what a non-UTF-8 byte 0xFF becomes in a command-line argument
HIGH = chr(0xD800)
ESC = chr(0x1B)

T0 = datetime(2026, 12, 10, 8, 0, tzinfo=UTC)
START, END = T0 - timedelta(hours=1), T0 + timedelta(hours=1)
RANGE = ["--start", "2026-12-10T07:00:00Z", "--end", "2026-12-10T09:00:00Z"]


# --- F2: a bare word -----------------------------------------------------------------------------


@pytest.mark.parametrize("word", ["A", "mimikatz", "  mimikatz  ", "admin_1"])
def test_a_bare_word_gets_a_hint(word: str) -> None:
    # "A" is the input Hypothesis found (saved as crashes/p4/parse_bare_word.txt).
    with pytest.raises(QuerySyntaxError) as caught:
        parse_query(word)
    bare = word.strip()
    assert str(caught.value) == (
        f"{bare} alone is not a search; compare a field with a value, such as "
        f'principal.hostname = "{bare}"'
    )


@pytest.mark.parametrize("word", ["NOT", "and", "Or", "nocase"])
def test_a_lone_keyword_keeps_the_grammar_message(word: str) -> None:
    with pytest.raises(QuerySyntaxError) as caught:
        parse_query(word)
    assert "alone is not a search" not in str(caught.value)


@pytest.mark.parametrize(
    "text", ["principal.hostname", "principal.ip", 'additional.fields["k"]', 'a = "x" AND b']
)
def test_a_field_name_alone_asks_for_an_operator(text: str) -> None:
    # "principal.hostname" is saved as crashes/p4/parse_bare_path.txt.
    ended = "^the query ended early; expected an operator such as =$"
    with pytest.raises(QuerySyntaxError, match=ended):
        parse_query(text)


def test_two_bare_words_ask_for_an_operator_with_the_place() -> None:
    with pytest.raises(QuerySyntaxError) as caught:
        parse_query("mimikatz admin")
    expected = "line 1, column 10: unexpected 'admin'; expected an operator such as ="
    assert str(caught.value) == expected
    assert (caught.value.line, caught.value.column) == (1, 10)


@pytest.mark.parametrize("at_end", [True, False])
def test_expected_never_fails_on_an_empty_list(at_end: bool) -> None:
    assert _expected(set(), at_end=at_end) == "more of the query"
    assert _expected({"$END"}, at_end=True) == "more of the query"


# --- F4: broken characters -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "line", "column", "shown"),
    [
        ('principal.hostname = "don' + LONE + '"', 1, 26, "\\udcff"),
        ("principal.hostname = /don" + LONE + "/", 1, 26, "\\udcff"),
        ('additional.fields["' + LONE + '"] = "v"', 1, 20, "\\udcff"),
        ('principal.hostname = "a" OR\ntarget.hostname = "' + HIGH + '"', 2, 20, "\\ud800"),
        (LONE + " broken ( syntax", 1, 1, "\\udcff"),  # refused before the syntax is read
    ],
)
def test_a_lone_surrogate_is_refused_with_its_place(
    text: str, line: int, column: int, shown: str
) -> None:
    with pytest.raises(QueryError) as caught:
        check_query(text)
    assert str(caught.value) == (
        f"line {line}, column {column}: the query holds a character that isn't valid text "
        f"({shown}); check that the terminal uses UTF-8"
    )
    assert (caught.value.line, caught.value.column) == (line, column)


# --- F3: the regex limit and the cache ---------------------------------------------------------


def _regexes(count: int) -> str:
    return " OR ".join(f"principal.hostname = /p4fix{i}/" for i in range(count))


def test_twenty_regexes_are_allowed() -> None:
    check_query(_regexes(20))


def test_twenty_one_regexes_are_refused() -> None:
    with pytest.raises(QueryError, match="^the query has 21 regexes; the most is 20$"):
        check_query(_regexes(21))


def test_regexes_are_counted_at_every_level() -> None:
    inner = " OR ".join(f"target.hostname = /n{i}/ nocase" for i in range(11))
    text = f"({_regexes(10)}) AND NOT ({inner})"
    with pytest.raises(QueryError, match="^the query has 21 regexes; the most is 20$"):
        check_query(text)


def test_the_limit_counts_regexes_not_comparisons() -> None:
    plain = " OR ".join(f'principal.hostname = "h{i}"' for i in range(40))
    check_query(f"({plain}) AND ({_regexes(20)})")


@pytest.fixture
def connects(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """Counts the throwaway DuckDB databases the regex check opens, with an empty cache."""
    calls: list[str] = []
    real = duckdb.connect

    def counting(database: str = ":memory:", **kwargs: Any) -> duckdb.DuckDBPyConnection:
        calls.append(database)
        return real(database, **kwargs)

    check_module._re2_problem.cache_clear()
    monkeypatch.setattr(duckdb, "connect", counting)  # check.py looks it up on the module
    yield calls
    check_module._re2_problem.cache_clear()


def test_each_distinct_pattern_is_checked_once(connects: list[str]) -> None:
    check_query(" OR ".join(["principal.hostname = /p4fix-same/"] * 20))
    check_query("target.hostname = /p4fix-same/ nocase")  # nocase doesn't change validity
    assert len(connects) == 1
    check_query("target.hostname = /p4fix-other/")
    assert len(connects) == 2


def test_a_refused_pattern_is_refused_again_from_the_cache(connects: list[str]) -> None:
    for _ in range(2):
        with pytest.raises(QueryError, match=r"/\(/ is not a pattern RE2 can run: "):
            check_query("principal.hostname = /(/")
    assert len(connects) == 1


# --- F1: a stored row that no longer reads -------------------------------------------------------


def _event(n: int, minute: int) -> UdmEvent:
    return UdmEvent.model_validate(
        {
            "metadata": {
                "id": make_event_id(LogType.NIX_SYSTEM, f"p4fix {n}", 1),
                "event_type": "USER_LOGIN",
                "event_timestamp": T0 + timedelta(minutes=minute),
                "log_type": "NIX_SYSTEM",
            },
            "principal": {"hostname": "web1", "ip": ["203.0.113.5"]},
            "target": {"user": {"userid": f"user{n}"}},
        }
    )


EVENTS = [_event(1, 0), _event(2, 1), _event(3, 2)]  # oldest first; record numbers 1, 2, 3
LOGINS = 'metadata.event_type = "USER_LOGIN"'


def _spoil(con: duckdb.DuckDBPyConnection, event: UdmEvent, stored: str | None = None) -> None:
    """Make one stored row fail today's model: the shape the code pushed before P1-fix stored."""
    if stored is None:
        document = json.loads(event.model_dump_json())
        document["principal"]["ip"] = ["fe80::2%evil"]  # scoped IPv6, refused since P1-fix
        stored = json.dumps(document)
    con.execute("UPDATE events SET event = ? WHERE event_id = ?", [stored, event.metadata.id])


def _store(path: Path, sources: list[str] | None = None) -> duckdb.DuckDBPyConnection:
    con = connect(path)
    create_schema(con)
    names = sources or ["auth.log"] * len(EVENTS)
    write(
        con,
        [
            StoredEvent(event=e, source_file=name, record_index=i + 1)
            for i, (e, name) in enumerate(zip(EVENTS, names, strict=True))
        ],
    )
    return con


@pytest.fixture
def con(tmp_path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    c = _store(tmp_path / "hk.duckdb")
    yield c
    c.close()


def test_a_row_that_no_longer_reads_is_listed_not_fatal(
    con: duckdb.DuckDBPyConnection, caplog: pytest.LogCaptureFixture
) -> None:
    _spoil(con, EVENTS[1])
    with caplog.at_level(logging.WARNING, logger="hunter_killer.search.run"):
        result = search(con, LOGINS, START, END)
    assert result.events == [EVENTS[2], EVENTS[0]]  # the others, newest first
    assert result.unreadable == (UnreadableRow(EVENTS[1].metadata.id, "auth.log", 2),)
    assert result.capped is False
    [record] = caplog.records
    assert record.levelno == logging.WARNING
    message = record.getMessage()
    assert EVENTS[1].metadata.id in message and "auth.log" in message and "record 2" in message
    assert "principal.ip" in message and "scoped IPv6" in message  # where and why
    assert "evil" not in message  # never the stored value: log text can be hostile


# The column's JSON type refuses text that isn't JSON at all, so these are JSON of the wrong shape.
@pytest.mark.parametrize("stored", ["{}", "[]", '"text"', '{"metadata": 5}'])
def test_any_row_pydantic_refuses_is_listed(con: duckdb.DuckDBPyConnection, stored: str) -> None:
    _spoil(con, EVENTS[0], stored)
    result = search(con, LOGINS, START, END)
    assert result.events == [EVENTS[2], EVENTS[1]]
    assert result.unreadable == (UnreadableRow(EVENTS[0].metadata.id, "auth.log", 1),)


def test_an_unreadable_row_still_counts_toward_the_cap(con: duckdb.DuckDBPyConnection) -> None:
    _spoil(con, EVENTS[2])  # the newest
    result = search(con, LOGINS, START, END, max_results=2)
    assert result.events == [EVENTS[1]]
    assert [row.record_index for row in result.unreadable] == [3]
    assert result.capped is True


def test_a_clean_search_has_no_unreadable_rows(con: duckdb.DuckDBPyConnection) -> None:
    assert search(con, LOGINS, START, END).unreadable == ()
    assert SearchResult([], False).unreadable == ()  # the old two-argument form still works


# --- F5: the cap's upper limit -------------------------------------------------------------------


def test_the_cap_setting_may_be_a_hundred_thousand(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HK_MAX_SEARCH_RESULTS", "100000")
    assert get_settings().max_search_results == 100_000


@pytest.mark.parametrize("bad", [100_001, 2**63 - 1, 10**23])
def test_the_cap_setting_has_an_upper_limit(bad: int) -> None:
    with pytest.raises(ValueError, match="max_search_results"):
        Settings(max_search_results=bad)


@pytest.mark.parametrize("bad", [0, 100_001, 2**63 - 1])
def test_search_takes_a_cap_of_1_to_100000(con: duckdb.DuckDBPyConnection, bad: int) -> None:
    with pytest.raises(ValueError, match=rf"^max_results must be 1 to 100,000, got {bad}$"):
        search(con, LOGINS, START, END, max_results=bad)
    assert len(search(con, LOGINS, START, END, max_results=100_000).events) == 3


# --- the command ---------------------------------------------------------------------------------


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)  # no stray .env file
    monkeypatch.setenv("HK_DB_PATH", str(tmp_path / "hk.duckdb"))
    monkeypatch.setenv("HK_INBOX_DIR", str(tmp_path / "inbox"))
    monkeypatch.setenv("HK_ARCHIVE_DIR", str(tmp_path / "archive"))
    monkeypatch.setenv("HK_REJECTED_DIR", str(tmp_path / "rejected"))
    return tmp_path


def _run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = cli.main(["search", *args])
    out, err = capsys.readouterr()
    return code, out, err


def _warnings(err: str) -> list[str]:
    # The log's own WARNING line goes to stderr too; the command's line starts with its name.
    return [line for line in err.splitlines() if line.startswith("hunter-killer: ")]


def test_the_command_shows_the_rest_and_names_the_file_to_reprocess(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    con = _store(home / "hk.duckdb", ["a.log.gz", "b.log.gz", "b.log.gz"])
    _spoil(con, EVENTS[1])
    _spoil(con, EVENTS[2])
    _spoil(con, EVENTS[0], "{}")
    con.close()
    code, out, err = _run(capsys, LOGINS, *RANGE)
    assert code == 1
    assert out == "0 events\n"
    assert _warnings(err) == [
        "hunter-killer: 1 stored event from a.log.gz can't be read by this version; "
        "run: hunter-killer reprocess a.log.gz",
        "hunter-killer: 2 stored events from b.log.gz can't be read by this version; "
        "run: hunter-killer reprocess b.log.gz",
    ]


def test_the_command_still_prints_the_readable_events(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    con = _store(home / "hk.duckdb")
    _spoil(con, EVENTS[1])
    con.close()
    code, out, err = _run(capsys, LOGINS, *RANGE)
    assert code == 1
    assert out.splitlines() == [
        "2026-12-10T08:02:00Z USER_LOGIN principal.hostname=web1 principal.ip=203.0.113.5"
        " target.user.userid=user3",
        "2026-12-10T08:00:00Z USER_LOGIN principal.hostname=web1 principal.ip=203.0.113.5"
        " target.user.userid=user1",
        "2 events",
    ]
    assert len(_warnings(err)) == 1


def test_a_hostile_file_name_in_the_warning_is_printable_and_quoted(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    name = "evil" + ESC + "[31m name.log"
    con = _store(home / "hk.duckdb", [name] * 3)
    _spoil(con, EVENTS[0], "{}")
    con.close()
    code, _, err = _run(capsys, LOGINS, *RANGE)
    assert code == 1
    [line] = _warnings(err)
    assert line.isprintable()
    assert line.endswith("run: hunter-killer reprocess 'evil\\x1b[31m name.log'")


def test_json_lists_the_unreadable_rows(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    con = _store(home / "hk.duckdb")
    _spoil(con, EVENTS[1])
    con.close()
    code, out, _ = _run(capsys, LOGINS, *RANGE, "--json")
    assert code == 1
    document = json.loads(out)
    assert list(document) == ["capped", "events", "unreadable"]
    assert document["unreadable"] == [
        {"event_id": EVENTS[1].metadata.id, "source_file": "auth.log", "record_index": 2}
    ]
    assert [UdmEvent.model_validate(e) for e in document["events"]] == [EVENTS[2], EVENTS[0]]


@pytest.mark.parametrize(
    "query", ["mimikatz", "principal.ip", 'principal.hostname = "a' + LONE + '"']
)
def test_the_command_refuses_bare_words_and_broken_characters_in_one_line(
    home: Path, capsys: pytest.CaptureFixture[str], query: str
) -> None:
    _store(home / "hk.duckdb").close()
    code, out, err = _run(capsys, query, *RANGE)
    assert (code, out) == (2, "")
    assert err.startswith("hunter-killer: ") and err.count("\n") == 1
    assert err.rstrip("\n").isprintable()
    assert "query failed" not in err  # a query mistake, not a storage fault


def test_a_huge_cap_setting_is_a_bad_setting(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HK_MAX_SEARCH_RESULTS", str(2**63 - 1))
    code, out, err = _run(capsys, LOGINS, *RANGE)
    assert (code, out) == (2, "")
    assert err.startswith("hunter-killer: bad setting: ") and "HK_MAX_SEARCH_RESULTS" in err


def test_a_storage_error_is_one_printable_line(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # DuckDB's messages run over several lines (LINE 1: ... with a ^ under the place).
    def failing(*_: object, **__: object) -> SearchResult:
        message = "query failed: Conversion Error " + ESC + "[31m\n\nLINE 1: ... LIMIT ?\n  ^"
        raise StorageError(message)

    _store(home / "hk.duckdb").close()
    monkeypatch.setattr(cli, "search", failing)
    code, out, err = _run(capsys, LOGINS, *RANGE)
    assert (code, out) == (2, "")
    assert err == "hunter-killer: query failed: Conversion Error \\x1b[31m\n"
