"""Tests for the UDM Search grammar: Phase 4, Block 4.2 (`search/grammar.lark`, `search/parse.py`).

Rules: docs/udm-subset.md, "UDM Search grammar this SIEM implements" (settled in Block 4.0).
This block reads only the *shape* of a query. Whether a field exists, or a value fits its field, is
Block 4.3's job, so these tests use made-up field names such as `a` freely.
Columns in error messages count from 1, like an editor's.
"""

import time

import pytest

from hunter_killer.search.parse import (
    And,
    Comparison,
    Not,
    Number,
    Or,
    QuerySyntaxError,
    Regex,
    Text,
    parse_query,
)


def cmp(path: str, op: str, value: Text | Number | Regex, key: str | None = None) -> Comparison:
    # Positions are not part of equality (see parse.py), so tests can leave them out.
    return Comparison(path=path, key=key, op=op, value=value)


# --- comparisons ---------------------------------------------------------------------------------


def test_a_text_comparison() -> None:
    assert parse_query('principal.ip = "203.0.113.5"') == cmp(
        "principal.ip", "=", Text("203.0.113.5")
    )


@pytest.mark.parametrize("op", ["=", "!=", "<", "<=", ">", ">="])
def test_every_operator(op: str) -> None:
    assert parse_query(f"network.sent_bytes {op} 10") == cmp("network.sent_bytes", op, Number(10))


def test_spaces_around_the_operator_are_optional() -> None:
    assert parse_query("target.port>=22") == cmp("target.port", ">=", Number(22))


def test_a_number_is_written_bare() -> None:
    assert parse_query("target.port = 22") == cmp("target.port", "=", Number(22))
    assert parse_query('target.port = "22"') == cmp("target.port", "=", Text("22"))  # 4.3 refuses


def test_the_comparison_remembers_where_it_starts() -> None:
    found = parse_query('a = 1 AND\n  bb = "x"')
    assert isinstance(found, And)
    second = found.items[1]
    assert isinstance(second, Comparison)
    assert (second.line, second.column) == (2, 3)


def test_string_escapes_are_only_quote_and_backslash() -> None:
    assert parse_query(r'a = "say \"hi\" \\o/"') == cmp("a", "=", Text('say "hi" \\o/'))


def test_an_empty_string_is_a_value() -> None:
    assert parse_query('a != ""') == cmp("a", "!=", Text(""))


def test_sql_inside_a_string_is_just_text() -> None:
    sneaky = "x' OR 1=1; DROP TABLE events; --"
    assert parse_query(f'a = "{sneaky}"') == cmp("a", "=", Text(sneaky))


def test_a_regex() -> None:
    assert parse_query("a = /admin/") == cmp("a", "=", Regex("admin", nocase=False))


def test_a_regex_with_nocase_in_any_case() -> None:
    assert parse_query("a = /admin/ nocase") == cmp("a", "=", Regex("admin", nocase=True))
    assert parse_query("a != /admin/ NOCASE") == cmp("a", "!=", Regex("admin", nocase=True))


def test_a_regex_keeps_its_own_escapes_but_unescapes_the_slash() -> None:
    # `\/` writes a slash (udm-subset.md); every other backslash is RE2's business, kept as typed.
    assert parse_query(r"a = /^\/usr\/bin\/\w+\.sh$/") == cmp(
        "a", "=", Regex(r"^/usr/bin/\w+\.sh$", nocase=False)
    )


def test_a_map_key() -> None:
    assert parse_query('additional.fields["userIdentity.arn"] = "x"') == cmp(
        "additional.fields", "=", Text("x"), key="userIdentity.arn"
    )


# --- AND, OR, NOT, brackets ----------------------------------------------------------------------


def test_and_collects_every_item() -> None:
    assert parse_query("a = 1 AND b = 2 AND c = 3") == And(
        (cmp("a", "=", Number(1)), cmp("b", "=", Number(2)), cmp("c", "=", Number(3)))
    )


def test_or_collects_every_item() -> None:
    assert parse_query("a = 1 OR b = 2") == Or((cmp("a", "=", Number(1)), cmp("b", "=", Number(2))))


def test_keywords_in_any_case() -> None:
    assert parse_query("a = 1 and b = 2 And c = 3") == parse_query("a = 1 AND b = 2 AND c = 3")
    assert parse_query("not a = 1") == Not(cmp("a", "=", Number(1)))


def test_not_can_repeat() -> None:
    assert parse_query("NOT NOT a = 1") == Not(Not(cmp("a", "=", Number(1))))


def test_not_binds_tighter_than_and() -> None:
    assert parse_query("NOT a = 1 AND b = 2") == And(
        (Not(cmp("a", "=", Number(1))), cmp("b", "=", Number(2)))
    )


def test_brackets_allow_mixing() -> None:
    assert parse_query("(a = 1 AND b = 2) OR c = 3") == Or(
        (And((cmp("a", "=", Number(1)), cmp("b", "=", Number(2)))), cmp("c", "=", Number(3)))
    )
    assert parse_query("a = 1 AND (b = 2 OR NOT c = 3)") == And(
        (
            cmp("a", "=", Number(1)),
            Or((cmp("b", "=", Number(2)), Not(cmp("c", "=", Number(3))))),
        )
    )


def test_a_field_name_may_start_with_a_keyword() -> None:
    # A keyword is a whole word: "notes", "android" and "order" are names.
    assert parse_query('notes.x = "1" AND android = "2" AND OR_ = "3"') == And(
        (cmp("notes.x", "=", Text("1")), cmp("android", "=", Text("2")), cmp("OR_", "=", Text("3")))
    )


def test_a_query_may_span_lines() -> None:
    assert parse_query('a = "1"\n  AND\n\tb = "2"\n') == And(
        (cmp("a", "=", Text("1")), cmp("b", "=", Text("2")))
    )


def test_the_udm_subset_example_queries_parse() -> None:
    # The five example queries in docs/udm-subset.md, "Example UDM Search queries".
    examples = [
        'metadata.event_type = "USER_LOGIN" AND security_result.action = "BLOCK"',
        'principal.ip = "203.0.113.5" AND target.application = "sshd"',
        'metadata.event_type = "USER_RESOURCE_UPDATE_PERMISSIONS" AND principal.user.userid = '
        "/admin/ nocase",
        'metadata.product_event_type = "ConsoleLogin" AND NOT '
        'principal.ip_geo_artifact.location.country_or_region = "United States"',
        'principal.ip = "10.0.1.15" AND target.port = 22',
    ]
    for query in examples:
        assert isinstance(parse_query(query), And), query


# --- refusals ------------------------------------------------------------------------------------


def _error(query: str) -> str:
    with pytest.raises(QuerySyntaxError) as caught:
        parse_query(query)
    return str(caught.value)


@pytest.mark.parametrize(
    ("query", "message"),
    [
        (
            "a = 1 AND b = 2 OR c = 3",
            "line 1, column 17: AND and OR can't be mixed without brackets; "
            "write (x AND y) OR z or x AND (y OR z)",
        ),
        (
            "a = 1 OR b = 2 AND c = 3",
            "line 1, column 16: AND and OR can't be mixed without brackets; "
            "write (x AND y) OR z or x AND (y OR z)",
        ),
        (
            "target.application = sshd",
            'line 1, column 22: text values need double quotes, such as "text"',
        ),
        (
            "target.application = 'sshd'",
            "line 1, column 22: single quotes aren't allowed; use double quotes",
        ),
        (
            'a = "abc',
            'line 1, column 5: a string must end with " and may use only the escapes \\" and \\\\',
        ),
        (
            r'a = "tab\t"',
            'line 1, column 5: a string must end with " and may use only the escapes \\" and \\\\',
        ),
        ("a = /abc", "line 1, column 5: a /regex/ must end with /"),
        ("a = //", "line 1, column 5: a /regex/ can't be empty"),
        (
            "a = -1",
            "line 1, column 5: unexpected '-'; expected a quoted string, a number or /regex/",
        ),
        ('a = "x" nocase', "line 1, column 9: nocase goes only after a /regex/, as in /x/ nocase"),
        (
            "a == 1",
            "line 1, column 4: unexpected '='; expected a quoted string, a number or /regex/",
        ),
        ("a = 1 b = 2", "line 1, column 7: unexpected 'b'; expected AND, OR or the end"),
        ("a = 1 & b = 2", "line 1, column 7: unexpected character '&'"),
        ("= 1", "line 1, column 1: unexpected '='; expected a field name, NOT or ("),
        ("a = 1)", "line 1, column 6: unexpected ')'; expected the end"),
        ("a = 1 AND", "the query ended early; expected a field name, NOT or ("),
        ("(a = 1", "the query ended early; expected )"),
        ("a =", "the query ended early; expected a quoted string, a number or /regex/"),
        ("", "the query is empty"),
        (" \n\t ", "the query is empty"),
    ],
)
def test_refusals_say_where_and_why(query: str, message: str) -> None:
    assert _error(query) == message


def test_the_error_carries_line_and_column() -> None:
    with pytest.raises(QuerySyntaxError) as caught:
        parse_query('a = "1" AND\nb = sshd')
    assert (caught.value.line, caught.value.column) == (2, 5)


# --- size ----------------------------------------------------------------------------------------


def test_a_long_query_parses_quickly() -> None:
    # LALR parsing takes time in step with the length: 5,000 comparisons, well under a second.
    query = " OR ".join(f'a{i} = "{i}"' for i in range(5000))
    started = time.perf_counter()
    found = parse_query(query)
    assert isinstance(found, Or) and len(found.items) == 5000
    assert time.perf_counter() - started < 2.0


def test_deep_brackets_do_not_overflow() -> None:
    # The tree is built while parsing (no second recursive pass), so deep nesting is fine here.
    query = "(" * 2000 + "a = 1" + ")" * 2000
    assert parse_query(query) == cmp("a", "=", Number(1))
