"""Tests for checking a query against the field map: Phase 4, Block 4.3 (`search/check.py`).

Rules: docs/udm-subset.md, "UDM Search grammar this SIEM implements" ("Values must fit the field",
"Limits"); docs/architecture.md, "Checking a query". Limits: Don, 2026-12-11 (10,000 characters,
32 levels). Every refusal is tested with its exact message and place.
"""

import pytest

from hunter_killer.search.check import (
    MAX_DEPTH,
    MAX_LENGTH,
    And,
    Compare,
    Not,
    Or,
    QueryError,
    check_query,
)
from hunter_killer.search.errors import SearchError
from hunter_killer.search.fields import FIELDS, UnknownField, additional_field
from hunter_killer.search.parse import QuerySyntaxError, Regex


def _error(query: str) -> str:
    with pytest.raises(SearchError) as caught:
        check_query(query)
    return str(caught.value)


# --- what passes ---------------------------------------------------------------------------------


def test_a_text_comparison_holds_its_field_map_entry() -> None:
    found = check_query('target.application = "sshd"')
    assert found == Compare(FIELDS["target.application"], "=", "sshd")


def test_a_number_comparison() -> None:
    assert check_query("network.sent_bytes >= 1000000") == Compare(
        FIELDS["network.sent_bytes"], ">=", 1000000
    )


def test_seconds_takes_a_number_and_every_comparison() -> None:
    for op in ("=", "!=", "<", "<=", ">", ">="):
        assert check_query(f"metadata.event_timestamp.seconds {op} 1704067200") == Compare(
            FIELDS["metadata.event_timestamp.seconds"], op, 1704067200
        )


def test_a_fixed_list_value() -> None:
    assert check_query('security_result.action != "BLOCK"') == Compare(
        FIELDS["security_result.action"], "!=", "BLOCK"
    )


def test_a_regex_on_text_and_on_ip() -> None:
    assert check_query("principal.user.userid = /admin/ nocase") == Compare(
        FIELDS["principal.user.userid"], "=", Regex("admin", nocase=True)
    )
    assert check_query(r"principal.ip != /^10\./") == Compare(
        FIELDS["principal.ip"], "!=", Regex(r"^10\.", nocase=False)
    )


def test_an_ip_is_turned_into_the_one_stored_form() -> None:
    # Storage keeps str(ip): IPv6 lower case and shortened. A search written another way still
    # compares like with like.
    assert check_query('principal.ip = "2001:DB8:0:0:0:0:0:1"') == Compare(
        FIELDS["principal.ip"], "=", "2001:db8::1"
    )
    assert check_query('target.ip = "192.0.2.7"') == Compare(FIELDS["target.ip"], "=", "192.0.2.7")


def test_an_additional_key() -> None:
    assert check_query('additional.fields["userIdentity.arn"] = /root/') == Compare(
        additional_field("userIdentity.arn"), "=", Regex("root", nocase=False)
    )


def test_text_may_be_empty() -> None:
    assert check_query('principal.hostname != ""') == Compare(
        FIELDS["principal.hostname"], "!=", ""
    )


def test_and_or_not_keep_their_shape() -> None:
    found = check_query(
        '(principal.ip = "192.0.2.1" OR target.port = 22) AND '
        'NOT metadata.event_type = "USER_LOGIN"'
    )
    assert found == And(
        (
            Or(
                (
                    Compare(FIELDS["principal.ip"], "=", "192.0.2.1"),
                    Compare(FIELDS["target.port"], "=", 22),
                )
            ),
            Not(Compare(FIELDS["metadata.event_type"], "=", "USER_LOGIN")),
        )
    )


def test_the_comparison_keeps_its_place() -> None:
    found = check_query("target.port = 1 OR\n  target.port = 22")
    assert isinstance(found, Or)
    second = found.items[1]
    assert isinstance(second, Compare)
    assert (second.line, second.column) == (2, 3)


def test_the_udm_subset_example_queries_pass_every_check() -> None:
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
        assert isinstance(check_query(query), And), query


# --- refusals ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("query", "message"),
    [
        # fields
        (
            'principal.hostnme = "x"',
            "line 1, column 1: unknown field principal.hostnme; did you mean principal.hostname?",
        ),
        (
            'principal.hostname["k"] = "x"',
            "line 1, column 1: only additional.fields and <noun>.asset.attribute.labels "
            'take a ["key"]',
        ),
        (
            'additional.fields = "x"',
            'line 1, column 1: additional.fields needs a key, as in additional.fields["key"]',
        ),
        (
            'additional.fields["a\\\\b"] = "x"',
            "line 1, column 1: additional.fields key 'a\\\\b' can't be searched: use 1 to 128 "
            'characters, none of them " or \\ or a control character',
        ),
        (
            'metadata.event_timestamp = "2026-12-10"',
            "line 1, column 1: metadata.event_timestamp can't be compared directly; use "
            "metadata.event_timestamp.seconds (seconds since 1970) or the time range",
        ),
        # numbers
        (
            'target.port = "22"',
            "line 1, column 1: target.port is a number: write 22 without quotes",
        ),
        ('target.port = "ssh"', "line 1, column 1: target.port is a number"),
        (
            "target.port = /22/",
            "line 1, column 1: target.port is a number: a /regex/ can't match it",
        ),
        ("target.port = 65536", "line 1, column 1: target.port must be 0 to 65535"),
        (
            "network.sent_bytes = 9223372036854775808",
            "line 1, column 1: network.sent_bytes must be 0 to 9223372036854775807",
        ),
        # text and IP
        ("target.application = 22", 'line 1, column 1: target.application is text: write "22"'),
        (
            'target.application > "a"',
            "line 1, column 1: < <= > >= work only on number fields; target.application is text",
        ),
        ('principal.ip = "999.1.1.1"', "line 1, column 1: '999.1.1.1' is not an IP address"),
        (
            'principal.ip = "10.0.0.0/8"',
            "line 1, column 1: principal.ip takes one address; ranges such as 10.0.0.0/8 "
            "aren't supported yet",
        ),
        (
            "principal.ip = 3232235777",
            'line 1, column 1: principal.ip is an IP address: write "3232235777"',
        ),
        # fixed lists
        (
            'metadata.event_type = "user_login"',
            'line 1, column 1: "user_login" is not a metadata.event_type value; did you mean '
            '"USER_LOGIN"? (values are case-sensitive)',
        ),
        (
            'metadata.event_type = "USER_LOGON"',
            'line 1, column 1: "USER_LOGON" is not a metadata.event_type value; did you mean '
            '"USER_LOGIN"?',
        ),
        (
            'security_result.action = "NOPE_NOTHING_LIKE_IT"',
            'line 1, column 1: "NOPE_NOTHING_LIKE_IT" is not a security_result.action value',
        ),
        (
            "metadata.event_type = /USER_.*/",
            "line 1, column 1: metadata.event_type is a fixed list: a /regex/ can't be used; "
            "write the values out with OR",
        ),
        (
            "metadata.log_type = 3",
            "line 1, column 1: metadata.log_type is a fixed list: write a quoted value",
        ),
        # operators
        (
            "principal.hostname < /a/",
            "line 1, column 1: a /regex/ works only with = and !=",
        ),
        # the place is the comparison's, also deep inside
        (
            'target.port = 22 AND\n   (NOT target.port = "x")',
            "line 2, column 9: target.port is a number",
        ),
    ],
)
def test_refusals_say_where_and_why(query: str, message: str) -> None:
    assert _error(query) == message


def test_a_query_error_carries_line_and_column() -> None:
    with pytest.raises(QueryError) as caught:
        check_query('target.port = 1 AND\n  target.port = "x"')
    assert (caught.value.line, caught.value.column) == (2, 3)


def test_every_search_error_shares_one_base() -> None:
    # The command line catches SearchError once, whatever went wrong.
    assert issubclass(QuerySyntaxError, SearchError)
    assert issubclass(UnknownField, SearchError)
    assert issubclass(QueryError, SearchError)
    with pytest.raises(QuerySyntaxError):
        check_query("a = ")


def test_a_very_long_number_is_refused_by_the_parser() -> None:
    assert _error("target.port = " + "9" * 20) == (
        "line 1, column 15: the number is too long (at most 19 digits)"
    )
    # Python itself would refuse to read more than 4,300 digits; the parser stops it first.
    assert "too long" in _error("target.port = " + "9" * 5000)


# --- limits (Don, 2026-12-11) --------------------------------------------------------------------


def test_the_limits_are_dons_numbers() -> None:
    assert (MAX_LENGTH, MAX_DEPTH) == (10_000, 32)


def test_a_query_of_exactly_the_maximum_length_is_read() -> None:
    query = 'target.application = "' + "x" * (MAX_LENGTH - 23) + '"'
    assert len(query) == MAX_LENGTH
    assert isinstance(check_query(query), Compare)


def test_a_longer_query_is_refused_before_parsing() -> None:
    query = 'target.application = "' + "x" * (MAX_LENGTH - 22) + '"'
    assert len(query) == MAX_LENGTH + 1
    assert _error(query) == "the query is 10,001 characters long; the most is 10,000"
    # Refused before parsing: even broken text that long gets the length message.
    assert (
        _error("(" * (MAX_LENGTH + 1)) == "the query is 10,001 characters long; the most is 10,000"
    )


def _nots(count: int) -> str:
    return "NOT " * count + "target.port = 22"


def test_nesting_up_to_the_limit_is_read() -> None:
    # A comparison is level 1; each NOT, AND or OR around it adds one.
    found = check_query(_nots(MAX_DEPTH - 1))
    for _ in range(MAX_DEPTH - 1):
        assert isinstance(found, Not)
        found = found.item
    assert found == Compare(FIELDS["target.port"], "=", 22)


def test_deeper_nesting_is_refused() -> None:
    assert _error(_nots(MAX_DEPTH)) == "the query nests 33 levels deep; the most is 32"


def test_and_or_count_as_levels_too() -> None:
    inner = "target.port = 22"
    for i in range(MAX_DEPTH - 1):
        joiner = "AND" if i % 2 else "OR"
        inner = f"(target.port = 1 {joiner} {inner})"
    assert isinstance(check_query(inner), And | Or)  # 31 groups + the comparison = 32
    assert _error(f"NOT {inner}") == "the query nests 33 levels deep; the most is 32"


def test_brackets_alone_add_no_level() -> None:
    assert check_query("(" * 100 + "target.port = 22" + ")" * 100) == Compare(
        FIELDS["target.port"], "=", 22
    )


def test_thousands_of_nots_are_refused_without_overflow() -> None:
    assert _error(_nots(2400)) == "the query nests 2401 levels deep; the most is 32"


def test_a_scoped_ipv6_address_is_refused() -> None:
    """Block P1-fix (Don, 2026-12-11): storage never holds a scoped address, so a search for one
    could only ever find nothing. Refuse it, like the model does."""
    assert "scoped IPv6" in _error('principal.ip = "fe80::1%eth0"')


# --- Block 4.6: the pattern must be one RE2 can run (checked by DuckDB itself) --------------------


@pytest.mark.parametrize(
    ("pattern", "reason"),
    [
        ("(a", "missing )"),  # an unclosed bracket
        ("(?=a)b", "invalid perl operator"),  # a lookahead: RE2 has none
        (r"(a)\1", "invalid escape sequence"),  # a back-reference: RE2 has none
        ("a{1001}", "invalid repetition size"),  # RE2 caps a repeat at 1,000
        ("[z-a]", "invalid character class range"),
    ],
)
def test_a_pattern_re2_cannot_run_is_refused_with_its_reason(pattern: str, reason: str) -> None:
    message = _error(f'principal.hostname = "x" AND target.application = /{pattern}/')
    assert message.startswith("line 1, column 30: "), message  # where the regex comparison starts
    assert "not a pattern RE2 can run" in message, message
    assert reason in message, message


def test_a_pattern_python_would_refuse_but_re2_accepts_passes() -> None:
    # Python's re refuses \pL ("any letter"), but RE2 knows it. Only DuckDB's own answer counts,
    # so this would fail if the check used Python's re instead.
    assert check_query(r"target.application = /\pL+/") == Compare(
        FIELDS["target.application"], "=", Regex(r"\pL+", nocase=False)
    )


def test_a_bad_pattern_with_nocase_is_refused_too() -> None:
    assert "missing )" in _error("target.application = /(a/ nocase")
