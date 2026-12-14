"""Tests for the rule loader (`detect/rules.py`), Phase 5, Block 5.1.

Rules: docs/udm-subset.md, "YARA-L rules this SIEM runs". Each test writes a small rule as text and
checks what the loader makes of it, or the error it gives (with the line, where there is one).
"""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

import pytest

from hunter_killer.detect.rules import (
    AllOf,
    AnyOf,
    Count,
    Exists,
    RuleError,
    load_rule,
    load_rules,
)
from hunter_killer.search.check import Compare, check_query

META = 'meta:\n    author = "t"\n    description = "d"\n    severity = "LOW"\n'


def _rule(
    events: str,
    *,
    match: str = "",
    outcome: str = "",
    condition: str = "$e",
    meta: str = META,
    name: str = "r",
) -> str:
    """A rule's text from its parts, with a meta section that passes unless one is given."""
    text = f"rule {name} {{\n  {meta}  events:\n    {events}\n"
    if match:
        text += f"  match:\n    {match}\n"
    if outcome:
        text += f"  outcome:\n    {outcome}\n"
    return text + f"  condition:\n    {condition}\n}}\n"


def _error(text: str) -> str:
    with pytest.raises(RuleError) as caught:
        load_rule(text)
    return str(caught.value)


# --- the shipped rules ----------------------------------------------------------------------------


def test_the_rules_folder_loads_without_errors() -> None:
    loaded = load_rules(Path(__file__).parent.parent / "rules")
    assert loaded.errors == ()
    names = {rule.name for rule in loaded.rules}
    assert names == {"ssh_bruteforce_then_success", "windows_security_log_cleared"}


def test_the_brute_force_rule_reads_as_written() -> None:
    path = Path(__file__).parent.parent / "rules" / "ssh_bruteforce_then_success.yaral"
    rule = load_rule(path.read_text(encoding="utf-8"))
    assert [v.name for v in rule.variables] == ["fail", "ok"]
    assert rule.match == ("user", "ip")
    assert rule.window == timedelta(minutes=15)
    assert {(b.ref.var, b.ref.field.path, b.placeholder) for b in rule.bindings} == {
        ("fail", "target.user.userid", "user"),
        ("fail", "principal.ip", "ip"),
        ("ok", "target.user.userid", "user"),
        ("ok", "principal.ip", "ip"),
    }
    (pair,) = rule.pairs
    assert (pair.left.var, pair.op, pair.right.var) == ("fail", "<", "ok")
    assert pair.left.field.seconds and pair.right.field.seconds
    assert rule.condition == AllOf((Count("fail", ">=", 5), Exists("ok")))
    assert {(o.name, o.func) for o in rule.outcomes} == {
        ("failed_attempts", "count_distinct"),
        ("hosts", "array_distinct"),
        ("risk_score", "max"),
    }
    assert not rule.single_event
    assert rule.severity == "HIGH"


def test_a_filter_means_what_the_same_search_means() -> None:
    # The four $fail filter lines, written as one UDM Search, check to the same tree.
    path = Path(__file__).parent.parent / "rules" / "ssh_bruteforce_then_success.yaral"
    rule = load_rule(path.read_text(encoding="utf-8"))
    fail = rule.variables[0].filter
    search = check_query(
        'metadata.event_type = "USER_LOGIN" AND metadata.log_type = "NIX_SYSTEM" AND '
        'security_result.action = "BLOCK" AND '
        'metadata.product_event_type != "sshd_invalid_user"'
    )
    assert fail == search


def test_a_single_event_rule() -> None:
    rule = load_rule(_rule('$e.metadata.event_type = "PROCESS_LAUNCH"'))
    assert rule.single_event
    assert rule.condition == Exists("e")
    assert isinstance(rule.variables[0].filter, Compare)


def test_the_version_is_the_files_sha256_and_changes_with_any_edit() -> None:
    a = load_rule(_rule('$e.metadata.event_type = "PROCESS_LAUNCH"'))
    b = load_rule(_rule('$e.metadata.event_type = "PROCESS_LAUNCH"') + "\n")
    assert len(a.version) == 64 and a.version != b.version


# --- meta -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("missing", ["author", "description", "severity"])
def test_meta_needs_author_description_and_severity(missing: str) -> None:
    lines = [
        f'    {key} = "x"' if key != "severity" else '    severity = "LOW"'
        for key in ("author", "description", "severity")
        if key != missing
    ]
    meta = "meta:\n" + "\n".join(lines) + "\n"
    assert f"meta needs {missing}" in _error(_rule('$e.metadata.event_type = "X"', meta=meta))


def test_a_rule_without_meta_is_refused() -> None:
    text = 'rule r {\n events:\n  $e.metadata.id = "x"\n condition:\n  $e\n}'
    assert "no meta section" in _error(text)


@pytest.mark.parametrize("severity", ["High", "SEVERE", "", "NONE"])
def test_severity_is_a_udm_value(severity: str) -> None:
    meta = f'meta:\n author = "a"\n description = "d"\n severity = "{severity}"\n'
    assert "must be one of" in _error(_rule('$e.metadata.id = "x"', meta=meta))


def test_a_meta_key_given_twice_is_refused() -> None:
    meta = META + '    author = "again"\n'
    assert "author is given twice" in _error(_rule('$e.metadata.id = "x"', meta=meta))


def test_other_meta_values_are_kept_as_text() -> None:
    meta = META + '    priority = 3\n    enabled = true\n    reference = "https://x"\n'
    rule = load_rule(_rule('$e.metadata.id = "x"', meta=meta))
    assert rule.meta["priority"] == "3" and rule.meta["enabled"] == "true"


# --- events ---------------------------------------------------------------------------------------


def test_an_unknown_field_is_refused_at_its_line() -> None:
    message = _error(_rule('$e.metadata.id = "x"\n    $e.principal.hostnme = "web1"'))
    assert message.startswith("line 8, column 5:") and "did you mean principal.hostname" in message


def test_a_value_that_does_not_fit_its_field_is_refused_at_its_line() -> None:
    message = _error(_rule("$e.metadata.event_type = /LOGIN/"))
    assert "line 7" in message and "fixed list" in message


def test_and_or_not_work_inside_one_line() -> None:
    rule = load_rule(
        _rule('($e.target.port = 22 or $e.target.port = 3389) and not $e.principal.ip = "10.0.0.1"')
    )
    assert rule.variables[0].filter == check_query(
        '(target.port = 22 OR target.port = 3389) AND NOT principal.ip = "10.0.0.1"'
    )


def test_a_line_with_and_must_name_one_event_variable() -> None:
    text = _rule(
        '$a.metadata.id = "x" or $b.metadata.id = "y"', match="$u over 5m", condition="$a and $b"
    )
    assert "must name exactly one event variable" in _error(text)


def test_a_binding_inside_and_or_not_is_refused() -> None:
    message = _error(_rule('$e.metadata.id = "x" or $e.principal.hostname = $host'))
    assert "must stand on their own line" in message


def test_and_and_or_cannot_be_mixed_without_brackets() -> None:
    message = _error(_rule("$e.target.port = 1 and $e.target.port = 2 or $e.target.port = 3"))
    assert "can't be mixed" in message


def test_a_deep_line_is_refused_without_a_crash() -> None:
    deep = "not " * 5_000 + '$e.metadata.id = "x"'
    assert "nests more than 32 levels" in _error(_rule(deep))


def test_a_placeholder_joins_with_equals_only() -> None:
    assert "joins with = only" in _error(_rule("$e.principal.hostname != $host"))


def test_a_placeholder_on_the_left_binds_too() -> None:
    rule = load_rule(_rule("$host = $e.principal.hostname"))
    assert [(b.ref.field.path, b.placeholder) for b in rule.bindings] == [
        ("principal.hostname", "host")
    ]


def test_two_fields_of_one_event_cannot_be_compared() -> None:
    message = _error(_rule("$e.principal.hostname = $e.target.hostname"))
    assert "comparing two fields of one event is not supported" in message


def test_order_between_two_events_needs_number_fields() -> None:
    text = _rule(
        "$a.principal.hostname < $b.principal.hostname\n    $a.principal.ip = $ip\n"
        "    $b.principal.ip = $ip",
        match="$ip over 5m",
        condition="$a and $b",
    )
    assert "work only on number fields" in _error(text)


def test_a_value_on_the_left_is_refused() -> None:
    assert "put the field first" in _error(_rule('"x" = $e.metadata.id'))


def test_a_bare_timestamp_is_refused_with_the_seconds_hint() -> None:
    message = _error(_rule("$e.metadata.event_timestamp = 5"))
    assert ".seconds" in message


# --- refused features -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "named"),
    [
        (_rule("re.regex($e.principal.hostname, `x`)"), "unexpected"),
        (_rule("re.regex($e.principal.hostname, /x/)"), "the function re.regex()"),
        (_rule('strings.lower($e.principal.hostname) = "x"'), "the function strings.lower()"),
        (_rule("$e.principal.ip in cidr %corp"), "reference lists"),
        (_rule("$e.principal.hostname in %allow"), "reference lists"),
        (_rule('$e.graph.entity.hostname = "x"'), "graph. entity joins"),
        (_rule('$e.principal.hostname = "x" nocase'), 'nocase after a "string"'),
        (_rule('$e.metadata.id = "x"', condition="not $e"), "not (and !) in the condition"),
        (_rule('$e.metadata.id = "x"', condition="!$e"), "not (and !) in the condition"),
        (
            _rule(
                "$e.principal.hostname = $h",
                match="$h over 5m",
                outcome="$n = count($e.metadata.id)",
                condition="$e and $n > 3",
            ),
            "an outcome variable in the condition",
        ),
        (
            _rule("$e.principal.hostname = $h", match="$h over 5m after $e"),
            "a sliding window",
        ),
        (
            _rule("$e.principal.hostname = $h", match="$h by 5m tumbling"),
            "tumbling windows are not supported",
        ),
        (
            _rule(
                "$e.principal.hostname = $h",
                match="$h over 5m",
                outcome="$s = if($e.target.port = 22, 10, 0)",
            ),
            "unexpected",
        ),
        (
            _rule(
                "$e.principal.hostname = $h",
                match="$h over 5m",
                outcome="$s = strings.lower($e.principal.hostname)",
            ),
            "the function strings.lower()",
        ),
        (
            _rule('$e.metadata.id = "x"').replace(
                "}\n", "  options:\n    allow_zero_values = true\n}\n"
            ),
            "the options: section",
        ),
    ],
)
def test_real_yaral_this_engine_does_not_run_is_named(text: str, named: str) -> None:
    assert named in _error(text)


# --- match ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("window", "expected"),
    [("1m", timedelta(minutes=1)), ("48h", timedelta(hours=48)), ("2d", timedelta(days=2))],
)
def test_windows_from_1_minute_to_48_hours(window: str, expected: timedelta) -> None:
    rule = load_rule(_rule("$e.principal.hostname = $h", match=f"$h over {window}"))
    assert rule.window == expected


@pytest.mark.parametrize("window", ["0m", "49h", "3d", "30s", "1w", "99999999m"])
def test_windows_outside_the_range_are_refused(window: str) -> None:
    message = _error(_rule("$e.principal.hostname = $h", match=f"$h over {window}"))
    assert "1 minute to 48 hours" in message or "must be m, h or d" in message


def test_two_event_variables_need_match() -> None:
    message = _error(_rule('$a.metadata.id = "x"\n    $b.metadata.id = "y"', condition="$a and $b"))
    assert "needs a match section" in message


def test_every_event_variable_binds_every_match_placeholder() -> None:
    text = _rule(
        "$a.principal.hostname = $h\n    $b.principal.ip = $ip\n    $a.principal.ip = $ip",
        match="$h, $ip over 5m",
        condition="$a and $b",
    )
    assert "$b must bind $h" in _error(text)


def test_a_placeholder_in_match_twice_is_refused() -> None:
    assert "in match twice" in _error(_rule("$e.principal.hostname = $h", match="$h, $h over 5m"))


def test_counts_need_a_match_section() -> None:
    assert "need a match section" in _error(_rule('$e.metadata.id = "x"', condition="#e > 2"))


# --- condition ------------------------------------------------------------------------------------


def test_every_event_variable_must_be_in_the_condition() -> None:
    text = _rule(
        "$a.principal.hostname = $h\n    $b.principal.hostname = $h",
        match="$h over 5m",
        condition="$a",
    )
    assert "$b is not in the condition" in _error(text)


def test_or_needs_a_single_event_variable() -> None:
    text = _rule(
        "$a.principal.hostname = $h\n    $b.principal.hostname = $h",
        match="$h over 5m",
        condition="$a or $b",
    )
    assert "or in the condition" in _error(text)


def test_or_with_one_event_variable_is_fine() -> None:
    rule = load_rule(
        _rule("$e.principal.hostname = $h", match="$h over 5m", condition="#e > 10 or #e = 1")
    )
    assert rule.condition == AnyOf((Count("e", ">", 10), Count("e", "=", 1)))


def test_an_unknown_variable_in_the_condition_is_refused() -> None:
    assert "$x is not an event variable" in _error(
        _rule('$e.metadata.id = "x"', condition="$e and $x")
    )


# --- outcome --------------------------------------------------------------------------------------


def test_outcomes_with_match_need_an_aggregation() -> None:
    text = _rule(
        "$e.principal.hostname = $h", match="$h over 5m", outcome="$who = $e.principal.user.userid"
    )
    assert "needs an aggregation" in _error(text)


def test_aggregations_need_match() -> None:
    text = _rule('$e.metadata.id = "x"', outcome="$n = count($e.metadata.id)")
    assert "needs a match section" in _error(text)


def test_sum_min_max_need_a_number_field() -> None:
    text = _rule(
        "$e.principal.hostname = $h", match="$h over 5m", outcome="$m = max($e.principal.hostname)"
    )
    assert "needs a number field" in _error(text)


@pytest.mark.parametrize("value", ['"high"', "$e.principal.hostname"])
def test_risk_score_must_be_a_whole_number(value: str) -> None:
    assert "$risk_score must be a whole number" in _error(
        _rule('$e.metadata.id = "x"', outcome=f"$risk_score = {value}")
    )


def test_risk_score_from_a_number_field_is_fine() -> None:
    rule = load_rule(
        _rule(
            "$e.principal.hostname = $h",
            match="$h over 5m",
            outcome="$risk_score = max($e.target.port)",
        )
    )
    assert rule.outcomes[0].func == "max"


def test_an_outcome_name_cannot_reuse_a_variable() -> None:
    text = _rule("$e.principal.hostname = $h", match="$h over 5m", outcome="$h = max(1)")
    assert "already a variable or placeholder" in _error(text)


def test_count_of_a_literal_is_refused() -> None:
    text = _rule("$e.principal.hostname = $h", match="$h over 5m", outcome="$n = count(3)")
    assert "needs an event field" in _error(text)


def test_literal_outcomes() -> None:
    rule = load_rule(_rule('$e.metadata.id = "x"', outcome='$a = 5\n    $b = -2\n    $c = "t"'))
    assert [o.literal for o in rule.outcomes] == [5, -2, "t"]


# --- limits ---------------------------------------------------------------------------------------


def test_at_most_50_lines_in_events() -> None:
    lines = "\n    ".join(f'$e.metadata.product_event_type != "x{i}"' for i in range(51))
    assert "more than 50 lines" in _error(_rule(lines))


def test_at_most_10_event_variables() -> None:
    names = [f"v{i}" for i in range(11)]
    lines = "\n    ".join(f"${n}.principal.hostname = $h" for n in names)
    text = _rule(lines, match="$h over 5m", condition=" and ".join(f"${n}" for n in names))
    assert "the most is 10" in _error(text)


def test_at_most_20_outcomes() -> None:
    outcome = "\n    ".join(f"$o{i} = {i}" for i in range(21))
    assert "more than 20 outcomes" in _error(_rule('$e.metadata.id = "x"', outcome=outcome))


def test_a_rule_over_64_kib_is_refused() -> None:
    big = _rule('$e.metadata.id = "x"') + "// " + "x" * 65_536 + "\n"
    assert "over 65,536 bytes" in _error(big)


def test_a_nul_character_is_refused() -> None:
    assert "NUL" in _error(_rule('$e.metadata.id = "x' + chr(0) + '"'))


def test_a_very_long_number_is_refused() -> None:
    assert "too long" in _error(_rule("$e.target.port = " + "9" * 5000))


def test_unclosed_rule() -> None:
    assert "ended early" in _error('rule r {\n meta:\n  author = "a"\n')


def test_single_quotes_get_a_hint() -> None:
    assert "use double quotes" in _error(_rule("$e.metadata.id = 'x'"))


# --- a folder of rules ----------------------------------------------------------------------------

GOOD = _rule('$e.metadata.event_type = "PROCESS_LAUNCH"', name="good")


def test_a_broken_file_is_skipped_and_the_others_load(tmp_path: Path) -> None:
    (tmp_path / "good.yaral").write_text(GOOD, encoding="utf-8")
    (tmp_path / "bad.yaral").write_text("rule bad {", encoding="utf-8")
    loaded = load_rules(tmp_path)
    assert [rule.name for rule in loaded.rules] == ["good"]
    assert [Path(e.file).name for e in loaded.errors] == ["bad.yaral"]
    assert "ended early" in loaded.errors[0].message


def test_two_files_with_one_rule_name_are_both_refused(tmp_path: Path) -> None:
    (tmp_path / "a.yaral").write_text(GOOD, encoding="utf-8")
    (tmp_path / "b.yaral").write_text(GOOD + "\n", encoding="utf-8")
    loaded = load_rules(tmp_path)
    assert loaded.rules == ()
    assert len(loaded.errors) == 2 and all(
        "rule good is also in" in e.message for e in loaded.errors
    )


def test_only_visible_yaral_files_are_read(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("rule x {", encoding="utf-8")
    (tmp_path / ".hidden.yaral").write_text("rule x {", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "deep.yaral").write_text("rule x {", encoding="utf-8")
    assert load_rules(tmp_path).errors == ()


def test_a_link_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "real.txt"
    target.write_text(GOOD, encoding="utf-8")
    (tmp_path / "link.yaral").symlink_to(target)
    loaded = load_rules(tmp_path)
    assert loaded.rules == () and "can't open" in loaded.errors[0].message


def test_a_named_pipe_does_not_hang_the_load(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe.yaral")
    loaded = load_rules(tmp_path)
    assert loaded.rules == () and "not a regular file" in loaded.errors[0].message


def test_a_file_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    (tmp_path / "latin.yaral").write_bytes(GOOD.encode("utf-8") + b"// caf\xe9\n")
    assert "not UTF-8" in load_rules(tmp_path).errors[0].message


def test_a_large_file_is_refused_without_reading_it_all(tmp_path: Path) -> None:
    (tmp_path / "big.yaral").write_bytes(b"/" * 10_000_000)
    assert "over 65,536 bytes" in load_rules(tmp_path).errors[0].message


def test_a_missing_folder_is_no_rules_and_no_error(tmp_path: Path) -> None:
    loaded = load_rules(tmp_path / "nope")
    assert loaded.rules == () and loaded.errors == () and loaded.folder_missing


def test_a_file_in_place_of_the_folder_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "rules").write_text("x", encoding="utf-8")
    loaded = load_rules(tmp_path / "rules")
    assert loaded.rules == () and "can't list the rules folder" in loaded.errors[0].message


# --- the loader's remaining refusals (P5-fix: the review found them untested) --------------------

_TWO = "$a.principal.hostname = $h\n    $b.principal.hostname = $h\n"
_GROUPED = {"match": "$h over 5m"}


@pytest.mark.parametrize(
    ("text", "named"),
    [
        (_rule('$e.metadata.id = "x" @'), "unexpected character '@'"),
        (_rule('$e.metadata.id = "x" %'), "reference lists (%name) are not supported"),
        (_rule('nocase $e.metadata.id = "x"'), "nocase goes only after a /regex/"),
        (
            _rule(
                _TWO + "    $a.target.port = $b.principal.hostname",
                condition="$a and $b",
                **_GROUPED,
            ),
            "target.port and principal.hostname hold different kinds of value",
        ),
        (
            _rule("$e.principal.hostname = $h", outcome="$x = count()", **_GROUPED),
            "count() takes exactly one value",
        ),
        (
            _rule(
                "$e.principal.hostname = $h",
                outcome="$x = max(count($e.metadata.id))",
                **_GROUPED,
            ),
            "a function inside another is not supported",
        ),
        (
            _rule("$e.principal.hostname = $h", outcome="$x = max($h)", **_GROUPED),
            "max() of a placeholder is not supported",
        ),
        (
            _rule(
                "$e.principal.hostname = $h",
                outcome="$n = count($e.metadata.id)",
                condition="$e and $n",
                **_GROUPED,
            ),
            "an outcome variable in the condition is not supported",
        ),
        (
            _rule('$e.metadata.id = "x"') + "// " + chr(0xD800) + "\n",
            "a character that isn't valid text",
        ),
        (_rule('$e.metadata.id = "x"', name="r" * 129), "longer than 128 characters"),
        (
            _rule(
                '$a.principal.hostname = $b\n    $b.principal.hostname = "x"',
                match="$b over 5m",
                condition="$a and $b",
            ),
            "$b is used as an event variable and a placeholder",
        ),
    ],
)
def test_the_loaders_other_refusals(text: str, named: str) -> None:
    assert named in _error(text)
