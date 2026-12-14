"""Check a query against the field map before any SQL exists. Phase 4, Block 4.3.

Rules: docs/udm-subset.md, "UDM Search grammar this SIEM implements" ("Values must fit the field",
"Limits"); docs/architecture.md, "Checking a query".

What this step adds to the parser
---------------------------------
`parse_query` (4.2) knows only the shape of the text: `principal.ip = "x"` is fine to it. This step
looks each path up in the field map (4.1) and checks that the operator and value fit that field.
Its result holds the real field-map entry in place of the path text, so the SQL step (4.4 onwards)
never handles a name that came straight from the user.

Order of the checks, cheapest and safest first:
1. length (Don, 2026-12-11: at most 10,000 characters), before the text is even parsed;
2. broken characters (P4-fix): a lone surrogate, which is what a non-UTF-8 byte on the command line
   becomes, can't be sent to DuckDB, so it is refused here with its line and column;
3. the parse itself (4.2);
4. depth (Don, 2026-12-11: at most 32 levels), counted with a loop, so a query with thousands of
   NOTs is refused without the deep recursion that would overflow Python's stack;
5. the number of regexes (P4-fix, Don 2026-12-11: at most 20), because building a heavy pattern
   such as `\\pL{400}` takes a third of a second each time;
6. every comparison, by a recursive walk that is now known to be at most 32 levels deep.
"""

from __future__ import annotations

import dataclasses
import difflib
import functools
import ipaddress
import re
from dataclasses import dataclass

import duckdb

from hunter_killer.search import parse as syntax
from hunter_killer.search.errors import SearchError
from hunter_killer.search.fields import (
    LABEL_LISTS,
    Kind,
    SearchField,
    UnknownField,
    additional_field,
    find_field,
    label_field,
)
from hunter_killer.search.parse import Regex, parse_query

MAX_LENGTH = 10_000  # characters (Don, 2026-12-11)
MAX_DEPTH = 32  # levels: a comparison is 1, each AND, OR or NOT around it adds 1 (Don, 2026-12-11)
MAX_REGEXES = 20  # /regex/ values in one query (P4-fix, Don 2026-12-11)

# A lone surrogate: a code point from U+D800 to U+DFFF standing on its own. It is built with chr()
# so this file holds no such character itself. [a-b] in a regex is "any character from a to b".
_SURROGATE = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")

_BIGINT_MAX = 2**63 - 1  # the largest number DuckDB's BIGINT (and so every count) can hold
_PORT_MAX = 65_535
_ORDER_OPS = frozenset({"<", "<=", ">", ">="})
_REGEX_OPS = frozenset({"=", "!="})
_MAP_FIELD = "additional.fields"  # takes a ["key"], as do the label lists (Phase 8)


class QueryError(SearchError):
    """The query is well formed but asks for something that can't be: the message says what."""


# --- the checked tree ----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Compare:
    """One checked comparison. `value` is text (an IP already in its stored form), a whole
    number, or a `Regex`; it always fits `field.kind`."""

    field: SearchField
    op: str
    value: str | int | Regex
    # dataclasses.field, written in full: the name `field` is taken by the attribute above.
    line: int = dataclasses.field(default=0, compare=False)
    column: int = dataclasses.field(default=0, compare=False)


@dataclass(frozen=True, slots=True)
class And:
    items: tuple[Checked, ...]


@dataclass(frozen=True, slots=True)
class Or:
    items: tuple[Checked, ...]


@dataclass(frozen=True, slots=True)
class Not:
    item: Checked


Checked = Compare | And | Or | Not


# --- the checks ----------------------------------------------------------------------------------


def check_query(text: str) -> Checked:
    """Read and check `text`. Raises a `SearchError` (with line and column where there is one)."""
    if len(text) > MAX_LENGTH:
        # {:,} writes the number with thousands commas: 10,001.
        raise QueryError(f"the query is {len(text):,} characters long; the most is {MAX_LENGTH:,}")
    _refuse_surrogates(text)
    return check_tree(parse_query(text))


def check_tree(tree: syntax.Node) -> Checked:
    """Check a tree that is already parsed, with the same depth, regex and field rules.

    Phase 5: a rule's filter lines are parsed by the rule grammar (detect/grammar.lark) into the
    same tree objects, with their line and column in the rule file, and checked here. So a filter
    means exactly what the same text means in a hunt.
    """
    depth = _depth(tree)
    if depth > MAX_DEPTH:
        raise QueryError(f"the query nests {depth} levels deep; the most is {MAX_DEPTH}")
    regexes = _regex_count(tree)
    if regexes > MAX_REGEXES:
        raise QueryError(f"the query has {regexes} regexes; the most is {MAX_REGEXES}")
    return _check(tree)


def field_for(path: str, key: str | None = None) -> SearchField:
    """The field-map entry for `path` (or `path["key"]`), with the same rules as a comparison.

    Phase 5: rule bindings (`$e.path = $user`), two-variable comparisons and outcomes name a field
    without a value; this finds it, or raises the same `SearchError` a search would.
    """
    return _field(syntax.Comparison(path, key, "=", syntax.Text("")))


def _refuse_surrogates(text: str) -> None:
    found = _SURROGATE.search(text)
    if found is None:
        return
    at = found.start()  # its index in the text, counted from 0
    line = text.count("\n", 0, at) + 1  # lines before it, plus its own
    # rfind gives the index of the last line break before it (-1 if none), so the column counts
    # from the start of its own line, from 1.
    column = at - text.rfind("\n", 0, at)
    raise QueryError(
        f"line {line}, column {column}: the query holds a character that isn't valid text "
        f"(\\u{ord(found.group()):04x}); check that the terminal uses UTF-8",
        line,
        column,
    )


def _regex_count(tree: syntax.Node) -> int:
    """How many /regex/ values the tree holds, found with a to-do list like _depth."""
    count = 0
    todo: list[syntax.Node] = [tree]
    while todo:
        node = todo.pop()
        if isinstance(node, syntax.And | syntax.Or):
            todo.extend(node.items)
        elif isinstance(node, syntax.Not):
            todo.append(node.item)
        elif isinstance(node.value, Regex):
            count += 1
    return count


def _depth(tree: syntax.Node) -> int:
    """The deepest level in the tree, found with a to-do list instead of recursion."""
    deepest = 0
    todo: list[tuple[syntax.Node, int]] = [(tree, 1)]
    while todo:
        node, level = todo.pop()
        deepest = max(deepest, level)
        if isinstance(node, syntax.And | syntax.Or):
            todo.extend((item, level + 1) for item in node.items)
        elif isinstance(node, syntax.Not):
            todo.append((node.item, level + 1))
    return deepest


def _check(node: syntax.Node) -> Checked:
    # Safe to recurse: _depth has already refused anything deeper than MAX_DEPTH.
    if isinstance(node, syntax.And):
        return And(tuple(_check(item) for item in node.items))
    if isinstance(node, syntax.Or):
        return Or(tuple(_check(item) for item in node.items))
    if isinstance(node, syntax.Not):
        return Not(_check(node.item))
    try:
        found = _field(node)
        return Compare(found, node.op, _value(found, node), node.line, node.column)
    except SearchError as error:
        # Put the comparison's place in front of the message, like a syntax error.
        raise QueryError(
            f"line {node.line}, column {node.column}: {error}", node.line, node.column
        ) from None


def _field(node: syntax.Comparison) -> SearchField:
    if node.key is not None:
        if node.path == _MAP_FIELD:
            return additional_field(node.key)
        if node.path in LABEL_LISTS:  # Phase 8: <noun>.asset.attribute.labels["key"]
            return label_field(node.path, node.key)
        raise QueryError(f'only {_MAP_FIELD} and <noun>.asset.attribute.labels take a ["key"]')
    if node.path == _MAP_FIELD or node.path in LABEL_LISTS:
        raise QueryError(f'{node.path} needs a key, as in {node.path}["key"]')
    found = find_field(node.path)
    if found.kind is Kind.TIMESTAMP:
        raise QueryError(
            f"{found.path} can't be compared directly; use {found.path}.seconds "
            "(seconds since 1970) or the time range"
        )
    return found


def _value(found: SearchField, node: syntax.Comparison) -> str | int | Regex:
    value, op, path = node.value, node.op, found.path
    # The regex check comes first: for `x < /a/` the regex is the clearer thing to point at.
    if isinstance(value, Regex) and op not in _REGEX_OPS:
        raise QueryError("a /regex/ works only with = and !=")
    if op in _ORDER_OPS and found.kind is not Kind.NUMBER:
        raise QueryError(
            f"< <= > >= work only on number fields; {path} is {_KIND_WORDS[found.kind]}"
        )
    if isinstance(value, Regex):
        if found.kind is Kind.NUMBER:
            raise QueryError(f"{path} is a number: a /regex/ can't match it")
        if found.kind is Kind.FIXED:
            raise QueryError(
                f"{path} is a fixed list: a /regex/ can't be used; write the values out with OR"
            )
        return _re2(value)
    if found.kind is Kind.NUMBER:
        return _number(path, value)
    if isinstance(value, syntax.Number):
        if found.kind is Kind.FIXED:
            raise QueryError(f"{path} is a fixed list: write a quoted value")
        raise QueryError(f'{path} is {_KIND_WORDS[found.kind]}: write "{value.value}"')
    if found.kind is Kind.IP:
        return _ip(path, value.value)
    if found.kind is Kind.FIXED:
        return _fixed(found, value.value)
    return value.value


_KIND_WORDS = {
    Kind.TEXT: "text",
    Kind.IP: "an IP address",
    Kind.NUMBER: "a number",
    Kind.FIXED: "a fixed list",
    Kind.TIMESTAMP: "a timestamp",
}


def _number(path: str, value: syntax.Text | syntax.Number) -> int:
    if isinstance(value, syntax.Text):
        if value.value.isascii() and value.value.isdigit():
            raise QueryError(f"{path} is a number: write {value.value} without quotes")
        raise QueryError(f"{path} is a number")
    most = _PORT_MAX if path.endswith(".port") else _BIGINT_MAX
    if value.value > most:
        raise QueryError(f"{path} must be 0 to {most}")
    return value.value


def _re2(regex: Regex) -> Regex:
    """Refuse a pattern RE2 can't run, with RE2's own reason (Block 4.6, Don, 2026-12-11).

    The search runs regexes in DuckDB's RE2 engine, whose rules differ from Python's `re` (RE2 has
    no lookarounds or back-references, and caps a repeat at 1,000). So the pattern is test-run
    once in DuckDB itself: only its answer is the one the search will get.
    """
    problem = _re2_problem(regex.pattern)
    if problem is not None:
        raise QueryError(f"/{regex.pattern}/ is not a pattern RE2 can run: {problem}")
    return regex


# P4-fix: the answer for each pattern is kept, so a pattern repeated in one query (or typed again in
# the next) is built once. lru_cache remembers the last 256 patterns; a pattern is plain text, so
# the cached answer can't go stale. `nocase` doesn't change whether a pattern is valid, so the key
# is the pattern alone.
@functools.lru_cache(maxsize=256)
def _re2_problem(pattern: str) -> str | None:
    """RE2's reason for refusing `pattern`, or None if DuckDB can run it."""
    # ":memory:" is a throwaway database that never touches the disk; with external access off it
    # can't read or write any file either. A new one per pattern costs about 13 ms.
    con = duckdb.connect(":memory:", config={"enable_external_access": False})
    try:
        # The pattern is a ? value, as everywhere: it can only ever be a pattern, never SQL.
        con.execute("SELECT regexp_matches('', ?)", [pattern])
    except duckdb.InvalidInputException as error:
        return str(error).removeprefix("Invalid Input Error: ")
    finally:
        con.close()  # `finally` runs whether or not an error happened
    return None


def _ip(path: str, text: str) -> str:
    try:
        # ip_address reads IPv4 and IPv6; str() gives the one form storage keeps (rows.py).
        address = ipaddress.ip_address(text)
    except ValueError:
        if "/" in text:
            raise QueryError(
                f"{path} takes one address; ranges such as 10.0.0.0/8 aren't supported yet"
            ) from None
        raise QueryError(f"{text!r} is not an IP address") from None
    # Block P1-fix (Don, 2026-12-11): the model refuses scoped IPv6, so none is ever stored and a
    # search for one could only find nothing. `getattr(..., None)`: IPv4 has no scope at all.
    if getattr(address, "scope_id", None) is not None:
        raise QueryError(f"{path} takes a plain address; a scoped IPv6 such as {text!r} is refused")
    return str(address)


def _fixed(found: SearchField, text: str) -> str:
    if text in found.values:
        return text
    problem = f'"{text}" is not a {found.path} value'
    same_letters = [v for v in found.values if v.upper() == text.upper()]
    if same_letters:
        raise QueryError(
            f'{problem}; did you mean "{same_letters[0]}"? (values are case-sensitive)'
        )
    # sorted(): the hint must not depend on the order of a set.
    close = difflib.get_close_matches(text, sorted(found.values), n=1, cutoff=0.6)
    if close:
        raise QueryError(f'{problem}; did you mean "{close[0]}"?')
    raise QueryError(problem)


__all__ = [
    "MAX_DEPTH",
    "MAX_LENGTH",
    "And",
    "Checked",
    "Compare",
    "Not",
    "Or",
    "QueryError",
    "UnknownField",
    "check_query",
]
