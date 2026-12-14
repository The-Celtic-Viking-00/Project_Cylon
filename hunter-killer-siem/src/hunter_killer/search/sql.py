"""Turn a checked query into the WHERE part of one parameterized SQL query. Phase 4, Blocks 4.4-4.7.

Rules: docs/architecture.md, "Turning a checked query into SQL".

Why it is safe
--------------
SQL text and values travel separately. The SQL text is built only from fixed pieces written in this
file and column names taken from the field map (and checked against the real `events` columns).
Everything that came from the user, values and JSON paths alike, goes into `params` and reaches
DuckDB through `?` slots, where it can only ever be a value. So a value such as
`x' OR 1=1; DROP TABLE events; --` is searched for as text; it can't change the query.

Why every comparison is wrapped in coalesce(..., false)
-------------------------------------------------------
When a field is missing, SQL compares NULL with the value and answers NULL ("unknown"), not no.
`coalesce(a, b)` gives `a` unless it is NULL, then `b`. So each comparison is a plain yes or no, and
an event without the field matches neither `=` nor `!=` (the 4.0 rule). `NOT` (4.7) can then be a
plain SQL NOT without surprises.

Lists (Block 4.5)
-----------------
A list field, such as `principal.ip`, matches if ANY of its values matches, `!=` included
(Don, 2026-12-10): an event with IPs x and y matches `principal.ip != "x"`, because y is not x.
Blank (JSON null) entries never count, and an empty list matches neither `=` nor `!=`, like a
missing field.

Built so far: Block 4.4, `=` and `!=` on single-value text and fixed-list fields, `AND`, `OR`;
Block 4.5, list fields and numbers (`=`, `!=`, `<`, `<=`, `>`, `>=`), `.seconds`;
Block 4.6, `/regex/` and `nocase` (RE2), on single fields and lists; Block 4.7, `NOT`. Every
checked query now becomes SQL.

NOT (Block 4.7)
---------------
`NOT` is plain SQL NOT around the part it covers. That is safe only because every comparison below
it is already a plain yes or no (the coalesce above): `NOT target.application = "sshd"` then
matches events with no application at all, and `NOT principal.ip = "x"` means "no IP is x"
(Don, 2026-12-10). With SQL's "unknown" left in, NOT unknown is still unknown, and those events
would quietly drop out.
"""

from __future__ import annotations

from dataclasses import dataclass

from hunter_killer.search.check import And, Checked, Compare, Not, Or
from hunter_killer.search.fields import Kind
from hunter_killer.search.parse import Regex
from hunter_killer.storage.rows import EVENT_COLUMNS


@dataclass(frozen=True, slots=True)
class Where:
    """The text after WHERE, and the values for its `?` slots, in order."""

    sql: str
    params: tuple[str | int, ...]


def to_where(checked: Checked) -> Where:
    """Build the WHERE text and its values for a query checked by `check_query`."""
    params: list[str | int] = []
    sql = _sql(checked, params)
    return Where(sql, tuple(params))


def _sql(node: Checked, params: list[str | int]) -> str:
    # Recursion is safe: check_query has refused anything nested deeper than 32 levels.
    if isinstance(node, And):
        return "(" + " AND ".join(_sql(item, params) for item in node.items) + ")"
    if isinstance(node, Or):
        return "(" + " OR ".join(_sql(item, params) for item in node.items) + ")"
    if isinstance(node, Not):
        return "(NOT " + _sql(node.item, params) + ")"
    return _compare(node, params)


# The only operators ever written into SQL text. check_query has already allowed <, <=, >, >= on
# number fields alone; this set is the last line of defence: no other text can become an operator.
_OPS = frozenset({"=", "!=", "<", "<=", ">", ">="})


def _compare(node: Compare, params: list[str | int]) -> str:
    field = node.field
    if isinstance(node.value, Regex):
        return _regex_compare(node, node.value, params)
    # After the isinstance check above, mypy knows `value` is text or a number, not a Regex.
    value = node.value
    if node.op not in _OPS:
        raise AssertionError(f"unexpected operator {node.op!r} on {field.path}")
    if field.in_list:
        return _list_compare(node, value, params)
    if field.kind is Kind.NUMBER:
        return _number_compare(node, value, params)
    # Text, IP and fixed-list fields: check_query allows only = and != on them.
    read = _read(node, params)
    params.append(value)
    return f"coalesce({read} {node.op} ?, false)"


def _read(node: Compare, params: list[str | int]) -> str:
    """The SQL that reads the field: its promoted column by name, or the JSON path as a value."""
    field = node.field
    if field.column is not None:
        # A name from the field map. The check stops a typo in the map from ever reaching SQL.
        if field.column not in EVENT_COLUMNS:
            raise AssertionError(f"{field.column!r} is not a column of events")
        return field.column
    if field.label_key is not None:
        return _label_values(field.json_path, field.label_key, params)
    # A path with [*] (a list level) makes DuckDB answer with a list of every value it finds.
    params.append(field.json_path)
    return "json_extract_string(event, ?)"


def _label_values(json_path: str, key: str, params: list[str | int]) -> str:
    """The values of every label with this key, as a list (Phase 8, `labels["key"]`).

    Read the label list as a list of JSON objects, keep the labels whose `key` is the key, then
    take each one's `value`. Both the path and the key go in as `?` values. Keeping key and value
    in one step is the point: `labels.key = "owner" AND labels.value = "high"` could match an
    event whose "high" belongs to another label.
    """
    params.append(json_path)
    params.append(key)
    return (
        "list_transform("
        "list_filter(CAST(json_extract(event, ?) AS JSON[]), "
        "lambda l: json_extract_string(l, '$.key') = ?), "
        "lambda l: json_extract_string(l, '$.value'))"
    )


def _list_compare(node: Compare, value: str | int, params: list[str | int]) -> str:
    """ "Any value matches", for `=` and `!=` on a list field (the only operators lists take)."""
    if node.field.kind is Kind.NUMBER:
        return _number_list_compare(node, value, params)
    if node.op not in ("=", "!="):
        raise AssertionError(f"unexpected operator {node.op!r} on list {node.field.path}")
    read = _read(node, params)
    params.append(value)
    if node.op == "=":
        # list_contains(list, x): is x one of the values? An empty list says no.
        return f"coalesce(list_contains({read}, ?), false)"
    # list_filter keeps the values for which the lambda says yes; "lambda v:" names each value v.
    # Keeping only real values that differ, then asking "is any left?", is "some value is not x".
    # `v IS NOT NULL` skips blank entries, which are not "a value other than x".
    return f"coalesce(len(list_filter({read}, lambda v: v IS NOT NULL AND v != ?)) > 0, false)"


def _number_list_compare(node: Compare, value: str | int, params: list[str | int]) -> str:
    """A list of numbers (Phase 11, the DNS types): any value that compares true matches.

    DuckDB reads a `[*]` path as a list of text; each value is cast to a whole number. TRY_CAST
    gives NULL for a blank or non-number value, and a NULL comparison is not true, so it never
    counts. `node.op` is one of `_OPS` (checked by the caller), never typed text.
    """
    if node.field.column is not None or node.field.seconds:
        raise AssertionError(f"{node.field.path}: a list of numbers is read from the JSON only")
    read = _read(node, params)
    params.append(value)
    test = f"TRY_CAST(v AS BIGINT) {node.op} ?"
    return f"coalesce(len(list_filter({read}, lambda v: {test})) > 0, false)"


def _regex_compare(node: Compare, regex: Regex, params: list[str | int]) -> str:
    """`= /x/` (the pattern is found) or `!= /x/` (the field is there and the pattern is not)."""
    field = node.field
    if node.op not in ("=", "!="):
        raise AssertionError(f"unexpected operator {node.op!r} with a regex on {field.path}")
    if field.kind is Kind.NUMBER or field.kind is Kind.FIXED:
        raise AssertionError(f"{field.path} can't take a regex; check_query refuses it")
    # regexp_matches(text, pattern) is RE2, unanchored: true if the pattern is found anywhere.
    # nocase adds DuckDB's 'i' option. It is chosen by a yes/no flag: no typed text ever lands here.
    options = ", 'i'" if regex.nocase else ""
    negate = "NOT " if node.op == "!=" else ""
    read = _read(node, params)
    params.append(regex.pattern)
    if field.in_list:
        # The 4.5 rule: some value matches (=), or some real value does not (!=).
        test = f"v IS NOT NULL AND {negate}regexp_matches(v, ?{options})"
        return f"coalesce(len(list_filter({read}, lambda v: {test})) > 0, false)"
    return f"coalesce({negate}regexp_matches({read}, ?{options}), false)"


def _number_compare(node: Compare, value: str | int, params: list[str | int]) -> str:
    """A whole-number field: a JSON number, or `.seconds` on a time column."""
    field = node.field
    if field.seconds:
        # `.seconds` (SecOps): whole seconds since 1970. epoch() gives seconds with a fraction;
        # floor() drops the fraction, so 08:02:00.9 is still second ...120, never ...121.
        read = f"floor(epoch({_read(node, params)}))"
    else:
        # TRY_CAST gives NULL (so no match) instead of an error if the JSON holds no whole number.
        read = f"TRY_CAST({_read(node, params)} AS BIGINT)"
    params.append(value)
    return f"coalesce({read} {node.op} ?, false)"
