"""Read UDM Search text into a small tree of Python objects. Phase 4, Block 4.2.

Rules: docs/udm-subset.md, "UDM Search grammar this SIEM implements". The grammar itself is in
`grammar.lark`, next to this file.

What this step does, and what it leaves to the next one
-------------------------------------------------------
`parse_query('principal.ip = "203.0.113.5" AND NOT target.port = 22')` gives

    And((Comparison("principal.ip", None, "=", Text("203.0.113.5")),
         Not(Comparison("target.port", None, "=", Number(22)))))

It checks only the *shape* of the text: quotes, brackets, keywords, where AND and OR may go.
Whether `principal.ip` is a real field, or `22` fits it, is Block 4.3 (with the field map).

Why lark's LALR parser
----------------------
LALR reads the text once, left to right, so its time grows in step with the length: no crafted
query can make it hang. The tree is built *while* parsing (lark calls the `_Build` methods as each
rule completes), so even 2,000 nested brackets need no deep recursion afterwards.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from lark import Lark, Token, Transformer
from lark.exceptions import (
    UnexpectedCharacters,
    UnexpectedEOF,
    UnexpectedInput,
    UnexpectedToken,
)

from hunter_killer.search.errors import SearchError

# --- the tree ------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Text:
    """A double-quoted string, with its escapes already turned into the real characters."""

    value: str


@dataclass(frozen=True, slots=True)
class Number:
    """A bare whole number, such as the 22 in `target.port = 22`."""

    value: int


@dataclass(frozen=True, slots=True)
class Regex:
    """A `/pattern/`, `\\/` turned into `/`. Other backslashes are left for the regex engine."""

    pattern: str
    nocase: bool


Value = Text | Number | Regex


@dataclass(frozen=True, slots=True)
class Comparison:
    """`path[key] op value`. `key` is set only for the `["..."]` form, such as additional.fields."""

    path: str
    key: str | None
    op: str
    value: Value
    # Where the comparison starts, for error messages in Block 4.3. compare=False: two
    # comparisons that say the same thing are equal wherever they were written.
    line: int = field(default=0, compare=False)
    column: int = field(default=0, compare=False)


@dataclass(frozen=True, slots=True)
class And:
    items: tuple[Node, ...]


@dataclass(frozen=True, slots=True)
class Or:
    items: tuple[Node, ...]


@dataclass(frozen=True, slots=True)
class Not:
    item: Node


Node = Comparison | And | Or | Not


class QuerySyntaxError(SearchError):
    """The text is not a well-formed query. The message says where (line, column) and why."""


# --- building the tree ---------------------------------------------------------------------------

_MAX_DIGITS = 19  # 2^63-1, the largest number DuckDB's BIGINT holds, has 19 digits
_STRING_ESCAPE = re.compile(r'\\(["\\])')
_REGEX_SLASH = re.compile(r"\\/")
# One word with no dots (letters, digits, _), as a field name's first part is written. Only these
# characters can be in it, so echoing it inside the hint's quotes is always safe.
_BARE_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_KEYWORDS = frozenset({"and", "or", "not", "nocase"})  # these keep the grammar's own message


def _items(children: list[object]) -> tuple[Node, ...]:
    # The AND / OR keyword tokens sit between the items; keep only the items.
    return tuple(child for child in children if not isinstance(child, Token))  # type: ignore[misc]


class _Build(Transformer[Token, Node]):
    """Turns each finished grammar rule into one of the objects above. Method name = rule name."""

    def text(self, children: list[Token]) -> Text:
        (token,) = children
        # Drop the outer quotes, then turn \" into " and \\ into \ (the only two escapes).
        return Text(_STRING_ESCAPE.sub(r"\1", token[1:-1]))

    def number(self, children: list[Token]) -> Number:
        (token,) = children
        # Python refuses to turn very long digit strings into a number (over 4,300 digits), and no
        # field holds more than 19 digits, so say so here, with the place, instead of crashing.
        if len(token) > _MAX_DIGITS:
            line, column = token.line or 0, token.column or 0
            raise QuerySyntaxError(
                f"line {line}, column {column}: the number is too long (at most "
                f"{_MAX_DIGITS} digits)",
                line,
                column,
            )
        return Number(int(token))

    def regex(self, children: list[Token]) -> Regex:
        token = children[0]
        return Regex(_REGEX_SLASH.sub("/", token[1:-1]), nocase=len(children) == 2)

    def key(self, children: list[Token]) -> str:
        return self.text(children).value

    def comparison(self, children: list[object]) -> Comparison:
        path = children[0]
        assert isinstance(path, Token)
        key = children[1] if len(children) == 4 else None
        op, value = children[-2], children[-1]
        assert isinstance(key, str | None) and isinstance(value, Text | Number | Regex)
        return Comparison(str(path), key, str(op), value, path.line or 0, path.column or 0)

    def and_expr(self, children: list[object]) -> And:
        return And(_items(children))

    def or_expr(self, children: list[object]) -> Or:
        return Or(_items(children))

    def not_(self, children: list[object]) -> Not:
        (item,) = _items(children)
        return Not(item)


# The grammar is read once, at import. transformer=_Build() with parser="lalr" builds the tree
# during the parse itself (lark allows this only for LALR).
_PARSER = Lark(
    (Path(__file__).with_name("grammar.lark")).read_text(encoding="utf-8"),
    parser="lalr",
    transformer=_Build(),
)

# --- friendly error messages ---------------------------------------------------------------------

# Lark names each terminal (anonymous ones get names such as RPAR). These are the words Don sees.
_NAMES = {
    "PATH": "a field name",
    "OP": "an operator such as =",  # P4-fix: after a field name it is the only thing that can come
    "NOT": "NOT",
    "LPAR": "(",
    "STRING": "a quoted string",
    "NUMBER": "a number",
    "REGEX": "/regex/",
    "AND": "AND",
    "OR": "OR",
    "RPAR": ")",
    "$END": "the end",
}
_MIXED = "AND and OR can't be mixed without brackets; write (x AND y) OR z or x AND (y OR z)"


def _expected(names: set[str], *, at_end: bool) -> str:
    # Keep the order of _NAMES; leave out anything not worth suggesting (such as `[`).
    shown = [_NAMES[n] for n in _NAMES if n in names and not (at_end and n == "$END")]
    if not shown:  # P4-fix: never read shown[-1] from an empty list (that was an IndexError)
        return "more of the query"
    if len(shown) == 1:
        return shown[0]
    return f"{', '.join(shown[:-1])} or {shown[-1]}"


def _problem(error: UnexpectedInput, text: str) -> str:
    """The plain-language reason, without the position."""
    if isinstance(error, UnexpectedCharacters):
        char = text[error.pos_in_stream or 0]
        if char == "'":
            return "single quotes aren't allowed; use double quotes"
        if char == '"':
            return 'a string must end with " and may use only the escapes \\" and \\\\'
        if char == "/":
            if text.startswith("//", error.pos_in_stream or 0):
                return "a /regex/ can't be empty"
            return "a /regex/ must end with /"
        if "STRING" in error.allowed and (char.isalpha() or char == "_"):
            return 'text values need double quotes, such as "text"'
        if "STRING" in error.allowed:  # where a value must come, the choice is clear
            return f"unexpected {char!r}; expected {_expected(set(error.allowed), at_end=False)}"
        # Elsewhere the lexer's list can name `)` at the top level, so say only what is wrong.
        return f"unexpected character {char!r}"
    assert isinstance(error, UnexpectedToken)
    # `accepts` is what the parser would take after finishing the rules it is in the middle of;
    # it is fuller than `expected` (which can miss "the end"), so prefer it when lark has it.
    found, expected = error.token.type, set(error.accepts or error.expected)
    if (found == "OR" and "AND" in expected) or (found == "AND" and "OR" in expected):
        return _MIXED
    if found == "PATH" and "STRING" in expected:
        return 'text values need double quotes, such as "text"'
    if found == "NOCASE":
        return "nocase goes only after a /regex/, as in /x/ nocase"
    return f"unexpected {str(error.token)!r}; expected {_expected(expected, at_end=False)}"


def parse_query(text: str) -> Node:
    """Read `text` into a tree, or raise `QuerySyntaxError` saying where and why."""
    if not text.strip():
        raise QuerySyntaxError("the query is empty")
    bare = text.strip()
    if _BARE_WORD.fullmatch(bare) and bare.lower() not in _KEYWORDS:
        # P4-fix: one word on its own, the most natural first hunt, gets a hint rather than a
        # grammar message. A word with dots is a field name: it gets "expected an operator" below.
        raise QuerySyntaxError(
            f"{bare} alone is not a search; compare a field with a value, such as "
            f'principal.hostname = "{bare}"'
        )
    try:
        tree: Node = _PARSER.parse(text)  # type: ignore[assignment]
    except UnexpectedInput as error:
        ended = isinstance(error, UnexpectedEOF) or (
            isinstance(error, UnexpectedToken) and error.token.type == "$END"
        )
        if ended:
            names = set(getattr(error, "accepts", None) or error.expected)  # type: ignore[attr-defined]
            raise QuerySyntaxError(
                f"the query ended early; expected {_expected(names, at_end=True)}"
            ) from None
        line, column = error.line, error.column
        raise QuerySyntaxError(
            f"line {line}, column {column}: {_problem(error, text)}", line, column
        ) from None
    return tree
