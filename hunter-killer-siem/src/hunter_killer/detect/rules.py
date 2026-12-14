"""Load YARA-L rule files into checked `Rule` objects. Phase 5, Block 5.1.

Rules: docs/udm-subset.md, "YARA-L rules this SIEM runs"; docs/build-plan.md, Phase 5.

What this step does
-------------------
A `.yaral` file is text. Before a rule can run, this module turns it into a `Rule`: plain Python
objects in which every UDM path has already been looked up in the search field map and every
filter has been checked by the same checker UDM Search uses (Phase 4). So when the engine
(Blocks 5.3 to 5.7) runs a rule, nothing in it can still be misspelled or mistyped.

The three kinds of line in `events`
-----------------------------------
1. A **filter** on one event variable: `$e.metadata.event_type = "USER_LOGIN"`. It is turned into
   the search module's own tree (`search.parse.Comparison`), keeping its line and column in the
   rule file, and checked by `search.check.check_tree`. A filter line may use `and`, `or`, `not`
   and brackets, as long as every field in it belongs to one event variable.
2. A **binding**: `$e.target.user.userid = $user`. `$user` is a placeholder: every event variable
   that binds it must have the same value there, and `match` can group by it.
3. A **comparison of two event variables**: `$fail.metadata.event_timestamp.seconds <
   $ok.metadata.event_timestamp.seconds`.

Bindings and two-variable comparisons must stand on their own line, outside `and`/`or`/`not`:
"either they join or they don't" has no clear meaning.

What is refused
---------------
Real YARA-L features this engine does not run are read by the grammar on purpose, so the error can
say "X is not supported in this engine" at the right line instead of a puzzling parse error.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from lark import Lark, Token, Tree
from lark.exceptions import UnexpectedCharacters, UnexpectedEOF, UnexpectedInput, UnexpectedToken

from hunter_killer.search import parse as syntax
from hunter_killer.search.check import Checked, check_tree, field_for
from hunter_killer.search.errors import SearchError
from hunter_killer.search.fields import Kind, SearchField

# --- limits (docs/build-plan.md, Phase 5) --------------------------------------------------------

MAX_RULE_BYTES = 65_536  # one rule file
MAX_VARIABLES = 10  # event variables in one rule
MAX_STATEMENTS = 50  # lines in `events`
MAX_OUTCOMES = 20  # outcome variables
MIN_WINDOW = timedelta(minutes=1)  # the SecOps match range: 1 minute ...
MAX_WINDOW = timedelta(hours=48)  # ... to 48 hours
MAX_NAME = 128  # characters in a rule name

SEVERITIES = ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL")
REQUIRED_META = ("author", "description", "severity")
# The outcome aggregations this engine computes (Block 5.7).
AGGREGATES = frozenset({"count", "count_distinct", "sum", "min", "max", "array", "array_distinct"})
_NUMBER_AGGREGATES = frozenset({"count", "count_distinct", "sum", "min", "max"})
_UNITS = {"m": timedelta(minutes=1), "h": timedelta(hours=1), "d": timedelta(days=1)}
_ORDER_OPS = frozenset({"<", "<=", ">", ">="})
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_STRING_ESCAPE = re.compile(r'\\(["\\])')
_REGEX_SLASH = re.compile(r"\\/")
_MAX_DIGITS = 19  # 2^63-1, the largest whole number the engine and DuckDB hold, has 19 digits
RISK_SCORE = "risk_score"


class RuleError(ValueError):
    """A rule that can't be loaded. `line` and `column` say where (0 when the place is unknown)."""

    def __init__(self, message: str, line: int = 0, column: int = 0) -> None:
        if line:
            message = f"line {line}, column {column}: {message}"
        super().__init__(message)
        self.line = line
        self.column = column


def _unsupported(what: str, line: int = 0, column: int = 0) -> RuleError:
    return RuleError(f"{what} is not supported in this engine", line, column)


# --- the checked rule ----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FieldRef:
    """`$var.path`: one event variable and the field-map entry for the path."""

    var: str
    field: SearchField


@dataclass(frozen=True, slots=True)
class Binding:
    """`$var.path = $placeholder`."""

    ref: FieldRef
    placeholder: str


@dataclass(frozen=True, slots=True)
class Pair:
    """`$a.path OP $b.path`: a comparison between two event variables."""

    left: FieldRef
    op: str
    right: FieldRef


@dataclass(frozen=True, slots=True)
class Outcome:
    """`$name = ...`. Exactly one of `literal` and `ref` is set. `func` is an aggregation name, or
    None for a plain value (a literal, or `$e.path` in a rule without `match`)."""

    name: str
    func: str | None = None
    ref: FieldRef | None = None
    literal: int | str | None = None


@dataclass(frozen=True, slots=True)
class Exists:
    """`$e` in the condition: at least one event of that variable."""

    var: str


@dataclass(frozen=True, slots=True)
class Count:
    """`#e OP N`: how many events of that variable."""

    var: str
    op: str
    number: int


@dataclass(frozen=True, slots=True)
class AllOf:
    items: tuple[Condition, ...]


@dataclass(frozen=True, slots=True)
class AnyOf:
    items: tuple[Condition, ...]


Condition = Exists | Count | AllOf | AnyOf


@dataclass(frozen=True, slots=True)
class EventVariable:
    """One event variable and its filter (None: the variable has no filter lines)."""

    name: str
    filter: Checked | None


@dataclass(frozen=True, slots=True)
class Rule:
    """A loaded, checked rule. `version` is the file's SHA-256, so any edit is a new version."""

    name: str
    version: str
    source: str  # the file it came from, for messages
    meta: dict[str, str]
    severity: str
    variables: tuple[EventVariable, ...]
    bindings: tuple[Binding, ...]
    pairs: tuple[Pair, ...]
    match: tuple[str, ...]  # the placeholders `match` groups by; () for no match section
    window: timedelta | None  # the match window; None for no match section
    outcomes: tuple[Outcome, ...]
    condition: Condition
    # The rule file's own text, for the alert page (Phase 9, Block 9.4). Not compared: two rules
    # are the same rule when they read the same, and `version` already pins the exact text.
    text: str = field(default="", repr=False, compare=False)

    @property
    def single_event(self) -> bool:
        """One event variable and no `match`: one detection per matching event (Block 5.3)."""
        return self.window is None


# --- the grammar ---------------------------------------------------------------------------------

_PARSER = Lark(
    (Path(__file__).with_name("grammar.lark")).read_text(encoding="utf-8"),
    parser="lalr",
    propagate_positions=True,
)


def _place(item: Tree[Token] | Token) -> tuple[int, int]:
    """The line and column where a token or a grammar rule starts (0, 0 if unknown)."""
    if isinstance(item, Token):
        return item.line or 0, item.column or 0
    meta = item.meta
    if getattr(meta, "empty", True):
        return 0, 0
    return meta.line, meta.column


def _parse(text: str) -> Tree[Token]:
    try:
        return _PARSER.parse(text)
    except UnexpectedInput as error:
        if isinstance(error, UnexpectedEOF) or (
            isinstance(error, UnexpectedToken) and error.token.type == "$END"
        ):
            raise RuleError("the rule ended early; a closing } is missing") from None
        if isinstance(error, UnexpectedCharacters):
            char = text[error.pos_in_stream or 0]
            if char == "'":
                problem = "single quotes aren't allowed; use double quotes"
            elif char == "%":
                problem = "reference lists (%name) are not supported in this engine"
            else:
                problem = f"unexpected character {char!r}"
            raise RuleError(problem, error.line, error.column) from None
        assert isinstance(error, UnexpectedToken)
        token = error.token
        word = str(token)
        if word in ("tumbling", "by"):
            problem = "tumbling windows are not supported in this engine; use hop windows (over)"
        elif token.type in ("AND", "OR") and {"AND", "OR"} & set(error.accepts or error.expected):
            problem = "and and or can't be mixed without brackets; write (x and y) or z"
        elif token.type == "NOCASE":
            problem = "nocase goes only after a /regex/ or a quoted string"
        else:
            problem = f"unexpected {word!r}"
        raise RuleError(problem, error.line, error.column) from None


# --- reading values ------------------------------------------------------------------------------


def _text(token: Token) -> str:
    # Drop the quotes, then turn \" into " and \\ into \ (the only two escapes), as in search.
    return _STRING_ESCAPE.sub(r"\1", token[1:-1])


def _number(token: Token) -> int:
    if len(token) > _MAX_DIGITS:
        line, column = _place(token)
        raise RuleError(f"the number is too long (at most {_MAX_DIGITS} digits)", line, column)
    return int(token)


def _field_ref(tree: Tree[Token]) -> FieldRef:
    """`$var.path` (with an optional ["key"]) to a FieldRef, the path looked up in the map."""
    token = tree.children[0]
    assert isinstance(token, Token)
    line, column = _place(token)
    var, _, path = token[1:].partition(".")
    key: str | None = None
    if len(tree.children) == 2:
        key_tree = tree.children[1]
        assert isinstance(key_tree, Tree)
        key_token = key_tree.children[0]
        assert isinstance(key_token, Token)
        key = _text(key_token)
    if path == "graph" or path.startswith("graph."):
        raise _unsupported("graph. entity joins", line, column)
    try:
        return FieldRef(var, field_for(path, key))
    except SearchError as error:
        raise RuleError(str(error), line, column) from None


# --- the sections --------------------------------------------------------------------------------


def _meta(tree: Tree[Token] | None) -> dict[str, str]:
    meta: dict[str, str] = {}
    if tree is None:
        raise RuleError("the rule has no meta section; it needs author, description and severity")
    for item in tree.children:
        assert isinstance(item, Tree)
        name, value = item.children
        assert isinstance(name, Token) and isinstance(value, Tree)
        if str(name) in meta:
            line, column = _place(name)
            raise RuleError(f"meta key {name} is given twice", line, column)
        (token,) = value.children
        assert isinstance(token, Token)
        meta[str(name)] = _text(token) if value.data == "meta_text" else str(token)
    missing = [key for key in REQUIRED_META if key not in meta]
    if missing:
        line, column = _place(tree)
        raise RuleError(f"meta needs {', '.join(missing)}", line, column)
    if meta["severity"] not in SEVERITIES:
        raise RuleError(
            f"meta severity {meta['severity']!r} must be one of {', '.join(SEVERITIES)}"
        )
    return meta


@dataclass(slots=True)
class _Events:
    """What the events section holds, gathered statement by statement."""

    order: list[str] = field(default_factory=list)  # event variables, in the order first seen
    filters: dict[str, list[syntax.Node]] = field(default_factory=dict)
    bindings: list[Binding] = field(default_factory=list)
    pairs: list[Pair] = field(default_factory=list)

    def note(self, var: str) -> None:
        if var not in self.filters:
            self.order.append(var)
            self.filters[var] = []


def _side(tree: Tree[Token] | Token) -> str:
    """The kind of one side of a comparison."""
    if isinstance(tree, Token):
        return "value"
    return {
        "event_field": "field",
        "placeholder": "placeholder",
        "text": "value",
        "number": "value",
        "regex": "value",
        "call": "call",
    }[str(tree.data)]


def _value(tree: Tree[Token]) -> syntax.Value:
    tokens = [child for child in tree.children if isinstance(child, Token)]
    if tree.data == "number":
        return syntax.Number(_number(tokens[0]))
    if tree.data == "regex":
        return syntax.Regex(_REGEX_SLASH.sub("/", tokens[0][1:-1]), nocase=len(tokens) == 2)
    if len(tokens) == 2:  # STRING NOCASE
        line, column = _place(tokens[1])
        raise _unsupported('nocase after a "string"; write /^text$/ nocase', line, column)
    return syntax.Text(_text(tokens[0]))


def _refuse_extras(tree: Tree[Token]) -> None:
    """Functions and reference lists, anywhere in a statement, get their own message."""
    for node in tree.iter_subtrees():
        line, column = _place(node)
        if node.data == "call":
            name = node.children[0]
            raise _unsupported(f"the function {name}()", line, column)
        if node.data == "in_list":
            raise _unsupported("reference lists (in %name)", line, column)


def _statement(tree: Tree[Token], events: _Events) -> None:
    _refuse_extras(tree)
    line, column = _place(tree)
    if tree.data == "comparison":
        left, op_token, right = tree.children
        assert isinstance(op_token, Token) and isinstance(left, Tree) and isinstance(right, Tree)
        op = str(op_token)
        kinds = (_side(left), _side(right))
        if kinds == ("field", "value"):
            ref_token = left.children[0]
            assert isinstance(ref_token, Token)
            var, _, path = ref_token[1:].partition(".")
            _field_ref(left)  # looks up the path, for the graph. and unknown-field messages
            key = _key(left)
            events.note(var)
            events.filters[var].append(
                syntax.Comparison(path, key, op, _value(right), line, column)
            )
            return
        if kinds in (("field", "placeholder"), ("placeholder", "field")):
            ref_tree, holder = (left, right) if kinds[0] == "field" else (right, left)
            if op != "=":
                raise RuleError("a placeholder joins with = only", line, column)
            ref = _field_ref(ref_tree)
            name_token = holder.children[0]
            assert isinstance(name_token, Token)
            events.note(ref.var)
            events.bindings.append(Binding(ref, str(name_token)[1:]))
            return
        if kinds == ("field", "field"):
            a, b = _field_ref(left), _field_ref(right)
            if a.var == b.var:
                raise _unsupported("comparing two fields of one event", line, column)
            _check_pair(a, op, b, line, column)
            events.note(a.var)
            events.note(b.var)
            events.pairs.append(Pair(a, op, b))
            return
        if kinds == ("value", "field"):
            raise RuleError("put the field first, as in $e.path = value", line, column)
        raise RuleError("a comparison needs an event field such as $e.path", line, column)
    # and / or / not: a filter on one event variable, every comparison a field and a value.
    if _depth(tree) > MAX_FILTER_DEPTH:
        raise RuleError(f"the line nests more than {MAX_FILTER_DEPTH} levels deep", line, column)
    variables: set[str] = set()
    node = _filter_node(tree, variables)
    if len(variables) != 1:
        raise RuleError(
            "a line with and, or or not must name exactly one event variable "
            f"(this one names {', '.join(sorted('$' + v for v in variables))})",
            line,
            column,
        )
    (var,) = variables
    events.note(var)
    events.filters[var].append(node)


MAX_FILTER_DEPTH = 32  # as in UDM Search (Don, 2026-12-11)


def _depth(tree: Tree[Token]) -> int:
    """The deepest and/or/not level, found with a to-do list instead of recursion."""
    deepest = 0
    todo: list[tuple[Tree[Token], int]] = [(tree, 1)]
    while todo:
        node, level = todo.pop()
        deepest = max(deepest, level)
        todo.extend((child, level + 1) for child in node.children if isinstance(child, Tree))
    return deepest


def _filter_node(tree: Tree[Token], variables: set[str]) -> syntax.Node:
    """Turn an and/or/not line into the search module's tree. Safe to recurse: `_depth` has
    already refused anything deeper than MAX_FILTER_DEPTH."""
    items = [child for child in tree.children if isinstance(child, Tree)]
    if tree.data == "and_expr":
        return syntax.And(tuple(_filter_node(item, variables) for item in items))
    if tree.data == "or_expr":
        return syntax.Or(tuple(_filter_node(item, variables) for item in items))
    if tree.data == "not_":
        return syntax.Not(_filter_node(items[0], variables))
    line, column = _place(tree)
    left, op_token, right = tree.children
    assert isinstance(op_token, Token) and isinstance(left, Tree) and isinstance(right, Tree)
    if (_side(left), _side(right)) != ("field", "value"):
        raise RuleError(
            "placeholders and comparisons of two events must stand on their own line, "
            "outside and, or and not",
            line,
            column,
        )
    ref = _field_ref(left)
    variables.add(ref.var)
    ref_token = left.children[0]
    assert isinstance(ref_token, Token)
    path = ref_token[1:].partition(".")[2]
    return syntax.Comparison(path, _key(left), str(op_token), _value(right), line, column)


def _key(tree: Tree[Token]) -> str | None:
    if len(tree.children) == 2:
        key_tree = tree.children[1]
        assert isinstance(key_tree, Tree)
        token = key_tree.children[0]
        assert isinstance(token, Token)
        return _text(token)
    return None


def _check_pair(a: FieldRef, op: str, b: FieldRef, line: int, column: int) -> None:
    if op in _ORDER_OPS and (a.field.kind is not Kind.NUMBER or b.field.kind is not Kind.NUMBER):
        raise RuleError("< <= > >= between two events work only on number fields", line, column)
    if (a.field.kind is Kind.NUMBER) != (b.field.kind is Kind.NUMBER):
        raise RuleError(
            f"{a.field.path} and {b.field.path} hold different kinds of value", line, column
        )


def _events(tree: Tree[Token]) -> tuple[tuple[EventVariable, ...], _Events]:
    statements = [child for child in tree.children if isinstance(child, Tree)]
    if len(statements) > MAX_STATEMENTS:
        line, column = _place(statements[MAX_STATEMENTS])
        raise RuleError(f"events has more than {MAX_STATEMENTS} lines", line, column)
    events = _Events()
    for statement in statements:
        _statement(statement, events)
    if len(events.order) > MAX_VARIABLES:
        raise RuleError(
            f"the rule has {len(events.order)} event variables; the most is {MAX_VARIABLES}"
        )
    variables: list[EventVariable] = []
    for var in events.order:
        nodes = events.filters[var]
        if not nodes:
            variables.append(EventVariable(var, None))
            continue
        tree_for_var: syntax.Node = nodes[0] if len(nodes) == 1 else syntax.And(tuple(nodes))
        try:
            checked = check_tree(tree_for_var)
        except SearchError as error:
            # Field and value errors already carry the line; the depth and regex-count limits
            # cover all of a variable's lines, so they name the variable instead.
            message = str(error) if error.line else f"the filters of ${var}: {error}"
            raise RuleError(message) from None
        variables.append(EventVariable(var, checked))
    return tuple(variables), events


def _window(token: Token) -> timedelta:
    line, column = _place(token)
    digits = "".join(ch for ch in token if ch.isdigit())
    unit = token[len(digits) :]
    if unit not in _UNITS:
        raise RuleError(f"the window unit {unit!r} must be m, h or d", line, column)
    if len(digits) > 6:
        raise RuleError("the window must be 1 minute to 48 hours", line, column)
    window = int(digits) * _UNITS[unit]
    if not MIN_WINDOW <= window <= MAX_WINDOW:
        raise RuleError("the window must be 1 minute to 48 hours", line, column)
    return window


def _match(tree: Tree[Token] | None) -> tuple[tuple[str, ...], timedelta | None]:
    if tree is None:
        return (), None
    names: list[str] = []
    window: timedelta | None = None
    for child in tree.children:
        if isinstance(child, Tree):  # window_anchor: before or after
            line, column = _place(child)
            raise _unsupported("a sliding window (before, after)", line, column)
        assert isinstance(child, Token)
        if child.type == "VAR":
            name = str(child)[1:]
            if name in names:
                line, column = _place(child)
                raise RuleError(f"${name} is in match twice", line, column)
            names.append(name)
        else:
            window = _window(child)
    assert window is not None
    return tuple(names), window


def _outcome_value(tree: Tree[Token], name: str, has_match: bool) -> Outcome:
    line, column = _place(tree)
    kind = str(tree.data)
    if kind in ("out_number", "out_negative"):
        token = tree.children[0]
        assert isinstance(token, Token)
        number = _number(token)
        return Outcome(name, literal=-number if kind == "out_negative" else number)
    if kind == "out_text":
        token = tree.children[0]
        assert isinstance(token, Token)
        return Outcome(name, literal=_text(token))
    if kind == "out_field" or kind == "event_field":
        field_tree = tree.children[0] if kind == "out_field" else tree
        assert isinstance(field_tree, Tree)
        if has_match:
            raise RuleError(
                f"${name}: with match, an outcome needs an aggregation such as max(...)",
                line,
                column,
            )
        return Outcome(name, ref=_field_ref(field_tree))
    if kind == "placeholder":
        raise _unsupported("an outcome made from a placeholder", line, column)
    assert kind == "out_call"
    func_token, *args = tree.children
    assert isinstance(func_token, Token)
    func = str(func_token)
    if func not in AGGREGATES:
        raise _unsupported(f"the function {func}()", line, column)
    if not has_match:
        raise RuleError(f"${name}: {func}() needs a match section", line, column)
    if len(args) != 1 or args[0] is None:
        raise RuleError(f"{func}() takes exactly one value", line, column)
    (arg,) = args
    assert isinstance(arg, Tree)
    if arg.data == "out_call":
        raise _unsupported("a function inside another", line, column)
    if arg.data in ("out_number", "out_text"):
        literal = _outcome_value(arg, name, has_match=False).literal
        if func in ("count", "count_distinct"):
            raise RuleError(f"{func}() needs an event field", line, column)
        return Outcome(name, func=func, literal=literal)
    if arg.data != "event_field":
        raise _unsupported(f"{func}() of a placeholder", line, column)
    ref = _field_ref(arg)
    if func in ("sum", "min", "max") and ref.field.kind is not Kind.NUMBER:
        raise RuleError(f"{func}() needs a number field; {ref.field.path} is not", line, column)
    return Outcome(name, func=func, ref=ref)


def _outcomes(tree: Tree[Token] | None, has_match: bool, taken: set[str]) -> tuple[Outcome, ...]:
    if tree is None:
        return ()
    outcomes: list[Outcome] = []
    for item in tree.children:
        assert isinstance(item, Tree)
        name_token, value = item.children
        assert isinstance(name_token, Token) and isinstance(value, Tree)
        line, column = _place(name_token)
        name = str(name_token)[1:]
        if name in taken or any(o.name == name for o in outcomes):
            raise RuleError(f"${name} is already a variable or placeholder", line, column)
        outcome = _outcome_value(value, name, has_match)
        if name == RISK_SCORE and not _whole_number(outcome):
            raise RuleError("$risk_score must be a whole number", line, column)
        outcomes.append(outcome)
        if len(outcomes) > MAX_OUTCOMES:
            raise RuleError(f"the rule has more than {MAX_OUTCOMES} outcomes", line, column)
    return tuple(outcomes)


def _whole_number(outcome: Outcome) -> bool:
    if outcome.ref is None:
        return isinstance(outcome.literal, int)
    if outcome.func in ("count", "count_distinct"):
        return True
    return outcome.func in _NUMBER_AGGREGATES and outcome.ref.field.kind is Kind.NUMBER


def _condition(tree: Tree[Token], variables: set[str], outcomes: set[str]) -> Condition:
    todo = [tree]
    while todo:  # refuse the unsupported forms first, without recursion
        node = todo.pop()
        line, column = _place(node)
        if node.data == "cond_not":
            raise _unsupported("not (and !) in the condition", line, column)
        if node.data == "cond_outcome":
            raise _unsupported("an outcome variable in the condition", line, column)
        todo.extend(child for child in node.children if isinstance(child, Tree))
    if _depth(tree) > MAX_FILTER_DEPTH:
        raise RuleError(f"the condition nests more than {MAX_FILTER_DEPTH} levels deep")
    return _condition_node(tree, variables, outcomes)


def _condition_node(tree: Tree[Token], variables: set[str], outcomes: set[str]) -> Condition:
    items = [child for child in tree.children if isinstance(child, Tree)]
    if tree.data == "cond_and":
        return AllOf(tuple(_condition_node(item, variables, outcomes) for item in items))
    if tree.data == "cond_or":
        return AnyOf(tuple(_condition_node(item, variables, outcomes) for item in items))
    tokens = [child for child in tree.children if isinstance(child, Token)]
    line, column = _place(tokens[0])
    name = str(tokens[0])[1:]
    if name not in variables:
        if name in outcomes:
            raise _unsupported("an outcome variable in the condition", line, column)
        raise RuleError(f"${name} is not an event variable of this rule", line, column)
    if tree.data == "cond_exists":
        return Exists(name)
    return Count(name, str(tokens[1]), _number(tokens[2]))


def _named_in(condition: Condition) -> set[str]:
    todo: list[Condition] = [condition]
    found: set[str] = set()
    while todo:
        node = todo.pop()
        if isinstance(node, AllOf | AnyOf):
            todo.extend(node.items)
        else:
            found.add(node.var)
    return found


def _has_count(condition: Condition) -> bool:
    todo: list[Condition] = [condition]
    while todo:
        node = todo.pop()
        if isinstance(node, Count):
            return True
        if isinstance(node, AllOf | AnyOf):
            todo.extend(node.items)
    return False


def _has_or(condition: Condition) -> bool:
    todo: list[Condition] = [condition]
    while todo:
        node = todo.pop()
        if isinstance(node, AnyOf):
            return True
        if isinstance(node, AllOf):
            todo.extend(node.items)
    return False


def load_rule(text: str, source: str = "<rule>") -> Rule:
    """Read and check one rule. Raises `RuleError` saying what is wrong, and where."""
    raw = text.encode("utf-8", errors="surrogatepass")
    if len(raw) > MAX_RULE_BYTES:
        raise RuleError(f"the rule file is over {MAX_RULE_BYTES:,} bytes")
    if "\x00" in text:
        raise RuleError("the rule file holds a NUL character")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise RuleError("the rule file holds a character that isn't valid text") from None
    tree = _parse(text)
    name_token = tree.children[0]
    assert isinstance(name_token, Token)
    name = str(name_token)
    if len(name) > MAX_NAME:
        raise RuleError(f"the rule name is longer than {MAX_NAME} characters")
    sections = {str(child.data): child for child in tree.children[1:] if isinstance(child, Tree)}
    if "options_section" in sections:
        line, column = _place(sections["options_section"])
        raise _unsupported("the options: section", line, column)
    meta = _meta(sections.get("meta_section"))
    variables, events = _events(sections["events_section"])
    names = {v.name for v in variables}
    match, window = _match(sections.get("match_section"))
    placeholders = {b.placeholder for b in events.bindings}
    taken = names | placeholders
    clash = names & placeholders
    if clash:
        raise RuleError(f"${sorted(clash)[0]} is used as an event variable and a placeholder")
    outcomes = _outcomes(sections.get("outcome_section"), window is not None, taken)
    condition = _condition(
        sections["condition_section"].children[0],  # type: ignore[arg-type]
        names,
        {o.name for o in outcomes},
    )
    _check_shape(variables, events, match, window, condition)
    return Rule(
        name=name,
        version=hashlib.sha256(raw).hexdigest(),
        source=source,
        meta=meta,
        severity=meta["severity"],
        variables=variables,
        bindings=tuple(events.bindings),
        pairs=tuple(events.pairs),
        match=match,
        window=window,
        outcomes=outcomes,
        condition=condition,
        text=text,
    )


def _check_shape(
    variables: tuple[EventVariable, ...],
    events: _Events,
    match: tuple[str, ...],
    window: timedelta | None,
    condition: Condition,
) -> None:
    """The rules about how the parts fit together (docs/udm-subset.md)."""
    names = [v.name for v in variables]
    if len(names) > 1 and window is None:
        raise RuleError("a rule with two or more event variables needs a match section")
    if events.pairs and window is None:
        raise RuleError("comparing two event variables needs a match section")
    bound: dict[str, set[str]] = {}
    for binding in events.bindings:
        bound.setdefault(binding.ref.var, set()).add(binding.placeholder)
    for placeholder in match:
        for var in names:
            if placeholder not in bound.get(var, set()):
                raise RuleError(
                    f"${var} must bind ${placeholder}, which match groups by "
                    f"(as in ${var}.path = ${placeholder})"
                )
    if window is None and _has_count(condition):
        raise RuleError("#e counts need a match section (a single-event rule has one event each)")
    missing = [var for var in names if var not in _named_in(condition)]
    if missing:
        raise RuleError(f"${missing[0]} is not in the condition")
    if _has_or(condition) and len(names) > 1:
        raise _unsupported("or in the condition of a rule with two or more event variables")


# --- loading a folder ----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LoadError:
    """A rule file that was skipped, and why."""

    file: str
    message: str


@dataclass(frozen=True, slots=True)
class RuleSet:
    """Every rule that loaded, and every file that didn't. `folder_missing`: there is no rules
    folder at all (no rules, and no error either)."""

    rules: tuple[Rule, ...]
    errors: tuple[LoadError, ...]
    folder_missing: bool = False


def load_rules(folder: Path) -> RuleSet:
    """Load every `*.yaral` file directly in `folder`. A broken file is skipped and reported; the
    others load. Two files with the same rule name are both refused: which one runs would
    otherwise depend on the order the folder lists them in."""
    try:
        entries = sorted(os.scandir(folder), key=lambda entry: entry.name)
    except FileNotFoundError:
        return RuleSet((), (), folder_missing=True)
    except OSError as error:
        return RuleSet((), (LoadError(str(folder), f"can't list the rules folder: {error}"),))
    rules: list[Rule] = []
    errors: list[LoadError] = []
    for entry in entries:
        if not entry.name.endswith(".yaral") or entry.name.startswith("."):
            continue
        try:
            rules.append(_load_file(Path(entry.path)))
        except RuleError as error:
            errors.append(LoadError(entry.path, str(error)))
    by_name: dict[str, list[Rule]] = {}
    for rule in rules:
        by_name.setdefault(rule.name, []).append(rule)
    kept: list[Rule] = []
    for name, same in by_name.items():
        if len(same) == 1:
            kept.append(same[0])
            continue
        files = ", ".join(rule.source for rule in same)
        errors.extend(LoadError(rule.source, f"rule {name} is also in {files}") for rule in same)
    return RuleSet(tuple(kept), tuple(errors))


def _load_file(path: Path) -> Rule:
    """Read one file: a regular file (never a link), at most MAX_RULE_BYTES, UTF-8."""
    try:
        # O_NOFOLLOW: a link is refused by the system itself, so it can't be swapped in between
        # a check and the open. O_NONBLOCK: a named pipe can't hang the load.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise RuleError(f"can't open the rule file: {error.strerror or error}") from None
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise RuleError("not a regular file")
        data = handle.read(MAX_RULE_BYTES + 1)
    if len(data) > MAX_RULE_BYTES:
        raise RuleError(f"the rule file is over {MAX_RULE_BYTES:,} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RuleError(f"the rule file is not UTF-8 text (byte {error.start})") from None
    return load_rule(text, str(path))
