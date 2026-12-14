"""What the search page shows for its results: the rows and the facet counts. Phase 9, Block 9.2.

Rules: docs/build-plan.md, Phase 9, Block 9.2; docs/architecture.md, "Pages: the Cylon look".

**The rows.** Each result is regrouped the way an analyst reads an event: who did it (Principal),
to what (Target), with what result (Action), from which log (Log type). No field from the Phase 6
table is lost: the eight `display.SUMMARY` paths are all here, in the two noun cells and the
Action chips. An IP address that GeoIP enrichment (Phase 8) looked up also shows where it is, as
"Germany · AS3320", read from the same noun's `ip_geo_artifact` entry for that address.

**The facets** (a side column of counts, as in SecOps' UDM Search): for three fixed paths, how
many of *the events shown* hold each value. Counting what the page already holds costs no extra
query, and the heading says so ("in these 12 events"), so a capped result is never mistaken for a
count of everything.

**Narrowing.** Each counted value is a button that adds `AND <path> = "<value>"` to the query.
The value is written as a UDM Search string: inside double quotes, with the grammar's only two
escapes, `\\"` for a quote and `\\\\` for a backslash. A value that a person couldn't read back
exactly (a line break or another unprintable character) gets no button: the page shows it as an
escape such as `\\x1b`, and a query built from that text would look for something else.

**The event panel** (Block 9.3) shows an event's GeoIP and asset fields first (`split_context`),
then every other field by noun, and offers **pivots**: a new search for one of the event's own
values (`principal.ip`, `principal.hostname`, `target.user.userid`), quoted the same way.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

from hunter_killer.display import printable
from hunter_killer.search.errors import SearchError
from hunter_killer.search.parse import And, Comparison, parse_query
from hunter_killer.udm import UdmEvent
from hunter_killer.udm.models import Noun

# The counted paths, in the order the side column shows them: (UDM path, heading).
FACETS = (
    ("security_result.action", "Action"),
    ("principal.ip_geo_artifact.location.country_or_region", "Principal country"),
    ("target.user.userid", "Target user"),
)
FACET_PATHS = frozenset(path for path, _ in FACETS)
FACET_TOP = 10  # values shown per facet; the rest are counted in "and N more"
# The chip colour for an action. Any other action (QUARANTINE, ...) gets the plain chip. The class
# name always comes from this table, never from the stored text.
CHIPS = {"ALLOW": "chip-allow", "BLOCK": "chip-block"}
# Block 9.5: a status word's chip, from a fixed table: alerts (open, closed), ingestion health
# (receiving, quiet, no data yet) and ingest runs (ok, rejected, skipped). Anything else is plain.
STATUS_CHIPS = {
    "open": "chip-block",
    "closed": "chip-other",
    "receiving": "chip-allow",
    "quiet": "chip-block",
    "no data yet": "chip-other",
    "ok": "chip-allow",
    "rejected": "chip-block",
    "skipped": "chip-other",
}
# Block 9.3: the paths a pivot button may search, in the order the panel shows them.
PIVOTS = ("principal.ip", "principal.hostname", "target.user.userid")
PIVOT_PATHS = frozenset(PIVOTS)
# P9-fix F2: at most this many `principal.ip` pivots; an event naming 2,000 addresses would
# otherwise make a page of 2,000 buttons. Every address is still listed among the fields.
PIVOT_IPS = 10
# The only characters the search grammar skips between words (grammar.lark, %ignore).
GRAMMAR_SPACES = " \t\r\n"
# The event panel's context card: these fields of a noun come first (Phase 8 enrichment).
CONTEXT_NOUNS = frozenset({"principal", "target", "src", "observer"})
CONTEXT_FIELDS = frozenset({"ip_geo_artifact", "asset"})


# --- the rows ------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Address:
    """One IP address of a noun, and where GeoIP says it is ("" when it has no lookup)."""

    ip: str
    place: str


@dataclass(frozen=True, slots=True)
class Side:
    """The principal or the target of one result row."""

    hostname: str | None
    addresses: tuple[Address, ...]
    user: str | None
    application: str | None


@dataclass(frozen=True, slots=True)
class Row:
    """One search result, regrouped for the page."""

    event_id: str
    event: UdmEvent  # for the time and the event type, read in the template as before
    principal: Side
    target: Side
    actions: tuple[tuple[str, str], ...]  # (action, chip class), each action once, in order
    log_type: str


def place(noun: Noun, ip: str) -> str:
    """Where `ip` is, from `noun.ip_geo_artifact`: "Germany · AS3320", "Germany", "AS3320" or ""."""
    for entry in noun.ip_geo_artifact:
        if entry.ip is None or str(entry.ip) != ip:
            continue
        country = entry.location.country_or_region if entry.location else None
        asn = entry.network.asn if entry.network else None
        # " · " (a middle dot between spaces) is how the mockup writes it. chr(0xB7) rather than
        # the typed character keeps this file plain ASCII.
        return f" {chr(0xB7)} ".join(
            part for part in (country, f"AS{asn}" if asn else None) if part
        )
    return ""


def side(noun: Noun) -> Side:
    """The fields of one noun that a result row shows."""
    addresses = tuple(Address(str(ip), place(noun, str(ip))) for ip in noun.ip)
    user = noun.user.userid if noun.user is not None else None
    return Side(noun.hostname, addresses, user, noun.application)


def status_chip(status: object) -> str:
    """The chip class for a status word (Block 9.5); "chip-other" for one not in the table."""
    return STATUS_CHIPS.get(str(status), "chip-other")


def result_row(event: UdmEvent) -> Row:
    """`event` regrouped as one row of the results table."""
    # dict.fromkeys keeps the first of each repeated action, in order (as display.summary does).
    actions = dict.fromkeys(a.value for result in event.security_result for a in result.action)
    return Row(
        event_id=event.metadata.id,
        event=event,
        principal=side(event.principal),
        target=side(event.target),
        actions=tuple((action, CHIPS.get(action, "chip-other")) for action in actions),
        log_type=event.metadata.log_type.value,
    )


# --- the facets ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FacetValue:
    value: str
    count: int  # how many of the events shown hold this value (an event counts once)
    addable: bool  # False: no button, see the module notes


@dataclass(frozen=True, slots=True)
class Facet:
    path: str
    label: str
    values: tuple[FacetValue, ...]  # the most common first, at most FACET_TOP
    more: int  # how many other values there were


def facet_values(event: UdmEvent, path: str) -> list[str]:
    """The values `event` holds at one of the `FACETS` paths, each once, in order."""
    if path == "security_result.action":
        found: Iterable[str] = (a.value for r in event.security_result for a in r.action)
    elif path == "principal.ip_geo_artifact.location.country_or_region":
        found = (
            entry.location.country_or_region
            for entry in event.principal.ip_geo_artifact
            if entry.location is not None and entry.location.country_or_region is not None
        )
    elif path == "target.user.userid":
        user = event.target.user
        found = [user.userid] if user is not None and user.userid is not None else []
    else:
        raise ValueError(f"not a facet path: {path}")
    return list(dict.fromkeys(found))


def count_facets(events: Iterable[UdmEvent]) -> tuple[Facet, ...]:
    """Count each `FACETS` path's values over `events`, most common first (ties by value)."""
    events = list(events)  # read twice below, so a generator would run dry
    facets = []
    for path, label in FACETS:
        # Counter is a dict that counts: update() adds 1 for each value it is given.
        counts: Counter[str] = Counter()
        for event in events:
            counts.update(facet_values(event, path))
        ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
        shown = tuple(FacetValue(v, n, addable(v)) for v, n in ranked[:FACET_TOP])
        facets.append(Facet(path, label, shown, max(len(ranked) - FACET_TOP, 0)))
    return tuple(facets)


# --- narrowing the query -------------------------------------------------------------------------


def addable(value: str) -> bool:
    """True if `value` can go into the query as typed text and be read back exactly."""
    return printable(value) == value


def quote(value: str) -> str:
    """`value` as a UDM Search string. Backslashes first, or the quotes' new ones would double."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def clause(path: str, value: str) -> str:
    """One comparison: `path = "value"`, the value quoted (a pivot's whole query)."""
    return f"{path} = {quote(value)}"


def narrow(query: str, path: str, value: str) -> str:
    """`query` AND `path = "value"`.

    The old query is kept in brackets unless it is one comparison or already an AND list, so ten
    clicks make `a AND b AND ...`, not ten levels of brackets (the search allows 32 levels). An OR
    must be bracketed: the grammar refuses `a OR b AND c` rather than guess what it means.

    If the old query has a mistake it is returned unchanged, so the search reports that mistake at
    the right line and column instead of at a place shifted by the added bracket.
    """
    added = clause(path, value)
    # P9-fix N1: strip() alone would also drop characters such as \x1f or U+2028, which the
    # grammar does not skip: a query the search refuses would quietly become one it runs.
    old = query.strip(GRAMMAR_SPACES)
    if not old:
        return added
    try:
        tree = parse_query(old)
    except SearchError:
        return query
    if isinstance(tree, And | Comparison):
        return f"{old} AND {added}"
    return f"({old}) AND {added}"


# --- the event panel (Block 9.3) -----------------------------------------------------------------


def pivots(event: UdmEvent) -> list[tuple[str, str]]:
    """The (path, value) pairs the panel offers as pivot buttons: only values a person can read
    back (`addable`), each once."""
    p, t = event.principal, event.target
    addresses = [ip for ip in dict.fromkeys(str(ip) for ip in p.ip) if addable(ip)]
    found = [("principal.ip", ip) for ip in addresses[:PIVOT_IPS]]
    if p.hostname is not None:
        found.append(("principal.hostname", p.hostname))
    if t.user is not None and t.user.userid is not None:
        found.append(("target.user.userid", t.user.userid))
    return [pair for pair in dict.fromkeys(found) if addable(pair[1])]


def more_addresses(event: UdmEvent) -> int:
    """How many of the event's principal addresses get no pivot button (past `PIVOT_IPS`)."""
    return max(len(dict.fromkeys(str(ip) for ip in event.principal.ip)) - PIVOT_IPS, 0)


Groups = list[tuple[str, list[tuple[str, str]]]]


def split_context(groups: Groups) -> tuple[list[tuple[str, str]], Groups]:
    """`display.flatten`'s groups split in two: the GeoIP and asset rows of the nouns (shown first,
    as the context card), and every other row, still by noun. Each row appears exactly once."""
    context: list[tuple[str, str]] = []
    rest: Groups = []
    for group, rows in groups:
        kept = []
        for path, value in rows:
            parts = path.split(".")
            if group in CONTEXT_NOUNS and len(parts) > 2 and parts[1] in CONTEXT_FIELDS:
                context.append((path, value))
            else:
                kept.append((path, value))
        if kept:
            rest.append((group, kept))
    return context, rest
