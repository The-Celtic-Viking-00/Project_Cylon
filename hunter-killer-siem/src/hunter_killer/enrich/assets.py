"""The asset list and asset enrichment: Phase 8, Blocks 8.2a (the file) and 8.2b (the events).

Rules: docs/architecture.md, "Enrichment (Phase 8)", "Assets".

The asset list
--------------
`HK_ASSETS_CSV` names a CSV file that Don keeps by hand (in a text editor or a spreadsheet):

    ip,hostname,owner,role,criticality
    10.0.0.5,web01,Don,web server,high
    ,dc01.lab.example,Don,domain controller,critical

The header names the five columns, in any order and any letter case. Each row describes one
machine and needs its `ip` or its `hostname` (or both); the other cells may be empty. A line that
is blank, or whose first cell starts with `#`, is skipped, so notes can sit in the file.

Two kinds of problem, two answers:

- **A bad row** (wrong number of cells, an IP that is not one, a value over 256 characters, an
  address or name already used) is skipped, and `problems` says which line and why. One typo
  must not throw away the other rows.
- **A bad file** (not UTF-8, a NUL character, a broken quote, a wrong header, more than 10,000
  rows, more than 1 MB) is an `AssetsError`, and nothing from it is used: a file that can't be
  read as a whole can't be trusted row by row either.

Asset enrichment
----------------
A noun whose hostname (any letter case, a final dot ignored) or one of whose IP addresses is in the
list gets an `asset` group: `hostname` (the CSV's spelling), `category` (the role) and the labels
`owner` and `criticality`. The hostname is tried first, then the addresses in order. Empty cells
add nothing. All four nouns are matched: unlike GeoIP, the list describes our own machines, and
the observer (the sensor that saw the event) is one of them. Nothing the parser wrote changes:
not `hostname`, not `ip`, not `user` (the owner of a machine is not the user who acted), and a
noun that already has an `asset` keeps it.
"""

from __future__ import annotations

import csv
import io
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path

from hunter_killer.enrich.files import ContextFileError, read_capped
from hunter_killer.udm import UdmEvent
from hunter_killer.udm.models import Asset, Attribute, Label, Noun

MAX_BYTES = 1024 * 1024  # the largest asset file read
MAX_ROWS = 10_000  # the most rows (machines) in it
MAX_VALUE = 256  # the longest owner, role or criticality
COLUMNS = ("ip", "hostname", "owner", "role", "criticality")
NOUNS = ("principal", "src", "target", "observer")

# A DNS name or a Windows computer name: letters, digits, "-", "_" and dots, at most 253 long.
_HOSTNAME = re.compile(r"[A-Za-z0-9_.-]{1,253}")

Address = IPv4Address | IPv6Address


class AssetsError(ContextFileError):
    """The asset file can't be used as a whole. The message names the file and the reason."""


@dataclass(frozen=True, slots=True)
class AssetRow:
    """One machine from the asset list. Empty cells are empty text."""

    line: int
    ip: Address | None
    hostname: str
    owner: str
    role: str
    criticality: str

    def asset(self) -> Asset | None:
        """The `asset` group this row adds to a noun, or None when it has nothing to add."""
        labels = [
            Label(key=key, value=value)
            for key, value in (("owner", self.owner), ("criticality", self.criticality))
            if value
        ]
        if not (self.hostname or self.role or labels):
            return None
        return Asset(
            hostname=self.hostname or None,
            category=self.role or None,
            attribute=Attribute(labels=labels) if labels else None,
        )


@dataclass(frozen=True, slots=True)
class Assets:
    """The loaded asset list: rows by address and by hostname, and the rows that were skipped."""

    by_ip: dict[Address, AssetRow]
    by_hostname: dict[str, AssetRow]  # keyed by `_host_key`
    rows: int
    problems: tuple[str, ...]  # one "line N: why" per skipped row

    def __len__(self) -> int:
        return self.rows

    def find(self, noun: Noun) -> AssetRow | None:
        """The row for this noun: by hostname first, then by each address in order."""
        if noun.hostname:
            row = self.by_hostname.get(_host_key(noun.hostname))
            if row is not None:
                return row
        for address in noun.ip:
            row = self.by_ip.get(_ip_key(address))
            if row is not None:
                return row
        return None


def load_assets(path: Path, max_bytes: int = MAX_BYTES, max_rows: int = MAX_ROWS) -> Assets:
    """Read the asset list at `path`. Raises `AssetsError` for a file that can't be used."""
    data = read_capped(path, max_bytes, AssetsError)
    try:
        # utf-8-sig: like utf-8, but a byte-order mark at the start (Excel writes one) is dropped.
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AssetsError(f"{path} is not UTF-8 text (byte {exc.start:,})") from None
    if "\x00" in text:
        raise AssetsError(f"{path} holds a NUL character; it is not a CSV text file")
    # strict=True: a broken quote is an error, not a guess about where the value ends.
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    try:
        return _read_rows(path, reader, max_rows)
    except csv.Error as exc:
        raise AssetsError(f"{path}, line {reader.line_num}: {exc}") from None


def _read_rows(path: Path, reader: Iterator[list[str]], max_rows: int) -> Assets:
    header = next(reader, None)
    if not header or header == [""]:
        raise AssetsError(
            f"{path} has no header; the first line names the columns: ip,hostname,..."
        )
    order = _columns(path, header)
    by_ip: dict[Address, AssetRow] = {}
    by_hostname: dict[str, AssetRow] = {}
    problems: list[str] = []
    rows = 0
    line = 1
    for cells in reader:
        line += 1
        if not cells or (len(cells) == 1 and not cells[0].strip()):
            continue  # a blank line
        if cells[0].lstrip().startswith("#"):
            continue  # a note
        rows += 1
        if rows > max_rows:
            raise AssetsError(f"{path} has more than {max_rows:,} rows")
        try:
            row = _row(line, cells, order)
            _add(row, by_ip, by_hostname)
        except _RowProblem as problem:
            problems.append(f"line {line}: {problem}")
    loaded = len({id(row) for row in (*by_ip.values(), *by_hostname.values())})
    return Assets(by_ip, by_hostname, loaded, tuple(problems))


def _columns(path: Path, header: Sequence[str]) -> list[str]:
    names = [name.strip().lower() for name in header]
    unknown = [name for name in names if name not in COLUMNS]
    if unknown:
        raise AssetsError(
            f"{path}: unknown column {unknown[0]!r}; the columns are {','.join(COLUMNS)}"
        )
    twice = [name for name in COLUMNS if names.count(name) > 1]
    if twice:
        raise AssetsError(f"{path}: column {twice[0]!r} is named twice")
    missing = [name for name in COLUMNS if name not in names]
    if missing:
        raise AssetsError(f"{path}: column {missing[0]!r} is missing")
    return names


class _RowProblem(Exception):
    """One row can't be used; the message says why. Caught in `_read_rows`."""


def _row(line: int, cells: list[str], order: list[str]) -> AssetRow:
    if len(cells) != len(order):
        raise _RowProblem(f"{len(cells)} values, not {len(order)}; this row is skipped")
    value = {name: cell.strip() for name, cell in zip(order, cells, strict=True)}
    if not value["ip"] and not value["hostname"]:
        raise _RowProblem("needs an ip or a hostname; this row is skipped")
    address: Address | None = None
    if value["ip"]:
        address = _parse_ip(value["ip"])
    hostname = value["hostname"]
    if hostname and not _HOSTNAME.fullmatch(hostname.removesuffix(".")):
        raise _RowProblem(f"{hostname[:80]!r} is not a hostname; this row is skipped")
    for name in ("owner", "role", "criticality"):
        if len(value[name]) > MAX_VALUE:
            raise _RowProblem(f"{name} is longer than {MAX_VALUE} characters; this row is skipped")
    return AssetRow(
        line=line,
        ip=address,
        hostname=hostname.removesuffix("."),
        owner=value["owner"],
        role=value["role"],
        criticality=value["criticality"],
    )


def _parse_ip(text: str) -> Address:
    try:
        address = ip_address(text)
    except ValueError:
        raise _RowProblem(f"{text[:80]!r} is not an IP address; this row is skipped") from None
    if isinstance(address, IPv6Address) and address.scope_id is not None:
        # Refused everywhere in the SIEM (P1-fix): the part after "%" can hold any text.
        raise _RowProblem(f"{text[:80]!r} is not an IP address; this row is skipped")
    return address


def _add(row: AssetRow, by_ip: dict[Address, AssetRow], by_host: dict[str, AssetRow]) -> None:
    """File the row under its address and hostname; refuse it if either is taken already."""
    ip_key = _ip_key(row.ip) if row.ip is not None else None
    host_key = _host_key(row.hostname) if row.hostname else None
    if ip_key is not None and ip_key in by_ip:
        first = by_ip[ip_key].line
        raise _RowProblem(f"ip {row.ip} is already on line {first}; this row is skipped")
    if host_key is not None and host_key in by_host:
        first = by_host[host_key].line
        raise _RowProblem(
            f"hostname {row.hostname!r} is already on line {first}; this row is skipped"
        )
    if ip_key is not None:
        by_ip[ip_key] = row
    if host_key is not None:
        by_host[host_key] = row


def _ip_key(address: Address) -> Address:
    """The form used to match: the IPv4 address inside an IPv4-mapped one, else itself."""
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _host_key(hostname: str) -> str:
    """The form used to match: no final dot, and casefold() so "WEB01" and "web01" are one name."""
    return hostname.removesuffix(".").casefold()


def add_assets(event: UdmEvent, assets: Assets) -> UdmEvent:
    """A copy of `event` with an `asset` group on each noun the list knows; see the docstring."""
    changes: dict[str, Noun] = {}
    for name in NOUNS:
        noun = getattr(event, name)
        if noun is None or noun.asset is not None:
            continue
        row = assets.find(noun)
        asset = row.asset() if row is not None else None
        if asset is not None:
            changes[name] = noun.model_copy(update={"asset": asset})
    if not changes:
        return event
    return event.model_copy(update=changes)
