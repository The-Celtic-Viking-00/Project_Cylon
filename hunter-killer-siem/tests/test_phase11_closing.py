"""The Phase 11 closing check (Block 11.5): Route 53 Resolver query logs, through the real commands.

Rules: build-plan.md, Block 11.5, and docs/log-sources.md, "AWS_ROUTE_53".

The way Don will use it: a gzipped query log file goes into `inbox/AWS_ROUTE_53/`, the real
`hunter-killer ingest` runs once with the clock frozen, and the real `hunter-killer search` hunts
it.

- Every sample event is stored exactly as its hand-written `.udm.json` file says, field for field.
- Each hunt from the plan finds the right events. The answer is picked from the `.udm.json` file by
  plain Python, never by the parser or the search code, and each hunt must find something.
"""

import json
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from hunter_killer import cli, runner

SAMPLES = Path(__file__).parent / "samples"
T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)  # the T of the other closing checks
RANGE = ["--start", "2000-01-01T00:00:00Z", "--end", "2100-01-01T00:00:00Z"]

PHASE11 = ("AWS_ROUTE_53/queries.log.gz",)  # 11.3
INSTANCE = "i-REDACTED"


class _FrozenClock(datetime):
    """A datetime whose now() is always T. Only now() changes; everything else is the real one."""

    @classmethod
    def now(cls, tz: Any = None) -> "_FrozenClock":  # noqa: ANN401
        return cls.fromtimestamp(T.timestamp(), tz=tz)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A temporary home with the Phase 11 sample in its inbox (each test runs the real `ingest`)."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HK_DB_PATH", str(tmp_path / "hk.duckdb"))
    monkeypatch.setenv("HK_INBOX_DIR", str(tmp_path / "inbox"))
    monkeypatch.setenv("HK_ARCHIVE_DIR", str(tmp_path / "archive"))
    monkeypatch.setenv("HK_REJECTED_DIR", str(tmp_path / "rejected"))
    monkeypatch.setenv("HK_INBOX_SETTLE_SECONDS", "0")
    monkeypatch.setenv("HK_SYSLOG_TZ", "UTC")  # the timezone the expected files were written in
    monkeypatch.setattr(runner, "datetime", _FrozenClock)
    monkeypatch.setattr(cli, "datetime", _FrozenClock)
    for relative in PHASE11:
        target = tmp_path / "inbox" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((SAMPLES / relative).read_bytes())
        stamp = T.timestamp() - 60  # back-dated, so the settle check passes at T
        os.utime(target, (stamp, stamp))
    return tmp_path


def _expected() -> list[dict[str, Any]]:
    """Every event the Phase 11 sample should give, from its hand-written `.udm.json` file."""
    events: list[dict[str, Any]] = []
    for relative in PHASE11:
        raw = SAMPLES / relative
        expected = raw.with_name(raw.name.removesuffix(".gz").rsplit(".", 1)[0] + ".udm.json")
        events.extend(json.loads(expected.read_text(encoding="utf-8")))
    return events


def _search(capsys: pytest.CaptureFixture[str], query: str) -> list[dict[str, Any]]:
    """The real `search --json`, its events in the `.udm.json` form (no ID, no read time)."""
    assert cli.main(["search", query, *RANGE, "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["capped"] is False
    found = []
    for event in document["events"]:
        del event["metadata"]["id"]
        del event["metadata"]["ingested_timestamp"]
        found.append(_without_empty(event))
    return found


def _without_empty(value: Any) -> Any:  # noqa: ANN401
    """The event without empty lists and dicts, as the `.udm.json` files are written."""
    if isinstance(value, dict):
        kept = {key: _without_empty(item) for key, item in value.items()}
        return {key: item for key, item in kept.items() if item not in ({}, [], None)}
    if isinstance(value, list):
        return [_without_empty(item) for item in value]
    return value


def _key(event: dict[str, Any]) -> str:
    return json.dumps(event, sort_keys=True)


def _ingest(capsys: pytest.CaptureFixture[str]) -> None:
    # 0 although some sample lines are meant to be parse errors: they are stored as errors.
    assert cli.main(["ingest"]) == 0
    capsys.readouterr()


def _get(event: dict[str, Any], path: str) -> Any:  # noqa: ANN401
    """The value at a dotted path, or None."""
    value: Any = event
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _additional(event: dict[str, Any], key: str) -> str | None:
    value: str | None = event.get("additional", {}).get(key)
    return value


def _types(event: dict[str, Any], part: str) -> list[int]:
    """The record types of an event's questions or answers (`part`), blanks left out."""
    return [x["type"] for x in _get(event, f"network.dns.{part}") or [] if "type" in x]


def _actions(event: dict[str, Any]) -> list[str]:
    return [a for r in event.get("security_result", []) for a in r.get("action", [])]


# Each hunt from the plan, and the same question asked in plain Python over the expected file.
HUNTS: list[tuple[str, str, Callable[[dict[str, Any]], bool]]] = [
    (
        "txt lookups",
        'metadata.log_type = "AWS_ROUTE_53" AND network.dns.questions.type = 16',
        lambda e: 16 in _types(e, "questions"),  # noqa: PLR2004
    ),
    (
        "nxdomain from one host",
        'network.dns.response_code = 3 AND principal.ip = "10.0.2.30"',
        lambda e: (
            _get(e, "network.dns.response_code") == 3  # noqa: PLR2004
            and "10.0.2.30" in (_get(e, "principal.ip") or [])
        ),
    ),
    (
        "dns firewall blocks",
        'metadata.log_type = "AWS_ROUTE_53" AND security_result.action = "BLOCK"',
        lambda e: "BLOCK" in _actions(e),
    ),
    (
        "dns firewall alerts (allowed, flagged)",
        'additional.fields["firewall_rule_action"] = "ALERT"',
        lambda e: _additional(e, "firewall_rule_action") == "ALERT",
    ),
    (
        "one instance's lookups",
        f'principal.resource.name = "{INSTANCE}"',
        lambda e: _get(e, "principal.resource.name") == INSTANCE,
    ),
    (
        "a name with or without its final dot",
        r"network.dns.questions.name = /(^|\.)example\.com\.?$/ nocase",
        lambda e: any(
            q["name"].lower().rstrip(".").split(".")[-2:] == ["example", "com"]
            for q in _get(e, "network.dns.questions") or []
        ),
    ),
    (
        "answered through a cname",
        "network.dns.answers.type = 5",
        lambda e: 5 in _types(e, "answers"),  # noqa: PLR2004
    ),
]


def test_every_phase11_sample_is_stored_as_written(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _ingest(capsys)
    found = _search(capsys, 'metadata.log_type = "AWS_ROUTE_53"')
    assert sorted(map(_key, found)) == sorted(map(_key, _expected()))


def test_the_bad_lines_are_kept_as_parse_errors(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import duckdb

    _ingest(capsys)
    con = duckdb.connect(str(home / "hk.duckdb"), read_only=True)
    rows = con.execute("SELECT record_index FROM parse_errors ORDER BY record_index").fetchall()
    con.close()
    assert [r[0] for r in rows] == [8, 9, 10, 11, 12]  # queries.errors.json


def test_every_hunt_finds_something_and_misses_something() -> None:
    # A guard: a hunt that matched nothing (or everything) would prove little.
    events = _expected()
    for name, _, pick in HUNTS:
        count = sum(1 for e in events if pick(e))
        assert 0 < count < len(events), name


@pytest.mark.parametrize(("query", "pick"), [h[1:] for h in HUNTS], ids=[h[0] for h in HUNTS])
def test_hunt(
    home: Path,
    capsys: pytest.CaptureFixture[str],
    query: str,
    pick: Callable[[dict[str, Any]], bool],
) -> None:
    _ingest(capsys)
    expected = [e for e in _expected() if pick(e)]
    assert sorted(map(_key, _search(capsys, query))) == sorted(map(_key, expected))
