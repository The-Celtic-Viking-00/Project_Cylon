"""The Phase 10 closing check (Block 10.12): every lab source, through the real commands.

Rules: build-plan.md, Block 10.12, and docs/log-sources.md (the Phase 10 sections).

The way Don will use it: the Phase 10 samples (real lab lines, plus a few hand-written rows the lab
had none of) go into an inbox, the real `hunter-killer ingest` runs once with the clock frozen, and
the real `hunter-killer search` hunts them.

- Every sample event is stored exactly as its hand-written `.udm.json` file says, field for field.
- Each hunt from the plan finds the right events. The answer is picked from the `.udm.json` files
  by plain Python, never by the parser or the search code, and each hunt must find something.
- The forwarder's own PowerShell events are found by their label, and a hunt can leave them out.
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

# The samples Phase 10 added, by block.
PHASE10 = (
    "WINEVTLOG/sysmon.xml",  # 10.2 (and the Run key row added in 10.12)
    "NIX_SYSTEM/sysmon_linux.log",  # 10.3
    "WINEVTLOG/powershell.xml",  # 10.4
    "WINEVTLOG/security_more.xml",  # 10.5
    "WINEVTLOG/tasks_services.xml",  # 10.6
    "WINEVTLOG/defender.xml",  # 10.7
    "WINEVTLOG/rdp_dns.xml",  # 10.8
    "NIX_SYSTEM/programs.log",  # 10.9
    "AUDITD/audit.log",  # 10.10
    "NIX_SYSTEM/audit.log",  # 10.10
    "WAZUH/alerts.json",  # 10.11
    "NIX_SYSTEM/wazuh.log",  # 10.11
)
SHA256 = "38f4384643b3fa0de714d2367b712c2e0fa1c89e2cfd131ae6b831ad962b1033"


class _FrozenClock(datetime):
    """A datetime whose now() is always T. Only now() changes; everything else is the real one."""

    @classmethod
    def now(cls, tz: Any = None) -> "_FrozenClock":  # noqa: ANN401
        return cls.fromtimestamp(T.timestamp(), tz=tz)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A temporary home with the Phase 10 samples ingested once by the real command."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HK_DB_PATH", str(tmp_path / "hk.duckdb"))
    monkeypatch.setenv("HK_INBOX_DIR", str(tmp_path / "inbox"))
    monkeypatch.setenv("HK_ARCHIVE_DIR", str(tmp_path / "archive"))
    monkeypatch.setenv("HK_REJECTED_DIR", str(tmp_path / "rejected"))
    monkeypatch.setenv("HK_INBOX_SETTLE_SECONDS", "0")
    monkeypatch.setenv("HK_SYSLOG_TZ", "UTC")  # the timezone the expected files were written in
    monkeypatch.setattr(runner, "datetime", _FrozenClock)
    monkeypatch.setattr(cli, "datetime", _FrozenClock)
    for relative in PHASE10:
        target = tmp_path / "inbox" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((SAMPLES / relative).read_bytes())
        stamp = T.timestamp() - 60  # back-dated, so the settle check passes at T
        os.utime(target, (stamp, stamp))
    return tmp_path


def _expected() -> list[dict[str, Any]]:
    """Every event the Phase 10 samples should give, from their hand-written `.udm.json` files."""
    events: list[dict[str, Any]] = []
    for relative in PHASE10:
        raw = SAMPLES / relative
        expected = raw.with_name(raw.name.rsplit(".", 1)[0] + ".udm.json")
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


# Each hunt from the plan, and the same question asked in plain Python over the expected files.
HUNTS: list[tuple[str, str, Callable[[dict[str, Any]], bool]]] = [
    (
        "sysmon launch by hash",
        f'metadata.event_type = "PROCESS_LAUNCH" AND target.process.file.sha256 = "{SHA256}"',
        lambda e: (
            e["metadata"]["event_type"] == "PROCESS_LAUNCH"
            and _get(e, "target.process.file.sha256") == SHA256
        ),
    ),
    (
        "registry run key",
        "target.registry.registry_key = /CurrentVersion.Run$/ nocase",
        lambda e: (
            str(_get(e, "target.registry.registry_key") or "")
            .lower()
            .endswith("currentversion\\run")
        ),
    ),
    (
        "dns answer",
        'network.dns.answers.data = "3.146.9.169"',
        lambda e: any(a.get("data") == "3.146.9.169" for a in _get(e, "network.dns.answers") or []),
    ),
    (
        "kerberos rc4 ticket",
        'metadata.product_event_type = "4769" AND '
        'additional.fields["TicketEncryptionType"] = "0x17"',
        lambda e: (
            e["metadata"].get("product_event_type") == "4769"
            and _additional(e, "TicketEncryptionType") == "0x17"
        ),
    ),
    (
        "scheduled task created",
        'metadata.event_type = "SCHEDULED_TASK_CREATION"',
        lambda e: e["metadata"]["event_type"] == "SCHEDULED_TASK_CREATION",
    ),
    (
        "defender detection",
        'metadata.event_type = "SCAN_FILE"',
        lambda e: e["metadata"]["event_type"] == "SCAN_FILE",
    ),
    (
        "auditd execve by command line",
        'metadata.product_event_type = "EXECVE" AND target.process.command_line = /shadow/',
        lambda e: (
            e["metadata"].get("product_event_type") == "EXECVE"
            and "shadow" in (_get(e, "target.process.command_line") or "")
        ),
    ),
    (
        "wazuh ssh failure by source",
        'metadata.product_name = "Wazuh" AND principal.ip = "10.0.1.10" AND '
        'security_result.action = "BLOCK"',
        lambda e: (
            e["metadata"].get("product_name") == "Wazuh"
            and "10.0.1.10" in (_get(e, "principal.ip") or [])
            and any("BLOCK" in r.get("action", []) for r in e.get("security_result", []))
        ),
    ),
    (
        # P10-fix (F1): an alert the Wazuh manager did not send (the sample's last line is one a
        # user on LNX01 forged with `logger -t wazuh-alerts`).
        "wazuh alert not sent by the manager",
        'metadata.product_name = "Wazuh" AND metadata.log_type = "NIX_SYSTEM" AND '
        'NOT additional.fields["syslog_host"] = "ip-10-0-2-50"',
        lambda e: (
            e["metadata"].get("product_name") == "Wazuh"
            and e["metadata"]["log_type"] == "NIX_SYSTEM"
            and _additional(e, "syslog_host") != "ip-10-0-2-50"
        ),
    ),
    (
        # P11-fix (Phase 11 review, F1): Defender's names hold spaces; search takes them now.
        "defender finding by its threat name",
        'additional.fields["Threat Name"] = /mimikatz/ nocase',
        lambda e: "mimikatz" in (_additional(e, "Threat Name") or "").lower(),
    ),
    (
        # P11-fix (F1): a clashing Wazuh value kept as NAME#2 can be hunted.
        "wazuh value kept under a clash name",
        'additional.fields["data.a.b#2"] = "first"',
        lambda e: _additional(e, "data.a.b#2") == "first",
    ),
    (
        "forwarder events, found by their label",
        'additional.fields["cylon_forwarder"] = "true"',
        lambda e: _additional(e, "cylon_forwarder") == "true",
    ),
    (
        "powershell without the forwarder",
        'metadata.product_name = "Microsoft-Windows-PowerShell" AND '
        'NOT additional.fields["cylon_forwarder"] = "true"',
        lambda e: (
            e["metadata"].get("product_name") == "Microsoft-Windows-PowerShell"
            and _additional(e, "cylon_forwarder") != "true"
        ),
    ),
]


def test_every_phase10_sample_is_stored_as_written(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _ingest(capsys)
    every = " OR ".join(
        f'metadata.log_type = "{name}"' for name in ("WINEVTLOG", "NIX_SYSTEM", "AUDITD", "WAZUH")
    )
    found = _search(capsys, every)
    assert sorted(map(_key, found)) == sorted(map(_key, _expected()))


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
