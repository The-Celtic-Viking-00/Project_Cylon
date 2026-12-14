"""Rules, detections and alerts as lines of text, for the command line. Phase 5, Block 5.8.

Rules: docs/architecture.md, "The command line and the runner" and "Detection (Phase 5)".

Match values and outcomes come from stored log text, which is hostile: every text value is
written as JSON with `ensure_ascii=True` (`"don"`, `"\\u202e"`), so it is always quoted and no
unprintable character reaches the terminal. Rule names are safe already (the loader allows only
letters, digits and `_`); a load error's message can quote the file, so it goes through
`printable`.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from hunter_killer.detect.rules import LoadError, Rule
from hunter_killer.display import printable
from hunter_killer.storage.detections import Alert, Detection, MatchValue, RuleRun


def when(moment: datetime) -> str:
    """A time in UTC, as ISO 8601 with a Z: `2026-12-09T22:47:00Z`."""
    return moment.astimezone(UTC).isoformat().removesuffix("+00:00") + "Z"


def length(window: timedelta) -> str:
    """A match window as a rule writes it: `15m`, `2h`, `1d`."""
    minutes = int(window.total_seconds()) // 60
    if minutes % (24 * 60) == 0:
        return f"{minutes // (24 * 60)}d"
    if minutes % 60 == 0:
        return f"{minutes // 60}h"
    return f"{minutes}m"


def value(item: object) -> str:
    """One match value or outcome: JSON, every character past ASCII 126 and every control
    character escaped (`\\u202e`). `printable` after it is a second guard: it changes nothing
    today, and keeps the promise if the JSON settings ever change."""
    return printable(json.dumps(item, ensure_ascii=True, allow_nan=False, separators=(",", ":")))


def _matches(pairs: Sequence[Sequence[MatchValue]]) -> list[str]:
    return [f"{name}={value(found)}" for name, found in pairs]


def plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def detection_line(detection: Detection, alert_id: int) -> str:
    """`rule SEVERITY user="don" start..end 7 events alert 1 outcome=value ...`"""
    parts = [detection.rule_name, detection.severity]
    parts += _matches(detection.match_values)
    if detection.window_start == detection.window_end:  # a single-event rule: one time
        parts.append(when(detection.window_start))
    else:
        parts.append(f"{when(detection.window_start)}..{when(detection.window_end)}")
    parts += [plural(detection.event_count, "event"), f"alert {alert_id}"]
    parts += [f"{name}={value(found)}" for name, found in detection.outcomes.items()]
    return " ".join(parts)


def alert_line(alert: Alert) -> str:
    """`#1 open HIGH rule user="don" first..last 2 detections`"""
    parts = [f"#{alert.alert_id}", alert.status, alert.severity, alert.rule_name]
    parts += _matches(alert.match_values)
    parts.append(f"{when(alert.first_start)}..{when(alert.last_end)}")
    parts.append(plural(alert.detection_count, "detection"))
    return " ".join(parts)


def rule_line(rule: Rule, run: RuleRun | None) -> str:
    """`name SEVERITY match user, ip over 15m; last run 2026-...Z, ok`"""
    if rule.window is None:
        shape = "single event"
    else:
        shape = f"match {', '.join(rule.match)} over {length(rule.window)}"
    if run is None:
        last = "never run"
    elif run.last_error is None:
        last = f"last run {when(run.last_run_at)}, ok"
    elif run.last_error.startswith("partial: "):  # a limit cut it short; not a failure
        last = f"last run {when(run.last_run_at)}, {printable(run.last_error)}"
    else:
        last = f"last run {when(run.last_run_at)}, failed: {printable(run.last_error)}"
    return f"{rule.name} {rule.severity} {shape}; {last}"


def load_error_line(error: LoadError) -> str:
    return printable(f"{error.file}: {error.message}")
