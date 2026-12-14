# Detection rules

Each `.yaral` file holds one rule in the YARA-L 2.0 subset described in `docs/udm-subset.md`, "YARA-L rules this
SIEM runs". Rules are written exactly as they would be in Google SecOps wherever the subset allows, so they can be
moved to the real platform with little or no change. Phase 5 (removed 2026-12-11, restored by Don 2026-12-12).

## Every rule needs

- A `meta:` section with `author`, `description` and `severity` (`INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH` or
  `CRITICAL`).
- Test samples: events that **must fire** and events that **must not fire** (`tests/test_detect_rules_folder.py`).
- Fixed-list values exactly as in `docs/udm-subset.md` (`NIX_SYSTEM`, `HIGH`, `BLOCK`).

## Running them

- `hunter-killer rules`: load every rule and list it, or show its error with line and column.
- `hunter-killer detect`: run every rule once over the events that arrived since its last run.
- `hunter-killer detect --rule NAME --start ... --end ...`: a retrohunt over a past time range.
- `hunter-killer serve` runs every rule each `HK_RULE_INTERVAL_SECONDS`; alerts show on the `/alerts` page.

## Rule anatomy (quick reference)

```
rule name_in_snake_case {
  meta:        // documentation, plus the severity the alert gets
  events:      // filters on event variables ($e) and joins via placeholders ($user)
  match:       // group by placeholders over a time window (multi-event rules)
  outcome:     // computed values such as $risk_score
  condition:   // which event variables must be present, and how many
}
```

Ask `udm-yaral-expert` to explain or review any rule.
