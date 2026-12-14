"""detect: YARA-L 2.0 rules (a subset) over the stored events. Phase 5 (restored 2026-12-12).

Contract: `load_rules(folder) -> RuleSet(rules, errors)`; a broken file is skipped and reported,
the rest load (Block 5.1). The engine and the commands follow in Blocks 5.3 to 5.8.
The rule language is in docs/udm-subset.md, "YARA-L rules this SIEM runs"; the plan is in
docs/build-plan.md, Phase 5. This docstring is the module contract: change docs/architecture.md
first, then here.
"""

from hunter_killer.detect.rules import LoadError, Rule, RuleError, RuleSet, load_rule, load_rules

__all__ = ["LoadError", "Rule", "RuleError", "RuleSet", "load_rule", "load_rules"]
