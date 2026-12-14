# HomeLab SIEM: Project Rules for Claude

This file is read automatically by Claude Code at the start of every session in this folder.
It is the "constitution" of the project: every agent and every session follows it.

## What we are building

A **lightweight, self-hosted SIEM for a home lab**, modeled on **Google SecOps (Chronicle)**:

- Every log that comes in is **normalized into UDM** (Unified Data Model), Google SecOps' common event schema
  (`metadata.*`, `principal.*`, `target.*`, `src.*`, `network.*`, `security_result.*`, and so on).
- Users search events with **UDM Search syntax**, for example:
  `metadata.event_type = "USER_LOGIN" AND security_result.action = "BLOCK" AND principal.ip = "10.0.0.5"`
- Later phases add **YARA-L 2.0-style detection rules** that run over the stored UDM events.
- Language: **Python 3.12+**. It must run on one modest home-lab box (for example 4 cores, 8 GB RAM) with no cloud dependency.

## The person you are working with

The owner is **learning to code from zero**. On every change:

1. Explain **what** the code does, **why** it is structured that way, and **how the syntax works**
   (indentation, imports, classes, type hints, decorators, etc.) in plain language.
2. When UDM fields appear, explain what each field means and why the event maps to it.
3. When UDM Search or YARA-L syntax appears, break it down section by section
   (`meta`, `events`, `match`, `outcome`, `condition`) and explain each operator.
4. Prefer small, readable code over clever code. Name things clearly.
5. End each module with a short "What you learned" recap and a "Try it yourself" exercise.

## PHASE GATE: planning comes first (mandatory)

**No production code is written until Phases 0 to 3 are complete and approved by the owner.**
The current phase is recorded in `docs/planning/PHASE_STATUS.md`. Read it at the start of every session.

| Phase | Output file | Lead agent | Supporting |
|---|---|---|---|
| 0. Requirements & scope | `docs/planning/00-requirements.md` | secops-engineer | python-architect |
| 1. UDM data model & log sources | `docs/planning/01-udm-model.md` | secops-engineer | python-expert |
| 2. System architecture | `docs/planning/02-architecture.md` | python-architect | secops-engineer |
| 3. Module build plan & test strategy | `docs/planning/03-module-plan.md` | python-architect | python-expert, code-reviewer |
| 4+. Build, module by module | `src/` and `tests/` | python-expert | code-reviewer after every module |

Rules for the gate:

- Finish one phase document, show it to the owner, and **wait for an explicit "approved"** before starting the next.
- When a phase is approved, update `PHASE_STATUS.md` (check the box, write the date).
- If an attempt to write code under `src/` is made while Phases 0 to 3 are not all approved, stop and say which phase is open.
- Architecture decisions are recorded as ADRs in `docs/adr/NNNN-title.md` (context, decision, consequences).

## Build loop for each module (Phase 4+)

1. **python-architect** confirms the module's interface (inputs, outputs, files) against `03-module-plan.md`.
2. **python-expert** writes the code **and** its pytest tests, with teaching explanations.
3. **code-reviewer** reviews the diff (read-only) and reports findings by severity.
4. python-expert fixes blocking findings; code-reviewer re-checks.
5. Owner runs the tests in VS Code (`pytest`) and approves. Mark the module done in `PHASE_STATUS.md`.
6. Commit: `git add . && git commit -m "module NN: <name>"`.

Only one module is in progress at a time.

## Engineering standards

- Layout: `src/homelab_siem/<package>/`, tests in `tests/` mirroring it.
- Tooling: `ruff` (lint and format), `mypy` (types), `pytest` (tests). All must pass before a module is done.
- Type hints on every function. Docstrings on every public function and class.
- No secrets in code. Config comes from `config/*.yaml` and environment variables.
- Treat every log line as untrusted input: never `eval`, never build SQL with string concatenation, cap field sizes.
- Dependencies: keep the list short. Any new dependency needs a one-line justification in the module's PR notes.
