---
description: Start a Hunter-Killer SIEM session. Loads project memory into all three expert agents and reports where the project stands.
argument-hint: "[optional: what you want to work on today]"
---

# /cylon-start

You are starting a work session on the Hunter-Killer SIEM project.

## Step 1: Load memory yourself

0. Invoke all three persona skills with the Skill tool (Don, 2026-12-10; do this at the start of every round):
   `anthropic-skills:python-security-platform-architect`, `anthropic-skills:google-secops-engineer`,
   `anthropic-skills:udm-yaral-language-expert`.
1. Read `memory.md` in the project root.
2. Read **every file listed under "Read in full"**, completely (not just the first lines). This includes
   `docs/build-plan.md`, which every agent must also read before every turn and before any coding decision.
3. Check the hygiene rules in `memory.md`: if any listed file is missing, or a file in `docs/` is not listed, note it for Step 4.

## Step 2: Brief the three experts (in parallel)

Launch all three subagents **in the same turn**: `python-architect`, `secops-engineer` and `udm-yaral-expert`.
Give each one this task:

> Read `memory.md`, then read in full every file it lists under "Read in full".
> Then return a short readiness brief (under 150 words) from your area of expertise:
> 1. Where the project stands, in one or two sentences.
> 2. The next step you would recommend in your area.
> 3. Any risk, gap or mistake you spotted in the docs or code.
> Do not change any files.

## Step 3: Report to Don

Give Don one short summary:

- **Current phase and task** (from `docs/current-focus.md`)
- **Each expert's recommendation**, one line each, labelled with the agent name
- **Memory health**: missing or stale files, or "clean"
- **Suggested next step**, then ask what he wants to work on. If the next step is code, give the block plan from
  `docs/grounding.md` for the first block instead of code, and wait for his go-ahead

If Don gave a topic with the command (`$ARGUMENTS`), focus the summary and the suggested next step on it.

## Step 4: Fix memory drift

If Step 1 found dead pointers or unlisted docs, propose the fix (update the pointer, or delete the stale file) and apply it once Don agrees.
