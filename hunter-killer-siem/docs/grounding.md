# Grounding: re-read this before every block of code

Owner: all. Status: **agreed 2026-12-05** (Don's rule).

> This build is slow on purpose. It is not a race.
> Before any code is written, stop and think about what it must do and how it fits the whole.

## When to re-read this file

At **every code junction**:

1. Before starting a new phase or module.
2. Before writing **each block** of code (one function or class, and its tests).
3. After a block is written, before calling it done.
4. Before moving on to the next block.
5. Whenever something surprising happens: a test fails in an unexpected way, a doc seems wrong, or the plan changes.

## The overall intention (the thing every block must serve)

- **What we are building:** a lightweight, fully working SIEM modeled on Google SecOps. Logs come in, are parsed into
  **UDM**, are stored, are hunted with **UDM Search**, and are watched by **YARA-L rules** (a subset) that raise alerts
  (Phase 5, restored by Don 2026-12-12). **No SOAR.**
- **Scope:** we only write the SIEM software. No AWS infrastructure work. Everything is tested with sample log files.
- **Pipeline:** collect (`ingest`) → parse (`parsers`) → normalize (`udm`) → enrich → store (`storage`)
  → search → API (search page and ingestion health).
- **Principles:**
  - Stay faithful to real UDM and UDM Search names, so what Don learns here works in SecOps.
  - Logs are hostile input: no `eval`, parameterized SQL only, safe regexes, size limits.
  - Keep it small and simple: one process, one DuckDB file.
  - **Don is learning to code.** Every block is explained: the why, the syntax, and the UDM fields used.
- **The plan lives in the docs:** `architecture.md`, `udm-subset.md`, `log-sources.md` and `roadmap.md`.
  Code follows the docs. If code and docs disagree, **stop**: fix the docs first, with Don's agreement.

## The block loop (follow every step, every time)

1. **Re-read this file.**
2. **Locate the block.** Name the phase, the module, and the exact "done when" line in `roadmap.md` this block serves.
   Re-read the module's contract (its `__init__.py` docstring and its section of `architecture.md`) and any doc
   section the block depends on.
3. **State the expected output.** In plain words: what goes in, what comes out, and one concrete example of
   input → output. Name the inputs that must be **rejected**.
4. **Ask the two fit questions, and answer them in writing:**
   - *How does this code section fit into the overall build?* What comes before it, what uses it next, and which
     contract it must keep.
   - *How do I ensure it fits within the expectations of the overall intentions?* Check it against the principles
     above, the UDM names, the scope, and the module's contract. Also name what this block must **not** do.
5. **Plan the steps, with reasoning.** List the steps in order and why that order. Build the simplest working version
   first, then the hardening. Say what each hardening step protects against.
6. **Choose the proof.** Name the test that shows the block works, *and* a test that must fail if the block is wrong.
   Run the failing case and see it fail before trusting it.
7. **Write the block.** One function or class and its tests, no more.
8. **Check it.** Run `pytest`, `ruff` and `mypy`. Compare the real output with the expected output from step 3.
   Confirm it still matches the contract and the docs.
9. **Explain it to Don and pause.** Show what was written, explain the why and any new syntax, and say what the next
   block would be. **Wait for Don's go-ahead before starting the next block.**
10. **Record it.** Update `docs/current-focus.md`: which block is done and which comes next.

## Block plan (write this in the chat before any code)

```
Block:            <name, e.g. "make_event_id()">
Phase / module:   <phase number> / <module>
Serves:           <the roadmap "done when" line>
Expected output:  <what goes in, what comes out, one example; what must be rejected>
Fits the build:   <what comes before, what uses it next, which contract it keeps>
Stays on intent:  <principles and docs it follows; what it must not do>
Steps:            <ordered steps, with the reason for the order>
Proof:            <test that shows it works / test that must fail>
```

## Stop signs: stop and ask Don

- Any answer in the block plan is unclear or is a guess.
- The block needs a field, value, setting or library that the docs do not list for this phase.
- The block would change another module's contract.
- A doc contradicts another doc, or the code.
- A "(verify)" value or a "Settle before building" item is still open for this phase.
- More than one block would be written at once.

## Pace rules

- One block at a time. Never several modules in one go.
- No step is skipped because a block looks easy.
- A finished block is one that is tested, explained, and agreed by Don.
