# Hunter-Killer SIEM: project rules for Claude Code

A lightweight, fully working SIEM for Don's AWS home lab, modeled on **Google Security Operations (SecOps)**:
logs come in, get normalized into **UDM** (Unified Data Model), and are hunted with **UDM Search** syntax. **Detection rules in a YARA-L 2.0 subset raise alerts** (Phase 5, removed 2026-12-11 and restored by Don,
2026-12-12). There is **no SOAR**: the SIEM is for learning pentesting, blue team work, detection writing and threat
hunting.

**Start every session with `/cylon-start`.** It loads `memory.md` and the files it points to.
Run **`/security-review [phase N | block X]`** for a security review of finished code (static and dynamic
analysis plus fuzzing, mapped to the OWASP Top 10). It changes no code; it ends with a fix block plan for Don.

## The team (subagents in `.claude/agents/`)

| Agent | Use it for |
|-------|-----------|
| `python-architect` | Design, Python code, module boundaries, tests, performance, code review |
| `secops-engineer` | How Google SecOps does it, ingestion, parsers, log formats, troubleshooting |
| `udm-yaral-expert` | UDM fields and event types, UDM Search grammar and hunting queries |

When a question crosses areas, ask more than one agent and combine the answers.

## How we work

- **Scope: we only write the SIEM.** No building, configuring or deploying AWS infrastructure. Test with sample log files.
  **Exception (Don, 2026-12-13):** Cylon's own VM in Don's AWS lab (CYLON01-SIEM, us-east-2) and the log shipping
  from his lab machines, kit in `deploy/aws/`. Anything else in AWS still needs Don's go first.
- **Read `docs/build-plan.md` before every turn and before any coding decision.** It maps every remaining block
  (decision, alternatives, why). If code would differ from it, stop and ask Don, then fix the plan first.
- **Invoke all three persona skills at the start of every round** (Don, 2026-12-10): `/anthropic-skills:python-security-platform-architect`, `/anthropic-skills:google-secops-engineer` and
  `/anthropic-skills:udm-yaral-language-expert`.
  Use the Skill tool for each, before any other work in that round.
- **Slow, block-by-block build.** At every code junction, re-read `docs/grounding.md` and follow its block loop:
  write a block plan first (expected output, how it fits the build, how it stays on intent), write one block,
  check it, explain it, and wait for Don's go-ahead before the next block. Not a race.
- **Planning comes before code.** A module is coded only after its section in `docs/architecture.md` is agreed.
- **One module at a time**, in the order in `docs/roadmap.md`. Each module gets tests before it is called done.
- **Python 3.11+**, built in **VS Code**, packaged from `src/hunter_killer/`. Run `pytest` before saying anything works.
- **Home project: keep it informal.** No ADRs, no formal design reviews. A short note in the right doc is enough.
- **Don is learning to code.** Explain the *why*: syntax, structure, UDM fields and how they are used. Follow `docs/conventions.md`.

## Keeping memory clean

- At the end of every work session, update `docs/current-focus.md` (rewrite it) and add one entry to `docs/session-log.md` (keep only 5).
- When a doc is replaced, **delete the old one** and fix its pointer in `memory.md`. Never keep stale copies.
- Never put secrets (AWS keys, passwords) in any file. Use environment variables or AWS IAM roles.

## Git

- Commits and pushes go **only** to private repos under `https://github.com/REDACTED-OWNER`. **Never create a public repo.**
- **Push at the end of a phase only** (Don, 2026-12-11): commit each block locally; once the phase is complete and
  `/security-review phase N` is done (and its fixes built), ask Don, then push everything.
