# HomeLab SIEM: Setup & Build Instructions

A step-by-step guide to setting up the project in VS Code with Claude Code. You'll finish all planning phases first, then build the SIEM module by module.

---

## Part 1: One-time setup

### Step 1. Install the tools
1. **Python 3.12+**: from python.org. On Windows, tick "Add Python to PATH". Check it: `python --version`
2. **Git**: from git-scm.com. Check it: `git --version`
3. **VS Code**: from code.visualstudio.com
4. VS Code extensions (Extensions panel, Ctrl+Shift+X):
   - **Claude Code** (by Anthropic)
   - **Python** and **Pylance** (by Microsoft)
   - **Ruff** (by Astral)
   - **Markdown Preview Mermaid Support** (so you can see architecture diagrams)

### Step 2. Put the project folder in place
1. Unzip `homelab-siem.zip` somewhere you keep code, e.g. `Documents/code/homelab-siem`.
2. In VS Code: **File > Open Folder…** and pick `homelab-siem`.
3. Open the terminal in VS Code (Ctrl+`) and run:
   ```bash
   git init
   python -m venv .venv
   ```
   Then activate the virtual environment:
   - Windows: `.venv\Scripts\activate`
   - macOS/Linux: `source .venv/bin/activate`

   Then install the developer tools:
   ```bash
   pip install pytest ruff mypy
   git add . && git commit -m "project scaffold"
   ```
   > **Why a virtual environment?** A `.venv` is a private box of Python packages just for this project, so installing things here never breaks other projects. Your prompt shows `(.venv)` when it's active.

4. In VS Code, press Ctrl+Shift+P, choose **Python: Select Interpreter**, and pick the one inside `.venv`.

### Step 3. Understand the files Claude uses
| File | What it does |
|---|---|
| `CLAUDE.md` | Project rules Claude reads automatically every session: the goal, the phase gate, and the teaching style. |
| `.claude/settings.json` | Sets the main model to **Opus 5.5** (`"model": "claude-opus-5-5"`) at **medium** effort (`"effortLevel": "medium"`). |
| `.claude/agents/*.md` | Your four specialist agents (see below). |
| `docs/planning/*.md` | The planning documents for Phases 0 to 3, plus `PHASE_STATUS.md` which tracks approvals. |
| `docs/adr/` | Architecture Decision Records: one short file per big decision. |

**The agents**

| Agent | Model | Effort | Job |
|---|---|---|---|
| `python-architect` | Opus 5.5 | medium | Structure, interfaces, module plan, ADRs |
| `secops-engineer` | Opus 5.5 | medium | UDM mappings, UDM Search and YARA-L behavior, detections |
| `python-expert` | Opus 5.5 | medium | Writes code and tests, and teaches you |
| `code-reviewer` | Haiku | high | Read-only review after every module |

> **How an agent file is formatted.** Each file starts with a **YAML frontmatter** block between two `---` lines. YAML is a simple `key: value` format:
> ```yaml
> ---
> name: code-reviewer          # the agent's ID; you call it by this name
> description: Reviews ...     # tells Claude WHEN to use this agent
> tools: Read, Grep, Glob, Bash  # what it is allowed to do
> disallowedTools: Write, Edit   # extra safety: the reviewer can't change files
> model: haiku                 # which Claude model runs this agent
> effort: high                 # how hard it thinks (low / medium / high / xhigh / max)
> ---
> ```
> Everything below the second `---` is plain-English instructions (the agent's "system prompt").
> `settings.json` is **JSON**, which is stricter than YAML: keys need double quotes, items are separated by commas, there are no comments, and there's no comma after the last item.

### Step 4. Start Claude Code and verify
1. Click the Claude icon in the VS Code sidebar (or run `claude` in the terminal) and sign in.
2. Check the setup:
   - Type `/status` and confirm **Project settings** is listed as a setting source and the model is Opus 5.5.
   - Type `/agents` and confirm all four agents appear.
   - If the effort isn't medium, type `/effort medium`.
3. **Don't** set the environment variable `CLAUDE_CODE_EFFORT_LEVEL`. It would override every agent's own effort, so the reviewer would lose its "high" setting.

> Note: the levels an agent can use depend on its model. If Claude Code warns that Haiku doesn't support a level, keep `effort: high`, or remove the line to use the default.

---

## Part 2: Planning phases (complete ALL before any code)

Paste each prompt into Claude Code. After each phase, **read the document**, ask questions, request changes, and only then say "approved".

### Phase 0: Requirements
```
Read CLAUDE.md and docs/planning/PHASE_STATUS.md. Start Phase 0.
Use the secops-engineer agent as lead and python-architect for support.
Interview me with questions about my home lab, devices, and goals (a few at a time),
then fill in docs/planning/00-requirements.md. Do not start Phase 1.
```
When you're happy, say: `Phase 0 approved. Update PHASE_STATUS.md.`

### Phase 1: UDM data model
```
Start Phase 1. Use secops-engineer as lead and python-expert for support.
For each log source in 00-requirements.md, write the UDM mapping, sample raw logs,
and expected UDM JSON in docs/planning/01-udm-model.md. Define the UDM Search syntax
subset for v1 with examples. Explain every UDM field for a beginner.
```
Then say: `Phase 1 approved. Update PHASE_STATUS.md.`

### Phase 2: Architecture
```
Start Phase 2. Use python-architect as lead and secops-engineer for support.
Write docs/planning/02-architecture.md with a Mermaid data-flow diagram, and one ADR
in docs/adr/ for each major technology choice (compare at least two options each).
Keep it lightweight enough for a single home-lab machine.
```
Then say: `Phase 2 approved. Update PHASE_STATUS.md.`

### Phase 3: Module plan
```
Start Phase 3. Use python-architect as lead, python-expert for feasibility,
and code-reviewer to check that the test strategy is complete.
Fill in docs/planning/03-module-plan.md: ordered modules, interfaces, acceptance tests,
and the concepts I will learn in each. Fill in the module table in PHASE_STATUS.md.
```
Then say: `Phase 3 approved. Update PHASE_STATUS.md. Planning is complete.`

Commit the plan: `git add . && git commit -m "planning complete"`

---

## Part 3: Build module by module

Use this prompt for each module (change the number):
```
Build module 01 from docs/planning/03-module-plan.md.
1. python-architect: confirm the interface.
2. python-expert: write the code and pytest tests, run ruff, mypy, and pytest, and explain every file for a beginner.
3. code-reviewer: review the changes and give a verdict.
4. python-expert: fix any blocking findings, then code-reviewer re-checks.
Stop when the reviewer says APPROVE, and tell me how to run the tests myself.
```
Then:
1. Run `pytest` yourself in the terminal, or use the Testing panel (flask icon) in VS Code.
2. Read the "What you learned" section and do the "Try it yourself" exercise.
3. Say: `Module 01 approved. Mark it done in PHASE_STATUS.md.`
4. Commit: `git add . && git commit -m "module 01: <name>"`

Repeat for each module, one at a time.

---

## Handy commands
| Command | What it does |
|---|---|
| `/status` | Show the model, effort, and which settings files loaded |
| `/agents` | List and edit agents |
| `/effort medium` | Change thinking effort for the session |
| `/model` | Switch model |
| `/clear` | Start fresh (CLAUDE.md and PHASE_STATUS.md keep your place) |
| `@python-expert ...` | Ask a specific agent directly |

**Tip:** Start a fresh session (`/clear`) at the start of each phase or module. The project's state lives in the files, not in the chat, so nothing is lost.
