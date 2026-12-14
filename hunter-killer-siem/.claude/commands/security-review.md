---
description: Security review of one Hunter-Killer phase or block. Static analysis, dynamic analysis and fuzzing, mapped to the OWASP Top 10, with a fix block plan. Changes no code.
argument-hint: "[phase N | block X], e.g. phase 1, block 4.3 (empty = the current phase)"
---

# /security-review

Review the code of one phase or block for security problems and plain bugs. Run static analysis (read the code
with tools) and dynamic analysis (run it and attack it). Map every finding to the OWASP Top 10. Then plan the fix
as a block.

**This command changes no code, docs or tests.** All scratch work goes in `/tmp/security-review/`. Fixes come
later, as a normal block that Don approves with "build it".

Target: `$ARGUMENTS`

## Step 1: Load the ground rules

1. Use the Skill tool to invoke all three persona skills: `anthropic-skills:python-security-platform-architect`,
   `anthropic-skills:google-secops-engineer` and `anthropic-skills:udm-yaral-language-expert`.
2. Read `docs/build-plan.md`, `docs/grounding.md` and `docs/current-focus.md`.
3. Look up the current OWASP Top 10 list on the web (owasp.org/Top10). Do not rely on memory, because the list
   changes between editions. The 2025 edition is A01 Broken Access Control, A02 Security Misconfiguration,
   A03 Software Supply Chain Failures, A04 Cryptographic Failures, A05 Injection, A06 Insecure Design,
   A07 Authentication Failures, A08 Software or Data Integrity Failures, A09 Logging and Alerting Failures, and
   A10 Mishandling of Exceptional Conditions. Use a newer edition if one exists.

## Step 2: Work out the scope

Turn `$ARGUMENTS` into a list of source files and their tests.

- **A phase** (`phase 3`, or just `3`): use this map. Confirm it against `docs/roadmap.md` and
  `docs/architecture.md`, because modules can move.

  | Phase | Source files | Tests |
  | --- | --- | --- |
  | 1 | `src/hunter_killer/udm/`, `src/hunter_killer/config.py` | `tests/test_udm_*.py`, `tests/test_config.py` |
  | 2 | `src/hunter_killer/storage/` | `tests/test_storage_*.py`, `tests/test_duckdb_version.py` |
  | 3 | `src/hunter_killer/ingest/`, `parsers/`, `runner.py`, `cli.py`, `__main__.py` | `tests/test_ingest_*.py`, `test_parsers_*.py`, `test_runner*.py`, `test_cli.py`, `test_reprocess.py`, `test_phase3_closing.py` |
  | 4 | `src/hunter_killer/search/` | `tests/test_search_*.py` |
  | 6 and later | the modules that `docs/architecture.md` names for that phase | their tests |

- **A block** (`block 4.3`, `4.3`, `7a`): list the commits for that block with
  `git log --oneline --grep "Block <X>"`. The scope is the `src/` files those commits changed, plus their tests.
- **Nothing given:** review the current phase from `docs/current-focus.md`.
- A phase with no code yet has nothing to review. Say so and stop. (Phase 5 was removed 2026-12-11 and restored
  2026-12-12: its code is `src/hunter_killer/detect/` and `storage/detections.py`.)

Show Don the scope list before going on. If the scope is unclear, ask him.

## Step 3: Static analysis

1. Install the review tools if they are missing: `pip install -q bandit pip-audit pytest-cov hypothesis atheris`.
   They are installed only for the review and never added to `pyproject.toml` here.
2. Run these checks on the scope:
   - **ruff** with the project's rules (`ruff check <scope>`). These include `S`, the bandit security rules.
   - **ruff, every rule** (`ruff check <scope> --select ALL --ignore D,COM812,ISC001,ERA001,CPY`). Sort the notes
     by rule code. Report only the ones that matter for security or correctness; style-only notes are one count.
   - **bandit** (`bandit -r <scope>`). Check each hit by hand, and mark false alarms with the reason.
   - **mypy --strict** on the scope.
   - **pip-audit** on the runtime libraries only, not the whole machine. Freeze `pydantic`, `pydantic-settings`,
     `pydantic_core`, `duckdb`, `lark` and their helpers into `/tmp/security-review/req.txt`, then run
     `pip-audit -r` on that file. From Phase 6 on, add `fastapi`, `uvicorn` and `jinja2`.
3. Read every scoped file in full, with the review checklist from the architect persona in mind:
   - injection (SQL, shell, paths)
   - `eval`, `pickle` and `yaml.load`
   - regexes that can hang (ReDoS)
   - size and depth limits
   - error types that escape their handler
   - time zones and Unicode
   - secrets in code or logs
   - output escaping (Phase 6)

## Step 4: Dynamic analysis

1. Run the scope's tests with branch coverage:
   `python -m pytest -q -W error <tests> --cov=<modules> --cov-branch --cov-report=term-missing`.
   List any lines or branches that no test reaches.
2. Write a probe script in `/tmp/security-review/` that throws hostile input at the scope's public functions and
   models. Print, for each case, whether it is accepted, rejected cleanly, or **crashes with an unexpected error
   type**. Cover at least:
   - **Times:** dates at the edge of the calendar with offsets (`0001-01-01T00:00:00+05:00`,
     `9999-12-31T23:30:00-05:00`), no time zone, and Unix numbers.
   - **Text:** empty, very long (50 MB), control characters, broken Unicode (lone surrogates), markup such as
     `<img src=x onerror=alert(1)>`, the `\x1f` separator, and SQL quote tricks.
   - **IP addresses:** scoped IPv6 (`fe80::1%eth0`), IPv4-mapped IPv6, leading zeros, CIDR text.
   - **Structures:** JSON nested 100,000 deep, `NaN`, wrong types (int for text, bytes for text, `True` for a
     number), unknown fields.
   - **Numbers:** negative, too big, and 5,000-digit numbers.
3. **Fuzz testing** (Don, 2026-12-11, to follow secure development (SSDLC) practice, such as NIST SSDF PW.8.2).
   Hand-picked probes find the cases we can think of. Fuzzing generates thousands of cases we didn't. Write the
   fuzz targets in `/tmp/security-review/fuzz/`, never in the repo.
   - **Property-based fuzzing with Hypothesis** for every public function and model in scope. The property is always
     the same: any input is either accepted or rejected with the module's own error type, never another
     exception. Bias the strategies to the edges: calendar limits with offsets, empty and huge text, surrogates,
     control characters, and the separator. Random values alone missed the timestamp bug in the Phase 1 review.
     Run at least 2,000 examples per target, with `deadline=None`.
   - **Coverage-guided fuzzing with Atheris** (Google's Python fuzzer) on every entry point that reads raw text.
     These are the parsers (`parse_cloudtrail`, `parse_nix_system`), the CloudTrail file reader, and the search
     query (`check_query`), plus any new reader in later phases. Seed each one with the matching files from
     `tests/samples/`. Run each target for 5 minutes, with a size cap at `HK_MAX_RECORD_BYTES`.
   - Save every crashing input to `/tmp/security-review/fuzz/crashes/`. Each one becomes a red test in the fix block.
   - Report the targets, the example counts or run times, and the crashes found. Delete `.hypothesis/` from the repo.
4. For anything that crashes or gets through, prove the real effect end to end in a scratch folder under
   `/tmp/security-review/lab/`. Write a sample file into `data/inbox/<LOG_TYPE>/`, backdate it with `touch`, and run
   `HK_INBOX_SETTLE_SECONDS=0 python -I -m hunter_killer ingest`. For search, use the `search` command once it
   exists. Record what an attacker actually gets, such as a file held back or text stored where it shouldn't be.
5. Delete `.coverage` and `.hypothesis/` from the repo when done. The review must leave `git status` clean.

## Step 5: Map to the OWASP Top 10 and rank

- Give each finding:
  - a severity: High, Medium, Low or Note
  - the OWASP categories it falls under
  - what happens, in plain words
  - the proof: the command and its output
  - why it matters for a SIEM used for hunting
  - the smallest fix
- Fill one row per OWASP category: Pass, Not applicable (say why), or the finding numbers.
- A finding that loses or hides log data is at least Medium. Missing data is the worst failure for a hunting tool.

## Step 6: Write the report

Create a Claude Doc titled `<Phase N or Block X> security review (OWASP Top 10)`. Its sections are:

1. Summary, with a findings table.
2. What was run.
3. One section per finding.
4. Notes.
5. OWASP checklist.
6. Proposed fix block.

Explain every tool and term the first time it appears, because Don is learning (`docs/conventions.md`). If Claude
Docs is not available, write the same report as Markdown to `/mnt/project-files/siem_build/security-reviews/`.

## Step 7: Plan the fix and stop

1. Write the fix as a block plan in the format from `docs/grounding.md`: Block, Phase / module, Serves,
   Expected output, Fits the build, Stays on intent, Steps, Proof. Name the docs to update first.
2. Name any choice that is Don's to make, with a recommendation.
3. Post to Don, in plain words:
   - the result
   - the report link
   - the findings, one line each
   - the block plan
4. **Wait for "build it".** Do not write fix code, and do not commit or push, in this command.
