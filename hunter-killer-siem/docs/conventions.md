# Conventions

Owner: `python-architect`.

## Explaining things to Don

Don is learning to code from scratch. Every agent should:

- Explain **why** code is written the way it is, not only what it does.
- Define new syntax the first time it shows up: `import`, `def`, `class`, type hints (`name: str`), `async`/`await`, decorators (`@something`), `with`, f-strings, list comprehensions.
- For UDM and UDM Search, explain each field path (`principal.hostname` means "the hostname of the machine that did the action") and each part of a query.
- Build a small working version first, then add the hardening, and say what each hardening step protects against.

## Python style

- Python **3.11+**, type hints on every function.
- `ruff` for linting and formatting, `pytest` for tests, `mypy` for type checking (all configured in `pyproject.toml`).
- Data that crosses a module boundary is a **pydantic model**, never a loose `dict`.
- Names: `snake_case` for functions and variables, `PascalCase` for classes, `UPPER_CASE` for constants.
- Comments explain *why*; plain-language docstrings on every module, class and public function.

## Safety rules (logs are hostile input)

- Never use `eval`, `exec`, `pickle` or `yaml.load` on log data.
- SQL is always **parameterized** (`?` placeholders), never built by pasting strings together.
- Regexes are anchored where possible and avoid nested repeats like `(a+)+`.
- Cap the size of anything read from the network or a file.
- Secrets come from environment variables, never from code or committed files.

## Layout

```
src/hunter_killer/<module>/     code, one folder per module
tests/                          test_<module>_*.py
tests/samples/<LOG_TYPE>/       raw sample logs, each with an expected <name>.udm.json
scripts/                        helper scripts run by hand, outside the SIEM (get_geoip.py)
```

## Working in VS Code

- Open the project folder, then select the `.venv` interpreter (Command Palette, then "Python: Select Interpreter").
- Run tests from the Testing panel (the flask icon) or with `pytest` in the terminal.
