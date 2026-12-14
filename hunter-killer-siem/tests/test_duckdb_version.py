"""Tests for the DuckDB version pin: Phase 3, Block 4b.

Storage (Phase 2) was built and tested on DuckDB 2.0.1, and `docs/architecture.md` describes 2.x
behavior. These tests stop the project from quietly running on another major version:
one checks the installed library, the other checks the promise written in `pyproject.toml`.
"""

import tomllib
from pathlib import Path

import duckdb

# The project root is two folders up from this file (tests/ -> project root).
PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def _duckdb_requirement() -> str:
    """Return the `duckdb` line from `[project] dependencies`, with spaces removed."""
    with PYPROJECT.open("rb") as f:  # tomllib reads bytes, so open in binary mode ("rb")
        project = tomllib.load(f)["project"]
    found = [d for d in project["dependencies"] if d.startswith("duckdb")]
    assert len(found) == 1, f"expected exactly one duckdb dependency, found {found}"
    return found[0].replace(" ", "")


def test_installed_duckdb_is_major_version_2() -> None:
    # duckdb.__version__ is text such as "2.0.1"; the part before the first dot is the major.
    major = duckdb.__version__.split(".")[0]
    assert major == "2", f"DuckDB {duckdb.__version__} is installed; this project needs 2.x"


def test_pyproject_pins_duckdb_to_2x() -> None:
    # ">=2.0" refuses 1.x; "<3" refuses a future 3.x that might change behavior.
    assert _duckdb_requirement() == "duckdb>=2.0,<3"
