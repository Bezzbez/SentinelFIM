"""The packages of src/ depend on each other in one direction only (docs/ARCHITECTURE.md)."""

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).parent.parent / "src"
# Each package may import from the packages listed, and from itself.
ALLOWED = {
    "core": set(),
    "storage": {"core"},
    "security": {"core"},
    "detection": {"core"},
    "realtime": {"core", "detection", "security", "storage"},
    "reporting": {"core", "detection", "realtime", "security", "storage"},
    "dashboard": {"core", "detection", "realtime", "reporting", "security", "storage"},
    "cli": {"core", "dashboard", "detection", "realtime", "reporting", "security", "storage"},
}


def imported_packages(path: Path) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        names = []
        if isinstance(node, ast.ImportFrom) and node.module:
            names = [node.module]
        elif isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        found |= {name.split(".")[1] for name in names if name.startswith("src.")}
    return found


def test_every_package_is_known():
    packages = {path.parent.name for path in SRC.glob("*/__init__.py")}
    assert packages == set(ALLOWED)
    assert {path.name for path in SRC.glob("*.py")} == {"__init__.py", "main.py"}


@pytest.mark.parametrize("package", sorted(ALLOWED))
def test_dependencies_point_downwards(package):
    for path in (SRC / package).rglob("*.py"):
        wrong = imported_packages(path) - ALLOWED[package] - {package}
        assert not wrong, f"{path.relative_to(SRC)} imports {sorted(wrong)}"
