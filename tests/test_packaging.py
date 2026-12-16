"""The wheel's package list is explicit in pyproject.toml (the verify kit needs a package-dir mapping); keep it complete."""
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_every_subpackage_is_listed():
    listed = set(tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["setuptools"]["packages"])
    found = {".".join(p.relative_to(ROOT).parts) for p in (ROOT / "panel_firewall").rglob("__init__.py") for p in [p.parent]}
    assert found <= listed, f"add to [tool.setuptools] packages: {sorted(found - listed)}"


def test_repo_root_has_no_python_modules():
    # panel_firewall._kit maps to the repository root, so any root-level .py file would ship inside the wheel
    assert not list(ROOT.glob("*.py"))
