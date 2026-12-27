"""Rules that keep ``keel_verifier/checks/`` safe to change."""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

import pytest

import keel_verifier
from keel_verifier import checks, verifier
from keel_verifier.checks import constants

TREES = {
    path.stem: ast.parse(path.read_text(encoding="utf-8"))
    for path in Path(checks.__file__).resolve().parent.glob("*.py")
    if path.name != "__init__.py"
}


def _imported_modules(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if isinstance(node, ast.ImportFrom):
        module = node.module or ""
        return [module, *(f"{module}.{alias.name}" for alias in node.names)]
    return []


def test_load_order_lists_every_file_once() -> None:
    assert sorted(checks.LOAD_ORDER) == sorted(TREES)


@pytest.mark.parametrize("name", checks.LOAD_ORDER)
def test_a_file_imports_only_files_before_it(name: str) -> None:
    earlier = checks.LOAD_ORDER[: checks.LOAD_ORDER.index(name)]
    later = set(checks.LOAD_ORDER) - set(earlier)
    refused = {"keel_verifier.verifier", *(f"keel_verifier.checks.{other}" for other in later)}
    for node in ast.walk(TREES[name]):
        assert not refused & set(_imported_modules(node)), ast.unparse(node)


@pytest.mark.parametrize("name", checks.LOAD_ORDER)
def test_imports_use_full_paths(name: str) -> None:
    """A relative import inside a function fails only when that line runs."""
    for node in ast.walk(TREES[name]):
        assert not (isinstance(node, ast.ImportFrom) and node.level), ast.unparse(node)


@pytest.mark.parametrize("name", checks.LOAD_ORDER)
def test_a_flag_stays_with_the_code_that_sets_it(name: str) -> None:
    """An imported name is a copy: setting it with ``global`` would not reach the original."""
    changed = {n for node in ast.walk(TREES[name]) if isinstance(node, ast.Global) for n in node.names}
    for other, tree in TREES.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                copied = changed & {alias.name for alias in node.names}
                assert not copied, f"{other} imports a copy of {sorted(copied)}"


def test_packaged_files_are_found() -> None:
    assert constants.PACKAGE_ROOT == Path(keel_verifier.__file__).resolve().parent
    assert verifier.DEFAULT_TRUST_ROOT_PATH == constants.PACKAGE_ROOT / "data" / "trust_root.json"
    assert verifier.DEFAULT_TRUST_ROOT_PATH.is_file()
    assert verifier.TSA_TRUST_BUNDLE_V1_PATH.is_file()


def test_the_front_file_holds_the_same_objects() -> None:
    """Every name defined under ``checks/`` can still be imported from ``verifier``."""
    for name, tree in TREES.items():
        module = importlib.import_module(f"keel_verifier.checks.{name}")
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                assert getattr(verifier, node.name) is getattr(module, node.name), node.name


# Files already over the limit, at the size they had when verifier.py was split. If one
# has to grow, raise its number here and say why in the commit.
LARGE_FILES = {
    "authority_status": 1014,
    "checkpoint": 1237,
    "co_signature": 1126,
    "export": 2377,
    "export_report": 1021,
    "key_trust": 1117,
    "permit_decision": 1073,
    "permit_report": 1188,
    "permit_v2_slots": 1564,
    "scope": 1998,
    "tsa": 1290,
    "workflow": 1224,
}
LIMIT = 1000


def test_files_stay_small_enough_to_read() -> None:
    folder = Path(checks.__file__).resolve().parent
    for name in checks.LOAD_ORDER:
        lines = len((folder / f"{name}.py").read_text(encoding="utf-8").splitlines())
        allowed = LARGE_FILES.get(name, LIMIT)
        assert lines <= allowed, f"checks/{name}.py has {lines} lines, over {allowed}"
        assert lines > LIMIT or name not in LARGE_FILES, f"take {name} off LARGE_FILES"
