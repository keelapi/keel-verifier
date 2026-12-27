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


def test_the_front_file_holds_the_same_objects() -> None:
    """Every name defined under ``checks/`` can still be imported from ``verifier``."""
    for name, tree in TREES.items():
        module = importlib.import_module(f"keel_verifier.checks.{name}")
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                assert getattr(verifier, node.name) is getattr(module, node.name), node.name
