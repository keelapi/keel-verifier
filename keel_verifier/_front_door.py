"""Keeps ``verifier`` working as one module, although its code lives in ``checks/``.

A program may replace a check on ``verifier`` with its own. Each file under ``checks/``
has its own names, so without this the replacement would have no effect and no error,
and evidence the program's check refuses could be accepted.

This is a file of its own so that nothing replaced on ``verifier`` can break it.
"""

from __future__ import annotations

import importlib
import sys
import threading
from types import ModuleType
from typing import Any

from keel_verifier.checks import LOAD_ORDER

_LOCK = threading.RLock()


def _check_modules() -> list[ModuleType]:
    return [sys.modules[f"keel_verifier.checks.{name}"] for name in LOAD_ORDER]


def _is_shared(name: str) -> bool:
    return not (name.startswith("__") and name.endswith("__"))


class FrontDoor(ModuleType):
    """Setting or deleting a name here does the same in every file under ``checks/``."""

    def __setattr__(self, name: str, value: Any) -> None:
        with _LOCK:
            if _is_shared(name):
                for module in _check_modules():
                    setattr(module, name, value)
            super().__setattr__(name, value)

    def __delattr__(self, name: str) -> None:
        with _LOCK:
            super().__delattr__(name)
            if _is_shared(name):
                for module in _check_modules():
                    vars(module).pop(name, None)


def _live_flag(owner: str, name: str) -> property:
    module = sys.modules[f"keel_verifier.checks.{owner}"]
    return property(
        lambda _self: getattr(module, name),
        lambda _self, value: setattr(module, name, value),
        lambda _self: delattr(module, name),
    )


def is_reload(front_name: str) -> bool:
    return isinstance(sys.modules[front_name], FrontDoor)


def reload_checks() -> None:
    """Reloading ``verifier`` undoes replacements, so the files under ``checks/`` must follow."""
    with _LOCK:
        for module in _check_modules():
            importlib.reload(module)


def install(front_name: str, live_flags: dict[str, str]) -> None:
    """``live_flags`` maps each flag the code changes while it runs to its file."""
    flags = {name: _live_flag(owner, name) for name, owner in live_flags.items()}
    sys.modules[front_name].__class__ = type("FrontDoor", (FrontDoor,), flags)
