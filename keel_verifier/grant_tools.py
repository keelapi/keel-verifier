"""The ``tools`` limit in a grant's signed ``scope.constraints``.

A grant that carries it allows only the tools it lists. Each entry names one tool on one connector and
may list the values an argument may take::

    "tools": [{"connector": "bayline", "tool": "sim.inspect",
               "limits": [{"argument": "panel", "values": ["east"]}]}]

Argument names are values here, never field names: Keel's exports and approval fingerprints treat some
field names specially.

Text is compared exactly: no case folding, trimming or aliases. ``true`` is not ``1``. A limited argument
must be present in the call. An argument the entry does not name is not limited, but a call may not carry
one whose name differs from a limited argument only by case: some tools read both as the same argument.
Connector, tool and argument names are printable ASCII without spaces, so a reviewer sees what is signed.
A missing key means the grant does not limit tools; an empty or malformed one permits nothing.

keel-api and keel-sidecar apply the same rule. ``tests/vectors/grant_tools/vectors.json`` holds the shared
cases: a change here is a change to the signed format, and all three move together.
"""

from __future__ import annotations

from typing import Any

MAX_TOOLS = 64
MAX_ARGUMENTS = 16
MAX_VALUES = 64
MAX_TEXT = 256
MAX_SAFE_INTEGER = 2**53 - 1

# (connector, tool) -> argument name -> allowed values, each kept with its type.
ToolLimits = dict[tuple[str, str], dict[str, frozenset[tuple[type, Any]]]]


# Every character Unicode simple case folding maps to an ASCII letter: A to Z, long s and the Kelvin sign.
_FOLD = {**{upper: upper + 32 for upper in range(65, 91)}, 0x17F: ord("s"), 0x212A: ord("k")}


def _text(value: Any) -> bool:
    return type(value) is str and 0 < len(value) <= MAX_TEXT


def _name(value: Any) -> bool:
    return _text(value) and all("!" <= char <= "~" for char in value)


def _fold(name: str) -> str:
    return name.translate(_FOLD)


def _value(value: Any) -> tuple[type, Any] | None:
    if type(value) is bool or _text(value) or type(value) is int and abs(value) <= MAX_SAFE_INTEGER:
        return type(value), value
    return None


def read_tool_limits(raw: Any) -> ToolLimits | None:
    """The limit in a form calls can be checked against, or None when it is empty or malformed."""

    if type(raw) is not list or not 0 < len(raw) <= MAX_TOOLS:
        return None
    limits: ToolLimits = {}
    for entry in raw:
        if type(entry) is not dict or set(entry) not in ({"connector", "tool"}, {"connector", "tool", "limits"}):
            return None
        key = entry["connector"], entry["tool"]
        if not all(map(_name, key)) or key in limits:
            return None
        arguments: dict[str, frozenset[tuple[type, Any]]] = {}
        if "limits" in entry:
            if type(entry["limits"]) is not list or not 0 < len(entry["limits"]) <= MAX_ARGUMENTS:
                return None
            for limit in entry["limits"]:
                if type(limit) is not dict or set(limit) != {"argument", "values"}:
                    return None
                name, values = limit["argument"], limit["values"]
                if not _name(name) or name in arguments or type(values) is not list or not 0 < len(values) <= MAX_VALUES:
                    return None
                allowed = [_value(value) for value in values]
                if None in allowed or len(set(allowed)) != len(allowed):
                    return None
                arguments[name] = frozenset(allowed)
            if len({_fold(name) for name in arguments}) != len(arguments):
                return None
        limits[key] = arguments
    return limits


def tool_call_allowed(limits: ToolLimits, connector: Any, tool: Any, arguments: Any) -> bool:
    """Whether the limit lists this tool on this connector, with these argument values."""

    if type(connector) is not str or type(tool) is not str:
        return False
    named = limits.get((connector, tool))
    if named is None:
        return False
    if not named:
        return True
    folded = {_fold(name) for name in named}
    return type(arguments) is dict and all(
        name in arguments and _value(arguments[name]) in allowed for name, allowed in named.items()
    ) and not any(_fold(name) in folded for name in arguments if name not in named)


def tool_limits_subset(child: Any, parent: Any) -> bool:
    """Whether every call ``child`` allows is one ``parent`` allows. False when either is malformed."""

    narrow, wide = read_tool_limits(child), read_tool_limits(parent)
    return narrow is not None and wide is not None and all(
        key in wide and all(name in arguments and arguments[name] <= allowed for name, allowed in wide[key].items())
        for key, arguments in narrow.items())
