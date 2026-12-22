"""The ``tools`` limit in a grant's signed ``scope.constraints``.

A grant that carries it allows only the tools it lists. Each entry names one tool on one connector and
may list the values an argument may take::

    "tools": [{"connector": "bayline", "tool": "sim.inspect",
               "limits": [{"argument": "panel", "values": ["east"]}]}]

Argument names are values here, never field names: Keel's exports and approval fingerprints treat some
field names specially.

A limit is a list of values, or a closed range of whole numbers: ``{"argument": "sample", "minimum": 1,
"maximum": 100}``. An entry may also carry ``contract``, which ties the tool to one server, one input schema
and no money::

    "contract": {"destination_sha256": "<hex>", "schema_sha256": "<hex>", "financial": "none"}

``destination_sha256`` is the SHA-256 of the server's normalized ``scheme://host:port/path``. The address is
not written out because grants travel in exported evidence. ``connector`` can name a kind of server, so
without ``contract`` an entry does not tell two servers of one kind apart, and the issuer refuses it while
that is ambiguous.

Text is compared exactly: no case folding, trimming or aliases. ``true`` is not ``1``. A limited argument
must be present in the call. An argument the entry does not name is not limited, but a call may not carry
one whose name differs from a limited argument only by case: some tools read both as the same argument.
Connector, tool and argument names are printable ASCII without spaces, so a reviewer sees what is signed.
A missing key means the grant does not limit tools; an empty or malformed one permits nothing.

keel-api and keel-sidecar apply the same rule. ``tests/vectors/grant_tools/vectors.json`` holds the shared
cases: a change here is a change to the signed format, and all three move together.
"""

from __future__ import annotations

from hashlib import sha256
import re
from typing import Any, NamedTuple

MAX_TOOLS = 64
MAX_ARGUMENTS = 16
MAX_VALUES = 64
MAX_TEXT = 256
MAX_SAFE_INTEGER = 2**53 - 1

CONTRACT_FIELDS = frozenset({"destination_sha256", "schema_sha256", "financial"})
FINANCIAL_NONE = "none"
_SHA256 = re.compile(r"[0-9a-f]{64}")


class IntegerRange(NamedTuple):
    """Whole numbers from ``minimum`` to ``maximum``, both included."""

    minimum: int
    maximum: int

    def holds(self, value: tuple[type, Any] | None) -> bool:
        return value is not None and value[0] is int and self.minimum <= value[1] <= self.maximum


# Allowed values, each kept with its type, or a range of integers.
Allowed = frozenset[tuple[type, Any]] | IntegerRange


class ToolLimit(NamedTuple):
    """One listed tool: its limited arguments by name, and the contract it is tied to, if any."""

    arguments: dict[str, Allowed]
    contract: dict[str, str] | None


# (connector, tool) -> what the entry allows.
ToolLimits = dict[tuple[str, str], ToolLimit]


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


def _contract(value: Any) -> dict[str, str] | None:
    if type(value) is not dict or set(value) != CONTRACT_FIELDS or value["financial"] != FINANCIAL_NONE:
        return None
    for name in ("destination_sha256", "schema_sha256"):
        if type(value[name]) is not str or _SHA256.fullmatch(value[name]) is None:
            return None
    return dict(value)


def _allowed(limit: Any) -> tuple[str, Allowed] | None:
    """The argument a limit names and what it allows, or None when the limit is malformed."""

    if type(limit) is not dict or not _name(limit.get("argument")):
        return None
    if set(limit) == {"argument", "values"}:
        values = limit["values"]
        if type(values) is not list or not 0 < len(values) <= MAX_VALUES:
            return None
        typed = [_value(value) for value in values]
        if None in typed or len(set(typed)) != len(typed):
            return None
        return limit["argument"], frozenset(typed)
    if set(limit) == {"argument", "minimum", "maximum"}:
        ends = _value(limit["minimum"]), _value(limit["maximum"])
        if any(end is None or end[0] is not int for end in ends) or ends[0][1] > ends[1][1]:
            return None
        return limit["argument"], IntegerRange(ends[0][1], ends[1][1])
    return None


def _holds(allowed: Allowed, value: tuple[type, Any] | None) -> bool:
    return allowed.holds(value) if isinstance(allowed, IntegerRange) else value in allowed


def _within(narrow: Allowed, wide: Allowed) -> bool:
    if isinstance(narrow, IntegerRange):
        if isinstance(wide, IntegerRange):
            return wide.minimum <= narrow.minimum and narrow.maximum <= wide.maximum
        return narrow.maximum - narrow.minimum < len(wide) and all(
            (int, value) in wide for value in range(narrow.minimum, narrow.maximum + 1))
    return all(_holds(wide, value) for value in narrow)


def tool_contract(*, destination: str, schema_sha256: str) -> dict[str, str]:
    """The contract of a tool that moves no money, from a trusted normalized destination and schema digest."""

    return {"destination_sha256": sha256(destination.encode("utf-8")).hexdigest(),
            "schema_sha256": schema_sha256, "financial": FINANCIAL_NONE}


def read_tool_limits(raw: Any) -> ToolLimits | None:
    """The limit in a form calls can be checked against, or None when it is empty or malformed."""

    if type(raw) is not list or not 0 < len(raw) <= MAX_TOOLS:
        return None
    limits: ToolLimits = {}
    for entry in raw:
        if type(entry) is not dict or not {"connector", "tool"} <= set(entry) <= {
                "connector", "tool", "limits", "contract"}:
            return None
        key = entry["connector"], entry["tool"]
        if not all(map(_name, key)) or key in limits:
            return None
        contract = _contract(entry["contract"]) if "contract" in entry else None
        if "contract" in entry and contract is None:
            return None
        arguments: dict[str, Allowed] = {}
        if "limits" in entry:
            if type(entry["limits"]) is not list or not 0 < len(entry["limits"]) <= MAX_ARGUMENTS:
                return None
            for limit in entry["limits"]:
                read = _allowed(limit)
                if read is None or read[0] in arguments:
                    return None
                arguments[read[0]] = read[1]
            if len({_fold(name) for name in arguments}) != len(arguments):
                return None
        limits[key] = ToolLimit(arguments, contract)
    return limits


def tool_contract_allowed(limit: ToolLimit, contract: Any) -> bool:
    """Whether a tool's established contract is the one its entry names. An entry without one names none."""

    return limit.contract is None or contract == limit.contract


def tool_call_allowed(limits: ToolLimits, connector: Any, tool: Any, arguments: Any, contract: Any = None) -> bool:
    """Whether the limit lists this tool on this connector, under this contract, with these argument values.

    ``contract`` is what the caller established from its own trusted record of the tool, never from the call.
    """

    if type(connector) is not str or type(tool) is not str:
        return False
    limit = limits.get((connector, tool))
    if limit is None or not tool_contract_allowed(limit, contract):
        return False
    named = limit.arguments
    if not named:
        return True
    folded = {_fold(name) for name in named}
    return type(arguments) is dict and all(
        name in arguments and _holds(allowed, _value(arguments[name])) for name, allowed in named.items()
    ) and not any(_fold(name) in folded for name in arguments if name not in named)


def tool_limits_subset(child: Any, parent: Any) -> bool:
    """Whether every call ``child`` allows is one ``parent`` allows. False when either is malformed."""

    narrow, wide = read_tool_limits(child), read_tool_limits(parent)
    return narrow is not None and wide is not None and all(
        key in wide and tool_contract_allowed(wide[key], limit.contract)
        and all(name in limit.arguments and _within(limit.arguments[name], allowed)
                for name, allowed in wide[key].arguments.items())
        for key, limit in narrow.items())
