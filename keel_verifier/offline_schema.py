"""The tool schemas an offline site and Keel read the same way.

A site's enforcer (Go) checks a call's arguments against the schema its lease pins. Keel and this verifier
(Python) check the same call again from the journal. Go and Python do not agree on every JSON Schema or on
every regular expression: ``$`` also matches before a final line break in Python, ``\\d`` takes every Unicode
digit, and Go reads integers up to 64 bits. So the schemas are limited to a subset with one meaning.

keel-api checks it when a schema is pinned and again when a lease is compiled (``schema_refusal``). The
enforcer refuses a call whose schema is outside it. ``tests/vectors/offline_schema/cases.json`` holds the
shared cases with their answers. keel-api and keel-sidecar carry a copy: a change here is a change to all three.

Patterns
--------
Literals; ``.`` (anything but a line feed); ``^`` and ``$`` (the start and the end of the whole text);
``( )``, ``(?: )`` and ``|``; ``* + ? {n} {n,} {n,m}``, each also followed by ``?``; classes such as ``[A-Za-z_-]``
and ``[^/]``; the ASCII classes ``\\d \\D \\w \\W \\s \\S`` (``\\s`` is tab, line feed, form feed, carriage return and
space); ``\\t \\n \\r \\f \\v`` and a backslash before ASCII punctuation. A pattern matches anywhere in the text
unless it is anchored. Everything else is refused: flags, look-around, back-references, named groups, ``\\b``,
``\\A``, ``\\z``, ``\\p{..}``, ``[[:alpha:]]``.

A pattern is matched here by simulating it over the text, once, without backtracking: the text comes from the
agent, and must not be able to hold up whoever checks it.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Mapping

MAX_PATTERN_LENGTH = 1000
MAX_PATTERN_SIZE = 1000  # characters, classes and operators once every repeat is written out
MAX_GROUP_DEPTH = 32
MAX_SCHEMA_DEPTH = 32
MAX_SAFE_INTEGER = 2**53 - 1
MIN_INT64, MAX_INT64 = -(2**63), 2**63 - 1

KEYWORDS = frozenset({
    "type", "properties", "required", "additionalProperties", "items", "minItems", "maxItems",
    "uniqueItems", "enum", "pattern", "minimum", "maximum", "minLength", "maxLength",
    "x-keel-field-classifier", "description",
})
TYPES = frozenset({"object", "array", "integer", "string"})
_COUNTS = ("minItems", "maxItems", "minLength", "maxLength")

_TOP = 0x10FFFF
_DIGIT = ((0x30, 0x39),)
_WORD = ((0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A))
_SPACE = ((0x09, 0x0A), (0x0C, 0x0D), (0x20, 0x20))


class PatternOutsideSubset(ValueError):
    """The two sides are not known to read this pattern the same way."""


def _complement(ranges):
    out, start = [], 0
    for low, high in sorted(ranges):
        if start < low:
            out.append((start, low - 1))
        start = max(start, high + 1)
    if start <= _TOP:
        out.append((start, _TOP))
    return tuple(out)


_CLASS_ESCAPES = {"d": _DIGIT, "w": _WORD, "s": _SPACE,
                  "D": _complement(_DIGIT), "W": _complement(_WORD), "S": _complement(_SPACE)}
_CHAR_ESCAPES = {"t": "\t", "n": "\n", "r": "\r", "f": "\f", "v": "\v"}
_ANY = _complement(((0x0A, 0x0A),))


class _Parser:
    """Pattern text to a tree: ("set", ranges), ("begin",), ("end",), ("seq", [..]), ("alt", [..]),
    ("repeat", node, least, most or None)."""

    def __init__(self, text: str) -> None:
        self.text, self.at = text, 0

    def fail(self, what: str):
        raise PatternOutsideSubset(f"{what} at position {self.at}")

    def peek(self) -> str:
        return self.text[self.at] if self.at < len(self.text) else ""

    def take(self) -> str:
        char = self.peek()
        self.at += 1
        return char

    def parse(self):
        node, _size = self.alternatives(0)
        if self.at != len(self.text):
            self.fail("unmatched )")
        return node

    def alternatives(self, depth: int):
        if depth > MAX_GROUP_DEPTH:
            self.fail("groups too deep")
        branches, size = [], 1
        while True:
            node, used = self.sequence(depth)
            branches.append(node)
            size += used
            if size > MAX_PATTERN_SIZE:
                self.fail("pattern too large")
            if self.peek() != "|":
                return (branches[0] if len(branches) == 1 else ("alt", branches)), size
            self.take()

    def sequence(self, depth: int):
        parts, size = [], 1
        while self.peek() not in ("", "|", ")"):
            if self.peek() in ("^", "$"):
                part, used, repeats = ("begin",) if self.take() == "^" else ("end",), 1, False
            else:
                part, used = self.atom(depth)
                repeats = True
            least, most = self.quantifier(repeats)
            if (least, most) != (1, 1):
                part = ("repeat", part, least, most)
                used = used * max(1, least + 1 if most is None else most) + 1
            parts.append(part)
            size += used
            if size > MAX_PATTERN_SIZE:
                self.fail("pattern too large")
        return ("seq", parts), size

    def quantifier(self, allowed: bool):
        char = self.peek()
        if char not in ("*", "+", "?", "{") or char == "":
            return 1, 1
        if not allowed:
            self.fail("nothing to repeat")
        self.take()
        if char == "{":
            least, most = self.counts()
        else:
            least, most = {"*": (0, None), "+": (1, None), "?": (0, 1)}[char]
        if self.peek() == "?":  # the shortest match first: the same texts match
            self.take()
        if self.peek() in ("*", "+", "?", "{") and self.peek():
            self.fail("repeated repeat")
        return least, most

    def number(self) -> int | None:
        start = self.at
        while "0" <= self.peek() <= "9" and self.peek():
            self.take()
        digits = self.text[start:self.at]
        if not digits:
            return None
        if len(digits) > 4 or (len(digits) > 1 and digits[0] == "0") or int(digits) > 1000:
            self.fail("repeat count")
        return int(digits)

    def counts(self):
        least = self.number()
        most = least
        if self.peek() == ",":
            self.take()
            most = self.number()
        if least is None or self.take() != "}" or (most is not None and most < least):
            self.fail("repeat count")
        return least, most

    def atom(self, depth: int):
        char = self.take()
        if char == "(":
            if self.peek() == "?":
                self.take()
                if self.take() != ":":
                    self.fail("group option")
            node, size = self.alternatives(depth + 1)
            if self.take() != ")":
                self.fail("missing )")
            return node, size
        if char == "[":
            return ("set", self.char_class()), 1
        if char == ".":
            return ("set", _ANY), 1
        if char == "\\":
            return ("set", self.escape()), 1
        if char in "*+?{}]":
            self.fail("unescaped operator")
        return ("set", self.single(char)), 1

    def single(self, char: str):
        if not char or char < " " or char == "\x7f" or "\ud800" <= char <= "\udfff":
            self.fail("control character")
        return ((ord(char), ord(char)),)

    def escape(self):
        char = self.take()
        if char in _CLASS_ESCAPES:
            return _CLASS_ESCAPES[char]
        if char in _CHAR_ESCAPES:
            char = _CHAR_ESCAPES[char]
        elif not ("!" <= char <= "~" or char == " ") or char.isalnum():
            self.fail("escape")
        return ((ord(char), ord(char)),)

    def char_class(self):
        negated = self.peek() == "^"
        if negated:
            self.take()
        ranges: list[tuple[int, int]] = []
        first = True
        while self.peek() != "]" or first:
            char = self.take()
            if char == "-" and not (first or self.peek() == "]"):
                self.fail("unescaped - inside a class")
            if char in ("", "[", "]"):
                self.fail("character class")
            found = self.escape() if char == "\\" else self.single(char)
            first = False
            if self.peek() == "-" and self.text[self.at + 1:self.at + 2] not in ("]", "") and char != "-":
                self.take()
                char = self.take()
                if char in ("[", "-"):
                    self.fail("character class")
                last = self.escape() if char == "\\" else self.single(char)
                if not (len(found) == len(last) == 1 and found[0][0] == found[0][1] and last[0][0] == last[0][1]
                        and found[0][0] <= last[0][0]):
                    self.fail("character range")
                found = ((found[0][0], last[0][0]),)
            ranges.extend(found)
        self.take()
        return _complement(ranges) if negated else tuple(ranges)


class _Program:
    """The pattern as states. A state is ("set", ranges, next), ("split", nexts), ("begin", next),
    ("end", next) or ("match",)."""

    _CACHE = 20_000

    def __init__(self, tree) -> None:
        self.states: list[tuple] = [("match",)]
        self.start = self._build(tree, 0)
        self._steps: dict[tuple[frozenset, str], frozenset] = {}
        self._matching: dict[frozenset, bool] = {}

    def _add(self, state: tuple) -> int:
        self.states.append(state)
        return len(self.states) - 1

    def _build(self, node, after: int) -> int:
        kind = node[0]
        if kind == "set":
            return self._add(("set", node[1], after))
        if kind in ("begin", "end"):
            return self._add((kind, after))
        if kind == "seq":
            for part in reversed(node[1]):
                after = self._build(part, after)
            return after
        if kind == "alt":
            return self._add(("split", tuple(self._build(branch, after) for branch in node[1])))
        _, inner, least, most = node
        if most is None:
            loop = self._add(("split", ()))
            self.states[loop] = ("split", (self._build(inner, loop), after))
            after = loop
        else:
            end = after
            for _ in range(most - least):
                after = self._add(("split", (self._build(inner, after), end)))
        for _ in range(least):
            after = self._build(inner, after)
        return after

    def _closure(self, states, begin: bool, end: bool) -> set[int]:
        seen, todo = set(), list(states)
        while todo:
            number = todo.pop()
            if number in seen:
                continue
            seen.add(number)
            state = self.states[number]
            if state[0] == "split":
                todo.extend(state[1])
            elif state[0] == "begin" and begin or state[0] == "end" and end:
                todo.append(state[1])
        return seen

    def _step(self, states, char: str, begin: bool) -> frozenset | None:
        """The states after ``char``, or None when the pattern has already matched."""

        closed = self._closure(states, begin, False)
        if 0 in closed:
            return None
        point = ord(char)
        return frozenset({self.start}.union(
            self.states[number][2] for number in closed if self.states[number][0] == "set"
            and any(low <= point <= high for low, high in self.states[number][1])))

    def search(self, text: str) -> bool:
        current = frozenset({self.start})
        for position, char in enumerate(text):
            if position == 0:
                current = self._step(current, char, True)
            else:
                key = (current, char)
                if key not in self._steps:
                    if len(self._steps) >= self._CACHE:
                        self._steps.clear()
                    self._steps[key] = self._step(current, char, False)
                current = self._steps[key]
            if current is None:
                return True
        return 0 in self._closure(current, not text, True)


@lru_cache(maxsize=256)
def _program(pattern: str) -> _Program:
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise PatternOutsideSubset("pattern too long")
    return _Program(_Parser(pattern).parse())


def pattern_matches(pattern: str, text: str) -> bool:
    """Whether ``pattern`` matches somewhere in ``text``. Raises ``PatternOutsideSubset``."""

    return _program(pattern).search(text)


def pattern_refusal(pattern: Any) -> str | None:
    """Why a pattern is outside the subset, or None."""

    if type(pattern) is not str:
        return "pattern is not text"
    try:
        _program(pattern)
    except PatternOutsideSubset as exc:
        return str(exc)
    return None


def _whole(value: Any, least: int) -> bool:
    return type(value) is int and least <= value <= MAX_SAFE_INTEGER


def _plain_text(value: Any) -> bool:
    return type(value) is str and not any("\ud800" <= char <= "\udfff" for char in value)


def keywords_refusal(schema: Any) -> str | None:
    """Why this one level of a schema, without its children, is outside the subset, or None."""

    if not isinstance(schema, Mapping):
        return "schema is not an object"
    unknown = sorted(str(name) for name in set(schema) - KEYWORDS)
    if unknown:
        return f"keyword {unknown[0]!r}"
    kind = schema.get("type")
    if type(kind) is not str or kind not in TYPES:
        return "type must be object, array, integer or string"
    if "enum" in schema:
        options = schema["enum"]
        valid = {"string": _plain_text, "integer": lambda item: _whole(item, -MAX_SAFE_INTEGER)}.get(kind)
        if valid is None or not isinstance(options, list) or not options or not all(map(valid, options)):
            return "enum must list text for a string, or whole numbers for an integer"
    for name in ("minimum", "maximum"):
        if name in schema and not _whole(schema[name], -MAX_SAFE_INTEGER):
            return f"{name} must be a whole number of at most 2^53 - 1"
    for name in _COUNTS:
        if name in schema and not _whole(schema[name], 0):
            return f"{name} must be a whole number from 0 to 2^53 - 1"
    if "uniqueItems" in schema and type(schema["uniqueItems"]) is not bool:
        return "uniqueItems must be true or false"
    if "required" in schema and not (isinstance(schema["required"], list) and all(map(_plain_text, schema["required"]))):
        return "required must list names"
    if "pattern" in schema:
        refusal = pattern_refusal(schema["pattern"])
        if refusal is not None:
            return f"pattern: {refusal}"
    if kind == "object":
        if not isinstance(schema.get("properties"), Mapping) or not all(map(_plain_text, schema["properties"])):
            return "an object must list its properties"
        if schema.get("additionalProperties") is not False:
            return "an object must set additionalProperties to false"
    if kind == "array" and not isinstance(schema.get("items"), Mapping):
        return "an array must describe its items"
    return None


def schema_refusal(schema: Any, *, top: bool = False, _depth: int = 0) -> str | None:
    """Why a schema is outside the subset, or None. ``top`` requires an object, as a tool's schema is."""

    if _depth >= MAX_SCHEMA_DEPTH:
        return "schema too deep"
    refusal = keywords_refusal(schema)
    if refusal is not None:
        return refusal
    kind = schema["type"]
    if top and kind != "object":
        return "a tool's schema must be an object"
    children = schema["properties"].items() if kind == "object" else [("items", schema["items"])] if kind == "array" else ()
    for name, child in children:
        refusal = schema_refusal(child, _depth=_depth + 1)
        if refusal is not None:
            return refusal if ": " in refusal and refusal.startswith("at ") else f"at {name!r}: {refusal}"
    return None
