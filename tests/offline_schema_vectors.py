"""Build ``tests/vectors/offline_schema/cases.json``: what an offline site and Keel must both answer.

Each case is a tool schema, the call's arguments as JSON text, whether the schema is in the subset
(``supported``) and whether the arguments conform (``conforms``). keel-sidecar and keel-api test a copy of the
file. The answers below are written by hand, not computed, except where a case only repeats another's shape.

Run ``python tests/offline_schema_vectors.py`` to write the file, and copy it to the other two repositories.
"""

from __future__ import annotations

import json
from pathlib import Path

PATH = Path(__file__).resolve().parent / "vectors" / "offline_schema" / "cases.json"


def tool(child: dict) -> dict:
    return {"type": "object", "properties": {"v": child}, "required": ["v"], "additionalProperties": False}


def text(pattern: str, **more) -> dict:
    return {"type": "string", "pattern": pattern, **more}


def cases() -> list[dict]:
    rows: list[dict] = []

    def add(name: str, child: dict, value: str, conforms: bool, *, supported: bool = True, nest: int = 0) -> None:
        row = {"name": name, "schema": tool(child), "arguments": '{"v":' + value + "}",
               "supported": supported, "conforms": conforms}
        if nest:
            row["nest"] = nest  # the arguments are {"v": [[...]]}, this many deep
        rows.append(row)

    def pattern(source: str, yes: list[str] = (), no: list[str] = ()) -> None:
        for value in yes:
            add(f"{source} takes {value!a}", text(source), json.dumps(value), True)
        for value in no:
            add(f"{source} refuses {value!a}", text(source), json.dumps(value), False)

    def refused(source: str, value: str = "abc") -> None:
        add(f"pattern {source!a} is outside the subset", text(source), json.dumps(value), False, supported=False)

    # Anchors and line endings.
    pattern("^[a-z]+$", ["abc"], ["ABC", "", "abc\n", "\nabc", "abc\nabc"])
    pattern(r"^\d+$", ["0123"], ["\u0661\u0662", "12\n", "\uff11"])
    pattern(r"^[A-Z]+-\d+$", ["ORD-12"], ["bad!", "ORD-12\n", "ORD-\u0661\u0662"])
    pattern(r"^\w+$", ["aZ_9"], ["\u00e9", "a-b", "\u0130"])
    pattern(r"^\s$", [" ", "\t", "\n", "\f", "\r"], ["\u000b", "\u00a0", "\u2028", "\u0085", "\u001c"])
    pattern(r"^\S+$", ["\u000b", "\u00a0", "abc"], ["a b", ""])
    for source in (r"^(?!admin).+$", r"^(a)\1$", r"^[a-z]+\z", r"^[a-z]+\Z", r"\A[a-z]+", "^[[:alpha:]]+$", "(?i)^k$",
                   "(?i:k)", r"^\p{L}+$", r"\bword\b", r"\Bx", "(?P<name>a)", "(?<name>a)", "(?=a)", "(?#x)a", "(?m)^a$",
                   r"\x41", r"\u0041", r"\101", r"\Qa.b\E", r"\C", r"\a", r"\e", r"\q", "\\"):
        refused(source)

    # Operators, repeats and groups.
    pattern("[a-z]+", ["abc\n", "1a2"], ["123", ""])
    pattern("^a*?$", ["", "aaa"], ["b"])
    pattern("^a+?b??$", ["a", "aab"], ["b"])
    pattern("^a{2}$", ["aa"], ["a", "aaa"])
    pattern("^a{2,}$", ["aa", "aaaa"], ["a"])
    pattern("^a{1,3}$", ["a", "aaa"], ["", "aaaa"])
    pattern("^a{0}$", [""], ["a"])
    pattern("^(?:ab|c)+$", ["abc", "cab"], ["", "ba"])
    pattern("^(a|b|)$", ["a", ""], ["ab"])
    pattern("^(|a)*b$", ["b", "aab"], ["a"])
    pattern("^(a*)*$", ["", "aaaa"], ["aab"])
    pattern("a|^b$", ["xa", "b"], ["bb"])
    pattern("(^a|b)c", ["ac", "xbc"], ["xac"])
    pattern("a$b", [], ["ab", "a\nb"])
    pattern("^$", [""], ["\n", " "])
    pattern("$", ["", "anything"])
    pattern("", ["", "anything"])
    pattern(".", ["a", "\r", "\u2028", "\U0001f600"], ["\n", ""])
    pattern("^.{2}$", ["\U0001f600a", "e\u0301"], ["\U0001f600"])
    pattern("^\u00e9+$", ["\u00e9\u00e9"], ["e\u0301", "\u00c9"])
    pattern("^((a{1,2}){1,2}){1,2}$", ["a", "a" * 8], ["a" * 9])
    for source in ("a**", "a+*", "a*{2}", "a{2}{3}", "a{1}?+", "*a", "+", "?", "(*a)", "a|*", "^*", "$+", "^{2}", "a{", "a{,5}",
                   "a{1", "a{x}", "a{2,1}", "a{1001}", "a{01}", "a{ 1}", "(a{100}){100}", "a{600}b{600}", "a{600}|b{600}",
                   "a}", "a]", "(a", "a)", "()(", "a\nb", "a\tb", "a\x7f", "(" * 40 + "a" + ")" * 40, "a" * 1001):
        refused(source)

    # Classes.
    pattern("^[A-Za-z0-9_.-]+$", ["a.b-c_9"], ["a b", "a/b"])
    pattern("^[-a]+$", ["-a"], ["b"])
    pattern("^[a-]+$", ["-a"], ["b"])
    pattern("^[^/]+$", ["a\nb", "\u00e9"], ["a/b"])
    pattern("^[^-a]$", ["b"], ["-", "a"])
    pattern(r"^[\w.-]+$", ["a.b-c"], ["\u00e9", "a b"])
    pattern(r"^[\d\s]+$", ["1 2\n"], ["\u000b", "a"])
    pattern(r"^[^\d\s]+$", ["\u000b\u0661ab"], ["1", "a b"])
    pattern(r"^[\D]$", ["a", "\u0661"], ["1"])
    pattern(r"^[^\D]$", ["1"], ["a", "\u0661"])
    pattern(r"^[\]\[\\^-]+$", ["[]\\^-"], ["a"])
    pattern(r"^[\--/]+$", ["-./"], ["+", "0"])
    pattern(r"^[\t-\r]$", ["\u000b", "\n"], [" "])
    pattern("^[a^]$", ["^", "a"], ["b"])
    pattern("^[\u00e0-\u00ff]$", ["\u00e9"], ["\u00c9", "e"])
    pattern("^[&~|.*+?(){}$]+$", ["&~|.*+?(){}$"], ["a"])
    pattern(r"^\_\/\-\ \.\$$", ["_/- .$"], ["_/- ."])
    pattern(r"^\t\n\r\f\v$", ["\t\n\r\f\u000b"], ["tnrfv"])
    for source in ("[]a]", "[]", "[^]", "[a", "[b-a]", r"[\d-a]", r"[a-\d]", r"[\w-.]", "[a-b-c]", "[--a]", "[a[b]", "[[a]]",
                   r"[\b]", r"[\x41]", "[a\n]", "[[.a.]]", "[a-[b]"):
        refused(source)

    # Whole numbers.
    whole = {"type": "integer"}
    for value, ok in (("5", True), ("-5", True), ("0", True), ("-0", True), ("9007199254740993", True),
                      ("9223372036854775807", True), ("9223372036854775808", False), ("-9223372036854775808", True),
                      ("-9223372036854775809", False), ("1" + "0" * 5000, False), ("5.0", False), ("5e0", False),
                      ("9e1", False), ("1e400", False), ("true", False), ("null", False), ('"5"', False)):
        add(f"integer {value[:24]}", whole, value, ok)
    add("2^63 with a minimum only", {"type": "integer", "minimum": 1}, "9223372036854775808", False)
    add("within bounds", {"type": "integer", "minimum": 1, "maximum": 10}, "10", True)
    add("above the maximum", {"type": "integer", "minimum": 1, "maximum": 10}, "11", False)
    add("below the minimum", {"type": "integer", "minimum": -1, "maximum": 10}, "-2", False)
    add("largest bound", {"type": "integer", "maximum": 2**53 - 1}, str(2**53), False)
    for name, bound in (("maximum", 2**53), ("minimum", -(2**53)), ("maximum", 1.5), ("minimum", "1"), ("maximum", True),
                        ("maximum", None)):
        add(f"{name} {bound!r} is outside the subset", {"type": "integer", name: bound}, "1", False, supported=False)

    # Text, lists, choices and structure.
    short = {"type": "string", "maxLength": 1}
    add("one character outside the BMP", short, '"\\ud83d\\ude00"', True)
    add("half a surrogate pair is one character", short, '"\\ud800"', True)
    add("two halves are two characters", short, '"\\ud800\\ud800"', False)
    add("half a surrogate pair reads as U+FFFD", {"type": "string", "enum": ["\ufffd"]}, '"\\ud800"', True)
    add("half a surrogate pair in a pattern", text("^\ufffd$"), '"\\udfff"', True)
    add("half a surrogate pair is not a letter", text("^[a-z]$"), '"\\ud800"', False)
    add("null is not text", {"type": "string"}, "null", False)
    add("choice", {"type": "string", "enum": ["a", "b"]}, '"b"', True)
    add("not a choice", {"type": "string", "enum": ["a", "b"]}, '"B"', False)
    add("whole number choice", {"type": "integer", "enum": [0, 5]}, "5", True)
    add("minus zero is zero", {"type": "integer", "enum": [0]}, "-0", True)
    add("a choice of another kind", {"type": "integer", "enum": [1]}, "true", False)
    for options in ([], "ab", [1.5], [True], [None], [{}], ["a", 1], None):
        add(f"choices {options!r} are outside the subset", {"type": "string", "enum": options}, '"a"', False, supported=False)
    items = {"type": "array", "items": {"type": "integer"}, "minItems": 1, "maxItems": 3, "uniqueItems": True}
    add("list", items, "[1,2,3]", True)
    add("list too long", items, "[1,2,3,4]", False)
    add("list too short", items, "[]", False)
    add("list repeats an item", items, "[1,1]", False)
    add("list repeats zero", items, "[0,-0]", False)
    add("list holds another kind", items, '[1,"1"]', False)
    add("items need not be unique", {**items, "uniqueItems": False}, "[1,1]", True)
    for name, value in (("uniqueItems", 1), ("minItems", -1), ("maxItems", 1.0), ("items", [whole]), ("items", True)):
        add(f"{name} {value!r} is outside the subset", {**items, name: value}, "[1]", False, supported=False)
    for name, value in (("minLength", -1), ("maxLength", "5"), ("maxLength", None), ("pattern", 5), ("format", "email"),
                        ("const", "a"), ("$ref", "#"), ("exclusiveMinimum", 0)):
        add(f"{name} {value!r} is outside the subset", {"type": "string", name: value}, '"a"', False, supported=False)
    for kind in ("number", "boolean", "null", ["string"], None):
        add(f"type {kind!r} is outside the subset", {"type": kind}, "1", False, supported=False)
    inner = {"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "string"}}, "required": ["a"],
             "additionalProperties": False}
    add("object", inner, '{"a":"x"}', True)
    add("object without a required field", inner, '{"b":"x"}', False)
    add("object with a null required field", inner, '{"a":null}', False)
    add("object with an unknown field", inner, '{"a":"x","c":"y"}', False)
    add("object with a null optional field", inner, '{"a":"x","b":null}', False)
    add("open object is outside the subset", {**inner, "additionalProperties": True}, '{"a":"x"}', False, supported=False)
    add("object without properties is outside the subset", {"type": "object", "additionalProperties": False}, "{}", False,
        supported=False)
    add("required is not a list", {**inner, "required": "a"}, '{"a":"x"}', False, supported=False)
    add("NaN", whole, "NaN", False)
    add("Infinity", whole, "-Infinity", False)
    add("trailing text", whole, "1}{", False)
    add("nested far deeper than the schema", {"type": "string"}, "", False, nest=60_000)
    return rows


def render() -> bytes:
    return (json.dumps({"version": "keel.offline_schema_cases.v1", "cases": cases()}, indent=1, ensure_ascii=True)
            + "\n").encode()


if __name__ == "__main__":
    PATH.parent.mkdir(parents=True, exist_ok=True)
    PATH.write_bytes(render())
    print(PATH, len(cases()))
