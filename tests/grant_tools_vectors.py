"""Builds ``tests/vectors/grant_tools/vectors.json``, shared with keel-api and keel-sidecar.

Run ``python tests/grant_tools_vectors.py`` after a change to the rule, then copy the file to both.
"""

from __future__ import annotations

import json
from pathlib import Path

VECTORS = Path(__file__).parent / "vectors" / "grant_tools" / "vectors.json"


def entry(tool: str = "sim.inspect", connector: str = "bayline", **arguments) -> dict:
    limits = [limit(name, values) for name, values in arguments.items()]
    return {"connector": connector, "tool": tool, **({"limits": limits} if limits else {})}


def limit(argument, values) -> dict:
    return {"argument": argument, "values": values}


def ranged(argument, minimum, maximum) -> dict:
    return {"argument": argument, "minimum": minimum, "maximum": maximum}


def contract(**changes) -> dict:
    return {"destination_sha256": "a" * 64, "schema_sha256": "b" * 64, "financial": "none", **changes}


def build() -> dict:
    sample = [{**entry(), "limits": [ranged("sample", 1, 100)]}]
    pinned = [{**entry(), "contract": contract()}]
    exact = [{**entry(robot=["A"], panel=["west"]), "contract": contract()}]
    exact[0]["limits"].append(ranged("sample", 1, 100))
    east = [entry(panel=["east"])]
    both = [entry(panel=["east", "west"])]
    typed = [entry(level=[1, 2], dry_run=[True])]
    call = {"connector": "bayline", "tool": "sim.inspect"}
    limits = [
        ("one_tool", [entry()], True),
        ("one_tool_with_values", east, True),
        ("two_tools", [entry(), entry("sim.request_inspection")], True),
        ("same_tool_on_two_connectors", [entry(), entry(connector="other")], True),
        ("integers_and_booleans", typed, True),
        ("one_and_true_are_different_values", [entry(level=[1, True])], True),
        ("largest_and_smallest_integers", [entry(level=[2**53 - 1, -(2**53) + 1])], True),
        ("text_of_256_characters", [entry(panel=["é" * 256])], True),
        ("64_tools", [entry(f"t{i}") for i in range(64)], True),
        ("null", None, False),
        ("empty", [], False),
        ("an_object", {"sim.inspect": {}}, False),
        ("text", "sim.inspect", False),
        ("entry_is_text", ["sim.inspect"], False),
        ("entry_is_null", [None], False),
        ("connector_missing", [{"tool": "sim.inspect"}], False),
        ("tool_missing", [{"connector": "bayline"}], False),
        ("tool_empty", [entry("")], False),
        ("tool_null", [entry(None)], False),
        ("connector_empty", [entry(connector="")], False),
        ("unknown_field", [{**entry(), "max_calls": 2}], False),
        ("listed_twice", [entry(), entry(panel=["east"])], False),
        ("limits_null", [{**entry(), "limits": None}], False),
        ("limits_empty", [{**entry(), "limits": []}], False),
        ("limits_object", [{**entry(), "limits": {"panel": ["east"]}}], False),
        ("limit_is_text", [{**entry(), "limits": ["panel"]}], False),
        ("limit_without_values", [{**entry(), "limits": [{"argument": "panel"}]}], False),
        ("limit_without_argument", [{**entry(), "limits": [{"values": ["east"]}]}], False),
        ("limit_with_unknown_field", [{**entry(), "limits": [{**limit("panel", ["east"]), "max": 1}]}], False),
        ("argument_limited_twice", [{**entry(), "limits": [limit("panel", ["east"]), limit("panel", ["west"])]}], False),
        ("arguments_differ_only_by_case", [{**entry(), "limits": [limit("panel", ["a"]), limit("Panel", ["a"])]}], False),
        ("tool_with_a_space", [entry("sim inspect")], False),
        ("tool_not_ascii", [entry("sim.\u0456nspect")], False),
        ("connector_with_a_line_break", [entry(connector="bayline\n")], False),
        ("connector_not_ascii", [entry(connector="bayline\u3164")], False),
        ("argument_with_a_space", [entry(**{"panel ": ["east"]})], False),
        ("argument_not_ascii", [entry(**{"p\u0430nel": ["east"]})], False),
        ("argument_name_empty", [{**entry(), "limits": [limit("", ["east"])]}], False),
        ("argument_name_null", [{**entry(), "limits": [limit(None, ["east"])]}], False),
        ("values_empty", [entry(panel=[])], False),
        ("values_null", [entry(panel=None)], False),
        ("values_text", [entry(panel="east")], False),
        ("value_null", [entry(panel=[None])], False),
        ("value_empty_text", [entry(panel=[""])], False),
        ("value_fraction", [entry(level=[1.5])], False),
        ("value_object", [entry(panel=[{}])], False),
        ("value_list", [entry(panel=[["east"]])], False),
        ("value_repeated", [entry(panel=["east", "east"])], False),
        ("integer_too_large", [entry(level=[2**53])], False),
        ("text_of_257_characters", [entry(panel=["é" * 257])], False),
        ("65_tools", [entry(f"t{i}") for i in range(65)], False),
        ("16_arguments", [{**entry(), "limits": [limit(f"a{i}", [1]) for i in range(16)]}], True),
        ("17_arguments", [{**entry(), "limits": [limit(f"a{i}", [1]) for i in range(17)]}], False),
        ("65_values", [entry(level=list(range(65)))], False),
        ("range", sample, True),
        ("range_of_one", [{**entry(), "limits": [ranged("sample", 1, 1)]}], True),
        ("widest_range", [{**entry(), "limits": [ranged("sample", -(2**53) + 1, 2**53 - 1)]}], True),
        ("range_backwards", [{**entry(), "limits": [ranged("sample", 2, 1)]}], False),
        ("range_without_maximum", [{**entry(), "limits": [{"argument": "sample", "minimum": 1}]}], False),
        ("range_without_minimum", [{**entry(), "limits": [{"argument": "sample", "maximum": 1}]}], False),
        ("range_and_values", [{**entry(), "limits": [{**ranged("sample", 1, 2), "values": [1]}]}], False),
        ("range_with_a_boolean", [{**entry(), "limits": [ranged("sample", False, 1)]}], False),
        ("range_with_text", [{**entry(), "limits": [ranged("sample", "1", "2")]}], False),
        ("range_with_a_fraction", [{**entry(), "limits": [ranged("sample", 1.5, 2)]}], False),
        ("range_with_null", [{**entry(), "limits": [ranged("sample", None, 2)]}], False),
        ("range_too_large", [{**entry(), "limits": [ranged("sample", 1, 2**53)]}], False),
        ("range_and_values_for_one_argument",
         [{**entry(), "limits": [ranged("sample", 1, 2), limit("sample", [1])]}], False),
        ("contract", pinned, True),
        ("contract_and_limits", exact, True),
        ("contract_null", [{**entry(), "contract": None}], False),
        ("contract_empty", [{**entry(), "contract": {}}], False),
        ("contract_text", [{**entry(), "contract": "a" * 64}], False),
        ("contract_without_schema",
         [{**entry(), "contract": {"destination_sha256": "a" * 64, "financial": "none"}}], False),
        ("contract_with_unknown_field", [{**entry(), "contract": contract(server="x")}], False),
        ("contract_in_capitals", [{**entry(), "contract": contract(schema_sha256="B" * 64)}], False),
        ("contract_digest_too_short", [{**entry(), "contract": contract(destination_sha256="a" * 63)}], False),
        ("contract_digest_with_a_line_break",
         [{**entry(), "contract": contract(destination_sha256="a" * 64 + "\n")}], False),
        ("contract_that_spends", [{**entry(), "contract": contract(financial="spend")}], False),
        ("contract_that_does_not_say", [{**entry(), "contract": contract(financial=None)}], False),
    ]
    calls = [
        ("listed_tool_any_arguments", [entry()], {**call, "arguments": {"panel": "west"}}, True),
        ("listed_tool_no_arguments", [entry()], {**call, "arguments": {}}, True),
        ("allowed_value", east, {**call, "arguments": {"panel": "east"}}, True),
        ("allowed_value_beside_an_unlimited_argument", east, {**call, "arguments": {"panel": "east", "x": 1}}, True),
        ("second_allowed_value", both, {**call, "arguments": {"panel": "west"}}, True),
        ("allowed_integer_and_boolean", typed, {**call, "arguments": {"level": 2, "dry_run": True}}, True),
        ("another_tool", [entry()], {**call, "tool": "sim.move", "arguments": {}}, False),
        ("another_connector", [entry()], {**call, "connector": "other", "arguments": {}}, False),
        ("tool_in_another_case", [entry()], {**call, "tool": "SIM.inspect", "arguments": {}}, False),
        ("tool_with_a_space", [entry()], {**call, "tool": "sim.inspect ", "arguments": {}}, False),
        ("connector_null", [entry()], {**call, "connector": None, "arguments": {}}, False),
        ("value_not_allowed", east, {**call, "arguments": {"panel": "west"}}, False),
        ("value_in_another_case", east, {**call, "arguments": {"panel": "East"}}, False),
        ("value_in_a_list", east, {**call, "arguments": {"panel": ["east"]}}, False),
        ("limited_argument_missing", east, {**call, "arguments": {}}, False),
        ("limited_argument_null", east, {**call, "arguments": {"panel": None}}, False),
        ("limited_argument_under_another_name", east, {**call, "arguments": {"Panel": "east"}}, False),
        ("limited_argument_twice_by_case", east, {**call, "arguments": {"panel": "east", "PANEL": "west"}}, False),
        ("same_value_twice_by_case", east, {**call, "arguments": {"panel": "east", "Panel": "east"}}, False),
        ("limited_argument_twice_by_long_s", [entry(status=["on"])],
         {**call, "arguments": {"status": "on", "\u017ftatus": "off"}}, False),
        ("limited_argument_twice_by_kelvin_sign", [entry(kind=["a"])],
         {**call, "arguments": {"kind": "a", "\u212aind": "b"}}, False),
        ("unlimited_arguments_that_differ_by_case", east, {**call, "arguments": {"panel": "east", "x": 1, "X": 2}}, True),
        ("no_argument_limits_and_names_that_differ_by_case", [entry()], {**call, "arguments": {"x": 1, "X": 2}}, True),
        ("integer_written_as_a_fraction", typed, {**call, "arguments": {"level": 1.0, "dry_run": True}}, False),
        ("limited_argument_nested", east, {**call, "arguments": {"target": {"panel": "east"}}}, False),
        ("arguments_null", east, {**call, "arguments": None}, False),
        ("arguments_list", east, {**call, "arguments": ["east"]}, False),
        ("true_is_not_one", typed, {**call, "arguments": {"level": True, "dry_run": True}}, False),
        ("one_is_not_true", typed, {**call, "arguments": {"level": 1, "dry_run": 1}}, False),
        ("text_is_not_a_number", typed, {**call, "arguments": {"level": "1", "dry_run": True}}, False),
        ("one_limited_argument_of_two", typed, {**call, "arguments": {"level": 1}}, False),
        ("start_of_range", sample, {**call, "arguments": {"sample": 1}}, True),
        ("end_of_range", sample, {**call, "arguments": {"sample": 100}}, True),
        ("below_range", sample, {**call, "arguments": {"sample": 0}}, False),
        ("above_range", sample, {**call, "arguments": {"sample": 101}}, False),
        ("boolean_in_range", sample, {**call, "arguments": {"sample": True}}, False),
        ("text_in_range", sample, {**call, "arguments": {"sample": "1"}}, False),
        ("fraction_in_range", sample, {**call, "arguments": {"sample": 1.0}}, False),
        ("list_in_range", sample, {**call, "arguments": {"sample": [1, 2]}}, False),
        ("ranged_argument_missing", sample, {**call, "arguments": {}}, False),
        ("ranged_argument_twice_by_case", sample, {**call, "arguments": {"sample": 1, "Sample": 101}}, False),
        ("contract_met", pinned, {**call, "arguments": {}, "contract": contract()}, True),
        ("contract_and_limits_met", exact,
         {**call, "arguments": {"robot": "A", "panel": "west", "sample": 1}, "contract": contract()}, True),
        ("wrong_robot", exact,
         {**call, "arguments": {"robot": "B", "panel": "west", "sample": 1}, "contract": contract()}, False),
        ("wrong_panel", exact,
         {**call, "arguments": {"robot": "A", "panel": "east", "sample": 1}, "contract": contract()}, False),
        ("contract_not_established", pinned, {**call, "arguments": {}}, False),
        ("another_server", pinned, {**call, "arguments": {}, "contract": contract(destination_sha256="c" * 64)}, False),
        ("another_schema", pinned, {**call, "arguments": {}, "contract": contract(schema_sha256="c" * 64)}, False),
        ("no_contract_named", [entry()], {**call, "arguments": {}, "contract": contract()}, True),
    ]
    subsets = [
        ("same", east, east, True),
        ("fewer_tools", [entry()], [entry(), entry("sim.move")], True),
        ("fewer_values", east, both, True),
        ("same_values_in_another_order", [entry(panel=["west", "east"])], both, True),
        ("child_adds_an_argument_limit", east, [entry()], True),
        ("child_adds_a_second_argument_limit", [entry(panel=["east"], level=[1])], east, True),
        ("another_tool", [entry(), entry("sim.move")], [entry()], False),
        ("another_connector", [entry(connector="other")], [entry()], False),
        ("another_value", both, east, False),
        ("another_type_of_value", [entry(level=[True])], [entry(level=[1])], False),
        ("child_drops_the_argument_limit", [entry()], east, False),
        ("child_limits_another_argument", [entry(level=[1])], east, False),
        ("child_malformed", [], [entry()], False),
        ("parent_malformed", [entry()], [], False),
        ("child_null", None, [entry()], False),
        ("same_range", sample, sample, True),
        ("narrower_range", [{**entry(), "limits": [ranged("sample", 2, 99)]}], sample, True),
        ("range_starts_lower", [{**entry(), "limits": [ranged("sample", 0, 100)]}], sample, False),
        ("range_ends_higher", [{**entry(), "limits": [ranged("sample", 1, 101)]}], sample, False),
        ("values_inside_the_range", [entry(sample=[1, 100])], sample, True),
        ("a_value_outside_the_range", [entry(sample=[1, 101])], sample, False),
        ("a_boolean_against_the_range", [entry(sample=[True])], sample, False),
        ("range_covered_by_values", [{**entry(), "limits": [ranged("sample", 1, 2)]}], [entry(sample=[1, 2, 3])], True),
        ("range_not_covered_by_values", [{**entry(), "limits": [ranged("sample", 1, 3)]}], [entry(sample=[1, 3])], False),
        ("widest_range_against_values",
         [{**entry(), "limits": [ranged("sample", -(2**53) + 1, 2**53 - 1)]}], [entry(sample=[1])], False),
        ("child_drops_the_range", [entry()], sample, False),
        ("same_contract", pinned, pinned, True),
        ("child_adds_a_contract", pinned, [entry()], True),
        ("child_drops_the_contract", [entry()], pinned, False),
        ("child_names_another_server", [{**entry(), "contract": contract(destination_sha256="c" * 64)}], pinned, False),
        ("child_names_another_schema", [{**entry(), "contract": contract(schema_sha256="c" * 64)}], pinned, False),
    ]
    return {
        "description": "The tools limit in scope.constraints: which values are well formed, which calls a limit "
                       "allows, and when a child limit is no wider than its parent's.",
        "limits": [{"name": n, "tools": t, "valid": v} for n, t, v in limits],
        "calls": [{"name": n, "tools": t, "call": c, "allowed": a} for n, t, c, a in calls],
        "subsets": [{"name": n, "child": c, "parent": p, "narrower": s} for n, c, p, s in subsets],
    }


def render() -> str:
    return json.dumps(build(), indent=1, sort_keys=True) + "\n"


if __name__ == "__main__":
    VECTORS.write_text(render())
