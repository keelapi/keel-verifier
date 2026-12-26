"""The schema subset an offline site and Keel read the same way."""

from __future__ import annotations

import base64
import json
import time

import offline_schema_vectors
import pytest

from keel_verifier import inspection_offline, offline, offline_schema

CASES = json.loads(offline_schema_vectors.PATH.read_bytes())["cases"]


def _arguments(case) -> str:
    return '{"v":' + "[" * case["nest"] + "]" * case["nest"] + "}" if "nest" in case else case["arguments"]


def test_the_case_file_is_what_the_builder_writes():
    assert offline_schema_vectors.PATH.read_bytes() == offline_schema_vectors.render()


@pytest.mark.parametrize("case", CASES, ids=[case["name"][:60] for case in CASES])
def test_shared_cases(case):
    policy = {"schemas": {"t": case["schema"]}, "model": ""}
    request = {"record": "t", "content": base64.b64encode(_arguments(case).encode()).decode()}
    assert (offline_schema.schema_refusal(case["schema"], top=True) is None) is case["supported"]
    assert offline._arguments_valid(policy, request) is case["conforms"]


def test_matching_does_not_backtrack():
    started = time.monotonic()
    for pattern in ("^(a+)+$", "^(a|a)*$", r"^(\w+\s?)*$", "^(a?){40}a{40}$"):
        assert not offline_schema.pattern_matches(pattern, "a" * 20_000 + "!")
    assert time.monotonic() - started < 20


def test_a_schema_nested_too_deep_is_refused_not_followed():
    schema = {"type": "string"}
    for _ in range(100_000):
        schema = {"type": "array", "items": schema}
    assert "too deep" in offline_schema.schema_refusal(schema)
    while schema:  # freeing it at once would recurse in C
        schema = schema.pop("items", None)


def test_the_rehearsal_replay_is_unchanged():
    schema = {"type": "string", "pattern": r"^\d+$"}
    assert inspection_offline.valid_schema("12\n", schema)
    assert not inspection_offline.valid_schema("12\n", schema, profile=inspection_offline.PRODUCT)
