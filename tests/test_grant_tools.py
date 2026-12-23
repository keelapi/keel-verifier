from __future__ import annotations

import json

import pytest

from keel_verifier.grant_tools import read_tool_limits, tool_call_allowed, tool_limits_subset
from tests import grant_tools_vectors as source

CASES = json.loads(source.VECTORS.read_text())


def test_committed_vectors_match_their_source():
    assert source.VECTORS.read_text() == source.render()


@pytest.mark.parametrize("case", CASES["limits"], ids=lambda case: case["name"])
def test_limit_shape(case):
    assert (read_tool_limits(case["tools"]) is not None) is case["valid"]


@pytest.mark.parametrize("case", CASES["calls"], ids=lambda case: case["name"])
def test_call(case):
    call = case["call"]
    limits = read_tool_limits(case["tools"])
    assert tool_call_allowed(limits, call["connector"], call["tool"], call["arguments"], call.get("contract")) is case["allowed"]


@pytest.mark.parametrize("case", CASES["subsets"], ids=lambda case: case["name"])
def test_subset(case):
    assert tool_limits_subset(case["child"], case["parent"]) is case["narrower"]
