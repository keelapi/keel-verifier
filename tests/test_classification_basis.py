"""keel.mcp_classification_basis.v1: strict version, closed schema, bounded lines.

The vectors are vendored byte-for-byte from keel-api
(tests/fixtures/classification_basis), which regenerates them from its builder.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from keel_verifier import classification_basis as cb
from keel_verifier.report_render import _classification_basis_lines

FIXTURES = Path(__file__).parent / "fixtures" / "classification_basis"


def _vector(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "name", ["keel-curated.json", "unclassified-review.json", "customer-described.json"]
)
def test_vectors_adjudicate(name):
    view = cb.adjudicate(_vector(name))
    lines = cb.statements(view)
    assert lines[-1].startswith("Spend rules: not evaluated for tool calls")
    assert any(line.startswith("Tool definition: as last listed at") for line in lines)
    for line in lines:
        assert "verified what" not in line.lower()


def test_unclassified_review_lines():
    lines = cb.statements(cb.adjudicate(_vector("unclassified-review.json")))
    assert lines[0] == "Tool classification: unclassified; nobody has said what this tool does."
    assert "Unknown-tool setting: review (setting revision 1); a person approved this call." in lines


def test_customer_described_lines_say_whose_word():
    lines = cb.statements(cb.adjudicate(_vector("customer-described.json")))
    assert lines[0].startswith("Tool classification: described by customer admin ")
    assert "taken on their word, Keel did not check what the tool does" in lines[0]
    assert "Assurance: customer policy decided on the admin's description." in lines
    assert any(line.startswith("Taken on someone's word:") for line in lines)


@pytest.mark.parametrize(
    "version", ["keel.mcp_classification_basis.v2", "keel.mcp_classification_basis.v0", None, 1]
)
def test_unknown_version_is_refused_not_reinterpreted(version):
    block = _vector("keel-curated.json")
    block["version"] = version
    with pytest.raises(cb.ClassificationBasisError) as exc:
        cb.adjudicate(block)
    assert exc.value.verdict == "unverifiable_scope"
    assert exc.value.reason_code == cb.REASON_VERSION_UNSUPPORTED


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.update(extra=True),
        lambda b: b["classification"].update(source="keel_verified_adapter"),
        lambda b: b["classification"].update(assurance="customer_policy"),
        lambda b: b.update(spend_rules="evaluated"),
        lambda b: b["classification"]["taken_on_word"].append("tool_effect_described_by_customer_admin"),
    ],
)
def test_malformed_known_version_is_disproved(mutate):
    block = copy.deepcopy(_vector("keel-curated.json"))
    mutate(block)
    with pytest.raises(cb.ClassificationBasisError) as exc:
        cb.adjudicate(block)
    assert exc.value.verdict == "disproved"


def test_not_an_object_is_disproved():
    with pytest.raises(cb.ClassificationBasisError) as exc:
        cb.adjudicate(["keel.mcp_classification_basis.v1"])
    assert exc.value.verdict == "disproved"


def test_report_lines_render_statements_and_boundaries():
    view = cb.adjudicate(_vector("unclassified-review.json")).as_dict()
    rendered = [line.text for line in _classification_basis_lines({"classification_basis": view})]
    assert rendered[0] == "  Tool classification: unclassified; nobody has said what this tool does."
    assert "    — does not establish: what the tool does" in rendered


def test_banned_phrases_are_refused():
    with pytest.raises(AssertionError):
        cb.assert_bounded(["This tool is covered."])
