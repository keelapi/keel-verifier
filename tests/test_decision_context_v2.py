"""keel-permit's permit-decision-context-v2 golden vectors (keel-permit 7c9b4b4)."""

import hashlib
import json
from pathlib import Path

import pytest

from keel_verifier import decision_context

CORPUS = json.loads((Path(__file__).parent / "vectors/decision_context/v2/corpus.json").read_text())
SCHEMA = Path(decision_context.__file__).with_name("data") / "permit-decision-context-v2.schema.json"


def test_bundled_schema_is_the_published_one():
    digest = hashlib.sha256(SCHEMA.read_bytes()).hexdigest()
    assert digest == "20ad36a40137be92431ebb7dabee8b53e3294383b830827869236a9448a21808"


@pytest.mark.parametrize("vector", CORPUS["vectors"], ids=lambda vector: vector["id"])
def test_corpus(vector):
    document = vector["document"]
    if vector["expected"] == "not_recorded":
        assert document is None
        assert decision_context.context_version(document) is None
        assert decision_context.NOT_RECORDED == "Online binding verified. Decision context was not recorded."
    elif vector["schema"] == "permit-decision-context-v1":
        # A v1 block keeps its v1 decoder and never reads as v2.
        assert decision_context.context_version(document) == "v1"
        assert not decision_context.valid_context_v2(document)
    elif vector["expected"] == "valid":
        assert decision_context.context_version(document) == "v2"
        assert decision_context.valid_context_v2(document, mode=document["mode"])
        other = "offline" if document["mode"] == "online" else "online"
        assert not decision_context.valid_context_v2(document, mode=other)
        lines = decision_context.present_context_v2(document)
        assert lines and all(isinstance(line, str) and line for line in lines)
        if document["mode"] == "offline":
            assert lines[0].startswith("Decided by site enforcer ")
            assert "Reported by issuer" not in " ".join(lines)
    else:
        assert not decision_context.valid_context_v2(document)


def test_offline_allow_reads_as_a_site_decision_not_an_authorization():
    [vector] = [v for v in CORPUS["vectors"] if v["id"] == "offline-allow"]
    text = " ".join(decision_context.present_context_v2(vector["document"]))
    assert "Allowed by site under lease. Execution unchecked" in text
    assert "Environment reported by site" in text
    assert "authoriz" not in text.lower()
