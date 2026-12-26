"""Signed Permit binding v10 vectors (keel-api integration/offline-p5-proof's v10 layout).

Run ``python tests/permit_binding_v10_vectors.py`` to regenerate
``tests/vectors/permit_binding_v10/vectors.json``. The signing key is the standing-approval test
seed, so the bytes are reproducible. Each case is ``permit.decision.v1`` evidence with the verdict
and reason code the verifier must give, and the decision-context view it must show when supported.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
for path in (ROOT.parent, ROOT):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import standing_approval_vectors as sav  # noqa: E402
from keel_verifier.canonical import permit_binding  # noqa: E402

OUT = ROOT / "vectors" / "permit_binding_v10" / "vectors.json"
CORPUS = json.loads((ROOT / "vectors/decision_context/v2/corpus.json").read_text())
NOT_RECORDED = "Online binding verified. Decision context was not recorded."


def _context(vector_id: str, key_id: str) -> dict[str, Any]:
    [vector] = [v for v in CORPUS["vectors"] if v["id"] == vector_id]
    context = copy.deepcopy(vector["document"])
    if context.get("authority", {}).get("kind") == "keel_decision_signature":
        context["authority"]["key_id"] = key_id
    return context


def _fields(**overrides: Any) -> dict[str, Any]:
    fields = sav.builder_fields("v7", reason="policy_allow")
    fields.update(overrides)
    return fields


def _sign(payload: dict[str, Any]) -> dict[str, Any]:
    evidence = sav.sign_payload(payload)
    if payload["binding_version"] in {"v9", "v10", "v11"}:
        evidence["resource_attributes_json"] = copy.deepcopy(sav.RESOURCE_ATTRIBUTES)
    return evidence


def _v10(context_id: str = "online-v10-allow", *, change=None, **fields: Any) -> dict[str, Any]:
    base = _fields(**fields)
    key_id = base["binding_key_id"]
    payload = permit_binding.canonical_binding_payload_v10(
        decision_context=_context(context_id, key_id), **base)
    if change is not None:
        change(payload)
    return _sign(payload)


def _case(name, note, evidence, verdict, reason, context=None):
    case = {"name": name, "note": note, "evidence": evidence,
            "expected": {"verdict": verdict, "reason_code": reason}}
    if context is not None:
        case["expected"]["decision_context"] = context
    return case


def build() -> dict[str, Any]:
    supported = ("supported", "PERMIT_DECISION_SUPPORTED")
    schema = ("disproved", "PERMIT_DECISION_SCHEMA_INVALID")

    def put(field, value):
        return lambda payload: payload.__setitem__(field, value)

    def nested(path, value):
        def change(payload):
            target = payload
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = value
        return change

    legacy_v9 = sav.sign_payload(permit_binding.canonical_binding_payload_v9(
        exact_action={"tool": "records.read", "tool_version": None, "schema_digest": None, "target": None,
                      "arguments_commitment": None},
        **_fields()))
    legacy_v9["resource_attributes_json"] = copy.deepcopy(sav.RESOURCE_ATTRIBUTES)
    unknown = _v10(change=put("binding_version", "v99"))
    return {
        "note": "Permit binding v10: every v7 field, exact_action (v9 envelope or null), "
                "standing_approval_version_id and terms_digest (both set or both null), and a "
                "keel.permit_decision_context.v2 block (online, record_purpose authorization, authority the "
                "enclosing Permit's binding key) at the top level of the canonical payload. RFC 8785 bytes. "
                "Legacy v1-v9 carry no block: the view says the context was not recorded.",
        "public_key": sav.signing_key()[1],
        "cases": [
            _case("v10_allow", "online allow within policy", _v10(), *supported, "recorded"),
            _case("v10_deny", "online deny", _v10("online-deny", decision="deny", reason="policy_deny"),
                  *supported, "recorded"),
            _case("v10_reviewed_allow", "reviewed allow: the block keeps disposition review",
                  _v10("online-reviewed-allow"), *supported, "recorded"),
            _case("v10_exact_action", "v10 with an exact action envelope",
                  _v10(exact_action={"tool": "records.read", "tool_version": "1", "schema_digest": None,
                                     "target": None, "arguments_commitment": None}), *supported, "recorded"),
            _case("legacy_v9", "a valid v9 binding has no context block", legacy_v9, *supported, "not_recorded"),
            _case("v10_offline_context", "an offline observation block cannot sit in an online binding",
                  _v10(change=put("decision_context", _context("offline-allow", ""))), *schema),
            _case("v10_context_names_another_key", "the block's authority names another key",
                  _v10(change=nested(("decision_context", "authority", "key_id"), "0000000000000000")), *schema),
            _case("v10_context_in_constraints", "v10 carries the block at the top level only",
                  _v10(change=put("constraints", {"decision_context": {"mode": "online"}})), *schema),
            _case("v10_context_link_down_since", "v2 has no link_down_since",
                  _v10(change=nested(("decision_context", "connection", "link_down_since"),
                                     "2026-12-17T08:00:00Z")), *schema),
            _case("v10_disposition_contradicts_decision", "a deny block on an allow binding",
                  _v10("online-deny"), *schema),
            _case("v10_standing_approval_half_set", "terms_digest without standing_approval_version_id",
                  _v10(change=put("terms_digest", "sha256:" + "a" * 64)), *schema),
            _case("v10_without_context_field", "the decision_context field is missing",
                  _v10(change=lambda payload: payload.pop("decision_context")),
                  "insufficient_evidence", "PERMIT_DECISION_EVIDENCE_MISSING"),
            _case("unknown_binding_version", "an unknown version is unsupported, never read as v1",
                  unknown, "unverifiable_scope", "PERMIT_DECISION_UNSUPPORTED_BINDING_VERSION"),
        ],
    }


def render() -> bytes:
    return (json.dumps(build(), indent=2, sort_keys=True) + "\n").encode()


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(render())
    print(OUT, hashlib.sha256(OUT.read_bytes()).hexdigest())
