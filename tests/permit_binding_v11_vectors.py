"""Signed Permit binding v11 vectors: v10's field set, and that a replay receipt is due.

Run ``python tests/permit_binding_v11_vectors.py`` to regenerate
``tests/vectors/permit_binding_v11/vectors.json``. The signing key is the standing-approval test
seed, so the bytes are reproducible.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
for path in (ROOT.parent, ROOT):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import permit_binding_v10_vectors as v10  # noqa: E402
import standing_approval_vectors as sav  # noqa: E402
from keel_verifier.canonical import permit_binding  # noqa: E402

OUT = ROOT / "vectors" / "permit_binding_v11" / "vectors.json"


def _v11(context_id: str | None = "online-v10-allow", *, change=None, **fields: Any) -> dict[str, Any]:
    base = v10._fields(**fields)
    context = None if context_id is None else v10._context(context_id, base["binding_key_id"])
    payload = permit_binding.canonical_binding_payload_v11(
        replay_receipt_due=True, decision_context=context, **base)
    if change is not None:
        change(payload)
    return v10._sign(payload)


def _unsigned(change) -> dict[str, Any]:
    """A signed v11 changed after it was signed, with its hash made to match again."""
    evidence = _v11()
    change(evidence["canonical_payload"])
    evidence["binding_canonical_hash"] = permit_binding.compute_canonical_binding_hash(
        evidence["canonical_payload"])
    return evidence


def build() -> dict[str, Any]:
    case = v10._case
    supported = ("supported", "PERMIT_DECISION_SUPPORTED")
    schema = ("disproved", "PERMIT_DECISION_SCHEMA_INVALID")
    missing = ("insufficient_evidence", "PERMIT_DECISION_EVIDENCE_MISSING")
    signature = ("disproved", "PERMIT_DECISION_SIGNATURE_INVALID")

    def put(field, value):
        return lambda payload: payload.__setitem__(field, value)

    def as_v10(payload):
        payload.pop("replay_receipt_due")
        payload["binding_version"] = "v10"

    return {
        "note": "Permit binding v11: every v10 field, plus replay_receipt_due, which is always true. "
                "decision_context is the v10 block, or null where Keel recorded none. RFC 8785 bytes.",
        "public_key": sav.signing_key()[1],
        "cases": [
            case("v11_allow", "with a decision context", _v11(), *supported, "recorded"),
            case("v11_deny", "online deny", _v11("online-deny", decision="deny", reason="policy_deny"),
                 *supported, "recorded"),
            case("v11_without_context", "decision_context is null", _v11(None), *supported, "not_recorded"),
            case("v11_standing_approval", "covered by a standing approval",
                 _v11(reason=sav.STANDING_APPROVAL_COVERED_REASON, **sav.V8_FIELDS), *supported, "recorded"),
            case("v11_receipt_not_due", "replay_receipt_due is false",
                 _v11(change=put("replay_receipt_due", False)), *schema),
            case("v11_receipt_due_is_one", "1 is not true", _v11(change=put("replay_receipt_due", 1)), *schema),
            case("v11_receipt_due_missing", "the field is missing",
                 _v11(change=lambda payload: payload.pop("replay_receipt_due")), *missing),
            case("v11_context_field_missing", "null is allowed, an absent field is not",
                 _v11(change=lambda payload: payload.pop("decision_context")), *missing),
            case("v11_context_empty", "an empty block is not null", _v11(change=put("decision_context", {})),
                 *schema),
            case("v11_context_names_another_key", "the block's authority names another key",
                 _v11(change=lambda payload: payload["decision_context"]["authority"].__setitem__(
                     "key_id", "0" * 16)), *schema),
            case("v11_context_in_constraints", "the block sits at the top level only",
                 _v11(None, change=put("constraints", {"decision_context": {"mode": "online"}})), *schema),
            case("v11_standing_approval_half_set", "terms_digest without standing_approval_version_id",
                 _v11(change=put("terms_digest", "sha256:" + "a" * 64)), *schema),
            case("v11_extra_field", "a field v11 does not have", _v11(change=put("receipt_id", "r1")), *schema),
            case("v10_with_receipt_due", "v10 does not have the field",
                 _v11(change=put("binding_version", "v10")), *schema),
            case("v11_restated_as_v10", "the statement was removed after signing", _unsigned(as_v10),
                 *signature),
            case("v11_context_removed", "the block was set to null after signing",
                 _unsigned(put("decision_context", None)), *signature),
            case("unknown_binding_version", "a later version is not read as v11",
                 _v11(change=put("binding_version", "v12")),
                 "unverifiable_scope", "PERMIT_DECISION_UNSUPPORTED_BINDING_VERSION"),
        ],
    }


def render() -> bytes:
    return (json.dumps(build(), indent=2, sort_keys=True) + "\n").encode()


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(render())
    print(OUT, hashlib.sha256(OUT.read_bytes()).hexdigest())
