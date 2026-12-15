"""Regression tests for the decision-record review (Dec 2026).

1. A grant proof's requested action must follow from the signed decision's
   action, not from the pack alone.
2. A delegated edge may not carry a negative remaining depth.
"""

from keel_verifier.decision_records import _authority_answer
from keel_verifier.verifier import _authority_chain_payload_for_edges, _authority_sha256_hex, _authority_rfc8785_bytes
from standing_approval_vectors import signing_key
import test_authority_chain_v1 as t


def _answer(*, depth_root, depth_leaf, action_name, requested_action):
    root_sk, root_pk, root_kid = t.keypair()
    ag_sk, ag_pk, ag_kid = t.keypair()
    validity = {"not_before": "2026-01-01T00:00:00Z", "not_after": "2026-12-31T00:00:00Z"}
    scope = {"action_verbs": ["execute"], "action_classes": ["llm.invoke"], "resources": {},
             "data_classes": ["prompt"], "constraints": {}}

    def edge(private_key, parent, delegator, delegate, key_id, depth, max_children, signed_at):
        return t._signed_authority_edge(private_key=private_key, payload={
            "edge_version": "authority_edge.v1", "org_id": "o", "project_id": "p",
            "parent_edge_digest": parent, "delegator": delegator, "delegate": delegate,
            "signing_key": {"key_id": key_id, "custody_tier": "org_key"}, "scope": scope,
            "budget_partition": None, "creation_policy": {"remaining_depth": depth, "max_children": max_children},
            "validity": validity, "policy_version": "pv", "signed_at": signed_at})

    root = edge(root_sk, None, {"principal_type": "user", "principal_id": "u"},
                {"principal_type": "agent", "principal_id": "a1"}, root_kid, depth_root, 1, "2026-06-01T00:00:00Z")
    leaf = edge(ag_sk, root["edge_digest"], {"principal_type": "agent", "principal_id": "a1"},
                {"principal_type": "agent", "principal_id": "a2"}, ag_kid, depth_leaf, 0, "2026-06-02T00:00:00Z")
    edges = [root, leaf]
    chain = _authority_chain_payload_for_edges(edges)
    keys = {"keys": [
        {"key_id": root_kid, "public_key": root_pk, "signer_id": "u", "valid_from": "2026-01-01T00:00:00Z", "custody_tier": "org_key"},
        {"key_id": ag_kid, "public_key": ag_pk, "signer_id": "a1", "valid_from": "2026-01-01T00:00:00Z", "custody_tier": "org_key"}],
        "project_id": "p", "action_class_map": {"execute": ["llm.invoke"]}}
    payload = {"permit_id": "x", "project_id": "p", "binding_version": "v9", "subject_type": "agent", "subject_id": "a2",
               "authority_chain_digest": _authority_sha256_hex(_authority_rfc8785_bytes(chain)),
               "issued_at": "2026-06-03T00:00:00Z", "action_name": action_name, "policy_version": "pv"}
    entry = {"authority_proof": {"permit_id": "x", "authority_chain_proofs": [
        {"claim": "permit.authority_chain.v1",
         "authority_chain": {"chain_version": "authority_chain.v1", "payload": chain},
         "authority_edges": edges, "required_pack_inputs": {"requested_action": requested_action}},
        {"claim": "authority.edge_revocation.v1", "edge_revoke_events": []}]}}
    _, public_key = signing_key()
    answer, _, _ = _authority_answer(entry, payload, {"grant_digest": leaf["edge_digest"], "chain": chain}, 1,
                                     authority_keys=keys, public_key=public_key)
    return answer


def test_grant_checked_against_the_signed_action():
    answer = _answer(depth_root=1, depth_leaf=0, action_name="execute",
                     requested_action={"kind": "execute", "permit_action_name": "execute"})
    assert answer["verdict"] == "verified"


def test_pack_cannot_substitute_the_action_the_grant_is_checked_against():
    answer = _answer(depth_root=1, depth_leaf=0, action_name="stripe.refund.create",
                     requested_action={"kind": "execute", "permit_action_name": "stripe.refund.create"})
    assert answer["verdict"] != "verified"


def test_pack_cannot_name_a_different_permit_action():
    answer = _answer(depth_root=1, depth_leaf=0, action_name="stripe.refund.create",
                     requested_action={"kind": "execute", "permit_action_name": "execute"})
    assert answer["verdict"] != "verified"


def test_negative_remaining_depth_is_not_verified():
    answer = _answer(depth_root=0, depth_leaf=-1, action_name="execute",
                     requested_action={"kind": "execute", "permit_action_name": "execute"})
    assert answer["verdict"] != "verified"


# --- Follow-up review (Dec 14) -------------------------------------------------

import base64 as _b64
import hashlib as _hashlib
import io as _io
import json as _json

import rfc8785 as _rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _Ed

from keel_verifier.cli import _print_human, main as _cli_main
from keel_verifier.decision_records import _approval
from keel_verifier.verifier import VerifyResult


def _signed_refusal(tmp_path, reason_code):
    signer = _Ed.from_private_bytes(bytes([42]) * 32)
    public = signer.public_key().public_bytes_raw()
    record = {
        "kind": "keel.decision_refusal.v1", "record_id": "r-1", "project_id": "p-1",
        "request_fingerprint": "ab" * 32, "reason_code": reason_code, "reason": "Refused.",
        "outcome_kind": "precondition", "outcome_kind_classifier_version": "1",
        "grants_authority": False, "signed_at": "2026-12-12T00:00:00+00:00",
        "key_id": _hashlib.sha256(public).hexdigest()[:16],
    }
    digest = "sha256:" + _hashlib.sha256(_rfc8785.dumps(record)).hexdigest()
    signature = _b64.b64encode(signer.sign(digest.encode("ascii"))).decode("ascii")
    path = tmp_path / "refusal.json"
    path.write_text(_json.dumps({"record": record, "digest": digest, "signature": f"ed25519:{signature}"}))
    return path, _b64.b64encode(public).decode("ascii")


def test_cli_top_line_states_a_signed_refusal(tmp_path, capsys):
    path, public_key = _signed_refusal(tmp_path, "rate_limited")
    assert _cli_main([str(path), "--public-key", public_key]) == 0
    first = capsys.readouterr().out.splitlines()[0]
    assert first == f"VERIFIED (signed refusal: rate_limited; grants no authority): {path}"


def test_cli_top_line_states_a_signed_deny_review_or_throttle_decision():
    cases = {
        ("deny", "policy.rule_matched"): "VERIFIED (signed refusal: deny): x.json",
        ("deny", "rate_limited"): "VERIFIED (signed refusal: throttle): x.json",
        ("challenge", "policy.review"): "VERIFIED (signed decision: review, not approved): x.json",
        ("allow", "policy.allowed"): "VERIFIED: x.json",
    }
    for (decision, reason), expected in cases.items():
        stream = _io.StringIO()
        result = VerifyResult(ok=True, artifact={"kind": "export", "permit": {"decision": decision, "reason": reason}})
        _print_human(result, "x.json", stream)
        assert stream.getvalue().splitlines()[0] == expected, decision


def test_standing_approval_is_not_satisfied_on_a_refusal():
    payload = {"permit_id": "x", "project_id": "p", "decision": "deny", "reason": "platform_safety_floor.standing_approval_covered"}
    answer, integrity = _approval({"approval": None}, {"canonical_payload": payload}, {}, lambda *_: None)
    assert answer["verdict"] == "not_covered"
    assert integrity is True
    payload["decision"] = "allow"
    answer, _ = _approval({"approval": None}, {"canonical_payload": payload}, {}, lambda *_: None)
    assert answer["verdict"] == "verified"


def test_mcp_permit_without_signed_exact_action_is_labelled_not_checkable():
    answer = _answer(depth_root=1, depth_leaf=0, action_name="mcp.tool.call",
                     requested_action={"kind": "mcp.tool.call", "permit_action_name": "mcp.tool.call",
                                       "tool_name": "files.read"})
    assert answer["verdict"] == "not_covered"
    assert answer["reason"] == "Authority not checkable: this permit predates the signed exact action."
