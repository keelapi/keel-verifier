"""Call budgets from the signed root grant to the signed ledger, and the released claim they leave alone."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest

import grant_budget_vectors as vectors
import offline_fixtures as fx
from conftest import as_trust_root
from keel_verifier import grant_budget, offline, verifier
from keel_verifier.authority_proof import adjudicate_authority_chain_proof_document
from keel_verifier.cli import main

FILE = json.loads(vectors.PATH.read_text(encoding="utf-8"))
CASES = {case["name"]: case for case in FILE["cases"]}


def _link(case, tmp_path):
    return grant_budget.verify_grant_ledger_link(
        case["document"], issuer_keys=fx.manifest()["keys"], key_manifest_source=as_trust_root(fx.write_manifest(tmp_path)),
        authority_keys=case["authority_keys"])


# --- budget.grant_ledger_link.v1 ----------------------------------------------


def test_vectors_are_reproducible():
    assert vectors.PATH.read_text(encoding="utf-8") == vectors.render()


@pytest.mark.parametrize("name", CASES)
def test_link_vectors(name, tmp_path):
    result = _link(CASES[name], tmp_path)
    claim = result["claims"][0]
    assert {"verdict": claim["verdict"], "reason_code": claim["reason_code"]} == CASES[name]["expected"], claim
    # The limits of the claim are stated whatever the verdict.
    assert claim["epistemic_state"] == grant_budget.LINK_LIMITS


def test_supported_link_names_who_approved_and_how_each_step_was_joined(tmp_path):
    chain = _link(CASES["valid_three_levels"], tmp_path)["chains"][0]
    assert chain["approved"] == {"usd_micros": 1_000_000, "calls": 100}
    assert chain["ledger_root"] == {"usd_micros": 1_000_000, "calls": 100, "allocation_id": fx.ROOT_ALLOCATION}
    assert chain["root_approver"] == {"principal_type": "user", "principal_id": fx.ORG_USER,
                                      "key_from": "authority_keys", "stated_custody": "org_key"}
    assert [link["allocation_id"] for link in chain["links"]] == [fx.SLICE, vectors.MIDDLE_SLICE, fx.ROOT_ALLOCATION]
    assert "lease_edge_digest_and_allocation_id" in chain["links"][0]["joined_by"]
    assert all("lease_edge_digest_and_allocation_id" not in link["joined_by"] for link in chain["links"][1:])

    keel = _link(CASES["valid_keel_custodied_service_principal_root"], tmp_path)["chains"][0]["root_approver"]
    assert (keel["principal_type"], keel["key_from"]) == ("service_principal", "keel_pinned_key")


def test_missing_parent_says_not_checked(tmp_path):
    for name in ("missing_parent", "historical_export_without_parent_grants"):
        assert "not checked" in _link(CASES[name], tmp_path)["claims"][0]["message"]


def test_keys_carried_by_the_export_are_never_used(tmp_path):
    case = deepcopy(CASES["customer_key_not_supplied"])
    case["document"]["authority_trust_root"] = case["document"]["authority_keys"] = vectors.authority_keys()
    assert _link(case, tmp_path)["claims"][0]["reason_code"] == "GRANT_SIGNER_UNVERIFIED"


@pytest.mark.parametrize("change, code", [
    ({"signer_id": vectors.OTHER}, "GRANT_SIGNATURE_INVALID"),
    ({"valid_from": "2027-06-01T00:00:00Z"}, "GRANT_SIGNATURE_INVALID"),
    ({"revoked_at": "2026-02-01T00:00:00Z"}, "GRANT_SIGNATURE_INVALID"),
    ({"compromised_at": "2026-02-01T00:00:00Z"}, "GRANT_SIGNATURE_INVALID"),
    ({"public_key_bytes": None}, "GRANT_SIGNER_UNVERIFIED"),
])
def test_customer_key_must_belong_to_the_giver_and_be_good_when_it_signed(change, code, tmp_path):
    case = {**CASES["valid_customer_signed_root"], "authority_keys": vectors.authority_keys(**change)}
    assert _link(case, tmp_path)["claims"][0]["reason_code"] == code


def test_authority_keys_of_another_project_are_not_used(tmp_path):
    case = {**CASES["valid_customer_signed_root"],
            "authority_keys": {**vectors.authority_keys(), "project_id": vectors.OTHER}}
    claim = _link(case, tmp_path)["claims"][0]
    assert (claim["verdict"], claim["reason_code"]) == ("insufficient_evidence", "AUTHORITY_KEYS_PROJECT_MISMATCH")


def test_grant_given_by_someone_other_than_the_holder_above_is_disproved(tmp_path):
    root = vectors.root_grant()
    case = {"document": vectors.document([root, vectors.leaf_grant(root, giver=vectors.OTHER)]),
            "authority_keys": vectors.authority_keys()}
    assert _link(case, tmp_path)["claims"][0]["reason_code"] == "GRANT_CHAIN_BROKEN"


@pytest.mark.parametrize("junk", [None, 7, "x", [], [None], [7], [{}], [{"payload": 3}], {"a": 1}])
def test_junk_never_crashes_or_passes(junk, tmp_path):
    for section in ("offline_leases", "offline_parent_grants", "budget_allocation_events",
                    "budget_partition_ledger_head"):
        case = deepcopy(CASES["valid_customer_signed_root"])
        case["document"][section] = junk
        assert _link(case, tmp_path)["claims"][0]["verdict"] != "supported", (section, junk)


def test_existing_offline_claims_read_the_new_section_as_before(tmp_path):
    """The added section changes nothing in ``keel-verify offline``, byte for byte."""

    bundle, journal, ledger = fx.closed_scenario()
    before = fx.export([bundle], [journal], ledger)
    after = {**deepcopy(before), "offline_parent_grants": [vectors.root_grant()]}
    source = str(fx.write_manifest(tmp_path))
    results = [json.dumps(offline.verify_offline_export(doc, issuer_keys=fx.manifest()["keys"],
                                                        key_manifest_source=as_trust_root(source)), sort_keys=True)
               for doc in (before, after)]
    assert results[0] == results[1]


@pytest.mark.parametrize("name, code", [("valid_customer_signed_root", 0), ("child_more_calls_than_parent", 1),
                                        ("missing_parent", 2)])
def test_link_command_exit_codes(name, code, tmp_path, capsys):
    export, keys = tmp_path / "export.json", tmp_path / "authority-keys.json"
    export.write_text(json.dumps(CASES[name]["document"]))
    keys.write_text(json.dumps(CASES[name]["authority_keys"]))
    assert main(["grant-ledger-link", str(export), "--expected-public-key", "ed25519:" + fx.public("issuer"),
                 "--authority-keys", str(keys)]) == code
    claim = json.loads(capsys.readouterr().out)["claims"][0]
    assert claim["name"] == "budget.grant_ledger_link.v1"
    assert claim["does_not_establish"]


def test_link_command_refuses_a_bad_key_file(tmp_path, capsys):
    export, keys = tmp_path / "export.json", tmp_path / "authority-keys.json"
    export.write_text(json.dumps(CASES["valid_customer_signed_root"]["document"]))
    keys.write_text("[]")
    assert main(["grant-ledger-link", str(export), "--expected-public-key", "ed25519:" + fx.public("issuer"),
                 "--authority-keys", str(keys)]) == 1
    assert "authority-keys" in json.loads(capsys.readouterr().out)["error"]


# --- authority.budget_attenuation.v1, beside the released permit.authority_chain.v1 ---


SCOPE = {"action_verbs": ["execute"], "action_classes": ["llm.invoke"], "resources": {}, "data_classes": [],
         "constraints": {}}


def _chain(parent, child):
    root = vectors.root_grant(parent, scope=SCOPE,
                              creation_policy={"may_delegate": True, "max_children": 1, "remaining_depth": 1})
    return [root, vectors.leaf_grant(root, child, scope=SCOPE)]


def _pack(parent, child):
    edges = _chain(parent, child)
    payload = verifier._authority_chain_payload_for_edges(edges)
    chain = {"payload": payload,
             "authority_chain_digest": verifier._authority_sha256_hex(verifier._authority_rfc8785_bytes(payload))}
    permit = {"permit_id": "p1", "binding_version": "v7", "subject_type": "agent", "subject_id": fx.HOLDER,
              "authority_chain_digest": chain["authority_chain_digest"], "policy_version": None}
    return {"permit_id": "p1", "chain_proof_status": "assembled", "authority_chain_proofs": [{
        "claim": "permit.authority_chain.v1", "authority_chain": chain, "authority_edges": edges,
        "required_pack_inputs": {"permit": permit, "resolution_time": fx.iso(fx.NOT_BEFORE),
                                 "requested_action": {"kind": "execute"}}}]}


def _authority_keys():
    """Both signers, as keel-api publishes them: the customer's key and Keel's record for the agent."""

    keys = vectors.authority_keys()
    keys["keys"].append({**keys["keys"][0], "signer_id": fx.ROOT_AGENT, "custody_tier": "keel_custodied",
                         "key_id": fx.custodied_id(principal_id=fx.ROOT_AGENT, principal_type="agent"),
                         "public_key_bytes": "ed25519:" + fx.public("issuer")})
    return keys


def _claims(pack, **options):
    result = adjudicate_authority_chain_proof_document(
        {"authority_chain_proofs": [pack]}, key_manifest_source=None, authority_trust_root=_authority_keys(),
        action_class_map={"execute": ["llm.invoke"]}, **options)
    return {claim["claim"]: claim for claim in result["packs"][0]["claims"]}


B = vectors.budget
V1, NEW = "permit.authority_chain.v1", "authority.budget_attenuation.v1"


@pytest.mark.parametrize("parent, child, v1, new", [
    # parent and child budgets, then what each claim says
    (B(10, 100), B(5, 50), "supported", "supported"),
    (B(10, 100), B(10, 100), "supported", "supported"),
    (B(10, None), B(5, 50), "supported", "supported"),
    (B(10, None), B(5, None), "supported", "supported"),
    (B(0, 100), B(0, 100), "supported", "supported"),
    (B(10, 100), B(0, 5), "supported", "supported"),
    (B(0, 100), B(1, 5), "disproved", "disproved"),
    (B(11, 100), B(12, 5), "disproved", "disproved"),
    # The gap: v1 does not compare calls, and its released verdict stays.
    (B(10, 100), B(5, 101), "supported", "disproved"),
    (B(10, 100), B(5, None), "supported", "disproved"),
    (B(10, 100), B(5, "50"), "supported", "disproved"),
    (B(10, 100), B(5, True), "supported", "disproved"),
    (B(10, 100), None, "supported", "disproved"),
    # These raised TypeError in v1. A verdict never existed, so a finding changes none.
    (B(10, 100), B(None, 50), "insufficient_evidence", "disproved"),
    (B(None, 100), B(5, 50), "insufficient_evidence", "disproved"),
    (B(None, 100), B(None, 50), "insufficient_evidence", "disproved"),
    (B(10, 100), B("5", 50), "insufficient_evidence", "disproved"),
    (None, None, "supported", "unverifiable_scope"),
])
def test_calls_are_compared_by_the_new_claim_and_v1_keeps_its_verdicts(parent, child, v1, new):
    claims = _claims(_pack(parent, child), check_budgets=True)
    assert (claims[V1]["verdict"], claims[NEW]["verdict"]) == (v1, new), claims


def test_the_new_claim_is_only_there_when_asked_for():
    pack = _pack(B(10, 100), B(5, 101))
    assert NEW not in _claims(pack)
    assert _claims(pack) == {name: claim for name, claim in _claims(pack, check_budgets=True).items() if name != NEW}


def test_unassembled_pack_is_not_checked_and_a_refusal_gets_no_claim():
    claims = _claims({"permit_id": "p", "chain_proof_status": "edge_payload_unavailable",
                      "authority_chain_proofs": []}, check_budgets=True)
    assert (claims[NEW]["verdict"], claims[NEW]["reason_code"]) == ("insufficient_evidence", "GRANT_CHAIN_MISSING")
    refusal = json.loads((Path(__file__).parent / "fixtures/authority_refusal/denial-pack.json").read_text())
    assert NEW not in _claims(refusal, check_budgets=True)


def test_attenuation_checks_the_chain_it_is_given():
    root, leaf = _chain(B(10, 100), B(5, 50))
    digests = [root["edge_digest"], leaf["edge_digest"]]
    keys = {"authority_keys": vectors.authority_keys(), "issuer_keys": fx.manifest()["keys"]}

    def code(edges, order, **options):
        return grant_budget.adjudicate_budget_attenuation(edges, order, **{**keys, **options}).reason_code

    assert code([root, leaf], digests) == "GRANT_BUDGETS_WITHIN_PARENTS"
    assert code([leaf], digests) == "GRANT_PARENTS_MISSING"
    assert code([leaf], digests[1:]) == "GRANT_PARENTS_MISSING"  # a chain that starts below the root
    assert code([root, leaf], digests, authority_keys=None) == "GRANT_SIGNER_UNVERIFIED"
    assert code(None, None) == "GRANT_CHAIN_MISSING"
    raised = deepcopy(leaf)
    raised["payload"]["budget_partition"]["allocated_calls"] = 100
    assert code([root, raised], digests) == "GRANT_DIGEST_MISMATCH"
    other = vectors.root_grant(B(10, 1000))
    assert code([other, leaf], [other["edge_digest"], leaf["edge_digest"]]) == "GRANT_CHAIN_BROKEN"
