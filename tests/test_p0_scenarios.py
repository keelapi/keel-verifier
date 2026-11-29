"""Section 9 acceptance through the public CLI. API fixtures use mocked providers."""

import copy
import json
import os
from pathlib import Path
import runpy
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import jsonschema
import pytest

from keel_verifier.cli import main
from scripts import generate_evidence_contract_v1 as contract

TESTS = Path(__file__).parent
NATIVE = TESTS / "fixtures/p0_scenarios"
FROZEN = TESTS / "fixtures/evidence_contract_v1"
PTX = TESTS.parent / "keel_verifier/data/permit_to_x"


def verify(capsys, directory, verdict="VERIFIED", *options, manifest=None):
    trust = manifest or directory / "key_manifest.json"
    args = ["export", str(directory / "permit.json"), "--key-manifest", str(trust), *options]
    status = main([*args, "--json"])
    report = json.loads(capsys.readouterr().out)
    assert (status, report["verdict"]) == (0 if verdict == "VERIFIED" else 1, verdict), report.get(
        "error"
    )
    assert report["exit_code"] == status
    assert main(args) == status
    rendered = capsys.readouterr().out
    assert all(label in rendered for label in ("Approval ", "Execution ", "Boundary "))
    return report["artifact"], rendered


@pytest.fixture(scope="module")
def factories():
    return runpy.run_path(str(TESTS / "test_permit_exact_v2.py"))


def scenario_template(factories, family):
    if family == "refund":
        template = factories["_refund_claim_body"]()
        template["semantic_binding"]["non_authorizing_presentation_profile_id"] = (
            "permit_to_refund_payment.r1"
        )
        factories["_replace_authorization_facts"](template, template["authorization_facts"])
        return template
    if family == "text":
        source = factories["_generate_claim_body"]()
        return factories["_v4_body"](
            semantic_id="keel.action.generate_text.v1",
            fact_profile_id="keel.facts.generate_text_exact.v1",
            facts=source["authorization_facts"],
            action_name="ai.generate",
            operation="generate.text",
            governed_surface="model_provider",
            presentation_profile_id="permit_to_generate_text.r2",
        )
    corpus, action, builder = {
        "delete": ("v2", "database.rows.delete.v1", "_database_body_from_vector"),
        "deploy": ("v5", "deployment.commit.deploy.v1", "_release_body_from_vector"),
    }[family]
    fixtures = json.loads((PTX / f"test_vectors/consequence_registry/{corpus}.json").read_bytes())
    return factories[builder](
        next(vector for vector in fixtures["vectors"] if vector["id"] == action)
    )


def issue(
    directory,
    factories,
    family,
    *,
    choice="allow",
    approvals=0,
    dry_run=False,
    standing=False,
    rejected_dispatch=False,
):
    """Build an exact pack with the published type-specific facts and fresh test signatures."""
    body = scenario_template(factories, family)
    binding = Ed25519PrivateKey.generate()
    exporter = Ed25519PrivateKey.generate()
    tenant_key = os.urandom(32)
    common = contract.make_decision(
        factories["_body"](),
        binding,
        tenant_key,
        threshold=approvals,
        decision="deny" if choice == "throttle" else choice,
    )
    core = common["permit_decision"]
    signed = core["canonical_payload"]
    attrs = body["permit_decision"]["resource_attributes_json"]
    facts = body["authorization_facts"]
    if "expires_at" in facts:
        facts["expires_at"] = signed["expires_at"]
        factories["_replace_authorization_facts"](body, facts)
    if "preflight_observed_at" in facts:
        facts.update(
            preflight_observed_at=contract.ISSUED, preflight_expires_at="2026-11-28T10:05:00Z"
        )
        factories["_replace_authorization_facts"](body, facts)
    semantic = body["semantic_binding"]
    for field in (
        "tenant_id",
        "approval_requirement",
        "assurance_profile",
        "requester_principal_id",
    ):
        attrs[field] = core["resource_attributes_json"][field]
    document = {"action": semantic["action_name"], "facts": facts}
    attrs["reviewed_document_digest"] = contract.digest(document)
    request = facts.get("request_digest") or contract.digest(document)
    attrs["review_transaction_digest"] = contract.digest(
        {
            "tenant_id": contract.TENANT,
            "permit_id": contract.PERMIT,
            "request_fingerprint": request,
            "reviewed_document_digest": attrs["reviewed_document_digest"],
        }
    )
    signed.update(
        action_name=semantic["action_name"],
        operation=semantic["operation"],
        provider=semantic["governed_surface"],
        model=family,
        request_fingerprint=request,
        is_dry_run=dry_run,
        resource_attributes_canonical_hash=contract.canonical_resource_attributes_payload(attrs),
    )
    signed["constraints"] = body["permit_decision"]["canonical_payload"].get("constraints", {})
    if family == "text":
        signed.update(provider=facts["provider"], model=facts["model"])
    if choice == "throttle":
        signed["reason"] = "budget.rate_limit_throttled"
    if standing:
        examples = runpy.run_path(str(TESTS / "standing_approval_vectors.py"))
        block = examples["receipt_block"]()
        signed.update(
            binding_version="v8",
            reason=examples["STANDING_APPROVAL_COVERED_REASON"],
            standing_approval_version_id=block["standing_approval_version_id"],
            terms_digest=block["terms_digest"],
        )
        body["permit_receipt"]["standing_approval"] = block
    binding_hash = contract.compute_canonical_binding_hash(signed)
    core.update(
        resource_attributes_json=attrs,
        binding_canonical_hash=binding_hash,
        binding_signature="ed25519:" + contract.b64(binding.sign(binding_hash.encode("ascii"))),
    )
    body.update(
        profile="keel.permit_exact/v4",
        profile_version=4,
        generated_at=contract.REVIEWED,
        project_id=contract.PROJECT,
        permit_id=contract.PERMIT,
        permit_decision=core,
        decision_state=common["decision_state"],
        declared_claims=["permit.decision.v1", "permit.type.v1"]
        + [
            name
            for name in body["declared_claims"]
            if name
            in ("permit.generate_text_exact_request.v1", "permit.refund_original_payment_bound.v1")
        ],
    )
    body["permit_receipt"]["action"]["resource_attributes_json"] = copy.deepcopy(attrs)
    for pin in body["contract_pins"].values():
        if isinstance(pin, dict):
            pin.pop("content_base64", None)
    for number in range(approvals):
        contract.add_approval(
            body,
            binding,
            tenant_key,
            str(UUID(int=10 + number)),
            subject=f"fixture-approver-{number}",
        )
    if rejected_dispatch:
        source = json.loads((NATIVE / "refund/permit.json").read_bytes())["body"][
            "provider_receipts"
        ][0]
        receipt = {
            **source,
            "permit_id": contract.PERMIT,
            "project_id": contract.PROJECT,
            "semantic_id": semantic["semantic_id"],
            "operation": semantic["operation"],
            "exact_request_digest": request,
            "state": "rejected",
            "provider_http_status": 422,
            "observed_at": contract.REVIEWED,
            "evidence_digest": contract.digest({"status": 422}),
        }
        body["provider_receipts"] = [receipt]
        body["permit_receipt"]["timestamps"] = {"first_dispatch_at": contract.REVIEWED}
        body["declared_claims"].append("provider.receipt_state.v1")
    contract.write(directory / "permit.json", contract.export(body, exporter))
    contract.write(
        directory / "key_manifest.json",
        {
            "keys": [
                contract.key_row(binding, "permit_binding_signing"),
                contract.key_row(exporter, "export_signing"),
            ]
        },
    )
    return directory


def test_api_okta_privileged_grant_and_approved_without_dispatch(capsys):
    artifact, text = verify(capsys, NATIVE / "privileged_grant")
    evidence = artifact["permit_evidence"]
    assert (
        artifact["permit"]["semantic_binding"]["semantic_id"]
        == "keel.action.identity_group_access_grant.v1"
    )
    assert evidence["decision"]["decision"] == "allow"
    assert evidence["requirement"]["threshold"] == evidence["quorum"] == 1
    assert evidence["approvals"][0]["method"] == "okta_sso"
    assert "Decision   ALLOW · identity.group_access.grant" in text
    assert "  Account  " in text
    assert "Group membership · observed before → expected after  no → yes" in text
    assert "Okta SSO" in text and "okta_sso" not in text
    assert "Group class · observed before  privileged" in text
    assert "Group size · expected after" in text
    assert evidence["execution"]["recorded_dispatch"] is False
    assert "No dispatch recorded" in text and "Attested by Keel" in text


def test_api_refund_without_approval(capsys):
    artifact, text = verify(capsys, NATIVE / "refund")
    evidence = artifact["permit_evidence"]
    assert artifact["permit"]["semantic_binding"]["semantic_id"] == "keel.action.payment_refund.v2"
    assert evidence["requirement"]["threshold"] == evidence["quorum"] == 0
    assert evidence["execution"]["recorded_dispatch"]
    assert evidence["execution"]["provider_states"] == ["accepted"]
    assert "not required by policy" in text and "reported by Keel" in text


@pytest.mark.parametrize(
    ("family", "n", "acronym"), [("refund", 1, "AI-PTRP"), ("delete", 2, "AI-PTDDR")]
)
def test_required_transaction_approvals(capsys, tmp_path, factories, family, n, acronym):
    artifact, text = verify(capsys, issue(tmp_path, factories, family, approvals=n))
    evidence = artifact["permit_evidence"]
    assert text.startswith(acronym)
    assert evidence["quorum"] == evidence["requirement"]["threshold"] == n
    assert len({a["principal_id"] for a in evidence["approvals"]}) == n
    assert "distinct_approvers" in evidence["requirement"]["separation_of_duties"]
    assert evidence["execution"]["recorded_dispatch"] is False


@pytest.mark.parametrize(("family", "decision"), [("deploy", "deny"), ("text", "throttle")])
def test_refusal_without_dispatch(capsys, tmp_path, factories, family, decision):
    artifact, text = verify(capsys, issue(tmp_path, factories, family, choice=decision))
    expected = "deny" if decision == "throttle" else decision
    assert artifact["permit_evidence"]["decision"]["decision"] == expected
    if decision == "throttle":
        assert artifact["permit_evidence"]["decision"]["reason"] == "budget.rate_limit_throttled"
        assert "budget.rate_limit_throttled" in text
    assert artifact["permit_evidence"]["execution"]["recorded_dispatch"] is False
    assert f"Decision   {expected.upper()}" in text
    assert "No dispatch recorded" in text
    if family == "deploy":
        assert text.startswith("AI-PTDEC")


def test_standing_approval_is_preapproved(capsys, tmp_path, factories):
    artifact, text = verify(capsys, issue(tmp_path, factories, "refund", standing=True))
    assert artifact["permit"]["standing_approval"]
    assert "covered by standing approval" in text and "no per-action human review" in text
    assert not artifact["permit_evidence"]["approvals"]


def test_dispatch_followed_by_provider_failure(capsys, tmp_path, factories):
    artifact, text = verify(capsys, issue(tmp_path, factories, "refund", rejected_dispatch=True))
    execution = artifact["permit_evidence"]["execution"]
    assert execution["recorded_dispatch"] and execution["within_validity"]
    assert execution["provider_states"] == ["rejected"]
    assert "Provider state reported by Keel  rejected" in text


def test_sandbox_and_core_only(capsys, tmp_path, factories):
    directory = issue(tmp_path, factories, "text", dry_run=True)
    _, rendered = verify(capsys, directory)
    assert "Sandbox / dry run" in rendered
    assert "Change " not in rendered  # This model-action profile declares no change fields.
    artifact, core = verify(capsys, directory, "VERIFIED", "--core-only")
    assert artifact["permit_evidence"]["decision"]["is_dry_run"] is True
    assert "Outside the signed decision" in core and "File signature verified" not in core


def test_legacy_and_post_signature_tampering(capsys):
    _, text = verify(capsys, FROZEN / "legacy", manifest=FROZEN / "key_manifest.json")
    assert "approval requirement: not established for this permit version" in text
    _, text = verify(capsys, FROZEN / "tampered", "TAMPERED", manifest=FROZEN / "key_manifest.json")
    assert "TAMPERED" in text


def test_registry_schema_and_all_registered_types():
    registry = json.loads((PTX / "presentation_registry/v26.json").read_bytes())
    schema = json.loads((PTX / "presentation_registry/v26.schema.json").read_bytes())
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.validate(registry, schema)
    selectors = json.loads(
        (
            PTX
            / "semantic_registry"
            / (registry["semantic_registry_version"].split(".")[-1] + ".json")
        ).read_bytes()
    )
    registered = {item["semantic_id"] for item in registry["profiles"]}
    assert {item["semantic_id"] for item in selectors["entries"]} <= registered
