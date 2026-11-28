"""Generate synthetic contract fixtures. Private test keys live only in this process."""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import runpy
import sys
from uuid import UUID

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from keel_verifier.canonical.permit_binding import (  # noqa: E402
    canonical_binding_payload_v7,
    canonical_resource_attributes_payload,
    compute_canonical_binding_hash,
)
from keel_verifier.verifier import (  # noqa: E402
    _artifact_ref_digest_for_body,
    _binding_key_id_from_public_key,
    _bundle_canonical_json_bytes,
    _content_hash,
    _public_key_fingerprint,
)

TENANT = str(UUID(int=1))
PROJECT = str(UUID(int=2))
PERMIT = str(UUID(int=3))
ISSUER = "https://tenant.example.invalid"
ISSUED = "2026-11-28T10:00:00Z"
REVIEWED = "2026-11-28T10:02:00Z"
METHOD = "keel.salted_sha256_jcs.v2"
PATH = "/approver/display_commitment"


def digest(value):
    return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def b64(data):
    return base64.b64encode(data).decode("ascii")


def key_row(key, purpose):
    public = b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    key_id = (
        _public_key_fingerprint
        if purpose == "export_signing"
        else _binding_key_id_from_public_key
    )(public)
    return {
        "key_id": key_id,
        "algorithm": "ed25519",
        "public_key": "ed25519:" + public,
        "purpose": purpose,
        "status": "active",
        "valid_from": ISSUED,
        "valid_to": None,
    }


def principal(key, subject):
    return (
        "hmac-sha256:"
        + hmac.digest(key, rfc8785.dumps([ISSUER, subject]), "sha256").hex()
    )


def commit(permit, approval, path, value):
    salt = base64.urlsafe_b64encode(os.urandom(24)).decode("ascii")
    material = {
        "profile": METHOD,
        "tenant_id": TENANT,
        "permit_id": permit,
        "approval_id": approval,
        "field_path": path,
        "salt": salt,
        "value": value,
    }
    commitment = {"method": METHOD, "digest": digest(material)}
    field = {
        "path": f"/approvals/{approval}{path}",
        "disposition": "opening",
        "opening": {"nonce": salt, "value": value},
    }
    return commitment, field


def make_decision(
    template,
    binding,
    tenant_key,
    permit=PERMIT,
    threshold=1,
    decision="allow",
    legacy=False,
    review_v2=False,
    requester_subject="fixture-requester",
    withheld=0,
    require_complete_view=False,
    final_request_hash=None,
):
    body = copy.deepcopy(template)
    # The verifier already bundles these immutable pins. No embedded copies needed.
    for pin in body["contract_pins"].values():
        if isinstance(pin, dict):
            pin.pop("content_base64", None)
    body.update(
        profile="keel.permit_exact/v4",
        profile_version=4,
        permit_id=permit,
        project_id=PROJECT,
        generated_at=REVIEWED,
        declared_claims=["permit.decision.v1"],
    )
    attrs = body["permit_decision"]["resource_attributes_json"]
    requester = principal(tenant_key, requester_subject)
    request_hash = body["authorization_facts"]["request_digest"]
    document = {
        "action": "payment.execute",
        "amount_minor": 5000,
        "currency": "USD",
        "recipient_reference_commitment": body["authorization_facts"][
            "recipient_reference_commitment"
        ],
    }
    if not legacy:
        requirement = {
            "threshold": threshold,
            "eligible": {
                "idp": "okta",
                "idp_issuer": ISSUER,
                "group": "group-fixture",
                "group_name": "Fixture approvers",
            },
            "auth": {"methods": ["okta_sso"], "mfa": "required", "hardware_key": False},
            "separation_of_duties": ["not_requester", "distinct_approvers"],
            "timeout": "PT15M",
            "review_document": "required",
        }
        required = {
            "quorum": threshold,
            "phishing_resistant": False,
            "hardware_key": False,
            "timestamp": False,
        }
        if review_v2:
            full_request = {
                "subject": {"type": "user", "id": requester_subject},
                "action": {"name": "payment.execute"},
                "resource": {
                    "type": "payment",
                    "id": "fixture-payment",
                    "attributes": document.copy(),
                },
            }
            attrs["full_request_hash"] = digest(full_request)
            attrs["review_withheld_count"] = withheld
            document.update(
                full_request_hash=attrs["full_request_hash"],
                final_request_hash=final_request_hash,
                material_facts=[
                    {"field_id": "amount_minor", "status": "shown"},
                    *[{"field_id": f"private_{n}", "status": "withheld"} for n in range(withheld)],
                ],
            )
            if require_complete_view:
                requirement["require_complete_view"] = True
        attrs.update(
            tenant_id=TENANT,
            requester_principal_id=requester,
            approval_requirement=requirement,
            reviewed_document_digest=digest(document),
            assurance_profile={"required_assurance": required, "provided_evidence": []},
        )
        terms = {
            "tenant_id": TENANT,
            "permit_id": permit,
            "request_fingerprint": request_hash,
            "reviewed_document_digest": attrs["reviewed_document_digest"],
        }
        if review_v2:
            terms.update(full_request_hash=attrs["full_request_hash"], final_request_hash=final_request_hash)
        attrs["review_transaction_digest"] = digest(terms)
    payload = canonical_binding_payload_v7(
        permit_id=permit,
        project_id=PROJECT,
        org_id=TENANT,
        parent_permit_id=None,
        decision=decision,
        reason="policy." + decision,
        provider="stripe",
        model="payment-intent",
        operation="payment.execute",
        action_name="payment.execute",
        request_fingerprint=request_hash,
        constraints={},
        routing={},
        policy_id="policy-fixture",
        policy_version="1",
        policy_snapshot_hash=digest({"policy": "fixture", "threshold": threshold}),
        issued_at=ISSUED,
        expires_at="2026-11-28T11:00:00Z",
        is_dry_run=False,
        binding_key_id=key_row(binding, "permit_binding_signing")["key_id"],
        final_request_hash=final_request_hash,
        authority_chain_digest=None,
        subject_type="user",
        subject_id=requester,
        resource_attributes_canonical_hash=canonical_resource_attributes_payload(attrs),
    )
    decision_hash = compute_canonical_binding_hash(payload)
    body["permit_decision"] = {
        "artifact_type": "permit_decision_binding",
        "artifact_version": "permit.decision.v1",
        "canonical_payload": payload,
        "resource_attributes_json": attrs,
        "binding_issued_at": ISSUED,
        "binding_canonical_hash": decision_hash,
        "binding_signature": "ed25519:"
        + b64(binding.sign(decision_hash.encode("ascii"))),
    }
    body["permit_receipt"]["action"]["resource_attributes_json"] = copy.deepcopy(attrs)
    body["decision_state"] = {"decision": decision, "status": "evaluated"}
    return body


def add_approval(
    body,
    binding,
    tenant_key,
    approval_id,
    group="group-fixture",
    subject="fixture-approver",
    nonce=None,
    challenge_issued_at=ISSUED,
):
    permit = body["permit_id"]
    core = body["permit_decision"]
    attrs = core["resource_attributes_json"]
    identity, opening = commit(permit, approval_id, PATH, "Fixture Approver")
    sid, _ = commit(
        permit, approval_id, "/sign_in/session_id_commitment", "session-fixture"
    )
    statement = {
        "version": "permit.idp_approval.v1",
        "issuer_key_id": core["canonical_payload"]["binding_key_id"],
        "tenant_id": TENANT,
        "permit_id": permit,
        "approval_id": approval_id,
        "permit_decision_hash": core["binding_canonical_hash"],
        "review_transaction_digest": attrs["review_transaction_digest"],
        "reviewed_document_digest": attrs["reviewed_document_digest"],
        "approver": {
            "principal_id": principal(tenant_key, subject),
            "idp_issuer": ISSUER,
            "display_commitment": identity,
        },
        "eligibility": {
            "group": group,
            "eligible": True,
            "source": "okta_groups_claim",
            "checked_at": REVIEWED,
        },
        "method": "okta_sso",
        "sign_in": {
            "auth_time": "2026-11-28T10:01:00Z",
            "amr": ["pwd", "mfa"],
            "acr": "urn:example:mfa",
            "id_token_digest": "sha256:" + hashlib.sha256(b"fixture-token").hexdigest(),
            "session_id_commitment": sid,
        },
        "decision": "approve",
        "signed_at": REVIEWED,
        "provenance": "Attested by Keel",
    }
    if nonce is not None:
        assert len(nonce) == 24
        statement.update(
            version="permit.idp_approval.v2",
            challenge_nonce_digest="sha256:" + hashlib.sha256(b"keel.review_challenge_nonce.v1\x00" + nonce).hexdigest(),
            challenge_issued_at=challenge_issued_at,
        )
    canonical_hash = digest(statement)
    statement.update(
        canonical_hash=canonical_hash,
        signature="ed25519:" + b64(binding.sign(canonical_hash.encode("ascii"))),
    )
    body["scope_evidence"].append(statement)
    return {
        "version": "keel.permit_selective_disclosure.v1",
        "permit_id": permit,
        "disclosure_id": "disclosure_" + approval_id,
        "audience": "authorized",
        "fact_profile_id": body["authorization_facts"]["fact_profile_id"],
        "reason": "Synthetic named export",
        "disclosed_at": REVIEWED,
        "fields": [opening],
    }


def export(body, key):
    body = copy.deepcopy(body)
    permit = body["permit_id"]
    path = "/v1/permits/" + permit + "/bundle"
    body["artifact_ref"] = {
        "schema_version": "artifact_ref.v1",
        "type": "decision_evidence",
        "id": permit,
        "urn": "urn:x-keel:artifact:decision_evidence:" + permit,
        "region": "us-west-1",
        "path": path,
        "canonical_url": "https://fixture.example.invalid" + path,
        "digest": _artifact_ref_digest_for_body(body),
    }
    signed = _content_hash(_bundle_canonical_json_bytes(body))
    row = key_row(key, "export_signing")
    return {
        "schema_version": "keel.evidence_bundle/v1",
        "body": body,
        "signature_envelope": {
            "content_hash": signed,
            "signature": b64(key.sign(signed.encode("ascii"))),
            "public_key_id": row["key_id"],
            "public_key": row["public_key"].removeprefix("ed25519:"),
            "tsa_receipts": [],
            "tsa_attempts": [],
        },
    }


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def generate(out):
    template = runpy.run_path(str(ROOT / "tests/test_permit_exact_v2.py"))["_body"]()
    binding, outer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    tenant_key = os.urandom(32)
    write(
        out / "key_manifest.json",
        {
            "keys": [
                key_row(binding, "permit_binding_signing"),
                key_row(outer, "export_signing"),
            ]
        },
    )

    def issue(**options):
        return make_decision(template, binding, tenant_key, **options)

    def case(name, bundle, verdict):
        write(out / name / "permit.json", bundle)
        write(
            out / name / "expected.json",
            {"verdict": verdict, "exit_code": int(verdict != "VERIFIED")},
        )

    approved = issue()
    opening = add_approval(approved, binding, tenant_key, str(UUID(int=10)))
    protected = export(approved, outer)
    case("verified", protected, "VERIFIED")
    case("incomplete", export(issue(), outer), "INCOMPLETE")
    tampered = copy.deepcopy(protected)
    tampered["body"]["scope_evidence"].clear()
    case("tampered", tampered, "TAMPERED")
    dual = issue(threshold=2)
    add_approval(dual, binding, tenant_key, str(UUID(int=11)))
    add_approval(dual, binding, tenant_key, str(UUID(int=12)))
    case("duplicate_principal", export(dual, outer), "UNSATISFIED")
    wrong_group = issue()
    add_approval(
        wrong_group, binding, tenant_key, str(UUID(int=13)), group="another-group"
    )
    case("wrong_group", export(wrong_group, outer), "UNSATISFIED")
    case(
        "untrusted_signer",
        export(approved, Ed25519PrivateKey.generate()),
        "UNTRUSTED SIGNER",
    )
    unknown = copy.deepcopy(approved)
    unknown.update(profile="keel.permit_exact/v999", profile_version=999)
    case("unsupported", export(unknown, outer), "UNSUPPORTED")
    case("legacy", export(issue(legacy=True), outer), "VERIFIED")
    case("deny", export(issue(decision="deny", threshold=0), outer), "VERIFIED")
    case("protected", protected, "VERIFIED")
    named = copy.deepcopy(approved)
    named["selective_disclosures"] = [opening]
    case("named", export(named, outer), "VERIFIED")
    write(out / "named" / "openings.json", [opening])
    wrong = copy.deepcopy(named)
    wrong["selective_disclosures"][0]["fields"][0]["opening"]["value"] = "Other fixture"
    case("wrong_opening", export(wrong, outer), "TAMPERED")
    other = issue(permit=str(UUID(int=4)))
    add_approval(other, binding, tenant_key, str(UUID(int=10)))
    other["selective_disclosures"] = [opening]
    case("copied_opening", export(other, outer), "TAMPERED")
    stripped = copy.deepcopy(protected)
    del stripped["signature_envelope"]
    del stripped["body"]["artifact_ref"]
    case("disclosure_deleted", stripped, "VERIFIED")


def generate_v2(out):
    """Rotate only the v2 cases and their public test keys in the shared manifest."""
    manifest_path = out / "key_manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    prior = out / "duplicate_nonce" / "permit.json"
    if prior.is_file():
        old = json.loads(prior.read_bytes())
        old_ids = {
            old["signature_envelope"]["public_key_id"],
            old["body"]["permit_decision"]["canonical_payload"]["binding_key_id"],
        }
        manifest["keys"] = [key for key in manifest["keys"] if key["key_id"] not in old_ids]
    binding, outer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    manifest["keys"].extend(
        [key_row(binding, "permit_binding_signing"), key_row(outer, "export_signing")]
    )
    template = runpy.run_path(str(ROOT / "tests/test_permit_exact_v2.py"))["_body"]()
    tenant_key = os.urandom(32)

    def decision(**kwargs):
        return make_decision(template, binding, tenant_key, review_v2=True, **kwargs)

    def save(name, body, verdict, reason):
        write(out / name / "permit.json", export(body, outer))
        write(
            out / name / "expected.json",
            {"verdict": verdict, "reason_code": reason, "exit_code": 1},
        )

    source = decision()
    add_approval(source, binding, tenant_key, str(UUID(int=50)), nonce=os.urandom(24))
    for name, target in (
        ("approval_moved", decision(permit=str(UUID(int=4)))),
        ("requester_changed", decision(requester_subject="other-fixture-requester")),
    ):
        target["scope_evidence"] = copy.deepcopy(source["scope_evidence"])
        save(name, target, "TAMPERED", "APPROVAL_BINDING")
    duplicate = decision(threshold=2)
    nonce = os.urandom(24)
    for n in (51, 52):
        add_approval(
            duplicate,
            binding,
            tenant_key,
            str(UUID(int=n)),
            subject=f"fixture-voter-{n}",
            nonce=nonce,
        )
    save("duplicate_nonce", duplicate, "UNSATISFIED", "APPROVAL_NONCE_REUSED")
    write(manifest_path, manifest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "tests/fixtures/evidence_contract_v1")
    parser.add_argument(
        "--v2-only", action="store_true", help="Preserve existing v1 cases and keys."
    )
    args = parser.parse_args()
    if not args.v2_only:
        generate(args.output)
    generate_v2(args.output)
