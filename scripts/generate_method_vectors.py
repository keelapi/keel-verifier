"""Generate the four Round 5 signed fixtures with process-local test keys."""

import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path
import runpy
import sys
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pytest import MonkeyPatch
import rfc8785

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts"), str(ROOT / "tests")]

import generate_evidence_contract_v1 as contract  # noqa: E402
from keel_verifier import verifier  # noqa: E402
from test_key_status_completeness_v1 import (  # noqa: E402
    _context,
    _full_key_id,
    _public_key,
    _sign_public_key_manifest,
)
from test_permit_co_signature_bundle_v1 import CO_SIGNER_ID, ORIGIN, Pack, _mint_assertion  # noqa: E402


def resign(body, key):
    core = body["permit_decision"]
    attrs = core["resource_attributes_json"]
    payload = core["canonical_payload"]
    payload["resource_attributes_canonical_hash"] = contract.canonical_resource_attributes_payload(
        attrs
    )
    decision_hash = contract.compute_canonical_binding_hash(payload)
    core.update(
        binding_canonical_hash=decision_hash,
        binding_signature="ed25519:" + contract.b64(key.sign(decision_hash.encode("ascii"))),
    )
    body["permit_receipt"]["action"]["resource_attributes_json"] = copy.deepcopy(attrs)
    return decision_hash


def issued(template, key, method, eligible):
    body = contract.make_decision(template, key, bytes(32))
    req = body["permit_decision"]["resource_attributes_json"]["approval_requirement"]
    req["eligible"] = eligible
    req["auth"] = {"methods": [method], "mfa": "optional", "hardware_key": False}
    req["separation_of_duties"] = []
    return body


def save(out, name, body, key, manifest, provenance):
    path = out / name
    contract.write(path / "permit.json", contract.export(body, key))
    contract.write(path / "key_manifest.json", manifest)
    contract.write(
        path / "expected.json", {"verdict": "VERIFIED", "exit_code": 0, "provenance": provenance}
    )


def sso(out, template, *, wrong_provider=False):
    binding, outer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    body = issued(
        template,
        binding,
        "entra_sso",
        {"idp": "entra", "idp_issuer": contract.ISSUER, "group": "group-fixture"},
    )
    resign(body, binding)
    contract.add_approval(body, binding, bytes(32), str(UUID(int=45)))
    row = body["scope_evidence"][-1]
    row["method"] = "okta_sso" if wrong_provider else "entra_sso"
    row["eligibility"]["source"] = "entra_groups_claim"
    signed_hash = contract.digest(
        {k: v for k, v in row.items() if k not in ("canonical_hash", "signature")}
    )
    row.update(
        canonical_hash=signed_hash,
        signature="ed25519:" + contract.b64(binding.sign(signed_hash.encode())),
    )
    save(
        out,
        "method_sso",
        body,
        outer,
        {
            "keys": [
                contract.key_row(binding, "permit_binding_signing"),
                contract.key_row(outer, "export_signing"),
            ]
        },
        "Attested by Keel",
    )


def credential(out, template, hardware, *, attested=True):
    name = "method_hardware" if hardware else "method_passkey"
    path = out / name
    path.mkdir(parents=True, exist_ok=True)
    method = "webauthn_hardware" if hardware else "webauthn_passkey"
    with MonkeyPatch.context() as mp:
        pack = Pack(path, mp)
    body = issued(template, pack.binding_private, method, {})
    attrs = body["permit_decision"]["resource_attributes_json"]
    attrs["approval_requirement"]["auth"]["hardware_key"] = hardware
    attrs["assurance_profile"]["required_assurance"].update(
        phishing_resistant=True,
        hardware_key=hardware,
    )
    rule = {
        **pack.requirement,
        "signer_set": [{"user_id": CO_SIGNER_ID}],
        "timeout_seconds": 900,
        "min_assurance": "hardware_attested" if hardware else "any",
    }
    entry = pack.manifest["keys"][0]
    entry["account_id"] = pack.manifest["account_id"] = contract.TENANT
    if hardware:
        rule["allowed_aaguids"] = [entry["aaguid"]]
        entry.update(
            attestation_format="packed",
            attestation_statement={"type": "synthetic reviewed packed statement"},
            backup_eligible=False,
            backup_state=False,
        )
        entry["metadata"]["attestation_verified_by_keel"] = attested
    manifest = pack.manifest
    manifest["computed_at"] = contract.REVIEWED
    manifest["manifest_hash"] = verifier._key_status_manifest_hash_from_payload(manifest)
    manifest["signature"] = contract.b64(
        pack.binding_private.sign(manifest["manifest_hash"].encode())
    )
    rule_digest = contract.digest(rule)
    attrs["permit_co_signature_requirement_v1"] = {
        "requirement": rule,
        "requirement_digest": rule_digest,
        "requirement_canonicalization": "rfc8785",
    }
    decision_hash = resign(body, pack.binding_private)
    member = pack._claim(decision_hash)
    member.update(permit_id=contract.PERMIT, signed_at=contract.REVIEWED)
    if hardware:
        member["assertion"] = _mint_assertion(
            pack.cosigner_private, challenge_hex=decision_hash, backup_eligible=False
        )
    body["scope_evidence"].append(
        {
            "version": "permit.review_webauthn.v1",
            "key_status_manifest": manifest,
            "co_signature_evidence": [
                {"claim": member, "allowed_origins": [ORIGIN], "require_user_verification": True},
            ],
            "co_signature_quorum_evidence": {
                "payload_type": "permit.co_signature.quorum_evidence.v1",
                "permit_id": contract.PERMIT,
                "permit_decision_canonical_hash": decision_hash,
                "requirement": rule,
                "requirement_digest": rule_digest,
                "requirement_canonicalization": "rfc8785",
                "eligible_co_signer_ids": [CO_SIGNER_ID],
                "co_signature_refs": [
                    {"co_signer_id": CO_SIGNER_ID, "claim_digest": contract.digest(member)}
                ],
            },
        }
    )
    trust = json.loads(pack.trust_root.read_bytes())
    pack.trust_root.unlink()
    save(out, name, body, pack.export_private, trust, "Signed by credential (WebAuthn)")


def operator(out, template):
    path = out / "method_operator_key"
    path.mkdir(parents=True, exist_ok=True)
    signer = str(UUID(int=52))
    key = Ed25519PrivateKey.generate()
    public = _public_key(key)
    key_id = _full_key_id(public)
    # The existing completeness test uses four scoped keys and a June test checkpoint.
    with MonkeyPatch.context() as mp:
        ctx = _context(
            path,
            mp,
            event_refs=[],
            scope_count=0,
            key_status="active",
            account_id=contract.TENANT,
            key_scope="operator",
            target_key_id=key_id,
            target_public=public,
        )
        ctx["trust_path"].unlink()
    with MonkeyPatch.context() as mp:
        mp.setattr(contract, "ISSUED", "2026-06-17T12:04:00Z")
        mp.setattr(contract, "REVIEWED", "2026-06-17T12:05:00Z")
        body = issued(template, ctx["permit_key"], "keel_operator_key", {"principal_id": signer})
        core = body["permit_decision"]
        core["canonical_payload"]["expires_at"] = "2026-06-17T12:15:00Z"
        decision_hash = resign(body, ctx["permit_key"])
        approval = {
            "payload_type": "permit.operator_approval.v1",
            "permit_id": contract.PERMIT,
            "issuer_signature_hash": hashlib.sha256(
                base64.b64decode(core["binding_signature"].removeprefix("ed25519:"))
            ).hexdigest(),
            "permit_canonical_hash": decision_hash,
            "operator_id": signer,
            "signed_at": "2026-06-17T12:05:00.000000Z",
        }
        signed = rfc8785.dumps(approval)
        body["scope_evidence"].append(
            {
                "version": "permit.operator_approval.v2",
                "permit": {
                    "permit_format_version": "v2",
                    "permit_id": contract.PERMIT,
                    "account_id": contract.TENANT,
                    "binding_version": "v7",
                    "issued_at": contract.ISSUED,
                    "expires_at": core["canonical_payload"]["expires_at"],
                    "issuer_signature_hash": approval["issuer_signature_hash"],
                    "permit_canonical_hash": decision_hash,
                    "operator_approval": {
                        "payload_type": approval["payload_type"],
                        "signer_id": signer,
                        "key_id": key_id,
                        "signed_at": approval["signed_at"],
                        "signed_payload_hash": hashlib.sha256(signed).hexdigest(),
                        "signature": contract.b64(key.sign(signed)),
                    },
                },
                "key_status_manifest": ctx["manifest"],
                "checkpoint_scope_state": ctx["sidecar"],
                "integrity_checkpoint": ctx["checkpoint"],
            }
        )
        entries = ctx["trust_entries"] + [
            {
                "key_id": key_id,
                "purpose": "operator",
                "public_key": public,
                "status": "active",
                "valid_from": contract.ISSUED,
                "account_id": contract.TENANT,
                "signer_id": signer,
            }
        ]
        trust = _sign_public_key_manifest(
            entries=entries, export_key=ctx["export_key"], export_key_id=ctx["export_key_id"]
        )
        save(
            out,
            "method_operator_key",
            body,
            ctx["export_key"],
            trust,
            "Keel's operator key · Attested by Keel",
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "tests/fixtures/evidence_contract_v1")
    out = parser.parse_args().output
    template = runpy.run_path(str(ROOT / "tests/test_permit_exact_v2.py"))["_body"]()
    sso(out, template)
    credential(out, template, False)
    credential(out, template, True)
    operator(out, template)
