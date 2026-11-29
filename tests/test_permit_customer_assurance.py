"""Public CLI checks with local policy keys, registered credentials and synthetic System Log events."""

import copy
import json
import os
from pathlib import Path
import runpy
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
import rfc8785

from keel_verifier import verifier
from keel_verifier.cli import main
from scripts import generate_evidence_contract_v1 as contract
from test_permit_co_signature_bundle_v1 import CO_SIGNER_ID, ORIGIN, Pack

TESTS = Path(__file__).parent


def make(
    tmp_path,
    monkeypatch,
    *,
    approvals=1,
    minimum=None,
    decision="allow",
    webauthn=True,
    wrong_link=False,
    wrong_group=False,
    policy=True,
    policy_fields=None,
):
    pack = Pack(tmp_path, monkeypatch)
    tenant_key = os.urandom(32)
    template = runpy.run_path(str(TESTS / "test_permit_exact_v2.py"))["_body"]()
    body = contract.make_decision(
        template,
        pack.binding_private,
        tenant_key,
        threshold=minimum or approvals,
        decision=decision,
    )
    core = body["permit_decision"]
    attrs = core["resource_attributes_json"]
    signed = core["canonical_payload"]
    requirement = pack.requirement
    if minimum:
        requirement["min_approvals"] = minimum
    requirement["signer_set"] = [{"group": "wrong-group" if wrong_group else "group-fixture"}]
    if webauthn:
        attrs["review_transaction_webauthn_requirement_v1"] = {
            "requirement": requirement,
            "requirement_canonicalization": "rfc8785",
            "requirement_digest": contract.digest(requirement),
        }
    customer = Ed25519PrivateKey.generate()
    customer_key = {
        "tenant_id": contract.TENANT,
        "key_id": "fixture-policy",
        "public_key": contract.key_row(customer, "export_signing")["public_key"],
    }
    if policy:
        statement = {
            "version": "permit.customer_policy_signature.v1",
            "tenant_id": contract.TENANT,
            "policy_id": signed["policy_id"],
            "policy_version": signed["policy_version"],
            "key_id": customer_key["key_id"],
            "policy_snapshot_hash": contract.digest({"kind": "customer fixture"}),
        }
        signed["policy_snapshot_hash"] = statement["policy_snapshot_hash"]
        signed.update(policy_fields or {})
        statement["signature"] = "ed25519:" + contract.b64(customer.sign(rfc8785.dumps(statement)))
        attrs["customer_policy_signature_digest"] = contract.digest(statement)
        body["scope_evidence"].append(statement)
    signed["resource_attributes_canonical_hash"] = contract.canonical_resource_attributes_payload(
        attrs
    )
    h = contract.compute_canonical_binding_hash(signed)
    core.update(
        binding_canonical_hash=h,
        binding_signature="ed25519:" + contract.b64(pack.binding_private.sign(h.encode())),
    )
    body["permit_receipt"]["action"]["resource_attributes_json"] = copy.deepcopy(attrs)
    records = []
    for index in range(approvals):
        approval = str(UUID(int=100 + index))
        disclosure = contract.add_approval(
            body, pack.binding_private, tenant_key, approval, subject=f"fixture-{index}"
        )
        row = body["scope_evidence"][-1]
        for field, value in [
            ("session_id", "synthetic-session"),
            ("transaction_id", "synthetic-transaction"),
        ]:
            name = field + "_commitment"
            commitment, opening = contract.commit(
                contract.PERMIT, approval, "/sign_in/" + name, value
            )
            row["sign_in"][name] = commitment
            disclosure["fields"].append(opening)
        digest = contract.digest(
            {k: v for k, v in row.items() if k not in {"canonical_hash", "signature"}}
        )
        row.update(
            canonical_hash=digest,
            signature="ed25519:" + contract.b64(pack.binding_private.sign(digest.encode())),
        )
        body.setdefault("selective_disclosures", []).append(disclosure)
        records.append(
            {
                "eventType": "user.session.start",
                "actor": {"type": "User", "id": "synthetic-actor"},
                "uuid": str(UUID(int=1234)),
                "outcome": {"result": "SUCCESS"},
                "authenticationContext": {"externalSessionId": "synthetic-session"},
                "transaction": {"id": "synthetic-transaction"},
            }
        )
    if webauthn:
        claim = pack._claim(h)
        claim.update(permit_id=contract.PERMIT, signed_at=contract.REVIEWED)
        manifest = pack.manifest
        manifest["account_id"] = manifest["keys"][0]["account_id"] = contract.TENANT
        manifest["keys"][0]["metadata"] = {
            "project_id": contract.PROJECT,
            "reviewer_principal_id": contract.principal(
                tenant_key, "other" if wrong_link else "fixture-0"
            ),
        }
        manifest["manifest_hash"] = verifier._key_status_manifest_hash_from_payload(manifest)
        manifest["signature"] = contract.b64(
            pack.binding_private.sign(manifest["manifest_hash"].encode())
        )
        body.update(
            key_status_manifest=manifest,
            co_signature_evidence=[
                {"claim": claim, "allowed_origins": [ORIGIN], "require_user_verification": True}
            ],
            co_signature_quorum_evidence={
                "payload_type": "permit.co_signature.quorum_evidence.v1",
                "permit_id": contract.PERMIT,
                "permit_decision_canonical_hash": h,
                "requirement": requirement,
                "requirement_canonicalization": "rfc8785",
                "requirement_digest": contract.digest(requirement),
                "eligible_co_signer_ids": [CO_SIGNER_ID],
                "co_signature_refs": [
                    {"co_signer_id": CO_SIGNER_ID, "claim_digest": contract.digest(claim)}
                ],
            },
        )
    contract.write(
        tmp_path / "records.json",
        {"tenant_id": contract.TENANT, "issuer": contract.ISSUER, "records": records},
    )
    contract.write(
        tmp_path / "policy.json", {"required_assurance": {}, "customer_policy_keys": [customer_key]}
    )
    return body, pack


def verify(tmp_path, capsys, body, pack, *flags, verdict="VERIFIED", profile=None):
    body = copy.deepcopy(body)
    if any(
        field in body
        for field in (
            "co_signature_evidence",
            "key_status_manifest",
            "co_signature_quorum_evidence",
        )
    ):
        body["scope_evidence"].append(
            {
                "version": "permit.review_webauthn.v1",
                **{
                    key: body.pop(key)
                    for key in (
                        "co_signature_evidence",
                        "co_signature_quorum_evidence",
                        "key_status_manifest",
                    )
                    if key in body
                },
            }
        )
    contract.write(tmp_path / "permit.json", contract.export(body, pack.export_private))
    opts = [
        str(tmp_path / "permit.json"),
        "--key-manifest",
        str(pack.trust_root),
        "--trust-root",
        str(pack.trust_root),
        *flags,
    ]
    if profile is not None:
        path = tmp_path / "policy.json"
        loaded = json.loads(path.read_bytes())
        loaded["required_assurance"] = profile
        contract.write(path, loaded)
        opts += ["--require-profile", str(path)]
    code = main([*opts, "--json"])
    report = json.loads(capsys.readouterr().out)
    assert (report.get("verdict"), code) == (verdict, int(verdict != "VERIFIED")), report.get(
        "error"
    )
    assert main(opts) == code
    return report["artifact"], capsys.readouterr().out


def test_independent_checks(tmp_path, monkeypatch, capsys):
    body, pack = make(tmp_path, monkeypatch)
    artifact, text = verify(
        tmp_path,
        capsys,
        body,
        pack,
        "--idp-records",
        str(tmp_path / "records.json"),
        profile={
            "quorum": 1,
            "phishing_resistant": True,
            "identity_corroborated": True,
            "customer_signed_policy": True,
        },
    )
    verified = artifact["permit_evidence"]["verified_assurance"]
    assert verified["phishing_resistant"] and not verified["hardware_key"]
    assert "Signed by credential (WebAuthn)" in text and "Attested by customer" in text
    assert "Sign-in corroborated by customer-supplied Okta records" in text
    assert "synthetic-session" not in text


@pytest.mark.parametrize(
    "change,verdict,code",
    [
        ("without-proof", "INSUFFICIENT ASSURANCE", "CUSTOMER_PROFILE_UNMET"),
        ("hardware-model", "INSUFFICIENT ASSURANCE", "CUSTOMER_PROFILE_UNMET"),
        ("no-customer-key", "INSUFFICIENT ASSURANCE", "CUSTOMER_PROFILE_UNMET"),
        ("wrong-customer-key", "TAMPERED", "CUSTOMER_POLICY_SIGNATURE"),
        ("untrusted-customer", "UNTRUSTED SIGNER", "CUSTOMER_POLICY_SIGNER"),
        ("wrong-snapshot", "TAMPERED", "CUSTOMER_POLICY_BINDING"),
        ("wrong-credential", "TAMPERED", "CO_SIGNATURE_QUORUM_SIGNED_REQUIREMENT_MISMATCH"),
        ("wrong-reviewer", "UNSATISFIED", "CREDENTIAL_REVIEWER_MISMATCH"),
        ("wrong-group", "UNSATISFIED", "CREDENTIAL_SELECTOR_MISMATCH"),
        ("missing-credential", "INCOMPLETE", "CREDENTIAL_APPROVAL_MISSING"),
        ("missing-opening", "INCOMPLETE", "IDP_OPENING_MISSING"),
        ("wrong-correlation", "UNSATISFIED", "IDP_RECORD_MISMATCH"),
        ("unsuccessful-sign-in", "UNSATISFIED", "IDP_RECORD_MISMATCH"),
        ("wrong-issuer", "UNSATISFIED", "IDP_SCOPE_MISMATCH"),
        ("duplicate-event", "UNSATISFIED", "IDP_PRINCIPAL_MISMATCH"),
    ],
)
def test_rejected_assurance(tmp_path, monkeypatch, capsys, change, verdict, code):
    body, pack = make(
        tmp_path,
        monkeypatch,
        approvals=2 if change == "duplicate-event" else 1,
        webauthn=change not in {"without-proof", "duplicate-event"},
        wrong_link=change == "wrong-reviewer",
        wrong_group=change == "wrong-group",
    )
    requirements = {"quorum": 1}
    flags = []
    if change == "without-proof":
        requirements["phishing_resistant"] = True
    elif change == "hardware-model":
        requirements["hardware_key"] = True
    elif change in {"no-customer-key", "untrusted-customer", "wrong-customer-key"}:
        path = tmp_path / "policy.json"
        profile = json.loads(path.read_bytes())
        keys = profile["customer_policy_keys"]
        if change == "no-customer-key":
            keys.clear()
        elif change == "wrong-customer-key":
            keys[0]["public_key"] = contract.key_row(
                Ed25519PrivateKey.generate(), "export_signing"
            )["public_key"]
        else:
            keys[0]["key_id"] = "unrelated"
        contract.write(path, profile)
        requirements["customer_signed_policy"] = True
    elif change == "wrong-snapshot":
        body["scope_evidence"][0]["policy_snapshot_hash"] = contract.digest({"changed": True})
    elif change == "wrong-credential":
        body["co_signature_quorum_evidence"]["requirement"] = {
            **pack.requirement,
            "timeout_seconds": 100,
        }
        body["co_signature_quorum_evidence"]["requirement_digest"] = contract.digest(
            body["co_signature_quorum_evidence"]["requirement"]
        )
    elif change == "missing-credential":
        del body["co_signature_evidence"], body["co_signature_quorum_evidence"]
    elif change in {
        "missing-opening",
        "wrong-correlation",
        "unsuccessful-sign-in",
        "wrong-issuer",
        "duplicate-event",
    }:
        path = tmp_path / "records.json"
        records = json.loads(path.read_bytes())
        if change == "missing-opening":
            body["selective_disclosures"] = []
        if change == "wrong-correlation":
            records["records"][0]["transaction"]["id"] = "different"
        if change == "wrong-issuer":
            records["issuer"] = "https://other.example.invalid"
        if change == "unsuccessful-sign-in":
            records["records"][0]["outcome"]["result"] = "FAILURE"
        contract.write(path, records)
        flags = ["--idp-records", str(path)]
    artifact, _ = verify(
        tmp_path, capsys, body, pack, *flags, verdict=verdict, profile=requirements
    )
    assert artifact["reason_code"] == code


def test_invalid_profile_is_cli_usage(tmp_path, capsys):
    path = tmp_path / "policy.json"
    contract.write(path, {"required_assurance": {"quorum": False}})
    with pytest.raises(SystemExit) as exit_info:
        main(["export", "missing", "--require-profile", str(path)])
    assert exit_info.value.code == 2 and "quorum" in capsys.readouterr().err


@pytest.mark.parametrize(
    "case, expected, reason",
    [
        ("legacy_passkey", "VERIFIED", None),
        ("passkey_missing_eligibility", "INCOMPLETE", "APPROVAL_REQUIREMENT_FORMAT"),
    ],
)
def test_member_passkey_migration(capsys, case, expected, reason):
    fixtures = TESTS / "fixtures" / case
    manifest = str(fixtures / "key_manifest.json")
    args = ["export", str(fixtures / "permit.json"), "--offline", "--key-manifest", manifest,
            "--trust-root", manifest]
    exit_code = int(expected != "VERIFIED")
    assert main([*args, "--json"]) == exit_code
    report = json.loads(capsys.readouterr().out)
    evidence = report["artifact"]["permit_evidence"]
    assert report["verdict"] == expected and report["artifact"].get("reason_code") == reason
    member = next(c for c in report["claims"] if c["name"] == "permit.co_signature.v2")
    assert member["reason_code"] == "CO_SIGNATURE_VERIFIED"
    assert report["artifact"]["permit"]["quorum_established"] is False
    assert main(args) == exit_code
    text = capsys.readouterr().out
    if expected == "VERIFIED":
        assert evidence["requirement"] is None
        credential = evidence["credential_approval"]
        assert credential["provenance"] == "Signed by credential (WebAuthn)"
        assert credential["quorum_status"] == "not established for this permit version"
        assert "Signed by credential (WebAuthn)" in text
        assert "Credential quorum: not established for this permit version" in text
    else:
        assert evidence["requirement"]["threshold"] == 1
        assert evidence["requirement"]["eligible"] == {}
        assert "Incomplete signed approval requirement." in text


def test_legacy_passkey_migration_checks_the_credential_signature(tmp_path, monkeypatch):
    pack = Pack(tmp_path, monkeypatch, with_requirement=False)
    body = pack.body()
    claim = body["co_signature_evidence"][0]["claim"]
    claim["assertion"]["signature"] = pack._claim("f" * 64)["assertion"]["signature"]
    # Sign the export after the change so verification reaches the credential signature.
    report = pack.report(body)
    assert report.exit_code == 1
    member = next(c for c in report.to_dict()["claims"] if c["name"] == "permit.co_signature.v2")
    assert member["verdict"] == "disproved"
    assert member["subjects"][0]["reason_code"] == "CO_SIGNATURE_INVALID_SIGNATURE"


def test_native_cosignature_package_is_reported_through_approval(tmp_path, monkeypatch, capsys):
    pack = Pack(tmp_path, monkeypatch)
    contract.write(tmp_path / "native.json", pack.wrap(pack.body()))
    contract.write(
        tmp_path / "profile.json", {"required_assurance": {"quorum": 1, "phishing_resistant": True}}
    )
    args = [
        "--require-profile",
        str(tmp_path / "profile.json"),
        str(tmp_path / "native.json"),
        "--key-manifest",
        str(pack.trust_root),
        "--trust-root",
        str(pack.trust_root),
    ]
    assert main(args) == 0
    text = capsys.readouterr().out
    assert (
        "Approval verified · 1 of 1 registered credential approvers" in text
        and "Signed by credential (WebAuthn)" in text
        and "1 distinct eligible approver" in text
    )
    contract.write(
        tmp_path / "profile.json", {"required_assurance": {"quorum": 3, "phishing_resistant": True}}
    )
    assert main(["export", *args, "--raw"]) == 1


def test_missing_credential_manifest_and_untrusted_record(tmp_path, monkeypatch, capsys):
    body, pack = make(tmp_path, monkeypatch)
    body["key_status_manifest"]["keys"][0]["metadata"]["project_id"] = str(UUID(int=999))
    artifact, _ = verify(tmp_path, capsys, body, pack, verdict="TAMPERED")
    assert artifact["reason_code"] == "CREDENTIAL_MANIFEST_HASH"
    del body["key_status_manifest"]
    artifact, _ = verify(tmp_path, capsys, body, pack, verdict="INCOMPLETE")
    assert artifact["reason_code"] == "CREDENTIAL_MANIFEST_MISSING"


@pytest.mark.parametrize(
    "choice,mode,verdict",
    [
        ("challenge", "partial", "VERIFIED"),
        ("challenge", "profile", "INSUFFICIENT ASSURANCE"),
        ("allow", "partial", "INCOMPLETE"),
        ("challenge", "false-completion", "TAMPERED"),
        ("challenge", "bad-signature", "TAMPERED"),
    ],
)
def test_pending_credential_quorum(tmp_path, monkeypatch, capsys, choice, mode, verdict):
    body, pack = make(tmp_path, monkeypatch, decision=choice, minimum=2)
    if mode != "false-completion":
        del body["co_signature_quorum_evidence"]
    if mode == "bad-signature":
        body["co_signature_evidence"][0]["claim"]["assertion"]["signature"] = "invalid"
    profile = {"quorum": 2, "phishing_resistant": True} if mode == "profile" else None
    artifact, text = verify(tmp_path, capsys, body, pack, verdict=verdict, profile=profile)
    if verdict == "VERIFIED":
        credential = artifact["permit_evidence"]["credential_approval"]
        assert credential["pending_votes"] == 1 and credential["quorum"] == 0
        assert "Approval pending" in text and "Credential quorum pending · 1 of 2" in text



def test_customer_endorsement_of_other_snapshot(tmp_path, monkeypatch, capsys):
    body, pack = make(
        tmp_path,
        monkeypatch,
        policy_fields={"policy_snapshot_hash": contract.digest({"different": True})},
    )
    artifact, text = verify(
        tmp_path, capsys, body, pack, verdict="TAMPERED", profile={"customer_signed_policy": True}
    )
    assert artifact["reason_code"] == "CUSTOMER_POLICY_BINDING"
    assert "Attested by customer" not in text


@pytest.mark.parametrize("missing", ["policy_id", "policy_version", "policy_snapshot_hash"])
def test_customer_endorsement_requires_each_signed_policy_field(tmp_path, monkeypatch, missing):
    from keel_verifier.approval_evidence import EvidenceError
    from keel_verifier.permit_assurance import verify_customer_policy

    body, _ = make(tmp_path, monkeypatch)
    del body["permit_decision"]["canonical_payload"][missing]
    result = {}
    with pytest.raises(EvidenceError) as exc:
        verify_customer_policy(body, {}, result)
    assert exc.value.code == "CUSTOMER_POLICY_BINDING"
    assert "customer_policy_signature" not in result


@pytest.mark.parametrize("omit_credential", [False, True])
def test_protected_registration_needs_only_verifiable_fields(
    tmp_path, monkeypatch, capsys, omit_credential
):
    body, pack = make(tmp_path, monkeypatch)
    manifest = body["key_status_manifest"]
    registered = manifest["keys"][0]
    del registered["aaguid"], registered["attestation_statement"]
    if omit_credential:
        del registered["credential_id"]
    manifest["manifest_hash"] = verifier._key_status_manifest_hash_from_payload(manifest)
    manifest["signature"] = contract.b64(
        pack.binding_private.sign(manifest["manifest_hash"].encode())
    )
    artifact, text = verify(
        tmp_path,
        capsys,
        body,
        pack,
        profile={"phishing_resistant": True},
        verdict="UNTRUSTED SIGNER" if omit_credential else "VERIFIED",
    )
    if omit_credential:
        assert artifact["reason_code"] == "CO_SIGNATURE_KEY_MANIFEST_UNTRUSTED"
    else:
        assert "Signed by credential (WebAuthn)" in text
