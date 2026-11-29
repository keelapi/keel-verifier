"""Offline full-CLI checks for API and verifier durable evidence interoperability."""

import base64
import copy
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import runpy
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from keel_verifier.cli import main
from scripts import generate_evidence_contract_v1 as contract
from test_tsa_trust import _manual_rfc3161_receipt

TESTS = Path(__file__).resolve().parent
SHARED = TESTS / "fixtures/evidence_contract_p1"
STAMP = "2026-11-28T10:01:00Z"
REVOKED = "2026-11-28T10:03:00Z"


def material(directory, *, issued=None):
    binding, outer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    template = runpy.run_path(str(TESTS / "test_permit_exact_v2.py"))["_body"]()
    body = contract.make_decision(template, binding, os.urandom(32), threshold=0)
    core = body["permit_decision"]
    if issued is not None:
        core["binding_issued_at"] = core["canonical_payload"]["issued_at"] = issued
    attrs = core["resource_attributes_json"]
    attrs["assurance_profile"]["required_assurance"]["timestamp"] = True
    core["canonical_payload"]["resource_attributes_canonical_hash"] = (
        contract.canonical_resource_attributes_payload(attrs)
    )
    h = contract.compute_canonical_binding_hash(core["canonical_payload"])
    signature = binding.sign(h.encode("ascii"))
    core.update(binding_canonical_hash=h, binding_signature="ed25519:" + contract.b64(signature))
    body["permit_receipt"]["action"]["resource_attributes_json"] = copy.deepcopy(attrs)
    body["permit_receipt"]["timestamps"] = {"first_dispatch_at": contract.REVIEWED}
    receipt, ca, _, _ = _manual_rfc3161_receipt(
        directory, hashlib.sha256(signature).digest(), gen_time=datetime.fromisoformat(STAMP.replace("Z", "+00:00"))
    )
    timestamp = {
        "version": "permit.decision_timestamp.v1",
        "decision_hash": "sha256:" + h,
        "receipt_b64": receipt["receipt_b64"],
    }
    event = {
        "permit_id": contract.PERMIT,
        "project_id": contract.PROJECT,
        "actor_id": str(UUID(int=31)),
        "actor_kind": "system",
        "reason_code": "manual",
        "revoked_at": REVOKED,
        "effective_at": REVOKED,
    }
    event_hash = contract.compute_canonical_binding_hash(event)
    event["signature"] = contract.b64(binding.sign(event_hash.encode("ascii")))
    revocation = {
        "version": "permit.revoked.v1",
        "revocation_event": event,
        "issuer_key_id": core["canonical_payload"]["binding_key_id"],
        "revocation_canonical_hash": event_hash,
    }
    body["scope_evidence"] = [timestamp, revocation]
    manifest = {
        "keys": [
            contract.key_row(binding, "permit_binding_signing"),
            contract.key_row(outer, "export_signing"),
        ]
    }
    return body, outer, manifest, ca.read_bytes()


def cite_timestamp_at_dispatch(body):
    token = base64.b64decode(body["scope_evidence"][0]["receipt_b64"])
    body["permit_receipt"]["timestamps"] = {
        "first_dispatch_at": "2026-11-28T10:01:00.400Z",
        "decision_timestamp_receipt_hash": "sha256:" + hashlib.sha256(token).hexdigest(),
    }


def write_shared(out, directory):
    out.mkdir(parents=True, exist_ok=True)
    body, outer, manifest, ca = material(directory, issued="2026-11-28T10:01:00.123Z")
    cite_timestamp_at_dispatch(body)
    contract.write(out / "permit.json", contract.export(body, outer))
    contract.write(out / "key_manifest.json", manifest)
    (out / "tsa-ca.pem").write_bytes(ca)
    contract.write(
        out / "expected.json",
        {"verdict": "VERIFIED", "exit_code": 0, "timestamp": STAMP, "revoked_at": REVOKED},
    )


def cli(directory, capsys, verdict, *options, ca=True):
    args = [
        "export",
        str(directory / "permit.json"),
        "--key-manifest",
        str(directory / "key_manifest.json"),
    ]
    if ca:
        args += ["--tsa-ca-bundle", str(directory / "tsa-ca.pem")]
    args += options
    code = int(verdict != "VERIFIED")
    status = main([*args, "--json"])
    result = json.loads(capsys.readouterr().out)
    assert (status, result["verdict"]) == (code, verdict), result.get("error")
    assert main(args) == code
    return result, capsys.readouterr().out


def test_shared_issuer_verifier_contract(capsys):
    expected = json.loads((SHARED / "expected.json").read_bytes())
    result, text = cli(SHARED, capsys, expected["verdict"])
    evidence = result["artifact"]["permit_evidence"]
    integrity = evidence["integrity"]
    assert evidence["verified_assurance"]["timestamp"]
    assert integrity["timestamp"]["no_later_than_recorded_dispatch"]
    assert integrity["timestamp"]["gen_time"] == expected["timestamp"]
    assert integrity["revocation"]["effective_at"] == expected["revoked_at"]
    assert "Key valid at issuance  yes" in text and "Key trusted today" in text
    assert "Independently timestamped" in text and "Revocation: signed" in text
    assert "TSA certificate revocation: unknown offline" in text
    assert "ordering attested by Keel at dispatch" in text
    _, text = cli(SHARED, capsys, "VERIFIED", "--core-only")
    assert "pre-dispatch order not established" in text


@pytest.fixture(scope="module")
def inputs(tmp_path_factory):
    return material(tmp_path_factory.mktemp("durable"))


@pytest.mark.parametrize(
    "change, verdict, code",
    [
        ("missing", "INCOMPLETE", "ASSURANCE_REQUIRED"),
        ("wrong-decision", "TAMPERED", "TIMESTAMP_DECISION_MISMATCH"),
        ("corrupt-token", "TAMPERED", "TIMESTAMP_UNVERIFIED"),
        ("wrong-ca", "UNTRUSTED SIGNER", "TIMESTAMP_UNVERIFIED"),
        ("copied-token", "TAMPERED", "TIMESTAMP_UNVERIFIED"),
        ("invalid-cms", "TAMPERED", "TIMESTAMP_UNVERIFIED"),
        ("late", "UNSATISFIED", "TIMESTAMP_AFTER_DISPATCH"),
        ("same-dispatch-second", "INCOMPLETE", "ASSURANCE_REQUIRED"),
        ("wrong-dispatch-link", "TAMPERED", "TIMESTAMP_DISPATCH_LINK"),
        ("wrong-project", "TAMPERED", "PERMIT_REVOKED_PROJECT_ID_MISMATCH"),
        ("wrong-hash", "TAMPERED", "PERMIT_REVOKED_SIGNATURE_INVALID"),
        ("invalid-signature", "TAMPERED", "PERMIT_REVOKED_SIGNATURE_INVALID"),
        ("wrong-key", "UNTRUSTED SIGNER", "PERMIT_REVOKED_TRUST_ROOT_UNRESOLVABLE"),
        ("after-revocation", "UNSATISFIED", "DISPATCH_AFTER_REVOCATION"),
        ("duplicate", "TAMPERED", "DURABLE_EVIDENCE_DUPLICATE"),
        ("retired-later", "VERIFIED", None),
        ("revoked-later", "VERIFIED", None),
        ("revoked-at-issue", "UNTRUSTED SIGNER", "PERMIT_DECISION_TRUST_ROOT_UNRESOLVABLE"),
    ],
)
def test_durable_evidence_cases(inputs, tmp_path, capsys, change, verdict, code):
    original, outer, entries, ca = inputs
    body, manifest = copy.deepcopy(original), copy.deepcopy(entries)
    stamp, revocation = body["scope_evidence"]
    if change == "missing":
        body["scope_evidence"].remove(stamp)
    elif change == "wrong-decision":
        stamp["decision_hash"] = "sha256:" + "0" * 64
    elif change == "corrupt-token":
        stamp["receipt_b64"] = base64.b64encode(b"invalid token").decode()
    elif change == "wrong-ca":
        ca = (SHARED / "tsa-ca.pem").read_bytes()
    elif change == "copied-token":
        peer = json.loads((SHARED / "permit.json").read_bytes())
        stamp["receipt_b64"] = peer["body"]["scope_evidence"][0]["receipt_b64"]
    elif change == "invalid-cms":
        token = bytearray(base64.b64decode(stamp["receipt_b64"]))
        token[-1] ^= 1
        stamp["receipt_b64"] = contract.b64(token)
    elif change == "late":
        body["permit_receipt"]["timestamps"]["first_dispatch_at"] = contract.ISSUED
    elif change == "same-dispatch-second":
        body["permit_receipt"]["timestamps"]["first_dispatch_at"] = "2026-11-28T10:01:00.300Z"
    elif change == "wrong-dispatch-link":
        cite_timestamp_at_dispatch(body)
        body["permit_receipt"]["timestamps"]["decision_timestamp_receipt_hash"] = (
            "sha256:" + "0" * 64
        )
    elif change == "wrong-project":
        revocation["revocation_event"]["project_id"] = str(UUID(int=5))
    elif change == "wrong-hash":
        revocation["revocation_canonical_hash"] = "1" * 64
    elif change == "invalid-signature":
        revocation["revocation_event"]["signature"] = contract.b64(bytes(64))
    elif change == "wrong-key":
        revocation["issuer_key_id"] = "0" * 16
    elif change == "after-revocation":
        body["permit_receipt"]["timestamps"]["first_dispatch_at"] = REVOKED
    elif change == "duplicate":
        body["scope_evidence"].append(stamp)
    elif change == "retired-later":
        manifest["keys"][0].update(status="retired", valid_to="2026-11-28T10:04:00Z")
    elif change == "revoked-later":
        manifest["keys"][0].update(status="revoked", revoked_at="2026-11-28T10:04:00Z")
    elif change == "revoked-at-issue":
        manifest["keys"][0].update(status="revoked", revoked_at=contract.ISSUED)
    contract.write(tmp_path / "permit.json", contract.export(body, outer))
    contract.write(tmp_path / "key_manifest.json", manifest)
    (tmp_path / "tsa-ca.pem").write_bytes(ca)
    result, text = cli(tmp_path, capsys, verdict)
    if code:
        assert result["artifact"]["reason_code"] == code
    else:
        assert "Key valid at issuance  yes" in text and "Key trusted today  no" in text


def test_issuance_within_whole_second_tsa_precision(tmp_path, capsys):
    body, outer, manifest, ca = material(tmp_path, issued="2026-11-28T10:01:00.123Z")
    contract.write(tmp_path / "permit.json", contract.export(body, outer))
    contract.write(tmp_path / "key_manifest.json", manifest)
    (tmp_path / "tsa-ca.pem").write_bytes(ca)
    result, _ = cli(tmp_path, capsys, "VERIFIED")
    assert result["artifact"]["permit_evidence"]["verified_assurance"]["timestamp"]
