from __future__ import annotations

import base64
from copy import deepcopy
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import rfc8785

from keel_verifier import verify, verify_decision_refusal
from keel_verifier.verifier import _adjudicate_permit_decision_v1


def test_verify_refusal_offline_without_granting_authority(tmp_path):
    signer = Ed25519PrivateKey.from_private_bytes(bytes([42]) * 32)
    public = signer.public_key().public_bytes_raw()
    public_key = base64.b64encode(public).decode("ascii")
    record = {
        "kind": "keel.decision_refusal.v1",
        "record_id": "078128a1-9dea-42e6-b2aa-e7120faa2dee",
        "project_id": "2b6e7c07-d086-41f5-9089-7d3bfcdf1c08",
        "request_fingerprint": "ab" * 32,
        "reason_code": "rate_limited",
        "reason": "The project is rate limited.",
        "outcome_kind": "precondition",
        "outcome_kind_classifier_version": "1",
        "grants_authority": False,
        "signed_at": "2026-12-12T00:00:00+00:00",
        "key_id": hashlib.sha256(public).hexdigest()[:16],
    }
    digest = "sha256:" + hashlib.sha256(rfc8785.dumps(record)).hexdigest()
    signature = base64.b64encode(signer.sign(digest.encode("ascii"))).decode("ascii")
    signed = {"record": record, "digest": digest, "signature": f"ed25519:{signature}"}
    path = tmp_path / "refusal.json"
    path.write_text(json.dumps(signed))
    result = verify(path, public_key=public_key)

    assert result.ok
    assert result.artifact["grants_authority"] is False
    assert not verify(path).ok
    other_key = base64.b64encode(bytes(32)).decode("ascii")
    assert not verify(path, public_key=other_key).ok
    verdict = _adjudicate_permit_decision_v1(
        export_document={"permit_decision": signed},
        key_manifest_source=None,
        expected_public_key=public_key,
    )
    assert verdict.aggregate_verdict != "supported"

    for field, value in record.items():
        tampered = deepcopy(signed)
        tampered["record"][field] = True if isinstance(value, bool) else value + "x"
        assert not verify_decision_refusal(tampered, public_key=public_key).ok, field
