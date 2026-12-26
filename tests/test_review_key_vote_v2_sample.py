"""The v2 sample keel-api exported, checked twice.

First with the command line, then again from docs/review-key-vote.md alone:
that part imports nothing from keel_verifier, so a mistake shared by the
issuer's and this package's helpers would show here.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from datetime import datetime
from pathlib import Path

import pytest
import rfc8785
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SAMPLE = Path(__file__).parent / "fixtures" / "review_key_vote" / "permit_review_key_vote_v2.json"


@pytest.fixture(scope="module")
def sample() -> dict:
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


def _cli(document: dict, manifest: dict, tmp_path: Path, capsys) -> tuple[int, dict]:
    from keel_verifier.cli import main

    path, keys = tmp_path / "permit.json", tmp_path / "keys.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    keys.write_text(json.dumps(manifest), encoding="utf-8")
    capsys.readouterr()
    code = main([str(path), "--trust-root", str(keys), "--json"])
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("which", ["approval_permit", "execution_permit"])
def test_both_permits_verify_and_say_who_vouched(sample, tmp_path, capsys, which):
    code, report = _cli(sample[which], sample["key_manifest"], tmp_path, capsys)
    assert code == 0, report.get("error")
    assert "Keel did not verify who the person is" in json.dumps(report)


@pytest.mark.parametrize("change", [
    lambda s: s["registration"].update(kind="company_identity", first_use_not_before=None),
    lambda s: s["registration"].update(first_use_not_before="2026-08-30T12:00:00+00:00"),
    lambda s: s["terms"].update(key_registration="company_identity"),
    lambda s: s.pop("registration"),
])
def test_a_changed_sample_does_not_verify(sample, tmp_path, capsys, change):
    document = copy.deepcopy(sample["approval_permit"])
    change(_record(document)["statement"])
    code, _ = _cli(document, sample["key_manifest"], tmp_path, capsys)
    assert code != 0


# --- From the written format alone -------------------------------------------


def _record(document: dict) -> dict:
    (record,) = [
        row for row in document["body"]["scope_evidence"]
        if row["version"] == "permit.review_key_vote.v2"
    ]
    return record


def _digest(value) -> str:
    return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def _unb64u(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _p256(cose: bytes) -> ec.EllipticCurvePublicKey:
    # A COSE P-256 key: a 5-entry map with kty 2, alg -7, crv 1, then x and y.
    head, mid = bytes.fromhex("a5010203262001215820"), bytes.fromhex("225820")
    assert cose[:10] == head and cose[42:45] == mid and len(cose) == 77
    return ec.EllipticCurvePublicNumbers(
        int.from_bytes(cose[10:42], "big"), int.from_bytes(cose[45:], "big"), ec.SECP256R1()
    ).public_key()


def test_the_written_format_is_enough_to_check_it(sample):
    body = sample["approval_permit"]["body"]
    record = _record(sample["approval_permit"])
    statement, tap = record["statement"], record["proof"]["tap"]

    # Keel's signature over the statement.
    unsigned = {k: v for k, v in statement.items() if k not in ("canonical_hash", "signature")}
    assert _digest(unsigned) == statement["canonical_hash"]
    (key,) = [k for k in sample["key_manifest"]["keys"] if k["key_id"] == statement["issuer_key_id"]]
    assert key["purpose"] == "permit_binding_signing"
    Ed25519PublicKey.from_public_bytes(base64.b64decode(key["public_key_b64"])).verify(
        base64.b64decode(statement["signature"].removeprefix("ed25519:")),
        statement["canonical_hash"].encode("ascii"),
    )

    # The approver's key signed these terms, on this site, verified by PIN or fingerprint.
    assert _digest(tap) == statement["tap_digest"]
    assert _digest(statement["terms"]) == statement["terms_digest"]
    assert tap["commitment"]["terms_digest"] == statement["terms_digest"]
    client_data, auth_data = _unb64u(tap["client_data_json"]), _unb64u(tap["authenticator_data"])
    client = json.loads(client_data)
    assert client["type"] == "webauthn.get"
    assert client["origin"] == statement["credential"]["origin"]
    assert _unb64u(client["challenge"]) == hashlib.sha256(rfc8785.dumps(tap["commitment"])).digest()
    assert auth_data[:32] == hashlib.sha256(statement["credential"]["rp_id"].encode()).digest()
    assert auth_data[32] & 0b101 == 0b101
    cose = _unb64u(tap["public_key_cose"])
    assert "sha256:" + hashlib.sha256(cose).hexdigest() == statement["credential"]["public_key_sha256"]
    _p256(cose).verify(
        _unb64u(tap["signature"]),
        auth_data + hashlib.sha256(client_data).digest(),
        ec.ECDSA(hashes.SHA256()),
    )

    # How the key was registered, and that the signed rule accepts it.
    assert _digest(record["proof"]["registration"]) == statement["credential"]["registration_digest"]
    requirement = body["permit_decision"]["resource_attributes_json"]["approval_requirement"]
    assert statement["registration"]["kind"] == "account"
    assert statement["terms"]["version"] == "keel.step_up.review_approve.terms.v2"
    assert statement["terms"]["key_registration"] == "account"
    assert requirement["auth"]["key_registration"] == "account"
    registered, usable, signed = (
        datetime.fromisoformat(value) for value in (
            statement["credential"]["registered_at"],
            statement["registration"]["first_use_not_before"],
            statement["signed_at"],
        )
    )
    assert registered < usable <= signed
