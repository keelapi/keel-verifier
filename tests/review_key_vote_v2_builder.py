"""Build signed ``permit.review_key_vote.v2`` exports for tests.

No issuer writes v2 yet, so there is no vector to copy. This takes the real v1
approval Permit and re-signs what v2 changes, with throwaway keys: the decision
(its approval requirement), the vote statement, the WebAuthn tap over the v2
terms, the key's packed attestation under a throwaway CA, and the export.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import rfc8785
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID, ObjectIdentifier

from keel_verifier import verifier
from keel_verifier.approval_evidence import digest
from keel_verifier.review_key_vote import SLOT_VERSION, SLOT_VERSION_V2, TERMS_VERSION_V2
from keel_verifier.step_up import challenge_bytes, terms_digest

V1 = Path(__file__).parent / "fixtures" / "review_key_vote" / "permit_review_key_vote_v1.json"
AAGUID = bytes.fromhex("12345678123456781234567812345678")
REGISTERED_AT = "2026-08-29T12:00:00+00:00"
FIRST_USE = "2026-08-31T12:00:00+00:00"

BINDING = Ed25519PrivateKey.from_private_bytes(b"\x21" * 32)
EXPORT = Ed25519PrivateKey.from_private_bytes(b"\x22" * 32)
CA = ec.derive_private_key(0x1001, ec.SECP256R1())
LEAF = ec.derive_private_key(0x1002, ec.SECP256R1())
KEY = ec.derive_private_key(0x1003, ec.SECP256R1())


def _public(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


BINDING_KEY_ID = verifier._binding_key_id_from_public_key(_public(BINDING))
EXPORT_KEY_ID = "sha256:" + hashlib.sha256(base64.b64decode(_public(EXPORT))).hexdigest()[:32]


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _cbor(value: Any) -> bytes:
    def head(major: int, size: int) -> bytes:
        if size < 24:
            return bytes([major << 5 | size])
        if size < 256:
            return bytes([major << 5 | 24, size])
        return bytes([major << 5 | 25]) + size.to_bytes(2, "big")

    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(map(_cbor, value))
    return head(5, len(value)) + b"".join(_cbor(k) + _cbor(v) for k, v in value.items())


def _certificate(name: str, key, *, ca: bool) -> x509.Certificate:
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Vendor"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
        x509.NameAttribute(NameOID.COMMON_NAME, name),
    ])
    issuer = subject if ca else _certificate("Test Root", CA, ca=True).subject
    builder = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
        .public_key(key.public_key()).serial_number(1 if ca else 2)
        .not_valid_before(datetime(2026, 7, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2036, 7, 1, tzinfo=timezone.utc))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
        )
    else:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4"), b"\x04\x10" + AAGUID
            ),
            critical=False,
        )
    return builder.sign(CA, hashes.SHA256())


def _registration(rp_id: str, credential_id: bytes, cose: bytes, v1: dict) -> dict:
    root = _certificate("Test Root", CA, ca=True).public_bytes(Encoding.DER)
    leaf = _certificate("Test Key", LEAF, ca=False).public_bytes(Encoding.DER)
    auth_data = (
        hashlib.sha256(rp_id.encode()).digest() + b"\x45" + (1).to_bytes(4, "big")
        + AAGUID + len(credential_id).to_bytes(2, "big") + credential_id + cose
    )
    client_data = json.dumps({
        "type": "webauthn.create", "challenge": _b64u(b"\x07" * 32),
        "origin": "https://app.keel.test", "crossOrigin": False,
    }).encode()
    signature = LEAF.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
    registration = copy.deepcopy(v1)
    snapshot = registration["admission_snapshot"]
    document = snapshot["document"]
    anchor = "sha256:" + hashlib.sha256(root).hexdigest()
    document["entries"][0]["trust_anchors"] = [
        {"der_base64": base64.b64encode(root).decode(), "sha256": anchor}
    ]
    document.pop("snapshot_hash")
    document["snapshot_hash"] = snapshot["snapshot_hash"] = digest(document)
    registration.update(
        attestation_object=_b64u(_cbor({
            "fmt": "packed",
            "attStmt": {"alg": -7, "sig": signature, "x5c": [leaf]},
            "authData": auth_data,
        })),
        registration_client_data_json=_b64u(client_data),
        registered_at=REGISTERED_AT,
        trust_anchor_sha256=anchor,
    )
    return registration


def slot(body: dict) -> dict:
    (only,) = [
        row for row in body["scope_evidence"]
        if row.get("version") in (SLOT_VERSION, SLOT_VERSION_V2)
    ]
    return only


def sign_statement(statement: dict) -> None:
    unsigned = {k: v for k, v in statement.items() if k not in ("canonical_hash", "signature")}
    statement["canonical_hash"] = digest(unsigned)
    statement["signature"] = "ed25519:" + base64.b64encode(
        BINDING.sign(statement["canonical_hash"].encode())
    ).decode()


def sign_export(document: dict) -> None:
    body = document["body"]
    permit = body["permit_decision"]
    payload = permit["canonical_payload"]
    attrs_hash = hashlib.sha256(rfc8785.dumps(permit["resource_attributes_json"])).hexdigest()
    payload["binding_key_id"] = permit["binding_key_id"] = BINDING_KEY_ID
    payload["resource_attributes_canonical_hash"] = attrs_hash
    canonical = verifier._compute_canonical_binding_hash(payload)
    permit["binding_canonical_hash"] = canonical
    permit["binding_signature"] = "ed25519:" + base64.b64encode(
        BINDING.sign(canonical.encode())
    ).decode()
    receipt = body["permit_receipt"]
    receipt["action"]["resource_attributes_json"] = copy.deepcopy(permit["resource_attributes_json"])
    receipt["request_hashes"].update(
        binding_canonical_hash=canonical, resource_attributes_canonical_hash=attrs_hash
    )
    receipt["signatures"]["binding_key_id"] = BINDING_KEY_ID
    receipt["signatures"]["binding_signatures"][0]["key_id"] = BINDING_KEY_ID
    transition = body["review_transition"]
    transition["signed_event"]["signature"] = base64.b64encode(
        BINDING.sign(transition["canonical_hash"].encode())
    ).decode()
    body["artifact_ref"]["digest"] = verifier._artifact_ref_digest_for_body(
        verifier._bundle_artifact_ref_material(body)
    )
    content = "sha256:" + hashlib.sha256(rfc8785.dumps(body)).hexdigest()
    document["signature_envelope"].update(
        content_hash=content, public_key=_public(EXPORT), public_key_id=EXPORT_KEY_ID,
        signature=base64.b64encode(EXPORT.sign(content.encode())).decode(),
    )


def build(
    *,
    kind: str = "account",
    needed: str | None = None,
    rule: str | None = "same",
    first_use: str | None = "default",
) -> tuple[dict, dict]:
    """One approval Permit export and its key manifest, every signature real.

    ``kind`` is how the key was registered, ``needed`` what the signed terms
    ask for, and ``rule`` the requirement's ``key_registration`` (``None``
    leaves the field out, as every rule written before v2).
    """

    source = json.loads(V1.read_text(encoding="utf-8"))
    document, manifest = source["approval_permit"], source["key_manifest"]
    needed = needed or kind
    if rule == "same":
        rule = "account" if needed == "account" else None
    if first_use == "default":
        first_use = FIRST_USE if kind == "account" else None

    body = document["body"]
    auth = body["permit_decision"]["resource_attributes_json"]["approval_requirement"]["auth"]
    if rule is not None:
        auth["key_registration"] = rule
        # The rule as written says so too.
        attrs = body["permit_decision"]["resource_attributes_json"]
        text = json.loads(attrs["rule_text"])
        text["approval_requirement"]["verification"]["security_key"]["registration"] = rule
        attrs["rule_text"] = json.dumps(text, sort_keys=True, separators=(",", ":"))

    row = slot(body)
    row["version"] = SLOT_VERSION_V2
    statement, tap = row["statement"], row["proof"]["tap"]
    statement["terms"].update(version=TERMS_VERSION_V2, key_registration=needed)
    statement["terms_digest"] = tap["terms_digest"] = terms_digest(statement["terms"])

    numbers = KEY.public_key().public_numbers()
    cose = _cbor({
        1: 2, 3: -7, -1: 1,
        -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big"),
    })
    credential_id = b"\x0e" * 16
    tap["commitment"]["terms_digest"] = tap["terms_digest"]
    challenge = _b64u(challenge_bytes(tap["commitment"]))
    client_data = json.dumps({
        "type": "webauthn.get", "challenge": challenge,
        "origin": tap["origin"], "crossOrigin": False,
    }).encode()
    auth_data = hashlib.sha256(tap["rp_id"].encode()).digest() + b"\x05" + (2).to_bytes(4, "big")
    tap.update(
        challenge=challenge,
        client_data_json=_b64u(client_data),
        authenticator_data=_b64u(auth_data),
        authenticator_data_sha256=hashlib.sha256(auth_data).hexdigest(),
        credential_id=_b64u(credential_id),
        public_key_cose=_b64u(cose),
        signature=_b64u(KEY.sign(
            auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )),
    )
    registration = _registration(tap["rp_id"], credential_id, cose, row["proof"]["registration"])
    row["proof"]["registration"] = registration
    statement["credential"].update(
        public_key_sha256="sha256:" + hashlib.sha256(cose).hexdigest(),
        admission_snapshot_hash=registration["admission_snapshot"]["snapshot_hash"],
        registered_at=REGISTERED_AT,
        registration_digest=digest(registration),
    )
    statement.update(
        version=SLOT_VERSION_V2, issuer_key_id=BINDING_KEY_ID, tap_digest=digest(tap),
        registration={"kind": kind, "first_use_not_before": first_use},
    )
    sign_statement(statement)
    sign_export(document)
    manifest["keys"] += [
        {"active_from": "2020-01-01T00:00:00Z", "active_to": None, "key_id": BINDING_KEY_ID,
         "public_key_b64": _public(BINDING), "purpose": "permit_binding_signing"},
        {"active_from": "2020-01-01T00:00:00Z", "active_to": None, "key_id": EXPORT_KEY_ID,
         "public_key_b64": _public(EXPORT), "purpose": "export_signing"},
    ]
    return document, manifest


def after(moment: str, **delta: int) -> str:
    return (datetime.fromisoformat(moment) + timedelta(**delta)).isoformat()
