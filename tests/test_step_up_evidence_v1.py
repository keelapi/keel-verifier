"""Keel step-up evidence (``keel.step_up_evidence.v1``): golden vector and negatives.

The vector is a byte-identical copy of a keel-api export minted by real
create, activate and resume step-ups (see ``fixtures/step_up/SOURCE.md``). It
is test material: a software key, a throwaway test CA and the keel-api test
permit-binding key. Only public keys are stored. The trust root that pins the
binding key is generated per test with a throwaway export-signing key.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from keel_verifier import signature_message, step_up, verifier
from keel_verifier.cli import main

FIXTURE = Path(__file__).parent / "fixtures" / "step_up" / "standing_approval_step_up_evidence_v1.json"
FIXTURE_SHA256 = "1480715e66c6781c1eb26bee488434008247c90264c431092d12c22c2a4b81f3"

ASSERTION_SENTENCE = (
    "A WebAuthn key with the exported public key returned a user-verified "
    "assertion over a challenge committing to these exact terms ({digest}) for "
    "{purpose}, at relying party keel.test from origin https://app.keel.test."
)


def _vector() -> dict[str, Any]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _public(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return "ed25519:" + base64.b64encode(raw).decode("ascii")


def _trust_root(
    tmp_path: Path,
    *,
    binding_key_id: str,
    binding_public_key: str,
    export_private: Ed25519PrivateKey | None = None,
) -> Path:
    export_private = export_private or Ed25519PrivateKey.generate()
    export_public = _public(export_private)
    export_key_id = verifier._public_key_fingerprint(export_public)
    root: dict[str, Any] = {
        "manifest_version": "keel.public_key_manifest.v1",
        "canonicalization_profile": "keel.canonical_json.payload.v1",
        "generated_at": "2026-07-14T12:00:00Z",
        "keys": [
            {
                "algorithm": "ed25519",
                "key_id": export_key_id,
                "public_key": export_public,
                "purpose": "export_signing",
                "status": "active",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_to": None,
            },
            {
                "algorithm": "ed25519",
                "key_id": binding_key_id,
                "public_key": binding_public_key,
                "purpose": "permit_binding_signing",
                "status": "active",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_to": None,
            },
        ],
    }
    digest = verifier._content_hash(verifier._manifest_signature_payload_bytes(root))
    root["manifest_signature"] = {
        "signature_type": "ed25519.content_hash.v1",
        "purpose": "export_signing",
        "key_id": export_key_id,
        "content_hash": digest,
        "signature": "ed25519:"
        + base64.b64encode(export_private.sign(digest.encode("utf-8"))).decode("ascii"),
    }
    path = tmp_path / "keel-trust-root.json"
    path.write_text(json.dumps(root), encoding="utf-8")
    return path


class Env:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.vector = _vector()
        self.export = copy.deepcopy(self.vector["export"])
        self.root = _trust_root(
            tmp_path,
            binding_key_id=self.vector["binding_key_id"],
            binding_public_key=self.vector["binding_public_key"],
        )

    def check(self, manifest):
        from keel_verifier.cli import _step_up_manifest_signature_check

        with verifier._signed_key_manifest_trust_root(str(self.root)):
            return _step_up_manifest_signature_check(str(self.root))(manifest)

    def verify(self, document=None, **kwargs) -> dict[str, Any]:
        return step_up.verify_step_up_evidence(
            self.export if document is None else document,
            verify_manifest_signature=self.check,
            **kwargs,
        )

    def with_registration_client_data(self) -> dict[str, Any]:
        document = copy.deepcopy(self.export)
        data = self.vector["test_only_registration_client_data_json"]
        for record in document["step_ups"]:
            credential = record["step_up_assertion"]["account_credential_id"]
            record["credential_registration"]["registration_client_data_json"] = data[credential]
        return document


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def _claims(item: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {claim["claim"]: claim for claim in item["claims"]}


def _only(report: dict[str, Any], index: int, claim: str) -> dict[str, Any]:
    return _claims(report["step_ups"][index])[claim]


# --- The golden vector ------------------------------------------------------


def test_fixture_is_the_pinned_keel_api_vector() -> None:
    assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest() == FIXTURE_SHA256


def test_vector_verifies_and_says_exactly_what_it_establishes(env: Env) -> None:
    report = env.verify()
    assert report["ok"] is True
    assert report["credential_status_manifest"]["verdict"] == "supported"
    assert [item["purpose"] for item in report["step_ups"]] == [
        "step_up.standing_approval.create",
        "step_up.standing_approval.activate",
        "step_up.standing_approval.resume",
    ]
    for index, item in enumerate(report["step_ups"]):
        claims = _claims(item)
        record = env.export["step_ups"][index]["step_up_assertion"]
        assertion = claims[step_up.CLAIM_ASSERTION]
        assert assertion["verdict"] == "supported"
        assert assertion["sentence"] == ASSERTION_SENTENCE.format(
            digest=record["terms_digest"], purpose=record["purpose"]
        )
        status = claims[step_up.CLAIM_CREDENTIAL_STATUS]
        assert status["verdict"] == "supported"
        assert status["details"]["status_at_computed_at"] == "active"
        attestation = claims[step_up.CLAIM_ATTESTATION]
        assert attestation["verdict"] == "insufficient_evidence"
        assert attestation["reason_code"] == "STEP_UP_ATTESTATION_SIGNATURE_UNCHECKED"
        assert len(attestation["checks"]) == 4
        assert item["sentence"].startswith("A key that Keel's signed manifest records as user ")
        assert "That it is admitted, attested hardware is not established." in item["sentence"]
        for statement in (
            step_up.STEP_UP_HUMAN_READ_NOT_ESTABLISHED,
            step_up.STEP_UP_KEY_HOLDER_NOT_ESTABLISHED,
            step_up.STEP_UP_ENDPOINT_NOT_ESTABLISHED,
            step_up.STEP_UP_ROOT_IDENTITY_NOT_ESTABLISHED,
            step_up.STEP_UP_LATER_REVOCATION_NOT_ESTABLISHED,
            step_up.STEP_UP_HARDWARE_NOT_ESTABLISHED,
            step_up.STEP_UP_ATTESTATION_SIGNATURE_NOT_ESTABLISHED,
        ):
            assert statement in item["not_established"]


def test_attestation_is_supported_only_with_the_registration_client_data(env: Env) -> None:
    assert env.verify(required_claims=(*step_up.DEFAULT_REQUIRED_CLAIMS, step_up.CLAIM_ATTESTATION))["ok"] is False
    report = env.verify(
        env.with_registration_client_data(),
        required_claims=(*step_up.DEFAULT_REQUIRED_CLAIMS, step_up.CLAIM_ATTESTATION),
    )
    assert report["ok"] is True
    for item in report["step_ups"]:
        attestation = _claims(item)[step_up.CLAIM_ATTESTATION]
        assert attestation["verdict"] == "supported"
        assert attestation["details"]["admission_entry_id"] == "test-vendor-model"
        assert item["sentence"] == step_up.SENTENCE_HARDWARE
        assert step_up.STEP_UP_HARDWARE_NOT_ESTABLISHED not in item["not_established"]
        assert step_up.STEP_UP_HUMAN_READ_NOT_ESTABLISHED in item["not_established"]


def test_attestation_signature_is_actually_checked(env: Env) -> None:
    document = env.with_registration_client_data()
    registration = document["step_ups"][0]["credential_registration"]
    client = json.loads(_b64u_decode(registration["registration_client_data_json"]))
    client["challenge"] = _b64u(b"\x08" * 32)
    registration["registration_client_data_json"] = _b64u(json.dumps(client).encode())
    claim = _only(env.verify(document), 0, step_up.CLAIM_ATTESTATION)
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "STEP_UP_ATTESTATION_SIGNATURE_INVALID")


# --- step_up.assertion.v1 negatives ----------------------------------------


def _assertion(env: Env, mutate, index: int = 1) -> dict[str, Any]:
    mutate(env.export["step_ups"][index])
    report = env.verify()
    assert report["ok"] is False
    return _only(report, index, step_up.CLAIM_ASSERTION)


def _set_auth_data(record: dict[str, Any], raw: bytes) -> None:
    row = record["step_up_assertion"]
    row["authenticator_data"] = _b64u(raw)
    row["authenticator_data_sha256"] = hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize(
    ("name", "mutate", "verdict", "code"),
    [
        ("terms", lambda r: r["terms"].update(to_state="watching"), "disproved", "STEP_UP_TERMS_DIGEST_MISMATCH"),
        (
            "terms and digest",
            lambda r: (
                r["terms"].update(to_state="revoked"),
                r["step_up_assertion"].update(terms_digest=step_up.terms_digest(r["terms"])),
            ),
            "disproved",
            "STEP_UP_COMMITMENT_MISMATCH",
        ),
        (
            "terms, digest and commitment",
            lambda r: (
                r["terms"].update(to_state="revoked"),
                r["step_up_assertion"].update(terms_digest=step_up.terms_digest(r["terms"])),
                r["step_up_assertion"]["commitment"].update(terms_digest=step_up.terms_digest(r["terms"])),
            ),
            "disproved",
            "STEP_UP_CHALLENGE_MISMATCH",
        ),
        ("nonce", lambda r: r["step_up_assertion"]["commitment"].update(nonce="A" * 43), "disproved", "STEP_UP_CHALLENGE_MISMATCH"),
        (
            "signature",
            lambda r: r["step_up_assertion"].update(
                signature=_b64u(_flip(_b64u_decode(r["step_up_assertion"]["signature"])))
            ),
            "disproved",
            "STEP_UP_SIGNATURE_INVALID",
        ),
        ("origin", lambda r: r["step_up_assertion"].update(origin="https://evil.example"), "disproved", "STEP_UP_ORIGIN_MISMATCH"),
        ("rp_id", lambda r: r["step_up_assertion"].update(rp_id="evil.example"), "disproved", "STEP_UP_RP_ID_HASH_MISMATCH"),
        (
            "uv cleared",
            lambda r: _set_auth_data(r, _with_flags(r, clear=0x04)),
            "disproved",
            "STEP_UP_USER_VERIFICATION_REQUIRED",
        ),
        (
            "up cleared",
            lambda r: _set_auth_data(r, _with_flags(r, clear=0x01)),
            "disproved",
            "STEP_UP_USER_PRESENCE_REQUIRED",
        ),
        (
            "auth data hash",
            lambda r: r["step_up_assertion"].update(authenticator_data_sha256="0" * 64),
            "disproved",
            "STEP_UP_AUTHENTICATOR_DATA_INVALID",
        ),
        ("sign count", lambda r: r["step_up_assertion"].update(sign_count=99), "disproved", "STEP_UP_SIGN_COUNT_MISMATCH"),
        ("algorithm", lambda r: r["step_up_assertion"].update(cose_alg=-257), "unverifiable_scope", "STEP_UP_ALGORITHM_UNSUPPORTED"),
        (
            "purpose",
            lambda r: (
                r["step_up_assertion"].update(purpose="step_up.standing_approval.widen"),
                r["step_up_assertion"]["commitment"].update(purpose="step_up.standing_approval.widen"),
            ),
            "unverifiable_scope",
            "STEP_UP_PURPOSE_UNSUPPORTED",
        ),
        (
            "terms withheld",
            lambda r: r.update(terms=None, terms_status="terms_unavailable"),
            "insufficient_evidence",
            "STEP_UP_TERMS_UNAVAILABLE",
        ),
        (
            "redeemed by another transition",
            lambda r: r["action"].update(transition_id="00000000-0000-4000-8000-000000000000"),
            "disproved",
            "STEP_UP_TERMS_ACTION_MISMATCH",
        ),
        ("action kind", lambda r: r["action"].update(kind="standing_approval.resume"), "disproved", "STEP_UP_ACTION_MISMATCH"),
        ("missing field", lambda r: r["step_up_assertion"].pop("counter_branch"), "insufficient_evidence", "STEP_UP_RECORD_MALFORMED"),
    ],
)
def test_assertion_negatives(env: Env, name: str, mutate, verdict: str, code: str) -> None:
    claim = _assertion(env, mutate)
    assert (claim["verdict"], claim["reason_code"]) == (verdict, code), name
    assert claim["sentence"] is None


def _flip(raw: bytes) -> bytes:
    return raw[:-1] + bytes([raw[-1] ^ 1])


def _with_flags(record: dict[str, Any], *, clear: int) -> bytes:
    raw = bytearray(_b64u_decode(record["step_up_assertion"]["authenticator_data"]))
    raw[32] &= ~clear & 0xFF
    return bytes(raw)


def test_terms_must_name_the_exported_approval(env: Env) -> None:
    env.export["subject"]["id"] = "00000000-0000-4000-8000-000000000000"
    report = env.verify()
    assert report["ok"] is False
    for index in range(3):
        assert _only(report, index, step_up.CLAIM_ASSERTION)["reason_code"] == "STEP_UP_ACTION_MISMATCH"


def test_creation_terms_must_name_the_signer_as_authorizer(env: Env) -> None:
    claim = _assertion(
        env,
        lambda r: r["terms"].update(authorized_by_user_id="00000000-0000-4000-8000-000000000000"),
        index=0,
    )
    # Changing the terms changes their digest first; nothing reaches the
    # action check with forged terms.
    assert claim["reason_code"] == "STEP_UP_TERMS_DIGEST_MISMATCH"


# --- step_up.credential_status.v1 ------------------------------------------


def test_manifest_tampering_fails(env: Env) -> None:
    env.export["credential_status_manifest"]["credentials"][0]["principal"]["id"] = (
        "00000000-0000-4000-8000-000000000000"
    )
    report = env.verify()
    assert report["ok"] is False
    assert report["credential_status_manifest"]["reason_code"] == (
        "STEP_UP_CREDENTIAL_STATUS_MANIFEST_HASH_MISMATCH"
    )
    # The assertion itself is untouched and still verifies.
    assert _only(report, 0, step_up.CLAIM_ASSERTION)["verdict"] == "supported"


def test_manifest_signed_by_an_unpinned_key_fails(env: Env) -> None:
    manifest = env.export["credential_status_manifest"]
    rogue = Ed25519PrivateKey.generate()
    manifest["credentials"][0]["principal"]["id"] = "00000000-0000-4000-8000-000000000000"
    manifest["manifest_hash"] = step_up.manifest_hash(manifest)
    manifest["signature"] = base64.b64encode(rogue.sign(manifest["manifest_hash"].encode())).decode()
    report = env.verify()
    assert report["credential_status_manifest"]["reason_code"] == "STEP_UP_CREDENTIAL_STATUS_SIGNATURE_INVALID"
    assert report["ok"] is False


def test_missing_manifest_is_insufficient_and_fails_the_default_claims(env: Env) -> None:
    env.export.pop("credential_status_manifest")
    report = env.verify()
    assert report["ok"] is False
    claim = _only(report, 0, step_up.CLAIM_CREDENTIAL_STATUS)
    assert (claim["verdict"], claim["reason_code"]) == (
        "insufficient_evidence",
        "STEP_UP_CREDENTIAL_STATUS_MANIFEST_MISSING",
    )
    assert step_up.STEP_UP_OWNER_NOT_ESTABLISHED in report["step_ups"][0]["not_established"]
    # Asking for the assertion alone is a narrower, honest request.
    assert env.verify(required_claims=(step_up.CLAIM_ASSERTION,))["ok"] is True


def test_no_trust_root_means_no_owner_claim(env: Env) -> None:
    report = step_up.verify_step_up_evidence(env.export, verify_manifest_signature=None)
    assert report["ok"] is False
    assert report["credential_status_manifest"]["reason_code"] == "STEP_UP_CREDENTIAL_STATUS_SIGNER_UNTRUSTED"


def _status(env: Env, mutate) -> dict[str, Any]:
    manifest = copy.deepcopy(env.export["credential_status_manifest"])
    mutate(manifest)
    checked = step_up.ManifestResult("supported", "STEP_UP_CREDENTIAL_STATUS_MANIFEST_VERIFIED", "verified", manifest)
    return step_up.check_credential_status(env.export["step_ups"][1], checked).to_dict()


def test_status_checks_bind_owner_key_origin_and_flags(env: Env) -> None:
    cases = {
        "owner": lambda m: m["credentials"][0]["principal"].update(id="00000000-0000-4000-8000-000000000000"),
        "key": lambda m: m["credentials"][0].update(public_key_cose="pQECAyYgAQ"),
        "origin": lambda m: m["credentials"][0].update(allowed_origins=["https://other.example"]),
        "class": lambda m: m["credentials"][0].update(authority_class="sign_in_only"),
        "backup flag": lambda m: m["credentials"][0].update(backup_eligible=True),
        "verified_at": lambda m: m["step_ups"][1].update(verified_at="2026-01-01T00:00:00+00:00"),
        "not active": lambda m: m["step_ups"][1].update(credential_status_at_verified_at="suspended"),
        "project": lambda m: m.update(project_id="00000000-0000-4000-8000-000000000000"),
    }
    for name, mutate in cases.items():
        claim = _status(env, mutate)
        assert (claim["verdict"], claim["reason_code"]) == (
            "disproved",
            "STEP_UP_CREDENTIAL_STATUS_MISMATCH",
        ), name


def test_later_revocation_is_reported_not_hidden(env: Env) -> None:
    def revoke(manifest):
        manifest["credentials"][0].update(status="revoked", revoked_at="2026-12-01T00:00:00+00:00")

    claim = _status(env, revoke)
    assert claim["verdict"] == "supported"
    assert claim["details"]["status_at_computed_at"] == "revoked"
    assert claim["sentence"].endswith("was revoked.")


# --- step_up.credential_attestation.v1 negatives ----------------------------


def _attestation(env: Env, mutate) -> dict[str, Any]:
    document = env.with_registration_client_data()
    mutate(document["step_ups"][0])
    return _only(env.verify(document), 0, step_up.CLAIM_ATTESTATION)


def _repin(document: dict[str, Any]) -> str:
    unsigned = {k: v for k, v in document.items() if k != "snapshot_hash"}
    document["snapshot_hash"] = "sha256:" + hashlib.sha256(rfc8785.dumps(unsigned)).hexdigest()
    return document["snapshot_hash"]


def test_attestation_negatives(env: Env) -> None:
    def no_registration(record):
        record["credential_registration"] = None

    def snapshot_edit(record):
        record["credential_registration"]["admission_snapshot"]["document"]["entries"][0]["model"] = "Other"

    def aaguid_not_admitted(record):
        snapshot = record["credential_registration"]["admission_snapshot"]
        snapshot["document"]["entries"][0]["aaguids"] = ["aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"]
        snapshot["snapshot_hash"] = _repin(snapshot["document"])

    def other_anchor(record):
        snapshot = record["credential_registration"]["admission_snapshot"]
        leaf_der = _leaf_der(record)
        snapshot["document"]["entries"][0]["trust_anchors"][0]["der_base64"] = base64.b64encode(leaf_der).decode()
        snapshot["snapshot_hash"] = _repin(snapshot["document"])

    def other_credential(record):
        record["step_up_assertion"]["credential_id"] = _b64u(b"\x01" * 16)

    def other_rp(record):
        record["step_up_assertion"]["rp_id"] = "evil.example"

    def exported_aaguid(record):
        record["credential_registration"]["aaguid"] = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

    cases = {
        "no registration": (no_registration, "insufficient_evidence", "STEP_UP_ATTESTATION_NOT_EXPORTED"),
        "snapshot edited": (snapshot_edit, "disproved", "STEP_UP_ATTESTATION_SNAPSHOT_HASH_MISMATCH"),
        "aaguid not admitted": (aaguid_not_admitted, "disproved", "STEP_UP_ATTESTATION_SNAPSHOT_HASH_MISMATCH"),
        "other anchor": (other_anchor, "disproved", "STEP_UP_ATTESTATION_SNAPSHOT_HASH_MISMATCH"),
        "other credential": (other_credential, "disproved", "STEP_UP_ATTESTATION_KEY_MISMATCH"),
        "other rp": (other_rp, "disproved", "STEP_UP_ATTESTATION_RP_ID_HASH_MISMATCH"),
        "exported aaguid": (exported_aaguid, "disproved", "STEP_UP_ATTESTATION_AAGUID_MISMATCH"),
    }
    for name, (mutate, verdict, code) in cases.items():
        env = Env(env.tmp_path)
        claim = _attestation(env, mutate)
        assert (claim["verdict"], claim["reason_code"]) == (verdict, code), name


def test_attestation_checks_without_a_signed_manifest(env: Env) -> None:
    """With no trusted manifest the snapshot's own content is the only input."""

    def aaguid_not_admitted(record):
        snapshot = record["credential_registration"]["admission_snapshot"]
        snapshot["document"]["entries"][0]["aaguids"] = ["aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"]
        snapshot["snapshot_hash"] = _repin(snapshot["document"])

    def other_anchor(record):
        snapshot = record["credential_registration"]["admission_snapshot"]
        snapshot["document"]["entries"][0]["trust_anchors"][0]["der_base64"] = base64.b64encode(
            _leaf_der(record)
        ).decode()
        snapshot["snapshot_hash"] = _repin(snapshot["document"])

    # Unpinned, the snapshot (trust anchors included) is the exporter's word.
    report = step_up.verify_step_up_evidence(
        env.with_registration_client_data(), verify_manifest_signature=None
    )
    claim = _only(report, 0, step_up.CLAIM_ATTESTATION)
    assert (claim["verdict"], claim["reason_code"]) == (
        "insufficient_evidence",
        "STEP_UP_ATTESTATION_SNAPSHOT_UNPINNED",
    )
    original = env.export["step_ups"][0]["credential_registration"]["admission_snapshot"]["snapshot_hash"]
    report = step_up.verify_step_up_evidence(
        env.with_registration_client_data(),
        verify_manifest_signature=None,
        pinned_snapshot_hashes=(original,),
    )
    assert _only(report, 0, step_up.CLAIM_ATTESTATION)["verdict"] == "supported"
    # A caller who pins a snapshot still gets the admission and chain checks.
    for mutate, code in (
        (aaguid_not_admitted, "STEP_UP_ATTESTATION_AAGUID_NOT_ADMITTED"),
        (other_anchor, "STEP_UP_ATTESTATION_CHAIN_INVALID"),
    ):
        document = env.with_registration_client_data()
        mutate(document["step_ups"][0])
        pinned = document["step_ups"][0]["credential_registration"]["admission_snapshot"]["snapshot_hash"]
        report = step_up.verify_step_up_evidence(
            document, verify_manifest_signature=None, pinned_snapshot_hashes=(pinned,)
        )
        claim = _only(report, 0, step_up.CLAIM_ATTESTATION)
        assert (claim["verdict"], claim["reason_code"]) == ("disproved", code)


def _leaf_der(record: dict[str, Any]) -> bytes:
    raw = _b64u_decode(record["credential_registration"]["attestation_object"])
    attestation, _ = step_up._read_cbor_item(raw, 0)
    return attestation["attStmt"]["x5c"][0]


# --- CLI --------------------------------------------------------------------


def test_cli_routes_and_verifies_the_export(env: Env, tmp_path: Path, capsys) -> None:
    path = tmp_path / "step-up-evidence.json"
    path.write_text(json.dumps(env.export), encoding="utf-8")
    assert main([str(path), "--trust-root", str(env.root)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("VERIFIED")
    assert "step_up.assertion.v1: supported" in out
    assert "step_up.credential_status.v1: supported" in out
    assert "STEP_UP_ATTESTATION_SIGNATURE_UNCHECKED" in out
    assert step_up.STEP_UP_HUMAN_READ_NOT_ESTABLISHED in out
    assert main(["step-up-evidence", str(path), "--trust-root", str(env.root), "--require-attestation"]) == 1
    capsys.readouterr()
    assert main(["step-up-evidence", str(path), "--json", "--trust-root", str(env.root)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True
    assert report["required_claims"] == list(step_up.DEFAULT_REQUIRED_CLAIMS)


def test_cli_without_a_trust_root_for_the_test_key_fails(env: Env, tmp_path: Path) -> None:
    path = tmp_path / "step-up-evidence.json"
    path.write_text(json.dumps(env.export), encoding="utf-8")
    # The bundled Keel trust root does not pin the keel-api test signing key.
    assert main(["step-up-evidence", str(path)]) == 1


def test_not_a_step_up_export(env: Env) -> None:
    report = env.verify({"profile": "something.else"})
    assert report["ok"] is False and report["error"].startswith("STEP_UP_EVIDENCE_SCHEMA")
    empty = copy.deepcopy(env.export)
    empty["step_ups"] = []
    assert env.verify(empty)["error"].startswith("STEP_UP_EVIDENCE_EMPTY")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r["step_up_assertion"].update(public_key_cose=7),
        lambda r: r["step_up_assertion"].update(client_data_json=[]),
        lambda r: r["step_up_assertion"].update(authenticator_data=None),
        lambda r: r["step_up_assertion"].update(commitment={"version": []}),
        lambda r: r.update(terms=[1, 2]),
        lambda r: r.update(action="x"),
        lambda r: r["credential_registration"].update(attestation_object="AAAA"),
        lambda r: r["credential_registration"].update(path_building_intermediates=[5]),
        lambda r: r["credential_registration"].update(admission_snapshot={"document": []}),
        lambda r: r["credential_registration"].update(aaguid=None, registered_at=7),
    ],
)
def test_hostile_shapes_fail_closed_without_crashing(env: Env, mutate) -> None:
    document = env.with_registration_client_data()
    mutate(document["step_ups"][0])
    report = env.verify(
        document,
        required_claims=(*step_up.DEFAULT_REQUIRED_CLAIMS, step_up.CLAIM_ATTESTATION),
    )
    assert report["ok"] is False
    assert any(
        claim["verdict"] != "supported" for claim in report["step_ups"][0]["claims"]
    )


# --- Completeness of the list -----------------------------------------------


def test_an_older_export_is_never_presented_as_complete(
    env: Env, tmp_path: Path, capsys
) -> None:
    path = tmp_path / "step-up-evidence.json"
    path.write_text(json.dumps(env.export), encoding="utf-8")
    assert main([str(path), "--trust-root", str(env.root)]) == 0
    out = capsys.readouterr().out
    count = len(env.export["step_ups"])
    assert out.splitlines()[0].startswith(f"VERIFIED ({count} step-up")
    assert "the list may be incomplete" in out.splitlines()[0]
    assert "completeness of the list: not established" in out

    assert main([str(path), "--json", "--trust-root", str(env.root)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["step_up_count"] == count
    assert report["completeness"]["verdict"] == "not_established"
    assert report["completeness"]["reason_code"] == "STEP_UP_LIST_NOT_SIGNED"


@pytest.mark.parametrize("position", [0, 1, 2])
def test_a_step_up_removed_from_an_older_export_fails(env: Env, position: int) -> None:
    # Keel's signed manifest still names it, so its removal shows.
    document = copy.deepcopy(env.export)
    del document["step_ups"][position]
    report = env.verify(document)
    assert report["ok"] is False
    assert report["completeness"]["reason_code"] == "STEP_UP_LIST_MISMATCH"


def test_a_repeated_step_up_fails(env: Env) -> None:
    document = copy.deepcopy(env.export)
    document["step_ups"].append(copy.deepcopy(document["step_ups"][0]))
    report = env.verify(document)
    assert report["ok"] is False
    assert report["step_ups"][-1]["error"] == "STEP_UP_RECORD_REPEATED"


# --- Keel's signed list of step-ups -------------------------------------------


class SignedList:
    """The keel-api vector, re-signed as an export that carries Keel's list."""

    def __init__(self, env: Env, tmp_path: Path) -> None:
        self.private = Ed25519PrivateKey.generate()
        public = _public(self.private)
        key_id = env.vector["binding_key_id"]
        self.export_private = Ed25519PrivateKey.generate()
        self.root = _trust_root(
            tmp_path,
            binding_key_id=key_id,
            binding_public_key=public,
            export_private=self.export_private,
        )
        self.path = tmp_path / "step-up-evidence.json"
        self.document = copy.deepcopy(env.export)
        self.old_manifest = copy.deepcopy(self.document["credential_status_manifest"])
        self.sign_manifest(self.old_manifest)
        manifest = self.document["credential_status_manifest"]
        manifest["manifest_type"] = step_up.CREDENTIAL_STATUS_MANIFEST_TYPE_V2
        manifest["step_up_export_statement_due"] = True
        self.sign_manifest(manifest)
        ids = [r["step_up_assertion"]["id"] for r in self.document["step_ups"]]
        self.document["step_up_export_statement"] = {
            "statement_version": step_up.EXPORT_STATEMENT_VERSION,
            "project_id": self.document["project_id"],
            "subject": copy.deepcopy(self.document["subject"]),
            "computed_at": manifest["computed_at"],
            "step_up_assertion_ids": ids,
            "step_up_count": len(ids),
        }
        self.sign_statement()

    @property
    def statement(self) -> dict[str, Any]:
        return self.document["step_up_export_statement"]

    def _sign(self, message: bytes, private: Ed25519PrivateKey | None = None) -> str:
        signature = (private or self.private).sign(message)
        return "ed25519:" + base64.b64encode(signature).decode("ascii")

    def sign_manifest(self, manifest: dict[str, Any]) -> None:
        manifest["manifest_hash"] = step_up.manifest_hash(manifest)
        manifest["signature"] = self._sign(manifest["manifest_hash"].encode())

    def sign_statement(self, name: str | None = "step_up_export") -> None:
        self.statement["signature_message"] = "dsse-digest-v1"
        if name is None:
            del self.statement["signature_message"]
        digest = step_up.export_statement_hash(self.statement)
        self.statement["content_hash"] = digest
        public = _public(self.export_private)
        self.statement["public_key"] = public
        self.statement["key_id"] = verifier._public_key_fingerprint(public)
        self.statement["signature"] = self._sign(
            digest.encode() if name is None else signature_message.typed_message(name, digest),
            self.export_private,
        )

    def run(self, capsys) -> tuple[int, dict[str, Any]]:
        self.path.write_text(json.dumps(self.document), encoding="utf-8")
        capsys.readouterr()
        code = main([str(self.path), "--json", "--trust-root", str(self.root)])
        return code, json.loads(capsys.readouterr().out)["completeness"]


@pytest.fixture
def signed_list(env: Env, tmp_path: Path) -> SignedList:
    return SignedList(env, tmp_path)


def test_a_signed_list_is_reported_as_complete(signed_list: SignedList, capsys) -> None:
    code, completeness = signed_list.run(capsys)
    assert code == 0
    assert completeness["verdict"] == "established"
    assert main([str(signed_list.path), "--trust-root", str(signed_list.root)]) == 0
    out = capsys.readouterr().out
    assert "Keel signed this list" in out.splitlines()[0]
    assert "may be incomplete" not in out


def _duplicate_last(document: dict[str, Any]) -> None:
    document["step_ups"].append(copy.deepcopy(document["step_ups"][-1]))


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (lambda d: d["step_ups"].pop(0), "STEP_UP_LIST_MISMATCH"),
        (lambda d: d["step_ups"].pop(), "STEP_UP_LIST_MISMATCH"),
        (lambda d: d["step_ups"].reverse(), "STEP_UP_LIST_MISMATCH"),
        (_duplicate_last, "STEP_UP_LIST_MISMATCH"),
        (lambda d: d.pop("step_up_export_statement"), "STEP_UP_EXPORT_STATEMENT_MISSING"),
        (lambda d: d.update(step_up_export_statement=None), "STEP_UP_EXPORT_STATEMENT_MISSING"),
        (lambda d: d.update(step_up_export_statement=[]), "STEP_UP_EXPORT_STATEMENT_INVALID"),
        (lambda d: d["step_up_export_statement"].update(extra=1), "STEP_UP_EXPORT_STATEMENT_INVALID"),
        (
            lambda d: d["step_up_export_statement"]["step_up_assertion_ids"].pop(),
            "STEP_UP_EXPORT_STATEMENT_INVALID",
        ),
        (
            lambda d: d["step_up_export_statement"].update(statement_version="keel.step_up_export_statement.v2"),
            "STEP_UP_EXPORT_STATEMENT_UNSUPPORTED",
        ),
        (
            lambda d: d["step_up_export_statement"].pop("signature_message"),
            "STEP_UP_EXPORT_STATEMENT_INVALID",
        ),
    ],
)  # fmt: skip
def test_a_changed_signed_list_fails(signed_list: SignedList, capsys, change, code) -> None:
    change(signed_list.document)
    exit_code, completeness = signed_list.run(capsys)
    assert exit_code == 1
    assert completeness["reason_code"] == code


def test_dropping_a_step_up_and_its_id_breaks_the_signature(
    signed_list: SignedList, capsys
) -> None:
    signed_list.document["step_ups"].pop()
    statement = signed_list.statement
    statement["step_up_assertion_ids"].pop()
    statement["step_up_count"] -= 1
    statement["content_hash"] = step_up.export_statement_hash(statement)
    code, completeness = signed_list.run(capsys)
    assert code == 1
    assert completeness["reason_code"] == "STEP_UP_EXPORT_STATEMENT_SIGNATURE_INVALID"


def test_the_notice_that_a_list_is_due_cannot_be_removed(
    signed_list: SignedList, capsys
) -> None:
    del signed_list.document["step_up_export_statement"]
    manifest = signed_list.document["credential_status_manifest"]
    del manifest["step_up_export_statement_due"]
    manifest["manifest_type"] = step_up.CREDENTIAL_STATUS_MANIFEST_TYPE
    manifest["manifest_hash"] = step_up.manifest_hash(manifest)
    code, _ = signed_list.run(capsys)
    assert code == 1


@pytest.mark.parametrize("name", [None, *sorted(signature_message.NAMES - {"step_up_export"})])
def test_a_list_signed_as_another_type_fails(
    signed_list: SignedList, capsys, name: str | None
) -> None:
    signed_list.sign_statement(name)
    assert signed_list.run(capsys)[0] == 1


@pytest.mark.parametrize(
    "change",
    [
        {"project_id": "00000000-0000-4000-8000-000000000000"},
        {"subject": {"kind": "standing_approval", "id": "other"}},
        {"computed_at": "2026-01-02T00:00:00+00:00"},
    ],
    ids=lambda change: next(iter(change)),
)
def test_a_genuine_list_from_another_export_fails(
    signed_list: SignedList, capsys, change: dict[str, Any]
) -> None:
    signed_list.statement.update(change)
    signed_list.sign_statement()
    code, completeness = signed_list.run(capsys)
    assert code == 1
    assert completeness["reason_code"] == "STEP_UP_EXPORT_STATEMENT_SCOPE_MISMATCH"


@pytest.mark.parametrize("count", [True, 0, "3", 3.0, None])
def test_a_count_that_is_not_the_length_fails(
    signed_list: SignedList, capsys, count: Any
) -> None:
    signed_list.statement["step_up_count"] = count
    signed_list.sign_statement()
    code, completeness = signed_list.run(capsys)
    assert code == 1
    assert completeness["reason_code"] == "STEP_UP_EXPORT_STATEMENT_INVALID"


def test_a_key_for_another_purpose_cannot_sign_the_list(signed_list: SignedList, capsys) -> None:
    signed_list.export_private = signed_list.private
    signed_list.sign_statement()
    signed_list.statement["key_id"] = signed_list.document["credential_status_manifest"][
        "signer"
    ]["key_id"]
    code, completeness = signed_list.run(capsys)
    assert code == 1
    assert completeness["reason_code"] == "STEP_UP_EXPORT_STATEMENT_SIGNATURE_INVALID"


def test_a_signed_list_shorter_than_the_manifest_fails(signed_list: SignedList, capsys) -> None:
    signed_list.document["step_ups"].pop()
    signed_list.statement["step_up_assertion_ids"].pop()
    signed_list.statement["step_up_count"] -= 1
    signed_list.sign_statement()
    code, completeness = signed_list.run(capsys)
    assert code == 1
    assert completeness["reason_code"] == "STEP_UP_LIST_MISMATCH"


@pytest.mark.parametrize("value", [False, None, 1, "true", "required"])
def test_the_due_notice_is_true_or_refused(signed_list: SignedList, capsys, value: Any) -> None:
    manifest = signed_list.document["credential_status_manifest"]
    manifest["step_up_export_statement_due"] = value
    signed_list.sign_manifest(manifest)
    assert signed_list.run(capsys)[0] == 1


def test_a_statement_in_an_older_export_is_still_checked(
    signed_list: SignedList, capsys
) -> None:
    signed_list.document["credential_status_manifest"] = signed_list.old_manifest
    assert signed_list.run(capsys)[0] == 0
    signed_list.document["step_ups"].reverse()
    code, completeness = signed_list.run(capsys)
    assert code == 1
    assert completeness["reason_code"] == "STEP_UP_LIST_MISMATCH"
    signed_list.document["step_ups"].reverse()

    del signed_list.document["step_up_export_statement"]
    code, completeness = signed_list.run(capsys)
    assert code == 0
    assert completeness == step_up.STEP_UP_LIST_COMPLETENESS
