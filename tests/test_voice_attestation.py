from __future__ import annotations

import base64
import json

import pytest

from conftest import keypair, write_json
from pathlib import Path

from keel_verifier import verifier


REPO_ROOT = Path(__file__).resolve().parents[1]
VOICE_SAMPLE = REPO_ROOT / "sample" / "voice_session_export.json"
VOICE_SAMPLE_V3 = REPO_ROOT / "sample" / "voice_session_export_v3.json"
# Built by keel-api's own assembly code (app/services/voice_attestation.py at
# keel-api 823a2c3d) with a synthetic signing key; its RFC 3161 receipt is the
# real DigiCert receipt from tests/fixtures/tsa/public_ca_receipts_v1.json.
VOICE_SAMPLE_V4 = REPO_ROOT / "sample" / "voice_session_export_v4.json"
VOICE_SAMPLE_V4_PUBLIC_KEY = "ed25519:AcCEzXimxmLlid18yOj1yxHBsFwvCDuavPwrIybTufo="


def test_phase_a_voice_attestation_v1_happy_path(run_cli):
    result = run_cli(str(VOICE_SAMPLE), "--self-attested", "--no-tsa")

    assert result.returncode == 0, result.stderr
    assert "SELF-ATTESTED (UNTRUSTED):" in result.stdout
    assert "VERIFIED:" not in result.stdout
    assert "sess_voice_sample_phase_a" in result.stdout
    assert "[PASS] issuer_signature" in result.stdout
    assert "[PASS] chain_integrity (2 events)" in result.stdout
    assert "[SKIP] rfc3161_timestamp_receipt (0 receipt(s))" in result.stdout


def test_phase_a_voice_attestation_v3_happy_path(run_cli):
    result = run_cli(str(VOICE_SAMPLE_V3), "--self-attested", "--no-tsa")

    assert result.returncode == 0, result.stderr
    assert "SELF-ATTESTED (UNTRUSTED):" in result.stdout
    assert "VERIFIED:" not in result.stdout
    assert "sess_voice_sample_phase_a" in result.stdout
    assert "[PASS] issuer_signature" in result.stdout
    assert "[PASS] chain_integrity (2 events)" in result.stdout
    assert "[SKIP] rfc3161_timestamp_receipt (0 receipt(s))" in result.stdout


def test_phase_a_voice_attestation_v1_tamper_detection(tmp_path, run_cli):
    artifact = json.loads(VOICE_SAMPLE.read_text(encoding="utf-8"))
    artifact["chain"][1]["decision"] = "denied"
    tampered_path = tmp_path / "voice_session_export_tampered.json"
    tampered_path.write_text(json.dumps(artifact), encoding="utf-8")

    result = run_cli(str(tampered_path))

    assert result.returncode == 1
    assert "FAILED:" in result.stderr
    assert "issuer_signature" in result.stderr
    assert "chain_integrity" in result.stderr


def test_phase_a_voice_attestation_v3_hash_tamper_detection(tmp_path, run_cli):
    artifact = json.loads(VOICE_SAMPLE_V3.read_text(encoding="utf-8"))
    artifact["chain"][0]["canonicalized_payload_hash"] = (
        "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    )
    tampered_path = tmp_path / "voice_session_export_v3_tampered.json"
    tampered_path.write_text(json.dumps(artifact), encoding="utf-8")

    result = run_cli(str(tampered_path))

    assert result.returncode == 1
    assert "FAILED:" in result.stderr
    assert "issuer_signature" in result.stderr
    assert "chain_integrity" in result.stderr


def test_phase_a_format_auto_detection_programmatic_api():
    result = verifier.verify(VOICE_SAMPLE, self_attested=True, check_tsa=False)

    assert result.ok
    assert result.artifact["kind"] == "voice_session_attestation"
    assert result.artifact["session_id"] == "sess_voice_sample_phase_a"


def test_phase_a_v3_format_auto_detection_programmatic_api():
    result = verifier.verify(VOICE_SAMPLE_V3, self_attested=True, check_tsa=False)

    assert result.ok
    assert result.artifact["kind"] == "voice_session_attestation"
    assert result.artifact["session_id"] == "sess_voice_sample_phase_a"


def test_legacy_checkpoint_still_uses_legacy_verification_path():
    result = verifier.verify(REPO_ROOT / "sample" / "export.json", self_attested=True)

    assert result.ok
    assert result.artifact["kind"] == "checkpoint"
    assert result.checkpoint_id == "11111111-2222-3333-4444-555555555555"


def _resign(artifact, private_key, public_key, key_id):
    canonical = verifier._voice_attestation_canonical_json_bytes(
        verifier._voice_attestation_signature_payload(artifact)
    )
    artifact["signatures"] = [{
        "algorithm": "ed25519", "public_key": public_key, "key_id": key_id,
        "key_purpose": "export_signing",
        "content_hash": verifier._voice_attestation_sha256_prefixed(canonical),
        "signature": "ed25519:" + base64.b64encode(private_key.sign(canonical)).decode(),
        "signed_at": "2000-01-01T00:00:00Z",
    }]
    return artifact


@pytest.mark.parametrize("sample", [VOICE_SAMPLE, VOICE_SAMPLE_V3, VOICE_SAMPLE_V4])
def test_fresh_embedded_key_rejected_by_default(tmp_path, run_cli, sample):
    private, public, key_id = keypair()
    artifact = _resign(json.loads(sample.read_text()), private, public, key_id)
    path = write_json(tmp_path / "attacker.json", artifact)
    # The same internally valid object is rejected through both public entry points.
    assert verifier.verify_attestation_artifact(artifact, check_tsa=False)["verdict"] == "fail"
    assert not verifier.verify(path, check_tsa=False).ok
    result = run_cli(str(path), "--no-tsa")
    assert result.returncode == 1
    assert "issuer_signature" in result.stderr
    assert "VERIFIED:" not in result.stdout
    assert verifier.verify(path, public_key=public, check_tsa=False).ok
    assert not verifier.verify(path, public_key=keypair()[1], check_tsa=False).ok


def test_self_attested_json_provenance_and_skipped_tsa(run_cli):
    result = run_cli(str(VOICE_SAMPLE), "--self-attested", "--no-tsa", "--json")
    assert result.returncode == 0
    report = json.loads(result.stdout)
    assert report["self_attested"] is True
    assert report["trust_source"].startswith("self-attested")
    assert report["tsa"]["checked"] is False
    assert report["tsa"]["verified"] is None
    assert report["tsa_chain_validation"] == "not_validated"
    assert report["tsa_receipts"][0]["verified"] is None


@pytest.mark.parametrize("status,valid_from,valid_to,accepted", [
    ("active", "2026-01-01T00:00:00Z", None, True),
    ("retired", "2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z", True),
    ("revoked", "2026-01-01T00:00:00Z", None, False),
    ("compromised", "2026-01-01T00:00:00Z", None, False),
    ("active", "2026-06-01T00:00:00Z", None, False),
    ("retired", "2026-01-01T00:00:00Z", "2026-05-01T00:00:00Z", False),
])
def test_manifest_key_lifecycle_uses_signed_issued_at(
    tmp_path, status, valid_from, valid_to, accepted,
):
    private, public, key_id = keypair()
    artifact = _resign(json.loads(VOICE_SAMPLE.read_text()), private, public, key_id)
    manifest = write_json(tmp_path / "keys.json", {"keys": [{
        "key_id": key_id, "public_key": public, "purpose": "export_signing",
        "status": status, "valid_from": valid_from, "valid_to": valid_to,
    }]})
    result = verifier.verify_attestation_artifact(
        artifact, key_manifest=str(manifest), check_tsa=False,
    )
    assert (result["verdict"] == "pass") is accepted


@pytest.mark.parametrize("sample", [VOICE_SAMPLE, VOICE_SAMPLE_V3])
def test_matching_imprint_unsigned_cms_rejected(run_cli, sample):
    # Shipped samples contain a matching imprint but no authentic CMS signer.
    artifact = json.loads(sample.read_text())
    receipt = artifact["rfc3161_timestamp_receipt"]
    assert verifier._verify_tsa_receipt(
        receipt["tsa_response_base64"], receipt["request_hash"].removeprefix("sha256:")
    )[0]
    result = verifier.verify_attestation_artifact(artifact, self_attested=True)
    timestamp = next(c for c in result["checks"] if c["name"] == "rfc3161_timestamp_receipt")
    assert timestamp["result"] == "fail"
    assert result["verdict"] == "fail"
    cli = run_cli(str(sample), "--self-attested")
    assert cli.returncode == 1


def _public_tsa_artifact():
    artifact = json.loads(VOICE_SAMPLE.read_text())
    receipt = json.loads(
        (REPO_ROOT / "tests/fixtures/tsa/public_ca_receipts_v1.json").read_text()
    )["receipts"][0]
    head = "sha256:" + receipt["content_hash_hex"]
    artifact["project_chain_head"]["content_hash"] = head
    artifact["timestamp_receipts"] = [{
        "request_hash": head, "covers_chain_head_hash": head,
        "tsa_response_base64": receipt["receipt_b64"], "provider": receipt["provider"],
    }]
    artifact.pop("rfc3161_timestamp_receipt")
    private, public, key_id = keypair()
    return _resign(artifact, private, public, key_id), public


def test_trusted_voice_and_real_tsa_success(tmp_path, run_cli):
    artifact, public = _public_tsa_artifact()
    path = write_json(tmp_path / "voice.json", artifact)
    result = verifier.verify(path, public_key=public)
    assert result.ok, result.error
    assert result.trust_source == "user-supplied"
    assert not result.self_attested
    assert result.tsa_verified is True
    assert result.tsa_chain_validation == "validated"
    assert result.tsa_trust["revocation_checked"] is True
    cli = run_cli(str(path), "--public-key", public)
    assert cli.returncode == 0, cli.stderr
    assert "VERIFIED:" in cli.stdout


def test_tsa_unsupported_runtime_fails_closed(monkeypatch):
    artifact, public = _public_tsa_artifact()
    monkeypatch.setattr(verifier, "_openssl_tsa_runtime_status", lambda: {
        "supported": False, "verification_error": "unsupported test runtime",
    })
    result = verifier.verify_attestation_artifact(artifact, public_key=public)
    assert result["verdict"] == "fail"
    assert result["tsa_trust"]["tsa_chain_validation"] == "not_validated"


def test_tsa_other_receipt_copy_cannot_bypass_binding():
    artifact, public = _public_tsa_artifact()
    artifact["rfc3161_timestamp_receipt"] = {
        **artifact["timestamp_receipts"][0], "request_hash": "sha256:" + "00" * 32,
    }
    # Pinning the issuer cannot make a mismatching receipt pass.
    private, public, key_id = keypair()
    _resign(artifact, private, public, key_id)
    result = verifier.verify_attestation_artifact(artifact, public_key=public)
    assert result["verdict"] == "fail"
    assert any("project_chain_head" in c.get("reason", "") for c in result["failed_checks"])


@pytest.mark.parametrize("embedded_prefix,trusted_prefix", [(True, False), (False, True)])
def test_equivalent_voice_key_encodings(tmp_path, embedded_prefix, trusted_prefix):
    private, public, key_id = keypair()
    artifact = _resign(json.loads(VOICE_SAMPLE.read_text()), private, public, key_id)
    artifact["signatures"][0]["public_key"] = public if embedded_prefix else public.removeprefix("ed25519:")
    trusted = public if trusted_prefix else public.removeprefix("ed25519:")
    path = write_json(tmp_path / "voice.json", artifact)
    assert verifier.verify(path, public_key=trusted, check_tsa=False).ok


# ─── Schema v4 (artifact 1.3.0): erasable voice identity ─────────────


def _v4():
    return json.loads(VOICE_SAMPLE_V4.read_text(encoding="utf-8"))


def _rehash_chain(artifact):
    previous = verifier.VOICE_ATTESTATION_CHAIN_GENESIS_HASH
    for entry in artifact["chain"]:
        entry["previous_content_hash"] = previous
        entry["content_hash"] = verifier._voice_attestation_chain_entry_hash(entry)
        previous = entry["content_hash"]
    artifact["chain_head"]["content_hash"] = previous
    return artifact


def _resigned_v4(mutate):
    artifact = _v4()
    mutate(artifact)
    private, public, key_id = keypair()
    return _resign(artifact, private, public, key_id), public


def _failed(result, name):
    return next(c for c in result["failed_checks"] if c["name"] == name)


def test_phase_a_voice_attestation_v4_happy_path(run_cli):
    result = run_cli(str(VOICE_SAMPLE_V4), "--self-attested", "--no-tsa")

    assert result.returncode == 0, result.stderr
    assert "SELF-ATTESTED (UNTRUSTED):" in result.stdout
    assert "VERIFIED:" not in result.stdout
    assert "sess_voice_sample_v4" in result.stdout
    assert "[PASS] artifact_schema" in result.stdout
    assert "[PASS] issuer_signature" in result.stdout
    assert "[PASS] chain_integrity (2 events)" in result.stdout
    assert "[PASS] policy_snapshot_hash" in result.stdout


def test_phase_a_voice_attestation_v4_shape_matches_keel_api_output():
    artifact = _v4()
    assert artifact["schema_version"] == 4
    assert artifact["artifact_version"] == "1.3.0"
    assert artifact["session_metadata"]["evidence_subject_ref"]
    permits = artifact["permits"]
    for permit in [permits["parent_session_permit"], *permits["child_tool_call_permits"]]:
        assert "custom_metadata" not in permit
        assert "custom_metadata_hash" in permit
    assert permits["parent_session_permit"]["custom_metadata_hash"].startswith("sha256:")
    assert permits["child_tool_call_permits"][0]["custom_metadata_hash"] is None
    # One verified voice atom carries the wire binding; the tool-call entry does not.
    assert [("voice_wire_event_hash" in e) for e in artifact["chain"]] == [True, False]
    assert artifact["artifact_ref"]["type"] == "voice_session_attestation"


def test_phase_a_voice_attestation_v4_trusted_key_and_real_tsa(tmp_path, run_cli):
    result = verifier.verify(VOICE_SAMPLE_V4, public_key=VOICE_SAMPLE_V4_PUBLIC_KEY)
    assert result.ok, result.error
    assert result.trust_source == "user-supplied"
    assert not result.self_attested
    assert result.tsa_verified is True
    assert result.tsa_chain_validation == "validated"
    assert result.artifact["kind"] == "voice_session_attestation"
    assert result.artifact["session_id"] == "sess_voice_sample_v4"
    cli = run_cli(str(VOICE_SAMPLE_V4), "--public-key", VOICE_SAMPLE_V4_PUBLIC_KEY)
    assert cli.returncode == 0, cli.stderr
    assert "VERIFIED:" in cli.stdout
    assert "[PASS] rfc3161_timestamp_receipt (1 receipt(s))" in cli.stdout


def test_phase_a_voice_attestation_v4_default_trust_rejects_sample(run_cli):
    # Signed by a synthetic key, not a Keel production key.
    result = run_cli(str(VOICE_SAMPLE_V4), "--no-tsa")
    assert result.returncode == 1
    assert "issuer_signature" in result.stderr


@pytest.mark.parametrize("path,value", [
    (("session_metadata", "evidence_subject_ref"), "c4d1e8f2-6a3b-4f90-8e1d-000000000000"),
    (("permits", "parent_session_permit", "custom_metadata_hash"), "sha256:" + "0" * 64),
])
def test_phase_a_voice_attestation_v4_identity_tamper_detection(path, value):
    artifact = _v4()
    target = artifact
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    result = verifier.verify_attestation_artifact(
        artifact, public_key=VOICE_SAMPLE_V4_PUBLIC_KEY, check_tsa=False,
    )
    assert result["verdict"] == "fail"
    assert [c["name"] for c in result["failed_checks"]] == ["issuer_signature"]


def test_phase_a_voice_attestation_v4_wire_hash_tamper_detection():
    artifact = _v4()
    artifact["chain"][0]["voice_wire_event_hash"] = "sha256:" + "0" * 64
    result = verifier.verify_attestation_artifact(
        artifact, public_key=VOICE_SAMPLE_V4_PUBLIC_KEY, check_tsa=False,
    )
    assert {c["name"] for c in result["failed_checks"]} == {"issuer_signature", "chain_integrity"}


def _drop_custom_metadata_hash(artifact):
    del artifact["permits"]["parent_session_permit"]["custom_metadata_hash"]


def _embed_custom_metadata(artifact):
    artifact["permits"]["parent_session_permit"]["custom_metadata"] = {"case_ref": "x"}


def _bad_custom_metadata_hash(artifact):
    artifact["permits"]["child_tool_call_permits"][0]["custom_metadata_hash"] = "abc"


def _drop_subject_ref(artifact):
    del artifact["session_metadata"]["evidence_subject_ref"]


def _blank_subject_ref(artifact):
    artifact["session_metadata"]["evidence_subject_ref"] = ""


def _permits_not_object(artifact):
    artifact["permits"] = []


@pytest.mark.parametrize("mutate,reason", [
    (_embed_custom_metadata, "schema v4 permit embeds custom_metadata"),
    (_drop_custom_metadata_hash, "schema v4 permit must carry custom_metadata_hash"),
    (_bad_custom_metadata_hash, "schema v4 permit custom_metadata_hash is invalid"),
    (_drop_subject_ref, "schema v4 session_metadata must carry evidence_subject_ref"),
    (_blank_subject_ref, "schema v4 session_metadata.evidence_subject_ref is invalid"),
    (_permits_not_object, "schema v4 permits must be an object"),
])
def test_phase_a_voice_attestation_v4_identity_shape_fails_closed(mutate, reason):
    # Re-signed so only the schema rule can fail.
    artifact, public = _resigned_v4(mutate)
    result = verifier.verify_attestation_artifact(artifact, public_key=public, check_tsa=False)
    assert result["verdict"] == "fail"
    assert [c["name"] for c in result["failed_checks"]] == ["artifact_schema"]
    assert _failed(result, "artifact_schema")["reason"] == reason


def _wire_without_key(artifact):
    del artifact["chain"][0]["voice_verified_key_id"]
    _rehash_chain(artifact)


def _key_without_wire(artifact):
    del artifact["chain"][0]["voice_wire_event_hash"]
    _rehash_chain(artifact)


def _bad_wire_hash(artifact):
    artifact["chain"][0]["voice_wire_event_hash"] = "sha256:XYZ"
    _rehash_chain(artifact)


def _blank_wire_key(artifact):
    artifact["chain"][0]["voice_verified_key_id"] = ""
    _rehash_chain(artifact)


def _embedded_payload(artifact):
    artifact["chain"][1]["canonicalized_payload"] = {"tool": "lookup_order_status"}
    _rehash_chain(artifact)


def _not_hash_only(artifact):
    artifact["chain"][1]["payload_materialization"] = "embedded"
    _rehash_chain(artifact)


@pytest.mark.parametrize("mutate,reason", [
    (_wire_without_key, "chain entry 1 voice_wire_event_hash and voice_verified_key_id must appear together"),
    (_key_without_wire, "chain entry 1 voice_wire_event_hash and voice_verified_key_id must appear together"),
    (_bad_wire_hash, "chain entry 1 voice_wire_event_hash is invalid"),
    (_blank_wire_key, "chain entry 1 voice_verified_key_id is invalid"),
    (_embedded_payload, "chain entry 2 embeds payload material in schema v4"),
    (_not_hash_only, "chain entry 2 payload_materialization must be hash_only"),
])
def test_phase_a_voice_attestation_v4_chain_shape_fails_closed(mutate, reason):
    artifact, public = _resigned_v4(mutate)
    result = verifier.verify_attestation_artifact(artifact, public_key=public, check_tsa=False)
    assert result["verdict"] == "fail"
    assert [c["name"] for c in result["failed_checks"]] == ["chain_integrity"]
    assert _failed(result, "chain_integrity")["reason"] == reason


@pytest.mark.parametrize("schema_version,artifact_version", [
    (4, "1.2.0"),
    (3, "1.3.0"),
    (4, "1.4.0"),
    (5, "1.3.0"),
    (5, "1.4.0"),
    (2, "1.1.0"),
])
def test_phase_a_voice_attestation_version_pairs_fail_closed(schema_version, artifact_version):
    def mutate(artifact):
        artifact["schema_version"] = schema_version
        artifact["artifact_version"] = artifact_version

    artifact, public = _resigned_v4(mutate)
    result = verifier.verify_attestation_artifact(artifact, public_key=public, check_tsa=False)
    assert result["verdict"] == "fail"
    assert _failed(result, "artifact_schema")["reason"] == (
        "unsupported voice-session attestation schema/version"
    )


def test_phase_a_voice_attestation_v3_rules_unchanged_by_v4():
    # v4-only identity rules do not apply to v3 artifacts, which embed
    # permit custom_metadata and have no evidence_subject_ref.
    artifact = json.loads(VOICE_SAMPLE_V3.read_text(encoding="utf-8"))
    assert "custom_metadata" in artifact["permits"]["child_tool_call_permits"][0]
    assert "evidence_subject_ref" not in artifact["session_metadata"]
    result = verifier.verify_attestation_artifact(artifact, self_attested=True, check_tsa=False)
    assert result["verdict"] == "pass"
