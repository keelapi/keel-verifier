"""Withdrawn keys and older key lists are refused."""

from __future__ import annotations

import argparse
import base64
import json
from datetime import datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from keel_verifier import verifier

SAMPLE = Path(__file__).resolve().parents[1] / "sample" / "export.json"
PURPOSES = ("export_signing", "integrity_checkpoint", "scope_state")
START = "2020-01-01T00:00:00+00:00"
ENVELOPE_FIELDS = (
    "export_id project_id project_region_code export_type format compressed record_count "
    "content_hash filters_hash signed_at key_id public_key chain_integrity artifact_ref "
    "keel_version manifest_version files artifact_class operational_label proof_boundary "
    "sibling_artifacts semantics_pins claim_set"
).split()
LATER_THAN_ANY_ARTIFACT = "2099-01-01T00:00:00Z"


def _key(seed: int) -> tuple[Ed25519PrivateKey, str]:
    private = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return private, "ed25519:" + base64.b64encode(raw).decode()


def _entries(public_key: str, **extra) -> list[dict]:
    return [
        {
            "algorithm": "ed25519",
            "key_id": verifier._public_key_fingerprint(public_key),
            "public_key": public_key,
            "purpose": purpose,
            "status": "active",
            "valid_from": START,
            "valid_to": None,
            **extra,
        }
        for purpose in PURPOSES
    ]


@pytest.fixture
def trust(tmp_path, monkeypatch):
    """Make a key list the trust root this verifier shipped with."""
    path = tmp_path / "root.json"
    monkeypatch.setattr(verifier, "DEFAULT_TRUST_ROOT_PATH", path)
    monkeypatch.setattr(verifier, "CACHED_TRUST_ROOT_PATH", tmp_path / "no-cache.json")

    def _trust(public_key: str, **extra) -> str:
        path.write_text(json.dumps({"keys": _entries(public_key, **extra)}))
        return str(path)

    return _trust


def _export_error(export: Path, manifest: Path) -> tuple[bool, str]:
    report = verifier.verify_export_structured(
        argparse.Namespace(
            export_file=str(export),
            manifest=str(manifest),
            expected_public_key=None,
            key_manifest=None,
            key_manifest_url=None,
            self_attested=False,
            walk_events=False,
            verify_closure=False,
        )
    )
    return report.ok, str(report.error)


def _export(tmp_path: Path, signed_at: str | None) -> tuple[Path, Path, str]:
    private, public = _key(0x24)
    data = b'{"records":[]}'
    digest = verifier._content_hash(data)
    manifest = {
        "content_hash": digest,
        "signature": "ed25519:" + base64.b64encode(private.sign(digest.encode())).decode(),
        "public_key": public,
        "key_id": verifier._public_key_fingerprint(public),
    }
    if signed_at:
        manifest["signed_at"] = signed_at
    envelope = json.dumps(
        {
            "version": "keel.compliance_export.envelope.v1",
            "manifest": {name: manifest.get(name) for name in ENVELOPE_FIELDS},
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    signed = private.sign(verifier._content_hash(envelope).encode())
    manifest["envelope_version"] = "keel.compliance_export.envelope.v1"
    manifest["envelope_signature"] = "ed25519:" + base64.b64encode(signed).decode()
    (tmp_path / "e.json").write_bytes(data)
    (tmp_path / "m.json").write_text(json.dumps(manifest))
    return tmp_path / "e.json", tmp_path / "m.json", public


@pytest.mark.parametrize("status", ["active", "retired", "compromised"])
@pytest.mark.parametrize("field", ["compromised_at", "revoked_at"])
@pytest.mark.parametrize("signed_at", [None, "2026-01-01T00:00:00Z", "2026-12-01T00:00:00Z"])
def test_export_key_with_a_withdrawal_date_is_refused(tmp_path, trust, status, field, signed_at):
    export, manifest, public = _export(tmp_path, signed_at)
    trust(public, status=status, **{field: "2026-06-01T00:00:00Z"})
    ok, error = _export_error(export, manifest)
    assert not ok
    assert "compromised" in error or "revoked" in error


def test_retired_export_key_still_verifies_old_evidence(tmp_path, trust):
    export, manifest, public = _export(tmp_path, "2026-01-01T00:00:00Z")
    trust(public, status="retired", valid_to="2026-06-01T00:00:00Z")
    assert _export_error(export, manifest)[0]


@pytest.mark.parametrize("status", ["active", "retired"])
@pytest.mark.parametrize("field", ["compromised_at", "revoked_at"])
@pytest.mark.parametrize("when", ["2020-06-01T00:00:00Z", LATER_THAN_ANY_ARTIFACT])
def test_checkpoint_key_with_a_withdrawal_date_is_refused(trust, status, field, when):
    public = json.loads(SAMPLE.read_text())["public_key"]
    trust(public)
    assert verifier.verify_checkpoint(SAMPLE, check_tsa=False).ok
    trust(public, status=status, **{field: when})
    result = verifier.verify_checkpoint(SAMPLE, check_tsa=False)
    assert not result.ok
    assert "compromised" in str(result.error) or "revoked" in str(result.error)


@pytest.mark.parametrize("status", ["active", "retired"])
@pytest.mark.parametrize("field", ["compromised_at", "revoked_at"])
@pytest.mark.parametrize("signed_at", [None, "2026-01-01T00:00:00Z", "2026-12-01T00:00:00Z"])
def test_scope_key_with_a_withdrawal_date_is_refused(trust, status, field, signed_at):
    _, public = _key(0x24)
    when = datetime.fromisoformat(signed_at.replace("Z", "+00:00")) if signed_at else None

    def resolve(source: str):
        return verifier._resolve_scope_trust_key(
            key_id=verifier._public_key_fingerprint(public),
            purpose="scope_state",
            signing_time=when,
            key_manifest_source=source,
        )

    assert resolve(trust(public))[0] == public
    assert resolve(trust(public, status=status, **{field: "2026-06-01T00:00:00Z"}))[0] is None


def _signed_list(entries: list[dict], signer: tuple[Ed25519PrivateKey, str]) -> bytes:
    private, public = signer
    document = {
        "manifest_version": "keel.public_key_manifest.v1",
        "canonicalization_profile": "keel.canonical_json.payload.v1",
        "keys": entries,
    }
    digest = verifier._content_hash(verifier._manifest_signature_payload_bytes(document))
    document["manifest_signature"] = {
        "signature_type": "ed25519.content_hash.v1",
        "purpose": "export_signing",
        "key_id": verifier._public_key_fingerprint(public),
        "public_key": public,
        "content_hash": digest,
        "signature": "ed25519:" + base64.b64encode(private.sign(digest.encode())).decode(),
    }
    return json.dumps(document).encode()


@pytest.fixture
def refresh(tmp_path, monkeypatch, capsys):
    root = tmp_path / "root.json"
    cache = tmp_path / "cache" / "trust-root.json"
    root.write_bytes(_signed_list(_entries(_key(0x24)[1]), _key(0x24)))
    monkeypatch.setattr(verifier, "DEFAULT_TRUST_ROOT_PATH", root)
    monkeypatch.setattr(verifier, "CACHED_TRUST_ROOT_PATH", cache)

    def _refresh(payload: bytes) -> tuple[int, str]:
        monkeypatch.setattr(verifier, "_fetch_manifest_bytes", lambda _url: payload)
        code = verifier.cmd_refresh_keys(argparse.Namespace(source="api"))
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    _refresh.cache = cache
    return _refresh


def test_refresh_keys_refuses_an_older_list(refresh):
    old, new = _key(0x24), _key(0x55)
    older = _signed_list(_entries(old[1]), old)
    newer = _signed_list(_entries(old[1]) + _entries(new[1]), old)
    assert refresh(newer)[0] == 0
    held = refresh.cache.read_bytes()
    code, output = refresh(older)
    assert code == 1, output
    assert "older" in output
    assert refresh.cache.read_bytes() == held
    assert refresh(newer)[0] == 0


def test_refresh_keys_across_a_rotation_says_to_install_the_new_release(refresh):
    old, new = _key(0x24), _key(0x55)
    rotated = _entries(old[1], status="retired", valid_to="2026-06-01T00:00:00Z")
    code, output = refresh(_signed_list(rotated + _entries(new[1]), new))
    assert code == 1
    assert "pip install --upgrade keel-verifier" in output
    assert not refresh.cache.exists()


def test_cached_list_older_than_the_bundled_one_is_not_used(refresh, monkeypatch):
    old, new = _key(0x24), _key(0x55)
    assert refresh(_signed_list(_entries(old[1]), old))[0] == 0
    verifier.DEFAULT_TRUST_ROOT_PATH.write_bytes(
        _signed_list(_entries(old[1], compromised_at="2026-06-01T00:00:00Z") + _entries(new[1]), new)
    )
    assert verifier._cached_key_manifest_source() is None
