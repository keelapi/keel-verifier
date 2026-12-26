from __future__ import annotations

import pytest
from conftest import (
    audit_bundle,
    keypair,
    linear_entries,
    signed_closure_v2,
    write_combined_key_manifest,
    write_signed_export,
)
from test_semantics_pinning import (
    EXPORT_MANIFEST_INTEGRITY_HASH,
    EXPORT_MANIFEST_INTEGRITY_ID,
    _add_pins,
    _artifact_pin,
)


def _closure_bundle(
    binding_private,
    binding_public,
    *,
    closure_dispatch_digest: str,
    record_dispatch_digest: str,
    binding_version: str = "closure_v2",
):
    provider_digest = "a" * 64
    client_digest = "b" * 64
    closure = signed_closure_v2(
        binding_private,
        public_key=binding_public,
        dispatch_digest=closure_dispatch_digest,
        provider_digest=provider_digest,
        client_digest=client_digest,
        binding_version=binding_version,
    )
    entries = linear_entries([
        ("provider.response.received", {"permit_id": "permit_123", "provider_response_digest_v1": provider_digest}),
        ("client.response.delivered", {"permit_id": "permit_123", "client_response_digest_v1": client_digest}),
        ("permit.closed", closure),
    ])
    return audit_bundle(entries, binding_request_hash=record_dispatch_digest)


def _closure_bundle_with_execution_completed_alias(
    binding_private,
    binding_public,
    *,
    dispatch_digest: str,
):
    provider_digest = "a" * 64
    client_digest = "b" * 64
    closure = signed_closure_v2(
        binding_private,
        public_key=binding_public,
        dispatch_digest=dispatch_digest,
        provider_digest=provider_digest,
        client_digest=client_digest,
    )
    entries = linear_entries(
        [
            (
                "execution.completed",
                {
                    "permit_id": "permit_123",
                    "provider_response_digest_v1": provider_digest,
                    "client_response_digest_v1": client_digest,
                },
            ),
            ("permit.closed", closure),
        ]
    )
    return audit_bundle(entries, binding_request_hash=dispatch_digest)


def test_verify_closure_verifies_clean_closure_v2(tmp_path, run_cli):
    export_private, export_public, export_key_id = keypair()
    binding_private, binding_public, _binding_key_id = keypair()
    key_manifest = write_combined_key_manifest(
        tmp_path,
        export_public_key=export_public,
        export_key_id=export_key_id,
        binding_public_key=binding_public,
    )
    dispatch_digest = "c" * 64
    export_file, manifest = write_signed_export(
        tmp_path,
        _closure_bundle(
            binding_private,
            binding_public,
            closure_dispatch_digest=dispatch_digest,
            record_dispatch_digest=dispatch_digest,
        ),
        export_private_key=export_private,
        export_public_key=export_public,
        export_key_id=export_key_id,
    )

    result = run_cli(
        "export",
        str(export_file),
        str(manifest),
        "--trust-root",
        str(key_manifest),
        "--walk-events",
        "--verify-closure",
        "--raw",
    )

    assert result.returncode == 0, result.stderr
    assert "WALK-EVENTS: VERIFIED" in result.stdout
    assert "VERIFY-CLOSURE: VERIFIED" in result.stdout
    assert "dispatch_digest_check: PASS" in result.stdout


def test_verify_closure_accepts_execution_completed_digest_alias(tmp_path, run_cli):
    export_private, export_public, export_key_id = keypair()
    binding_private, binding_public, _binding_key_id = keypair()
    key_manifest = write_combined_key_manifest(
        tmp_path,
        export_public_key=export_public,
        export_key_id=export_key_id,
        binding_public_key=binding_public,
    )
    dispatch_digest = "c" * 64
    export_file, manifest = write_signed_export(
        tmp_path,
        _closure_bundle_with_execution_completed_alias(
            binding_private,
            binding_public,
            dispatch_digest=dispatch_digest,
        ),
        export_private_key=export_private,
        export_public_key=export_public,
        export_key_id=export_key_id,
    )

    result = run_cli(
        "export",
        str(export_file),
        str(manifest),
        "--trust-root",
        str(key_manifest),
        "--verify-closure",
        "--raw",
    )

    assert result.returncode == 0, result.stderr
    assert "VERIFY-CLOSURE: VERIFIED" in result.stdout


def test_verify_closure_detects_dispatch_digest_mismatch(tmp_path, run_cli):
    export_private, export_public, export_key_id = keypair()
    binding_private, binding_public, _binding_key_id = keypair()
    key_manifest = write_combined_key_manifest(
        tmp_path,
        export_public_key=export_public,
        export_key_id=export_key_id,
        binding_public_key=binding_public,
    )
    export_file, manifest = write_signed_export(
        tmp_path,
        _closure_bundle(
            binding_private,
            binding_public,
            closure_dispatch_digest="d" * 64,
            record_dispatch_digest="c" * 64,
        ),
        export_private_key=export_private,
        export_public_key=export_public,
        export_key_id=export_key_id,
    )

    result = run_cli(
        "export",
        str(export_file),
        str(manifest),
        "--trust-root",
        str(key_manifest),
        "--verify-closure",
        "--raw",
    )

    assert result.returncode == 1
    assert "WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH" in result.stderr


def test_verify_closure_v3_detects_dispatch_digest_mismatch(tmp_path, run_cli):
    export_private, export_public, export_key_id = keypair()
    binding_private, binding_public, _binding_key_id = keypair()
    key_manifest = write_combined_key_manifest(
        tmp_path,
        export_public_key=export_public,
        export_key_id=export_key_id,
        binding_public_key=binding_public,
    )
    export_file, manifest = write_signed_export(
        tmp_path,
        _closure_bundle(
            binding_private,
            binding_public,
            closure_dispatch_digest="d" * 64,
            record_dispatch_digest="c" * 64,
            binding_version="closure_v3",
        ),
        export_private_key=export_private,
        export_public_key=export_public,
        export_key_id=export_key_id,
    )

    result = run_cli(
        "export",
        str(export_file),
        str(manifest),
        "--trust-root",
        str(key_manifest),
        "--verify-closure",
        "--raw",
    )

    assert result.returncode == 1
    assert "WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH" in result.stderr


def _pinned_closure_export(tmp_path, *, claims, change=None):
    """An export whose signed manifest pins its formats, but no closure format."""
    export_private, export_public, export_key_id = keypair()
    binding_private, binding_public, _binding_key_id = keypair()
    keys = write_combined_key_manifest(
        tmp_path,
        export_public_key=export_public,
        export_key_id=export_key_id,
        binding_public_key=binding_public,
    )
    digest = "c" * 64
    bundle = _closure_bundle(
        binding_private,
        binding_public,
        closure_dispatch_digest=digest,
        record_dispatch_digest=digest,
    )
    if change is not None:
        change(bundle)
    export_file, manifest = write_signed_export(
        tmp_path,
        bundle,
        export_private_key=export_private,
        export_public_key=export_public,
        export_key_id=export_key_id,
    )
    _add_pins(
        manifest,
        artifacts=[_artifact_pin(EXPORT_MANIFEST_INTEGRITY_ID, EXPORT_MANIFEST_INTEGRITY_HASH)],
        claims=[{"name": name, "required": True} for name in claims],
    )
    return str(export_file), str(manifest), "--trust-root", str(keys), "--raw"


def test_a_pack_that_pins_no_closure_format_can_have_its_closures_checked(tmp_path, run_cli):
    files = _pinned_closure_export(tmp_path, claims=["export.integrity.v1"])
    result = run_cli("export", *files, "--verify-closure")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "VERIFY-CLOSURE: VERIFIED" in result.stdout


def test_a_changed_closure_in_such_a_pack_fails(tmp_path, run_cli):
    def change(bundle):
        entries = bundle["records"][0]["chain_entries"]
        closed = [e for e in entries if e["event_type"] == "permit.closed"]
        closed[0]["payload_json"]["status_code"] = 499

    files = _pinned_closure_export(tmp_path, claims=["export.integrity.v1"], change=change)
    result = run_cli("export", *files, "--verify-closure")
    assert result.returncode == 1, result.stdout
    assert "WALK_CLOSURE" in result.stderr


@pytest.mark.parametrize("flags", [(), ("--verify-closure",)])
def test_a_pack_that_claims_closures_must_pin_their_format(tmp_path, run_cli, flags):
    files = _pinned_closure_export(
        tmp_path, claims=["export.integrity.v1", "closure.signature.v1"]
    )
    result = run_cli("export", *files, *flags)
    assert result.returncode != 0, result.stdout
    assert "VERIFY-CLOSURE: VERIFIED" not in result.stdout
