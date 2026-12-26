"""A key the manifest marks revoked or compromised is refused on every path.

The shared trust-key lookup once checked a manifest entry's status only for
callers that asked (``reject_terminal_keys=True``), and most did not:
closures, workflow records, work-authority ends, legacy split-file exports
and bare checkpoints verified under a key the manifest itself called
compromised. The lookup now applies the rule to every caller, and the
helpers that pick keys without it apply it too.

Two rules, both older than this file:

- An export, checkpoint or scope-state key marked revoked or compromised is
  refused whatever time the artifact claims (the bundle-signer rule).
- A Permit signing key is refused from its revocation or compromise time on,
  and keeps verifying what it signed inside its window before that.
"""

from __future__ import annotations

import base64
import hashlib
import inspect
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from conftest import (
    reseal,
    as_trust_root,
    keypair,
    permit_binding_key_id,
    write_combined_key_manifest,
    write_json,
    write_signed_export,
)
from test_verify_closure import _closure_bundle
from test_work_authority_end_export import fixture as _authority_end_fixture
from test_work_chain_v1 import _build_pack as _build_work_pack
from test_workflow_verification import (
    EVIDENCE_SCHEMA,
    _workflow_fixture,
    _write_workflow_sibling,
)

from keel_verifier import verifier
from keel_verifier.work_chain import verify_work_chain_pack

PERMIT_PURPOSE = verifier.PERMIT_BINDING_SIGNING_PURPOSE

# Every shared fixture signs on 2026-05-07.
SIGNED_AT = datetime(2026, 5, 7, 12, 0, 0, tzinfo=timezone.utc)
BEFORE_SIGNING = "2026-03-01T00:00:00Z"
AFTER_SIGNING = "2026-09-01T00:00:00Z"

TERMINAL = [
    pytest.param({"status": "compromised", "compromised_at": BEFORE_SIGNING}, id="compromised"),
    pytest.param({"status": "revoked", "revoked_at": BEFORE_SIGNING}, id="revoked"),
    pytest.param({"status": "compromised", "compromised_at": None}, id="compromised-undated"),
    pytest.param({"status": "revoked", "revoked_at": None}, id="revoked-undated"),
]


def _mark(key_manifest: Path, purpose: str, **fields: object) -> None:
    """Set status fields on the one manifest entry for ``purpose``."""
    body = json.loads(key_manifest.read_text(encoding="utf-8"))
    touched = [entry for entry in body["keys"] if entry.get("purpose") == purpose]
    assert len(touched) == 1
    touched[0].update(fields)
    write_json(key_manifest, body)


def _entry(key_id: str, public_key: str, purpose: str, **fields: object) -> dict:
    entry = {
        "key_id": key_id,
        "algorithm": "ed25519",
        "public_key": public_key,
        "purpose": purpose,
        "status": "active",
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_to": None,
    }
    entry.update(fields)
    return entry


def _key_for(purpose: str) -> tuple[str, str]:
    _private, public_key, key_id = keypair()
    if purpose == PERMIT_PURPOSE:
        key_id = permit_binding_key_id(public_key)
    return public_key, key_id


def _lookup(manifest: Path, *, purpose: str, key_id: str | None, signing_time: datetime | None):
    return verifier._resolve_trust_key(
        artifact_pub=None,
        artifact_key_id=key_id,
        purpose=purpose,
        expected_public_key=None,
        public_key_url=None,
        key_manifest_source=as_trust_root(manifest),
        signing_time=signing_time,
    )


# ── the shared lookup ──────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "purpose", ["export_signing", "integrity_checkpoint", "scope_state", PERMIT_PURPOSE]
)
@pytest.mark.parametrize("fields", TERMINAL)
@pytest.mark.parametrize("by_key_id", [True, False], ids=["by-key-id", "no-key-id"])
@pytest.mark.parametrize("timed", [True, False], ids=["signing-time", "no-signing-time"])
def test_lookup_refuses_a_terminal_key(
    tmp_path: Path, purpose: str, fields: dict, by_key_id: bool, timed: bool
) -> None:
    public_key, key_id = _key_for(purpose)
    manifest = write_json(
        tmp_path / "keys.json", {"keys": [_entry(key_id, public_key, purpose, **fields)]}
    )

    key, _source, error = _lookup(
        manifest,
        purpose=purpose,
        key_id=key_id if by_key_id else None,
        signing_time=SIGNED_AT if timed else None,
    )

    assert key is None
    assert error is not None and fields["status"] in error


@pytest.mark.parametrize(
    "purpose", ["export_signing", "integrity_checkpoint", "scope_state", PERMIT_PURPOSE]
)
def test_lookup_still_resolves_active_and_retired_keys(tmp_path: Path, purpose: str) -> None:
    public_key, key_id = _key_for(purpose)
    for status, valid_to in (("active", None), ("retired", AFTER_SIGNING)):
        manifest = write_json(
            tmp_path / f"{status}.json",
            {"keys": [_entry(key_id, public_key, purpose, status=status, valid_to=valid_to)]},
        )
        key, _source, error = _lookup(
            manifest, purpose=purpose, key_id=key_id, signing_time=SIGNED_AT
        )
        assert error is None
        assert key == public_key


def test_permit_key_revoked_later_keeps_verifying_what_it_signed_before(tmp_path: Path) -> None:
    public_key, key_id = _key_for(PERMIT_PURPOSE)
    manifest = write_json(
        tmp_path / "keys.json",
        {
            "keys": [
                _entry(
                    key_id, public_key, PERMIT_PURPOSE, status="revoked", revoked_at=AFTER_SIGNING
                )
            ]
        },
    )

    key, _source, error = _lookup(
        manifest, purpose=PERMIT_PURPOSE, key_id=key_id, signing_time=SIGNED_AT
    )

    assert error is None
    assert key == public_key


@pytest.mark.parametrize("purpose", ["export_signing", "integrity_checkpoint", "scope_state"])
def test_export_and_checkpoint_keys_are_refused_once_marked_whatever_the_signing_time(
    tmp_path: Path, purpose: str
) -> None:
    public_key, key_id = _key_for(purpose)
    manifest = write_json(
        tmp_path / "keys.json",
        {"keys": [_entry(key_id, public_key, purpose, status="revoked", revoked_at=AFTER_SIGNING)]},
    )

    key, _source, error = _lookup(manifest, purpose=purpose, key_id=key_id, signing_time=SIGNED_AT)

    assert key is None
    assert error is not None and "revoked" in error


def test_the_lookup_has_no_switch_to_skip_the_status_check() -> None:
    # The check was once opt-in per caller, and eleven of fifteen callers
    # never opted in. There is no flag to bring that back.
    assert "reject_terminal_keys" not in inspect.signature(verifier._resolve_trust_key).parameters


# ── the two helpers that pick keys without the shared lookup ───────────────


@pytest.mark.parametrize("fields", TERMINAL)
def test_permit_key_candidates_leave_out_a_terminal_key(tmp_path: Path, fields: dict) -> None:
    good_public, good_id = _key_for(PERMIT_PURPOSE)
    bad_public, bad_id = _key_for(PERMIT_PURPOSE)
    manifest = write_json(
        tmp_path / "keys.json",
        {
            "keys": [
                _entry(good_id, good_public, PERMIT_PURPOSE),
                _entry(bad_id, bad_public, PERMIT_PURPOSE, **fields),
            ]
        },
    )

    candidates, error = verifier._permit_binding_key_candidates(
        key_manifest_source=as_trust_root(manifest), signing_time=SIGNED_AT
    )

    assert error is None
    assert [candidate["key_id"] for candidate in candidates] == [good_id]


@pytest.mark.parametrize("fields", TERMINAL)
def test_permit_key_candidates_are_empty_when_the_only_key_is_terminal(
    tmp_path: Path, fields: dict
) -> None:
    public_key, key_id = _key_for(PERMIT_PURPOSE)
    manifest = write_json(
        tmp_path / "keys.json", {"keys": [_entry(key_id, public_key, PERMIT_PURPOSE, **fields)]}
    )

    candidates, error = verifier._permit_binding_key_candidates(
        key_manifest_source=as_trust_root(manifest), signing_time=SIGNED_AT
    )

    assert candidates == []
    assert error is not None


@pytest.mark.parametrize("fields", TERMINAL)
def test_scope_state_key_lookup_refuses_a_terminal_key(tmp_path: Path, fields: dict) -> None:
    public_key, key_id = _key_for("scope_state")
    manifest = write_json(
        tmp_path / "keys.json",
        {"keys": [_entry(key_id, public_key, "scope_state", **fields)]},
    )

    key, _source, code = verifier._resolve_scope_trust_key(
        key_id=key_id,
        purpose="scope_state",
        signing_time=SIGNED_AT,
        key_manifest_source=as_trust_root(manifest),
    )

    assert key is None
    assert code == "CHECKPOINT_SCOPE_STATE_KEY_NOT_ACTIVE"


def test_scope_state_key_lookup_resolves_an_active_key(tmp_path: Path) -> None:
    public_key, key_id = _key_for("scope_state")
    manifest = write_json(
        tmp_path / "keys.json", {"keys": [_entry(key_id, public_key, "scope_state")]}
    )

    key, _source, code = verifier._resolve_scope_trust_key(
        key_id=key_id,
        purpose="scope_state",
        signing_time=SIGNED_AT,
        key_manifest_source=as_trust_root(manifest),
    )

    assert code is None
    assert key == public_key


# ── legacy split-file export ───────────────────────────────────────────────


def _legacy_export(tmp_path: Path) -> tuple[Path, Path, Path]:
    export_private, export_public, export_key_id = keypair()
    _binding_private, binding_public, _ = keypair()
    keys = write_combined_key_manifest(
        tmp_path,
        export_public_key=export_public,
        export_key_id=export_key_id,
        binding_public_key=binding_public,
    )
    export_file, manifest = write_signed_export(
        tmp_path,
        {"bundle_type": "audit_export_bundle", "schema_version": 1, "records": []},
        export_private_key=export_private,
        export_public_key=export_public,
        export_key_id=export_key_id,
    )
    return export_file, manifest, keys


def test_legacy_export_verifies_under_an_active_key(tmp_path: Path, run_cli) -> None:
    export_file, manifest, keys = _legacy_export(tmp_path)

    result = run_cli("export", "--json", str(export_file), str(manifest), "--trust-root", str(keys))

    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout)["ok"] is True


@pytest.mark.parametrize("fields", TERMINAL)
def test_legacy_export_refuses_a_terminal_export_key(tmp_path: Path, run_cli, fields: dict) -> None:
    export_file, manifest, keys = _legacy_export(tmp_path)
    _mark(keys, "export_signing", **fields)

    report = run_cli(
        "export", "--json", str(export_file), str(manifest), "--trust-root", str(keys)
    )
    raw = run_cli("export", "--raw", str(export_file), str(manifest), "--trust-root", str(keys))
    plain = run_cli("export", str(export_file), str(manifest), "--trust-root", str(keys))

    assert report.returncode != 0
    body = json.loads(report.stdout)
    assert body["ok"] is False
    assert fields["status"] in json.dumps(body)
    assert raw.returncode != 0
    assert fields["status"] in raw.stderr
    assert plain.returncode != 0
    assert "VERIFIED (Pinned key)" not in plain.stdout


# ── bare integrity checkpoint ──────────────────────────────────────────────


def _bare_checkpoint(tmp_path: Path, **key_fields: object) -> tuple[Path, Path]:
    private_key, public_key, key_id = keypair()
    scope = "project:11111111-1111-4111-8111-111111111111"
    composite = "sha256:" + hashlib.sha256((f"{scope}:1:" + "a" * 64).encode()).hexdigest()
    checkpoint = write_json(
        tmp_path / "checkpoint.json",
        {
            "checkpoint_id": "44444444-4444-4444-8444-444444444444",
            "computed_at": "2026-05-07T12:00:00Z",
            "chain_heads": {scope: {"sequence_number": 1, "last_record_hash": "a" * 64}},
            "composite_hash": composite,
            "signature": "ed25519:"
            + base64.b64encode(private_key.sign(composite.encode("utf-8"))).decode("ascii"),
            "public_key": public_key,
            "key_id": key_id,
            "tsa_receipts": [],
            "tsa_attempts": [],
        },
    )
    keys = write_json(
        tmp_path / "keys.json",
        {"keys": [_entry(key_id, public_key, "integrity_checkpoint", **key_fields)]},
    )
    return checkpoint, keys


def test_bare_checkpoint_verifies_under_an_active_key(tmp_path: Path) -> None:
    checkpoint, keys = _bare_checkpoint(tmp_path)

    result = verifier.verify_checkpoint(checkpoint, trust_root=str(keys), check_tsa=False)

    # The signature holds; it predates the one that covers the id and time.
    assert result.exit_code == 0, result.error
    assert result.details_authenticated is False
    assert {claim.aggregate_verdict for claim in result.claims} == {"supported"}


@pytest.mark.parametrize("fields", TERMINAL)
def test_bare_checkpoint_refuses_a_terminal_checkpoint_key(tmp_path: Path, fields: dict) -> None:
    checkpoint, keys = _bare_checkpoint(tmp_path, **fields)

    result = verifier.verify_checkpoint(checkpoint, trust_root=str(keys), check_tsa=False)

    assert result.ok is False
    assert fields["status"] in str(result.error)


# ── closures ───────────────────────────────────────────────────────────────


def _closure_export(tmp_path: Path) -> tuple[Path, Path, Path]:
    export_private, export_public, export_key_id = keypair()
    binding_private, binding_public, _ = keypair()
    keys = write_combined_key_manifest(
        tmp_path,
        export_public_key=export_public,
        export_key_id=export_key_id,
        binding_public_key=binding_public,
    )
    digest = "c" * 64
    export_file, manifest = write_signed_export(
        tmp_path,
        _closure_bundle(
            binding_private,
            binding_public,
            closure_dispatch_digest=digest,
            record_dispatch_digest=digest,
        ),
        export_private_key=export_private,
        export_public_key=export_public,
        export_key_id=export_key_id,
    )
    return export_file, manifest, keys


def _verify_closure(run_cli, export_file: Path, manifest: Path, keys: Path):
    return run_cli(
        "export",
        str(export_file),
        str(manifest),
        "--trust-root",
        str(keys),
        "--walk-events",
        "--verify-closure",
        "--raw",
    )


@pytest.mark.parametrize("fields", TERMINAL)
def test_closure_refuses_a_terminal_permit_key(tmp_path: Path, run_cli, fields: dict) -> None:
    export_file, manifest, keys = _closure_export(tmp_path)
    _mark(keys, PERMIT_PURPOSE, **fields)

    result = _verify_closure(run_cli, export_file, manifest, keys)

    assert result.returncode != 0
    assert "VERIFY-CLOSURE: VERIFIED" not in result.stdout
    assert fields["status"] in result.stdout + result.stderr


def test_closure_still_verifies_when_its_permit_key_was_revoked_later(
    tmp_path: Path, run_cli
) -> None:
    export_file, manifest, keys = _closure_export(tmp_path)
    _mark(keys, PERMIT_PURPOSE, status="revoked", revoked_at=AFTER_SIGNING)

    result = _verify_closure(run_cli, export_file, manifest, keys)

    assert result.returncode == 0, result.stderr
    assert "VERIFY-CLOSURE: VERIFIED" in result.stdout


# ── work-authority end ─────────────────────────────────────────────────────


def _verify_authority_end(run_cli, export: Path, manifest: Path, keys: Path):
    return run_cli(
        "export",
        str(export),
        str(manifest),
        "--trust-root",
        str(keys),
        "--offline",
        "--verify-closure",
        "--raw",
    )


def test_authority_end_authenticates_under_an_active_permit_key(tmp_path: Path, run_cli) -> None:
    export, manifest, keys = _authority_end_fixture(tmp_path)

    result = _verify_authority_end(run_cli, export, manifest, keys)

    assert "authority_lifecycles_verified: 1" in result.stdout


@pytest.mark.parametrize("fields", TERMINAL)
def test_authority_end_refuses_a_terminal_permit_key(tmp_path: Path, run_cli, fields: dict) -> None:
    export, manifest, keys = _authority_end_fixture(tmp_path)
    _mark(keys, PERMIT_PURPOSE, **fields)

    result = _verify_authority_end(run_cli, export, manifest, keys)

    assert result.returncode != 0
    assert "authority_lifecycles_verified: 1" not in result.stdout


# ── workflow records and the workflow sibling file ─────────────────────────


def _workflow_export(tmp_path: Path, *, sibling_signer: dict | None = None):
    fixture = _workflow_fixture(tmp_path, with_amendment=False)
    export_file, manifest = write_signed_export(
        tmp_path,
        {"schema": EVIDENCE_SCHEMA, "records": []},
        export_private_key=fixture["export_private"],
        export_public_key=fixture["export_public"],
        export_key_id=fixture["export_key_id"],
    )
    _path, sibling = _write_workflow_sibling(
        tmp_path, {**fixture, **(sibling_signer or {})}, fixture["document"]
    )
    manifest_doc = json.loads(manifest.read_text(encoding="utf-8"))
    manifest_doc["sibling_artifacts"] = {"workflow_evidence": sibling}
    reseal(manifest, manifest_doc)
    return export_file, manifest, fixture["key_manifest"]


def _verify_workflow(run_cli, export_file: Path, manifest: Path, keys: Path):
    return run_cli("export", str(export_file), str(manifest), "--trust-root", str(keys), "--raw")


def test_workflow_evidence_verifies_under_active_keys(tmp_path: Path, run_cli) -> None:
    export_file, manifest, keys = _workflow_export(tmp_path)

    result = _verify_workflow(run_cli, export_file, manifest, keys)

    assert result.returncode == 0, result.stderr
    assert "WORKFLOW-EVIDENCE: VERIFIED" in result.stdout


@pytest.mark.parametrize("fields", TERMINAL)
def test_workflow_records_refuse_a_terminal_permit_key(
    tmp_path: Path, run_cli, fields: dict
) -> None:
    export_file, manifest, keys = _workflow_export(tmp_path)
    _mark(keys, PERMIT_PURPOSE, **fields)

    result = _verify_workflow(run_cli, export_file, manifest, keys)

    assert result.returncode != 0
    assert "WORKFLOW-EVIDENCE: VERIFIED" not in result.stdout


@pytest.mark.parametrize("fields", TERMINAL)
def test_workflow_sibling_refuses_a_terminal_export_key(
    tmp_path: Path, run_cli, fields: dict
) -> None:
    # The export itself is signed by a healthy key; only the sibling file's
    # signer is terminal, so the refusal comes from the sibling check.
    sibling_private, sibling_public, sibling_key_id = keypair()
    export_file, manifest, keys = _workflow_export(
        tmp_path,
        sibling_signer={
            "export_private": sibling_private,
            "export_public": sibling_public,
            "export_key_id": sibling_key_id,
        },
    )
    body = json.loads(keys.read_text(encoding="utf-8"))
    body["keys"].append(_entry(sibling_key_id, sibling_public, "export_signing", **fields))
    write_json(keys, body)

    result = _verify_workflow(run_cli, export_file, manifest, keys)

    assert result.returncode != 0
    assert "WORKFLOW-EVIDENCE: VERIFIED" not in result.stdout


# ── Work pack: the trust-root key that signs the pack's own key manifest ───


def test_work_pack_verifies_under_an_active_root_signer(tmp_path: Path) -> None:
    pack, trust_root = _build_work_pack(tmp_path)

    assert verify_work_chain_pack(pack, trust_root=trust_root).ok is True


@pytest.mark.parametrize("fields", TERMINAL)
def test_work_pack_refuses_a_terminal_root_signer(tmp_path: Path, fields: dict) -> None:
    pack, trust_root = _build_work_pack(tmp_path)
    _mark(trust_root, "export_signing", **fields)

    report = verify_work_chain_pack(pack, trust_root=trust_root)

    assert report.ok is False
    assert fields["status"] in json.dumps(report.to_dict())
