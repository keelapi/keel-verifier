"""Signatures that name the type of document they are for.

``vectors/signatures/typed_v1.json`` fixes the signed bytes for every
implementation. The tests below it hold each reader to its own type.
"""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import shutil
import subprocess
import sys
from datetime import datetime, timezone

import pytest

from conftest import REPO_ROOT, as_trust_root, content_hash, keypair, write_json
from keel_verifier import signature_message, signed_details, verifier

VECTOR_DIR = Path(__file__).parent / "vectors" / "signatures"
VECTORS = json.loads((VECTOR_DIR / "typed_v1.json").read_text("utf-8"))
SIGNED_AT = "2026-05-01T00:00:00Z"
REASONS = {
    "signature_invalid": signature_message.INVALID,
    "signature_message_unsupported": signature_message.UNSUPPORTED,
    "signature_message_required": signature_message.TYPE_REQUIRED,
}


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda case: case["id"])
def test_shared_vector(case):
    problem = signature_message.check_digest_signature(
        case,
        name=case["checked_as"],
        digest=case["digest"],
        public_key=VECTORS["keys"]["a"]["public_key"],
        signature=case["signature"],
        verify=verifier._verify_ed25519,
    )
    assert case["accepted"] is (problem is None)
    if problem is not None:
        assert problem.reason_code == REASONS[case["reason"]]


def test_vectors_cover_every_type_and_are_reproducible():
    assert set(VECTORS["types"]) == signature_message.NAMES
    script = REPO_ROOT / "scripts" / "generate_typed_signature_vectors.py"
    subprocess.run([sys.executable, str(script), "--check"], check=True)


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_node_agrees_with_the_vectors():
    result = subprocess.run(
        ["node", str(VECTOR_DIR / "check_typed_v1.mjs")], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr


# --- Every reader ------------------------------------------------------------


class Signer:
    """Signs one document of each type. ``as_type`` None is the old format."""

    def __init__(self, tmp_path):
        self.root = tmp_path
        self.private, self.public, self.key_id = keypair()
        entry = {
            "key_id": self.key_id,
            "public_key": self.public,
            "status": "active",
            "valid_from": "2026-01-01T00:00:00Z",
        }
        self.keys = write_json(
            tmp_path / "keys.json",
            {
                "keys": [
                    {**entry, "purpose": purpose}
                    for purpose in ("export_signing", "integrity_checkpoint", "scope_state")
                ]
            },
        )

    def sign(self, digest, as_type, old_message=None):
        message = (
            (old_message or digest.encode())
            if as_type is None
            else signature_message.typed_message(as_type, digest)
        )
        return "ed25519:" + base64.b64encode(self.private.sign(message)).decode()


def _check_export(signer, as_type, field, cli_main):
    data = b'{"generated_at":"2026-05-01T00:00:00Z","records":[]}\n'
    (signer.root / "export.json").write_bytes(data)
    manifest = write_json(
        signer.root / "manifest.json",
        {
            "content_hash": content_hash(data),
            "signed_at": SIGNED_AT,
            "public_key": signer.public,
            "key_id": signer.key_id,
            "signature": signer.sign(content_hash(data), as_type),
            **field,
        },
    )
    codes = {
        cli_main(
            "export", signer.root / "export.json", manifest, "--trust-root", signer.keys, *mode
        ).returncode
        for mode in ((), ("--json",), ("--raw",))
    }
    assert len(codes) == 1
    return codes == {0}


def _check_checkpoint(signer, as_type, field, cli_main):
    digest = content_hash(f"project:p1:9:{'b' * 64}".encode())
    path = write_json(
        signer.root / "checkpoint.json",
        {
            "checkpoint_id": "c1",
            "computed_at": SIGNED_AT,
            "chain_heads": {"project:p1": {"sequence_number": 9, "last_record_hash": "b" * 64}},
            "composite_hash": digest,
            "public_key": signer.public,
            "key_id": signer.key_id,
            "signature": signer.sign(digest, as_type),
            **field,
        },
    )
    return cli_main("checkpoint", path, "--trust-root", signer.keys).returncode == 0


def _check_envelope(signer, as_type, field, _cli_main):
    manifest = {
        "export_id": "e1",
        "purpose": signed_details.EXPORT_ENVELOPE_PURPOSE,
        "envelope_version": signed_details.EXPORT_ENVELOPE_VERSION,
        **field,
    }
    digest = signed_details.export_envelope_message(manifest).decode()
    manifest["envelope_signature"] = signer.sign(digest, as_type)
    details = signed_details.check_export_envelope(
        manifest, public_key=signer.public, verify=verifier._verify_ed25519
    )
    return details.status == "authenticated"


def _check_key_list(signer, as_type, field, _cli_main):
    body = {
        "manifest_version": "keel.public_key_manifest.v1",
        "canonicalization_profile": "keel.canonical_json.payload.v1",
        "keys": json.loads(signer.keys.read_text())["keys"],
    }
    digest = content_hash(verifier._manifest_signature_payload_bytes(body))
    body["manifest_signature"] = {
        "signature_type": "ed25519.content_hash.v1",
        "purpose": "export_signing",
        "key_id": signer.key_id,
        "content_hash": digest,
        "signature": signer.sign(digest, as_type),
        **field,
    }
    as_trust_root(signer.keys)
    try:
        return bool(verifier._verify_public_key_manifest_signature(body, source="list.json"))
    except ValueError:
        return False


def _check_bundle(signer, as_type, field, cli_main):
    body = {
        "schema": "keel.evidence/v1",
        "generated_at": SIGNED_AT,
        "records": [],
        "artifact_ref": {"type": "compliance_export", "id": "e1"},
    }
    body["artifact_ref"]["digest"] = verifier._artifact_ref_digest_for_body(
        verifier._bundle_artifact_ref_material(body)
    )
    digest = content_hash(verifier._bundle_canonical_json_bytes(body))
    path = write_json(
        signer.root / "bundle.json",
        {
            "schema_version": "keel.evidence_bundle/v1",
            "body": body,
            "signature_envelope": {
                "content_hash": digest,
                "signature": signer.sign(digest, as_type).removeprefix("ed25519:"),
                "public_key": signer.public.removeprefix("ed25519:"),
                "public_key_id": signer.key_id,
                "tsa_receipts": [],
                "tsa_attempts": [],
                **field,
            },
        },
    )
    return cli_main("export", path, "--trust-root", signer.keys).returncode == 0


def _check_scope_state(signer, as_type, field, _cli_main):
    sidecar = {
        "artifact_type": "checkpoint_scope_state",
        "version": "checkpoint_scope_state.v1",
        "scope_state_id": "s1",
        "checkpoint_id": "c1",
        "chain_scope": "project:p1",
        "predicate_grammar_version": "keel.scope_predicate.v1",
        "predicate_basis": {
            "canonicalization_profile": "keel.canonical_json.payload.v1",
            "supported_predicate_kinds": ["project_id"],
            "reserved_namespaces": [],
        },
        "commitment_profile": "keel.scope_state.merkle.v1",
        "scope_commitments": [
            {
                "predicate_value": {
                    "version": "keel.scope_predicate.v1",
                    "operator": "and",
                    "equals": {"project_id": "p1"},
                    "ranges": {},
                },
                "predicate_value_hash": "sha256:" + "0" * 64,
                "first_matching_sequence": None,
                "last_matching_sequence": None,
                "matching_count": 0,
                "membership_root_hash": verifier.SCOPE_EMPTY_TREE_HASH,
            }
        ],
        "tree_size": 0,
        "signed_at": SIGNED_AT,
        "signature": {"algorithm": "Ed25519", "key_id": signer.key_id, "signature": "", **field},
        "trust_root_reference": {
            "manifest_version": "keel.public_key_manifest.v1",
            "purpose": "scope_state",
            "key_id": signer.key_id,
        },
    }
    signed = verifier._scope_sidecar_signed_bytes(sidecar)
    sidecar["signature"]["signature"] = signer.sign(content_hash(signed), as_type, signed)
    claim = verifier._adjudicate_checkpoint_scope_state_v1(
        sidecar, checkpoint=None, key_manifest_source=as_trust_root(signer.keys)
    ).claim
    # Without a checkpoint this is the first check after the signature.
    if claim.reason_code == "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISSING":
        return True
    assert claim.reason_code in {
        "CHECKPOINT_SCOPE_STATE_SIGNATURE_INVALID",
        signature_message.UNSUPPORTED,
        signature_message.TYPE_REQUIRED,
    }
    return False


def _check_workflow(signer, as_type, field, _cli_main):
    data = b'{"schema":"keel.workflow_evidence/v1"}'
    path = signer.root / "workflow_evidence.json"
    path.write_bytes(data)
    as_trust_root(signer.keys)
    document, code = verifier._verify_signed_workflow_sibling(
        workflow_path=path,
        descriptor={
            "content_hash": content_hash(data),
            "public_key": signer.public,
            "key_id": signer.key_id,
            "signed_at": SIGNED_AT,
            "signature": signer.sign(content_hash(data), as_type),
            **field,
        },
        args=argparse.Namespace(key_manifest=str(signer.keys), trust_root=str(signer.keys)),
    )
    return document is not None and code is None


READERS = {
    signature_message.COMPLIANCE_EXPORT: _check_export,
    signature_message.EXPORT_ENVELOPE: _check_envelope,
    signature_message.INTEGRITY_CHECKPOINT: _check_checkpoint,
    signature_message.PUBLIC_KEY_MANIFEST: _check_key_list,
    signature_message.EVIDENCE_BUNDLE: _check_bundle,
    signature_message.SCOPE_STATE: _check_scope_state,
    signature_message.WORKFLOW_EVIDENCE: _check_workflow,
}
TYPED = {"signature_message": "dsse-digest-v1"}
READER = pytest.mark.parametrize("name", READERS)


@READER
def test_reader_accepts_its_own_type(tmp_path, cli_main, name):
    assert READERS[name](Signer(tmp_path), name, TYPED, cli_main)


@READER
def test_reader_still_accepts_the_old_format(tmp_path, cli_main, name):
    assert READERS[name](Signer(tmp_path), None, {}, cli_main)


@READER
def test_reader_refuses_a_signature_made_for_any_other_type(tmp_path, cli_main, name):
    signer = Signer(tmp_path)
    for other in signature_message.NAMES - {name}:
        assert not READERS[name](signer, other, TYPED, cli_main), other


@READER
@pytest.mark.parametrize(
    ("typed", "field"),
    [
        (True, {}),
        (False, TYPED),
        (True, {"signature_message": "dsse-digest-v2"}),
        (False, {"signature_message": "dsse-digest-v2"}),
        (True, {"signature_message": None}),
        (False, {"signature_message": None}),
    ],
    ids=["removed", "added", "unknown", "unknown_on_old", "null", "null_on_old"],
)
def test_reader_refuses_a_changed_field(tmp_path, cli_main, name, typed, field):
    assert not READERS[name](Signer(tmp_path), name if typed else None, field, cli_main)


@READER
def test_cutoff_is_prepared_and_unset(tmp_path, cli_main, monkeypatch, name):
    assert signature_message.OLD_FORMAT_REFUSED_FROM is None
    signer = Signer(tmp_path)
    monkeypatch.setattr(
        signature_message, "OLD_FORMAT_REFUSED_FROM", datetime(2026, 5, 1, tzinfo=timezone.utc)
    )
    # A key list has no signed date, and the manifest's other signature dates its envelope.
    undated = {signature_message.PUBLIC_KEY_MANIFEST, signature_message.EXPORT_ENVELOPE}
    assert READERS[name](signer, None, {}, cli_main) is (name in undated)
    assert READERS[name](signer, name, TYPED, cli_main)
    monkeypatch.setattr(
        signature_message, "OLD_FORMAT_REFUSED_FROM", datetime(2026, 5, 2, tzinfo=timezone.utc)
    )
    assert READERS[name](signer, None, {}, cli_main)


def test_unknown_format_is_reported_as_such(tmp_path, cli_main):
    signer = Signer(tmp_path)
    assert not _check_export(
        signer, "compliance_export", {"signature_message": "dsse-digest-v9"}, cli_main
    )
    result = cli_main(
        "export", tmp_path / "export.json", tmp_path / "manifest.json",
        "--trust-root", signer.keys, "--json",
    )
    report = json.loads(result.stdout)
    assert "use a newer keel-verifier" in report["error"]
    assert "SIGNATURE_MESSAGE_UNSUPPORTED" in result.stdout


def test_one_field_covers_both_signatures_of_a_manifest(tmp_path, cli_main):
    signer = Signer(tmp_path)
    data = b'{"records":[]}\n'
    (tmp_path / "export.json").write_bytes(data)
    manifest = {
        "content_hash": content_hash(data),
        "signed_at": SIGNED_AT,
        "public_key": signer.public,
        "key_id": signer.key_id,
        "purpose": signed_details.EXPORT_ENVELOPE_PURPOSE,
        "envelope_version": signed_details.WHOLE_MANIFEST_ENVELOPE_VERSION,
        "signature": signer.sign(content_hash(data), "compliance_export"),
        **TYPED,
    }
    digest = signed_details.export_envelope_message(manifest).decode()

    def run(as_type):
        path = write_json(
            tmp_path / "manifest.json",
            {**manifest, "envelope_signature": signer.sign(digest, as_type)},
        )
        return cli_main("export", tmp_path / "export.json", path, "--trust-root", signer.keys)

    genuine = run("export_envelope")
    assert genuine.returncode == 0, genuine.stderr
    assert "not authenticated" not in genuine.stdout
    assert run("compliance_export").returncode == 1
    assert run(None).returncode == 1
