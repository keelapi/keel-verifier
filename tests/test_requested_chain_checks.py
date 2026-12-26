"""--walk-events and --verify-closure run on every file, or fail the command."""

from __future__ import annotations

import base64
import copy
import json

import pytest
from conftest import (
    audit_bundle,
    content_hash,
    keypair,
    linear_entries,
    permit_binding_key_id,
    write_json,
    write_signed_export,
)
from test_permit_chain_verifier import _broadened_payload, _evidence
from test_verify_closure import _closure_bundle

from keel_verifier import verifier
from keel_verifier.cli import main

OUTPUTS = ([], ["--raw"], ["--json"])


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A throwaway Keel: its own keys, made the trust root for one test."""

    class Lab:
        path = tmp_path
        private, public, key_id = keypair()
        binding_private, binding_public, _ = keypair()

        def bundle(self, body: dict) -> str:
            body = copy.deepcopy(body)
            body["artifact_ref"] = {
                "schema_version": "artifact_ref.v1",
                "type": "export",
                "id": "exp_1",
                "urn": "urn:x-keel:artifact:export:exp_1",
                "region": "us-west-1",
                "path": "/v1/exports/exp_1",
                "canonical_url": "https://api.keelapi.com/v1/exports/exp_1",
                "digest": "",
            }
            body["artifact_ref"]["digest"] = verifier._artifact_ref_digest_for_body(
                verifier._bundle_artifact_ref_material(body)
            )
            digest = content_hash(verifier._bundle_canonical_json_bytes(body))
            envelope = {
                "content_hash": digest,
                "signature": base64.b64encode(self.private.sign(digest.encode())).decode(),
                "public_key": self.public.removeprefix("ed25519:"),
                "public_key_id": self.key_id,
                "tsa_receipts": [],
                "tsa_attempts": [],
            }
            document = {
                "schema_version": "keel.evidence_bundle/v1",
                "body": body,
                "signature_envelope": envelope,
            }
            return str(write_json(tmp_path / "bundle.json", document))

        def split(self, body: dict) -> list[str]:
            paths = write_signed_export(
                tmp_path,
                body,
                export_private_key=self.private,
                export_public_key=self.public,
                export_key_id=self.key_id,
            )
            return [str(path) for path in paths]

    keys = [
        (purpose, Lab.key_id, Lab.public) for purpose in ("export_signing", "integrity_checkpoint")
    ] + [
        (
            "permit_binding_signing",
            permit_binding_key_id(Lab.binding_public),
            Lab.binding_public,
        )
    ]
    root = {
        "keys": [
            {
                "purpose": purpose,
                "key_id": key_id,
                "public_key": public,
                "algorithm": "ed25519",
                "status": "active",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_to": None,
            }
            for purpose, key_id, public in keys
        ]
    }
    monkeypatch.setattr(verifier, "DEFAULT_TRUST_ROOT_PATH", write_json(tmp_path / "root.json", root))
    monkeypatch.setattr(verifier, "CACHED_TRUST_ROOT_PATH", tmp_path / "none.json")
    return Lab()


def _run(capsys, *args) -> tuple[int, str]:
    try:
        code = main(["export", *args])
    except SystemExit as exc:
        code = exc.code
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def _good(lab) -> dict:
    digest = "c" * 64
    return _closure_bundle(
        lab.binding_private,
        lab.binding_public,
        closure_dispatch_digest=digest,
        record_dispatch_digest=digest,
    )


@pytest.mark.parametrize("output", OUTPUTS)
def test_checks_run_on_a_bundle_and_pass(lab, capsys, output):
    code, text = _run(
        capsys, lab.bundle(_good(lab)), "--walk-events", "--verify-closure", *output
    )
    assert code == 0, text
    if output == ["--json"]:
        verdicts = {c["name"]: c["verdict"] for c in json.loads(text)["claims"]}
        assert verdicts["governance_chain.local_continuity.v1"] == "supported"
        assert verdicts["closure.signature.v1"] == "supported"
        assert verdicts["closure.dispatch_binding.v1"] == "supported"


@pytest.mark.parametrize("output", OUTPUTS)
def test_broken_chain_in_a_signed_bundle_fails_the_walk(lab, capsys, output):
    body = _good(lab)
    body["records"][0]["chain_entries"][1]["record_hash"] = "0" * 64
    path = lab.bundle(body)
    assert _run(capsys, path, *output)[0] == 0  # the signature itself is good
    code, text = _run(capsys, path, "--walk-events", *output)
    assert code == 1, text
    if output == ["--json"]:
        claims = {c["name"]: c for c in json.loads(text)["claims"]}
        claim = claims["governance_chain.local_continuity.v1"]
        assert (claim["verdict"], claim["reason_code"]) == (
            "disproved",
            "WALK_RECORD_HASH_MISMATCH",
        )


@pytest.mark.parametrize("output", OUTPUTS)
def test_forged_closure_in_a_signed_bundle_fails(lab, capsys, output):
    body = _good(lab)
    body["records"][0]["chain_entries"][2]["payload_json"]["closure_signature_b64"] = (
        base64.b64encode(bytes(64)).decode()
    )
    code, text = _run(capsys, lab.bundle(body), "--verify-closure", *output)
    assert code == 1, text


@pytest.mark.parametrize("output", OUTPUTS)
@pytest.mark.parametrize("flag", ["--walk-events", "--verify-closure"])
def test_a_check_that_cannot_apply_fails_and_says_so(lab, capsys, output, flag):
    path = lab.bundle({"schema": "keel.something_else/v1", "records": []})
    code, text = _run(capsys, path, flag, *output)
    assert code == 1, text
    assert f"{flag} does not apply to this file" in text


@pytest.mark.parametrize("output", OUTPUTS)
def test_unsigned_export_still_runs_the_requested_walk(lab, capsys, output):
    body = audit_bundle(linear_entries([("a", {}), ("b", {})]))
    body["records"][0]["chain_entries"][1]["record_hash"] = "0" * 64
    export, manifest = lab.split(body)
    unsigned = {"content_hash": content_hash((lab.path / "export.json").read_bytes())}
    write_json(lab.path / "manifest.json", unsigned)
    code, text = _run(capsys, export, manifest, "--allow-unsigned", "--walk-events", *output)
    assert code == 1, text
    assert ("WALK_RECORD_HASH_MISMATCH" if output else "Audit trail BROKEN") in text


SCOPE = "project:00000000-0000-0000-0000-000000000001"


def _checkpoint(lab, entry: dict, scope: str = SCOPE, **head) -> str:
    heads = {
        scope: {
            "sequence_number": entry["sequence_number"],
            "last_record_hash": entry["record_hash"],
            **head,
        }
    }
    composite = verifier._composite_hash(heads)
    checkpoint = {
        "checkpoint_id": "11111111-2222-3333-4444-555555555555",
        "computed_at": "2026-06-01T00:00:00Z",
        "chain_heads": heads,
        "composite_hash": composite,
        "signature": "ed25519:"
        + base64.b64encode(lab.private.sign(composite.encode())).decode(),
        "public_key": lab.public,
        "key_id": lab.key_id,
        "keel_version": "test",
    }
    return str(write_json(lab.path / "checkpoint-under-test.json", checkpoint))


def _files(lab, form: str, body: dict) -> list[str]:
    return [lab.bundle(body)] if form == "bundle" else lab.split(body)


@pytest.mark.parametrize("form", ["bundle", "split"])
@pytest.mark.parametrize("output", OUTPUTS)
def test_walk_states_what_it_cannot_see(lab, capsys, form, output):
    files = _files(lab, form, audit_bundle(linear_entries([("a", {}), ("b", {})])))
    code, text = _run(capsys, *files, "--walk-events", *output)
    assert code == 0, text
    assert "that event payloads are unchanged" in text
    assert "that no later events are missing" in text


@pytest.mark.parametrize("form", ["bundle", "split"])
@pytest.mark.parametrize("output", OUTPUTS)
def test_checkpoint_confirms_the_end(lab, capsys, form, output):
    entries = linear_entries([("a", {}), ("b", {}), ("c", {})])
    checkpoint = _checkpoint(lab, entries[-1])
    files = _files(lab, form, audit_bundle(entries))
    code, text = _run(capsys, *files, "--walk-events", "--checkpoint", checkpoint, *output)
    assert code == 0, text
    assert "that event payloads are unchanged" in text
    assert "that no later events are missing" not in text


@pytest.mark.parametrize("form", ["bundle", "split"])
@pytest.mark.parametrize("output", OUTPUTS)
def test_checkpoint_shows_that_the_last_event_is_missing(lab, capsys, form, output):
    entries = linear_entries([("a", {}), ("b", {}), ("c", {})])
    checkpoint = _checkpoint(lab, entries[-1])
    files = _files(lab, form, audit_bundle(entries[:-1]))
    assert _run(capsys, *files, "--walk-events", *output)[0] == 0
    code, text = _run(capsys, *files, "--walk-events", "--checkpoint", checkpoint, *output)
    assert code == 1, text
    if output == ["--json"]:
        claims = {c["name"]: c for c in json.loads(text)["claims"]}
        claim = claims["governance_chain.local_continuity.v1"]
        assert claim["verdict"] == "insufficient_evidence"
        assert claim["reason_code"] == "WALK_END_NOT_CONFIRMED"


@pytest.mark.parametrize(
    "scope, head, reason",
    [
        (SCOPE, {"last_record_hash": "e" * 64}, "WALK_CHECKPOINT_MISMATCH"),
        (SCOPE, {"sequence_number": 0}, "WALK_END_NOT_CONFIRMED"),
        ("project:another", {}, "WALK_END_NOT_CONFIRMED"),
    ],
)
def test_checkpoint_that_does_not_match_fails(lab, capsys, scope, head, reason):
    entries = linear_entries([("a", {}), ("b", {})])
    checkpoint = _checkpoint(lab, entries[-1], scope, **head)
    files = lab.split(audit_bundle(entries))
    code, text = _run(capsys, *files, "--walk-events", "--checkpoint", checkpoint, "--raw")
    assert code == 1, text
    assert reason in text


def test_checkpoint_that_does_not_verify_fails(lab, capsys):
    entries = linear_entries([("a", {}), ("b", {})])
    checkpoint = _checkpoint(lab, entries[-1])
    document = json.loads((lab.path / "checkpoint-under-test.json").read_text())
    document["signature"] = "ed25519:" + base64.b64encode(bytes(64)).decode()
    write_json(lab.path / "checkpoint-under-test.json", document)
    files = lab.split(audit_bundle(entries))
    code, text = _run(capsys, *files, "--walk-events", "--checkpoint", checkpoint, "--raw")
    assert code == 1
    assert "WALK_CHECKPOINT_INVALID" in text


def test_checkpoint_without_a_walk_is_a_usage_error(lab, capsys):
    files = lab.split(audit_bundle(linear_entries([("a", {})])))
    code, text = _run(capsys, *files, "--checkpoint", "cp.json")
    assert code == 2
    assert "--walk-events" in text


def test_delegation_claim_reads_the_signed_body_of_a_bundle(lab, capsys):
    path = lab.bundle(_evidence(_broadened_payload()))
    claim = ["claim", "delegation_denied_correctly", "--evidence-file", path]
    assert main(claim) == 0, capsys.readouterr()
    document = json.loads((lab.path / "bundle.json").read_text())
    document["body"]["events"][0]["payload_json"]["failed_fields"] = ["models"]
    write_json(lab.path / "bundle.json", document)
    assert main(claim) == 1
