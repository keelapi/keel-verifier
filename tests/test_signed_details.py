"""Manifest and checkpoint fields outside the first signature: signed, altered, removed, or never signed.

All keys are generated here. The message builders below are written out again on purpose, so a change to the
signed form in keel_verifier/signed_details.py fails these tests.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import zipfile

import pytest
import rfc8785

from conftest import audit_bundle, keypair, linear_entries, write_json, write_signed_export
from keel_verifier import verifier

EXPORT_FIELDS = (
    "export_id project_id project_region_code export_type format compressed record_count content_hash filters_hash "
    "signed_at key_id public_key chain_integrity artifact_ref keel_version manifest_version files artifact_class "
    "operational_label proof_boundary sibling_artifacts semantics_pins claim_set"
).split()
IDENTITY_VERSION = "keel.integrity_checkpoint.identity.v1"
IDENTITY_FIELDS = (
    "checkpoint_id computed_at published_at composite_hash key_id public_key keel_version claim_set semantics_pins"
).split()


def _sign(private, message: bytes) -> str:
    return "ed25519:" + base64.b64encode(private.sign(message)).decode("ascii")


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _sign_envelope(manifest, private):
    data = json.dumps(
        {"version": "keel.compliance_export.envelope.v1", "manifest": {f: manifest.get(f) for f in EXPORT_FIELDS}},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode()
    return {**manifest, "envelope_version": "keel.compliance_export.envelope.v1",
            "envelope_signature": _sign(private, _sha(data).encode())}


@pytest.fixture
def export(tmp_path):
    private, public, key_id = keypair()
    bundle = audit_bundle(linear_entries([("permit.created", {}), ("permit.used", {})]))
    path, manifest_path = write_signed_export(
        tmp_path, bundle, export_private_key=private, export_public_key=public, export_key_id=key_id)
    sealed = json.loads(manifest_path.read_text())
    old = {k: v for k, v in sealed.items() if k != "purpose" and not k.startswith("envelope_")}
    signed = _sign_envelope({**old, "export_id": "exp-é", "project_id": "project-a", "record_count": 1,
                             "filters_hash": _sha(b"filters"), "export_url": "https://storage.example/a"}, private)
    return path, old, signed, public, private


def _export(run_cli, tmp_path, export, manifest, *flags):
    path, _, _, public, _ = export
    raw = manifest if isinstance(manifest, str) else json.dumps(manifest)
    target = tmp_path / "candidate-manifest.json"
    target.write_text(raw, encoding="utf-8")
    return run_cli("export", str(path), str(target), "--expected-public-key", public, *flags)


def test_signed_manifest_verifies_and_reports_its_fields_as_authenticated(export, run_cli, tmp_path):
    done = _export(run_cli, tmp_path, export, export[2], "--json", "--require-signed-details")
    assert done.returncode == 0, done.stdout + done.stderr
    details = json.loads(done.stdout)["artifact"]["manifest_details"]
    assert (details["status"], details["authenticated_by"]) == ("authenticated", "envelope_signature")


# Every field in the JSON output, and a few of them in the two others.
ALTERED = [(f, ("--json",)) for f in EXPORT_FIELDS if f not in {"content_hash", "public_key", "key_id"}] + [
    (f, flags) for f in ("project_id", "record_count", "signed_at", "claim_set") for flags in (("--raw",), ())]


@pytest.mark.parametrize("field,flags", ALTERED)
def test_altered_or_added_manifest_field_fails(export, run_cli, tmp_path, field, flags):
    done = _export(run_cli, tmp_path, export, {**export[2], field: "forged"}, *flags)
    assert done.returncode != 0, done.stdout


@pytest.mark.parametrize("change", [
    {"envelope_signature": None}, {"envelope_signature": ""}, {"envelope_signature": "ed25519:AAAA"},
    {"envelope_version": None}, {"envelope_version": "keel.compliance_export.envelope.v9"},
])
def test_unusable_envelope_signature_fails(export, run_cli, tmp_path, change):
    done = _export(run_cli, tmp_path, export, {**export[2], **change}, "--json")
    assert done.returncode != 0
    assert json.loads(done.stdout)["artifact"]["manifest_details"]["status"] in {"disproved", "unsupported"}


@pytest.mark.parametrize("missing", ["envelope_version", "envelope_signature"])
def test_half_removed_envelope_fails(export, run_cli, tmp_path, missing):
    manifest = dict(export[2])
    del manifest[missing]
    assert _export(run_cli, tmp_path, export, manifest, "--json").returncode != 0


def test_envelope_signed_by_another_key_fails(export, run_cli, tmp_path):
    manifest = _sign_envelope(export[2], keypair()[0])
    assert _export(run_cli, tmp_path, export, manifest, "--json").returncode != 0


def test_field_outside_the_envelope_is_not_reported_as_signed(export, run_cli, tmp_path):
    """The storage URL can change after signing, so it is allowed to differ but never shown as signed."""
    done = _export(run_cli, tmp_path, export, {**export[2], "export_url": "https://forged.example"}, "--json")
    assert done.returncode == 0
    assert "forged.example" not in done.stdout


def test_removing_the_envelope_never_restores_a_plain_verified(export, run_cli, tmp_path):
    stripped = {k: v for k, v in export[2].items() if not k.startswith("envelope_")}
    stripped["project_id"] = "forged-project"
    human = _export(run_cli, tmp_path, export, stripped)
    assert "not authenticated" in human.stdout + human.stderr
    done = _export(run_cli, tmp_path, export, stripped, "--json")
    report = json.loads(done.stdout)
    assert report["artifact"]["manifest_details"]["status"] == "unauthenticated"
    assert _export(run_cli, tmp_path, export, stripped, "--json", "--require-signed-details").returncode == 1
    raw = _export(run_cli, tmp_path, export, stripped, "--raw")
    assert "not authenticated" in raw.stdout + raw.stderr or "no envelope signature" in raw.stdout + raw.stderr
    assert _export(run_cli, tmp_path, export, stripped, "--raw", "--require-signed-details").returncode == 1


def test_export_from_before_envelopes_stays_readable(export, run_cli, tmp_path):
    for flags in (("--json",), ("--raw",), ()):
        done = _export(run_cli, tmp_path, export, export[1], *flags)
        assert done.returncode == 0, done.stdout + done.stderr


def test_require_signed_details_and_allow_unsigned_contradict(export, run_cli, tmp_path):
    done = _export(run_cli, tmp_path, export, export[2], "--allow-unsigned", "--require-signed-details")
    assert done.returncode == 2


# --- checkpoints -----------------------------------------------------------------------------------------------

HEADS = {
    "project:a": {"sequence_number": 3, "last_record_hash": "a" * 64},
    "project:b": {"sequence_number": 5, "last_record_hash": "sha256:" + "b" * 64},
}


def _composite(heads):
    lines = [f"{s}:{h['sequence_number']}:{h['last_record_hash']}" for s, h in sorted(heads.items())]
    return _sha("\n".join(lines).encode())


def _old_checkpoint():
    private, public, key_id = keypair()
    composite = _composite(HEADS)
    return {
        "checkpoint_id": "11111111-2222-4333-8444-555555555555", "computed_at": "2026-05-07T12:00:00+00:00",
        "published_at": "2026-05-07T12:00:05+00:00", "chain_heads": copy.deepcopy(HEADS),
        "composite_hash": composite, "signature": _sign(private, composite.encode()), "public_key": public,
        "key_id": key_id, "keel_version": "test",
    }, private


def _sign_identity(checkpoint, private):
    body = rfc8785.dumps({"version": IDENTITY_VERSION, "checkpoint": {f: checkpoint.get(f) for f in IDENTITY_FIELDS}})
    return {**checkpoint, "identity_version": IDENTITY_VERSION,
            "identity_signature": _sign(private, f"{IDENTITY_VERSION}\n{_sha(body)}".encode())}


def _checkpoint(run_cli, tmp_path, body, *flags):
    path = write_json(tmp_path / "checkpoint.json", body)
    return run_cli("checkpoint", str(path), "--expected-public-key", body["public_key"], *flags)


def test_old_checkpoint_stays_readable_with_unauthenticated_details(run_cli, tmp_path):
    checkpoint, _ = _old_checkpoint()
    done = _checkpoint(run_cli, tmp_path, checkpoint, "--json")
    assert done.returncode == 0, done.stdout
    assert json.loads(done.stdout)["artifact"]["checkpoint_details"]["status"] == "unauthenticated"
    human = _checkpoint(run_cli, tmp_path, checkpoint)
    assert "id and times not authenticated" in human.stdout
    assert _checkpoint(run_cli, tmp_path, checkpoint, "--json", "--require-signed-details").returncode == 1


def test_signed_checkpoint_identity(run_cli, tmp_path):
    checkpoint = _sign_identity(*_old_checkpoint())
    done = _checkpoint(run_cli, tmp_path, checkpoint, "--json", "--require-signed-details")
    assert done.returncode == 0, done.stdout
    assert json.loads(done.stdout)["artifact"]["checkpoint_details"]["status"] == "authenticated"
    assert "not authenticated" not in _checkpoint(run_cli, tmp_path, checkpoint).stdout


@pytest.mark.parametrize("change", [
    {"checkpoint_id": "forged"}, {"computed_at": "2031-01-01T00:00:00Z"}, {"published_at": "2031-01-01T00:00:00Z"},
    {"keel_version": "forged"}, {"claim_set": {}}, {"identity_signature": None}, {"identity_version": "v9"},
])
def test_altered_checkpoint_identity_fails(run_cli, tmp_path, change):
    checkpoint = {**_sign_identity(*_old_checkpoint()), **change}
    assert _checkpoint(run_cli, tmp_path, checkpoint, "--json").returncode != 0


def test_the_heads_signature_never_stands_for_the_identity(run_cli, tmp_path):
    checkpoint, _ = _old_checkpoint()
    checkpoint.update(identity_version=IDENTITY_VERSION, identity_signature=checkpoint["signature"])
    assert _checkpoint(run_cli, tmp_path, checkpoint, "--json").returncode != 0


def test_a_project_folded_into_its_neighbour_is_refused(run_cli, tmp_path):
    checkpoint, _ = _old_checkpoint()
    heads = checkpoint["chain_heads"]
    hidden = heads.pop("project:b")
    heads["project:a"]["last_record_hash"] += f"\nproject:b:{hidden['sequence_number']}:{hidden['last_record_hash']}"
    assert _composite(heads) == checkpoint["composite_hash"], "the signed text is the same for both"
    done = _checkpoint(run_cli, tmp_path, checkpoint, "--json")
    assert done.returncode == 1
    assert "CHECKPOINT_CHAIN_HEADS_AMBIGUOUS" in done.stdout


@pytest.mark.parametrize("scope,value", [
    ("project:a\nproject:b", "a" * 64), ("project:a\r", "a" * 64), ("project:a", "a" * 64 + ":1"),
    ("project:a", "sha256:sha256:" + "a" * 64), ("project:a", "a" * 64 + "\r\n"),
])
def test_ambiguous_heads(scope, value):
    with pytest.raises(verifier.AmbiguousChainHeadsError):
        verifier._composite_hash({scope: {"sequence_number": 1, "last_record_hash": value}})


def test_genuine_heads_hash_as_before():
    assert verifier._composite_hash(HEADS) == _composite(HEADS)


# --- repeated names --------------------------------------------------------------------------------------------

def test_repeated_name_in_manifest_checkpoint_or_export_is_refused(export, run_cli, tmp_path):
    path, _, manifest, public, private = export
    text = json.dumps(manifest).replace("{", '{"project_id": "forged",', 1)
    for flags in (("--json",), ("--raw",), ()):
        assert _export(run_cli, tmp_path, export, text, *flags).returncode != 0

    checkpoint = _sign_identity(*_old_checkpoint())
    target = tmp_path / "repeated.json"
    target.write_text(json.dumps(checkpoint).replace("{", '{"computed_at": "2031-01-01T00:00:00Z",', 1))
    done = run_cli("checkpoint", str(target), "--expected-public-key", checkpoint["public_key"], "--json")
    assert done.returncode != 0 and "repeats the name" in done.stdout + done.stderr

    # Even a file whose own bytes are correctly signed is refused: two readers could see two values.
    path.write_text(path.read_text().replace('"schema_version"', '"schema_version": 1, "schema_version"', 1))
    digest = _sha(path.read_bytes())
    resigned = _sign_envelope({**manifest, "content_hash": digest, "signature": _sign(private, digest.encode())}, private)
    for flags in (("--json",), ("--raw",)):
        done = _export(run_cli, tmp_path, export, resigned, *flags)
        assert done.returncode != 0 and "repeats the name" in done.stdout + done.stderr


def test_repeated_name_inside_an_incident_zip_is_refused(tmp_path):
    archive = tmp_path / "incident.zip"
    with zipfile.ZipFile(archive, "w") as out:
        out.writestr("records.json", '{"a": 1, "a": 2}')
    with zipfile.ZipFile(archive) as opened, pytest.raises(ValueError, match="repeats the name"):
        verifier.strict_json.loads(opened.read("records.json"))
