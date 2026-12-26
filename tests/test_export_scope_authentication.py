"""The claim list and identity of a split export are signed apart from its bytes.

``manifest.signature`` covers ``export.json`` only. Keel signs the rest of the
manifest in ``envelope_signature``. These tests build manifests as keel-api's
``app/services/export_signing.py`` does and hold the verifier to that signature.
"""

from __future__ import annotations

import base64
import copy
import json

import pytest

from conftest import content_hash, keypair, permit_binding_key_id, write_json
from keel_verifier import signed_details, verifier
from keel_verifier.semantics import (
    CLAIM_REGISTRY_HASH,
    CLAIM_REGISTRY_ID,
    CLAIM_SEMANTICS,
    RELEASED_ARTIFACT_HASHES,
    RELEASED_ARTIFACT_PATHS,
)
from step4_permit_helpers import (
    EFFECTIVE_AT,
    PROJECT_ID,
    revocation_event,
    scope_record,
)

ABSENCE = "permit.dispatch_absence_after_revocation.v1"
QUALIFIER = "contents only; manifest details not authenticated"
# Copied from keel-api export_signing._EXPORT_ENVELOPE_FIELDS.
ENVELOPE_FIELDS = (
    "export_id", "project_id", "project_region_code", "export_type", "format",
    "compressed", "record_count", "content_hash", "filters_hash", "signed_at",
    "key_id", "public_key", "chain_integrity", "artifact_ref", "keel_version",
    "manifest_version", "files", "artifact_class", "operational_label",
    "proof_boundary", "sibling_artifacts", "semantics_pins", "claim_set",
)  # fmt: skip


def _pins(names):
    ids = {CLAIM_REGISTRY_ID, *(sem for name in names for sem in CLAIM_SEMANTICS[name])}

    def pin(artifact_id):
        digest = (
            CLAIM_REGISTRY_HASH
            if artifact_id == CLAIM_REGISTRY_ID
            else RELEASED_ARTIFACT_HASHES[artifact_id]
        )
        return {"id": artifact_id, "hash": digest, "path": RELEASED_ARTIFACT_PATHS[artifact_id]}

    return {
        "claim_set": {
            "version": "verifier-claims.v0",
            "registry": pin(CLAIM_REGISTRY_ID),
            "claims": [{"name": name, "required": True} for name in names],
        },
        "semantics_pins": {
            "version": "keel-semantics-pins.v0",
            "mode": "pinned",
            "artifacts": [pin(artifact_id) for artifact_id in sorted(ids)],
        },
    }


class Pack:
    def __init__(
        self, tmp_path, *, dispatch_at=None, claims=("export.integrity.v1",), document=None
    ):
        self.root = tmp_path / "pack"
        self.root.mkdir()
        self.private, self.public, self.key_id = keypair()
        permit_private, permit_public, _ = keypair()
        event = revocation_event(permit_private)
        records = [
            {"event_type": "permit.revoked", "payload_json": {"revocation_event": {"event": event}}}
        ]
        if dispatch_at:
            records.append(scope_record(occurred_at=dispatch_at))
        self.document = {
            "schema": "keel.evidence/v1",
            "project_id": PROJECT_ID,
            "generated_at": "2026-05-22T00:00:00+00:00",
            "records": records,
            **(document or {}),
        }
        window = {"algorithm": "ed25519", "status": "active", "valid_from": "2026-01-01T00:00:00Z"}
        self.keys = write_json(
            tmp_path / "keys.json",
            {
                "keys": [
                    {**window, "key_id": self.key_id, "public_key": self.public,
                     "purpose": "export_signing"},
                    {**window, "key_id": permit_binding_key_id(permit_public),
                     "public_key": permit_public, "purpose": "permit_binding_signing"},
                ]
            },
        )  # fmt: skip
        payload = json.dumps(self.document, sort_keys=True, separators=(",", ":")).encode()
        (self.root / "export.json").write_bytes(payload)
        digest = content_hash(payload)
        manifest = {
            "export_id": "11111111-1111-4111-8111-111111111111",
            "project_id": PROJECT_ID,
            "export_type": "audit",
            "format": "json",
            "compressed": False,
            "record_count": len(records),
            "content_hash": digest,
            "signature": self.sign(digest),
            "public_key": self.public,
            "key_id": self.key_id,
            "signed_at": "2026-05-22T00:00:01+00:00",
            "chain_integrity": {"note": "Größe ✓", "chain_length": 2},
            **_pins(claims),
        }
        self.manifest = self.seal(manifest)
        self.write(self.manifest)

    def sign(self, digest):
        return "ed25519:" + base64.b64encode(self.private.sign(digest.encode())).decode()

    def seal(self, manifest):
        envelope = json.dumps(
            {
                "version": "keel.compliance_export.envelope.v1",
                "manifest": {field: manifest.get(field) for field in ENVELOPE_FIELDS},
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
        return {
            **manifest,
            "envelope_version": "keel.compliance_export.envelope.v1",
            "envelope_signature": self.sign(content_hash(envelope)),
        }

    def write(self, manifest):
        write_json(self.root / "manifest.json", manifest)

    def run(self, cli_main, *extra):
        return cli_main(
            "export", self.root / "export.json", self.root / "manifest.json",
            "--trust-root", self.keys, *extra,
        )  # fmt: skip


def _without_envelope(manifest):
    return {k: v for k, v in manifest.items() if not k.startswith("envelope_")}


def test_fields_match_the_producer():
    assert signed_details.EXPORT_ENVELOPE_FIELDS == ENVELOPE_FIELDS


def test_signed_scope_is_a_clean_pass(tmp_path, cli_main):
    pack = Pack(tmp_path)

    report = json.loads(pack.run(cli_main, "--json").stdout)
    human = pack.run(cli_main)
    raw = pack.run(cli_main, "--raw")

    assert report["ok"] is True, report["error"]
    assert report["artifact"]["manifest_details"]["status"] == "authenticated"
    identity = {c["name"]: c for c in report["claims"]}["export.scope_identity.v1"]
    assert identity["verdict"] == "supported"
    assert human.returncode == raw.returncode == 0
    assert "Evidence:  VERIFIED (Trust root you supplied" in human.stdout
    assert raw.stdout.startswith("VERIFIED\n")


def _drop_claim(m):
    m["claim_set"]["claims"].pop()


def _drop_all_claims(m):
    del m["claim_set"], m["semantics_pins"]


def _optional_claim(m):
    m["claim_set"]["claims"][-1]["required"] = False


EDITS = {
    "drop_claim": _drop_claim,
    "drop_all_claims": _drop_all_claims,
    "optional_claim": _optional_claim,
    "project": lambda m: m.update(project_id="22222222-2222-4222-8222-222222222222"),
    "export_id": lambda m: m.update(export_id="22222222-2222-4222-8222-222222222222"),
    "signed_at": lambda m: m.update(signed_at="2020-01-01T00:00:00+00:00"),
    "record_count": lambda m: m.update(record_count=9999),
    "chain_integrity": lambda m: m.pop("chain_integrity"),
    "keel_version": lambda m: m.update(keel_version="9"),
    "garbage_signature": lambda m: m.update(envelope_signature="ed25519:AAAA"),
    "null_signature": lambda m: m.update(envelope_signature=None),
    "missing_version": lambda m: m.pop("envelope_version"),
    "other_version": lambda m: m.update(envelope_version="keel.compliance_export.envelope.v0"),
}


@pytest.mark.parametrize("mode", [(), ("--json",), ("--raw",), ("--self-attested",)])
@pytest.mark.parametrize("edit", EDITS)
def test_edited_manifest_never_passes(tmp_path, cli_main, edit, mode):
    pack = Pack(tmp_path, claims=("export.integrity.v1", "permit.revoked.v1"))
    assert pack.run(cli_main, *[m for m in mode if m != "--self-attested"]).returncode == 0
    manifest = copy.deepcopy(pack.manifest)
    EDITS[edit](manifest)
    pack.write(manifest)

    if mode == ("--self-attested",):
        result = cli_main(
            "export", pack.root / "export.json", pack.root / "manifest.json", *mode
        )
    else:
        result = pack.run(cli_main, *mode)

    assert result.returncode == 1, result.stdout
    if mode == ("--json",):
        assert json.loads(result.stdout)["ok"] is False
    else:
        assert "Evidence:  VERIFIED" not in result.stdout


def test_removing_a_failed_claim_does_not_turn_the_pack_green(tmp_path, cli_main):
    pack = Pack(tmp_path, claims=("export.integrity.v1", "permit.revoked.v1", ABSENCE))
    genuine = json.loads(pack.run(cli_main, "--json").stdout)
    assert genuine["ok"] is False and ABSENCE in genuine["error"] + json.dumps(genuine["claims"])
    for mode in ((), ("--json",), ("--raw",), ("--walk-events",)):
        assert pack.run(cli_main, *mode).returncode == 1

        manifest = copy.deepcopy(pack.manifest)
        _drop_claim(manifest)
        pack.write(manifest)
        assert pack.run(cli_main, *mode).returncode == 1
        pack.write(pack.manifest)


def test_missing_envelope_signature_is_not_a_clean_pass(tmp_path, cli_main):
    pack = Pack(tmp_path)
    pack.write(_without_envelope(pack.manifest))

    report = json.loads(pack.run(cli_main, "--json").stdout)
    human = pack.run(cli_main)
    raw = pack.run(cli_main, "--raw")

    assert human.returncode == raw.returncode == 0
    assert f"Evidence:  VERIFIED — {QUALIFIER} ⚠" in human.stdout
    assert raw.stdout.startswith(f"VERIFIED ({QUALIFIER})\n")
    assert report["artifact"]["manifest_details"]["status"] == "unauthenticated"
    assert any("MANIFEST_ENVELOPE_SIGNATURE_MISSING" in line for line in report["diagnostics"])
    identity = {c["name"]: c for c in report["claims"]}["export.scope_identity.v1"]
    # keel-permit's golden corpus fixes this verdict: it compares two parts of the pack.
    assert identity["verdict"] == "supported"
    assert identity["message"].endswith("Keel did not sign them")
    assert any("no envelope signature" in line for line in report["diagnostics"])


@pytest.mark.parametrize(
    "edit",
    [{"record_count": 9999}, {"project_id": "22222222-2222-4222-8222-222222222222"}],
)
def test_disproved_identity_fails_without_an_envelope_too(tmp_path, cli_main, edit):
    pack = Pack(tmp_path)
    pack.write({**_without_envelope(pack.manifest), **edit})

    result = pack.run(cli_main, "--json")

    assert result.returncode == 1
    assert "export.scope_identity.v1" in {
        c["name"] for c in json.loads(result.stdout)["claims"] if c["verdict"] == "disproved"
    }


@pytest.mark.parametrize("mode", [(), ("--json",), ("--raw",)])
def test_recorded_dispatch_after_revocation_fails_whatever_the_claim_list_says(
    tmp_path, cli_main, mode
):
    pack = Pack(tmp_path, dispatch_at=EFFECTIVE_AT)
    bare = _without_envelope(pack.manifest)
    _drop_all_claims(bare)
    for manifest in (pack.manifest, _without_envelope(pack.manifest), bare):
        pack.write(manifest)
        result = pack.run(cli_main, *mode)
        assert result.returncode == 1, result.stdout
        output = result.stdout + result.stderr
        assert "at or after revocation" in output or "VIOLATION" in output


def _artifact_ref(artifact_type="compliance_export"):
    path = "/v1/compliance/exports/11111111-1111-4111-8111-111111111111"
    return {
        "schema_version": "artifact_ref.v1",
        "type": artifact_type,
        "id": "11111111-1111-4111-8111-111111111111",
        "region": "us-west-1",
        "path": path,
        "canonical_url": "https://api.keelapi.com" + path,
        "urn": f"urn:x-keel:artifact:{artifact_type}:11111111-1111-4111-8111-111111111111",
        "digest": "sha256:" + "0" * 64,
    }


def _bundle(pack):
    body = {**pack.document, "artifact_ref": _artifact_ref()}
    body["artifact_ref"]["digest"] = verifier._artifact_ref_digest_for_body(
        verifier._bundle_artifact_ref_material(body)
    )
    digest = content_hash(verifier._bundle_canonical_json_bytes(body))
    return write_json(
        pack.root.parent / "bundle.json",
        {
            "schema_version": "keel.evidence_bundle/v1",
            "body": body,
            "signature_envelope": {
                "content_hash": digest,
                "signature": pack.sign(digest).removeprefix("ed25519:"),
                "public_key": pack.public.removeprefix("ed25519:"),
                "public_key_id": pack.key_id,
                "tsa_receipts": [],
            },
        },
    )


@pytest.mark.parametrize("mode", [(), ("--json",), ("--raw",)])
@pytest.mark.parametrize(
    "dispatch_at,expected", [(EFFECTIVE_AT, 1), ("2026-05-21T10:04:59.999999Z", 0), (None, 0)]
)
def test_single_file_bundle_reports_a_recorded_violation(
    tmp_path, cli_main, mode, dispatch_at, expected
):
    pack = Pack(tmp_path, dispatch_at=dispatch_at)
    result = cli_main("export", _bundle(pack), "--trust-root", pack.keys, *mode)

    assert result.returncode == expected, result.stdout + result.stderr
    output = result.stdout + result.stderr
    assert ("VIOLATION" in output or "at or after revocation" in output) is bool(expected)
    assert "no dispatch after revocation" not in output
    if mode == ("--json",):
        names = {c["name"]: c["verdict"] for c in json.loads(result.stdout)["claims"]}
        assert names.get(ABSENCE) == ("disproved" if expected else None)


@pytest.mark.parametrize("mode", [(), ("--json",), ("--raw",)])
@pytest.mark.parametrize(
    "generated_at,artifact_type,expected",
    [
        ("2026-12-25T00:00:00+00:00", "compliance_export", 1),
        ("2026-12-24T23:59:59+00:00", "compliance_export", 0),
        ("2027-02-01T00:00:00+00:00", "decision_evidence", 0),
    ],
)
def test_removing_the_whole_envelope_fails_once_every_export_has_one(
    tmp_path, cli_main, mode, generated_at, artifact_type, expected
):
    pack = Pack(
        tmp_path,
        document={
            "generated_at": generated_at,
            "artifact_ref": _artifact_ref(artifact_type),
        },
    )
    assert pack.run(cli_main, *mode).returncode == 0, pack.run(cli_main, "--json").stdout
    pack.write(_without_envelope(pack.manifest))

    result = pack.run(cli_main, *mode)

    assert result.returncode == expected, result.stdout + result.stderr
    if expected and mode == ("--json",):
        assert "MANIFEST_ENVELOPE_SIGNATURE_REMOVED" in json.loads(result.stdout)["error"]
