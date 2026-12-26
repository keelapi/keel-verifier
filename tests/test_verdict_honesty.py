"""VERIFIED must mean what it says, in every output mode.

It never appears over a claim that was disproved, a check that was asked for and
did not run, or a key that Keel withdrew, and each of those exits non-zero.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest
from conftest import (
    as_trust_root,
    audit_bundle,
    keypair,
    linear_entries,
    permit_binding_key_id,
    signed_closure_v2,
    write_json,
)
from step4_permit_helpers import (
    CHAIN_SCOPE,
    CHECKPOINT_AT,
    PERMIT_ID,
    PROJECT_ID,
    absence_predicate,
    revocation_event,
    scope_record,
)

from keel_verifier import verifier
from keel_verifier.cli import main

MODES = {"text": [], "report": ["--report"], "json": ["--json"], "raw": ["--raw"]}
CHECKS = ["--walk-events", "--verify-closure"]
DISPATCH = "c" * 64
METADATA_FIELDS = (
    "export_id", "project_id", "project_region_code", "export_type", "format",
    "compressed", "record_count", "content_hash", "filters_hash", "signed_at",
    "key_id", "public_key", "chain_integrity", "artifact_ref", "keel_version",
    "manifest_version", "files", "artifact_class", "operational_label",
    "proof_boundary", "sibling_artifacts", "semantics_pins", "claim_set",
)


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class World:
    """Synthetic keys, the key manifest that lists them, and signed evidence."""

    def __init__(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        self.tmp = tmp_path
        self.capsys = capsys
        self.export_key, self.export_pub, self.export_id = keypair()
        self.binding_key, self.binding_pub, _ = keypair()
        self.keys = self.key_manifest()

    def key_manifest(self, name: str = "keys.json", **export: Any) -> Path:
        base = {
            "algorithm": "ed25519",
            "status": "active",
            "valid_from": "2026-01-01T00:00:00Z",
            "valid_to": None,
        }
        entries = [
            {**base, "purpose": purpose, "key_id": self.export_id, "public_key": self.export_pub}
            for purpose in ("export_signing", "integrity_checkpoint")
        ]
        for entry in entries:
            entry.update(export)
        entries.append(
            {
                **base,
                "purpose": "permit_binding_signing",
                "key_id": permit_binding_key_id(self.binding_pub),
                "public_key": self.binding_pub,
            }
        )
        return write_json(self.tmp / name, {"keys": entries})

    def sign(self, text: str) -> str:
        return "ed25519:" + base64.b64encode(self.export_key.sign(text.encode())).decode()

    def closure(self, **changes: Any) -> dict[str, Any]:
        value = signed_closure_v2(
            self.binding_key,
            public_key=self.binding_pub,
            dispatch_digest=DISPATCH,
            provider_digest="d" * 64,
            client_digest="e" * 64,
        )
        value = {k: v for k, v in value.items() if not k.startswith("closure_canonical_hash")}
        value.pop("closure_signature_b64")
        value.update(changes)
        digest = verifier._compute_canonical_binding_hash(value)
        value["closure_canonical_hash"] = digest
        value["closure_signature_b64"] = base64.b64encode(
            self.binding_key.sign(digest.encode())
        ).decode()
        return value

    def events(self, *closures: dict[str, Any], provider: dict[str, Any] | None = None) -> list:
        return linear_entries(
            [
                (
                    "provider.response.received",
                    {
                        "permit_id": "permit_123",
                        "provider_response_digest_v1": "d" * 64,
                        **(provider or {}),
                    },
                ),
                (
                    "client.response.delivered",
                    {"permit_id": "permit_123", "client_response_digest_v1": "e" * 64},
                ),
                *(("permit.closed", closure) for closure in closures),
            ]
        )

    def audit(self, entries: list | None = None) -> dict[str, Any]:
        return audit_bundle(
            self.events(self.closure()) if entries is None else entries,
            binding_request_hash=DISPATCH,
        )

    def split(
        self, document: Any, *, signed_metadata: bool = False, **manifest: Any
    ) -> tuple[Path, Path]:
        raw = document if isinstance(document, bytes) else json.dumps(document).encode()
        export = self.tmp / "export.json"
        export.write_bytes(raw)
        value = {
            "content_hash": _sha(raw),
            "signature": self.sign(_sha(raw)),
            "public_key": self.export_pub,
            "key_id": self.export_id,
            "signed_at": "2026-05-07T12:00:00Z",
            **manifest,
        }
        value = {name: item for name, item in value.items() if item is not ...}
        if signed_metadata:
            material = {
                "version": "keel.compliance_export.envelope.v1",
                "manifest": {name: value.get(name) for name in METADATA_FIELDS},
            }
            value["envelope_version"] = material["version"]
            value["envelope_signature"] = self.sign(_sha(_canonical(material)))
        return export, write_json(self.tmp / "manifest.json", value)

    def bundle(self, body: dict[str, Any]) -> Path:
        body = copy.deepcopy(body)
        body["artifact_ref"] = {
            "schema": "artifact_ref.v1",
            "type": "compliance_export",
            "id": "exp_1",
            "digest": _sha(_canonical(body)),
        }
        digest = _sha(_canonical(body))
        return write_json(
            self.tmp / "bundle.json",
            {
                "schema_version": "keel.evidence_bundle/v1",
                "body": body,
                "signature_envelope": {
                    "content_hash": digest,
                    "signature": self.sign(digest),
                    "public_key": self.export_pub,
                    "public_key_id": self.export_id,
                    "tsa_receipts": [],
                },
            },
        )

    def run(self, *args: Any, keys: Path | None = None) -> tuple[int, str, str]:
        self.capsys.readouterr()
        code = main([*map(str, args), "--trust-root", str(keys or self.keys)])
        out = self.capsys.readouterr()
        return code, out.out, out.err


@pytest.fixture
def world(tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch) -> World:
    monkeypatch.setattr(verifier, "CACHED_TRUST_ROOT_PATH", tmp_path / "no-cached-root.json")
    return World(tmp_path, capsys)


def refused(result: tuple[int, str, str]) -> None:
    code, out, err = result
    assert code == 1, out + err
    if out.lstrip().startswith("{"):
        assert json.loads(out)["ok"] is False
    else:
        assert "VERIFIED" not in out, out


def accepted(result: tuple[int, str, str]) -> None:
    code, out, err = result
    assert code == 0, out + err
    assert "VERIFIED" in out or json.loads(out)["ok"] is True


# --- signatures and hashes -----------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
def test_a_signature_by_another_key_is_refused(world: World, mode: str) -> None:
    """Every other field, the trusted key's id included, stays as Keel wrote it."""
    genuine = world.export_key
    world.export_key = keypair()[0]
    split = world.split(world.audit())
    bundle = world.bundle(world.audit())
    checkpoint = _checkpoint(world)
    world.export_key = genuine
    refused(world.run("export", *split, *MODES[mode]))
    refused(world.run("export", bundle, *MODES[mode]))
    if mode != "raw":
        refused(world.run("checkpoint", checkpoint, *MODES[mode]))


@pytest.mark.parametrize("mode", MODES)
def test_contents_changed_after_signing_are_refused(world: World, mode: str) -> None:
    export, manifest = world.split(world.audit())
    export.write_text(export.read_text().replace("permit_123", "permit_124"))
    refused(world.run("export", export, manifest, *MODES[mode]))
    bundle = world.bundle(world.audit())
    value = json.loads(bundle.read_text())
    named = value["signature_envelope"]["content_hash"]
    value["signature_envelope"]["content_hash"] = "sha256:" + "0" * 64
    refused(world.run("export", write_json(bundle, value), *MODES[mode]))
    value["signature_envelope"]["content_hash"] = named
    value["body"]["records"][0]["permit"]["id"] = "permit_124"
    body = {k: v for k, v in value["body"].items() if k != "artifact_ref"}
    value["body"]["artifact_ref"]["digest"] = _sha(_canonical(body))
    refused(world.run("export", write_json(bundle, value), *MODES[mode]))
    if mode != "raw":
        path = _checkpoint(world)
        value = json.loads(path.read_text())
        value["chain_heads"]["project"]["sequence_number"] = 4
        refused(world.run("checkpoint", write_json(path, value), *MODES[mode]))


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("field", ["dispatch", "provider", "client"])
def test_a_closure_that_names_other_bytes_is_refused(world: World, mode: str, field: str) -> None:
    name = {"dispatch": "dispatch_request_digest_v1"}.get(field, f"{field}_response_digest_v1")
    files = world.split(world.audit(world.events(world.closure(**{name: "f" * 64}))))
    refused(world.run("export", *files, *CHECKS, *MODES[mode]))


# --- the manifest's own fields -------------------------------------------------

IDENTITY = {
    "export_id": "exp_1",
    "project_id": "project-a",
    "export_type": "audit",
    "format": "json",
    "compressed": False,
    "record_count": 1,
}


@pytest.mark.parametrize("mode", MODES)
def test_signed_manifest_fields_verify(world: World, mode: str) -> None:
    files = world.split(world.audit(), signed_metadata=True, **IDENTITY)
    result = world.run("export", *files, *CHECKS, *MODES[mode])
    accepted(result)
    assert "not sign" not in result[1] + result[2]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "edit",
    [
        {"project_id": "project-b"},
        {"signed_at": "2026-02-01T00:00:00Z"},
        {"proof_boundary": "Proves the payment settled"},
        {"claim_set": {"claims": []}},
        {"envelope_signature": "ed25519:" + "A" * 86 + "=="},
        {"envelope_signature": None},
        {"envelope_version": None},
    ],
    ids=lambda value: "-".join(value) + ("-null" if None in value.values() else ""),
)
def test_a_manifest_edited_after_signing_is_refused(world: World, mode: str, edit: dict) -> None:
    export, manifest = world.split(world.audit(), signed_metadata=True, **IDENTITY)
    value = json.loads(manifest.read_text())
    write_json(manifest, {**value, **edit})
    result = world.run("export", export, manifest, *MODES[mode])
    refused(result)
    if "claim_set" not in edit:  # an edited claim set is refused before this check
        assert "MANIFEST_ENVELOPE_SIGNATURE_INVALID" in result[1] + result[2]


@pytest.mark.parametrize("mode", MODES)
def test_an_unsigned_manifest_stays_readable_and_says_what_was_not_signed(
    world: World, mode: str
) -> None:
    files = world.split(world.audit(), **IDENTITY)
    code, out, err = world.run("export", *files, *MODES[mode])
    assert code == 0, out + err
    assert "not sign" in (out + err).lower() or "not the manifest" in out
    if mode == "json":
        report = json.loads(out)
        assert report["artifact"]["manifest_details"]["status"] == "unauthenticated"
        scope = {claim["name"]: claim for claim in report["claims"]}["export.scope_identity.v1"]
        assert scope["verdict"] == "insufficient_evidence"
        assert scope["reason_code"] == "EXPORT_SCOPE_PROJECT_ID_UNCONFIRMED"


@pytest.mark.parametrize("mode", MODES)
def test_a_newer_manifest_signature_format_is_not_checked_and_not_called_tampering(
    world: World, mode: str
) -> None:
    files = world.split(world.audit(), signed_metadata=True, **IDENTITY)
    value = json.loads(files[1].read_text())
    write_json(files[1], {**value, "envelope_version": "keel.compliance_export.envelope.v9"})
    result = world.run("export", *files, *MODES[mode])
    refused(result)
    output = result[1] + result[2]
    assert "MANIFEST_ENVELOPE_VERSION_UNSUPPORTED" in output
    assert "TAMPERED" not in output and "disproved" not in output


def test_strict_mode_needs_signed_manifest_fields(world: World) -> None:
    unsigned = world.split(world.audit(), **IDENTITY)
    refused(world.run("export", *unsigned, "--require-signed-details"))
    signed = world.split(world.audit(), signed_metadata=True, **IDENTITY)
    accepted(world.run("export", *signed, "--require-signed-details"))


def _revoked_export(world: World, *, dispatched_after: bool) -> dict[str, Any]:
    """A revoked Permit, the checkpoint and scope state it cites, and one chain record."""
    record = scope_record(
        occurred_at="2026-05-21T10:06:00.000000Z", sequence_number=1
    )
    record["prev_hash"] = "0" * 64
    predicate = absence_predicate()
    head = {"sequence_number": 1, "last_record_hash": record["record_hash"]}
    composite = verifier._composite_hash({CHAIN_SCOPE: head})
    write_json(
        world.tmp / "checkpoint.json",
        {
            "checkpoint_id": "cp_1",
            "computed_at": CHECKPOINT_AT,
            "chain_heads": {CHAIN_SCOPE: head},
            "composite_hash": composite,
            "signature": world.sign(composite),
            "public_key": world.export_pub,
            "key_id": world.export_id,
        },
    )
    digest = verifier._predicate_hash(predicate)
    disclosed = [record] if dispatched_after else []
    sidecar = {
        "artifact_type": "checkpoint_scope_state",
        "version": verifier.SCOPE_STATE_SIDECAR_VERSION,
        "scope_state_id": "ss_1",
        "checkpoint_id": "cp_1",
        "chain_scope": CHAIN_SCOPE,
        "predicate_grammar_version": verifier.SCOPE_PREDICATE_VERSION,
        "predicate_basis": {
            "canonicalization_profile": "keel.canonical_json.payload.v1",
            "supported_predicate_kinds": sorted(verifier.SCOPE_SUPPORTED_PREDICATE_KINDS),
            "reserved_namespaces": [],
        },
        "commitment_profile": verifier.SCOPE_STATE_MERKLE_ID,
        "scope_commitments": [
            {
                "predicate_value": predicate,
                "predicate_value_hash": digest,
                "first_matching_sequence": 1 if disclosed else None,
                "last_matching_sequence": 1 if disclosed else None,
                "matching_count": len(disclosed),
                "membership_root_hash": verifier._scope_merkle_root(disclosed, digest),
            }
        ],
        "tree_size": 1,
        "signed_at": CHECKPOINT_AT,
        "signature": {"algorithm": "Ed25519", "key_id": world.export_id, "signature": ""},
        "trust_root_reference": {
            "manifest_version": "keel.public_key_manifest.v1",
            "purpose": "integrity_checkpoint",
            "key_id": world.export_id,
        },
    }
    sidecar["signature"]["signature"] = "ed25519:" + base64.b64encode(
        world.export_key.sign(verifier._scope_sidecar_signed_bytes(sidecar))
    ).decode()
    (world.tmp / "sidecars").mkdir(exist_ok=True)
    stored = write_json(world.tmp / "sidecars" / "checkpoint-scope-state-v1.json", sidecar)
    return {
        "project_id": PROJECT_ID,
        "permit_id": PERMIT_ID,
        "revocation_event": {"event": revocation_event(world.binding_key)},
        "scope_faithfulness": {
            "version": "keel.export_scope_faithfulness.v1",
            "segments": [
                {
                    "segment_id": "dispatch-absence-after-revocation",
                    "declared_scope": {
                        "version": verifier.SCOPE_DECLARATION_VERSION,
                        "scope_kind": "declared_population",
                        "chain_scope": CHAIN_SCOPE,
                        "population_label": "dispatches after revocation",
                        "predicate": predicate,
                        "presentation_policy": {
                            "version": verifier.PRESENTATION_POLICY_VERSION,
                            "policy_kind": "none",
                            "policy_parameters": {},
                        },
                    },
                    "declared_start": {
                        "kind": "genesis",
                        "chain_scope": CHAIN_SCOPE,
                        "sequence_number": 1,
                        "genesis_prev_hash": "0" * 64,
                    },
                    "declared_end": {
                        "checkpoint_id": "cp_1",
                        "chain_scope": CHAIN_SCOPE,
                        **head,
                        "boundary_policy": "explicit_checkpoint",
                    },
                    "scope_state_reference": {
                        "artifact_type": "checkpoint_scope_state",
                        "scope_state_id": "ss_1",
                        "checkpoint_id": "cp_1",
                        "chain_scope": CHAIN_SCOPE,
                        "artifact_hash": _sha(stored.read_bytes()),
                    },
                    "canonical_filters": {
                        "canonicalization_profile": "keel.canonical_json.payload.v1",
                        "raw_filters": {},
                        "filters_hash": _sha(b"{}"),
                    },
                    "chain_evidence": {
                        "disclosure_records": disclosed,
                        "proof_bridge_records": [],
                    },
                }
            ],
        },
    }


@pytest.mark.parametrize("mode", MODES)
def test_dropping_a_claim_from_an_unsigned_manifest_does_not_hide_a_violation(
    world: World, mode: str
) -> None:
    """The signed export shows a dispatch after the revocation. The manifest is silent."""
    files = world.split(_revoked_export(world, dispatched_after=True), project_id=PROJECT_ID)
    code, out, _ = world.run("export", *files, "--json")
    assert {c["name"]: c["reason_code"] for c in json.loads(out)["claims"]}[
        "permit.dispatch_absence_after_revocation.v1"
    ] == "EXPORT_SCOPE_POST_REVOCATION_DISPATCH_PRESENT"
    result = world.run("export", *files, *MODES[mode])
    refused(result)
    assert "at or after revocation effective_at" in result[1] + result[2]


@pytest.mark.parametrize("mode", MODES)
def test_unlisted_revocation_evidence_that_holds_stays_verified(world: World, mode: str) -> None:
    files = world.split(_revoked_export(world, dispatched_after=False), project_id=PROJECT_ID)
    accepted(world.run("export", *files, *MODES[mode]))


@pytest.mark.parametrize("mode", MODES)
def test_unlisted_evidence_that_cannot_be_checked_does_not_verify(world: World, mode: str) -> None:
    files = world.split(_revoked_export(world, dispatched_after=True), project_id=PROJECT_ID)
    (world.tmp / "checkpoint.json").unlink()
    refused(world.run("export", *files, *MODES[mode]))


def test_checkpoint_freshness_counts_only_inside_the_signed_export(world: World) -> None:
    document = _revoked_export(world, dispatched_after=False)
    [segment] = document["scope_faithfulness"]["segments"]
    segment["declared_end"]["boundary_policy"] = "latest_checkpoint_at_export"
    freshness = {segment["segment_id"]: {"checkpoint_id": "cp_1", "observed_checkpoints": []}}
    accepted(world.run("export", *world.split(
        {**document, "scope_faithfulness_freshness": freshness}, project_id=PROJECT_ID)))
    result = world.run("export", *world.split(
        document, project_id=PROJECT_ID, scope_faithfulness_freshness=freshness))
    refused(result)
    assert "EXPORT_BOUNDARY_FRESHNESS_EVIDENCE_MISSING" in result[1]


# --- checks that were asked for ------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
def test_requested_checks_run_on_a_single_file_bundle(world: World, mode: str) -> None:
    accepted(world.run("export", world.bundle(world.audit()), *CHECKS, *MODES[mode]))
    entries = world.events(world.closure())
    broken = world.bundle(world.audit([entries[0], entries[2]]))
    refused(world.run("export", broken, "--walk-events", *MODES[mode]))
    forged = world.closure()
    forged["closure_signature_b64"] = base64.b64encode(b"x" * 64).decode()
    broken = world.bundle(world.audit(world.events(forged)))
    refused(world.run("export", broken, "--verify-closure", *MODES[mode]))


def test_requested_checks_on_a_bundle_are_listed(world: World) -> None:
    _, out, _ = world.run("export", world.bundle(world.audit()), *CHECKS, "--json")
    assert {"governance_chain.local_continuity.v1", "closure.signature.v1"} <= {
        claim["name"] for claim in json.loads(out)["claims"]
    }


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("check", CHECKS)
def test_allow_unsigned_does_not_drop_a_requested_check(
    world: World, mode: str, check: str
) -> None:
    forged = world.closure()
    forged["closure_signature_b64"] = base64.b64encode(b"x" * 64).decode()
    entries = world.events(forged)
    files = world.split(world.audit(entries[:1] + entries[2:]), signature=...)
    refused(world.run("export", *files, "--allow-unsigned", check, *MODES[mode]))


@pytest.mark.parametrize("flags", [[], CHECKS], ids=["plain", "checks"])
def test_allow_unsigned_still_reads_a_good_export(world: World, flags: list) -> None:
    files = world.split(world.audit(), signature=...)
    code, out, err = world.run("export", *files, "--allow-unsigned", *flags, "--json")
    # Every check passes, and nothing shows who made the export.
    assert code == 2, out + err
    assert "MANIFEST_SIGNATURE_MISSING" in json.loads(out)["error"]


@pytest.mark.parametrize("mode", MODES)
def test_an_assurance_option_that_does_not_apply_is_not_passed_over(
    world: World, mode: str
) -> None:
    records = write_json(
        world.tmp / "idp.json", {"tenant_id": "t", "issuer": "https://idp.test", "records": []}
    )
    bundle = world.bundle(world.audit())
    result = world.run("export", bundle, "--idp-records", records, *MODES[mode])
    refused(result)
    assert "ustomer assurance checks require a supported AI Permit" in result[1] + result[2]


def test_the_library_entry_point_names_a_check_it_did_not_run(world: World) -> None:
    """Callers of the Python function do not go through the command line's own refusals."""
    files = dict(zip(("export_file", "manifest"), world.split(world.audit())))
    args = argparse.Namespace(
        **files,
        key_manifest=as_trust_root(world.keys),
        expected_public_key=None,
        walk_events=False,
        verify_closure=False,
        openings=str(world.tmp / "openings.json"),
    )
    report = verifier.verify_export_structured(args)
    assert (report.ok, report.exit_code) == (False, 1)
    assert report.error == "REQUESTED_CHECK_NOT_APPLICABLE: --openings does not apply to this input"


@pytest.mark.parametrize("mode", MODES)
def test_the_project_in_the_manifest_must_be_the_project_in_the_export(
    world: World, mode: str
) -> None:
    files = world.split(
        {**world.audit(), "project_id": "project-a"}, **{**IDENTITY, "project_id": "project-b"}
    )
    refused(world.run("export", *files, *MODES[mode]))


def test_a_profile_this_verifier_does_not_check_is_named(world: World) -> None:
    path = world.bundle({"profile": "keel.unheard_of/v1", "generated_at": "2026-05-07T12:00:00Z"})
    for mode, flags in MODES.items():
        code, out, err = world.run("export", path, *flags)
        assert code == 0
        assert "keel.unheard_of/v1" in out + err, mode
        assert "not check" in out + err, mode


# --- input with more than one reading ------------------------------------------


@pytest.mark.parametrize("mode", MODES)
def test_a_repeated_member_is_refused(world: World, mode: str) -> None:
    path = world.bundle({"decision": "deny", "generated_at": "2026-05-07T12:00:00Z"})
    text = path.read_text()
    assert text.count('"decision": "deny"') == 1
    path.write_text(text.replace('"decision": "deny"', '"decision": "allow", "decision": "deny"'))
    refused(world.run("export", path, *MODES[mode]))
    refused(
        world.run("export", *world.split(b'{"decision":"allow","decision":"deny"}'), *MODES[mode])
    )
    export, manifest = world.split(world.audit())
    manifest.write_text(manifest.read_text().replace("{", '{"project_id": "a",', 1).replace(
        '"signed_at"', '"project_id": "b", "signed_at"', 1))
    refused(world.run("export", export, manifest, *MODES[mode]))


@pytest.mark.parametrize("mode", MODES)
def test_unreadable_input_is_a_result_not_a_crash(world: World, mode: str) -> None:
    export, manifest = world.split(world.audit())
    deep = world.tmp / "deep.json"
    deep.write_text("[" * 200_000 + "]" * 200_000)
    for files in ([world.tmp], [export, world.tmp], [world.tmp, manifest], [deep], [export, deep]):
        refused(world.run("export", *files, *MODES[mode]))


# --- keys ----------------------------------------------------------------------

STOLEN = {"compromised_at": "2026-06-01T00:00:00Z"}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "entry",
    [
        {**STOLEN, "status": "compromised"},
        STOLEN,
        {"compromise_reason": "key material exposed"},
        {"status": "revoked", "revoked_at": "2026-06-01T00:00:00Z",
         "revocation_reason": "key_compromise"},
    ],
    ids=["status", "date-only", "reason-only", "revoked-for-compromise"],
)
def test_a_stolen_key_is_refused_whatever_date_the_export_claims(
    world: World, mode: str, entry: dict
) -> None:
    keys = world.key_manifest("stolen.json", **entry)
    files = world.split(world.audit(), signed_at="2026-05-01T00:00:00Z")
    refused(world.run("export", *files, *MODES[mode], keys=keys))
    refused(world.run("export", world.bundle(world.audit()), *MODES[mode], keys=keys))


def test_a_retired_key_keeps_verifying_what_it_signed(world: World) -> None:
    keys = world.key_manifest("retired.json", status="retired", valid_to="2026-06-01T00:00:00Z")
    accepted(world.run("export", *world.split(world.audit()), keys=keys))


@pytest.mark.parametrize(
    "entry,signed_at",
    [
        ({"valid_to": "2026-03-01T00:00:00Z"}, "2026-05-01T00:00:00Z"),
        ({"valid_from": "2026-06-01T00:00:00Z"}, "2026-05-01T00:00:00Z"),
        ({"status": "REVOKED"}, "2026-05-01T00:00:00Z"),
        ({"status": "mislaid"}, "2026-05-01T00:00:00Z"),
        ({"revoked_at": "garbage"}, "2026-05-01T00:00:00Z"),
        ({}, "2099-01-01T00:00:00Z"),
    ],
    ids=["after-end", "before-start", "capitals", "unknown-state", "bad-date", "signed-in-2099"],
)
def test_a_key_outside_its_window_or_in_an_unknown_state_is_refused(
    world: World, entry: dict, signed_at: str
) -> None:
    keys = world.key_manifest("odd.json", **entry)
    files = world.split(world.audit(), signed_at=signed_at)
    refused(world.run("export", *files, keys=keys))


def test_a_key_withdrawn_by_either_keel_root_is_refused_under_an_older_copy(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An auditor's own copy of the key list may predate the theft."""
    monkeypatch.setattr(
        verifier,
        "_bundled_root_entries",
        lambda: json.loads(world.key_manifest("bundled.json", **STOLEN).read_text())["keys"],
        raising=False,
    )
    files = world.split(world.audit())
    refused(world.run("export", *files))
    world.capsys.readouterr()
    assert main(["export", *map(str, files), "--expected-public-key", world.export_pub]) == 1


# --- wording -------------------------------------------------------------------


def _finding(world: World, entries: list, **permit: Any) -> str:
    document = world.audit(entries)
    document["records"][0]["permit"].update(permit)
    code, out, err = world.run("export", *world.split(document), *CHECKS, "--report")
    assert code == 0, out + err
    assert "matched the permit" not in out
    return next(line for line in out.splitlines() if line.startswith("Finding:"))


def test_the_report_says_how_executions_ended(world: World) -> None:
    closed = world.closure()
    assert _finding(world, world.events(closed)).endswith(
        "The closure names the same request as the permit."
    )
    failed = world.closure(closure_status="provider_error", status_code=500)
    assert "provider_error (1)" in _finding(world, world.events(failed))
    assert "denied permit" in _finding(world, world.events(closed), decision="deny")
    twice = world.events(closed, world.closure(status_code=500))
    assert "More than one closure" in _finding(world, twice)
    provider = world.events(closed, provider={"status": "failed"})
    assert "provider recorded a failure" in _finding(world, provider)
    other = linear_entries(
        [(e["event_type"], e["payload_json"]) for e in world.events(closed)]
        + [("provider.response.received", {"permit_id": "permit_999"})]
    )
    assert "without a closure: permit_999" in _finding(world, other)


# --- checkpoints ---------------------------------------------------------------


def _checkpoint(world: World, **changes: Any) -> Path:
    heads = {"project": {"sequence_number": 3, "last_record_hash": "a" * 64}}
    digest = verifier._composite_hash(heads)
    return write_json(
        world.tmp / "checkpoint.json",
        {
            "checkpoint_id": "cp_edited",
            "computed_at": "2026-05-07T12:00:00Z",
            "chain_heads": heads,
            "composite_hash": digest,
            "signature": world.sign(digest),
            "public_key": world.export_pub,
            "key_id": world.export_id,
            **changes,
        },
    )


@pytest.mark.parametrize("mode", ["text", "report"])
def test_unsigned_checkpoint_fields_are_marked(world: World, mode: str) -> None:
    code, out, err = world.run("checkpoint", _checkpoint(world), *MODES[mode])
    assert code == 0, err
    for line in out.splitlines():
        if "cp_edited" in line or "2026-05-07T12:00:00Z" in line:
            assert "not signed" in line
    assert out.count("not signed") == 2


@pytest.mark.parametrize("mode", ["text", "report", "json"])
def test_a_timestamp_from_an_authority_that_fails_the_check_fails_the_checkpoint(
    world: World, mode: str
) -> None:
    from test_tsa_trust import _openssl_tsa_receipt

    digest = json.loads(_checkpoint(world).read_text())["composite_hash"]
    receipt, *_ = _openssl_tsa_receipt(world.tmp, bytes.fromhex(digest.removeprefix("sha256:")))
    receipt.update(provider="digicert", requested_at="2020-01-01T00:00:00Z")
    refused(world.run("checkpoint", _checkpoint(world, tsa_receipts=[receipt]), *MODES[mode]))

    # An authority this release does not know is not a failure, and is not "OK" either.
    receipt.update(provider="another authority")
    code, out, _ = world.run("checkpoint", _checkpoint(world, tsa_receipts=[receipt]))
    assert code == 0
    # A whole word: the tmp path in the output is random and can contain "OK".
    assert "NOT VALIDATED" in out and not re.search(r"(?<![\w/+=-])OK(?![\w/+=-])", out)
    assert "2020-01-01T00:00:00Z (not signed)" in out
    assert "Token time:" in out


# --- events with no signature --------------------------------------------------


def test_delegation_evidence_counts_only_when_it_is_signed(world: World) -> None:
    from test_permit_chain_verifier import _broadened_payload, _evidence

    evidence = _evidence(_broadened_payload())
    claim = ("claim", "delegation_denied_correctly", "--evidence-file")
    loose = write_json(world.tmp / "events.json", evidence)
    world.capsys.readouterr()
    code = main([*claim, str(loose)])
    result = json.loads(world.capsys.readouterr().out)
    assert code == 1
    assert result["status"] == "insufficient_evidence"
    assert result["authenticated"] is False

    code, out, err = world.run(*claim, world.bundle(evidence))
    assert (code, json.loads(out)["authenticated"]) == (0, True), out + err
    export, manifest = world.split(evidence)
    code, out, _ = world.run(*claim, export, "--manifest", manifest)
    assert (code, json.loads(out)["status"]) == (0, "supported")
    write_json(export, {**evidence, "note": "edited"})
    code, out, _ = world.run(*claim, export, "--manifest", manifest)
    assert (code, json.loads(out)["authenticated"]) == (1, False)
