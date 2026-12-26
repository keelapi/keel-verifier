from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from zipfile import ZipFile

from conftest import reseal, keypair, write_combined_key_manifest, write_signed_export
from keel_verifier import verifier
from keel_verifier.semantics import (
    AUTHORITY_ENVELOPE_V0_HASH,
    AUTHORITY_ENVELOPE_V0_ID,
    CLAIM_REGISTRY_HISTORICAL_HASHES,
    CLAIM_REGISTRY_HASH,
    CLAIM_REGISTRY_ID,
    EXPORT_MANIFEST_INTEGRITY_HASH,
    EXPORT_MANIFEST_INTEGRITY_ID,
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_HASH,
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID,
    GOVERNANCE_RECORD_HASH_HASH,
    GOVERNANCE_RECORD_HASH_ID,
    PERMIT_DECISION_HASH,
    PERMIT_DECISION_ID,
    RELEASED_ARTIFACT_PATHS,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
PERMIT_DECISION_GOLDEN_VECTOR_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "permit_decision_binding_golden_vectors_v1_v7.json"
)


def _run(
    args: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        args,
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, (
        f"command failed: {' '.join(args)}\n"
        f"stdout:\n{result.stdout}\n"
        f"stderr:\n{result.stderr}"
    )
    return result


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.pop("KEEL_CLAIM_REGISTRY", None)
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return env


def _venv_python(venv: Path) -> Path:
    if os.name == "nt":
        return venv / "Scripts" / "python.exe"
    return venv / "bin" / "python"


def _event(payload: dict[str, Any]) -> dict[str, Any]:
    event = {
        "event_id": "gev_permit_chain_test",
        "event_type": "permit.delegated_denied",
        "category": "permit",
        "severity": "warning",
        "occurred_at": "2026-05-20T12:00:00.000000+00:00",
        "sequence_number": 1,
        "prev_hash": verifier._GENESIS_HASH,
        "chain_scope": "project:11111111-1111-1111-1111-111111111111",
        "resource_type": "permit_delegation",
        "resource_id": "22222222-2222-2222-2222-222222222222",
        "outcome": "denied",
        "source_stage": "permit",
        "decision": "deny",
        "schema_version": 1,
        "payload_json": payload,
    }
    event["record_hash"] = verifier._compute_record_hash(
        event_id=event["event_id"],
        event_type=event["event_type"],
        resource_type=event["resource_type"],
        resource_id=event["resource_id"],
        outcome=event["outcome"],
        severity=event["severity"],
        occurred_at=event["occurred_at"],
        prev_hash=event["prev_hash"],
        sequence_number=event["sequence_number"],
    )
    return event


def _path_ref(artifact_id: str, artifact_hash: str) -> dict[str, str]:
    return {
        "id": artifact_id,
        "hash": artifact_hash,
        "path": RELEASED_ARTIFACT_PATHS[artifact_id],
    }


def _path_only_delegation_denied_evidence() -> dict[str, Any]:
    parent = {
        "actions": ["ai.generate.summary"],
        "tools": [],
        "providers": ["openai"],
        "models": ["gpt-4o-mini"],
        "data_classes": ["public"],
        "regions": ["us"],
        "expires_at": "2026-05-20T12:00:00Z",
    }
    child = {
        "actions": ["ai.generate.summary"],
        "tools": [],
        "providers": ["openai", "anthropic"],
        "models": ["gpt-4o-mini"],
        "data_classes": ["public"],
        "regions": ["us"],
        "expires_at": "2026-05-20T11:30:00Z",
    }
    event = _event(
        {
            "reason_code": "authority_envelope.scope_broadened",
            "authority_envelope_version": "authority-envelope.v0",
            "parent_authority_envelope": parent,
            "child_requested_authority_envelope": child,
            "failed_fields": ["providers"],
        }
    )
    covered_events = [
        {
            "event_id": event["event_id"],
            "event_type": event["event_type"],
            "event_hash": verifier._compute_governance_event_integrity_hash(event),
        }
    ]
    batch_hash = verifier._compute_integrity_batch_hash(covered_events)
    digest = {
        "event_id": "gev_permit_chain_digest",
        "event_type": "audit.integrity_digest",
        "category": "audit",
        "severity": "info",
        "occurred_at": "2026-05-20T12:00:01.000000+00:00",
        "sequence_number": 2,
        "prev_hash": event["record_hash"],
        "chain_scope": event["chain_scope"],
        "resource_type": "governance_event_batch",
        "resource_id": batch_hash[:32],
        "outcome": "success",
        "source_stage": "audit",
        "schema_version": 2,
        "payload_json": {
            "coverage_type": "unchained_governance_events",
            "coverage_mode": "commit_batch",
            "covered_event_count": 1,
            "covered_events": covered_events,
            "batch_hash": batch_hash,
        },
    }
    digest["record_hash"] = verifier._compute_record_hash(
        event_id=digest["event_id"],
        event_type=digest["event_type"],
        resource_type=digest["resource_type"],
        resource_id=digest["resource_id"],
        outcome=digest["outcome"],
        severity=digest["severity"],
        occurred_at=digest["occurred_at"],
        prev_hash=digest["prev_hash"],
        sequence_number=digest["sequence_number"],
    )
    evidence = {
        "events": [event, digest],
        "claim_set": {
            "version": "verifier-claims.v0",
            "registry": _path_ref(CLAIM_REGISTRY_ID, CLAIM_REGISTRY_HASH),
            "claims": [
                {
                    "name": verifier.DELEGATION_DENIED_CLAIM_NAME,
                    "required": True,
                }
            ],
        },
        "semantics_pins": {
            "version": "keel-semantics-pins.v0",
            "mode": "pinned",
            "artifacts": [
                _path_ref(GOVERNANCE_RECORD_HASH_ID, GOVERNANCE_RECORD_HASH_HASH),
                _path_ref(
                    GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID,
                    GOVERNANCE_EVENT_INTEGRITY_DIGEST_HASH,
                ),
                _path_ref(AUTHORITY_ENVELOPE_V0_ID, AUTHORITY_ENVELOPE_V0_HASH),
            ],
        },
    }
    assert "content_b64" not in json.dumps(evidence)
    return evidence


def _add_permit_decision_pins(manifest_path: Path) -> None:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["claim_set"] = {
        "version": "verifier-claims.v0",
        "registry": _path_ref(CLAIM_REGISTRY_ID, CLAIM_REGISTRY_HASH),
        "claims": [
            {
                "name": verifier.PERMIT_DECISION_CLAIM_NAME,
                "required": True,
            }
        ],
    }
    manifest["semantics_pins"] = {
        "version": "keel-semantics-pins.v0",
        "mode": "pinned",
        "artifacts": [
            _path_ref(EXPORT_MANIFEST_INTEGRITY_ID, EXPORT_MANIFEST_INTEGRITY_HASH),
            _path_ref(PERMIT_DECISION_ID, PERMIT_DECISION_HASH),
        ],
    }
    reseal(manifest_path, manifest)


def test_installed_wheel_resolves_path_only_semantic_pins(
    tmp_path: Path,
) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    _run(
        [
            sys.executable,
            "-m",
            "build",
            "--wheel",
            "--no-isolation",
            "--skip-dependency-check",
            "--outdir",
            str(wheelhouse),
        ],
        cwd=REPO_ROOT,
        env=_clean_env(),
    )
    wheels = sorted(wheelhouse.glob("keel_verifier-*.whl"))
    assert len(wheels) == 1, wheels
    wheel = wheels[0]

    with ZipFile(wheel) as wheel_file:
        wheel_names = set(wheel_file.namelist())
    for relative_path in RELEASED_ARTIFACT_PATHS.values():
        assert f"keel_verifier/data/{relative_path}" in wheel_names
    for relative_path in (
        "permit_to_x/consequence_registry/v6.json",
        "permit_to_x/fact_profiles/v9.json",
        "permit_to_x/presentation_registry/v10.json",
        "permit_to_x/semantic_registry/v11.json",
        "permit_to_x/schemas/coding-workspace-exact-facts-v1.schema.json",
        "permit_to_x/test_vectors/consequence_registry/v7.json",
        "permit_to_x/consequence_registry/v7.json",
        "permit_to_x/fact_profiles/v10.json",
        "permit_to_x/presentation_registry/v11.json",
        "permit_to_x/semantic_registry/v12.json",
        "permit_to_x/schemas/collections-exact-facts-v1.schema.json",
        "permit_to_x/test_vectors/consequence_registry/v8.json",
        "permit_to_x/consequence_registry/v8.json",
        "permit_to_x/fact_profiles/v11.json",
        "permit_to_x/presentation_registry/v12.json",
        "permit_to_x/semantic_registry/v13.json",
        "permit_to_x/schemas/insurance-claims-exact-facts-v1.schema.json",
        "permit_to_x/test_vectors/consequence_registry/v9.json",
        "permit_to_x/consequence_registry/v9.json",
        "permit_to_x/fact_profiles/v12.json",
        "permit_to_x/presentation_registry/v13.json",
        "permit_to_x/semantic_registry/v14.json",
        "permit_to_x/schemas/erp-crm-exact-facts-v1.schema.json",
        "permit_to_x/test_vectors/consequence_registry/v10.json",
        "permit_to_x/consequence_registry/v10.json",
        "permit_to_x/consequence_registry/v10.schema.json",
        "permit_to_x/fact_profiles/v13.json",
        "permit_to_x/fact_profiles/v13.schema.json",
        "permit_to_x/presentation_registry/v14.json",
        "permit_to_x/presentation_registry/v14.schema.json",
        "permit_to_x/semantic_registry/v15.json",
        "permit_to_x/semantic_registry/v15.schema.json",
        "permit_to_x/schemas/procurement-ap-exact-facts-v1.schema.json",
        "permit_to_x/test_vectors/consequence_registry/v11.json",
        "permit_to_x/consequence_registry/v11.json",
        "permit_to_x/consequence_registry/v11.schema.json",
        "permit_to_x/fact_profiles/v14.json",
        "permit_to_x/fact_profiles/v14.schema.json",
        "permit_to_x/presentation_registry/v15.json",
        "permit_to_x/presentation_registry/v15.schema.json",
        "permit_to_x/semantic_registry/v16.json",
        "permit_to_x/semantic_registry/v16.schema.json",
        "permit_to_x/schemas/commerce-regulated-exact-facts-v1.schema.json",
        "permit_to_x/test_vectors/consequence_registry/v12.json",
        "permit_to_x/consequence_registry/v12.json",
        "permit_to_x/consequence_registry/v12.schema.json",
        "permit_to_x/fact_profiles/v15.json",
        "permit_to_x/fact_profiles/v15.schema.json",
        "permit_to_x/presentation_registry/v16.json",
        "permit_to_x/presentation_registry/v16.schema.json",
        "permit_to_x/semantic_registry/v17.json",
        "permit_to_x/semantic_registry/v17.schema.json",
        "permit_to_x/schemas/wave5-breadth-exact-facts-v1.schema.json",
        "permit_to_x/test_vectors/consequence_registry/v13.json",
        "permit_to_x/consequence_registry/v13.json",
        "permit_to_x/consequence_registry/v13.schema.json",
        "permit_to_x/fact_profiles/v16.json",
        "permit_to_x/fact_profiles/v16.schema.json",
        "permit_to_x/presentation_registry/v17.json",
        "permit_to_x/presentation_registry/v17.schema.json",
        "permit_to_x/semantic_registry/v18.json",
        "permit_to_x/semantic_registry/v18.schema.json",
        "permit_to_x/schemas/goal3a-portfolio-exact-facts-v1.schema.json",
        "permit_to_x/test_vectors/consequence_registry/v14.json",
        "permit_to_x/test_vectors/consequence_registry/v15.json",
        "permit_to_x/presentation_registry/v20.json",
        "permit_to_x/presentation_registry/v20.schema.json",
        "permit_to_x/semantic_registry/v21.json",
        "permit_to_x/semantic_registry/v21.schema.json",
        "permit_to_x/fact_profiles/v19.json",
        "permit_to_x/fact_profiles/v19.schema.json",
        "permit_to_x/presentation_registry/v21.json",
        "permit_to_x/presentation_registry/v21.schema.json",
        "permit_to_x/presentation_registry/v22.json",
        "permit_to_x/presentation_registry/v22.schema.json",
        "permit_to_x/presentation_registry/v23.json",
        "permit_to_x/presentation_registry/v23.schema.json",
        "permit_to_x/presentation_registry/v24.json",
        "permit_to_x/presentation_registry/v24.schema.json",
        "permit_to_x/presentation_registry/v25.json",
        "permit_to_x/presentation_registry/v25.schema.json",
        "permit_to_x/review_document_templates/v1.json",
        "permit_to_x/review_document_templates/v1.schema.json",
        "permit_to_x/review_document_templates/v2.json",
        "permit_to_x/review_document_templates/v2.schema.json",
        "permit_to_x/review_document_templates/v3.json",
        "permit_to_x/review_document_templates/v3.schema.json",
        "permit_to_x/semantic_registry/v22.json",
        "permit_to_x/semantic_registry/v22.schema.json",
        "permit_to_x/schemas/telephony-call-outbound-gateway-exact-facts-v1.schema.json",
        "permit_to_x/schemas/telephony-call-respond-gateway-exact-facts-v1.schema.json",
        "permit_to_x/semantic_registry/v23.json",
        "permit_to_x/semantic_registry/v23.schema.json",
        "permit_to_x/fact_profiles/v20.json",
        "permit_to_x/fact_profiles/v20.schema.json",
        "permit_to_x/schemas/aidbox-fhir-exact-facts-v1.schema.json",
        "permit_to_x/test_vectors/fact_profiles/aidbox-v1.json",
        "permit_to_x/semantic_registry/v24.json",
        "permit_to_x/semantic_registry/v24.schema.json",
        "permit_to_x/fact_profiles/v21.json",
        "permit_to_x/fact_profiles/v21.schema.json",
        "permit_to_x/schemas/stripe-payout-account-change-exact-facts-v1.schema.json",
        "permit_to_x/test_vectors/fact_profiles/stripe-payout-account-change-v1.json",
        "permit_to_x/semantic_registry/v25.json",
        "permit_to_x/semantic_registry/v25.schema.json",
        "permit_to_x/fact_profiles/v22.json",
        "permit_to_x/fact_profiles/v22.schema.json",
        "permit_to_x/consequence_registry/v14.json",
        "permit_to_x/consequence_registry/v14.schema.json",
        "permit_to_x/presentation_registry/v27.json",
        "permit_to_x/presentation_registry/v27.schema.json",
        "permit_to_x/review_document_templates/v4.json",
        "permit_to_x/review_document_templates/v4.schema.json",
        "permit_to_x/schemas/goal3a-portfolio-exact-facts-v2.schema.json",
        "permit_to_x/schemas/stripe-payout-account-change-exact-facts-v2.schema.json",
        "permit_to_x/schemas/commerce-regulated-exact-facts-v2.schema.json",
        "permit_to_x/schemas/procurement-ap-exact-facts-v2.schema.json",
        "permit_to_x/schemas/collections-exact-facts-v2.schema.json",
        "permit_to_x/schemas/insurance-claims-exact-facts-v2.schema.json",
        "permit_to_x/schemas/wave5-breadth-exact-facts-v2.schema.json",
        "permit_to_x/schemas/coding-workspace-exact-facts-v2.schema.json",
        "permit_to_x/schemas/release-exact-facts-v2.schema.json",
        "permit_to_x/schemas/identity-security-exact-facts-v2.schema.json",
        "permit_to_x/schemas/erp-crm-exact-facts-v2.schema.json",
        "permit_to_x/test_vectors/fact_profiles/live-environment-v2.json",
    ):
        assert f"keel_verifier/data/{relative_path}" in wheel_names
    assert "keel_verifier/data/claim_registry_v0.json" in wheel_names
    assert "keel_verifier/data/schemas/permit-revoked-event.schema.json" in wheel_names
    assert "keel_verifier/data/trust_root.json" in wheel_names
    for registry_hash in CLAIM_REGISTRY_HISTORICAL_HASHES:
        digest = registry_hash.removeprefix("sha256:")
        assert (
            "keel_verifier/data/claim_registry/historical/"
            f"v0-sha256-{digest}.json"
        ) in wheel_names

    venv = tmp_path / "venv"
    _run(
        [sys.executable, "-m", "venv", str(venv)],
        cwd=tmp_path,
        env=_clean_env(),
    )
    venv_python = _venv_python(venv)
    _run(
        [str(venv_python), "-m", "pip", "install", str(wheel)],
        cwd=tmp_path,
        env=_clean_env(),
    )

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    claim_private, claim_public, claim_key_id = keypair()
    evidence_file, evidence_manifest = write_signed_export(
        evidence_dir,
        _path_only_delegation_denied_evidence(),
        export_private_key=claim_private,
        export_public_key=claim_public,
        export_key_id=claim_key_id,
    )

    probe = _run(
        [
            str(venv_python),
            "-c",
            (
                "from pathlib import Path; "
                "import keel_verifier, keel_verifier.semantics as semantics; "
                "assert not str(Path(keel_verifier.__file__).resolve()).startswith("
                f"{str(REPO_ROOT)!r}"
                "); "
                "assert not semantics._keel_permit_root().exists(), "
                "semantics._keel_permit_root()"
            ),
        ],
        cwd=run_dir,
        env=_clean_env(),
    )
    assert not probe.stderr

    result = _run(
        [
            str(venv_python),
            "-m",
            "keel_verifier",
            "claim",
            "delegation_denied_correctly",
            "--evidence-file",
            str(evidence_file),
            "--manifest",
            str(evidence_manifest),
            "--expected-public-key",
            claim_public,
        ],
        cwd=run_dir,
        env=_clean_env(),
    )
    payload = json.loads(result.stdout)

    assert payload["status"] == "supported"
    assert payload["semantics"]["mode"] == "pinned"
    assert {pin["id"] for pin in payload["semantics"]["pins"]} >= {
        CLAIM_REGISTRY_ID,
        GOVERNANCE_RECORD_HASH_ID,
        GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID,
        AUTHORITY_ENVELOPE_V0_ID,
    }

    golden = json.loads(PERMIT_DECISION_GOLDEN_VECTOR_PATH.read_text(encoding="utf-8"))
    v6_evidence = next(
        item["artifact"] for item in golden["vectors"] if item["binding_version"] == "v6"
    )
    export_private, export_public, export_key_id = keypair()
    key_manifest = write_combined_key_manifest(
        tmp_path,
        export_public_key=export_public,
        export_key_id=export_key_id,
        binding_public_key=golden["binding_public_key"],
    )
    export_file, manifest = write_signed_export(
        tmp_path,
        {"permit_decision": v6_evidence},
        export_private_key=export_private,
        export_public_key=export_public,
        export_key_id=export_key_id,
    )
    _add_permit_decision_pins(manifest)

    v6_result = _run(
        [
            str(venv_python),
            "-m",
            "keel_verifier",
            "export",
            "--json",
            str(export_file),
            str(manifest),
            "--trust-root",
            str(key_manifest),
            "--offline",
        ],
        cwd=run_dir,
        env=_clean_env(),
    )
    v6_payload = json.loads(v6_result.stdout)
    v6_claim = next(
        claim
        for claim in v6_payload["claims"]
        if claim["name"] == verifier.PERMIT_DECISION_CLAIM_NAME
    )

    assert v6_claim["verdict"] == "supported"
    assert v6_claim["reason_code"] == "PERMIT_DECISION_SUPPORTED"
