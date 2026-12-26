from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest

from conftest import reseal, as_trust_root, keypair, write_json, write_signed_export
from keel_verifier import semantics
from keel_verifier.verdicts import verifier_version
from keel_verifier.verifier import (
    _adjudicate_authority_edge_revocation_v1,
    _adjudicate_authority_root_status_temporal_v1,
    _adjudicate_authority_root_status_temporal_v2,
    _adjudicate_authority_revocation_temporal_v1,
    _adjudicate_permit_authority_chain_v1,
    _authority_chain_payload_for_edges,
    _authority_constraints_subset,
    _authority_resource_subset,
    _authority_rfc8785_bytes,
    _authority_sha256_hex,
    _edge_status_canonical_hash,
    _iter_edge_status_events,
    _root_status_canonical_hash,
    _root_status_v2_canonical_hash,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
PRODUCT_ROOT = REPO_ROOT.parent
DEFAULT_CAT09_ROOT = (
    PRODUCT_ROOT
    / ".worktrees"
    / "keel-permit-authority-edges"
    / "test-vectors"
    / "vectors"
    / "cat-09-authority-edges"
)


def _cat09_root() -> Path:
    env_root = os.getenv("KEEL_PERMIT_CAT09_ROOT")
    root = Path(env_root).expanduser() if env_root else DEFAULT_CAT09_ROOT
    if not root.exists():
        message = (
            "cat-09 authority corpus is not checked out at "
            f"{root}; set KEEL_PERMIT_CAT09_ROOT to run this local corpus test"
        )
        if os.getenv("KEEL_REQUIRE_GOLDEN_CORPUS"):
            raise FileNotFoundError(message)
        pytest.skip(message)
    return root


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _fixture_dirs(root: Path) -> list[Path]:
    return sorted(path for path in root.iterdir() if path.is_dir() and path.name.startswith("09-"))


def _adjudicate(input_doc: dict[str, Any], trust_root: dict[str, Any]):
    claim_name = input_doc["claim"]["name"]
    if claim_name == "permit.authority_chain.v1":
        return _adjudicate_permit_authority_chain_v1(
            export_document=input_doc,
            trust_root=trust_root,
        )
    if claim_name == "authority.revocation_temporal.v1":
        return _adjudicate_authority_revocation_temporal_v1(
            export_document=input_doc,
            trust_root=trust_root,
        )
    if claim_name == "authority.root_status_temporal.v1":
        return _adjudicate_authority_root_status_temporal_v1(
            export_document=input_doc,
            trust_root=trust_root,
        )
    raise AssertionError(f"unexpected claim in cat-09 fixture: {claim_name}")


def _claim_for_fixture(fixture_id: str):
    root = _cat09_root()
    fixture_dir = next(path for path in _fixture_dirs(root) if path.name.startswith(fixture_id))
    trust_root = _load_json(root / "trust-root.json")
    return (
        _adjudicate(_load_json(fixture_dir / "input.json"), trust_root),
        _load_json(fixture_dir / "expected.json"),
    )


def _semantic_ref(artifact_id: str) -> dict[str, str]:
    return {
        "id": artifact_id,
        "hash": semantics.RELEASED_ARTIFACT_HASHES[artifact_id],
        "path": semantics.RELEASED_ARTIFACT_PATHS[artifact_id],
    }


def _add_authority_pins(manifest_path: Path) -> None:
    manifest = _load_json(manifest_path)
    manifest["claim_set"] = {
        "version": semantics.CLAIM_REGISTRY_VERSION,
        "registry": _semantic_ref(semantics.CLAIM_REGISTRY_ID),
        "claims": [
            {"name": "export.integrity.v1", "required": True},
            {"name": "permit.authority_chain.v1", "required": True},
            {"name": "authority.revocation_temporal.v1", "required": True},
            {"name": "authority.root_status_temporal.v1", "required": True},
        ],
    }
    manifest["semantics_pins"] = {
        "version": semantics.SEMANTICS_PINS_VERSION,
        "mode": "pinned",
        "artifacts": [
            _semantic_ref(semantics.EXPORT_MANIFEST_INTEGRITY_ID),
            _semantic_ref(semantics.PERMIT_AUTHORITY_CHAIN_ID),
            _semantic_ref(semantics.AUTHORITY_REVOCATION_TEMPORAL_ID),
            _semantic_ref(semantics.AUTHORITY_ROOT_STATUS_TEMPORAL_ID),
        ],
    }
    reseal(manifest_path, manifest)


def _signed_authority_edge(
    *,
    private_key: Any,
    payload: dict[str, Any],
) -> dict[str, Any]:
    payload_bytes = _authority_rfc8785_bytes(payload)
    return {
        "edge_version": "authority_edge.v1",
        "edge_digest": _authority_sha256_hex(payload_bytes),
        "payload": payload,
        "signature": "ed25519:"
        + base64.b64encode(private_key.sign(payload_bytes)).decode("ascii"),
    }


def _signed_root_status_event(
    *,
    private_key: Any,
    export_document: dict[str, Any],
    status: str,
    status_changed_at: str,
    previous_status: str | None = None,
) -> dict[str, Any]:
    root_payload = export_document["authority_edges"][0]["payload"]
    root = root_payload["delegator"]
    event = {
        "project_id": root_payload["project_id"],
        "root_principal_type": root["principal_type"],
        "root_principal_id": root["principal_id"],
        "actor_id": "00000000-0000-0000-0000-000000000000",
        "actor_kind": "system",
        "previous_status": previous_status,
        "status": status,
        "status_changed_at": status_changed_at,
        "effective_at": status_changed_at,
        "last_attested_at": status_changed_at if status == "active" else None,
        "attestation_valid_until": None,
        "suspension_due_at": None,
        "needs_reattestation_at": (
            status_changed_at if status == "needs_reattestation" else None
        ),
        "suspended_at": status_changed_at if status == "suspended" else None,
    }
    canonical_hash = _root_status_canonical_hash(event)
    event["signature"] = base64.b64encode(
        private_key.sign(canonical_hash.encode("utf-8"))
    ).decode("ascii")
    return event


def _signed_root_status_v2_event(
    *,
    private_key: Any,
    export_document: dict[str, Any],
    disabled_at: str,
    previous_status: str | None = "active",
    source_event_id: str = "svix_evt_root_disabled",
) -> dict[str, Any]:
    root_payload = export_document["authority_edges"][0]["payload"]
    root = root_payload["delegator"]
    event = {
        "project_id": root_payload["project_id"],
        "root_principal_type": root["principal_type"],
        "root_principal_id": root["principal_id"],
        "actor_id": "00000000-0000-0000-0000-000000000000",
        "actor_kind": "system",
        "previous_status": previous_status,
        "status": "disabled",
        "status_changed_at": disabled_at,
        "effective_at": disabled_at,
        "last_attested_at": None,
        "attestation_valid_until": None,
        "suspension_due_at": None,
        "needs_reattestation_at": None,
        "suspended_at": None,
        "disabled_at": disabled_at,
        "terminal_disable_reason_code": "clerk_user_deleted",
        "terminal_disable_source_event_id": source_event_id,
    }
    canonical_hash = _root_status_v2_canonical_hash(event)
    event["signature"] = base64.b64encode(
        private_key.sign(canonical_hash.encode("utf-8"))
    ).decode("ascii")
    return event


def _signed_edge_status_event(
    *,
    private_key: Any,
    account_id: str,
    edge_digest: str,
    revoked_at: str,
    signer_key_id: str = "permit-binding-key",
) -> dict[str, Any]:
    """Build a signed ``key.status.v1`` edge-revocation event.

    Byte-faithful to keel-api ``key_status_signing.sign_key_status_event``:
    the signed payload is the seven canonical fields and the signature is over
    the hex ``event_hash`` bytes.
    """

    payload = {
        "event_type": "key.status.v1",
        "account_id": account_id,
        "key_scope": "authority_edge",
        "key_id": edge_digest,
        "status": "revoked",
        "revoked_at": revoked_at,
        "signer": {
            "purpose": "permit_binding_signing",
            "key_id": signer_key_id,
            "algorithm": "ed25519",
        },
    }
    event_hash = _edge_status_canonical_hash(payload)
    event = dict(payload)
    event["event_hash"] = event_hash
    event["signature"] = base64.b64encode(
        private_key.sign(event_hash.encode("utf-8"))
    ).decode("ascii")
    return event


def _supported_authority_export() -> tuple[dict[str, Any], dict[str, Any]]:
    authority_private_key, authority_public_key, authority_key_id = keypair()
    user_id = "user_ci_root"
    agent_id = "agent_ci_leaf"
    project_id = "project_ci"
    edge = _signed_authority_edge(
        private_key=authority_private_key,
        payload={
            "edge_version": "authority_edge.v1",
            "org_id": "org_ci",
            "project_id": project_id,
            "parent_edge_digest": None,
            "delegator": {
                "principal_type": "user",
                "principal_id": user_id,
            },
            "delegate": {
                "principal_type": "agent",
                "principal_id": agent_id,
            },
            "signing_key": {
                "key_id": authority_key_id,
                "custody_tier": "org_key",
            },
            "scope": {
                "action_verbs": ["execute"],
                "action_classes": ["llm.invoke"],
                "resources": {"project_ids": [project_id]},
                "data_classes": ["prompt"],
                "constraints": {},
            },
            "budget_partition": None,
            "creation_policy": {
                "remaining_depth": 0,
                "max_children": 0,
            },
            "validity": {
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2026-12-31T00:00:00Z",
            },
            "policy_version": "policy_ci_v1",
            "signed_at": "2026-06-01T00:00:00Z",
        },
    )
    chain_payload = _authority_chain_payload_for_edges([edge])
    export_document = {
        "permit": {
            "permit_id": "permit_ci_authority",
            "binding_version": "v7",
            "subject_type": "agent",
            "subject_id": agent_id,
            "authority_chain_digest": _authority_sha256_hex(
                _authority_rfc8785_bytes(chain_payload)
            ),
        },
        "authority_chain": {
            "chain_version": "authority_chain.v1",
            "payload": chain_payload,
        },
        "authority_edges": [edge],
        "resolution_time": "2026-06-01T00:00:00Z",
        "requested_action": {
            "kind": "execute",
        },
        "action_class_map": {
            "execute": ["llm.invoke"],
        },
    }
    trust_root = {
        "keys": [
            {
                "key_id": authority_key_id,
                "algorithm": "ed25519",
                "public_key_bytes": authority_public_key,
                "signer_id": user_id,
                "custody_tier": "org_key",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": None,
                "revoked_at": None,
                "compromised_at": None,
            }
        ],
    }
    return export_document, trust_root


def _two_edge_authority_export(
    *,
    parent_resources: dict[str, Any],
    child_resources: dict[str, Any],
    parent_constraints: dict[str, Any] | None = None,
    child_constraints: dict[str, Any] | None = None,
    parent_remaining_depth: int = 1,
    not_before: tuple[str, str] = ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
    chain_changes: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build a signed user -> agent -> agent chain that differs only in the
    two edges' scope.resources and scope.constraints."""

    root_private_key, root_public_key, root_key_id = keypair()
    agent_private_key, agent_public_key, agent_key_id = keypair()
    user_id = "user_ci_root"
    parent_agent_id = "agent_ci_parent"
    leaf_agent_id = "agent_ci_leaf"
    project_id = "project_ci"
    validity = {
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2026-12-31T00:00:00Z",
    }

    def _scope(
        resources: dict[str, Any], constraints: dict[str, Any] | None
    ) -> dict[str, Any]:
        return {
            "action_verbs": ["execute"],
            "action_classes": ["llm.invoke"],
            "resources": resources,
            "data_classes": ["prompt"],
            "constraints": constraints or {},
        }

    root_edge = _signed_authority_edge(
        private_key=root_private_key,
        payload={
            "edge_version": "authority_edge.v1",
            "org_id": "org_ci",
            "project_id": project_id,
            "parent_edge_digest": None,
            "delegator": {"principal_type": "user", "principal_id": user_id},
            "delegate": {"principal_type": "agent", "principal_id": parent_agent_id},
            "signing_key": {"key_id": root_key_id, "custody_tier": "org_key"},
            "scope": _scope(parent_resources, parent_constraints),
            "budget_partition": None,
            "creation_policy": {"remaining_depth": parent_remaining_depth, "max_children": 1},
            "validity": {**validity, "not_before": not_before[0]},
            "policy_version": "policy_ci_v1",
            "signed_at": "2026-06-01T00:00:00Z",
        },
    )
    leaf_edge = _signed_authority_edge(
        private_key=agent_private_key,
        payload={
            "edge_version": "authority_edge.v1",
            "org_id": "org_ci",
            "project_id": project_id,
            "parent_edge_digest": root_edge["edge_digest"],
            "delegator": {"principal_type": "agent", "principal_id": parent_agent_id},
            "delegate": {"principal_type": "agent", "principal_id": leaf_agent_id},
            "signing_key": {"key_id": agent_key_id, "custody_tier": "org_key"},
            "scope": _scope(child_resources, child_constraints),
            "budget_partition": None,
            "creation_policy": {"remaining_depth": 0, "max_children": 0},
            "validity": {**validity, "not_before": not_before[1]},
            "policy_version": "policy_ci_v1",
            "signed_at": "2026-06-02T00:00:00Z",
        },
    )
    edges = [root_edge, leaf_edge]
    chain_payload = {**_authority_chain_payload_for_edges(edges), **(chain_changes or {})}
    export_document = {
        "permit": {
            "permit_id": "permit_ci_two_edge_authority",
            "binding_version": "v7",
            "subject_type": "agent",
            "subject_id": leaf_agent_id,
            "authority_chain_digest": _authority_sha256_hex(
                _authority_rfc8785_bytes(chain_payload)
            ),
        },
        "authority_chain": {
            "chain_version": "authority_chain.v1",
            "payload": chain_payload,
        },
        "authority_edges": edges,
        "resolution_time": "2026-06-03T00:00:00Z",
        "requested_action": {"kind": "execute"},
        "action_class_map": {"execute": ["llm.invoke"]},
    }

    def _key_record(key_id: str, public_key: str, signer_id: str) -> dict[str, Any]:
        return {
            "key_id": key_id,
            "algorithm": "ed25519",
            "public_key_bytes": public_key,
            "signer_id": signer_id,
            "custody_tier": "org_key",
            "valid_from": "2026-01-01T00:00:00Z",
            "valid_until": None,
            "revoked_at": None,
            "compromised_at": None,
        }

    trust_root = {
        "keys": [
            _key_record(root_key_id, root_public_key, user_id),
            _key_record(agent_key_id, agent_public_key, parent_agent_id),
        ],
    }
    return export_document, trust_root


@pytest.mark.parametrize("root, leaf, bound, verdict", [
    # Keel writes six decimals. A customer may sign whole seconds or another offset.
    ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00.000000Z", "2026-01-01T00:00:00.000000Z", "supported"),
    ("2026-01-01T02:00:00+02:00", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00.000000Z", "supported"),
    # As text the first of these is the later one. As time the second is.
    ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00.500000Z", "2026-01-01T00:00:00.500000Z", "supported"),
    ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00.500000Z", "2026-01-01T00:00:00Z", "disproved"),
    ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00.000001Z", "disproved"),
    # Times this verifier cannot read exactly only match as text.
    ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00.0000001Z", "disproved"),
    ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00", "disproved"),
    ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", None, "disproved"),
])
def test_chain_times_are_compared_as_times(root: str, leaf: str, bound: str | None, verdict: str) -> None:
    export_document, trust_root = _two_edge_authority_export(
        parent_resources={}, child_resources={}, not_before=(root, leaf), chain_changes={"effective_not_before": bound})
    claim = _adjudicate_permit_authority_chain_v1(export_document=export_document, trust_root=trust_root)
    assert claim.aggregate_verdict == verdict, claim.to_dict()


def _key_manifest_for_authority_export(
    tmp_path: Path,
    *,
    export_public_key: str,
    export_key_id: str,
    trust_root: dict[str, Any],
) -> Path:
    return write_json(
        tmp_path / "keys.json",
        {
            "keys": [
                {
                    "key_id": export_key_id,
                    "algorithm": "ed25519",
                    "public_key": export_public_key,
                    "purpose": "export_signing",
                    "status": "active",
                    "valid_from": "2026-01-01T00:00:00Z",
                    "valid_to": None,
                },
                {
                    "key_id": export_key_id,
                    "algorithm": "ed25519",
                    "public_key": export_public_key,
                    "purpose": "permit_binding_signing",
                    "status": "active",
                    "valid_from": "2026-01-01T00:00:00Z",
                    "valid_to": None,
                },
                *trust_root["keys"],
            ],
        },
    )


def test_authority_chain_corpus_matches_expected_full_adjudication() -> None:
    root = _cat09_root()
    trust_root = _load_json(root / "trust-root.json")
    fixture_dirs = _fixture_dirs(root)

    assert len(fixture_dirs) == 47

    for fixture_dir in fixture_dirs:
        input_doc = _load_json(fixture_dir / "input.json")
        expected = _load_json(fixture_dir / "expected.json")
        claim = _adjudicate(input_doc, trust_root)

        assert expected["structural_level_only"] is False, fixture_dir.name
        assert expected["adjudication_level"] == "full", fixture_dir.name
        assert claim.aggregate_verdict == expected["expected_verdict"], fixture_dir.name
        if expected["expected_failure_code"] is None:
            assert claim.aggregate_verdict == "supported", fixture_dir.name
        else:
            assert claim.reason_code == expected["expected_failure_code"], fixture_dir.name


def test_cli_full_verify_resolves_authority_claims_from_registry(
    tmp_path: Path,
    run_cli,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    export_private_key, export_public_key, export_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=export_public_key,
        export_key_id=export_key_id,
        trust_root=trust_root,
    )
    input_doc["root_status_events"] = [
        _signed_root_status_event(
            private_key=export_private_key,
            export_document=input_doc,
            status="active",
            status_changed_at="2026-05-01T00:00:00Z",
        )
    ]
    export_file, manifest = write_signed_export(
        tmp_path,
        input_doc,
        export_private_key=export_private_key,
        export_public_key=export_public_key,
        export_key_id=export_key_id,
    )
    _add_authority_pins(manifest)

    result = run_cli(
        "export",
        "--json",
        str(export_file),
        str(manifest),
        "--trust-root",
        str(key_manifest),
        "--offline",
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    claims = {claim["name"]: claim for claim in payload["claims"]}

    assert claims["permit.authority_chain.v1"]["verdict"] == "supported"
    assert claims["permit.authority_chain.v1"]["reason_code"] == (
        "AUTHORITY_CHAIN_SUPPORTED"
    )
    assert claims["authority.revocation_temporal.v1"]["verdict"] == "supported"
    assert claims["authority.revocation_temporal.v1"]["reason_code"] == (
        "AUTHORITY_REVOCATION_TEMPORAL_SUPPORTED"
    )
    assert claims["authority.root_status_temporal.v1"]["verdict"] == "supported"
    assert claims["authority.root_status_temporal.v1"]["reason_code"] == (
        "AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED"
    )


def test_v10_subject_type_conditioning_and_v11_order_are_pinned() -> None:
    agent_null, expected_agent_null = _claim_for_fixture("09-44")
    system_null, expected_system_null = _claim_for_fixture("09-46")
    digest_and_leaf, expected_digest_and_leaf = _claim_for_fixture("09-45")

    assert expected_agent_null["expected_failure_code"] == "authority_chain.agent_without_chain"
    assert agent_null.aggregate_verdict == "insufficient_evidence"
    assert agent_null.reason_code == "authority_chain.agent_without_chain"

    assert expected_system_null["expected_failure_code"] == "authority_chain.typed_absence"
    assert system_null.aggregate_verdict == "unverifiable_scope"
    assert system_null.reason_code == "authority_chain.typed_absence"

    assert expected_digest_and_leaf["expected_failure_code"] == "authority_chain.chain_digest_mismatch"
    assert digest_and_leaf.aggregate_verdict == "disproved"
    assert digest_and_leaf.reason_code == "authority_chain.chain_digest_mismatch"


def test_authority_revocation_temporal_empty_edge_domain_is_insufficient() -> None:
    claim = _adjudicate_authority_revocation_temporal_v1(
        export_document={
            "permit": {"id": "permit_empty_edges"},
            "authority_chain": {"payload": {"edge_digests": []}},
            "authority_edges": [],
        },
        trust_root={"keys": []},
    )

    assert claim.aggregate_verdict == "insufficient_evidence"
    assert claim.reason_code is None
    assert claim.subjects
    assert claim.subjects[0].verdict == "insufficient_evidence"


def test_authority_root_status_temporal_suspended_root_is_disproved(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    input_doc["root_status_events"] = [
        _signed_root_status_event(
            private_key=binding_private_key,
            export_document=input_doc,
            status="active",
            status_changed_at="2026-05-01T00:00:00Z",
        ),
        _signed_root_status_event(
            private_key=binding_private_key,
            export_document=input_doc,
            previous_status="active",
            status="suspended",
            status_changed_at="2026-06-01T00:00:00Z",
        ),
    ]

    claim = _adjudicate_authority_root_status_temporal_v1(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "disproved"
    assert claim.reason_code == "authority_root_status.root_suspended_at_resolution"


def test_authority_root_status_temporal_missing_status_evidence_is_insufficient(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    del binding_private_key

    claim = _adjudicate_authority_root_status_temporal_v1(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "insufficient_evidence"
    assert claim.reason_code == "authority_root_status.status_evidence_missing"


def test_authority_root_status_temporal_v2_v1_pre_disable_event_supports(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    input_doc["root_status_events"] = [
        _signed_root_status_event(
            private_key=binding_private_key,
            export_document=input_doc,
            status="active",
            status_changed_at="2026-05-01T00:00:00Z",
        )
    ]
    input_doc["root_status_v2_events"] = []

    claim = _adjudicate_authority_root_status_temporal_v2(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "supported"
    assert claim.reason_code == "AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED"


def test_authority_root_status_temporal_v2_disabled_at_resolution_is_disproved(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    input_doc["root_status_events"] = [
        _signed_root_status_event(
            private_key=binding_private_key,
            export_document=input_doc,
            status="active",
            status_changed_at="2026-05-01T00:00:00Z",
        )
    ]
    input_doc["root_status_v2_events"] = [
        _signed_root_status_v2_event(
            private_key=binding_private_key,
            export_document=input_doc,
            disabled_at="2026-06-01T00:00:00Z",
        )
    ]

    claim = _adjudicate_authority_root_status_temporal_v2(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "disproved"
    assert claim.reason_code == "authority_root_status.root_disabled_at_resolution"


def test_authority_root_status_temporal_v2_terminal_disable_cannot_be_masked_by_later_v1(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    input_doc["root_status_events"] = [
        _signed_root_status_event(
            private_key=binding_private_key,
            export_document=input_doc,
            status="active",
            status_changed_at="2026-05-01T00:00:00Z",
        ),
        _signed_root_status_event(
            private_key=binding_private_key,
            export_document=input_doc,
            status="active",
            status_changed_at="2026-06-01T00:00:00Z",
        ),
    ]
    input_doc["root_status_v2_events"] = [
        _signed_root_status_v2_event(
            private_key=binding_private_key,
            export_document=input_doc,
            disabled_at="2026-05-15T00:00:00Z",
        )
    ]

    claim = _adjudicate_authority_root_status_temporal_v2(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "disproved"
    assert claim.reason_code == "authority_root_status.root_disabled_at_resolution"


def test_authority_root_status_temporal_v2_disabled_after_resolution_is_supported(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    input_doc["root_status_v2_events"] = [
        _signed_root_status_v2_event(
            private_key=binding_private_key,
            export_document=input_doc,
            disabled_at="2026-06-01T00:00:01Z",
        )
    ]

    claim = _adjudicate_authority_root_status_temporal_v2(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "supported"
    assert claim.reason_code == "AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED"


def test_authority_root_status_temporal_v2_missing_events_is_insufficient(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    del binding_private_key

    claim = _adjudicate_authority_root_status_temporal_v2(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "insufficient_evidence"
    assert claim.reason_code == "authority_root_status.status_evidence_missing"


def test_authority_root_status_temporal_v2_tampered_signature_is_insufficient(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    event = _signed_root_status_v2_event(
        private_key=binding_private_key,
        export_document=input_doc,
        disabled_at="2026-06-01T00:00:00Z",
    )
    event["terminal_disable_reason_code"] = "tampered_reason"
    input_doc["root_status_v2_events"] = [event]

    claim = _adjudicate_authority_root_status_temporal_v2(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "insufficient_evidence"
    assert claim.reason_code == "authority_root_status.status_evidence_missing"


def test_authority_chain_semantics_pin_scalar_failure_code_verdicts() -> None:
    authority_chain_path = (
        REPO_ROOT
        / "keel_verifier"
        / "data"
        / semantics.RELEASED_ARTIFACT_PATHS[semantics.PERMIT_AUTHORITY_CHAIN_ID]
    )
    revocation_path = (
        REPO_ROOT
        / "keel_verifier"
        / "data"
        / semantics.RELEASED_ARTIFACT_PATHS[semantics.AUTHORITY_REVOCATION_TEMPORAL_ID]
    )
    root_status_path = (
        REPO_ROOT
        / "keel_verifier"
        / "data"
        / semantics.RELEASED_ARTIFACT_PATHS[semantics.AUTHORITY_ROOT_STATUS_TEMPORAL_ID]
    )
    authority_chain = _load_json(authority_chain_path)
    revocation = _load_json(revocation_path)
    root_status = _load_json(root_status_path)

    authority_failures = authority_chain["body"]["failure_codes"]
    revocation_failures = revocation["body"]["failure_codes"]
    root_status_failures = root_status["body"]["failure_codes"]

    assert len(authority_failures) == 25
    assert len(revocation_failures) == 2
    assert len(root_status_failures) == 2
    assert {
        item["code"]: item["verdict"]
        for item in authority_failures
    }["authority_chain.agent_without_chain"] == "insufficient_evidence"
    assert all(isinstance(item["verdict"], str) for item in authority_failures)
    assert all(isinstance(item["verdict"], str) for item in revocation_failures)
    assert all(isinstance(item["verdict"], str) for item in root_status_failures)


def test_authority_chain_verdict_outputs_render_verifier_version() -> None:
    claim, _expected = _claim_for_fixture("09-43")
    payload = claim.to_dict()

    assert payload["verifier_version"] == verifier_version()
    assert payload["reason_code"] == "authority_chain.leaf_subject_mismatch"
    assert payload["subjects"]
    assert all(subject["verifier_version"] == verifier_version() for subject in payload["subjects"])


@pytest.mark.parametrize(
    ("parent_resources", "child_resources"),
    [
        pytest.param(
            {"customer": "cust-*", "project_id": "project_ci"},
            {"customer": "cust-a", "project_id": "project_ci"},
            id="child-narrows-a-parent-resource",
        ),
        pytest.param(
            {"project_id": "project_ci"},
            {"customer": "cust-a", "project_id": "project_ci"},
            id="child-adds-a-resource-restriction",
        ),
    ],
)
def test_authority_chain_child_carrying_parent_resources_is_supported(
    parent_resources: dict[str, Any],
    child_resources: dict[str, Any],
) -> None:
    export_document, trust_root = _two_edge_authority_export(
        parent_resources=parent_resources,
        child_resources=child_resources,
    )

    claim = _adjudicate_permit_authority_chain_v1(
        export_document=export_document,
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "supported"
    assert claim.reason_code == "AUTHORITY_CHAIN_SUPPORTED"


@pytest.mark.parametrize(
    "child_resources",
    [
        pytest.param({}, id="child-omits-every-parent-resource"),
        pytest.param({"project_id": "project_ci"}, id="child-omits-one-parent-resource"),
    ],
)
def test_authority_chain_child_omitting_parent_resource_is_disproved(
    child_resources: dict[str, Any],
) -> None:
    export_document, trust_root = _two_edge_authority_export(
        parent_resources={"customer": "cust-a", "project_id": "project_ci"},
        child_resources=child_resources,
    )

    claim = _adjudicate_permit_authority_chain_v1(
        export_document=export_document,
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "disproved"
    assert claim.reason_code == "authority_chain.broadened_resources"


@pytest.mark.parametrize(
    ("child", "parent", "expected"),
    [
        ({}, {}, True),
        ({"customer": "cust-a"}, {"customer": "cust-a"}, True),
        ({"customer": "cust-a"}, {"customer": "cust-*"}, True),
        ({"customer": "cust-a*"}, {"customer": "cust-*"}, True),
        # A key only the child carries narrows a dimension the parent left open.
        ({"customer": "cust-a"}, {}, True),
        ({"customer": "cust-a", "region": "eu"}, {"customer": "cust-a"}, True),
        ({}, {"customer": "cust-a"}, False),
        ({"project_id": "p"}, {"customer": "cust-a", "project_id": "p"}, False),
        ({"customer": "cust-*"}, {"customer": "cust-a"}, False),
        ({"customer": "cust-b"}, {"customer": "cust-a"}, False),
        ({"customer": None}, {}, False),
        ({"customer": "cust-a", "region": 7}, {"customer": "cust-a"}, False),
    ],
)
def test_authority_resource_subset_requires_every_parent_key(
    child: dict[str, str],
    parent: dict[str, str],
    expected: bool,
) -> None:
    assert _authority_resource_subset(child, parent) is expected


@pytest.mark.parametrize(
    ("constraint", "value"),
    [
        ("max_recipients", 5),
        ("max_item_amount_usd_micros", 250000),
        ("allow_domains", ["example.com"]),
        ("deny_external_domains", ["blocked.example"]),
        ("allowed_hours", {"tz": "UTC", "start": "09:00", "end": "17:00"}),
        ("tools", [{"connector": "bayline", "tool": "sim.inspect"}]),
    ],
)
def test_authority_chain_child_omitting_parent_constraint_is_disproved(
    constraint: str,
    value: Any,
) -> None:
    export_document, trust_root = _two_edge_authority_export(
        parent_resources={},
        child_resources={},
        parent_constraints={constraint: value},
        child_constraints={},
    )

    claim = _adjudicate_permit_authority_chain_v1(
        export_document=export_document,
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "disproved"
    assert claim.reason_code == "authority_chain.constraint_not_stricter"
    assert _authority_constraints_subset({constraint: value}, {constraint: value}) is True
    assert _authority_constraints_subset({}, {constraint: value}) is False


# ---------------------------------------------------------------------------
# authority.edge_revocation.v1 — dispatch-time edge revocation from signed
# key.status.v1 evidence. Mirror of the root_status_temporal tests above.
# ---------------------------------------------------------------------------


def _edge_digest_for(input_doc: dict[str, Any]) -> str:
    return input_doc["authority_edges"][0]["edge_digest"]


def _account_for(input_doc: dict[str, Any]) -> str:
    return input_doc["authority_edges"][0]["payload"]["project_id"]


def test_authority_edge_revocation_revoked_before_resolution_is_disproved(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    # resolution_time is 2026-06-01T00:00:00Z; revoke strictly before it.
    input_doc["edge_status_events"] = [
        _signed_edge_status_event(
            private_key=binding_private_key,
            account_id=_account_for(input_doc),
            edge_digest=_edge_digest_for(input_doc),
            revoked_at="2026-05-15T00:00:00Z",
        )
    ]

    claim = _adjudicate_authority_edge_revocation_v1(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "disproved"
    assert claim.reason_code == (
        "authority_edge_revocation.edge_revoked_at_or_before_resolution"
    )


def test_authority_edge_revocation_no_revocation_is_supported(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    del binding_private_key

    claim = _adjudicate_authority_edge_revocation_v1(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "supported"
    assert claim.reason_code == "AUTHORITY_EDGE_REVOCATION_SUPPORTED"


def test_authority_edge_revocation_revoked_after_resolution_is_supported(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    # Revocation effective AFTER resolution_time must not disprove the claim.
    input_doc["edge_status_events"] = [
        _signed_edge_status_event(
            private_key=binding_private_key,
            account_id=_account_for(input_doc),
            edge_digest=_edge_digest_for(input_doc),
            revoked_at="2026-07-01T00:00:00Z",
        )
    ]

    claim = _adjudicate_authority_edge_revocation_v1(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "supported"
    assert claim.reason_code == "AUTHORITY_EDGE_REVOCATION_SUPPORTED"


def test_authority_edge_revocation_tampered_signature_is_insufficient(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    # Sign with a DIFFERENT key so the signature cannot verify under the
    # permit-binding trust root, while the event_hash still recomputes.
    attacker_private_key, _attacker_public_key, _attacker_key_id = keypair()
    event = _signed_edge_status_event(
        private_key=attacker_private_key,
        account_id=_account_for(input_doc),
        edge_digest=_edge_digest_for(input_doc),
        revoked_at="2026-05-15T00:00:00Z",
    )
    input_doc["edge_status_events"] = [event]
    del binding_private_key

    claim = _adjudicate_authority_edge_revocation_v1(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "insufficient_evidence"
    assert claim.reason_code == "authority_edge_revocation.status_evidence_missing"


def test_authority_edge_revocation_event_hash_mismatch_is_insufficient(
    tmp_path: Path,
) -> None:
    input_doc, trust_root = _supported_authority_export()
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root=trust_root,
    )
    event = _signed_edge_status_event(
        private_key=binding_private_key,
        account_id=_account_for(input_doc),
        edge_digest=_edge_digest_for(input_doc),
        revoked_at="2026-05-15T00:00:00Z",
    )
    # Mutate a signed field after hashing: event_hash no longer matches.
    event["revoked_at"] = "2026-04-01T00:00:00Z"
    input_doc["edge_status_events"] = [event]

    claim = _adjudicate_authority_edge_revocation_v1(
        export_document=input_doc,
        key_manifest_source=as_trust_root(key_manifest),
        trust_root=trust_root,
    )

    assert claim.aggregate_verdict == "insufficient_evidence"
    assert claim.reason_code == "authority_edge_revocation.status_evidence_missing"


def test_authority_edge_revocation_missing_chain_is_insufficient(
    tmp_path: Path,
) -> None:
    binding_private_key, binding_public_key, binding_key_id = keypair()
    key_manifest = _key_manifest_for_authority_export(
        tmp_path,
        export_public_key=binding_public_key,
        export_key_id=binding_key_id,
        trust_root={"keys": []},
    )
    del binding_private_key

    claim = _adjudicate_authority_edge_revocation_v1(
        export_document={
            "permit": {"id": "permit_no_chain"},
            "authority_chain": {"payload": {"edge_digests": []}},
            "authority_edges": [],
            "resolution_time": "2026-06-01T00:00:00Z",
        },
        key_manifest_source=as_trust_root(key_manifest),
        trust_root={"keys": []},
    )

    assert claim.aggregate_verdict == "insufficient_evidence"
    assert claim.reason_code == "authority_edge_revocation.status_evidence_missing"


def test_iter_edge_status_events_extracts_and_filters_scope() -> None:
    binding_private_key, _pub, _kid = keypair()
    edge_event = _signed_edge_status_event(
        private_key=binding_private_key,
        account_id="project_ci",
        edge_digest=_authority_sha256_hex(b"edge"),
        revoked_at="2026-05-15T00:00:00Z",
    )
    # A non-edge-scoped key.status event that must be filtered OUT.
    non_edge_event = dict(edge_event)
    non_edge_event["key_scope"] = "operator"

    document = {
        "chain_entries": [
            {"payload_json": {"key_status_event": edge_event}},
            {"payload_json": {"key_status_event": non_edge_event}},
            {"payload_json": {"some_other": "record"}},
        ]
    }

    found = _iter_edge_status_events(document)
    extracted = [event for event, _path in found]
    assert edge_event in extracted
    assert non_edge_event not in extracted
    # Exactly one edge-scoped event is surfaced from payload_json.
    assert sum(1 for event in extracted if event is edge_event) == 1
    assert all(event.get("key_scope") == "authority_edge" for event in extracted)


def test_iter_edge_status_events_reads_top_level_projection() -> None:
    binding_private_key, _pub, _kid = keypair()
    edge_event = _signed_edge_status_event(
        private_key=binding_private_key,
        account_id="project_ci",
        edge_digest=_authority_sha256_hex(b"edge"),
        revoked_at="2026-05-15T00:00:00Z",
    )
    document = {"edge_status_events": [edge_event]}

    found = _iter_edge_status_events(document)
    assert [path for _event, path in found] == ["edge_status_events[0]"]
    assert found[0][0] is edge_event


def test_authority_edge_revocation_is_registered_in_semantics() -> None:
    assert semantics.AUTHORITY_EDGE_REVOCATION_ID == (
        "keel.authority.edge_revocation.v1"
    )
    assert semantics.CLAIM_SEMANTICS["authority.edge_revocation.v1"] == (
        semantics.AUTHORITY_EDGE_REVOCATION_ID,
    )
    assert (
        semantics.RELEASED_ARTIFACT_HASHES[semantics.AUTHORITY_EDGE_REVOCATION_ID]
        == semantics.AUTHORITY_EDGE_REVOCATION_HASH
    )
    assert (
        semantics.RELEASED_ARTIFACT_PATHS[semantics.AUTHORITY_EDGE_REVOCATION_ID]
        == "semantics/permit/authority_edge_revocation_v1.json"
    )


def test_authority_root_status_temporal_v2_is_registered_in_semantics() -> None:
    assert semantics.AUTHORITY_ROOT_STATUS_TEMPORAL_V2_ID == (
        "keel.authority.root_status_temporal.v2"
    )
    assert semantics.CLAIM_SEMANTICS["authority.root_status_temporal.v2"] == (
        semantics.AUTHORITY_ROOT_STATUS_TEMPORAL_V2_ID,
    )
    assert (
        semantics.RELEASED_ARTIFACT_HASHES[
            semantics.AUTHORITY_ROOT_STATUS_TEMPORAL_V2_ID
        ]
        == semantics.AUTHORITY_ROOT_STATUS_TEMPORAL_V2_HASH
    )
    assert (
        semantics.RELEASED_ARTIFACT_PATHS[
            semantics.AUTHORITY_ROOT_STATUS_TEMPORAL_V2_ID
        ]
        == "semantics/permit/authority_root_status_temporal_v2.json"
    )


def test_authority_edge_revocation_semantics_pin_failure_code_verdicts() -> None:
    edge_path = (
        REPO_ROOT
        / "keel_verifier"
        / "data"
        / semantics.RELEASED_ARTIFACT_PATHS[semantics.AUTHORITY_EDGE_REVOCATION_ID]
    )
    edge = _load_json(edge_path)
    failures = edge["body"]["failure_codes"]

    assert len(failures) == 2
    by_code = {item["code"]: item["verdict"] for item in failures}
    assert by_code[
        "authority_edge_revocation.edge_revoked_at_or_before_resolution"
    ] == "disproved"
    assert by_code[
        "authority_edge_revocation.status_evidence_missing"
    ] == "insufficient_evidence"
    assert edge["id"] == "keel.authority.edge_revocation.v1"
    assert edge["status"] == "released"


def test_authority_root_status_temporal_v2_semantics_pin_failure_code_verdicts() -> None:
    root_v2_path = (
        REPO_ROOT
        / "keel_verifier"
        / "data"
        / semantics.RELEASED_ARTIFACT_PATHS[
            semantics.AUTHORITY_ROOT_STATUS_TEMPORAL_V2_ID
        ]
    )
    root_v2 = _load_json(root_v2_path)
    failures = root_v2["body"]["failure_codes"]

    assert len(failures) == 3
    by_code = {item["code"]: item["verdict"] for item in failures}
    assert by_code["authority_root_status.root_disabled_at_resolution"] == "disproved"
    assert by_code["authority_root_status.root_suspended_at_resolution"] == "disproved"
    assert by_code[
        "authority_root_status.status_evidence_missing"
    ] == "insufficient_evidence"
    assert root_v2["id"] == "keel.authority.root_status_temporal.v2"
    assert root_v2["status"] == "released"


def test_claim_registry_hash_lockstep_and_historical_rollover() -> None:
    registry_bytes = (
        REPO_ROOT / "keel_verifier" / "data" / "claim_registry" / "v0.json"
    ).read_bytes()
    legacy_bytes = (
        REPO_ROOT / "keel_verifier" / "data" / "claim_registry_v0.json"
    ).read_bytes()

    # The live registry hash is the raw sha256 of the bundled bytes, and both
    # bundled copies are byte-identical.
    digest = f"sha256:{hashlib.sha256(registry_bytes).hexdigest()}"
    assert digest == semantics.CLAIM_REGISTRY_HASH
    assert registry_bytes == legacy_bytes

    # The previous hash rolled into history, and its frozen snapshot is bundled.
    # The Work-chain release rolled the co-signature registry into PREVIOUS;
    # earlier registry hashes remain in history behind it.
    assert (
        semantics.CLAIM_REGISTRY_PREVIOUS_HASH
        == "sha256:506cbccd90859dc8d43e6b11fe9bc3fdcb64f7d5dde1c1e2c4ffc61333fb7ea9"
    )
    assert (
        semantics.CLAIM_REGISTRY_PREVIOUS_HASH
        in semantics.CLAIM_REGISTRY_HISTORICAL_HASHES
    )
    assert (
        "sha256:02b6fa04d9471905bee9d7e45698c96bd16124bf167ee19ae859213935b264e5"
        in semantics.CLAIM_REGISTRY_HISTORICAL_HASHES
    )
    assert (
        "sha256:bfdc09a7eb33bb9c902335342ebe122270f0f2fe8e9a82078f0496e724b261e7"
        in semantics.CLAIM_REGISTRY_HISTORICAL_HASHES
    )
    assert semantics.CLAIM_REGISTRY_HASH not in semantics.CLAIM_REGISTRY_HISTORICAL_HASHES

    previous_digest = semantics.CLAIM_REGISTRY_PREVIOUS_HASH.removeprefix("sha256:")
    historical_path = (
        REPO_ROOT
        / "keel_verifier"
        / "data"
        / "claim_registry"
        / "historical"
        / f"v0-sha256-{previous_digest}.json"
    )
    assert historical_path.exists()
    assert (
        f"sha256:{hashlib.sha256(historical_path.read_bytes()).hexdigest()}"
        == semantics.CLAIM_REGISTRY_PREVIOUS_HASH
    )

    # The new registry actually contains the new claim row.
    registry = json.loads(registry_bytes)
    names = [claim["name"] for claim in registry["claims"]]
    assert "authority.root_status_temporal.v2" in names


def test_claim_registry_includes_edge_revocation_after_root_status() -> None:
    registry = _load_json(
        REPO_ROOT / "keel_verifier" / "data" / "claim_registry" / "v0.json"
    )
    names = [claim["name"] for claim in registry["claims"]]
    root_index = names.index("authority.root_status_temporal.v1")
    assert names[root_index + 1] == "authority.root_status_temporal.v2"
    assert names[root_index + 2] == "authority.edge_revocation.v1"
    row = registry["claims"][root_index + 2]
    assert row["verdict_enum"] == [
        "supported",
        "disproved",
        "insufficient_evidence",
        "unverifiable_scope",
    ]
    assert "key_scope=authority_edge" in row["assertion"]


EAST = {"connector": "bayline", "tool": "sim.inspect", "limits": [{"argument": "panel", "values": ["east"]}]}
BOTH = {**EAST, "limits": [{"argument": "panel", "values": ["east", "west"]}]}


@pytest.mark.parametrize(
    ("parent", "child", "verdict", "reason_code"),
    [
        ([BOTH], [EAST], "supported", "AUTHORITY_CHAIN_SUPPORTED"),
        (None, [EAST], "supported", "AUTHORITY_CHAIN_SUPPORTED"),
        ([EAST], [BOTH], "disproved", "authority_chain.constraint_not_stricter"),
        ([EAST], [EAST, {**EAST, "tool": "sim.move"}], "disproved", "authority_chain.constraint_not_stricter"),
        (None, [], "disproved", "authority_chain.unknown_constraint_key"),
        ([], [EAST], "disproved", "authority_chain.unknown_constraint_key"),
    ],
    ids=["narrower", "added_by_child", "wider_value", "another_tool", "child_empty", "parent_empty"],
)
def test_authority_chain_tools_limit(parent, child, verdict, reason_code) -> None:
    export_document, trust_root = _two_edge_authority_export(
        parent_resources={},
        child_resources={},
        parent_constraints={} if parent is None else {"tools": parent},
        child_constraints={"tools": child},
    )

    claim = _adjudicate_permit_authority_chain_v1(
        export_document=export_document,
        trust_root=trust_root,
    )

    assert (claim.aggregate_verdict, claim.reason_code) == (verdict, reason_code)
