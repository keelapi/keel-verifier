"""The signed decision on a permit."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from keel_verifier.canonical.permit_binding import (
    FIXED_FIELD_BINDING_VERSIONS,
    RFC8785_BINDING_REQUEST_CANONICAL_VERSION,
    RFC8785_BINDING_VERSIONS as RFC8785_PERMIT_BINDING_VERSIONS,
    SUPPORTED_BINDING_VERSIONS as SUPPORTED_PERMIT_BINDING_VERSIONS,
    binding_request_canonical_version_for_binding,
    binding_request_canonical_versions_for_binding,
    canonical_delegation_policy_payload,
    canonical_provider_wire_body_hash,
    digest_or_no_canonical_form,
    canonical_resource_attributes_payload,
    canonical_spend_scope_payload,
    exact_action_is_well_formed,
    nested_request_keys_outside_binding,
)
from keel_verifier import (
    standing_approval as _standing_approval,
    strict_json,
    classification_basis as _classification_basis,
)
from keel_verifier.verdicts import ClaimVerdict, load_claim_registry
from keel_verifier.checks.constants import (
    PERMIT_BINDING_SIGNING_PURPOSE,
    PERMIT_DECISION_CLAIM_NAME,
    PERMIT_REVIEW_TRANSITION_CLAIM_NAME,
    PERMIT_DECISION_ARTIFACT_TYPE,
    _PERMIT_DECISION_REQUIRED_CANONICAL_FIELDS,
    _PERMIT_DECISION_V2_CANONICAL_FIELDS,
    _PERMIT_DECISION_V3_CANONICAL_FIELDS,
    _PERMIT_DECISION_V4_CANONICAL_FIELDS,
    _PERMIT_DECISION_V6_CANONICAL_FIELDS,
    _PERMIT_DECISION_V7_CANONICAL_FIELDS,
    _PERMIT_DECISION_V8_CANONICAL_FIELDS,
)
from keel_verifier.checks.documents import (
    _parse_iso_or_none,
    _entry_payload_any,
    _iter_export_entries,
    _is_uuid_text,
    _permit_v2_sha256_hexish,
    _is_nonempty_str,
)
from keel_verifier.checks.signatures import (
    _verify_ed25519,
    _compute_canonical_binding_hash,
    _binding_key_id_from_public_key,
)
from keel_verifier.checks.key_trust import (
    _select_pinned_trust_key,
    _load_key_manifest,
    _resolve_trust_key,
)
from keel_verifier.checks.claims import _permit_claim


PERMIT_DECISION_ARTIFACT_VERSION = "permit.decision.v1"
_PERMIT_DECISION_CANONICAL_FIELDS_BY_VERSION = {
    "v1": _PERMIT_DECISION_REQUIRED_CANONICAL_FIELDS,
    "v2": _PERMIT_DECISION_V2_CANONICAL_FIELDS,
    "v3": _PERMIT_DECISION_V3_CANONICAL_FIELDS,
    "v4": _PERMIT_DECISION_V4_CANONICAL_FIELDS,
    "v5": _PERMIT_DECISION_V4_CANONICAL_FIELDS,
    "v6": _PERMIT_DECISION_V6_CANONICAL_FIELDS,
    "v7": _PERMIT_DECISION_V7_CANONICAL_FIELDS,
    "v8": _PERMIT_DECISION_V8_CANONICAL_FIELDS,
    "v9": (*_PERMIT_DECISION_V7_CANONICAL_FIELDS, "exact_action"),
    # v10 (keel-api integration/offline-p5-proof): every v7 field, the v9 exact action or null,
    # v8's standing approval (both set or both null) and the signed decision context.
    "v10": (
        *_PERMIT_DECISION_V7_CANONICAL_FIELDS,
        "exact_action",
        "standing_approval_version_id",
        "terms_digest",
        "decision_context",
    ),
    # v11: every v10 field, and that Keel recorded the decision with a replay receipt.
    "v11": (
        *_PERMIT_DECISION_V7_CANONICAL_FIELDS,
        "exact_action",
        "standing_approval_version_id",
        "terms_digest",
        "decision_context",
        "replay_receipt_due",
    ),
}


def _find_permit_decision_evidence(
    document: dict[str, Any],
) -> tuple[dict[str, Any] | None, str]:
    top_level = document.get("permit_decision")
    if isinstance(top_level, dict):
        return top_level, "export.permit_decision"
    top_level = document.get("permit_decision_binding")
    if isinstance(top_level, dict):
        return top_level, "export.permit_decision_binding"
    if document.get("artifact_type") == PERMIT_DECISION_ARTIFACT_TYPE:
        return document, "export"

    for entry in _iter_export_entries(document):
        payload = _entry_payload_any(entry)
        for key in (
            "permit_decision",
            "permit_decision_binding",
            "decision_binding",
        ):
            nested = payload.get(key)
            if isinstance(nested, dict):
                return nested, f"payload_json.{key}"
        if payload.get("artifact_type") == PERMIT_DECISION_ARTIFACT_TYPE:
            return payload, "payload_json"
        if entry.get("artifact_type") == PERMIT_DECISION_ARTIFACT_TYPE:
            return entry, "chain_entry"
    return None, "export.permit_decision"


# Envelope fields that restate a value already inside the signed canonical_payload.
# The envelope copy is unauthenticated, so it must never be permitted to disagree with
# the signed original: a consumer reading the envelope would otherwise be shown a value
# the signature does not cover, sitting beside a supported verdict. The
# ``expected_decision`` check in _adjudicate_permit_decision_v1 is this same invariant
# under a different field name.
_PERMIT_DECISION_ENVELOPE_PAYLOAD_DUPLICATES = (
    "binding_version",
    "binding_key_id",
)


def _signed_decision_context_error(canonical_payload: Mapping[str, Any]) -> str | None:
    """A v10 or v11 binding signs an online keel.permit_decision_context.v2 block that names this Permit's
    own decision signature as its authority (by the binding key) and nothing else."""

    from keel_verifier.decision_context import valid_context_v2

    version = canonical_payload.get("binding_version")
    context = canonical_payload.get("decision_context")
    if not valid_context_v2(context, mode="online") or context.get("record_purpose") != "authorization":
        return f"{version} decision_context is not a valid online permit-decision-context-v2 block"
    authority = context["authority"]
    if authority.get("reference") != "enclosing_permit" or authority.get("key_id") != canonical_payload.get(
        "binding_key_id"
    ):
        return f"{version} decision_context authority does not name this Permit's binding key"
    # keel-api fixes the block when it binds the Permit: a reviewed Permit later signed as allow keeps review.
    allowed = {"allow": {"allow", "review"}, "deny": {"deny", "throttle"}, "challenge": {"review"}}
    if context["status"]["disposition"] not in allowed.get(canonical_payload.get("decision"), set()):
        return f"{version} decision_context disposition cannot have led to the signed decision"
    return None


def _permit_decision_schema_error(evidence: dict[str, Any]) -> str | None:
    if evidence.get("artifact_type") != PERMIT_DECISION_ARTIFACT_TYPE:
        return "artifact_type must be permit_decision_binding"
    if evidence.get("artifact_version") != PERMIT_DECISION_ARTIFACT_VERSION:
        return "artifact_version must be permit.decision.v1"
    canonical_payload = evidence.get("canonical_payload")
    if not isinstance(canonical_payload, dict):
        return "canonical_payload must be an object"
    binding_version = canonical_payload.get("binding_version")
    if binding_version not in SUPPORTED_PERMIT_BINDING_VERSIONS:
        supported = ", ".join(sorted(SUPPORTED_PERMIT_BINDING_VERSIONS))
        return f"binding_version must be one of {supported}"
    required = set(_PERMIT_DECISION_CANONICAL_FIELDS_BY_VERSION[str(binding_version)])
    if set(canonical_payload.keys()) != required:
        missing = sorted(required - set(canonical_payload.keys()))
        extra = sorted(set(canonical_payload.keys()) - required)
        if missing:
            if (
                binding_version in {"v6", "v7", "v8"}
                and missing == ["resource_attributes_canonical_hash"]
                and not extra
            ):
                return None
            return "canonical_payload missing signed field(s): " + ", ".join(missing)
        return "canonical_payload has unsupported signed field(s): " + ", ".join(extra)
    if canonical_payload.get("decision") not in {"allow", "deny", "challenge"}:
        return "decision must be allow, deny, or challenge"
    for field in ("permit_id", "project_id", "issued_at", "binding_key_id"):
        if not _is_nonempty_str(canonical_payload.get(field)):
            return f"canonical_payload.{field} must be a non-empty string"
    if binding_version in {"v7", "v8", "v9", "v10", "v11"}:
        if not _is_nonempty_str(canonical_payload.get("subject_id")):
            return "canonical_payload.subject_id must be a non-empty string"
        if canonical_payload.get("subject_type") not in {
            "agent",
            "user",
            "service_principal",
            "system",
        }:
            return (
                "canonical_payload.subject_type must be agent, user, service_principal, or system"
            )
        for field in ("account_id", "org_id"):
            value = canonical_payload.get(field)
            if value is not None and not _is_uuid_text(value):
                return f"canonical_payload.{field} must be a UUID string or null"
    constraints = canonical_payload.get("constraints")
    if binding_version == "v11" and canonical_payload["replay_receipt_due"] is not True:
        return "v11 replay_receipt_due must be true"
    if binding_version in FIXED_FIELD_BINDING_VERSIONS:
        # v11 signs null where Keel recorded no decision context. v10 always signs one.
        if binding_version == "v10" or canonical_payload["decision_context"] is not None:
            error = _signed_decision_context_error(canonical_payload)
            if error is not None:
                return error
        if isinstance(constraints, dict) and "decision_context" in constraints:
            return f"{binding_version} carries its decision context at the top level, never in constraints"
    elif isinstance(constraints, dict) and "decision_context" in constraints:
        from keel_verifier.decision_context import valid_context

        if not valid_context(constraints["decision_context"], mode="online"):
            return "online Permit binding has invalid decision context; offline requires signed lease evidence"
    if binding_version == "v9" and not exact_action_is_well_formed(
        canonical_payload.get("exact_action")
    ):
        return "v9 exact_action envelope is malformed"
    if (
        binding_version in FIXED_FIELD_BINDING_VERSIONS
        and canonical_payload.get("exact_action") is not None
        and not exact_action_is_well_formed(canonical_payload.get("exact_action"))
    ):
        return f"{binding_version} exact_action envelope is malformed"
    standing_approval_error = _standing_approval.signed_binding_error(canonical_payload)
    if standing_approval_error is not None:
        return standing_approval_error
    if not _is_nonempty_str(evidence.get("binding_canonical_hash")):
        return "binding_canonical_hash must be a non-empty string"
    signature = evidence.get("binding_signature")
    if not _is_nonempty_str(signature) or not str(signature).startswith("ed25519:"):
        return "binding_signature must be ed25519:<base64>"
    if not _is_nonempty_str(evidence.get("binding_issued_at")):
        return "binding_issued_at must be a non-empty string"
    return None


@dataclass(frozen=True)
class _PermitDecisionBindingFailure:
    verdict: str
    reason_code: str
    message: str
    evidence: list[str]


def _permit_decision_resource_attributes(
    evidence: dict[str, Any],
) -> tuple[Mapping[str, Any] | None, _PermitDecisionBindingFailure | None]:
    raw = evidence.get("resource_attributes_json")
    evidence_path = "resource_attributes_json"
    if raw is None:
        raw = evidence.get("resource_attributes")
        evidence_path = "resource_attributes"
    if isinstance(raw, Mapping):
        return raw, None
    if isinstance(raw, str):
        try:
            decoded = strict_json.loads(raw)
        except ValueError as exc:
            return None, _PermitDecisionBindingFailure(
                verdict="insufficient_evidence",
                reason_code="permit.binding.resource_attributes_json_invalid",
                message=f"resource_attributes_json is not valid JSON: {exc}",
                evidence=[evidence_path],
            )
        if isinstance(decoded, Mapping):
            return decoded, None
        return None, _PermitDecisionBindingFailure(
            verdict="insufficient_evidence",
            reason_code="permit.binding.resource_attributes_json_invalid",
            message="resource_attributes_json must decode to an object",
            evidence=[evidence_path],
        )
    return None, _PermitDecisionBindingFailure(
        verdict="insufficient_evidence",
        reason_code="permit.binding.resource_attributes_json_missing",
        message="resource_attributes_json is required to recompute binding sub-hashes",
        evidence=[evidence_path],
    )


_PERMIT_DECISION_WIRE_BODY_FIELDS = (
    "binding_request_body",
    "binding_request_body_json",
    "provider_wire_body",
    "provider_request_body",
    "provider_request_json",
    "dispatch_request_body",
)


def _permit_decision_wire_body(
    evidence: dict[str, Any],
) -> tuple[Mapping[str, Any] | None, str | None, _PermitDecisionBindingFailure | None]:
    for field in _PERMIT_DECISION_WIRE_BODY_FIELDS:
        raw = evidence.get(field)
        if raw is None:
            continue
        if isinstance(raw, Mapping):
            return raw, field, None
        if isinstance(raw, str):
            # c5 byte-equivalence floor: parse once; this object feeds both
            # canonical hash recomputation and verdict logic. A repeated key is
            # refused: it would let two readers see two different requests.
            try:
                decoded = strict_json.loads(raw)
            except ValueError as exc:
                return None, field, _PermitDecisionBindingFailure(
                    verdict="insufficient_evidence",
                    reason_code="permit.binding.wire_body_json_invalid",
                    message=f"{field} is not valid JSON: {exc}",
                    evidence=[field],
                )
            if isinstance(decoded, Mapping):
                return decoded, field, None
        return None, field, _PermitDecisionBindingFailure(
            verdict="insufficient_evidence",
            reason_code="permit.binding.wire_body_json_invalid",
            message=f"{field} must be a JSON object",
            evidence=[field],
        )
    return None, None, None


def _permit_decision_binding_request_hash(
    _evidence: dict[str, Any],
    canonical_payload: dict[str, Any],
) -> tuple[str | None, str | None]:
    value = _permit_v2_sha256_hexish(canonical_payload.get("final_request_hash"))
    if value is not None:
        return value, "canonical_payload.final_request_hash"
    return None, None


def _permit_decision_binding_request_canonical_version(
    evidence: dict[str, Any],
    canonical_payload: dict[str, Any],
    *,
    evidence_path: str,
) -> tuple[str, _PermitDecisionBindingFailure | None]:
    """Pick the provider wire-body canonicalizer for the recompute.

    The signed binding payload does not carry the request canonical version.
    For v1-v4 the signed binding version alone fixes it (v1) and the unsigned
    evidence field is ignored, as before. For v5-v8 keel-api used v5 (Permits
    first bound before v6 existed) or v6 (every Permit first bound since), and
    records which only in the unsigned ``binding_request_canonical_version``.
    The evidence may name either; absence means v5, exactly as keel-api reads
    a Permit row without the column. Any other value is a contradiction.

    Letting unsigned evidence choose is safe for v6: a v6 match proves the
    body below the top level is byte-for-byte what was bound, whichever
    canonicalizer the Issuer used. A v5 match proves less when the body has
    volatile or credential keys below the top level, so the supported verdict
    names those paths in ``does_not_establish`` (see
    ``_permit_decision_binding_recompute``).
    """

    version = str(canonical_payload.get("binding_version") or "")
    default_version = binding_request_canonical_version_for_binding(version)
    if version not in RFC8785_PERMIT_BINDING_VERSIONS:
        return default_version, None
    declared = evidence.get("binding_request_canonical_version")
    if declared is None or (isinstance(declared, str) and not declared.strip()):
        return default_version, None
    normalized = str(declared).strip()
    allowed = binding_request_canonical_versions_for_binding(version)
    if normalized in allowed:
        return normalized, None
    return default_version, _PermitDecisionBindingFailure(
        verdict="disproved",
        reason_code=f"permit.binding.{version}.request_canonical_version_mismatch",
        message=(
            f"unsigned binding_request_canonical_version {normalized!r} is not a "
            f"request canonicalizer the Issuer uses for signed {version} bindings "
            f"({' or '.join(sorted(allowed))})"
        ),
        evidence=[
            evidence_path,
            "binding_request_canonical_version",
            "canonical_payload.binding_version",
        ],
    )


def _permit_decision_wire_body_boundary(paths: tuple[str, ...]) -> str:
    return (
        "that the provider request-body values at "
        + ", ".join(paths)
        + " were bound: the body matched final_request_hash under request "
        "canonicalization v5, which drops volatile and credential keys at every "
        "depth, and binding_request_canonical_version is not signed, so it cannot "
        "show whether the Issuer used v5 or v6 (which binds them)"
    )


def _permit_decision_binding_recompute_failure(
    *,
    evidence: dict[str, Any],
    canonical_payload: dict[str, Any],
    evidence_path: str,
) -> _PermitDecisionBindingFailure | None:
    failure, _boundary = _permit_decision_binding_recompute(
        evidence=evidence,
        canonical_payload=canonical_payload,
        evidence_path=evidence_path,
    )
    return failure


def _permit_decision_binding_recompute(
    *,
    evidence: dict[str, Any],
    canonical_payload: dict[str, Any],
    evidence_path: str,
) -> tuple[_PermitDecisionBindingFailure | None, list[str]]:
    """Recompute the binding sub-hashes from evidence.

    Returns the first failure, or ``None`` with the ``does_not_establish``
    statements a supported verdict must carry.
    """

    boundary: list[str] = []
    failure = _permit_decision_binding_recompute_checks(
        evidence=evidence,
        canonical_payload=canonical_payload,
        evidence_path=evidence_path,
        boundary=boundary,
    )
    return failure, ([] if failure is not None else boundary)


def _permit_decision_binding_recompute_checks(
    *,
    evidence: dict[str, Any],
    canonical_payload: dict[str, Any],
    evidence_path: str,
    boundary: list[str],
) -> _PermitDecisionBindingFailure | None:
    version = canonical_payload.get("binding_version")
    wire_body, wire_field, wire_failure = _permit_decision_wire_body(evidence)
    if wire_failure is not None:
        return wire_failure
    if wire_body is not None:
        expected_hash, hash_field = _permit_decision_binding_request_hash(
            evidence,
            canonical_payload,
        )
        if expected_hash is None:
            return _PermitDecisionBindingFailure(
                verdict="insufficient_evidence",
                reason_code="permit.binding.wire_body_hash_missing",
                message=(
                    "wire-body evidence is present but signed "
                    "canonical_payload.final_request_hash is absent or malformed"
                ),
                evidence=[wire_field or "binding_request_body"],
            )
        canonical_version, version_failure = (
            _permit_decision_binding_request_canonical_version(
                evidence,
                canonical_payload,
                evidence_path=evidence_path,
            )
        )
        if version_failure is not None:
            return version_failure
        # keel-api keeps params.arguments.idempotency_key in v1/v5 bytes when
        # the dispatch provider is mcp; the signed provider says which.
        preserve_mcp_idempotency = (
            str(canonical_payload.get("provider") or "").strip().lower() == "mcp"
        )
        actual_hash = digest_or_no_canonical_form(
            canonical_provider_wire_body_hash,
            wire_body,
            binding_request_canonical_version=canonical_version,
            preserve_mcp_tool_argument_idempotency=preserve_mcp_idempotency,
        )
        if actual_hash != expected_hash:
            reason = (
                f"permit.binding.{version}.wire_body_hash_mismatch"
                if version in {"v5", "v6", "v7", "v8", "v9", "v10", "v11"}
                else "permit.binding.wire_body_hash_mismatch"
            )
            return _PermitDecisionBindingFailure(
                verdict="disproved",
                reason_code=reason,
                message="binding_request_hash does not match provider wire-body bytes",
                evidence=[
                    evidence_path,
                    wire_field or "binding_request_body",
                    hash_field or "binding_request_hash",
                ],
            )
        if (
            version in RFC8785_PERMIT_BINDING_VERSIONS
            and canonical_version == RFC8785_BINDING_REQUEST_CANONICAL_VERSION
        ):
            unbound_paths = nested_request_keys_outside_binding(
                wire_body,
                binding_request_canonical_version=canonical_version,
                preserve_mcp_tool_argument_idempotency=preserve_mcp_idempotency,
            )
            if unbound_paths:
                boundary.append(_permit_decision_wire_body_boundary(unbound_paths))

    if version not in {"v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11"}:
        return None

    resource_attributes, resource_failure = _permit_decision_resource_attributes(evidence)

    if version in {"v6", "v7", "v8", "v9", "v10", "v11"}:
        resource_attributes_canonical_hash = canonical_payload.get(
            "resource_attributes_canonical_hash"
        )
        if resource_attributes_canonical_hash is None:
            reason_version = str(version)
            return _PermitDecisionBindingFailure(
                verdict="disproved",
                reason_code=(
                    f"permit.binding.{reason_version}.resource_attributes_canonical_hash_missing"
                ),
                message=(
                    f"{reason_version} canonical_payload is missing "
                    "resource_attributes_canonical_hash"
                ),
                evidence=[evidence_path, "canonical_payload.resource_attributes_canonical_hash"],
            )
        if resource_failure is not None:
            return resource_failure
        assert resource_attributes is not None
        recomputed_resource_attributes_hash = digest_or_no_canonical_form(
            canonical_resource_attributes_payload, resource_attributes
        )
        if recomputed_resource_attributes_hash != resource_attributes_canonical_hash:
            reason_version = str(version)
            return _PermitDecisionBindingFailure(
                verdict="disproved",
                reason_code=(
                    f"permit.binding.{reason_version}.resource_attributes_canonical_hash_mismatch"
                ),
                message=(
                    "canonical_payload.resource_attributes_canonical_hash does not "
                    "match resource_attributes_json"
                ),
                evidence=[
                    evidence_path,
                    "canonical_payload.resource_attributes_canonical_hash",
                    "resource_attributes_json",
                ],
            )

    spend_scope_hash = canonical_payload.get("spend_scope_hash")
    if spend_scope_hash is not None:
        if resource_failure is not None:
            return resource_failure
        assert resource_attributes is not None
        recomputed_spend_scope_hash = digest_or_no_canonical_form(
            canonical_spend_scope_payload, resource_attributes.get("spend_scope")
        )
        if recomputed_spend_scope_hash != spend_scope_hash:
            spend_reason_version = (
                str(version) if version in {"v5", "v6", "v7", "v8", "v9", "v10", "v11"} else "v3"
            )
            return _PermitDecisionBindingFailure(
                verdict="disproved",
                reason_code=(f"permit.binding.{spend_reason_version}.spend_scope_hash_mismatch"),
                message=(
                    "canonical_payload.spend_scope_hash does not match "
                    "resource_attributes_json.spend_scope"
                ),
                evidence=[
                    evidence_path,
                    "canonical_payload.spend_scope_hash",
                    "resource_attributes_json.spend_scope",
                ],
            )

    if version not in {"v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11"}:
        return None

    delegation_policy_hash = canonical_payload.get("delegation_policy_hash")
    if delegation_policy_hash is None:
        return None
    if resource_failure is not None:
        return resource_failure
    assert resource_attributes is not None
    recomputed_delegation_policy_hash = canonical_delegation_policy_payload(
        resource_attributes.get("delegation_policy")
    )
    if recomputed_delegation_policy_hash != delegation_policy_hash:
        delegation_reason_version = (
            str(version) if version in {"v5", "v6", "v7", "v8", "v9", "v10", "v11"} else "v4"
        )
        return _PermitDecisionBindingFailure(
            verdict="disproved",
            reason_code=(
                f"permit.binding.{delegation_reason_version}.delegation_policy_hash_mismatch"
            ),
            message=(
                "canonical_payload.delegation_policy_hash does not match "
                "resource_attributes_json.delegation_policy"
            ),
            evidence=[
                evidence_path,
                "canonical_payload.delegation_policy_hash",
                "resource_attributes_json.delegation_policy",
            ],
        )
    return None


def _adjudicate_permit_decision_v1(
    *,
    export_document: dict[str, Any],
    key_manifest_source: str | None,
    expected_public_key: str | None = None,
) -> ClaimVerdict:
    evidence, evidence_path = _find_permit_decision_evidence(export_document)
    if evidence is None:
        return _permit_claim(
            PERMIT_DECISION_CLAIM_NAME,
            subject_type="permit_decision",
            subject_id=None,
            verdict="insufficient_evidence",
            reason_code="PERMIT_DECISION_EVIDENCE_MISSING",
            message="permit decision binding evidence is absent",
            evidence=[evidence_path],
        )

    canonical_payload = evidence.get("canonical_payload")
    permit_id = (
        canonical_payload.get("permit_id")
        if isinstance(canonical_payload, dict)
        and isinstance(canonical_payload.get("permit_id"), str)
        else None
    )
    schema_error = _permit_decision_schema_error(evidence)
    if schema_error is not None:
        verdict = (
            "unverifiable_scope"
            if "binding_version" in schema_error
            else "insufficient_evidence"
            if "missing" in schema_error or "must be a non-empty" in schema_error
            else "disproved"
        )
        reason = (
            "PERMIT_DECISION_UNSUPPORTED_BINDING_VERSION"
            if "binding_version" in schema_error
            else "PERMIT_DECISION_EVIDENCE_MISSING"
            if verdict == "insufficient_evidence"
            else "PERMIT_DECISION_SCHEMA_INVALID"
        )
        return _permit_claim(
            PERMIT_DECISION_CLAIM_NAME,
            subject_type="permit_decision",
            subject_id=permit_id,
            verdict=verdict,
            reason_code=reason,
            message=schema_error,
            evidence=[evidence_path],
        )
    assert isinstance(canonical_payload, dict)

    canonical_hash = str(evidence["binding_canonical_hash"])
    recomputed = _compute_canonical_binding_hash(canonical_payload)
    if recomputed != canonical_hash:
        return _permit_claim(
            PERMIT_DECISION_CLAIM_NAME,
            subject_type="permit_decision",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_DECISION_CANONICAL_HASH_MISMATCH",
            message="binding_canonical_hash does not match the canonical payload",
            evidence=[evidence_path, "canonical_payload"],
        )

    binding_failure, wire_body_boundary = _permit_decision_binding_recompute(
        evidence=evidence,
        canonical_payload=canonical_payload,
        evidence_path=evidence_path,
    )
    if binding_failure is not None:
        return _permit_claim(
            PERMIT_DECISION_CLAIM_NAME,
            subject_type="permit_decision",
            subject_id=permit_id,
            verdict=binding_failure.verdict,
            reason_code=binding_failure.reason_code,
            message=binding_failure.message,
            evidence=binding_failure.evidence,
        )

    for duplicated_field in _PERMIT_DECISION_ENVELOPE_PAYLOAD_DUPLICATES:
        envelope_value = evidence.get(duplicated_field)
        if envelope_value is None:
            continue
        if envelope_value != canonical_payload.get(duplicated_field):
            return _permit_claim(
                PERMIT_DECISION_CLAIM_NAME,
                subject_type="permit_decision",
                subject_id=permit_id,
                verdict="disproved",
                reason_code="PERMIT_DECISION_CANONICAL_PAYLOAD_MISMATCH",
                message=(
                    f"unsigned envelope {duplicated_field} does not match signed "
                    f"canonical_payload.{duplicated_field}"
                ),
                evidence=[evidence_path, f"canonical_payload.{duplicated_field}"],
                # This runs before signature verification, so the signature state is
                # unknown here. Record only what was actually determined: a relying
                # party must not read this verdict as "the cryptography failed".
                epistemic_state={"envelope_payload_agreement": "contradicted"},
            )

    expected_decision = evidence.get("expected_decision")
    if isinstance(expected_decision, str) and expected_decision != canonical_payload.get(
        "decision"
    ):
        return _permit_claim(
            PERMIT_DECISION_CLAIM_NAME,
            subject_type="permit_decision",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_DECISION_CANONICAL_PAYLOAD_MISMATCH",
            message="canonical_payload.decision does not match the requested decision evidence",
            evidence=[evidence_path, "canonical_payload.decision"],
        )

    signing_time = _parse_iso_or_none(canonical_payload.get("issued_at"))
    trusted_pub, _trust_source, err = _resolve_trust_key(
        artifact_pub=None,
        artifact_key_id=str(canonical_payload["binding_key_id"]),
        purpose=PERMIT_BINDING_SIGNING_PURPOSE,
        expected_public_key=expected_public_key,
        public_key_url=None,
        key_manifest_source=key_manifest_source,
        signing_time=signing_time,
    )
    if err is not None or trusted_pub is None:
        reason = (
            "PERMIT_DECISION_UNTRUSTED_KEY"
            if "not found" in str(err) or "contains no entry" in str(err)
            else "PERMIT_DECISION_TRUST_ROOT_UNRESOLVABLE"
        )
        return _permit_claim(
            PERMIT_DECISION_CLAIM_NAME,
            subject_type="permit_decision",
            subject_id=permit_id,
            verdict="insufficient_evidence",
            reason_code=reason,
            message=str(err or "permit-binding key could not be resolved"),
            evidence=[evidence_path, "trust_root"],
        )
    try:
        actual_key_id = _binding_key_id_from_public_key(trusted_pub)
    except Exception as exc:
        return _permit_claim(
            PERMIT_DECISION_CLAIM_NAME,
            subject_type="permit_decision",
            subject_id=permit_id,
            verdict="insufficient_evidence",
            reason_code="PERMIT_DECISION_TRUST_ROOT_UNRESOLVABLE",
            message=f"trusted permit-binding key is malformed: {exc}",
            evidence=[evidence_path, "trust_root"],
        )
    if actual_key_id != canonical_payload["binding_key_id"]:
        return _permit_claim(
            PERMIT_DECISION_CLAIM_NAME,
            subject_type="permit_decision",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_DECISION_KEY_ID_MISMATCH",
            message="canonical payload binding_key_id does not match the trusted public key",
            evidence=[evidence_path, "trust_root"],
        )
    if not _verify_ed25519(
        trusted_pub,
        canonical_hash.encode("utf-8"),
        str(evidence["binding_signature"]),
    ):
        return _permit_claim(
            PERMIT_DECISION_CLAIM_NAME,
            subject_type="permit_decision",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_DECISION_SIGNATURE_INVALID",
            message="permit decision signature does not verify over the canonical hash",
            evidence=[evidence_path, "binding_signature"],
        )
    # Only now is the signed reason trustworthy. The unsigned receipt block may
    # restate standing-approval coverage, but it can never add coverage the
    # signed reason lacks or disagree with what a v8 binding signs.
    try:
        standing_receipt = _standing_approval.check_against_signed(
            canonical_payload, export_document
        )
    except _standing_approval.StandingApprovalError as exc:
        return _permit_claim(
            PERMIT_DECISION_CLAIM_NAME,
            subject_type="permit_decision",
            subject_id=permit_id,
            verdict="disproved",
            reason_code=exc.reason_code,
            message=exc.message,
            evidence=[evidence_path, *exc.evidence],
        )
    binding_message = "permit decision canonical hash and signature are supported"
    constraints = canonical_payload.get("constraints")
    context = constraints.get("decision_context") if isinstance(constraints, dict) else None
    if context is not None:
        from keel_verifier.decision_context import present_context

        binding_message += ". Issuer statement: " + present_context(context)
    elif (
        canonical_payload.get("binding_version") in FIXED_FIELD_BINDING_VERSIONS
        and canonical_payload["decision_context"] is not None
    ):
        from keel_verifier.decision_context import present_context_v2

        binding_message += ". Decision context: " + " ".join(
            present_context_v2(canonical_payload["decision_context"])
        )
    if canonical_payload.get("binding_version") == "v11":
        binding_message += (
            ". Keel signed that it recorded this decision with a replay receipt. "
            "This check does not look for the receipt"
        )
    # Managed MCP classification basis (keel.mcp_classification_basis.v1),
    # signed inside the Permit constraints. Strict per-artifact version
    # interpretation: an unknown version is refused, never reinterpreted.
    basis_block = _classification_basis.block_from_constraints(
        canonical_payload.get("constraints")
    )
    if basis_block is not None:
        try:
            _classification_basis.adjudicate(basis_block)
        except _classification_basis.ClassificationBasisError as exc:
            return _permit_claim(
                PERMIT_DECISION_CLAIM_NAME,
                subject_type="permit_decision",
                subject_id=permit_id,
                verdict=exc.verdict,
                reason_code=exc.reason_code,
                message=exc.message,
                evidence=[
                    evidence_path,
                    f"canonical_payload.constraints.{_classification_basis.CONSTRAINT_KEY}",
                ],
            )
    if _standing_approval.is_covered_reason(canonical_payload.get("reason")):
        statement = _standing_approval.coverage_statement(
            receipt=standing_receipt,
            signed_version_id=(
                str(canonical_payload.get("standing_approval_version_id"))
                if canonical_payload.get("binding_version")
                == _standing_approval.STANDING_APPROVAL_BINDING_VERSION
                else None
            ),
        )
        claim = _permit_claim(
            PERMIT_DECISION_CLAIM_NAME,
            subject_type="permit_decision",
            subject_id=permit_id,
            verdict="supported",
            reason_code="PERMIT_DECISION_SUPPORTED",
            message=(
                f"{binding_message}; {statement}"
            ),
            evidence=[
                evidence_path,
                "trust_root",
                "canonical_payload.reason",
                *(
                    ["permit_receipt.standing_approval"]
                    if standing_receipt is not None
                    else []
                ),
            ],
        )
        # Setting does_not_establish replaces the registry default, so keep
        # the registry's entries and add the coverage boundary to them.
        registry_boundary = list(
            load_claim_registry().claim(PERMIT_DECISION_CLAIM_NAME).does_not_establish
        )
        return _with_permit_decision_boundary(
            replace(
                claim,
                does_not_establish=[
                    *registry_boundary,
                    *(
                        value
                        for value in _standing_approval.does_not_establish(
                            canonical_payload, standing_receipt
                        )
                        if value not in registry_boundary
                    ),
                ],
            ),
            wire_body_boundary,
        )
    return _with_permit_decision_boundary(
        _permit_claim(
            PERMIT_DECISION_CLAIM_NAME,
            subject_type="permit_decision",
            subject_id=permit_id,
            verdict="supported",
            reason_code="PERMIT_DECISION_SUPPORTED",
            message=binding_message,
            evidence=[evidence_path, "trust_root"],
        ),
        wire_body_boundary,
    )


def _with_permit_decision_boundary(
    claim: ClaimVerdict,
    boundary: list[str],
) -> ClaimVerdict:
    """Add ``does_not_establish`` statements, keeping the registry's own."""

    if not boundary:
        return claim
    existing = (
        list(claim.does_not_establish)
        if claim.does_not_establish is not None
        else list(
            load_claim_registry().claim(PERMIT_DECISION_CLAIM_NAME).does_not_establish
        )
    )
    return replace(
        claim,
        does_not_establish=[
            *existing,
            *(value for value in boundary if value not in existing),
        ],
    )


def _adjudicate_permit_review_transition_v1(
    *,
    export_document: dict[str, Any],
    key_manifest_source: str | None,
) -> ClaimVerdict:
    transition = export_document.get("review_transition")
    evidence_path = "export.review_transition"
    permit_decision = export_document.get("permit_decision")
    canonical_payload = (
        permit_decision.get("canonical_payload")
        if isinstance(permit_decision, dict)
        else None
    )
    signed_event = (
        transition.get("signed_event") if isinstance(transition, dict) else None
    )
    permit_id = (
        str(signed_event.get("permit_id") or "")
        if isinstance(signed_event, dict)
        else None
    )
    if (
        not isinstance(transition, dict)
        or transition.get("status") != "present"
        or not isinstance(signed_event, dict)
        or not isinstance(canonical_payload, dict)
    ):
        return _permit_claim(
            PERMIT_REVIEW_TRANSITION_CLAIM_NAME,
            subject_type="permit_review_transition",
            subject_id=permit_id,
            verdict="insufficient_evidence",
            reason_code="PERMIT_REVIEW_TRANSITION_MISSING",
            message="signed human-review transition evidence is absent",
            evidence=[evidence_path],
        )

    signed_fields = (
        "event_type",
        "permit_id",
        "project_id",
        "decision_at",
        "actor_id",
        "actor_kind",
        "from_decision",
        "from_status",
        "to_decision",
        "to_status",
    )
    if set(signed_event) != {*signed_fields, "signature"}:
        return _permit_claim(
            PERMIT_REVIEW_TRANSITION_CLAIM_NAME,
            subject_type="permit_review_transition",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVIEW_TRANSITION_SCHEMA_INVALID",
            message="signed human-review transition has an invalid shape",
            evidence=[evidence_path],
        )
    unsigned = {key: signed_event[key] for key in signed_fields}
    canonical_hash = hashlib.sha256(
        json.dumps(
            unsigned,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    if transition.get("canonical_hash") != canonical_hash:
        return _permit_claim(
            PERMIT_REVIEW_TRANSITION_CLAIM_NAME,
            subject_type="permit_review_transition",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVIEW_TRANSITION_HASH_MISMATCH",
            message="human-review transition canonical hash does not match",
            evidence=[evidence_path],
        )

    key_id = canonical_payload.get("binding_key_id")
    signing_time = _parse_iso_or_none(signed_event.get("decision_at"))
    trusted_pub = None
    err = "review transition requires a binding key and valid decision_at"
    if key_manifest_source is not None and isinstance(key_id, str) and signing_time is not None:
        try:
            trusted_pub, err = _select_pinned_trust_key(
                _load_key_manifest(key_manifest_source),
                key_id=key_id,
                purpose=PERMIT_BINDING_SIGNING_PURPOSE,
                signing_time=signing_time,
            )
        except Exception as exc:
            err = f"could not load review transition trust root: {exc}"
    if err is not None or trusted_pub is None:
        return _permit_claim(
            PERMIT_REVIEW_TRANSITION_CLAIM_NAME,
            subject_type="permit_review_transition",
            subject_id=permit_id,
            verdict="insufficient_evidence",
            reason_code="PERMIT_REVIEW_TRANSITION_TRUST_ROOT_UNRESOLVABLE",
            message=str(err or "human-review transition key could not be resolved"),
            evidence=[evidence_path, "trust_root"],
        )
    if not _verify_ed25519(
        trusted_pub,
        canonical_hash.encode("utf-8"),
        str(signed_event["signature"]),
    ):
        return _permit_claim(
            PERMIT_REVIEW_TRANSITION_CLAIM_NAME,
            subject_type="permit_review_transition",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVIEW_TRANSITION_SIGNATURE_INVALID",
            message="human-review transition signature does not verify",
            evidence=[evidence_path, "signature"],
        )
    return _permit_claim(
        PERMIT_REVIEW_TRANSITION_CLAIM_NAME,
        subject_type="permit_review_transition",
        subject_id=permit_id,
        verdict="supported",
        reason_code="PERMIT_REVIEW_TRANSITION_SUPPORTED",
        message="human-review transition signature is supported",
        evidence=[evidence_path, "trust_root"],
    )
