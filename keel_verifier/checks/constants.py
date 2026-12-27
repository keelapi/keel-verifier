"""Values shared by several checks: versions, schema names, outcomes and paths."""

from __future__ import annotations

import contextvars
import re
from pathlib import Path


# The installed ``keel_verifier`` folder, which holds ``data/`` and ``keys/``.
PACKAGE_ROOT = Path(__file__).resolve().parent.parent


CACHED_TRUST_ROOT_PATH = Path.home() / ".keel-verifier" / "trust-root.json"
# A caller-supplied trust root (``--trust-root``) that replaces the bundled Keel
# trust root for this run: it pins the signer of a signed key list and is itself
# the key source when no key list is given.
_SIGNED_KEY_MANIFEST_TRUST_ROOT: contextvars.ContextVar[str | None] = (
    contextvars.ContextVar("signed_key_manifest_trust_root", default=None)
)
# ``--unauthenticated-key-list``: the caller asked to check against a list that
# nothing vouches for. No result of such a run is ever reported as verified.
_UNAUTHENTICATED_KEY_LIST: contextvars.ContextVar[str | None] = (
    contextvars.ContextVar("unauthenticated_key_list", default=None)
)
UNAUTHENTICATED_KEY_LIST_TRUST_SOURCE = "UNAUTHENTICATED KEY LIST"
UNAUTHENTICATED_KEY_LIST_WARNING = (
    "nothing vouches for the key list given with --unauthenticated-key-list, and "
    "anyone can make one: this does not show that Keel signed anything"
)
KEELAPI_CHECKPOINT_PUBLIC_KEY_URL = "https://api.keelapi.com/v1/integrity/checkpoint-public-key"
GITHUB_TRUST_ROOT_URL = (
    "https://raw.githubusercontent.com/keelapi/keel-verifier/main/"
    "keel_verifier/data/trust_root.json"
)
SELF_ATTESTING_BUNDLE_SCHEMA_VERSION = "keel.evidence_bundle/v1"
# v2 is byte-identical in shape to v1 and differs only in what it obliges a
# verifier to do: the body declares a profile that MUST be adjudicated, and a
# verifier that does not recognise it must fail closed rather than report the
# envelope alone as verified. Emitting co-signature evidence under v2 is what
# makes an older CLI refuse the file instead of returning a bare green.
SELF_ATTESTING_BUNDLE_SCHEMA_VERSION_V2 = "keel.evidence_bundle/v2"
SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS = frozenset(
    {
        SELF_ATTESTING_BUNDLE_SCHEMA_VERSION,
        SELF_ATTESTING_BUNDLE_SCHEMA_VERSION_V2,
    }
)
QUOTA_RESERVATION_LINKAGE_CLAIM_NAME = "quota.reservation_linkage.v1"
BUDGET_PARTITION_LEDGER_V2_CLAIM_NAME = "budget.partition_ledger.v2"


UNTRUSTED_BUNDLE_SIGNER_TRUST_SOURCE = (
    "untrusted signer (embedded public_key is not anchored to a trusted key)"
)
WALK_UNKNOWN_CHAIN_FORMAT = "WALK_UNKNOWN_CHAIN_FORMAT"
WALK_CLOSURE_SIGNATURE_INVALID = "WALK_CLOSURE_SIGNATURE_INVALID"
WALK_CLOSURE_DIGEST_MISMATCH = "WALK_CLOSURE_DIGEST_MISMATCH"
WALK_CLOSURE_DIGEST_MISSING = "WALK_CLOSURE_DIGEST_MISSING"
WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH = "WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH"
WALK_CHECKPOINT_INVALID = "WALK_CHECKPOINT_INVALID"
WALK_END_NOT_CONFIRMED = "WALK_END_NOT_CONFIRMED"
WALK_LIMIT_PAYLOADS = (
    "that event payloads are unchanged: the chain hashes cover each event's id, type, resource, "
    "outcome, severity, time and position, not its payload"
)
WALK_LIMIT_END = (
    "that no later events are missing: the walk cannot see where the chain really ends. Give a "
    "checkpoint with --checkpoint to compare the end"
)
WORKFLOW_EVIDENCE_SCHEMA_INVALID = "WORKFLOW_EVIDENCE_SCHEMA_INVALID"
WORKFLOW_SIGNATURE_INVALID = "WORKFLOW_SIGNATURE_INVALID"
WORKFLOW_AMENDMENT_ORDER_INVALID = "WORKFLOW_AMENDMENT_ORDER_INVALID"
WORKFLOW_EFFECTIVE_INTENT_HASH_MISMATCH = "WORKFLOW_EFFECTIVE_INTENT_HASH_MISMATCH"
INCIDENT_MANIFEST_SCHEMA_INVALID = "INCIDENT_MANIFEST_SCHEMA_INVALID"
INCIDENT_UNKNOWN_MANIFEST_VERSION = "INCIDENT_UNKNOWN_MANIFEST_VERSION"

PERMIT_BINDING_SIGNING_PURPOSE = "permit_binding_signing"
PERMIT_BOUNDED_USE_SIGNING_PURPOSE = "permit_bounded_use_signing"
DELEGATE_CHILD_LINKAGE_SIGNING_PURPOSE = "delegate_child_linkage_signing"
EVIDENCE_SCHEMA = "keel.evidence/v1"
WORKFLOW_EVIDENCE_SCHEMA = "keel.workflow_evidence/v1"
LEGACY_VANTA_WORKFLOW_EVIDENCE_SCHEMA = "keel.vanta.workflow_evidence/v1"
WORKFLOW_EVIDENCE_SCHEMAS = frozenset(
    {WORKFLOW_EVIDENCE_SCHEMA, LEGACY_VANTA_WORKFLOW_EVIDENCE_SCHEMA}
)
INCIDENT_WORKFLOW_DECLARATIONS_SCHEMA = "keel.workflow_declarations/v1"
INCIDENT_WORKFLOW_AMENDMENTS_SCHEMA = "keel.workflow_amendments/v1"
CLOSURE_STATUS_CLOSED = "closed"
CLOSURE_STATUS_MISSING_CLOSURE = "missing_closure"
PERMIT_DECISION_CLAIM_NAME = "permit.decision.v1"
PERMIT_REVIEW_TRANSITION_CLAIM_NAME = "permit.review_transition.v1"
PERMIT_REVOKED_CLAIM_NAME = "permit.revoked.v1"
PERMIT_DISPATCH_ABSENCE_CLAIM_NAME = "permit.dispatch_absence_after_revocation.v1"
PERMIT_AUTHORITY_CHAIN_CLAIM_NAME = "permit.authority_chain.v1"
AUTHORITY_REVOCATION_TEMPORAL_CLAIM_NAME = "authority.revocation_temporal.v1"
AUTHORITY_ROOT_STATUS_TEMPORAL_CLAIM_NAME = "authority.root_status_temporal.v1"
AUTHORITY_ROOT_STATUS_TEMPORAL_V2_CLAIM_NAME = "authority.root_status_temporal.v2"
AUTHORITY_EDGE_REVOCATION_CLAIM_NAME = "authority.edge_revocation.v1"
RAIL_SETTLEMENT_RECONCILED_CLAIM_NAME = "rail.settlement_reconciled.v1"
PERMIT_OPERATOR_APPROVAL_CLAIM_NAME = "permit.operator_approval.v1"
PERMIT_COUNTER_SIGNATURE_CLAIM_NAME = "permit.counter_signature.v1"
PERMIT_AUDIT_ATTESTATION_CLAIM_NAME = "permit.audit_attestation.v1"
PERMIT_CO_SIGNATURE_CLAIM_NAME = "permit.co_signature.v1"
PERMIT_CO_SIGNATURE_V2_CLAIM_NAME = "permit.co_signature.v2"
PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME = "permit.co_signature.quorum.v1"
PERMIT_CO_SIGNATURE_PROFILE_V1 = "keel.permit_co_signature/v1"
SUPPORTED_CO_SIGNATURE_PROFILES = frozenset({PERMIT_CO_SIGNATURE_PROFILE_V1})
PERMIT_OPERATOR_APPROVAL_V2_CLAIM_NAME = "permit.operator_approval.v2"
PERMIT_COUNTER_SIGNATURE_V2_CLAIM_NAME = "permit.counter_signature.v2"
PERMIT_AUDIT_ATTESTATION_V2_CLAIM_NAME = "permit.audit_attestation.v2"
PERMIT_OPERATOR_APPROVED_CLAIM_NAME = "permit.operator_approved.v1"
PERMIT_COUNTER_SIGNED_CLAIM_NAME = "permit.counter_signed.v1"
PERMIT_AUDIT_ATTESTED_CLAIM_NAME = "permit.audit_attested.v1"
KEY_STATUS_COMPLETENESS_CLAIM_NAME = "key.status.completeness.v1"
KEY_STATUS_EVENT_TYPE = "key.status.v1"
PERMIT_DECISION_ARTIFACT_TYPE = "permit_decision_binding"
DISPATCH_EGRESS_BOUND_EVENT_TYPE = "dispatch.egress_bound"
PERMIT_OPERATOR_APPROVAL_PAYLOAD_TYPE = "permit.operator_approval.v1"
PERMIT_COUNTER_SIGNATURE_PAYLOAD_TYPE = "permit.counter_signature.v1"
PERMIT_AUDIT_ATTESTATION_PAYLOAD_TYPE = "permit.audit_attestation.v1"
PERMIT_V2_OPERATOR_KEY_PURPOSES = frozenset({"permit_v2_operator", "operator", "operator_approval"})
PERMIT_V2_BUYER_KEY_PURPOSES = frozenset(
    {
        "permit_v2_buyer_principal",
        "buyer_principal",
        "counter_signature",
        "audit_attestation",
    }
)
AUTHORITY_EDGE_VERSION = "authority_edge.v1"
AUTHORITY_CHAIN_DIRECT_SUBJECT_TYPES = frozenset({"user", "service_principal", "system"})
_PERMIT_DECISION_REQUIRED_CANONICAL_FIELDS = (
    "binding_version",
    "permit_id",
    "project_id",
    "parent_permit_id",
    "decision",
    "reason",
    "provider",
    "model",
    "operation",
    "action_name",
    "request_fingerprint",
    "constraints",
    "routing",
    "policy_id",
    "policy_version",
    "policy_snapshot_hash",
    "issued_at",
    "expires_at",
    "is_dry_run",
    "binding_key_id",
    "final_request_hash",
)
_PERMIT_DECISION_V2_CANONICAL_FIELDS = (
    *_PERMIT_DECISION_REQUIRED_CANONICAL_FIELDS,
    "binding_session_id",
    "binding_session_event_hash",
    "binding_project_anchor_hash",
    "permit_chain_role",
    "inherits_from",
    "authority_delta",
)
_PERMIT_DECISION_V3_CANONICAL_FIELDS = (
    *_PERMIT_DECISION_V2_CANONICAL_FIELDS,
    "spend_scope_hash",
)
_PERMIT_DECISION_V4_CANONICAL_FIELDS = (
    *_PERMIT_DECISION_V3_CANONICAL_FIELDS,
    "delegation_policy_hash",
)
_PERMIT_DECISION_V6_CANONICAL_FIELDS = (
    *_PERMIT_DECISION_V4_CANONICAL_FIELDS,
    "resource_attributes_canonical_hash",
)
_PERMIT_DECISION_V7_CANONICAL_FIELDS = (
    *_PERMIT_DECISION_V6_CANONICAL_FIELDS,
    "authority_chain_digest",
    "quota_reservation_id",
    "subject_id",
    "subject_type",
    "account_id",
    "org_id",
)
_PERMIT_DECISION_V8_CANONICAL_FIELDS = (
    *_PERMIT_DECISION_V7_CANONICAL_FIELDS,
    "standing_approval_version_id",
    "terms_digest",
)
_PERMIT_REVOKED_ACTOR_KINDS = {"user", "service_account", "system", "api_key"}
_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")


_RECORD_HASH_V2 = "v2"

AUTHORITY_ENVELOPE_VERSION = "authority-envelope.v0"


# Recipe v2 also hashes these two. Keel has done so since 2026-05-23.
_INTEGRITY_DIGEST_V2_FIELDS = ("session_id", "caller_event_id")
EXIT_NOT_PROVEN = 2
SCOPE_PREDICATE_VERSION = "keel.scope_predicate.v1"
TSA_CHAIN_VALIDATED = "validated"
TSA_CHAIN_NOT_VALIDATED = "not_validated"
TSA_CHAIN_INVALID = "invalid"


CHECKPOINT_TSA_CHAIN_FAILED = "CHECKPOINT_TSA_CHAIN_INVALID"
