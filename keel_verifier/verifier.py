#!/usr/bin/env python3
"""Standalone Keel trust artifact verifier.

This is a self-contained verifier you can run WITHOUT cloning keel-api.
It depends only on:
    pip install cryptography

Three modes:

  1. Compliance export (manifest + payload):
       keel_verify.py export --export-file export.jsonl.gz --manifest manifest.json \\
           [--key-manifest signed-keys.json] [--trust-root root.json]
           [--key-manifest-url https://api.keelapi.com/v1/compliance/keys]
           [--expected-public-key ed25519:...]

  2. Integrity checkpoint (raw JSON downloaded from external anchor):
       keel_verify.py checkpoint \\
           --checkpoint-file checkpoint.json \\
           [--key-manifest signed-keys.json] [--trust-root root.json]
           [--key-manifest-url https://api.keelapi.com/v1/compliance/keys]
           [--expected-public-key ed25519:...] \\
           [--public-key-url https://api.keelapi.com/v1/integrity/checkpoint-public-key]

     If no explicit trust-root flag is given, the verifier uses the cached
     trust-root manifest when present, otherwise the bundled production trust
     root. Embedded public keys are used only in explicit self-attested mode.

  3. TSA receipt embedded in a checkpoint:
     Performed automatically inside ``checkpoint`` mode whenever the
     checkpoint includes a ``tsa.receipt_b64`` field. The verifier checks
     that the receipt's MessageImprint equals the checkpoint's
     composite_hash (RFC 3161 §2.4.2). The additive TSA chain verdict also
     validates release-pinned DigiCert/GlobalSign TSA chains and CRLs when
     the bundled trust material applies.

Key resolution order (when verifying signatures):

  1. ``--expected-public-key`` (explicit pin) — highest priority.
  2. ``--public-key-url`` (single-key fetch, checkpoint mode only).
  3. ``--key-manifest`` / ``--key-manifest-url`` resolved by ``key_id``. The list
     must be signed by a key that the trust root pins.
  4. ``--trust-root``, which replaces the bundled trust root for the run.
  5. Cached ``~/.keel-verifier/trust-root.json`` when available.
  6. Bundled ``keel_verifier/data/trust_root.json``.
  7. Embedded ``public_key`` in the artifact only in explicit self-attested mode.

``--unauthenticated-key-list`` checks against a list nothing vouches for. Such a
run never reports VERIFIED and never exits 0.

If the artifact carries a ``key_id`` and a key manifest is supplied, the
verifier requires the manifest to contain a matching entry with the correct
purpose. If the artifact has no ``key_id`` (legacy artifact), the manifest
must contain a single matching legacy public key for the relevant purpose;
otherwise verification fails with a clear message.

Exit codes:
  0  verified. Where part of an older artifact is not signed, the headline says so.
  1  refused: a check failed, or evidence a required check needs is missing.
  2  the signatures that are present are good, but something is not proven (an
     unsigned manifest, an unauthenticated key list), or
     the command line is not valid.
"""

# This file is the front door: the code lives in ``keel_verifier/checks/``. Names are
# imported here so that existing imports keep working, which is why some look unused.
# ruff: noqa: F401

from __future__ import annotations

import argparse
import base64
import contextlib
import contextvars
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
import uuid
import zipfile
from collections.abc import Callable, Collection, Iterable, Mapping
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass, field as dataclass_field, replace
from importlib import resources
from pathlib import Path
from typing import Any

import rfc8785

from keel_verifier.canonical.permit_binding import (
    CLOSURE_RFC8785_BINDING_VERSION,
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
    compute_canonical_binding_hash as _canonical_permit_binding_hash,
    exact_action_is_well_formed,
    nested_request_keys_outside_binding,
)
from keel_verifier import standing_approval as _standing_approval
from keel_verifier import strict_json
from keel_verifier import signature_message as _signature_message
from keel_verifier.signature_message import SignatureProblem
from keel_verifier.signed_details import (
    EXPORT_ENVELOPE_VERSION,
    EXPORT_UNAUTHENTICATED,
    WHOLE_MANIFEST_ENVELOPE_VERSION,
    SignedDetails,
    check_checkpoint_identity,
    check_export_envelope,
    signed_manifest_view,
)
from keel_verifier import classification_basis as _classification_basis
from keel_verifier.verdicts import (
    ClaimVerdict,
    VERDICT_SCHEMA_ID,
    VerificationReport,
    VerdictSubject,
    legacy_semantics,
    load_claim_registry,
    verdict_value,
    verifier_version,
)
from keel_verifier.grant_tools import read_tool_limits, tool_limits_subset
from keel_verifier.inspection import six_digit_fraction
from keel_verifier.semantics import (
    CLAIM_SEMANTICS,
    CLOSURE_FORMAT_V2_ID,
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID,
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID,
    PERMIT_DECISION_ID,
    PERMIT_REVIEW_TRANSITION_ID,
    RELEASED_ARTIFACT_HASHES,
    SemanticsDispatch,
    ResolvedSemantics,
    SCOPE_STATE_MERKLE_ID,
    SCOPE_STATE_MERKLE_HASH,
    make_permanent_allowlist,
    resolve_pack_semantics,
)
from keel_verifier.native_action import (
    check_native_action_pack,
    is_native_action_pack_document,
)
from keel_verifier.schemas.artifact_ref import ArtifactRef, parse_artifact_ref
from keel_verifier.report_render import render_human
from keel_verifier.permit_co_signature import (
    CO_SIGNATURE_EVIDENCE_MISSING,
    verify_protocol as verify_permit_co_signature_protocol,
)

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:
    print(
        "ERROR: 'cryptography' is required.  Install with: pip install cryptography",
        file=sys.stderr,
    )
    sys.exit(2)

from keel_verifier import _front_door

if _front_door.is_reload(__name__):
    _front_door.reload_checks()

from keel_verifier.checks.constants import (
    CACHED_TRUST_ROOT_PATH,
    _SIGNED_KEY_MANIFEST_TRUST_ROOT,
    _UNAUTHENTICATED_KEY_LIST,
    UNAUTHENTICATED_KEY_LIST_TRUST_SOURCE,
    UNAUTHENTICATED_KEY_LIST_WARNING,
    KEELAPI_CHECKPOINT_PUBLIC_KEY_URL,
    GITHUB_TRUST_ROOT_URL,
    SELF_ATTESTING_BUNDLE_SCHEMA_VERSION,
    SELF_ATTESTING_BUNDLE_SCHEMA_VERSION_V2,
    SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS,
    QUOTA_RESERVATION_LINKAGE_CLAIM_NAME,
    BUDGET_PARTITION_LEDGER_V2_CLAIM_NAME,
    UNTRUSTED_BUNDLE_SIGNER_TRUST_SOURCE,
    WALK_UNKNOWN_CHAIN_FORMAT,
    WALK_CLOSURE_SIGNATURE_INVALID,
    WALK_CLOSURE_DIGEST_MISMATCH,
    WALK_CLOSURE_DIGEST_MISSING,
    WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH,
    WALK_CHECKPOINT_INVALID,
    WALK_END_NOT_CONFIRMED,
    WALK_LIMIT_PAYLOADS,
    WALK_LIMIT_END,
    WORKFLOW_EVIDENCE_SCHEMA_INVALID,
    WORKFLOW_SIGNATURE_INVALID,
    WORKFLOW_AMENDMENT_ORDER_INVALID,
    WORKFLOW_EFFECTIVE_INTENT_HASH_MISMATCH,
    INCIDENT_MANIFEST_SCHEMA_INVALID,
    INCIDENT_UNKNOWN_MANIFEST_VERSION,
    PERMIT_BINDING_SIGNING_PURPOSE,
    PERMIT_BOUNDED_USE_SIGNING_PURPOSE,
    DELEGATE_CHILD_LINKAGE_SIGNING_PURPOSE,
    EVIDENCE_SCHEMA,
    WORKFLOW_EVIDENCE_SCHEMA,
    LEGACY_VANTA_WORKFLOW_EVIDENCE_SCHEMA,
    WORKFLOW_EVIDENCE_SCHEMAS,
    INCIDENT_WORKFLOW_DECLARATIONS_SCHEMA,
    INCIDENT_WORKFLOW_AMENDMENTS_SCHEMA,
    CLOSURE_STATUS_CLOSED,
    CLOSURE_STATUS_MISSING_CLOSURE,
    PERMIT_DECISION_CLAIM_NAME,
    PERMIT_REVIEW_TRANSITION_CLAIM_NAME,
    PERMIT_REVOKED_CLAIM_NAME,
    PERMIT_DISPATCH_ABSENCE_CLAIM_NAME,
    PERMIT_AUTHORITY_CHAIN_CLAIM_NAME,
    AUTHORITY_REVOCATION_TEMPORAL_CLAIM_NAME,
    AUTHORITY_ROOT_STATUS_TEMPORAL_CLAIM_NAME,
    AUTHORITY_ROOT_STATUS_TEMPORAL_V2_CLAIM_NAME,
    AUTHORITY_EDGE_REVOCATION_CLAIM_NAME,
    RAIL_SETTLEMENT_RECONCILED_CLAIM_NAME,
    PERMIT_OPERATOR_APPROVAL_CLAIM_NAME,
    PERMIT_COUNTER_SIGNATURE_CLAIM_NAME,
    PERMIT_AUDIT_ATTESTATION_CLAIM_NAME,
    PERMIT_CO_SIGNATURE_CLAIM_NAME,
    PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME,
    PERMIT_CO_SIGNATURE_PROFILE_V1,
    SUPPORTED_CO_SIGNATURE_PROFILES,
    PERMIT_OPERATOR_APPROVAL_V2_CLAIM_NAME,
    PERMIT_COUNTER_SIGNATURE_V2_CLAIM_NAME,
    PERMIT_AUDIT_ATTESTATION_V2_CLAIM_NAME,
    PERMIT_OPERATOR_APPROVED_CLAIM_NAME,
    PERMIT_COUNTER_SIGNED_CLAIM_NAME,
    PERMIT_AUDIT_ATTESTED_CLAIM_NAME,
    KEY_STATUS_COMPLETENESS_CLAIM_NAME,
    KEY_STATUS_EVENT_TYPE,
    PERMIT_DECISION_ARTIFACT_TYPE,
    DISPATCH_EGRESS_BOUND_EVENT_TYPE,
    PERMIT_OPERATOR_APPROVAL_PAYLOAD_TYPE,
    PERMIT_COUNTER_SIGNATURE_PAYLOAD_TYPE,
    PERMIT_AUDIT_ATTESTATION_PAYLOAD_TYPE,
    PERMIT_V2_OPERATOR_KEY_PURPOSES,
    PERMIT_V2_BUYER_KEY_PURPOSES,
    AUTHORITY_EDGE_VERSION,
    AUTHORITY_CHAIN_DIRECT_SUBJECT_TYPES,
    _PERMIT_DECISION_REQUIRED_CANONICAL_FIELDS,
    _PERMIT_DECISION_V2_CANONICAL_FIELDS,
    _PERMIT_DECISION_V3_CANONICAL_FIELDS,
    _PERMIT_DECISION_V4_CANONICAL_FIELDS,
    _PERMIT_DECISION_V6_CANONICAL_FIELDS,
    _PERMIT_DECISION_V7_CANONICAL_FIELDS,
    _PERMIT_DECISION_V8_CANONICAL_FIELDS,
    _PERMIT_REVOKED_ACTOR_KINDS,
    _SHA256_HEX_RE,
    _RECORD_HASH_V2,
    AUTHORITY_ENVELOPE_VERSION,
    _INTEGRITY_DIGEST_V2_FIELDS,
    EXIT_NOT_PROVEN,
    SCOPE_PREDICATE_VERSION,
    TSA_CHAIN_VALIDATED,
    TSA_CHAIN_NOT_VALIDATED,
    TSA_CHAIN_INVALID,
    CHECKPOINT_TSA_CHAIN_FAILED,
)
from keel_verifier.checks.documents import (
    _content_hash,
    _EMAIL_RE,
    _is_self_attesting_bundle,
    _parse_iso_or_none,
    _walk_fail,
    _entry_id,
    _required_str,
    _optional_str,
    _required_int,
    _optional_sequence_number,
    _decode_export_json_payload,
    _export_json_ambiguity,
    _load_export_json_document,
    _entry_payload,
    _entry_payload_any,
    _iter_export_entries,
    _string_field,
    _is_uuid_text,
    _actor_id_has_pii_shape,
    _raw_ed25519_signature_b64,
    _permit_v2_sha256_hexish,
    _permit_v2_envelope_version,
    _entry_permit_id,
    _digest_value,
    _digest_candidates,
    _prefixed_sha256,
    _hash_bytes,
    _is_hash,
    _is_nonempty_str,
    _is_uuid_str,
    _is_nonbool_int,
    _exact_keys,
    _first_present,
    _json_or_none,
)
from keel_verifier.checks.signatures import (
    _verify_ed25519,
    _digest_signature_problem,
    _public_key_fingerprint,
    _canonical_json,
    _canonical_json_bytes,
    _bundle_canonical_json_bytes,
    _compute_canonical_binding_hash,
    _binding_key_id_from_public_key,
)
from keel_verifier.checks.record_hash import (
    _parse_record_hash_timestamp,
    _compute_record_hash_v1,
    _RECORD_HASH_V2_TIMESTAMP,
    _LOWER_SHA256,
    _chain_format_version,
    _record_hash_v2_timestamp,
    _chain_format_marker,
    _compute_record_hash_v2,
    _early_record_hash_v2_problem,
    _refuse_restated_v1,
    _compute_record_hash,
    _event_payload,
    _string_or_none,
    _governance_event_integrity_material,
    _compute_governance_event_integrity_hash,
    _governance_event_integrity_material_v2,
    _compute_governance_event_integrity_hash_v2,
    _EVENT_INTEGRITY_HASHERS,
    _unstated_integrity_fields,
    _judge_event_integrity_hash,
    _compute_integrity_batch_hash,
    AmbiguousChainHeadsError,
    _CHAIN_SCOPE_RE,
    _CHAIN_HEAD_HASH_RE,
    _composite_hash,
)
from keel_verifier.checks.authority_envelope import (
    AUTHORITY_ENVELOPE_SET_FIELDS,
    AUTHORITY_ENVELOPE_FIELDS,
    AuthorityEnvelopeError,
    UnsupportedAuthorityEnvelopeVersion,
    AuthorityEnvelopeComparison,
    _normalize_authority_envelope_version,
    _ensure_supported_authority_envelope_version,
    _plain_authority_mapping,
    _canonical_authority_set,
    _parse_authority_datetime,
    _rfc3339_utc,
    canonical_authority_envelope,
    compare_authority_envelopes,
)
from keel_verifier.checks.artifact_ref import (
    LEGACY_ARTIFACT_REF_WARNING,
    LEGACY_VANTA_SCHEMA_WARNING,
    _artifact_ref_to_dict,
    _emit_legacy_artifact_ref_warning_once,
    _emit_legacy_vanta_schema_warning_once,
    _artifact_ref_from_bundle,
    _artifact_ref_from_export_data,
    _emit_legacy_artifact_ref_warning_for_path,
    _captured_check,
    _warn_legacy_split_export,
)
from keel_verifier.checks.claims import (
    RESERVATION_LINKAGE_TRUST_ORDER,
    _subject,
    _single_subject_claim,
    _merge_claims,
    _apply_semantics_to_claims,
    _semantic_failure_claims,
    _report_diagnostics,
    _missing_required_claim,
    _reservation_linkage_grade_satisfies,
    _minimum_grade_failure_claims,
    _enforce_required_claims,
    _permit_claim,
)


DEFAULT_TRUST_ROOT_PATH = Path(__file__).resolve().parent / "data" / "trust_root.json"
# Key material this process already authenticated and wrote to a temporary file.
_AUTHENTICATED_KEY_SNAPSHOT: contextvars.ContextVar[str | None] = (
    contextvars.ContextVar("authenticated_key_snapshot", default=None)
)
USER_TRUST_ROOT_TRUST_SOURCE = "trust root you supplied"


@contextlib.contextmanager
def _key_source_context(var: contextvars.ContextVar[str | None], source: str | Path | None):
    if not source:
        yield
        return
    token = var.set(str(source))
    try:
        yield
    finally:
        var.reset(token)


def _signed_key_manifest_trust_root(source: str | Path | None):
    return _key_source_context(_SIGNED_KEY_MANIFEST_TRUST_ROOT, source)


def _authenticated_key_snapshot(source: str | Path | None):
    return _key_source_context(_AUTHENTICATED_KEY_SNAPSHOT, source)


def _unauthenticated_key_list(source: str | Path | None):
    return _key_source_context(_UNAUTHENTICATED_KEY_LIST, source)


@contextlib.contextmanager
def _key_source_options(args: argparse.Namespace):
    """Apply ``--trust-root`` and ``--unauthenticated-key-list`` to one run."""

    with (
        _signed_key_manifest_trust_root(getattr(args, "trust_root", None)),
        _unauthenticated_key_list(getattr(args, "unauthenticated_key_list", None)),
    ):
        yield


VOICE_ATTESTATION_ARTIFACT_SCHEMA = "keel.voice.attestation.phase_a"
VOICE_ATTESTATION_ARTIFACT_VERSION_BY_SCHEMA = {
    1: "1.0.0",
    3: "1.2.0",
    4: "1.3.0",
}
SUPPORTED_VOICE_ATTESTATION_SCHEMA_VERSIONS = frozenset(
    VOICE_ATTESTATION_ARTIFACT_VERSION_BY_SCHEMA
)
VOICE_ATTESTATION_CANONICALIZATION_PROFILE = "keel.canonical_json.attestation_artifact.v1"
VOICE_ATTESTATION_CHAIN_GENESIS_HASH = (
    "sha256:" + hashlib.sha256(b"keel-voice-session-artifact-chain-genesis-v1").hexdigest()
)
_VOICE_ATTESTATION_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
KEELAPI_COMPLIANCE_KEYS_URL = "https://api.keelapi.com/v1/compliance/keys"
REFRESH_KEYS_SOURCES: tuple[tuple[str, str, str], ...] = (
    # (slug, display_name, url)
    ("api", "Keel API", KEELAPI_COMPLIANCE_KEYS_URL),
    ("github", "GitHub", GITHUB_TRUST_ROOT_URL),
)
BUDGET_PARTITION_LEDGER_CLAIM_NAME = "budget.partition_ledger.v1"


@dataclass(frozen=True)
class BundleTrustContext:
    bundle_valid: bool
    signature_valid: bool
    anchor_present: bool
    anchor_kind: str | None
    anchor_hash: str | None
    tsa_receipts_present: bool
    tsa_imprint_status: str
    artifact_ref_digest_valid: bool
    signer_trust_source: str = ""


def _bundle_signer_untrusted(claims: Collection[ClaimVerdict]) -> bool:
    return any(claim.reason_code == "BUNDLE_SIGNER_UNTRUSTED" for claim in claims)


@dataclass(frozen=True)
class BundleSignerTrust:
    """Trust inputs that authenticate a self-attesting bundle's outer signer.

    The envelope's embedded ``public_key`` is accepted only when it equals the
    key resolved from one of these sources, or when ``self_attested`` is set.
    """

    expected_public_key: str | None = None
    public_key_url: str | None = None
    key_manifest_source: str | None = None
    self_attested: bool = False


WALK_RECORD_HASH_MISMATCH = "WALK_RECORD_HASH_MISMATCH"
WALK_PREV_HASH_DISCONTINUITY = "WALK_PREV_HASH_DISCONTINUITY"
WALK_SEQUENCE_INVERSION = "WALK_SEQUENCE_INVERSION"
WALK_UNKNOWN_CLOSURE_FORMAT = "WALK_UNKNOWN_CLOSURE_FORMAT"
WALK_NO_CHAIN_ENTRIES = "WALK_NO_CHAIN_ENTRIES"
WALK_CHECKPOINT_MISMATCH = "WALK_CHECKPOINT_MISMATCH"
CLOSURE_NO_CHAIN_ENTRIES = "CLOSURE_NO_CHAIN_ENTRIES"
_NO_CHAIN_ENTRIES_MARKER = "bundle has no chain entries"
_PERMIT_EXACT_CHILD_TRUST_PURPOSE_ALIASES = {
    # Bounded-use transitions are runtime child evidence issued by the same
    # Keel Permit-binding authority. The artifact's version and signature
    # profile domain-separate the signed payload; the trust root intentionally
    # continues to publish the underlying authority as permit_binding_signing.
    PERMIT_BOUNDED_USE_SIGNING_PURPOSE: PERMIT_BINDING_SIGNING_PURPOSE,
    DELEGATE_CHILD_LINKAGE_SIGNING_PURPOSE: PERMIT_BINDING_SIGNING_PURPOSE,
}
WORKFLOW_DECLARATION_BINDING_VERSION = "workflow_declaration.v1"
WORKFLOW_AMENDMENT_BINDING_VERSION = "workflow_amendment.v1"
LEGACY_VANTA_EVIDENCE_SCHEMA = "keel.vanta.evidence/v1"
INCIDENT_V2_REQUIRED_FILES = {
    "admin_actions.jsonl": "keel.admin_actions/v1",
    "bracket_checkpoints.json": "keel.bracket_checkpoints/v1",
    "governance_events.jsonl": "keel.governance_events/v1",
    "incident_metadata.json": "keel.incident_metadata/v1",
    "permits.jsonl": "keel.permits/v1",
    "workflow_declarations.jsonl": "keel.workflow_declarations/v1",
    "workflow_amendments.jsonl": "keel.workflow_amendments/v1",
    "mcp_tool_decisions.jsonl": "keel.mcp_tool_decisions/v1",
}
DISPATCH_REQUEST_DIGEST_SEMANTICS = "approved_request_body_bytes_at_dispatch_time"
PROVIDER_RESPONSE_DIGEST_SEMANTICS = "provider_bytes_received_by_keel"
CLIENT_RESPONSE_DIGEST_SEMANTICS = "response_bytes_handed_to_asgi_not_tcp_receipt"


def _warn_if_legacy_evidence_schema(schema: Any) -> None:
    if schema in {
        LEGACY_VANTA_EVIDENCE_SCHEMA,
        LEGACY_VANTA_WORKFLOW_EVIDENCE_SCHEMA,
    }:
        _emit_legacy_vanta_schema_warning_once()


def _is_workflow_evidence_schema(schema: Any) -> bool:
    if schema == LEGACY_VANTA_WORKFLOW_EVIDENCE_SCHEMA:
        _emit_legacy_vanta_schema_warning_once()
        return True
    return schema == WORKFLOW_EVIDENCE_SCHEMA


_SIGNED_CLOSURE_V1_REQUIRED_KEYS = (
    "binding_version",
    "permit_id",
    "execution_id",
    "correlation_id",
    "provider",
    "model",
    "provider_response_digest_v1",
    "client_response_digest_v1",
    "closure_status",
    "status_code",
    "provider_response_id",
    "provider_response_digest_semantics",
    "client_response_digest_semantics",
    "request_created_at",
    "started_at",
    "completed_at",
    "provider_response_received_at",
    "client_response_delivered_at",
    "closure_signed_at",
    "binding_key_id",
)
_SIGNED_CLOSURE_V1_OPTIONAL_KEYS = ("usage_reported_at",)
_SIGNED_CLOSURE_V2_REQUIRED_KEYS = (
    "binding_version",
    "permit_id",
    "execution_id",
    "correlation_id",
    "provider",
    "model",
    "dispatch_request_digest_v1",
    "provider_response_digest_v1",
    "client_response_digest_v1",
    "closure_status",
    "status_code",
    "provider_response_id",
    "dispatch_request_digest_semantics",
    "provider_response_digest_semantics",
    "client_response_digest_semantics",
    "request_created_at",
    "started_at",
    "completed_at",
    "provider_response_received_at",
    "client_response_delivered_at",
    "closure_signed_at",
    "binding_key_id",
)
_SIGNED_CLOSURE_V2_OPTIONAL_KEYS = ("usage_reported_at",)
PERMIT_EXACT_ACTION_CLAIM_NAME = "permit.exact_action.v1"
KEY_STATUS_MANIFEST_TYPE = "permit_v2.key_status_manifest.v1"
KEY_STATUS_MANIFEST_CANONICALIZATION_PROFILE = "keel.canonical_json.payload.v1"
KEY_STATUS_MANIFEST_SCOPES = (
    "operator",
    "buyer_principal",
    "mcp_server",
    "provider_principal",
    "co_signer",
)
LEGACY_KEY_STATUS_MANIFEST_SCOPES = KEY_STATUS_MANIFEST_SCOPES[:-1]
KEY_STATUS_MANIFEST_SIGNED_FIELDS = (
    "manifest_type",
    "canonicalization_profile",
    "computed_at",
    "account_id",
    "key_scopes",
    "keys",
    "signer",
)
KEY_STATUS_MANIFEST_FIELDS = (
    *KEY_STATUS_MANIFEST_SIGNED_FIELDS,
    "manifest_hash",
    "signature",
)
KEY_STATUS_COMPLETENESS_PREDICATE = {
    "version": "keel.scope_predicate.v1",
    "operator": "and",
    "equals": {"event_type": KEY_STATUS_EVENT_TYPE},
    "ranges": {},
}
PERMIT_DECISION_ARTIFACT_VERSION = "permit.decision.v1"
PERMIT_REVOKED_EVENT_TYPE = "permit.revoked"
PERMIT_V2_FORMAT_VERSION = "v2"
PERMIT_OPERATOR_APPROVAL_SLOT = "operator_approval"
PERMIT_COUNTER_SIGNATURE_SLOT = "counter_signature"
PERMIT_AUDIT_ATTESTATION_SLOT = "audit_attestation"
PERMIT_V2_SIGNATURE_SLOTS = (
    "signature",
    PERMIT_OPERATOR_APPROVAL_SLOT,
    PERMIT_COUNTER_SIGNATURE_SLOT,
    PERMIT_AUDIT_ATTESTATION_SLOT,
    "provider_attestation",
)
PERMIT_COUNTER_SIGNATURE_EXECUTION_INTENT_PAYLOAD_TYPE = (
    "permit.counter_signature.execution_intent.v1"
)
AUTHORITY_CHAIN_VERSION = "authority_chain.v1"
AUTHORITY_CHAIN_SUPPORTED_CODE = "AUTHORITY_CHAIN_SUPPORTED"
AUTHORITY_REVOCATION_TEMPORAL_SUPPORTED_CODE = "AUTHORITY_REVOCATION_TEMPORAL_SUPPORTED"
AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED_CODE = "AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED"
AUTHORITY_EDGE_REVOCATION_SUPPORTED_CODE = "AUTHORITY_EDGE_REVOCATION_SUPPORTED"
RAIL_SETTLEMENT_RECONCILED_SUPPORTED_CODE = "RAIL_SETTLEMENT_RECONCILED_SUPPORTED"
AUTHORITY_CHAIN_CONSTRAINT_KEYS = frozenset(
    {
        "requires_human_approval",
        "max_recipients",
        "max_item_amount_usd_micros",
        "allow_domains",
        "deny_external_domains",
        "allowed_hours",
        "purpose",
        "tools",
    }
)
AUTHORITY_CHAIN_AGENT_SUBJECT_TYPE = "agent"
AUTHORITY_CHAIN_CODE_VERDICTS = {
    "authority_chain.typed_absence": "unverifiable_scope",
    "authority_chain.evidence_incomplete": "insufficient_evidence",
    "authority_chain.edge_digest_mismatch": "disproved",
    "authority_chain.edge_signature_invalid": "disproved",
    "authority_chain.signing_key_not_valid_at_signed_at": "disproved",
    "authority_chain.unknown_constraint_key": "disproved",
    "authority_chain.chain_digest_mismatch": "disproved",
    "authority_chain.leaf_subject_mismatch": "disproved",
    "authority_chain.root_anchor_invalid": "disproved",
    "authority_chain.parent_edge_digest_broken": "disproved",
    "authority_chain.cycle_detected": "disproved",
    "authority_chain.broadened_verbs": "disproved",
    "authority_chain.broadened_classes": "disproved",
    "authority_chain.broadened_resources": "disproved",
    "authority_chain.broadened_data_classes": "disproved",
    "authority_chain.constraint_not_stricter": "disproved",
    "authority_chain.budget_parent_envelope_mismatch": "disproved",
    "authority_chain.budget_exceeds_parent": "disproved",
    "authority_chain.remaining_depth_not_strict": "disproved",
    "authority_chain.max_children_exceeds_parent": "disproved",
    "authority_chain.validity_not_subset": "disproved",
    "authority_chain.expired_at_resolution": "disproved",
    "authority_chain.unmapped_action_kind": "unverifiable_scope",
    "authority_chain.action_outside_chain_scope": "disproved",
    "authority_chain.agent_without_chain": "insufficient_evidence",
}
AUTHORITY_REVOCATION_TEMPORAL_CODE_VERDICTS = {
    "authority_revocation.signed_at_at_or_after_revoked_at": "disproved",
    "authority_revocation.compromised_key_retroactive_taint": "disproved",
}
AUTHORITY_ROOT_STATUS_TEMPORAL_CODE_VERDICTS = {
    "authority_root_status.root_disabled_at_resolution": "disproved",
    "authority_root_status.root_suspended_at_resolution": "disproved",
    "authority_root_status.status_evidence_missing": "insufficient_evidence",
}
AUTHORITY_EDGE_REVOCATION_CODE_VERDICTS = {
    "authority_edge_revocation.edge_revoked_at_or_before_resolution": "disproved",
    "authority_edge_revocation.status_evidence_missing": "insufficient_evidence",
}
RAIL_SETTLEMENT_RECONCILED_CODE_VERDICTS = {
    "rail_settlement_reconciled.amount_exceeds_authority": "disproved",
    "rail_settlement_reconciled.reference_mismatch": "disproved",
    "rail_settlement_reconciled.settlement_not_successful": "disproved",
    "rail_settlement_reconciled.settlement_evidence_missing": "insufficient_evidence",
}
# Source classes for the settlement record. ``facilitator_attested`` (C1a) trusts
# the x402 facilitator's attested PAYMENT-RESPONSE — a third party distinct from
# Keel. ``chain_read`` (C1b, future) trusts an on-chain transaction receipt and is
# not yet adjudicable by this verifier; it resolves to ``unverifiable_scope``.
RAIL_SETTLEMENT_FACILITATOR_ATTESTED_SOURCE = "facilitator_attested"
RAIL_SETTLEMENT_CHAIN_READ_SOURCE = "chain_read"
RAIL_SETTLEMENT_SUPPORTED_SOURCE_CLASSES = frozenset({RAIL_SETTLEMENT_FACILITATOR_ATTESTED_SOURCE})
# The settlement-bearing rail(s) this claim adjudicates at v1. A non-settlement
# rail (e.g. stripe_mpp with no on-chain settlement) resolves to
# ``unverifiable_scope``.
RAIL_SETTLEMENT_SUPPORTED_RAILS = frozenset({"x402"})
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
_PERMIT_REVOKED_REQUIRED_FIELDS = (
    "permit_id",
    "project_id",
    "actor_id",
    "actor_kind",
    "reason_code",
    "revoked_at",
    "effective_at",
    "signature",
)
_ROOT_STATUS_REQUIRED_FIELDS = (
    "project_id",
    "root_principal_type",
    "root_principal_id",
    "actor_id",
    "actor_kind",
    "previous_status",
    "status",
    "status_changed_at",
    "effective_at",
    "last_attested_at",
    "attestation_valid_until",
    "suspension_due_at",
    "needs_reattestation_at",
    "suspended_at",
    "signature",
)
_ROOT_STATUS_PRINCIPAL_TYPES = {"user", "service_principal"}
_ROOT_STATUS_VALUES = {"active", "needs_reattestation", "suspended"}
_ROOT_STATUS_V2_VALUES = {*_ROOT_STATUS_VALUES, "disabled"}
_ROOT_STATUS_V2_SIGNED_FIELDS = (
    "project_id",
    "root_principal_type",
    "root_principal_id",
    "actor_id",
    "actor_kind",
    "previous_status",
    "status",
    "status_changed_at",
    "effective_at",
    "last_attested_at",
    "attestation_valid_until",
    "suspension_due_at",
    "needs_reattestation_at",
    "suspended_at",
    "disabled_at",
    "terminal_disable_reason_code",
    "terminal_disable_source_event_id",
)
_ROOT_STATUS_V2_REQUIRED_FIELDS = (
    *_ROOT_STATUS_V2_SIGNED_FIELDS,
    "signature",
)
# Mirror of keel-api ``key_status_signing.KEY_STATUS_SIGNED_FIELDS`` for the
# ``revoked`` variant (``compromised_at`` is the alternate timestamp slot but the
# edge-revocation claim only adjudicates ``status="revoked"`` evidence).
_EDGE_STATUS_KEY_SCOPE = "authority_edge"
_EDGE_STATUS_VALUES = {"revoked"}
_EDGE_STATUS_SIGNER_PURPOSE = PERMIT_BINDING_SIGNING_PURPOSE
_EDGE_STATUS_SIGNER_ALGORITHM = "ed25519"
_EDGE_STATUS_SIGNED_FIELDS = (
    "event_type",
    "account_id",
    "key_scope",
    "key_id",
    "status",
    "revoked_at",
    "signer",
)
_EDGE_STATUS_REQUIRED_FIELDS = (
    *_EDGE_STATUS_SIGNED_FIELDS,
    "event_hash",
    "signature",
)
_REASON_CODE_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$")
_PERMIT_V2_UTC_MICROSECOND_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")


@dataclass(frozen=True)
class PermitV2SlotSpec:
    slot_name: str
    claim_name: str
    payload_type: str
    subject_type: str
    signer_payload_field: str
    key_purposes: frozenset[str]
    invalid_code: str
    key_not_trusted_code: str
    signer_mismatch_code: str
    supported_code: str
    extra_field: str | None = None
    extra_mismatch_code: str | None = None
    requires_key_status_completeness: bool = False
    completeness_unsupported_code: str | None = None


PERMIT_V2_OPERATOR_APPROVAL_SPEC = PermitV2SlotSpec(
    slot_name=PERMIT_OPERATOR_APPROVAL_SLOT,
    claim_name=PERMIT_OPERATOR_APPROVAL_CLAIM_NAME,
    payload_type=PERMIT_OPERATOR_APPROVAL_PAYLOAD_TYPE,
    subject_type="permit_operator_approval",
    signer_payload_field="operator_id",
    key_purposes=PERMIT_V2_OPERATOR_KEY_PURPOSES,
    invalid_code="PERMIT_OPERATOR_APPROVAL_INVALID",
    key_not_trusted_code="PERMIT_OPERATOR_APPROVAL_KEY_NOT_TRUSTED",
    signer_mismatch_code="PERMIT_OPERATOR_APPROVAL_SIGNER_MISMATCH",
    supported_code="PERMIT_OPERATOR_APPROVAL_SUPPORTED",
)
PERMIT_V2_COUNTER_SIGNATURE_SPEC = PermitV2SlotSpec(
    slot_name=PERMIT_COUNTER_SIGNATURE_SLOT,
    claim_name=PERMIT_COUNTER_SIGNATURE_CLAIM_NAME,
    payload_type=PERMIT_COUNTER_SIGNATURE_PAYLOAD_TYPE,
    subject_type="permit_counter_signature",
    signer_payload_field="buyer_principal_id",
    key_purposes=PERMIT_V2_BUYER_KEY_PURPOSES,
    invalid_code="PERMIT_COUNTER_SIGNATURE_INVALID",
    key_not_trusted_code="PERMIT_COUNTER_SIGNATURE_KEY_NOT_TRUSTED",
    signer_mismatch_code="PERMIT_COUNTER_SIGNATURE_SIGNER_MISMATCH",
    supported_code="PERMIT_COUNTER_SIGNATURE_SUPPORTED",
    extra_field="execution_intent_hash",
    extra_mismatch_code="counter_signature.execution_intent_mismatch",
)
PERMIT_V2_AUDIT_ATTESTATION_SPEC = PermitV2SlotSpec(
    slot_name=PERMIT_AUDIT_ATTESTATION_SLOT,
    claim_name=PERMIT_AUDIT_ATTESTATION_CLAIM_NAME,
    payload_type=PERMIT_AUDIT_ATTESTATION_PAYLOAD_TYPE,
    subject_type="permit_audit_attestation",
    signer_payload_field="buyer_principal_id",
    key_purposes=PERMIT_V2_BUYER_KEY_PURPOSES,
    invalid_code="PERMIT_AUDIT_ATTESTATION_INVALID",
    key_not_trusted_code="PERMIT_AUDIT_ATTESTATION_KEY_NOT_TRUSTED",
    signer_mismatch_code="PERMIT_AUDIT_ATTESTATION_SIGNER_MISMATCH",
    supported_code="PERMIT_AUDIT_ATTESTATION_SUPPORTED",
    extra_field="batch_id",
    extra_mismatch_code="PERMIT_AUDIT_ATTESTATION_BATCH_MISMATCH",
)
PERMIT_V2_OPERATOR_APPROVAL_V2_SPEC = replace(
    PERMIT_V2_OPERATOR_APPROVAL_SPEC,
    claim_name=PERMIT_OPERATOR_APPROVAL_V2_CLAIM_NAME,
    requires_key_status_completeness=True,
    completeness_unsupported_code="PERMIT_OPERATOR_APPROVAL_KEY_STATUS_COMPLETENESS_UNSUPPORTED",
)
PERMIT_V2_COUNTER_SIGNATURE_V2_SPEC = replace(
    PERMIT_V2_COUNTER_SIGNATURE_SPEC,
    claim_name=PERMIT_COUNTER_SIGNATURE_V2_CLAIM_NAME,
    requires_key_status_completeness=True,
    completeness_unsupported_code="PERMIT_COUNTER_SIGNATURE_KEY_STATUS_COMPLETENESS_UNSUPPORTED",
)
PERMIT_V2_AUDIT_ATTESTATION_V2_SPEC = replace(
    PERMIT_V2_AUDIT_ATTESTATION_SPEC,
    claim_name=PERMIT_AUDIT_ATTESTATION_V2_CLAIM_NAME,
    requires_key_status_completeness=True,
    completeness_unsupported_code="PERMIT_AUDIT_ATTESTATION_KEY_STATUS_COMPLETENESS_UNSUPPORTED",
)
PERMIT_V2_LEGACY_OPERATOR_APPROVED_SPEC = replace(
    PERMIT_V2_OPERATOR_APPROVAL_SPEC,
    claim_name=PERMIT_OPERATOR_APPROVED_CLAIM_NAME,
)
PERMIT_V2_LEGACY_COUNTER_SIGNED_SPEC = replace(
    PERMIT_V2_COUNTER_SIGNATURE_SPEC,
    claim_name=PERMIT_COUNTER_SIGNED_CLAIM_NAME,
)
PERMIT_V2_LEGACY_AUDIT_ATTESTED_SPEC = replace(
    PERMIT_V2_AUDIT_ATTESTATION_SPEC,
    claim_name=PERMIT_AUDIT_ATTESTED_CLAIM_NAME,
)
PERMIT_V2_SLOT_SPECS = {
    PERMIT_OPERATOR_APPROVAL_SLOT: PERMIT_V2_OPERATOR_APPROVAL_SPEC,
    PERMIT_COUNTER_SIGNATURE_SLOT: PERMIT_V2_COUNTER_SIGNATURE_SPEC,
    PERMIT_AUDIT_ATTESTATION_SLOT: PERMIT_V2_AUDIT_ATTESTATION_SPEC,
}
PERMIT_V2_SLOT_V2_SPECS = {
    PERMIT_OPERATOR_APPROVAL_SLOT: PERMIT_V2_OPERATOR_APPROVAL_V2_SPEC,
    PERMIT_COUNTER_SIGNATURE_SLOT: PERMIT_V2_COUNTER_SIGNATURE_V2_SPEC,
    PERMIT_AUDIT_ATTESTATION_SLOT: PERMIT_V2_AUDIT_ATTESTATION_V2_SPEC,
}


_GENESIS_HASH = hashlib.sha256(b"keel-audit-chain-genesis-v1").hexdigest()
DELEGATION_DENIED_CLAIM_NAME = "permit_chain.delegation_denied_correctly.v1"


def _artifact_ref_digest_for_body(value: Any) -> str:
    return f"sha256:{hashlib.sha256(_bundle_canonical_json_bytes(value)).hexdigest()}"


def _bundle_artifact_ref_material(body: Mapping[str, Any]) -> dict[str, Any]:
    material = dict(body)
    material.pop("artifact_ref", None)
    # Bundles resolve anchors after artifact_ref issuance. The signature
    # envelope content_hash covers the final body including anchor.
    material.pop("anchor", None)
    return material


def _bundle_anchor_hash(body: Mapping[str, Any]) -> str | None:
    anchor = body.get("anchor")
    if isinstance(anchor, Mapping):
        kind = anchor.get("kind")
        if kind == "published_checkpoint":
            value = anchor.get("composite_hash")
        elif kind == "chain_head_timestamp":
            value = anchor.get("chain_head_hash")
        else:
            value = None
        return value if isinstance(value, str) and value.startswith("sha256:") else None
    composite = body.get("composite_hash")
    if isinstance(composite, str) and composite.startswith("sha256:"):
        return composite
    return None


def _parse_bundle_anchor_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _accepted_published_checkpoint_anchor(
    body: Mapping[str, Any],
) -> tuple[bool, str | None, str | None]:
    anchor = body.get("anchor")
    if not isinstance(anchor, Mapping):
        return False, None, None
    kind = anchor.get("kind")
    checkpoint_id = anchor.get("checkpoint_id")
    composite_hash = anchor.get("composite_hash")
    if (
        kind == "published_checkpoint"
        and isinstance(checkpoint_id, str)
        and bool(checkpoint_id.strip())
        and isinstance(composite_hash, str)
        and composite_hash.startswith("sha256:")
        and _parse_bundle_anchor_timestamp(anchor.get("published_at"))
    ):
        return True, kind, composite_hash
    return False, kind if isinstance(kind, str) else None, None


def _bundle_receipt_b64(receipt: Mapping[str, Any]) -> str | None:
    for field in ("receipt_b64", "tsa_response_base64"):
        value = receipt.get(field)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _bundle_receipt_label(receipt: Mapping[str, Any], index: int) -> str:
    for field in ("provider", "url", "tsa"):
        value = receipt.get(field)
        if isinstance(value, str) and value.strip():
            return value
    return f"receipt {index}"


def _self_attesting_bundle_claim(
    *,
    subject_type: str,
    subject_id: str | None,
    verdict: str,
    reason_code: str,
    message: str,
) -> ClaimVerdict:
    return _single_subject_claim(
        "evidence_bundle.self_attesting.v1",
        subject_type=subject_type,
        subject_id=subject_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=[
            "bundle.body",
            "bundle.body.artifact_ref",
            "bundle.signature_envelope",
        ],
    )


def _bundle_signer_trust_for_args(args: argparse.Namespace) -> BundleSignerTrust:
    return BundleSignerTrust(
        expected_public_key=getattr(args, "expected_public_key", None),
        key_manifest_source=_key_manifest_source_for_args(args),
        self_attested=bool(getattr(args, "self_attested", False)),
    )


def _verify_self_attesting_bundle_payload(
    bundle: Mapping[str, Any],
    *,
    signer_trust: BundleSignerTrust,
    artifact_id: str | None = None,
    check_tsa: bool = True,
) -> tuple[
    bool,
    str | None,
    dict[str, Any] | None,
    list[ClaimVerdict],
    list[str],
    BundleTrustContext | None,
]:
    diagnostics: list[str] = []
    if (
        bundle.get("schema_version")
        not in SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS
    ):
        message = "unsupported evidence bundle schema_version"
        return (
            False,
            message,
            None,
            [
                _self_attesting_bundle_claim(
                    subject_type="bundle_schema",
                    subject_id=artifact_id,
                    verdict="unverifiable_scope",
                    reason_code="BUNDLE_SCHEMA_UNSUPPORTED",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )

    body = bundle.get("body")
    envelope = bundle.get("signature_envelope")
    if not isinstance(body, dict) or not isinstance(envelope, dict):
        message = "bundle must contain object body and signature_envelope"
        return (
            False,
            message,
            None,
            [
                _self_attesting_bundle_claim(
                    subject_type="bundle_shape",
                    subject_id=artifact_id,
                    verdict="insufficient_evidence",
                    reason_code="BUNDLE_SHAPE_INVALID",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )

    artifact_ref = body.get("artifact_ref")
    if not isinstance(artifact_ref, dict) or not isinstance(artifact_ref.get("digest"), str):
        message = "body.artifact_ref.digest is missing"
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="artifact_ref",
                    subject_id=artifact_id,
                    verdict="insufficient_evidence",
                    reason_code="ARTIFACT_REF_MISSING",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )
    try:
        _bundle_canonical_json_bytes(body)
    except (ValueError, RecursionError) as exc:
        message = f"bundle body has no canonical JSON form: {exc}"
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="bundle_shape",
                    subject_id=artifact_id,
                    verdict="disproved",
                    reason_code="BUNDLE_SHAPE_INVALID",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )
    expected_artifact_digest = artifact_ref.get("digest")
    actual_artifact_digest = _artifact_ref_digest_for_body(_bundle_artifact_ref_material(body))
    if expected_artifact_digest != actual_artifact_digest:
        message = (
            "artifact_ref.digest mismatch: "
            f"expected={expected_artifact_digest} actual={actual_artifact_digest}"
        )
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="artifact_ref",
                    subject_id=str(artifact_ref.get("id") or artifact_id or ""),
                    verdict="disproved",
                    reason_code="ARTIFACT_REF_DIGEST_MISMATCH",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )

    expected_content_hash = envelope.get("content_hash")
    actual_content_hash = _content_hash(_bundle_canonical_json_bytes(body))
    if expected_content_hash != actual_content_hash:
        message = (
            f"content_hash mismatch: expected={expected_content_hash} actual={actual_content_hash}"
        )
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="signature_envelope",
                    subject_id=artifact_id,
                    verdict="disproved",
                    reason_code="BUNDLE_CONTENT_HASH_MISMATCH",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )

    public_key = envelope.get("public_key")
    signature = envelope.get("signature")
    if not isinstance(public_key, str) or not isinstance(signature, str):
        message = "signature_envelope public_key/signature missing"
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="signature_envelope",
                    subject_id=artifact_id,
                    verdict="insufficient_evidence",
                    reason_code="BUNDLE_SIGNATURE_MISSING",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )
    problem = _digest_signature_problem(
        envelope,
        name=_signature_message.EVIDENCE_BUNDLE,
        digest=actual_content_hash,
        public_key=public_key,
        signature=signature,
        signed_at=_parse_iso_or_none(body.get("generated_at") or body.get("computed_at")),
    )
    if problem is not None:
        message = problem.text("bundle signature verification failed")
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="signature_envelope",
                    subject_id=str(envelope.get("public_key_id") or artifact_id or ""),
                    verdict=problem.verdict,
                    reason_code=problem.code("BUNDLE_SIGNATURE_INVALID"),
                    message=message,
                )
            ],
            diagnostics,
            None,
        )

    # A valid signature under the embedded key only says who claims to have
    # signed. Resolve the signer through the trust root (export_signing
    # signs every bundle envelope) so a re-signed or fabricated bundle
    # cannot verify.
    key_id = envelope.get("public_key_id")
    trusted_pub, trust_source, trust_error = _resolve_trust_key(
        artifact_pub=public_key if signer_trust.self_attested else None,
        artifact_key_id=key_id if isinstance(key_id, str) and key_id else None,
        purpose="export_signing",
        expected_public_key=signer_trust.expected_public_key,
        public_key_url=signer_trust.public_key_url,
        key_manifest_source=signer_trust.key_manifest_source,
        signing_time=_parse_iso_or_none(body.get("generated_at")),
    )
    if trust_error is not None or trusted_pub is None:
        message = (
            "bundle signer is not anchored to a trusted key: "
            f"{trust_error or 'could not resolve trust root'}. "
            "Pass --key-manifest or --trust-root for a non-production Keel "
            "instance, or --self-attested to check internal consistency only."
        )
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="signature_envelope",
                    subject_id=str(key_id or artifact_id or ""),
                    verdict="insufficient_evidence",
                    reason_code="BUNDLE_SIGNER_UNTRUSTED",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )
    if public_key.removeprefix("ed25519:") != trusted_pub.removeprefix("ed25519:"):
        message = (
            "bundle signature_envelope public_key does not match the trusted key "
            f"({trust_source})"
        )
        return (
            False,
            message,
            body,
            [
                _self_attesting_bundle_claim(
                    subject_type="signature_envelope",
                    subject_id=str(key_id or artifact_id or ""),
                    verdict="disproved",
                    reason_code="BUNDLE_SIGNER_KEY_MISMATCH",
                    message=message,
                )
            ],
            diagnostics,
            None,
        )

    receipts = envelope.get("tsa_receipts")
    receipt_list = (
        [r for r in receipts if isinstance(r, dict)] if isinstance(receipts, list) else []
    )
    anchor_hash = _bundle_anchor_hash(body)
    if anchor_hash is None:
        diagnostics.append(
            "INFO: bundle has no anchor; verified as self-attesting without external chain anchoring"
        )
    if not receipt_list:
        diagnostics.append("WARNING: bundle has no TSA receipts; TSA is plan-tiered")
    elif check_tsa:
        if anchor_hash is None:
            diagnostics.append(
                "WARNING: bundle TSA receipts present but no anchor hash is available; "
                "skipping TSA imprint verification"
            )
        else:
            for index, receipt in enumerate(receipt_list, start=1):
                receipt_b64 = _bundle_receipt_b64(receipt)
                label = _bundle_receipt_label(receipt, index)
                if receipt_b64 is None:
                    message = f"TSA receipt {index} is missing receipt bytes"
                    return (
                        False,
                        message,
                        body,
                        [
                            _self_attesting_bundle_claim(
                                subject_type="tsa_receipts",
                                subject_id=label,
                                verdict="insufficient_evidence",
                                reason_code="BUNDLE_TSA_RECEIPT_MISSING",
                                message=message,
                            )
                        ],
                        diagnostics,
                        None,
                    )
                ok, reason = _verify_tsa_receipt(
                    receipt_b64,
                    anchor_hash.removeprefix("sha256:"),
                )
                if not ok:
                    message = f"TSA: {label}: {reason}"
                    return (
                        False,
                        message,
                        body,
                        [
                            _self_attesting_bundle_claim(
                                subject_type="tsa_receipts",
                                subject_id=label,
                                verdict="disproved",
                                reason_code="BUNDLE_TSA_IMPRINT_MISMATCH",
                                message=message,
                            )
                        ],
                        diagnostics,
                        None,
                    )

    anchor_present, anchor_kind, accepted_anchor_hash = _accepted_published_checkpoint_anchor(body)
    if not receipt_list:
        tsa_imprint_status = "not_present"
    elif check_tsa and anchor_hash is None:
        tsa_imprint_status = "skipped_no_anchor"
    elif check_tsa:
        tsa_imprint_status = "verified"
        diagnostics.append(
            "INFO: TSA receipts match the anchor hash; their certificate chain was not "
            "validated, so their time is not verified"
        )
    else:
        tsa_imprint_status = "not_checked"
    bundle_context = BundleTrustContext(
        bundle_valid=True,
        signature_valid=True,
        anchor_present=anchor_present,
        anchor_kind=anchor_kind,
        anchor_hash=accepted_anchor_hash,
        tsa_receipts_present=bool(receipt_list),
        tsa_imprint_status=tsa_imprint_status,
        artifact_ref_digest_valid=True,
        signer_trust_source=trust_source,
    )
    if trust_source.startswith("self-attested"):
        diagnostics.append(
            "WARNING: bundle signer checked against its own embedded public_key "
            "(--self-attested); this proves internal consistency only and does "
            "not prove Keel signed the bundle"
        )
        message = (
            "self-attesting bundle content hash, signature, artifact_ref, and "
            "available TSA receipt checks completed against the embedded "
            "public_key only (self-attested; signer not authenticated)"
        )
    else:
        message = (
            "self-attesting bundle content hash, signature, artifact_ref, "
            f"and available TSA receipt checks completed; signer: {trust_source}"
        )

    return (
        True,
        None,
        body,
        [
            _self_attesting_bundle_claim(
                subject_type="evidence_bundle",
                subject_id=str(artifact_ref.get("id") or artifact_id or ""),
                verdict="supported",
                reason_code="EVIDENCE_BUNDLE_SUPPORTED",
                message=message,
            )
        ],
        diagnostics,
        bundle_context,
    )


_PERMIT_LEDGER_TRANSITIONS = {"reserve", "reserve_adjust", "release", "commit"}
_CAP_LEDGER_TRANSITIONS = {"cap_allocate", "cap_update", "cap_deactivate"}


def _ledger_events_from_document(export_document: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = export_document.get("budget_allocation_events")
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]


def _signed_reservation_linkages_from_document(
    export_document: Mapping[str, Any],
) -> list[dict[str, Any]]:
    for key in ("signed_reservation_linkages", "reservation_linkage_signed_identities"):
        raw = export_document.get(key)
        if isinstance(raw, list):
            return [item for item in raw if isinstance(item, dict)]
    return []


def _signed_linkage_tuple(entry: Mapping[str, Any]) -> dict[str, Any] | None:
    value = entry.get("tuple")
    return dict(value) if isinstance(value, Mapping) else None


def _verify_signed_reservation_linkage(entry: Mapping[str, Any]) -> bool:
    tuple_payload = _signed_linkage_tuple(entry)
    if tuple_payload is None:
        return False
    public_key = entry.get("public_key")
    signature = entry.get("signature")
    content_hash = entry.get("content_hash")
    actual_hash = _content_hash(_canonical_json_bytes(tuple_payload))
    if content_hash != actual_hash:
        return False
    if not isinstance(public_key, str) or not isinstance(signature, str):
        return False
    return _verify_ed25519(public_key, actual_hash.encode("utf-8"), signature)


def _event_amount(event: Mapping[str, Any]) -> int | None:
    try:
        return int(event.get("amount"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _reservation_linkage_claim(
    *,
    verdict: str,
    reason_code: str,
    message: str,
    trust_grade: str | None = None,
    anchor_present: bool | None = None,
    signed_identity: bool | None = None,
) -> ClaimVerdict:
    epistemic_state: dict[str, str] = {}
    if trust_grade is not None:
        epistemic_state["trust_grade"] = trust_grade
        epistemic_state["attestation_grade"] = trust_grade
    if anchor_present is not None:
        epistemic_state["anchor_present"] = "true" if anchor_present else "false"
    if signed_identity is not None:
        epistemic_state["signed_identity"] = "true" if signed_identity else "false"
    return ClaimVerdict(
        name=QUOTA_RESERVATION_LINKAGE_CLAIM_NAME,
        subjects=[
            _subject(
                subject_type="budget_allocation_events",
                subject_id="reservation_linkage",
                verdict=verdict,
                reason_code=reason_code,
                message=message,
                evidence=[
                    "bundle.body.budget_allocation_events",
                    "bundle.body.anchor",
                ],
            )
        ],
        epistemic_state=epistemic_state or None,
        reason_code=reason_code,
        message=message,
        evidence=["bundle.body.budget_allocation_events", "bundle.body.anchor"],
    )


def _unsigned_linkage_conflicts_with_signed_tuple(
    events: list[dict[str, Any]],
    signed_tuple: Mapping[str, Any],
) -> bool:
    reservation_id = signed_tuple.get("reservation_id")
    permit_id = signed_tuple.get("permit_id")
    if not reservation_id or not permit_id:
        return False
    for event in events:
        if event.get("reservation_id") != reservation_id:
            continue
        event_permit_id = event.get("permit_id")
        if event_permit_id and str(event_permit_id) != str(permit_id):
            return True
    return False


def _unsigned_reservation_linkage_is_reconcilable(
    events: list[dict[str, Any]],
) -> tuple[bool, str | None]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        if event.get("transition") not in _PERMIT_LEDGER_TRANSITIONS:
            continue
        reservation_id = event.get("reservation_id")
        if not isinstance(reservation_id, str) or not reservation_id:
            continue
        grouped.setdefault(reservation_id, []).append(event)
    if not grouped:
        return False, "no per-permit reservation ledger rows were supplied"
    for reservation_id, rows in grouped.items():
        permit_ids = {str(row.get("permit_id")) for row in rows if row.get("permit_id")}
        if len(permit_ids) > 1:
            return False, f"reservation {reservation_id} has contradictory permit_id values"
        reserved_balance = 0
        for row in sorted(rows, key=lambda item: int(item.get("seq") or 0)):
            amount = _event_amount(row)
            if amount is None:
                return False, f"reservation {reservation_id} has a non-integer amount"
            transition = row.get("transition")
            metric = row.get("metric")
            if transition == "reserve":
                reserved_balance += amount
            elif transition == "reserve_adjust":
                reserved_balance += amount
            elif transition == "release":
                reserved_balance -= amount
            elif transition == "commit" and metric == "reserved_released_usd_micros":
                reserved_balance -= amount
            elif transition == "commit" and metric == "spent_added_usd_micros":
                if amount < 0:
                    return False, f"reservation {reservation_id} has negative spent_added"
            if reserved_balance < 0:
                return False, f"reservation {reservation_id} releases more than reserved"
    return True, None


def _adjudicate_quota_reservation_linkage_v1(
    export_document: Mapping[str, Any],
    *,
    bundle_context: BundleTrustContext | None,
) -> list[ClaimVerdict]:
    events = _ledger_events_from_document(export_document)
    signed_linkages = _signed_reservation_linkages_from_document(export_document)
    if signed_linkages:
        for entry in signed_linkages:
            if not _verify_signed_reservation_linkage(entry):
                return [
                    _reservation_linkage_claim(
                        verdict="disproved",
                        reason_code="RESERVATION_LINKAGE_SIGNED_IDENTITY_INVALID",
                        message="signed reservation-linkage tuple failed verification",
                    )
                ]
            tuple_payload = _signed_linkage_tuple(entry) or {}
            if _unsigned_linkage_conflicts_with_signed_tuple(events, tuple_payload):
                return [
                    _reservation_linkage_claim(
                        verdict="disproved",
                        reason_code="RESERVATION_LINKAGE_SIGNED_UNSIGNED_CONFLICT",
                        message=(
                            "signed reservation-linkage tuple conflicts with unsigned ledger rows"
                        ),
                    )
                ]
        return [
            _reservation_linkage_claim(
                verdict="supported",
                reason_code="RESERVATION_LINKAGE_SIGNED_IDENTITY_SUPPORTED",
                message=(
                    "quota reservation linkage reconciled using signed identity "
                    "evidence (attestation_grade=signed_identity)"
                ),
                trust_grade="signed_identity",
                anchor_present=(
                    bundle_context.anchor_present if bundle_context is not None else None
                ),
                signed_identity=True,
            )
        ]

    ok, reason = _unsigned_reservation_linkage_is_reconcilable(events)
    if not ok:
        if not events:
            return []
        return [
            _reservation_linkage_claim(
                verdict="insufficient_evidence",
                reason_code="RESERVATION_LINKAGE_UNSIGNED_ROWS_INSUFFICIENT",
                message=reason or "reservation linkage rows are insufficient",
            )
        ]

    anchor_present = bool(bundle_context and bundle_context.anchor_present)
    grade = "keel_attested_unsigned" if anchor_present else "keel_self_signed_unanchored"
    return [
        _reservation_linkage_claim(
            verdict="supported",
            reason_code="RESERVATION_LINKAGE_RECONCILED",
            message=(
                "quota reservation linkage reconciled by Keel-attested "
                f"event-reconciliation (attestation_grade={grade})"
            ),
            trust_grade=grade,
            anchor_present=anchor_present,
            signed_identity=False,
        )
    ]


def _adjudicate_budget_partition_ledger_v1(
    export_document: Mapping[str, Any],
) -> list[ClaimVerdict]:
    events = [
        event
        for event in _ledger_events_from_document(export_document)
        if event.get("transition") in _CAP_LEDGER_TRANSITIONS
    ]
    if not events:
        return []
    for event in events:
        amount = _event_amount(event)
        if amount is None or amount < 0:
            return [
                _single_subject_claim(
                    BUDGET_PARTITION_LEDGER_CLAIM_NAME,
                    subject_type="budget_allocation_events",
                    subject_id="cap_lifecycle",
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_CAP_EVENT_INVALID",
                    message="cap-lifecycle event has invalid cap amount",
                    evidence=["bundle.body.budget_allocation_events"],
                )
            ]
    return [
        _single_subject_claim(
            BUDGET_PARTITION_LEDGER_CLAIM_NAME,
            subject_type="budget_allocation_events",
            subject_id="cap_lifecycle",
            verdict="supported",
            reason_code="BUDGET_PARTITION_LEDGER_CAP_EVENTS_REPLAYABLE",
            message="cap-lifecycle ledger events are replayable for partition checks",
            evidence=["bundle.body.budget_allocation_events"],
        )
    ]


def _budget_partition_ledger_v2_claim(
    *,
    verdict: str,
    reason_code: str,
    message: str,
    freshness: str | None = None,
    helper_count: str | None = None,
    helper_count_summary: str | None = None,
) -> list[ClaimVerdict]:
    epistemic_state: dict[str, str] = {}
    if freshness is not None:
        epistemic_state["freshness"] = freshness
    if helper_count is not None:
        epistemic_state["helper_count"] = helper_count
    if helper_count_summary is not None:
        epistemic_state["helper_count_summary"] = helper_count_summary
    return [
        _single_subject_claim(
            BUDGET_PARTITION_LEDGER_V2_CLAIM_NAME,
            subject_type="budget_allocation_events",
            subject_id="signed_conservation_chain",
            verdict=verdict,
            reason_code=reason_code,
            message=message,
            evidence=[
                "bundle.body.budget_allocation_events",
                "bundle.body.budget_partition_ledger_head",
                "trust_root",
            ],
            semantics=[],
            epistemic_state=epistemic_state or None,
        )
    ]


def _ledger_v2_nonnegative_integer(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _ledger_v2_limit_pair(value: Any) -> tuple[int, int] | None:
    if not isinstance(value, Mapping):
        return None
    money = _ledger_v2_nonnegative_integer(value.get("usd_micros"))
    calls = _ledger_v2_nonnegative_integer(value.get("calls"))
    if money is None or calls is None:
        return None
    return money, calls


def _ledger_v2_helpers(value: Any) -> int | None:
    if not isinstance(value, Mapping) or "helpers" not in value:
        return None
    return _ledger_v2_nonnegative_integer(value.get("helpers"))


def _ledger_v2_event_records_helpers(conservation: Mapping[str, Any]) -> bool:
    values = [
        conservation.get("root_budget"),
        conservation.get("movement"),
        conservation.get("child_remainder"),
    ]
    if conservation.get("parent_allocation_id") is not None:
        values.append(conservation.get("parent_remainder"))
    return all(_ledger_v2_helpers(value) is not None for value in values)


def _adjudicate_budget_partition_ledger_v2(
    export_document: Mapping[str, Any],
    *,
    key_manifest_source: str | None,
    expected_freshness_challenge: str | None = None,
    minimum_last_sequence: int | None = None,
    require_bundle_project: bool = False,
) -> list[ClaimVerdict]:
    raw_events = export_document.get("budget_allocation_events")
    head = export_document.get("budget_partition_ledger_head")
    requested = expected_freshness_challenge is not None or minimum_last_sequence is not None
    if not isinstance(raw_events, list):
        raw_events = []
    events = [dict(event) for event in raw_events if isinstance(event, Mapping)]
    has_v2_event = any(
        isinstance(event.get("conservation"), Mapping)
        and event["conservation"].get("version") == "keel.budget_partition_event.v2"
        for event in events
    )
    if not requested and not has_v2_event and not isinstance(head, Mapping):
        return []
    if len(events) != len(raw_events) and isinstance(head, Mapping):
        return _budget_partition_ledger_v2_claim(
            verdict="disproved", reason_code="BUDGET_PARTITION_LEDGER_V2_ROW_INVALID",
            message="allocation ledger rows must be objects",
        )
    if not events or not isinstance(head, Mapping):
        return _budget_partition_ledger_v2_claim(
            verdict="insufficient_evidence",
            reason_code="BUDGET_PARTITION_LEDGER_V2_HEAD_MISSING",
            message="signed allocation ledger head or event rows are missing",
        )

    sequenced: list[tuple[int, dict[str, Any]]] = []
    for event in events:
        seq = event.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_SEQUENCE_INVALID",
                message="allocation ledger sequence numbers must be positive integers",
            )
        sequenced.append((seq, event))
    sequenced.sort(key=lambda item: item[0])
    expected_seq = 1
    for seq, _event in sequenced:
        if seq > expected_seq:
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_SEQUENCE_MISSING",
                message=f"allocation ledger is missing sequence number {expected_seq}",
            )
        if seq < expected_seq:
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_SEQUENCE_DUPLICATE",
                message=f"allocation ledger repeats sequence number {seq}",
            )
        expected_seq += 1
    declared_last = head.get("last_seq")
    declared_count = head.get("event_count")
    actual_last = sequenced[-1][0]
    if (
        isinstance(declared_last, bool)
        or not isinstance(declared_last, int)
        or isinstance(declared_count, bool)
        or not isinstance(declared_count, int)
    ):
        return _budget_partition_ledger_v2_claim(
            verdict="disproved",
            reason_code="BUDGET_PARTITION_LEDGER_V2_HEAD_INVALID",
            message="signed allocation ledger head has invalid sequence metadata",
        )
    if declared_last > actual_last or declared_count > len(sequenced):
        return _budget_partition_ledger_v2_claim(
            verdict="disproved",
            reason_code="BUDGET_PARTITION_LEDGER_V2_SEQUENCE_MISSING",
            message=f"allocation ledger is missing sequence number {actual_last + 1}",
        )
    if declared_last != actual_last or declared_count != len(sequenced):
        return _budget_partition_ledger_v2_claim(
            verdict="disproved",
            reason_code="BUDGET_PARTITION_LEDGER_V2_HEAD_INVALID",
            message="signed allocation ledger head count does not match its rows",
        )

    for challenge in (expected_freshness_challenge, head.get("freshness_challenge")):
        if challenge is not None and (not isinstance(challenge, str) or not 16 <= len(challenge) <= 256):
            return _budget_partition_ledger_v2_claim(
                verdict="disproved", reason_code="BUDGET_PARTITION_LEDGER_V2_CHALLENGE_INVALID",
                message="freshness challenge must be 16 to 256 characters",
            )
    project = head.get("project_id")
    if (not isinstance(project, str) or not project
            or (require_bundle_project and "project_id" not in export_document)
            or export_document.get("project_id", project) != project
            or any(row.get("project_id") != project for row in events)):
        return _budget_partition_ledger_v2_claim(
            verdict="disproved", reason_code="BUDGET_PARTITION_LEDGER_V2_PROJECT_MISMATCH",
            message="ledger project differs from export or event project",
        )
    if head.get("version") != "keel.budget_partition_ledger_head.v2":
        return _budget_partition_ledger_v2_claim(
            verdict="disproved",
            reason_code="BUDGET_PARTITION_LEDGER_V2_HEAD_INVALID",
            message="allocation ledger head version is unsupported",
        )
    if (
        head.get("signature_profile") != "keel.ed25519.sha256_rfc8785.v1"
        or _ledger_v2_nonnegative_integer(head.get("first_seq")) != 1
    ):
        return _budget_partition_ledger_v2_claim(
            verdict="disproved",
            reason_code="BUDGET_PARTITION_LEDGER_V2_HEAD_INVALID",
            message="allocation ledger head profile or first sequence is invalid",
        )
    signature = head.get("signature")
    canonical_hash = head.get("canonical_hash")
    key_id = head.get("issuer_key_id")
    signed_at = _parse_iso_or_none(head.get("signed_at"))
    if not all(isinstance(value, str) and value for value in (signature, canonical_hash, key_id)):
        return _budget_partition_ledger_v2_claim(
            verdict="disproved",
            reason_code="BUDGET_PARTITION_LEDGER_V2_SIGNATURE_INVALID",
            message="allocation ledger head signature fields are incomplete",
        )
    unsigned_head = dict(head)
    unsigned_head.pop("signature", None)
    unsigned_head.pop("canonical_hash", None)
    try:
        expected_canonical_hash = _content_hash(rfc8785.dumps(unsigned_head))
    except rfc8785.CanonicalizationError:
        return _budget_partition_ledger_v2_claim(
            verdict="disproved", reason_code="BUDGET_PARTITION_LEDGER_V2_CANONICALIZATION_INVALID",
            message="ledger values cannot be canonicalized",
        )
    if canonical_hash != expected_canonical_hash or signed_at is None:
        return _budget_partition_ledger_v2_claim(
            verdict="disproved",
            reason_code="BUDGET_PARTITION_LEDGER_V2_SIGNATURE_INVALID",
            message="allocation ledger head canonical hash is invalid",
        )
    candidates, key_error = _permit_binding_key_candidates(
        key_manifest_source=key_manifest_source,
        signing_time=signed_at,
    )
    public_key, key_error = _select_pinned_trust_key(
        candidates,
        key_id=str(key_id),
        purpose=PERMIT_BINDING_SIGNING_PURPOSE,
        signing_time=signed_at,
    )
    if public_key is None or not _verify_ed25519(
        public_key,
        str(canonical_hash).encode("utf-8"),
        str(signature),
    ):
        return _budget_partition_ledger_v2_claim(
            verdict="disproved",
            reason_code="BUDGET_PARTITION_LEDGER_V2_SIGNATURE_INVALID",
            message=key_error or "allocation ledger head signature does not verify",
        )

    expected_previous = "sha256:" + "0" * 64
    chain_mismatch = False
    for _seq, event in sequenced:
        if event.get("previous_event_hash") != expected_previous:
            chain_mismatch = True
        payload = dict(event)
        declared_event_hash = payload.pop("event_hash", None)
        try:
            actual_event_hash = _content_hash(rfc8785.dumps(payload))
        except rfc8785.CanonicalizationError:
            return _budget_partition_ledger_v2_claim(
                verdict="disproved", reason_code="BUDGET_PARTITION_LEDGER_V2_CANONICALIZATION_INVALID",
                message="ledger values cannot be canonicalized",
            )
        if declared_event_hash != actual_event_hash:
            chain_mismatch = True
        if isinstance(declared_event_hash, str):
            expected_previous = declared_event_hash
        else:
            chain_mismatch = True
            expected_previous = actual_event_hash
    if chain_mismatch or head.get("head_hash") != expected_previous:
        return _budget_partition_ledger_v2_claim(
            verdict="disproved",
            reason_code="BUDGET_PARTITION_LEDGER_V2_SIGNED_HEAD_MISMATCH",
            message="allocation ledger rows do not match the signed chain head",
        )

    if expected_freshness_challenge is not None and head.get(
        "freshness_challenge"
    ) != expected_freshness_challenge:
        return _budget_partition_ledger_v2_claim(
            verdict="disproved",
            reason_code="BUDGET_PARTITION_LEDGER_V2_FRESHNESS_CHALLENGE_MISMATCH",
            message="signed allocation ledger head does not match the expected freshness challenge",
        )
    if minimum_last_sequence is not None:
        if (
            isinstance(minimum_last_sequence, bool)
            or not isinstance(minimum_last_sequence, int)
            or minimum_last_sequence < 1
        ):
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_FRESHNESS_FLOOR_INVALID",
                message="minimum allocation ledger sequence must be a positive integer",
            )
        if declared_last < minimum_last_sequence:
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_FRESHNESS_FLOOR_NOT_MET",
                message=(
                    "signed allocation ledger head ends at sequence "
                    f"{declared_last}, below required floor {minimum_last_sequence}"
                ),
            )
    freshness = (
        "proven"
        if expected_freshness_challenge is not None
        else "floor_met"
        if minimum_last_sequence is not None
        else "not_checked"
    )

    partition_payloads = [
        event["conservation"]
        for _seq, event in sequenced
        if isinstance(event.get("conservation"), Mapping)
        and event["conservation"].get("version")
        == "keel.budget_partition_event.v2"
    ]
    helper_count_recorded = (
        head.get("helper_count_complete") is True
        and bool(partition_payloads)
        and all(
            _ledger_v2_event_records_helpers(payload)
            for payload in partition_payloads
        )
    )

    allocations: dict[str, dict[str, Any]] = {}
    roots: dict[str, tuple[int, int]] = {}
    root_helper_limits: dict[str, int] = {}
    spent: dict[str, list[int]] = {}
    partition_event_count = 0
    for seq, event in sequenced:
        conservation = event.get("conservation")
        if not isinstance(conservation, Mapping):
            if str(event.get("transition") or "").startswith("partition_"):
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_EVENT_INVALID",
                    message=f"partition event {seq} has no conservation payload",
                )
            continue
        if conservation.get("version") != "keel.budget_partition_event.v2":
            continue
        partition_event_count += 1
        root_id = conservation.get("root_allocation_id")
        allocation_id = conservation.get("child_allocation_id")
        parent_id = conservation.get("parent_allocation_id")
        movement = conservation.get("movement")
        root_budget = _ledger_v2_limit_pair(conservation.get("root_budget"))
        child_remainder = _ledger_v2_limit_pair(conservation.get("child_remainder"))
        if not (
            isinstance(root_id, str)
            and root_id
            and isinstance(allocation_id, str)
            and allocation_id
            and isinstance(movement, Mapping)
            and root_budget is not None
            and child_remainder is not None
            and isinstance(conservation.get("child_agent_id"), str)
            and event.get("allocation_id") == allocation_id
        ):
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_EVENT_INVALID",
                message=f"partition event {seq} has invalid identities or limits",
            )
        kind = movement.get("kind")
        moved = _ledger_v2_limit_pair(movement)
        if moved is None:
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_EVENT_INVALID",
                message=f"partition event {seq} has invalid movement amounts",
            )
        money, calls = moved
        root_helpers = (
            _ledger_v2_helpers(conservation.get("root_budget"))
            if helper_count_recorded
            else None
        )
        moved_helpers = (
            _ledger_v2_helpers(movement) if helper_count_recorded else None
        )
        child_helpers = (
            _ledger_v2_helpers(conservation.get("child_remainder"))
            if helper_count_recorded
            else None
        )
        if kind == "root":
            if parent_id is not None or allocation_id != root_id or allocation_id in allocations:
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_EVENT_INVALID",
                    message=f"partition root event {seq} is inconsistent",
                )
            if child_remainder != root_budget or moved != root_budget:
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_ROOT_TOTAL_INVALID",
                    message=f"partition root event {seq} does not establish its full budget",
                )
            if helper_count_recorded and not (
                root_helpers is not None
                and moved_helpers == root_helpers
                and child_helpers == root_helpers
            ):
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_HELPER_BALANCE_INVALID",
                    message=f"partition root event {seq} has a false helper balance",
                )
            roots[root_id] = root_budget
            if root_helpers is not None:
                root_helper_limits[root_id] = root_helpers
            spent[root_id] = [0, 0]
            allocations[allocation_id] = {
                "root": root_id,
                "parent": None,
                "agent": conservation["child_agent_id"],
                "remaining": [money, calls],
                "helper_limit": root_helpers,
                "helpers_remaining": root_helpers,
                "helpers_used": 0,
                "active": True,
            }
            continue
        if not isinstance(parent_id, str) or parent_id not in allocations:
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_PARENT_MISSING",
                message=f"partition event {seq} references a missing parent allocation",
            )
        parent = allocations[parent_id]
        if parent["root"] != root_id or root_budget != roots.get(root_id):
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_ROOT_MISMATCH",
                message=f"partition event {seq} crosses root budgets",
            )
        if (
            helper_count_recorded
            and root_helpers != root_helper_limits.get(root_id)
        ):
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_ROOT_MISMATCH",
                message=f"partition event {seq} changes the root helper limit",
            )
        if conservation.get("parent_agent_id") != parent["agent"]:
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_PARENT_MISSING",
                message=f"partition event {seq} names the wrong parent agent",
            )
        parent_remainder = _ledger_v2_limit_pair(conservation.get("parent_remainder"))
        if parent_remainder is None:
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_EVENT_INVALID",
                message=f"partition event {seq} has no running parent remainder",
            )
        parent_helpers = (
            _ledger_v2_helpers(conservation.get("parent_remainder"))
            if helper_count_recorded
            else None
        )
        if kind == "allocate":
            if allocation_id in allocations or not parent["active"]:
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_EVENT_INVALID",
                    message=f"partition allocation event {seq} reuses an allocation",
                )
            if helper_count_recorded:
                if moved_helpers != 1 or child_helpers is None or parent_helpers is None:
                    return _budget_partition_ledger_v2_claim(
                        verdict="disproved",
                        reason_code="BUDGET_PARTITION_LEDGER_V2_HELPER_BALANCE_INVALID",
                        message=f"partition allocation event {seq} has invalid helper amounts",
                    )
                if (
                    parent["helpers_remaining"] < 1
                    or child_helpers > parent["helper_limit"]
                ):
                    return _budget_partition_ledger_v2_claim(
                        verdict="disproved",
                        reason_code="BUDGET_PARTITION_LEDGER_V2_HELPER_LIMIT_EXCEEDED",
                        message=f"partition event {seq} exceeds the parent helper limit",
                    )
            if money > parent["remaining"][0] or calls > parent["remaining"][1]:
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_PARENT_EXHAUSTED",
                    message=(f"partition event {seq} gives a child more than its parent remainder"),
                )
            parent["remaining"][0] -= money
            parent["remaining"][1] -= calls
            if helper_count_recorded:
                parent["helpers_remaining"] -= 1
                parent["helpers_used"] += 1
            if tuple(parent["remaining"]) != parent_remainder or child_remainder != moved:
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_REMAINDER_INVALID",
                    message=f"partition allocation event {seq} has a false remainder",
                )
            if helper_count_recorded and parent_helpers != parent["helpers_remaining"]:
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_HELPER_BALANCE_INVALID",
                    message=f"partition allocation event {seq} has a false helper remainder",
                )
            allocations[allocation_id] = {
                "root": root_id,
                "parent": parent_id,
                "agent": conservation["child_agent_id"],
                "remaining": [money, calls],
                "helper_limit": child_helpers,
                "helpers_remaining": child_helpers,
                "helpers_used": 0,
                "active": True,
            }
        elif kind == "spend":
            child = allocations.get(allocation_id)
            if (
                child is None
                or not child["active"]
                or child["agent"] != conservation["child_agent_id"]
                or child["parent"] != parent_id
            ):
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_EVENT_INVALID",
                    message=f"partition spend event {seq} references an inactive child",
                )
            if money > child["remaining"][0] or calls > child["remaining"][1]:
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_SPEND_EXCEEDED",
                    message=f"partition spend event {seq} exceeds the child slice",
                )
            if helper_count_recorded and not (
                moved_helpers == 0
                and parent_helpers == parent["helpers_remaining"]
                and child_helpers == child["helpers_remaining"]
            ):
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_HELPER_BALANCE_INVALID",
                    message=f"partition spend event {seq} changes a helper balance",
                )
            child["remaining"][0] -= money
            child["remaining"][1] -= calls
            spent[root_id][0] += money
            spent[root_id][1] += calls
            if (
                tuple(child["remaining"]) != child_remainder
                or tuple(parent["remaining"]) != parent_remainder
            ):
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_REMAINDER_INVALID",
                    message=f"partition spend event {seq} has a false remainder",
                )
        elif kind == "release":
            child = allocations.get(allocation_id)
            if (
                child is None
                or not child["active"]
                or child["parent"] != parent_id
                or child["agent"] != conservation["child_agent_id"]
            ):
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_EVENT_INVALID",
                    message=f"partition release event {seq} references an invalid child",
                )
            if tuple(child["remaining"]) != moved:
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_RELEASE_INVALID",
                    message=(
                        f"partition release event {seq} returns more or less than "
                        "the child's unused remainder"
                    ),
                )
            if helper_count_recorded and not (
                moved_helpers == 0
                and parent_helpers == parent["helpers_remaining"]
                and child_helpers == 0
            ):
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_HELPER_BALANCE_INVALID",
                    message=(
                        f"partition release event {seq} must keep the parent helper "
                        "slot charged"
                    ),
                )
            parent["remaining"][0] += money
            parent["remaining"][1] += calls
            child["remaining"] = [0, 0]
            if helper_count_recorded:
                child["helpers_remaining"] = 0
            child["active"] = False
            if tuple(parent["remaining"]) != parent_remainder or child_remainder != (0, 0):
                return _budget_partition_ledger_v2_claim(
                    verdict="disproved",
                    reason_code="BUDGET_PARTITION_LEDGER_V2_REMAINDER_INVALID",
                    message=f"partition release event {seq} has a false remainder",
                )
        else:
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_EVENT_INVALID",
                message=f"partition event {seq} has unsupported movement kind {kind!r}",
            )

    for root_id, root_budget in roots.items():
        remaining_money = sum(
            row["remaining"][0] for row in allocations.values() if row["root"] == root_id
        )
        remaining_calls = sum(
            row["remaining"][1] for row in allocations.values() if row["root"] == root_id
        )
        if (
            remaining_money + spent[root_id][0] != root_budget[0]
            or remaining_calls + spent[root_id][1] != root_budget[1]
        ):
            return _budget_partition_ledger_v2_claim(
                verdict="disproved",
                reason_code="BUDGET_PARTITION_LEDGER_V2_ROOT_TOTAL_INVALID",
                message=f"final allocation totals do not match root budget {root_id}",
            )
    if not roots or partition_event_count == 0:
        return _budget_partition_ledger_v2_claim(
            verdict="insufficient_evidence",
            reason_code="BUDGET_PARTITION_LEDGER_V2_EVENTS_MISSING",
            message="signed ledger contains no conserved partition events",
        )
    return _budget_partition_ledger_v2_claim(
        verdict="supported",
        reason_code="BUDGET_PARTITION_LEDGER_V2_CONSERVED",
        message=(
            f"verified {partition_event_count} conserved partition events across "
            f"{len(roots)} root budget(s)"
        ),
        freshness=freshness,
        helper_count="recorded" if helper_count_recorded else "not_recorded",
        helper_count_summary=(
            f"{sum(row['helpers_used'] for row in allocations.values())} of "
            f"{sum(row['helper_limit'] for row in allocations.values())} used"
            if helper_count_recorded
            else None
        ),
    )


def _json_result(
    *,
    status: str,
    supported_checks: list[str] | None = None,
    missing_requirements: list[str] | None = None,
    errors: list[str] | None = None,
    semantics: ResolvedSemantics | None = None,
    include_semantics: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    result = {
        "claim_type": "delegation_denied_correctly",
        "status": status,
        # Set by ``verify_delegation_denied_correctly`` once a signature was checked.
        "authenticated": False,
        "supported_checks": supported_checks or [],
        "missing_requirements": missing_requirements or [],
        "errors": errors or [],
        "supported_envelope_versions": [AUTHORITY_ENVELOPE_VERSION],
        **extra,
    }
    if include_semantics and semantics is not None:
        result["semantics"] = semantics.report_semantics()
    return result


def _load_json_evidence(path: str) -> Any:
    return strict_json.loads(Path(path).read_text(encoding="utf-8"))


def _extract_events(evidence: Any) -> list[dict[str, Any]]:
    if isinstance(evidence, list):
        return [item for item in evidence if isinstance(item, dict)]
    if not isinstance(evidence, dict):
        return []
    if isinstance(evidence.get("event_type"), str):
        return [evidence]
    for key in ("events", "records", "governance_events", "chain_entries"):
        value = evidence.get(key)
        if isinstance(value, list):
            scope = _derived_chain_scope(evidence)
            return [
                _governance_record_as_chain_entry(item, derived_chain_scope=scope)
                for item in value
                if isinstance(item, dict)
            ]
    event = evidence.get("event")
    if isinstance(event, dict):
        return [event]
    return []


def _verify_supplied_chain(
    events: list[dict[str, Any]],
    semantics_dispatch: SemanticsDispatch,
) -> tuple[str, str | None]:
    if not events:
        return "insufficient_evidence", "chain_events"

    record_hash_v1 = semantics_dispatch.record_hashers.get("v1")
    if record_hash_v1 is None:
        return "insufficient_evidence", "record_hash_semantics"

    required = {
        "event_id",
        "event_type",
        "severity",
        "occurred_at",
        "sequence_number",
        "record_hash",
        "prev_hash",
    }
    for event in events:
        missing = sorted(field for field in required if event.get(field) is None)
        if missing:
            return "insufficient_evidence", f"chain_field:{missing[0]}"

    by_scope: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        scope = str(event.get("chain_scope") or "project")
        by_scope.setdefault(scope, []).append(event)

    for scope_events in by_scope.values():
        ordered = sorted(scope_events, key=lambda item: int(item["sequence_number"]))
        expected_prev = _GENESIS_HASH
        expected_sequence = 1
        for event in ordered:
            sequence = int(event["sequence_number"])
            if sequence != expected_sequence:
                return "insufficient_evidence", "contiguous_chain_prefix"
            if event.get("prev_hash") != expected_prev:
                return "disproved", "prev_hash_mismatch"
            version = _chain_format_version(event)
            if version not in ("v1", _RECORD_HASH_V2):
                return "insufficient_evidence", "chain_format_version"
            try:
                if version == _RECORD_HASH_V2:
                    recomputed = _compute_record_hash_v2(event)
                else:
                    _refuse_restated_v1(event)
            except (TypeError, ValueError, RecursionError):
                return "disproved", "record_hash_mismatch"
            if version == _RECORD_HASH_V2:
                if event.get("record_hash") != recomputed:
                    return "disproved", "record_hash_mismatch"
                if _early_record_hash_v2_problem(event) is not None:
                    return "insufficient_evidence", "released_record_hash_v2"
                expected_prev = str(event["record_hash"])
                expected_sequence += 1
                continue
            recomputed = record_hash_v1(
                event_id=str(event["event_id"]),
                event_type=str(event["event_type"]),
                resource_type=event.get("resource_type"),
                resource_id=event.get("resource_id"),
                outcome=event.get("outcome"),
                severity=str(event["severity"]),
                created_at=event["occurred_at"],
                prev_hash=str(event["prev_hash"]),
                sequence_number=sequence,
            )
            if event.get("record_hash") != recomputed:
                return "disproved", "record_hash_mismatch"
            expected_prev = str(event["record_hash"])
            expected_sequence += 1
    return "supported", None


def _event_integrity_message(detail: str | None, recipe: str | None) -> dict[str, Any]:
    """Words for the outcomes in which the event is not shown to be altered."""
    if detail == "payload_integrity_recipe_mismatch":
        return {
            "integrity_digest_recipe": recipe,
            "message": (
                f"the evidence pins the wrong integrity-digest recipe: the event matches {recipe}"
            ),
        }
    prefix, _, fields = (detail or "").partition(":")
    if prefix == "payload_integrity_fields":
        return {
            "message": (
                "the event hash cannot be recomputed, because the event record leaves out "
                f"{fields.replace(',', ', ')}; this does not show that the event was altered"
            )
        }
    return {}


def _verify_target_payload_integrity(
    events: list[dict[str, Any]],
    target: dict[str, Any],
    semantics_dispatch: SemanticsDispatch,
    hashers: Mapping[str, Callable[[dict[str, Any]], str]],
) -> tuple[str, str | None, str | None]:
    """Check the target against the digest event that covers it: status, detail, recipe."""
    target_event_id = str(target.get("event_id") or "").strip()
    target_event_type = str(target.get("event_type") or "").strip()
    if not target_event_id or not target_event_type:
        return "insufficient_evidence", "payload_integrity_target", None
    if _chain_format_version(target) == _RECORD_HASH_V2 and target["payload_complete"] is not True:
        return "insufficient_evidence", "complete_payload", None

    integrity_batch_hash = semantics_dispatch.integrity_batch_hash
    if not hashers or integrity_batch_hash is None:
        return "insufficient_evidence", "governance_event_integrity_digest_semantics", None

    # A v2 event covers a random value that Keel never exports, so nobody else
    # can recompute event_hash. The chain check has already compared the whole
    # payload with the digest under its record hash.
    hidden_value = _chain_format_version(target) == _RECORD_HASH_V2
    for event in events:
        if event.get("event_type") != "audit.integrity_digest":
            continue

        payload = _event_payload(event)
        covered_raw = payload.get("covered_events")
        if not isinstance(covered_raw, list):
            continue

        covered_events: list[dict[str, str]] = []
        matching: list[dict[str, str]] = []
        for covered in covered_raw:
            if not isinstance(covered, dict):
                return "insufficient_evidence", "integrity_digest_payload", None
            event_id = str(covered.get("event_id") or "").strip()
            event_type = str(covered.get("event_type") or "").strip()
            event_hash = str(covered.get("event_hash") or "").strip()
            if not event_id or not event_type or not event_hash:
                return "insufficient_evidence", "integrity_digest_payload", None
            entry = {
                "event_id": event_id,
                "event_type": event_type,
                "event_hash": event_hash,
            }
            covered_events.append(entry)
            if event_id == target_event_id:
                matching.append(entry)

        if not matching:
            continue

        expected_batch_hash = integrity_batch_hash(covered_events)
        actual_batch_hash = str(payload.get("batch_hash") or "").strip()
        if actual_batch_hash != expected_batch_hash:
            return "disproved", "integrity_digest_batch_hash_mismatch", None
        resource_id = str(event.get("resource_id") or "").strip()
        if resource_id and resource_id != expected_batch_hash[:32]:
            return "disproved", "integrity_digest_resource_mismatch", None
        covered_event_count = payload.get("covered_event_count")
        if covered_event_count is not None:
            try:
                count = int(covered_event_count)
            except (TypeError, ValueError):
                return "insufficient_evidence", "integrity_digest_payload", None
            if count != len(covered_events):
                return "disproved", "integrity_digest_count_mismatch", None

        recipe: str | None = None
        for entry in matching:
            if entry["event_type"] != target_event_type:
                return "disproved", "payload_integrity_event_type_mismatch", None
            if not hidden_value:
                status, detail, recipe = _judge_event_integrity_hash(
                    target, entry["event_hash"], hashers
                )
                if status != "supported":
                    return status, detail, recipe
        return "supported", None, recipe

    return "insufficient_evidence", "payload_integrity_digest", None


def _resolve_delegation_denied_semantics(
    evidence: Any,
    *,
    pack_root: Path | None,
) -> ResolvedSemantics:
    pack = evidence if isinstance(evidence, dict) else {}
    return resolve_pack_semantics(
        pack,
        pack_root=pack_root,
        default_claim_names=(DELEGATION_DENIED_CLAIM_NAME,),
        allowlist=PERMANENT_ALLOWLIST,
    )


def _semantic_failure_json_result(
    semantics: ResolvedSemantics,
    *,
    include_semantics: bool,
) -> dict[str, Any]:
    failure = semantics.failure
    assert failure is not None
    missing = [failure.reason_code] if failure.verdict == "insufficient_evidence" else []
    errors = [failure.reason_code] if failure.verdict != "insufficient_evidence" else []
    return _json_result(
        status=failure.verdict,
        missing_requirements=missing,
        errors=errors,
        reason_code=failure.reason_code,
        message=failure.message,
        semantics=semantics,
        include_semantics=include_semantics,
    )


EVIDENCE_NOT_AUTHENTICATED = "EVIDENCE_NOT_AUTHENTICATED"


def verify_delegation_denied_correctly(
    evidence: Any,
    *,
    event_id: str | None = None,
    pack_root: Path | None = None,
    include_semantics: bool = False,
    evidence_authenticated: bool = False,
) -> dict[str, Any]:
    """Check that a ``permit.delegated_denied`` event was a correct denial.

    Hash chains and digests carry no key, so anyone can compute them for events
    that never happened. They show only that the events agree with each other.
    Pass ``evidence_authenticated=True`` only after checking Keel's signature
    over this evidence, for example with ``authenticate_claim_evidence``.
    Otherwise the result is never ``supported``.
    """
    result = _adjudicate_delegation_denied_correctly(
        evidence,
        event_id=event_id,
        pack_root=pack_root,
        include_semantics=include_semantics,
    )
    result["authenticated"] = evidence_authenticated
    if evidence_authenticated or result["status"] != "supported":
        return result
    return {
        **result,
        "status": "insufficient_evidence",
        "reason_code": EVIDENCE_NOT_AUTHENTICATED,
        "message": (
            "the events agree with each other, but nothing shows that Keel recorded them: "
            "give the signed export or evidence bundle they come from"
        ),
        "missing_requirements": ["signed_evidence"],
        "internal_consistency": "supported",
    }


def authenticate_claim_evidence(
    evidence_file: str | Path,
    *,
    manifest: str | Path | None = None,
    expected_public_key: str | None = None,
    key_manifest: str | None = None,
    key_manifest_url: str | None = None,
    trust_root: str | None = None,
) -> tuple[Any, str | None]:
    """Read claim evidence and check Keel's signature over it.

    Returns the evidence and an error, which is None only when the signature
    verified against a trusted key: the ``manifest`` of a signed export, or the
    envelope of a single-file ``keel.evidence_bundle/v1``, whose signed body is
    then the evidence. A file with neither is returned with an error.
    """
    document = _load_json_evidence(str(evidence_file))
    is_bundle = manifest is None and _is_self_attesting_bundle(document)
    evidence = document.get("body") if is_bundle else document
    if manifest is None and not is_bundle:
        return evidence, "the evidence file is unsigned and no manifest was given"
    report = verify_export_structured(
        argparse.Namespace(
            export_file=str(evidence_file),
            manifest=str(manifest) if manifest is not None else None,
            expected_public_key=expected_public_key,
            key_manifest=key_manifest,
            key_manifest_url=key_manifest_url,
            trust_root=trust_root,
            self_attested=False,
            walk_events=False,
            verify_closure=False,
        )
    )
    if is_bundle:
        return evidence, None if report.ok else (report.error or "the bundle does not verify")
    # Other claims the pack declares do not matter here, only who signed these bytes.
    integrity = [claim for claim in report.claims if claim.name == "export.integrity.v1"]
    if integrity and all(c.aggregate_verdict == verdict_value("supported") for c in integrity):
        return evidence, None
    return evidence, report.error or "the export's signature does not verify"


def _adjudicate_delegation_denied_correctly(
    evidence: Any,
    *,
    event_id: str | None = None,
    pack_root: Path | None = None,
    include_semantics: bool = False,
) -> dict[str, Any]:
    semantics = _resolve_delegation_denied_semantics(evidence, pack_root=pack_root)
    if not semantics.ok:
        return _semantic_failure_json_result(
            semantics,
            include_semantics=include_semantics,
        )
    semantics_dispatch = semantics.dispatch()

    def result(**kwargs: Any) -> dict[str, Any]:
        return _json_result(
            **kwargs,
            semantics=semantics,
            include_semantics=include_semantics,
        )

    events = _extract_events(evidence)
    if not events:
        return result(
            status="insufficient_evidence",
            missing_requirements=["governance_events"],
        )

    denied_events = [
        event
        for event in events
        if event.get("event_type") == "permit.delegated_denied"
        and (event_id is None or event.get("event_id") == event_id)
    ]
    if not denied_events:
        return result(
            status="insufficient_evidence",
            missing_requirements=["permit.delegated_denied"],
        )
    if len(denied_events) > 1 and event_id is None:
        return result(
            status="insufficient_evidence",
            missing_requirements=["event_id_for_ambiguous_claim"],
        )

    target = denied_events[0]
    chain_status, chain_detail = _verify_supplied_chain(events, semantics_dispatch)
    if chain_status != "supported":
        missing = [chain_detail] if chain_status == "insufficient_evidence" else []
        errors = [chain_detail] if chain_status == "disproved" else []
        return result(
            status=chain_status,
            missing_requirements=missing,
            errors=errors,
        )

    # A stored event hash does not say which recipe made it. Evidence that pins
    # one is read with that one; evidence without pins is read with both.
    hashers = (
        _EVENT_INTEGRITY_HASHERS
        if semantics.mode == "legacy_unpinned"
        else semantics_dispatch.event_integrity_hashers
    )
    integrity_status, integrity_detail, recipe = _verify_target_payload_integrity(
        events,
        target,
        semantics_dispatch,
        hashers,
    )
    if integrity_status != "supported":
        missing = [integrity_detail] if integrity_status == "insufficient_evidence" else []
        errors = [integrity_detail] if integrity_status == "disproved" else []
        return result(
            status=integrity_status,
            supported_checks=["hash_chain_integrity"],
            missing_requirements=missing,
            errors=errors,
            **_event_integrity_message(integrity_detail, recipe),
        )
    covers_added_fields = recipe == GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID
    recipe_facts = {
        # None: the event hash also covers a value Keel does not export, so the
        # payload was checked under the record hash instead.
        "integrity_digest_recipe": recipe,
        "fields_not_covered": [
            name
            for name in _INTEGRITY_DIGEST_V2_FIELDS
            if target.get(name) is not None and not covers_added_fields
        ],
    }
    plain_result = result

    def result(**kwargs: Any) -> dict[str, Any]:
        return plain_result(**recipe_facts, **kwargs)

    payload = _event_payload(target)
    version = payload.get("authority_envelope_version")
    if not isinstance(version, str) or not version.strip():
        return result(
            status="insufficient_evidence",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            missing_requirements=["authority_envelope_version"],
        )
    version = version.strip()
    try:
        _ensure_supported_authority_envelope_version(version)
    except UnsupportedAuthorityEnvelopeVersion:
        return result(
            status="unverifiable_scope",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            errors=["unsupported_authority_envelope_version"],
        )

    authority_comparator = semantics_dispatch.authority_envelope_comparators.get(version)
    if authority_comparator is None:
        return result(
            status="unverifiable_scope",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            errors=["unsupported_authority_envelope_version"],
        )

    child = payload.get("child_requested_authority_envelope")
    parent = payload.get("parent_authority_envelope")
    failed_fields = payload.get("failed_fields")
    reason_code = payload.get("reason_code")
    missing_requirements: list[str] = []
    if child is None:
        missing_requirements.append("child_requested_authority_envelope")
    if failed_fields is None:
        missing_requirements.append("failed_fields")
    if not reason_code:
        missing_requirements.append("reason_code")
    if missing_requirements:
        return result(
            status="insufficient_evidence",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            missing_requirements=missing_requirements,
        )

    event_failed = {str(field) for field in failed_fields or []}
    if parent is None:
        if reason_code == "authority_envelope.parent_missing" and (
            "authority_envelope" in event_failed
        ):
            try:
                canonical_authority_envelope(child)
            except Exception as exc:
                return result(
                    status="insufficient_evidence",
                    supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
                    missing_requirements=["child_requested_authority_envelope"],
                    errors=[str(exc)],
                    event_id=target.get("event_id"),
                )
            return result(
                status="supported",
                supported_checks=[
                    "hash_chain_integrity",
                    "payload_integrity_digest",
                    "child_requested_authority_envelope_present",
                    "parent_authority_envelope_absent",
                    "denial_reason_matches_parent_missing",
                ],
                event_id=target.get("event_id"),
                failed_fields=sorted(event_failed),
            )
        return result(
            status="insufficient_evidence",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            missing_requirements=["parent_authority_envelope"],
        )

    try:
        comparison = authority_comparator(
            parent=parent,
            child=child,
            version=version,
        )
    except UnsupportedAuthorityEnvelopeVersion:
        return result(
            status="unverifiable_scope",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            errors=["unsupported_authority_envelope_version"],
        )
    except Exception as exc:
        return result(
            status="insufficient_evidence",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            missing_requirements=["comparable_authority_envelopes"],
            errors=[str(exc)],
        )

    if comparison.allowed:
        return result(
            status="disproved",
            supported_checks=["hash_chain_integrity", "payload_integrity_digest"],
            errors=["comparator_allows_child_authority"],
            event_id=target.get("event_id"),
        )

    expected_failed = set(comparison.failed_fields)
    if event_failed != expected_failed:
        return result(
            status="disproved",
            supported_checks=[
                "hash_chain_integrity",
                "payload_integrity_digest",
                "comparator_reran",
            ],
            errors=["failed_fields_mismatch"],
            expected_failed_fields=sorted(expected_failed),
            event_failed_fields=sorted(event_failed),
            event_id=target.get("event_id"),
        )

    return result(
        status="supported",
        supported_checks=[
            "hash_chain_integrity",
            "payload_integrity_digest",
            "parent_authority_envelope_present",
            "child_requested_authority_envelope_present",
            "comparator_reran",
            "denial_was_correct",
        ],
        event_id=target.get("event_id"),
        failed_fields=sorted(expected_failed),
        comparison_details=comparison.details,
    )


# Keel signed exports and checkpoints with this key from 2026-04-13, and began
# to record when a key was activated on 2026-04-27. The recorded start is the
# later date, so evidence from those two weeks is genuine and older than it.
_KEY_IN_USE_BEFORE_RECORDED_START = {
    "sha256:341fe2190d167abc491db6d041da0677": datetime(2026, 4, 13, tzinfo=timezone.utc),
}


def _filter_by_active_window(
    entries: list[dict[str, Any]],
    signing_time: datetime,
) -> list[dict[str, Any]]:
    """Keep entries whose [valid_from, valid_to] window covers signing_time.

    An absent bound or explicit JSON null means "open-ended" on that
    side. A present non-null bound that fails to parse makes the entry
    malformed, so the entry is excluded conservatively. So is an entry whose
    status is unknown, and a retired one that does not say when it ended.
    """
    matches: list[dict[str, Any]] = []
    for entry in entries:
        if not _entry_status_known(entry) or (
            entry.get("status") == "retired" and entry.get("valid_to") is None
        ):
            continue
        valid_from = None
        valid_to = None
        malformed_window = False

        for field in ("valid_from", "valid_to"):
            if field not in entry or entry[field] is None:
                continue
            parsed = _parse_iso_or_none(entry[field])
            if parsed is None:
                malformed_window = True
                break
            if field == "valid_from":
                in_use = _KEY_IN_USE_BEFORE_RECORDED_START.get(str(entry.get("key_id")))
                valid_from = min(parsed, in_use) if in_use is not None else parsed
            else:
                valid_to = parsed

        if malformed_window:
            continue
        if valid_from is not None and signing_time < valid_from:
            continue
        if valid_to is not None and signing_time > valid_to:
            continue
        matches.append(entry)
    return matches


def _entry_status_known(entry: Mapping[str, Any]) -> bool:
    # A list from before statuses existed has no such field, which means active.
    # A null one was put there, and says nothing this verifier can rely on.
    return "status" not in entry or (
        isinstance(entry["status"], str) and entry["status"] in KEY_STATUSES
    )


def _entry_needs_signing_time(entry: Mapping[str, Any]) -> bool:
    """Whether the entry's key may only verify what it signed in the past.

    Such a key can be used only with a signing time inside its window.
    """
    return entry.get("status") == "retired" or entry.get("valid_to") is not None


def _entry_covers(entry: Mapping[str, Any], signing_time: datetime | None) -> bool:
    """Whether the entry's validity window allows a signature at ``signing_time``.

    A retired key with no end date gives nothing to compare a time with, and a
    signature without a time cannot be placed inside a window that has ended.
    """
    if not _entry_status_known(entry):
        return False
    if signing_time is None:
        return not _entry_needs_signing_time(entry)
    return bool(_filter_by_active_window([dict(entry)], signing_time))


# Every status a key list may state. Any other value, in any other spelling,
# may be a refusal this verifier does not know, so the key is not used.
KEY_STATUSES = frozenset({"active", "retired", "revoked", "compromised"})

# How far ahead of this machine's clock a signing time may be.
_SIGNING_TIME_SKEW = timedelta(days=1)


def _entry_compromise_label(entry: Mapping[str, Any]) -> str | None:
    """Name the mark that says a key was stolen, or None.

    Whoever holds a stolen key also chooses the time written in the artifact,
    so no claimed time makes such a key usable.
    """
    if (
        entry.get("status") == "compromised"
        or entry.get("compromised_at") is not None
        or entry.get("compromise_reason") is not None
    ):
        return "compromised"
    reason = entry.get("revocation_reason")
    if isinstance(reason, str) and "compromise" in reason.lower():
        return "revoked for compromise"
    return None


def _entry_withdrawn_label(entry: Mapping[str, Any]) -> str | None:
    """Name why a trust root withdrew a key, or None.

    The dates are not compared with anything: a date that is in the future
    or does not parse is still a mark. ``retired`` is ordinary rotation and
    is not a withdrawal.
    """
    compromise = _entry_compromise_label(entry)
    if compromise is not None:
        return compromise
    status = entry.get("status")
    if status == "revoked" or entry.get("revoked_at") is not None:
        return "revoked"
    if not _entry_status_known(entry):
        return f"in an unknown state ({status!r})"
    return None


def _entry_not_terminal_at(entry: Mapping[str, Any], signing_time: datetime | None) -> bool:
    if signing_time is None:
        # Nothing to compare a date with, so any mark refuses the key.
        return _entry_withdrawn_label(entry) is None
    revoked_at = _parse_iso_or_none(entry.get("revoked_at"))
    compromised_at = _parse_iso_or_none(entry.get("compromised_at"))
    if revoked_at is not None and revoked_at <= signing_time:
        return False
    if compromised_at is not None and compromised_at <= signing_time:
        return False
    return entry.get("status") not in {"revoked", "compromised"}


def _terminal_status_at(entry: Mapping[str, Any], signing_time: datetime | None) -> str | None:
    """Name the terminal status that bars a time-judged key, or None.

    For keys that keep verifying what they signed before they were revoked
    or compromised. Returns ``"revoked"`` or ``"compromised"`` when that
    event is at or before ``signing_time``, and also when the entry gives no
    usable date for it: a status of revoked or compromised with no date, or
    a date that does not parse, leaves nothing to compare with, so the key
    is refused. ``_permit_historical_key_eligible`` applies the same rule to
    the Permit signing key.
    """
    for status, field in (("revoked", "revoked_at"), ("compromised", "compromised_at")):
        raw = entry.get(field)
        effective = _parse_iso_or_none(raw)
        if effective is None:
            if raw is not None or entry.get("status") == status:
                return status
            continue
        if signing_time is not None and signing_time >= effective:
            return status
    return None


def _key_withdrawn(entries: Iterable[Mapping[str, Any]], purpose: str) -> str | None:
    """Name the mark by which any entry for one key withdraws it for every signing time.

    One marked entry is enough, even beside an unmarked entry for the same key.
    A Permit signing key that was only revoked is judged by time instead.
    """
    labels = [label for entry in entries if (label := _entry_withdrawn_label(entry)) is not None]
    if purpose == PERMIT_BINDING_SIGNING_PURPOSE:
        labels = [label for label in labels if label != "revoked"]
    return labels[0] if labels else None


def _signing_time_in_future(signing_time: datetime) -> bool:
    return signing_time > datetime.now(timezone.utc) + _SIGNING_TIME_SKEW


def _select_pinned_trust_key(
    entries: list[dict[str, Any]],
    *,
    key_id: str,
    purpose: str,
    signing_time: datetime | None,
) -> tuple[str | None, str | None]:
    matches = [
        entry
        for entry in entries
        if entry.get("key_id") == key_id and entry.get("purpose") == purpose
    ]
    if _key_withdrawn(matches, purpose):
        return None, f"pinned trust key {key_id!r} is marked revoked or compromised"
    if signing_time is not None:
        if _signing_time_in_future(signing_time):
            return None, "the claimed signing time is in the future"
        matches = _filter_by_active_window(matches, signing_time)
    matches = [
        entry
        for entry in matches
        if _key_entry_trusted_at(entry, purpose, signing_time)
        and _entry_not_terminal_at(entry, signing_time)
    ]
    if len(matches) != 1:
        return None, "no unique active pinned trust key resolved"
    public_key = matches[0].get("public_key")
    if not isinstance(public_key, str) or not public_key.startswith("ed25519:"):
        return None, "pinned trust key has no Ed25519 public_key"
    return public_key, None


def _manifest_signature_payload_bytes(manifest: Mapping[str, Any]) -> bytes:
    return _canonical_json_bytes(
        {
            "manifest_version": manifest["manifest_version"],
            "canonicalization_profile": manifest["canonicalization_profile"],
            "keys": manifest["keys"],
        }
    )


class UnsignedKeyListError(ValueError):
    """The list carries no signature at all."""


class RetiredKeyListSignerError(ValueError):
    """The list's signature is genuine, but its signer has since been retired."""


def _is_same_key_source(source: str, other: str | Path | None) -> bool:
    if other is None:
        return False
    if source.startswith(("http://", "https://")) or str(other).startswith(("http://", "https://")):
        return source == str(other)
    return Path(source).resolve() == Path(other).resolve()


def _check_key_list_signature(
    signature: Any,
    *,
    payload_hash: str,
    trust_entries: list[dict[str, Any]],
) -> None:
    """Raise unless ``signature`` is one a current pinned export key made."""

    if not isinstance(signature, Mapping):
        raise ValueError("public key manifest is missing manifest_signature")
    if signature.get("signature_type") != "ed25519.content_hash.v1":
        raise ValueError("public key manifest signature_type is unsupported")
    if signature.get("purpose") != "export_signing":
        raise ValueError("public key manifest must be signed by export_signing")
    signer_key_id = signature.get("key_id")
    content_hash_value = signature.get("content_hash")
    signature_value = signature.get("signature")
    if not (
        isinstance(signer_key_id, str)
        and isinstance(content_hash_value, str)
        and isinstance(signature_value, str)
    ):
        raise ValueError("public key manifest signature fields are incomplete")
    if payload_hash != content_hash_value:
        raise ValueError("public key manifest content_hash does not match signed fields")

    # The list does not sign when it was made, so ``generated_at`` proves
    # nothing: the signer must be trusted now, not at a time the file claims.
    pinned = [
        entry
        for entry in trust_entries
        if entry.get("key_id") == signer_key_id and entry.get("purpose") == "export_signing"
    ]
    withdrawn = _key_withdrawn(pinned, "export_signing")
    if withdrawn is not None:
        raise ValueError(
            f"public key manifest signer {signer_key_id!r} is {withdrawn} in the trust root"
        )
    if len(pinned) != 1:
        raise ValueError(
            "public key manifest signer is not a key the trust root pins "
            "(no unique active pinned trust key resolved)"
        )
    public_key = pinned[0].get("public_key")
    if not isinstance(public_key, str):
        raise ValueError("public key manifest signature does not verify")
    problem = _digest_signature_problem(
        signature,
        name=_signature_message.PUBLIC_KEY_MANIFEST,
        digest=payload_hash,
        public_key=public_key,
        signature=signature_value,
    )
    if problem is not None:
        raise ValueError(
            "public key manifest " + problem.text("signature does not verify")
        )
    if pinned[0].get("status") == "retired" or not _entry_covers(
        {**pinned[0], "status": "active"}, datetime.now(timezone.utc)
    ):
        raise RetiredKeyListSignerError(
            "public key manifest signer is retired in the trust root, and the list "
            "carries no signed time that shows it was made before that"
        )


def _verify_public_key_manifest_signature(
    body: Mapping[str, Any],
    *,
    source: str,
) -> list[str]:
    """Return the ids of the pinned export keys that signed the list, or raise.

    After a rotation a list carries one signature by the previous key and one
    by the current key (``additional_signatures``), so that a verifier which
    knows only one of the two can still accept it. One good signature is enough.
    """
    if "manifest_signature" not in body and "additional_signatures" not in body:
        raise UnsignedKeyListError(
            "the key list is not signed, so nothing shows that Keel issued it. "
            "Omit it to use the built-in trust root, or pass --trust-root with a "
            "list you obtained from Keel yourself, not from the evidence"
        )
    if body.get("manifest_version") != "keel.public_key_manifest.v1":
        raise ValueError("public key manifests must use keel.public_key_manifest.v1")
    if body.get("canonicalization_profile") != "keel.canonical_json.payload.v1":
        raise ValueError("public key manifest canonicalization_profile is unsupported")
    additional = body.get("additional_signatures", [])
    if not isinstance(additional, list):
        raise ValueError("public key manifest additional_signatures must be a list")
    payload_hash = _content_hash(_manifest_signature_payload_bytes(body))

    trust_root_source = _bundled_or_pinned_trust_root()
    if _is_same_key_source(source, trust_root_source):
        trust_entries = _normalize_key_manifest_entries(body)
    else:
        trust_entries = _read_key_manifest(trust_root_source)
    trust_entries = _with_withdrawals(trust_entries, _bundled_root_entries())
    signers: list[str] = []
    errors: list[ValueError] = []
    for signature in (body.get("manifest_signature"), *additional):
        try:
            _check_key_list_signature(
                signature, payload_hash=payload_hash, trust_entries=trust_entries
            )
            signers.append(str(signature["key_id"]))
        except ValueError as exc:
            errors.append(exc)
    if signers:
        return signers
    raise next((e for e in errors if isinstance(e, RetiredKeyListSignerError)), errors[0])


def _normalize_key_manifest_entries(body: Mapping[str, Any]) -> list[dict[str, Any]]:
    default_purpose = body.get("purpose") if isinstance(body.get("purpose"), str) else None
    keys = body.get("keys")
    entries: list[dict[str, Any]] = []
    if not isinstance(keys, list):
        return entries
    for entry in keys:
        if not isinstance(entry, dict):
            continue
        normalized = dict(entry)
        if default_purpose is not None and not isinstance(normalized.get("purpose"), str):
            normalized["purpose"] = default_purpose
        public_key_b64 = normalized.get("public_key_b64")
        if not isinstance(normalized.get("public_key"), str) and isinstance(public_key_b64, str):
            public_key_material = public_key_b64.removeprefix("ed25519:")
            normalized["public_key"] = f"ed25519:{public_key_material}"
        if "valid_from" not in normalized and "active_from" in normalized:
            normalized["valid_from"] = normalized.get("active_from")
        if "valid_to" not in normalized and "active_to" in normalized:
            normalized["valid_to"] = normalized.get("active_to")
        if "status" not in normalized and ("active_to" in normalized or "valid_to" in normalized):
            normalized["status"] = "active" if normalized.get("valid_to") is None else "retired"
        entries.append(normalized)
    return entries


def _read_key_list(source: str) -> dict[str, Any]:
    if source.startswith(("http://", "https://")):
        with urllib.request.urlopen(source, timeout=10) as resp:
            body = strict_json.loads(resp.read().decode("utf-8"))
    else:
        body = strict_json.loads(Path(source).read_text(encoding="utf-8"))
    if not isinstance(body, dict) or not isinstance(body.get("keys"), list):
        raise ValueError(f"Key manifest at {source!r} must be a JSON object with a 'keys' list")
    return body


def _read_key_manifest(source: str) -> list[dict[str, Any]]:
    """Read a key list from a file or URL, only if something vouches for it.

    A list is accepted when it is the trust root itself (bundled, or the one the
    caller pinned with ``--trust-root``), or when an export key the trust root
    pins signed it. Whether it needs a signature is never read from the list: a
    list that arrives with the evidence could just leave the field out.
    """
    source = str(source)
    body = _read_key_list(source)
    if _is_same_key_source(source, _UNAUTHENTICATED_KEY_LIST.get()) or _is_same_key_source(
        source, _AUTHENTICATED_KEY_SNAPSHOT.get()
    ):
        return _normalize_key_manifest_entries(body)
    if _is_same_key_source(source, _bundled_or_pinned_trust_root()):
        # The caller vouches for this file. If it states a signature, that must hold.
        if "manifest_signature" in body or "additional_signatures" in body:
            _verify_public_key_manifest_signature(body, source=source)
        elif body.get("manifest_version") == "keel.public_key_manifest.v1":
            raise ValueError("public key manifest is missing manifest_signature")
        return _normalize_key_manifest_entries(body)
    _verify_public_key_manifest_signature(body, source=source)
    return _normalize_key_manifest_entries(body)


def _load_key_manifest(source: str) -> list[dict[str, Any]]:
    """Load a key list that something vouches for (``_read_key_manifest``).

    A key that this release's trust root or the refreshed trust root withdrew
    stays withdrawn in every other manifest: an older copy, saved before a key
    was stolen, cannot bring the key back.
    """
    return _with_withdrawals(_read_key_manifest(source), _known_withdrawals())


def _bundled_root_entries() -> list[dict[str, Any]]:
    """The trust root in this installation. It is the anchor, so nothing signs it here."""
    try:
        body = json.loads(DEFAULT_TRUST_ROOT_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return _normalize_key_manifest_entries(body) if isinstance(body, dict) else []


def _known_withdrawals() -> list[dict[str, Any]]:
    """Every entry the bundled or the refreshed trust root marks as withdrawn."""
    entries = _bundled_root_entries()
    if CACHED_TRUST_ROOT_PATH.exists():
        # The refreshed root is signed by a key the bundled root pins, not by
        # one an explicit --trust-root names.
        token = _SIGNED_KEY_MANIFEST_TRUST_ROOT.set(None)
        try:
            entries = entries + _read_key_manifest(str(CACHED_TRUST_ROOT_PATH))
        except (OSError, ValueError, KeyError):
            pass  # An unreadable cache withdraws nothing; using it as the root still fails.
        finally:
            _SIGNED_KEY_MANIFEST_TRUST_ROOT.reset(token)
    return [entry for entry in entries if _entry_withdrawn_label(entry) is not None]


def _raw_public_key(entry: Mapping[str, Any]) -> str | None:
    value = entry.get("public_key")
    return value.removeprefix("ed25519:") if isinstance(value, str) else None


def _withdrawal_for(
    public_key: str | None,
    purpose: Any,
    withdrawals: Iterable[Mapping[str, Any]],
) -> Mapping[str, Any] | None:
    """The mark that applies to a key: a theft for any purpose, a revocation for its own."""
    revoked = None
    for mark in withdrawals:
        if public_key is None or _raw_public_key(mark) != public_key:
            continue
        if _entry_compromise_label(mark) is not None:
            return mark
        if mark.get("purpose") == purpose and revoked is None:
            revoked = mark
    return revoked


def _with_withdrawals(
    entries: list[dict[str, Any]],
    withdrawals: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Copy withdrawal marks onto the same keys in another manifest."""
    marks = [mark for mark in withdrawals if _entry_withdrawn_label(mark) is not None]
    if not marks:
        return entries
    result = []
    for entry in entries:
        mark = _withdrawal_for(_raw_public_key(entry), entry.get("purpose"), marks)
        if mark is not None and _entry_compromise_label(entry) is None:
            earlier = _parse_iso_or_none(entry.get("revoked_at"))
            stated = _parse_iso_or_none(mark.get("revoked_at"))
            entry = dict(entry)
            for field in ("status", "compromised_at", "compromise_reason", "revocation_reason"):
                if mark.get(field) is not None:
                    entry[field] = mark[field]
            if earlier is None or stated is None or stated < earlier:
                entry["revoked_at"] = mark.get("revoked_at")
        result.append(entry)
    return result


def _evidence_key_list_source(path: str | Path) -> tuple[str | None, str | None]:
    """Decide whether a key list carried inside the evidence may be used.

    Whoever made the evidence also chose this list, so it names trusted keys
    only when its own signature verifies under the trust root. Returns
    ``(source, None)`` when it does and ``(None, reason)`` when it does not.
    """
    source = str(path)
    try:
        _load_key_manifest(source)
    except UnsignedKeyListError:
        return None, "it is not signed"
    except Exception as exc:
        return None, str(exc)
    return source, None


def _resolve_from_manifest(
    manifest_entries: list[dict[str, Any]],
    *,
    key_id: str | None,
    purpose: str,
    signing_time: datetime | None = None,
) -> tuple[str | None, dict[str, Any] | None, str | None]:
    """Pick the right entry from the manifest.

    Returns ``(public_key, entry, error)``.  Error is a human-readable string
    if no resolution is possible; ``public_key`` and ``entry`` are None in
    that case.

    When the artifact has no ``key_id`` and the manifest has multiple
    candidates for the purpose, ``signing_time`` (parsed from the artifact's
    ``signed_at`` or ``computed_at`` field) filters candidates to those
    whose ``[valid_from, valid_to]`` window covers it. If signing_time is
    None, the verifier falls back to the legacy "single candidate" rule
    so older artifacts without a signing timestamp remain verifiable.
    """
    purpose_entries = [e for e in manifest_entries if e.get("purpose") == purpose]
    if not purpose_entries:
        return (
            None,
            None,
            f"key manifest contains no entry with purpose={purpose!r}",
        )

    if key_id is not None:
        matches = [e for e in purpose_entries if e.get("key_id") == key_id]
        if not matches:
            return (
                None,
                None,
                f"key_id {key_id!r} not found in key manifest for purpose={purpose!r}",
            )
        # A key may be listed once per validity window. Naming a key does not
        # extend its window: ``_key_entry_refusal`` refuses an entry that does
        # not cover the signing time.
        covering = [e for e in matches if _entry_covers(e, signing_time)]
        entry = covering[0] if covering else matches[0]
        pub = entry.get("public_key")
        if not isinstance(pub, str):
            return None, None, "matched manifest entry has no public_key"
        return pub, entry, None

    # Legacy artifact (no key_id). When the artifact carries no parseable
    # signing timestamp, retain the single-candidate rule for back-compat
    # with older artifacts.
    if signing_time is None:
        if len(purpose_entries) != 1:
            return (
                None,
                None,
                (
                    "artifact has no key_id and the key manifest does not contain a "
                    "single legacy fallback for purpose="
                    + repr(purpose)
                    + f" ({len(purpose_entries)} candidates)"
                ),
            )
        entry = purpose_entries[0]
        pub = entry.get("public_key")
        if not isinstance(pub, str):
            return None, None, "legacy fallback manifest entry has no public_key"
        return pub, entry, None

    # Filter manifest candidates by their active window vs. signing_time.
    active = _filter_by_active_window(purpose_entries, signing_time)
    if len(active) == 1:
        entry = active[0]
        pub = entry.get("public_key")
        if not isinstance(pub, str):
            return None, None, "matching manifest entry has no public_key"
        return pub, entry, None

    if len(active) == 0:
        return (
            None,
            None,
            (
                f"no manifest entries for purpose={purpose!r} were active at "
                f"signing time {signing_time.isoformat()} "
                f"({len(purpose_entries)} candidates evaluated); manifest may "
                "be missing key history"
            ),
        )

    return (
        None,
        None,
        (
            f"multiple manifest entries for purpose={purpose!r} were active at "
            f"signing time {signing_time.isoformat()} "
            f"({len(active)} candidates); manifest is ambiguous within active window"
        ),
    )


def _key_entry_refusal(
    entry: Mapping[str, Any],
    purpose: str,
    signing_time: datetime | None,
) -> str | None:
    """Why a manifest entry may not verify an artifact signed at ``signing_time``.

    One rule for every place that picks a key from a manifest; None means the
    key may be used.

    - A key marked compromised is refused for every purpose, whatever time the
      artifact claims.
    - A Permit signing key that was only revoked keeps verifying what it signed
      inside its validity window before that time. Any other key is refused
      once it is marked revoked, whatever time the artifact claims.
    - A key in a state this verifier does not know is refused.
    - A signing time outside the key's validity window, or in the future, is
      refused. So is a retired key that gives no end date, and a key whose
      window has an end when the artifact names no signing time.
    """
    label = _entry_withdrawn_label(entry)
    if label is not None and not (
        label == "revoked"
        and purpose == PERMIT_BINDING_SIGNING_PURPOSE
        and _permit_historical_key_eligible(entry, signing_time)
    ):
        return label
    if signing_time is None:
        if _entry_needs_signing_time(entry):
            return f"{entry.get('status') or 'time-limited'}, and the artifact names no signing time,"
        return None
    if _signing_time_in_future(signing_time):
        return f"named for a signing time in the future ({signing_time.isoformat()})"
    if not _filter_by_active_window([dict(entry)], signing_time):
        return (
            f"{entry.get('status') or 'listed'} and was not valid at {signing_time.isoformat()} "
            f"(valid_from={entry.get('valid_from')} valid_to={entry.get('valid_to')})"
        )
    return None


def _key_entry_trusted_at(
    entry: Mapping[str, Any],
    purpose: str,
    signing_time: datetime | None,
) -> bool:
    return _key_entry_refusal(entry, purpose, signing_time) is None


def _pinned_key_refusal(public_key: str, purpose: str) -> str | None:
    """Refuse a key given directly when a Keel trust root says it was withdrawn.

    A key given with a flag, or embedded in the artifact, has no manifest entry
    of its own, so its status comes from the bundled and refreshed trust roots.
    """
    mark = _withdrawal_for(public_key.removeprefix("ed25519:"), purpose, _known_withdrawals())
    if mark is None:
        return None
    label = _entry_withdrawn_label(mark)
    if label == "revoked" and purpose == PERMIT_BINDING_SIGNING_PURPOSE:
        return None  # It may still verify what it signed before; no time is known here.
    return f"the given key is {label} in the Keel trust root (key_id {mark.get('key_id')!r})"


def _resolve_trust_key(
    *,
    artifact_pub: str | None,
    artifact_key_id: str | None,
    purpose: str,
    expected_public_key: str | None,
    public_key_url: str | None,
    key_manifest_source: str | None,
    signing_time: datetime | None = None,
) -> tuple[str | None, str, str | None]:
    """Resolve which public key to trust for verifying an artifact.

    Returns ``(trusted_public_key, trust_source, error)``.  When ``error`` is
    not None, the trusted key is None and verification must abort.

    ``signing_time`` (parsed from the artifact) lets the manifest path
    filter retired candidates by their active window. None falls back to
    the legacy single-candidate rule.

    ``_key_entry_refusal`` holds the rule for a manifest entry, and it applies
    to every caller, with or without a ``key_id``. There is no switch to skip
    this: the check was once opt-in per caller, and most callers never opted in.
    """
    if expected_public_key is not None:
        refusal = _pinned_key_refusal(expected_public_key, purpose)
        if refusal is not None:
            return None, "", refusal
        return expected_public_key, "user-supplied", None

    if public_key_url is not None:
        try:
            with urllib.request.urlopen(public_key_url, timeout=10) as resp:
                body = strict_json.loads(resp.read().decode("utf-8"))
            pub = body.get("public_key")
            if not isinstance(pub, str) or not pub.startswith("ed25519:"):
                return None, "", f"unexpected response shape from {public_key_url}"
            refusal = _pinned_key_refusal(pub, purpose)
            if refusal is not None:
                return None, "", refusal
            return pub, f"fetched from {public_key_url}", None
        except Exception as exc:
            return None, "", f"could not fetch public key: {exc}"

    if key_manifest_source is not None:
        try:
            entries = _load_key_manifest(key_manifest_source)
        except Exception as exc:
            return None, "", f"could not load key manifest: {exc}"
        pub, entry, err = _resolve_from_manifest(
            entries,
            key_id=artifact_key_id,
            purpose=purpose,
            signing_time=signing_time,
        )
        if err is not None:
            return None, "", err
        assert pub is not None and entry is not None
        same_key = [e for e in entries if e.get("purpose") == purpose and (
            e.get("public_key") == pub or e.get("key_id") == entry.get("key_id")
        )]
        refusal = _key_withdrawn(same_key, purpose) or _key_entry_refusal(
            entry, purpose, signing_time
        )
        if refusal is not None:
            return None, "", (
                f"key_id {entry.get('key_id')!r} is {refusal} in the key "
                f"manifest for purpose={purpose!r}"
            )
        # Only the wheel's known bundled root establishes production-root
        # provenance here. An explicit or refreshed manifest can authenticate
        # a signature without establishing that its anchor is Keel production.
        manifest_label = "key manifest"
        if not key_manifest_source.startswith(("http://", "https://")) and (
            Path(key_manifest_source).resolve() == DEFAULT_TRUST_ROOT_PATH.resolve()
        ):
            manifest_label = "bundled Keel production trust root"
        elif _is_same_key_source(key_manifest_source, _UNAUTHENTICATED_KEY_LIST.get()):
            manifest_label = UNAUTHENTICATED_KEY_LIST_TRUST_SOURCE
        elif _SIGNED_KEY_MANIFEST_TRUST_ROOT.get():
            manifest_label = USER_TRUST_ROOT_TRUST_SOURCE
        return pub, (
            f"{manifest_label} ({key_manifest_source}) "
            f"key_id={entry.get('key_id')} status={entry.get('status')}"
        ), None

    if artifact_pub is not None:
        refusal = _pinned_key_refusal(artifact_pub, purpose)
        if refusal is not None:
            return None, "", refusal
        return artifact_pub, "self-attested (embedded public_key)", None

    return None, "", "no trust key available (artifact is unsigned)"


def _bundled_key_manifest_source() -> str | None:
    return str(DEFAULT_TRUST_ROOT_PATH) if DEFAULT_TRUST_ROOT_PATH.exists() else None


def _key_list_index(entries: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    return {
        (str(entry.get("purpose")), str(entry.get("key_id"))): entry
        for entry in entries
        if entry.get("key_id") is not None
    }


def _key_list_state(entry: Mapping[str, Any]) -> tuple[Any, ...]:
    """The parts of a key entry that decide what the key may verify."""
    return (
        entry.get("public_key"),
        entry.get("status"),
        *(
            _parse_iso_or_none(entry.get(field)) or entry.get(field)
            for field in ("valid_from", "valid_to", "revoked_at", "compromised_at")
        ),
    )


def _older_key_list_reason(held: Mapping[str, Any], offered: Mapping[str, Any]) -> str | None:
    """Why ``offered`` is an older key list than ``held``, or None if it is not.

    A key list carries no version number, and its ``generated_at`` is optional
    and outside the signature. So the signed entries are compared: a later list
    keeps every key and never takes back a retirement, a revocation or a
    compromise. The date only settles lists that lose nothing.
    """
    held_keys = _key_list_index(_normalize_key_manifest_entries(held))
    offered_keys = _key_list_index(_normalize_key_manifest_entries(offered))
    for identity, before in held_keys.items():
        purpose, key_id = identity
        name = f"{purpose} key {key_id}"
        after = offered_keys.get(identity)
        if after is None:
            return f"it does not list {name}"
        if after.get("public_key") != before.get("public_key"):
            return f"it gives another public key for {name}"
        for status, field in (("compromised", "compromised_at"), ("revoked", "revoked_at")):
            if before.get("status") != status and before.get(field) is None:
                continue
            if after.get("status") != status and after.get(field) is None:
                return f"it does not say that {name} is {status}"
            was, now = _parse_iso_or_none(before.get(field)), _parse_iso_or_none(after.get(field))
            if was is not None and (now is None or now > was):
                return f"it gives no date, or a later one, for when {name} was {status}"
        was, now = _parse_iso_or_none(before.get("valid_to")), _parse_iso_or_none(after.get("valid_to"))
        if (was is not None and (now is None or now > was)) or (
            before.get("status") == "retired" and after.get("status") == "active"
        ):
            return f"it does not say that {name} is retired, or gives a later date"
    held_at = _parse_iso_or_none(held.get("generated_at"))
    offered_at = _parse_iso_or_none(offered.get("generated_at"))
    if held_at is not None and offered_at is not None and offered_at < held_at:
        held_state = {key: _key_list_state(entry) for key, entry in held_keys.items()}
        offered_state = {key: _key_list_state(entry) for key, entry in offered_keys.items()}
        if held_state != offered_state:
            return f"it is dated {offered.get('generated_at')}, before {held.get('generated_at')}"
    return None


def _key_list_from_file(path: Path) -> dict[str, Any] | None:
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return body if isinstance(body, dict) and isinstance(body.get("keys"), list) else None


def _held_key_lists() -> list[tuple[str, dict[str, Any]]]:
    """The key lists a refresh must not go back from: this release's and the cached one.

    A cached file that is unsigned, or not signed by a key this release pins,
    is not held against a new list, so a refresh can still repair it.
    """
    held: list[tuple[str, dict[str, Any]]] = []
    bundled = _key_list_from_file(DEFAULT_TRUST_ROOT_PATH)
    if bundled is not None:
        held.append(("the list in this release", bundled))
    cached = _key_list_from_file(CACHED_TRUST_ROOT_PATH)
    if cached is not None and cached.get("manifest_version") == "keel.public_key_manifest.v1":
        try:
            _verify_public_key_manifest_signature(cached, source=str(CACHED_TRUST_ROOT_PATH))
        except (OSError, ValueError):
            pass
        else:
            held.append(("the cached list", cached))
    return held


def _refused_key_list_reason(
    held_lists: list[tuple[str, dict[str, Any]]],
    offered: Mapping[str, Any],
    signers: Iterable[str],
) -> str | None:
    """Why a correctly signed key list must not replace the ones already held.

    ``signers`` are the keys whose signature on the list verified. A list made
    during a rotation has two; one that no held list withdrew is enough.
    """
    marks: dict[str, str] = {}
    for label, held in held_lists:
        for entry in _normalize_key_manifest_entries(held):
            if entry.get("purpose") == "export_signing" and (
                mark := _entry_withdrawn_label(entry)
            ):
                marks.setdefault(str(entry.get("key_id")), f"which {label} marks {mark}")
    signers = list(signers)
    if all(signer in marks for signer in signers):
        named = "; ".join(f"key {signer}, {marks[signer]}" for signer in signers)
        return f"it is signed by {named or 'no key this release pins'}"
    for label, held in held_lists:
        older = _older_key_list_reason(held, offered)
        if older is not None:
            return f"it is older than {label}: {older}"
    return None


def _unknown_key_list_signer(payload: Any) -> str | None:
    """The key id that signed ``payload``, if this release lists none of its signers."""
    if not isinstance(payload, Mapping):
        return None
    additional = payload.get("additional_signatures")
    blocks = [payload.get("manifest_signature"), *(additional if isinstance(additional, list) else [])]
    named = [b["key_id"] for b in blocks if isinstance(b, Mapping) and isinstance(b.get("key_id"), str)]
    bundled = _key_list_from_file(DEFAULT_TRUST_ROOT_PATH)
    if not named or bundled is None:
        return None
    known = _key_list_index(_normalize_key_manifest_entries(bundled))
    return None if any(("export_signing", key_id) in known for key_id in named) else named[0]


_STALE_CACHE_WARNING_EMITTED = False


def _cached_key_manifest_source() -> str | None:
    """Path to the user-refreshed manifest at ``~/.keel-verifier/trust-root.json`` if usable.

    A cache left over from before this release was installed is not used: it
    would hide a rotation or a compromise the release already knows about. A
    cached list that shares no key with the release belongs to another Keel
    instance and is used as it is.
    """
    global _STALE_CACHE_WARNING_EMITTED
    if not CACHED_TRUST_ROOT_PATH.exists():
        return None
    cached, bundled = _key_list_from_file(CACHED_TRUST_ROOT_PATH), _key_list_from_file(DEFAULT_TRUST_ROOT_PATH)
    if cached is not None and bundled is not None:
        shared = _key_list_index(_normalize_key_manifest_entries(cached)).keys() & (
            _key_list_index(_normalize_key_manifest_entries(bundled)).keys()
        )
        reason = _older_key_list_reason(bundled, cached) if shared else None
        if reason is not None:
            if not _STALE_CACHE_WARNING_EMITTED:
                _STALE_CACHE_WARNING_EMITTED = True
                print(
                    f"WARNING: not using the cached key list {CACHED_TRUST_ROOT_PATH}: {reason}. "
                    "Using the newer list in this release.",
                    file=sys.stderr,
                )
            return None
    return str(CACHED_TRUST_ROOT_PATH)


def _bundled_or_pinned_trust_root() -> str:
    """The list that vouches for other lists. The refreshed cache never does."""
    return _SIGNED_KEY_MANIFEST_TRUST_ROOT.get() or str(DEFAULT_TRUST_ROOT_PATH)


def _pinned_key_manifest_source() -> str | None:
    return (
        _UNAUTHENTICATED_KEY_LIST.get()
        or _SIGNED_KEY_MANIFEST_TRUST_ROOT.get()
        or _cached_key_manifest_source()
        or _bundled_key_manifest_source()
    )


def _key_manifest_source_for_args(args: argparse.Namespace) -> str | None:
    """Resolve which trust-root source to use for a verification run.

    Resolution order:
      1. ``--unauthenticated-key-list``, then ``--key-manifest`` / ``--key-manifest-url``.
      2. Self-attested mode short-circuits to no manifest.
      3. ``--trust-root``.
      4. Cached manifest at ``~/.keel-verifier/trust-root.json`` (populated by
         ``keel-verify refresh-keys``), unless the bundled one is newer.
      5. Bundled trust root shipped with the wheel.
    """
    explicit = (
        getattr(args, "unauthenticated_key_list", None)
        or getattr(args, "key_manifest", None)
        or getattr(args, "key_manifest_url", None)
    )
    if explicit:
        return str(explicit)
    if getattr(args, "self_attested", False):
        return None
    return getattr(args, "trust_root", None) or _pinned_key_manifest_source()


# Keel signs exports, checkpoints, key lists and export envelopes the same way:
# a bare "sha256:<hex>" string that does not say which one it is, today with
# one key. Until the signed message carries a type, each reader refuses bytes
# that have the form of another signed document.
_CHECKPOINT_PREIMAGE_LINE_RE = re.compile(rb"[^\n]+:\d+:(sha256:)?[0-9a-f]{64}")
_SINGLE_FILE_PROFILES = (
    "keel.permit_exact/",
    "keel.permit_co_signature/",
    "keel.mcp_review_journey/",
)


def _export_signed_as_other_type(export_data: bytes) -> str | None:
    """Name the other signed document these export bytes are, or None."""

    lines = export_data.rstrip(b"\n").split(b"\n")
    if all(_CHECKPOINT_PREIMAGE_LINE_RE.fullmatch(line) for line in lines):
        return "an integrity checkpoint"
    if not export_data.lstrip().startswith(b"{"):
        return None
    try:
        document = json.loads(export_data.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    if document.get("manifest_version") == "keel.public_key_manifest.v1":
        return "a public key list"
    if document.get("version") in (EXPORT_ENVELOPE_VERSION, WHOLE_MANIFEST_ENVELOPE_VERSION):
        return "an export envelope"
    profile = document.get("profile")
    if isinstance(profile, str) and profile.startswith(_SINGLE_FILE_PROFILES):
        return f"the body of a single-file {profile} bundle"
    return None


def _walk_structure_fail(message: str) -> int:
    print(f"FAILED: {message}", file=sys.stderr)
    return 1


def _scope_label(chain_scope: Any) -> str:
    return "<none>" if chain_scope is None else str(chain_scope)


def _sequence_sort_key(entry: dict[str, Any]) -> tuple[bool, int]:
    sequence_number = _optional_sequence_number(entry)
    return (
        sequence_number is None,
        sequence_number if sequence_number is not None else 0,
    )


def _walk_array_order_fail(
    chain_scope: Any,
    entries: list[dict[str, Any]],
) -> int | None:
    for index in range(1, len(entries)):
        previous = entries[index - 1]
        current = entries[index]
        try:
            previous_sequence = _optional_sequence_number(previous)
            current_sequence = _optional_sequence_number(current)
        except (TypeError, ValueError) as exc:
            return _walk_fail(
                WALK_SEQUENCE_INVERSION,
                f"event_id={_entry_id(current)} {exc}",
            )
        if previous_sequence is None or current_sequence is None:
            continue
        if current_sequence < previous_sequence:
            return _walk_fail(
                WALK_SEQUENCE_INVERSION,
                (
                    f"chain_scope={_scope_label(chain_scope)} "
                    f"prev_event_id={_entry_id(previous)} "
                    f"prev_sequence_number={previous_sequence} "
                    f"event_id={_entry_id(current)} "
                    f"sequence_number={current_sequence}"
                ),
            )
    return None


def _walk_duplicate_sequence_fail(
    chain_scope: Any,
    entries: list[dict[str, Any]],
) -> int | None:
    seen: dict[int, dict[str, Any]] = {}
    for entry in entries:
        try:
            sequence_number = _optional_sequence_number(entry)
        except (TypeError, ValueError) as exc:
            return _walk_fail(
                WALK_SEQUENCE_INVERSION,
                f"event_id={_entry_id(entry)} {exc}",
            )
        if sequence_number is None:
            continue
        if sequence_number in seen:
            return _walk_fail(
                WALK_SEQUENCE_INVERSION,
                (
                    f"chain_scope={_scope_label(chain_scope)} "
                    f"event_id={_entry_id(entry)} "
                    f"previous_event_id={_entry_id(seen[sequence_number])} "
                    f"duplicate_sequence_number={sequence_number}"
                ),
            )
        seen[sequence_number] = entry
    return None


def _load_audit_export_bundle_for_optional_check(
    export_data: bytes,
    *,
    label: str,
) -> tuple[dict[str, Any] | None, int | None]:
    try:
        bundle = _load_export_json_document(export_data)
    except Exception as exc:
        return None, _walk_structure_fail(f"export is not JSON: {exc}")

    if not isinstance(bundle, dict):
        return None, _walk_structure_fail("bundle must be a JSON object")
    if bundle.get("bundle_type") != "audit_export_bundle":
        return None, _walk_structure_fail(
            "bundle_type must be 'audit_export_bundle'",
        )

    schema_version = bundle.get("schema_version")
    if schema_version not in {1, 2}:
        return None, _walk_structure_fail(
            "schema_version must be 1 or 2",
        )
    if schema_version == 1:
        print(
            f"{label}: bundle has no chain entries (schema_version=1, "
            "request with ?include_chain_entries=true to enable verification)"
        )
        return None, 0
    if bundle.get("include_chain_entries") is not True:
        return None, _walk_structure_fail(
            "schema_version=2 requires include_chain_entries=true",
        )
    return bundle, None


def _record_permit_id(record: dict[str, Any]) -> str | None:
    permit = record.get("permit")
    if not isinstance(permit, dict):
        return None
    permit_id = permit.get("id")
    return permit_id if isinstance(permit_id, str) and permit_id else None


def _record_permit_binding_request_hash(record: dict[str, Any]) -> str | None:
    permit = record.get("permit")
    if not isinstance(permit, dict):
        return None
    value = permit.get("binding_request_hash")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _entry_inline_permit_id(entry: dict[str, Any]) -> str | None:
    value = entry.get("permit_id")
    if isinstance(value, str) and value:
        return value
    payload = _entry_payload(entry)
    value = payload.get("permit_id")
    if isinstance(value, str) and value:
        return value
    if entry.get("resource_type") == "permit":
        value = entry.get("resource_id")
        if isinstance(value, str) and value:
            return value
    return None


def _flatten_chain_entries(
    bundle: dict[str, Any],
) -> tuple[list[dict[str, Any]] | None, int | None]:
    records = bundle.get("records")
    if not isinstance(records, list):
        return None, _walk_structure_fail("records must be a list")

    record_binding_by_permit: dict[str, str] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        record_permit_id = _record_permit_id(record)
        record_binding_request_hash = _record_permit_binding_request_hash(record)
        if record_permit_id is not None and record_binding_request_hash is not None:
            record_binding_by_permit[record_permit_id] = record_binding_request_hash

    bundle_chain_entries = bundle.get("chain_entries")
    if bundle_chain_entries is not None:
        if not isinstance(bundle_chain_entries, list):
            return None, _walk_structure_fail("chain_entries must be a list")
        flattened: list[dict[str, Any]] = []
        for entry_index, entry in enumerate(bundle_chain_entries):
            if not isinstance(entry, dict):
                return None, _walk_structure_fail(
                    f"chain_entries[{entry_index}] must be an object",
                )
            permit_id = _entry_inline_permit_id(entry)
            flattened.append(
                {
                    "entry": entry,
                    "record_index": None,
                    "entry_index": entry_index,
                    "record_permit_id": permit_id,
                    "record_binding_request_hash": record_binding_by_permit.get(
                        permit_id or "",
                    ),
                }
            )
        return flattened, None

    flattened: list[dict[str, Any]] = []
    for record_index, record in enumerate(records):
        if not isinstance(record, dict):
            return None, _walk_structure_fail(
                f"records[{record_index}] must be an object",
            )
        record_permit_id = _record_permit_id(record)
        record_binding_request_hash = _record_permit_binding_request_hash(record)
        chain_entries = record.get("chain_entries")
        if chain_entries is None:
            return None, _walk_structure_fail(
                f"records[{record_index}].chain_entries missing",
            )
        if not isinstance(chain_entries, list):
            return None, _walk_structure_fail(
                f"records[{record_index}].chain_entries must be a list",
            )
        for entry_index, entry in enumerate(chain_entries):
            if not isinstance(entry, dict):
                return None, _walk_structure_fail(
                    f"records[{record_index}].chain_entries[{entry_index}] must be an object",
                )
            flattened.append(
                {
                    "entry": entry,
                    "record_index": record_index,
                    "entry_index": entry_index,
                    "record_permit_id": record_permit_id,
                    "record_binding_request_hash": record_binding_request_hash,
                }
            )
    return flattened, None


# Fields the v1 record hash covers that a proof-bridge record carries as
# selector metadata rather than at the top level. The hash covers no payload
# content, so these four plus the top-level identity, sequence, timestamp and
# hash fields are the complete preimage.
_PROOF_BRIDGE_SELECTOR_HASH_FIELDS = ("resource_type", "resource_id", "outcome", "severity")


def _proof_bridge_walk_entry(
    record: dict[str, Any],
    *,
    derived_chain_scope: str | None,
) -> dict[str, Any]:
    """Turn one scope-faithfulness proof-bridge record into a walkable entry.

    A bridge record stands in for an event the export's filter left out. It
    carries that event's chain-hash preimage as selector metadata only: event
    identity, sequence, timestamp and hashes at the top level, and
    ``resource_type``, ``resource_id``, ``outcome`` and ``severity`` in the
    selector-only ``payload_json``. The fields are copied verbatim and the walk
    recomputes the record hash from them, so a bridge whose metadata was
    altered, or whose hash was invented to connect two records, fails exactly
    as a tampered record would. Links alone (sequence and hashes) would prove
    nothing: without the preimage, any made-up run of hashes connects.
    """

    normalized = _normalize_scope_record(record)
    source = record.get("chain_entry_ref")
    if not isinstance(source, dict):
        source = record
    payload = normalized.get("payload_json") if isinstance(normalized, dict) else None
    if not isinstance(payload, dict):
        payload = {}
    entry: dict[str, Any] = {
        "event_id": normalized.get("event_id"),
        "event_type": normalized.get("event_type"),
        "chain_scope": normalized.get("chain_scope") or derived_chain_scope,
        "sequence_number": normalized.get("sequence_number"),
        "record_hash": normalized.get("record_hash"),
        "prev_hash": normalized.get("prev_hash"),
        "created_at": normalized.get("created_at"),
        "chain_format_version": _chain_format_version(normalized),
        "payload_json": payload,
    }
    for field in ("payload_digest", "metadata_digest", "payload_complete"):
        value = _first_present(record, field)
        if value is None:
            value = _first_present(source, field)
        if value is not None:
            entry[field] = value
    for field in _PROOF_BRIDGE_SELECTOR_HASH_FIELDS:
        if field in record:
            entry[field] = record[field]
        elif field in source:
            entry[field] = source[field]
        else:
            entry[field] = payload.get(field)
    return entry


def _walk_entry_identity(entry: dict[str, Any]) -> tuple[Any, ...] | None:
    """Everything a record hash commits to, plus the stated hashes.

    Two entries with the same identity are the same chain entry supplied
    twice, so keeping one loses nothing: the kept copy's hash is still
    recomputed. Anything short of full equality is left for the walk's
    duplicate-sequence check to refuse.
    """

    try:
        created_at = _parse_record_hash_timestamp(entry.get("created_at"))
    except (TypeError, ValueError):
        return None
    if created_at.tzinfo is not None:
        created_at = created_at.replace(tzinfo=None)
    sequence_number = entry.get("sequence_number")
    if isinstance(sequence_number, bool) or not isinstance(sequence_number, int):
        return None
    return (
        entry.get("chain_scope"),
        sequence_number,
        entry.get("event_id"),
        entry.get("event_type"),
        entry.get("resource_type") or "",
        entry.get("resource_id") or "",
        entry.get("outcome") or "",
        entry.get("severity"),
        created_at.strftime("%Y-%m-%dT%H:%M:%S.%f"),
        entry.get("prev_hash"),
        entry.get("record_hash"),
        str(_chain_format_version(entry)),
        str(entry.get("payload_digest")),
        str(entry.get("metadata_digest")),
    )


def _governance_events_proof_bridge_arrays(
    bundle: dict[str, Any],
    *,
    derived_chain_scope: str | None,
) -> tuple[list[list[dict[str, Any]]], int | None]:
    """Return the export's own proof-bridge records, one array per segment.

    They are read only from the signed payload's ``scope_faithfulness``
    block, whose released semantics define ``proof_bridge_records`` as
    out-of-scope records "supplied only to satisfy continuity". An export
    without that block contributes nothing, which leaves the walk exactly as
    it was. A block that is present but whose bridge list is not a list of
    objects fails closed rather than being skipped.
    """

    block = bundle.get("scope_faithfulness")
    if not isinstance(block, dict):
        return [], None
    segments = block.get("segments")
    if not isinstance(segments, list):
        return [], None
    arrays: list[list[dict[str, Any]]] = []
    for segment_index, segment in enumerate(segments):
        if not isinstance(segment, dict):
            continue
        evidence = segment.get("chain_evidence")
        if not isinstance(evidence, dict) or "proof_bridge_records" not in evidence:
            continue
        bridges = evidence.get("proof_bridge_records")
        label = f"scope_faithfulness.segments[{segment_index}].chain_evidence.proof_bridge_records"
        if not isinstance(bridges, list):
            return [], _walk_structure_fail(f"{label} must be a list")
        converted: list[dict[str, Any]] = []
        for bridge_index, bridge in enumerate(bridges):
            if not isinstance(bridge, dict):
                return [], _walk_structure_fail(f"{label}[{bridge_index}] must be an object")
            converted.append(
                _proof_bridge_walk_entry(bridge, derived_chain_scope=derived_chain_scope)
            )
        arrays.append(converted)
    return arrays, None


def _derived_chain_scope(export: Mapping[str, Any]) -> str | None:
    """The chain a project's events are on, for records that do not state it."""
    project_id = export.get("project_id")
    return f"project:{project_id}" if isinstance(project_id, str) and project_id else None


def _governance_record_as_chain_entry(
    record: dict[str, Any], *, derived_chain_scope: str | None
) -> dict[str, Any]:
    """Read an exported event record as the chain entry its record hash covers.

    ``created_at`` in a record is when the row was written. The hash covers
    ``occurred_at``. A chain scope the record states itself is kept, so a wrong
    one still fails.
    """
    entry = dict(record)
    entry["chain_format_version"] = _chain_format_version(record)
    entry["created_at"] = record.get("occurred_at") or record.get("created_at")
    if "payload_json" not in entry and isinstance(record.get("payload"), dict):
        entry["payload_json"] = record["payload"]
    if not entry.get("chain_scope") and derived_chain_scope is not None:
        entry["chain_scope"] = derived_chain_scope
    return entry


def _governance_events_export_as_walk_bundle(
    bundle: dict[str, Any],
) -> tuple[dict[str, Any] | None, int | None, int]:
    """Convert a governance-events export into walkable chain-entry arrays.

    The records are the disclosed events. A filtered export's records are not
    contiguous, so on their own they cannot show that the chain runs unbroken
    from one to the next. The export's proof-bridge records supply the
    omitted events' chain-hash preimages (selector metadata only), and are
    walked alongside the records: every hash is recomputed and every link
    checked across the union. Bridges are never counted as disclosed records.

    The third return value is the number of bridge entries added to the walk.
    """

    records = bundle.get("records")
    if not isinstance(records, list):
        return None, _walk_structure_fail("records must be a list"), 0

    chain_entries: list[dict[str, Any]] = []
    derived_chain_scope = _derived_chain_scope(bundle)
    for record_index, record in enumerate(records):
        if not isinstance(record, dict):
            return None, _walk_structure_fail(
                f"records[{record_index}] must be an object",
            ), 0
        chain_entries.append(
            _governance_record_as_chain_entry(record, derived_chain_scope=derived_chain_scope)
        )

    bridge_arrays, bridge_failure = _governance_events_proof_bridge_arrays(
        bundle,
        derived_chain_scope=derived_chain_scope,
    )
    if bridge_failure is not None:
        return None, bridge_failure, 0

    # A bridge that is byte-for-byte the same chain entry as a record (or as a
    # bridge in another segment) is dropped rather than walked twice. A bridge
    # that shares a sequence number with a record but differs in any hashed
    # field is kept, and the walk refuses the duplicate.
    seen_identities: set[tuple[Any, ...]] = set()
    for entry in chain_entries:
        identity = _walk_entry_identity(entry)
        if identity is not None:
            seen_identities.add(identity)
    walk_arrays: list[list[dict[str, Any]]] = [chain_entries]
    bridge_count = 0
    for bridges in bridge_arrays:
        kept: list[dict[str, Any]] = []
        for bridge in bridges:
            identity = _walk_entry_identity(bridge)
            if identity is not None and identity in seen_identities:
                continue
            if identity is not None:
                seen_identities.add(identity)
            kept.append(bridge)
        if kept:
            walk_arrays.append(kept)
            bridge_count += len(kept)

    if bridge_count == 0:
        return {
            "bundle_type": "audit_export_bundle",
            "schema_version": 2,
            "include_chain_entries": True,
            "chain_entries": chain_entries,
            "records": [],
        }, None, 0

    # Each source array keeps its own array-order check; the walk then sorts
    # the union per chain scope.
    return {
        "bundle_type": "audit_export_bundle",
        "schema_version": 2,
        "include_chain_entries": True,
        "records": [{"chain_entries": array} for array in walk_arrays],
    }, None, bridge_count


def _bare_hash(value: Any) -> str:
    return str(value).removeprefix("sha256:")


def _walked_end_against_checkpoint(
    chain_scope: Any,
    entries: list[dict[str, Any]],
    heads: Mapping[str, Any],
) -> tuple[str | None, str]:
    """Compare one walked scope with the scope's head in a verified checkpoint.

    ``entries`` are in sequence order. Returns a reason code, or None when the
    export holds the very event the checkpoint names as the last one.
    """
    scope = _scope_label(chain_scope)
    head = heads.get(scope)
    if not isinstance(head, Mapping):
        return WALK_END_NOT_CONFIRMED, f"the checkpoint has no chain head for chain_scope={scope}"
    sequence, record_hash = head.get("sequence_number"), head.get("last_record_hash")
    first, last = entries[0]["sequence_number"], entries[-1]["sequence_number"]
    entry = next((e for e in entries if e["sequence_number"] == sequence), None)
    if entry is not None:
        if _bare_hash(entry["record_hash"]) == _bare_hash(record_hash):
            later = f"; events {sequence + 1} to {last} are newer than it" if last > sequence else ""
            return None, (
                f"chain_scope={scope} end confirmed by the checkpoint through "
                f"sequence_number={sequence}{later}"
            )
        return WALK_CHECKPOINT_MISMATCH, (
            f"chain_scope={scope} sequence_number={sequence} has another record_hash in the "
            "checkpoint than in this export"
        )
    if isinstance(sequence, int) and sequence > last:
        return WALK_END_NOT_CONFIRMED, (
            f"chain_scope={scope} ends at sequence_number={last} in this export, but had reached "
            f"{sequence} at the checkpoint: later events are not in this export"
        )
    return WALK_END_NOT_CONFIRMED, (
        f"chain_scope={scope} covers sequence_number {first} to {last} in this export, without "
        f"the checkpoint's event {sequence}"
    )


def _walk_checkpoint_heads(args: argparse.Namespace) -> tuple[Mapping[str, Any] | None, str | None]:
    """The chain heads of the checkpoint given with ``--checkpoint``, once it verifies."""
    path = getattr(args, "checkpoint", None)
    if not path:
        return None, None
    result = verify_checkpoint(
        path,
        expected_public_key=getattr(args, "expected_public_key", None),
        key_manifest=_key_manifest_source_for_args(args),
        self_attested=bool(getattr(args, "self_attested", False)),
    )
    if not result.ok:
        return None, f"the checkpoint does not verify: {result.error}"
    body = _load_checkpoint_body_for_tsa_trust(path)
    heads = body.get("chain_heads") if body is not None else None
    if not isinstance(heads, dict):
        return None, "the checkpoint has no chain_heads"
    return heads, None


def _walk_requested_events(
    export_data: bytes,
    args: argparse.Namespace,
    semantics_dispatch: SemanticsDispatch | None = None,
) -> int:
    """Walk the export's events, against the ``--checkpoint`` file if there is one."""
    heads, error = _walk_checkpoint_heads(args)
    if error is not None:
        return _walk_fail(WALK_CHECKPOINT_INVALID, error)
    return _walk_export_events(export_data, semantics_dispatch, checkpoint_heads=heads)


def _walk_export_events(
    export_data: bytes,
    semantics_dispatch: SemanticsDispatch | None = None,
    checkpoint_heads: Mapping[str, Any] | None = None,
) -> int:
    if semantics_dispatch is None:
        semantics_dispatch = _legacy_dispatch()
    # The version is a property of each entry, so both are read whichever the pack pins.
    record_hashers = {"v1": _compute_record_hash_v1, **semantics_dispatch.record_hashers}
    readable_versions = {*record_hashers, _RECORD_HASH_V2}
    try:
        bundle = _load_export_json_document(export_data)
    except Exception as exc:
        return _walk_structure_fail(f"export is not JSON: {exc}")

    if not isinstance(bundle, dict):
        return _walk_structure_fail("bundle must be a JSON object")
    proof_bridge_entries = 0
    declares_scope = _scope_export_declaration_present(export_data)
    if bundle.get("schema") == "keel.governance_events/v1":
        bundle, conversion_result, proof_bridge_entries = (
            _governance_events_export_as_walk_bundle(bundle)
        )
        if conversion_result is not None:
            return conversion_result
        if bundle is None:
            return _walk_structure_fail("could not load governance events export")
    elif bundle.get("bundle_type") != "audit_export_bundle":
        return _walk_structure_fail(
            "bundle_type must be 'audit_export_bundle'",
        )

    schema_version = bundle.get("schema_version")
    if schema_version not in {1, 2}:
        return _walk_structure_fail(
            "schema_version must be 1 or 2",
        )
    if schema_version == 1:
        print(
            "WALK-EVENTS: bundle has no chain entries (schema_version=1, "
            "request with ?include_chain_entries=true to enable walk)"
        )
        return 0
    if bundle.get("include_chain_entries") is not True:
        return _walk_structure_fail(
            "schema_version=2 requires include_chain_entries=true",
        )

    by_scope: dict[Any, list[dict[str, Any]]] = {}
    entries_walked = 0

    bundle_chain_entries = bundle.get("chain_entries")
    if bundle_chain_entries is not None:
        if not isinstance(bundle_chain_entries, list):
            return _walk_structure_fail("chain_entries must be a list")
        bundle_entries_by_scope: dict[Any, list[dict[str, Any]]] = {}
        for entry_index, entry in enumerate(bundle_chain_entries):
            if not isinstance(entry, dict):
                return _walk_structure_fail(
                    f"chain_entries[{entry_index}] must be an object",
                )
            version = _chain_format_version(entry)
            if not isinstance(version, str) or version not in readable_versions:
                return _walk_fail(
                    WALK_UNKNOWN_CHAIN_FORMAT,
                    (f"event_id={_entry_id(entry)} chain_format_version={version!r}"),
                )
            try:
                _optional_sequence_number(entry)
            except (TypeError, ValueError) as exc:
                return _walk_fail(
                    WALK_SEQUENCE_INVERSION,
                    f"event_id={_entry_id(entry)} {exc}",
                )
            chain_scope = entry.get("chain_scope")
            by_scope.setdefault(chain_scope, []).append(entry)
            bundle_entries_by_scope.setdefault(chain_scope, []).append(entry)
            entries_walked += 1
        for chain_scope, scope_entries in bundle_entries_by_scope.items():
            sequence_failure = _walk_array_order_fail(chain_scope, scope_entries)
            if sequence_failure is not None:
                return sequence_failure
    else:
        records = bundle.get("records")
        if not isinstance(records, list):
            return _walk_structure_fail("records must be a list")

        for record_index, record in enumerate(records):
            if not isinstance(record, dict):
                return _walk_structure_fail(
                    f"records[{record_index}] must be an object",
                )
            chain_entries = record.get("chain_entries")
            if chain_entries is None:
                return _walk_structure_fail(
                    f"records[{record_index}].chain_entries missing",
                )
            if not isinstance(chain_entries, list):
                return _walk_structure_fail(
                    f"records[{record_index}].chain_entries must be a list",
                )
            record_entries_by_scope: dict[Any, list[dict[str, Any]]] = {}
            for entry_index, entry in enumerate(chain_entries):
                if not isinstance(entry, dict):
                    return _walk_structure_fail(
                        f"records[{record_index}].chain_entries[{entry_index}] must be an object",
                    )
                version = _chain_format_version(entry)
                if not isinstance(version, str) or version not in readable_versions:
                    return _walk_fail(
                        WALK_UNKNOWN_CHAIN_FORMAT,
                        (f"event_id={_entry_id(entry)} chain_format_version={version!r}"),
                    )
                try:
                    _optional_sequence_number(entry)
                except (TypeError, ValueError) as exc:
                    return _walk_fail(
                        WALK_SEQUENCE_INVERSION,
                        f"event_id={_entry_id(entry)} {exc}",
                    )
                chain_scope = entry.get("chain_scope")
                by_scope.setdefault(chain_scope, []).append(entry)
                record_entries_by_scope.setdefault(chain_scope, []).append(entry)
                entries_walked += 1
            for chain_scope, scope_entries in record_entries_by_scope.items():
                sequence_failure = _walk_array_order_fail(chain_scope, scope_entries)
                if sequence_failure is not None:
                    return sequence_failure

    record_hash_checks = 0
    contents_checked = 0
    contents_not_checked = 0
    prev_hash_checks = 0
    sequence_checks = 0
    for chain_scope, entries in sorted(
        by_scope.items(),
        key=lambda item: _scope_label(item[0]),
    ):
        sequence_failure = _walk_duplicate_sequence_fail(chain_scope, entries)
        if sequence_failure is not None:
            return sequence_failure
        entries.sort(key=_sequence_sort_key)
        first = entries[0]
        print(
            "WALK-EVENTS: "
            f"chain_scope={_scope_label(chain_scope)} "
            f"first sequence_number={first['sequence_number']}, "
            "prev_hash unverifiable from this bundle "
            "(continuity prior to window requires server-side "
            "verify_chain_integrity)"
        )

        previous: dict[str, Any] | None = None
        for entry in entries:
            event_id = _entry_id(entry)
            try:
                sequence_number = _required_int(entry, "sequence_number")
                record_hash = _required_str(entry, "record_hash")
                prev_hash = _required_str(entry, "prev_hash")
                version = _chain_format_version(entry)
                if version == _RECORD_HASH_V2:
                    expected_hash = _compute_record_hash_v2(entry)
                    if entry["payload_complete"]:
                        contents_checked += 1
                    else:
                        contents_not_checked += 1
                else:
                    _refuse_restated_v1(entry)
                    expected_hash = record_hashers[version](
                        event_id=_required_str(entry, "event_id"),
                        event_type=_required_str(entry, "event_type"),
                        resource_type=_optional_str(entry, "resource_type"),
                        resource_id=_optional_str(entry, "resource_id"),
                        outcome=_optional_str(entry, "outcome"),
                        severity=_required_str(entry, "severity"),
                        created_at=entry.get("created_at"),
                        prev_hash=prev_hash,
                        sequence_number=sequence_number,
                    )
            except (TypeError, ValueError, RecursionError) as exc:
                return _walk_fail(
                    WALK_RECORD_HASH_MISMATCH,
                    f"event_id={event_id} could not recompute hash: {exc}",
                )

            record_hash_checks += 1
            if record_hash != expected_hash:
                return _walk_fail(
                    WALK_RECORD_HASH_MISMATCH,
                    (f"event_id={event_id} expected={expected_hash} actual={record_hash}"),
                )
            if version == _RECORD_HASH_V2:
                early = _early_record_hash_v2_problem(entry)
                if early is not None:
                    return _walk_fail(WALK_UNKNOWN_CHAIN_FORMAT, f"event_id={event_id} {early}")

            if previous is not None:
                prev_hash_checks += 1
                expected_prev = _required_str(previous, "record_hash")
                if prev_hash != expected_prev:
                    return _walk_fail(
                        WALK_PREV_HASH_DISCONTINUITY,
                        (
                            f"chain_scope={_scope_label(chain_scope)} "
                            f"event_id={event_id} "
                            f"sequence_number={sequence_number} "
                            f"expected_prev={expected_prev} actual_prev={prev_hash}"
                        ),
                    )

                sequence_checks += 1
                previous_sequence = _required_int(previous, "sequence_number")
                if sequence_number <= previous_sequence:
                    return _walk_fail(
                        WALK_SEQUENCE_INVERSION,
                        (
                            f"chain_scope={_scope_label(chain_scope)} "
                            f"event_id={event_id} "
                            f"previous_sequence_number={previous_sequence} "
                            f"sequence_number={sequence_number}"
                        ),
                    )

            previous = entry

    confirmed_ends: list[str] = []
    unconfirmed_ends: list[str] = []
    if checkpoint_heads is not None:
        outcomes = [
            _walked_end_against_checkpoint(chain_scope, entries, checkpoint_heads)
            for chain_scope, entries in by_scope.items()
        ]
        for code, detail in outcomes:
            if code == WALK_CHECKPOINT_MISMATCH:
                return _walk_fail(code, detail)
        confirmed_ends = [detail for code, detail in outcomes if code is None]
        unconfirmed_ends = [detail for code, detail in outcomes if code is not None]
        # An export that declares its own signed scope states where it ends, and
        # export.scope_faithfulness.v1 checks that. Only a contradiction fails it here.
        if unconfirmed_ends and not declares_scope:
            return _walk_fail(WALK_END_NOT_CONFIRMED, "; ".join(unconfirmed_ends))

    # Printed before the summary: these lines name scopes the export supplied.
    for detail in confirmed_ends:
        print(f"WALK-EVENTS: {detail}")
    for detail in unconfirmed_ends:
        print(f"WALK-EVENTS: end not confirmed: {detail}")
    print("WALK-EVENTS: VERIFIED")
    print(f"  chain_scopes:        {len(by_scope)}")
    print(f"  entries_walked:      {entries_walked}")
    if proof_bridge_entries:
        # Bridges are walked and hash-checked like any entry but are not
        # disclosed records, so they are reported apart from them.
        print(f"  proof_bridge_entries: {proof_bridge_entries} (selector metadata only)")
    print(f"  record_hash_checks:  {record_hash_checks} PASS")
    if contents_checked:
        print(f"  contents_checked:    {contents_checked} PASS (whole payload matches the record hash)")
    if contents_not_checked:
        print(f"  contents_not_checked: {contents_not_checked} (payload partly shown or erased)")
    print(f"  prev_hash_checks:    {prev_hash_checks} PASS (excludes window-edge entries)")
    print(f"  sequence_checks:     {sequence_checks} PASS")
    print(f"  NOT CHECKED: {WALK_LIMIT_PAYLOADS}")
    if not confirmed_ends or unconfirmed_ends:
        print(f"  NOT CHECKED: {WALK_LIMIT_END}")
    return 0


def _closure_signature_value(payload: dict[str, Any]) -> str | None:
    value = payload.get("closure_signature_b64")
    if isinstance(value, str) and value.strip():
        return value.strip()
    value = payload.get("binding_signature")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _closure_canonical_hash_value(payload: dict[str, Any]) -> str | None:
    value = payload.get("closure_canonical_hash")
    if isinstance(value, str) and value.strip():
        return value.strip()
    value = payload.get("binding_canonical_hash")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _closure_v1_signed_payload(payload: dict[str, Any]) -> dict[str, Any]:
    missing = [key for key in _SIGNED_CLOSURE_V1_REQUIRED_KEYS if key not in payload]
    if missing:
        raise ValueError(f"closure payload missing signed field(s): {', '.join(missing)}")
    signed = {key: payload.get(key) for key in _SIGNED_CLOSURE_V1_REQUIRED_KEYS}
    for key in _SIGNED_CLOSURE_V1_OPTIONAL_KEYS:
        if key in payload:
            signed[key] = payload.get(key)
    return signed


def _closure_v2_signed_payload(payload: dict[str, Any]) -> dict[str, Any]:
    missing = [key for key in _SIGNED_CLOSURE_V2_REQUIRED_KEYS if key not in payload]
    if missing:
        raise ValueError(f"closure payload missing signed field(s): {', '.join(missing)}")
    signed = {key: payload.get(key) for key in _SIGNED_CLOSURE_V2_REQUIRED_KEYS}
    for key in _SIGNED_CLOSURE_V2_OPTIONAL_KEYS:
        if key in payload:
            signed[key] = payload.get(key)
    return signed


def _verify_closure_v1_signature(
    *,
    payload: dict[str, Any],
    args: argparse.Namespace,
) -> tuple[bool, str]:
    try:
        signed_payload = _closure_v1_signed_payload(payload)
    except ValueError as exc:
        return False, str(exc)

    canonical_hash = _closure_canonical_hash_value(payload)
    signature = _closure_signature_value(payload)
    permit_id = signed_payload.get("permit_id")
    if not isinstance(canonical_hash, str) or not canonical_hash:
        return False, f"permit_id={permit_id} closure_canonical_hash missing"
    if not isinstance(signature, str) or not signature:
        return False, f"permit_id={permit_id} closure_signature_b64 missing"

    recomputed = _compute_canonical_binding_hash(signed_payload)
    if recomputed != canonical_hash:
        return (
            False,
            (
                f"permit_id={permit_id} canonical_hash mismatch "
                f"expected={recomputed} actual={canonical_hash}"
            ),
        )

    closure_signed_at = _parse_iso_or_none(signed_payload.get("closure_signed_at"))
    trusted_pub, trust_source, err = _resolve_trust_key(
        artifact_pub=None,
        artifact_key_id=None,
        purpose=PERMIT_BINDING_SIGNING_PURPOSE,
        expected_public_key=None,
        public_key_url=None,
        key_manifest_source=_key_manifest_source_for_args(args),
        signing_time=closure_signed_at,
    )
    if err is not None or trusted_pub is None:
        return False, f"permit_id={permit_id} {err}"

    binding_key_id = signed_payload.get("binding_key_id")
    if isinstance(binding_key_id, str) and binding_key_id:
        try:
            actual_key_id = _binding_key_id_from_public_key(trusted_pub)
        except Exception as exc:
            return False, f"permit_id={permit_id} invalid trusted public key: {exc}"
        if actual_key_id != binding_key_id:
            return (
                False,
                (
                    f"permit_id={permit_id} binding_key_id mismatch "
                    f"expected={binding_key_id} actual={actual_key_id}"
                ),
            )

    if not _verify_ed25519(trusted_pub, canonical_hash.encode("utf-8"), signature):
        return (
            False,
            f"permit_id={permit_id} Ed25519 signature invalid ({trust_source})",
        )
    return True, trust_source


def _verify_closure_v2_signature(
    *,
    payload: dict[str, Any],
    args: argparse.Namespace,
) -> tuple[bool, str]:
    try:
        signed_payload = _closure_v2_signed_payload(payload)
    except ValueError as exc:
        return False, str(exc)

    canonical_hash = _closure_canonical_hash_value(payload)
    signature = _closure_signature_value(payload)
    permit_id = signed_payload.get("permit_id")
    if not isinstance(canonical_hash, str) or not canonical_hash:
        return False, f"permit_id={permit_id} closure_canonical_hash missing"
    if not isinstance(signature, str) or not signature:
        return False, f"permit_id={permit_id} closure_signature_b64 missing"

    recomputed = _compute_canonical_binding_hash(signed_payload)
    if recomputed != canonical_hash:
        return (
            False,
            (
                f"permit_id={permit_id} canonical_hash mismatch "
                f"expected={recomputed} actual={canonical_hash}"
            ),
        )

    closure_signed_at = _parse_iso_or_none(signed_payload.get("closure_signed_at"))
    trusted_pub, trust_source, err = _resolve_trust_key(
        artifact_pub=None,
        artifact_key_id=None,
        purpose=PERMIT_BINDING_SIGNING_PURPOSE,
        expected_public_key=None,
        public_key_url=None,
        key_manifest_source=_key_manifest_source_for_args(args),
        signing_time=closure_signed_at,
    )
    if err is not None or trusted_pub is None:
        return False, f"permit_id={permit_id} {err}"

    binding_key_id = signed_payload.get("binding_key_id")
    if isinstance(binding_key_id, str) and binding_key_id:
        try:
            actual_key_id = _binding_key_id_from_public_key(trusted_pub)
        except Exception as exc:
            return False, f"permit_id={permit_id} invalid trusted public key: {exc}"
        if actual_key_id != binding_key_id:
            return (
                False,
                (
                    f"permit_id={permit_id} binding_key_id mismatch "
                    f"expected={binding_key_id} actual={actual_key_id}"
                ),
            )

    if not _verify_ed25519(trusted_pub, canonical_hash.encode("utf-8"), signature):
        return (
            False,
            f"permit_id={permit_id} Ed25519 signature invalid ({trust_source})",
        )
    return True, trust_source


def _authority_rfc8785_bytes(value: Any) -> bytes:
    encoded = rfc8785.dumps(value)
    return encoded if isinstance(encoded, bytes) else encoded.encode("utf-8")


def _authority_sha256_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _authority_claim(
    claim_name: str,
    *,
    input_doc: dict[str, Any],
    verdict: str,
    reason_code: str | None,
    message: str,
    evidence: list[str] | None = None,
    epistemic_state: dict[str, str] | None = None,
) -> ClaimVerdict:
    permit = input_doc.get("permit") if isinstance(input_doc.get("permit"), dict) else {}
    permit_id = _string_field(permit.get("permit_id"), permit.get("id"))
    if claim_name == PERMIT_AUTHORITY_CHAIN_CLAIM_NAME:
        subject_type = "authority_chain"
    elif claim_name == AUTHORITY_ROOT_STATUS_TEMPORAL_CLAIM_NAME:
        subject_type = "authority_root_status_temporal"
    elif claim_name == AUTHORITY_EDGE_REVOCATION_CLAIM_NAME:
        subject_type = "authority_edge_revocation"
    else:
        subject_type = "authority_revocation_temporal"
    return _permit_claim(
        claim_name,
        subject_type=subject_type,
        subject_id=permit_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence or ["permit", "authority_chain", "authority_edges", "trust_root"],
        epistemic_state=epistemic_state,
    )


def _authority_chain_claim(
    *,
    input_doc: dict[str, Any],
    verdict: str,
    reason_code: str | None,
    message: str,
    evidence: list[str] | None = None,
) -> ClaimVerdict:
    return _authority_claim(
        PERMIT_AUTHORITY_CHAIN_CLAIM_NAME,
        input_doc=input_doc,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence,
        epistemic_state={"authority_chain": "verified" if verdict == "supported" else "observed"},
    )


def _authority_revocation_temporal_claim(
    *,
    input_doc: dict[str, Any],
    verdict: str,
    reason_code: str | None,
    message: str,
    evidence: list[str] | None = None,
) -> ClaimVerdict:
    return _authority_claim(
        AUTHORITY_REVOCATION_TEMPORAL_CLAIM_NAME,
        input_doc=input_doc,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence,
        epistemic_state={
            "authority_revocation_temporal": "verified" if verdict == "supported" else "observed"
        },
    )


def _authority_root_status_temporal_claim(
    *,
    input_doc: dict[str, Any],
    verdict: str,
    reason_code: str | None,
    message: str,
    evidence: list[str] | None = None,
) -> ClaimVerdict:
    return _authority_claim(
        AUTHORITY_ROOT_STATUS_TEMPORAL_CLAIM_NAME,
        input_doc=input_doc,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence,
        epistemic_state={
            "authority_root_status_temporal": "verified" if verdict == "supported" else "observed"
        },
    )


def _authority_root_status_temporal_v2_claim(
    *,
    input_doc: dict[str, Any],
    verdict: str,
    reason_code: str | None,
    message: str,
    evidence: list[str] | None = None,
) -> ClaimVerdict:
    return _authority_claim(
        AUTHORITY_ROOT_STATUS_TEMPORAL_V2_CLAIM_NAME,
        input_doc=input_doc,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence,
        epistemic_state={
            "authority_root_status_temporal_v2": "verified"
            if verdict == "supported"
            else "observed"
        },
    )


def _authority_edge_revocation_claim(
    *,
    input_doc: dict[str, Any],
    verdict: str,
    reason_code: str | None,
    message: str,
    evidence: list[str] | None = None,
) -> ClaimVerdict:
    return _authority_claim(
        AUTHORITY_EDGE_REVOCATION_CLAIM_NAME,
        input_doc=input_doc,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence,
        epistemic_state={
            "authority_edge_revocation": "verified" if verdict == "supported" else "observed"
        },
    )


def _authority_code_verdict(
    code: str,
    *,
    revocation_temporal: bool = False,
    root_status_temporal: bool = False,
    edge_revocation: bool = False,
) -> str:
    if root_status_temporal:
        table = AUTHORITY_ROOT_STATUS_TEMPORAL_CODE_VERDICTS
    elif edge_revocation:
        table = AUTHORITY_EDGE_REVOCATION_CODE_VERDICTS
    elif revocation_temporal:
        table = AUTHORITY_REVOCATION_TEMPORAL_CODE_VERDICTS
    else:
        table = AUTHORITY_CHAIN_CODE_VERDICTS
    return table[code]


def _rail_settlement_reconciled_claim(
    *,
    input_doc: dict[str, Any],
    verdict: str,
    reason_code: str | None,
    message: str,
    evidence: list[str] | None = None,
) -> ClaimVerdict:
    """Build the ``rail.settlement_reconciled.v1`` claim verdict.

    Structural mirror of ``_authority_edge_revocation_claim``: resolves the
    permit subject id from the export, defaults the evidence list to the
    settlement-record inputs, and marks the epistemic state ``verified`` only on
    a ``supported`` verdict.
    """

    permit = input_doc.get("permit") if isinstance(input_doc.get("permit"), dict) else {}
    permit_id = _string_field(permit.get("permit_id"), permit.get("id"))
    return _permit_claim(
        RAIL_SETTLEMENT_RECONCILED_CLAIM_NAME,
        subject_type="rail_settlement_reconciled",
        subject_id=permit_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence or ["permit", "rail_settlement", "reconciliation_digest"],
        epistemic_state={
            "rail_settlement_reconciled": "verified" if verdict == "supported" else "observed"
        },
    )


def _rail_settlement_code_verdict(code: str) -> str:
    return RAIL_SETTLEMENT_RECONCILED_CODE_VERDICTS[code]


def _authority_key_records(
    *,
    trust_root: dict[str, Any] | None,
    key_manifest_source: str | None,
) -> dict[str, dict[str, Any]]:
    if trust_root is not None and isinstance(trust_root.get("keys"), list):
        entries = [entry for entry in trust_root["keys"] if isinstance(entry, dict)]
    elif key_manifest_source is not None:
        try:
            entries = _load_key_manifest(key_manifest_source)
        except Exception:
            entries = []
    else:
        entries = []
    records: dict[str, dict[str, Any]] = {}
    for entry in entries:
        key_id = entry.get("key_id")
        if isinstance(key_id, str) and key_id:
            records[key_id] = entry
    return records


def _authority_public_key(record: dict[str, Any]) -> str | None:
    for key in ("public_key_bytes", "public_key"):
        value = record.get(key)
        if isinstance(value, str) and value.startswith("ed25519:"):
            return value
    return None


def _authority_edge_payload_bytes(edge: dict[str, Any]) -> bytes:
    return _authority_rfc8785_bytes(edge["payload"])


def _authority_instant(value: Any) -> datetime | None:
    """The instant a signed time states, or None when this verifier cannot read it exactly."""

    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?(Z|[+-]\d\d:\d\d)", value
    ):
        return None
    return _parse_iso_or_none(six_digit_fraction(value))


def _authority_same_time(left: Any, right: Any) -> bool:
    """The same instant, however each side spells it. A time that cannot be read exactly must match as text."""

    instant = _authority_instant(left)
    return left == right or (instant is not None and instant == _authority_instant(right))


def _authority_time_bound(pick: Any, values: list[Any]) -> Any:
    """The latest or earliest of some signed times, as its signer wrote it."""

    if any(_authority_instant(value) is None for value in values):
        return pick(values)
    return pick(values, key=_authority_instant)


def _authority_chain_payload_for_edges(edges: list[dict[str, Any]]) -> dict[str, Any]:
    payloads = [edge["payload"] for edge in edges]
    return {
        "chain_version": AUTHORITY_CHAIN_VERSION,
        "org_id": payloads[0]["org_id"],
        "project_id": payloads[0]["project_id"],
        "edge_digests": [edge["edge_digest"] for edge in edges],
        "leaf_principal_id": payloads[-1]["delegate"]["principal_id"],
        "effective_not_before": _authority_time_bound(
            max, [payload["validity"]["not_before"] for payload in payloads]
        ),
        "effective_not_after": _authority_time_bound(
            min, [payload["validity"]["not_after"] for payload in payloads]
        ),
        "policy_version": payloads[-1]["policy_version"],
    }


def _authority_set_subset(child: Any, parent: Any) -> bool:
    return isinstance(child, list) and isinstance(parent, list) and set(child).issubset(set(parent))


def _authority_canonical_action_verb(value: str) -> str:
    # Existing issuance aliases only. Canonicalize comparisons, never the
    # signed edge payload whose exact bytes establish its digest/signature.
    normalized = value.strip().lower()
    return {
        "payment.execute": "payment_execute",
        "mpp_payment": "payment_execute",
    }.get(normalized, normalized)


def _authority_action_verb_subset(child: Any, parent: Any) -> bool:
    if not isinstance(child, list) or not isinstance(parent, list) or any(
        not isinstance(value, str) for value in [*child, *parent]
    ):
        return False
    return {_authority_canonical_action_verb(value) for value in child}.issubset(
        {_authority_canonical_action_verb(value) for value in parent}
    )


def _authority_resource_subset(child: Any, parent: Any) -> bool:
    if not isinstance(child, dict) or not isinstance(parent, dict):
        return False
    if any(not isinstance(value, str) for value in child.values()):
        return False
    # A resource key an edge does not carry is unrestricted. A child must keep
    # every key its parent restricts, with an equal or narrower value; a key
    # only the child carries narrows a dimension the parent left open.
    for key, parent_value in parent.items():
        if key not in child or not isinstance(parent_value, str):
            return False
        child_value = child[key]
        if parent_value.endswith("*"):
            if not child_value.startswith(parent_value[:-1]):
                return False
        elif child_value != parent_value:
            return False
    return True


def _authority_constraints_subset(child: Any, parent: Any) -> bool:
    if not isinstance(child, dict) or not isinstance(parent, dict):
        return False
    if any(key not in AUTHORITY_CHAIN_CONSTRAINT_KEYS for key in child):
        return False
    if any(key not in AUTHORITY_CHAIN_CONSTRAINT_KEYS for key in parent):
        return False
    if (
        parent.get("requires_human_approval") is True
        and child.get("requires_human_approval") is not True
    ):
        return False
    # An absent bound is unbounded, so a child must carry each bound its parent
    # sets.
    for key in (
        "max_recipients",
        "max_item_amount_usd_micros",
        "allow_domains",
        "deny_external_domains",
        "allowed_hours",
    ):
        if parent.get(key) not in (None, [], {}) and key not in child:
            return False
    if (
        "max_recipients" in child
        and "max_recipients" in parent
        and child["max_recipients"] > parent["max_recipients"]
    ):
        return False
    if (
        "max_item_amount_usd_micros" in child
        and "max_item_amount_usd_micros" in parent
        and child["max_item_amount_usd_micros"] > parent["max_item_amount_usd_micros"]
    ):
        return False
    if (
        "allow_domains" in child
        and "allow_domains" in parent
        and not set(child["allow_domains"]).issubset(set(parent["allow_domains"]))
    ):
        return False
    if (
        "deny_external_domains" in child
        and "deny_external_domains" in parent
        and not set(child["deny_external_domains"]).issuperset(set(parent["deny_external_domains"]))
    ):
        return False
    if "allowed_hours" in child and "allowed_hours" in parent:
        child_hours = child["allowed_hours"]
        parent_hours = parent["allowed_hours"]
        if not isinstance(child_hours, dict) or not isinstance(parent_hours, dict):
            return False
        if (
            child_hours.get("tz") != parent_hours.get("tz")
            or child_hours.get("start") < parent_hours.get("start")
            or child_hours.get("end") > parent_hours.get("end")
        ):
            return False
    if parent.get("purpose") is not None and child.get("purpose") != parent.get("purpose"):
        return False
    # Presence is what counts: a tools limit that is empty or malformed permits nothing, so nothing is narrower.
    if "tools" in parent and not tool_limits_subset(child.get("tools"), parent["tools"]):
        return False
    return True


def _authority_chain_edges_in_order(
    input_doc: dict[str, Any],
    records: dict[str, dict[str, Any]],
) -> list[dict[str, Any]] | None:
    chain = input_doc.get("authority_chain")
    if not isinstance(chain, dict) or not isinstance(chain.get("payload"), dict):
        return None
    edge_digests = chain["payload"].get("edge_digests")
    if not isinstance(edge_digests, list):
        return None
    supplied_edges = input_doc.get("authority_edges")
    if not isinstance(supplied_edges, list):
        return None
    edge_by_digest = {
        edge.get("edge_digest"): edge
        for edge in supplied_edges
        if isinstance(edge, dict) and isinstance(edge.get("edge_digest"), str)
    }
    ordered: list[dict[str, Any]] = []
    for digest in edge_digests:
        if not isinstance(digest, str):
            return None
        edge = edge_by_digest.get(digest)
        if edge is None or not isinstance(edge.get("payload"), dict):
            return None
        signing_key = edge["payload"].get("signing_key")
        key_id = signing_key.get("key_id") if isinstance(signing_key, dict) else None
        if not isinstance(key_id, str) or key_id not in records:
            return None
        ordered.append(edge)
    return ordered


def _authority_signing_key_validity_code(
    payload: dict[str, Any],
    record: dict[str, Any],
) -> str | None:
    signed_at = _parse_iso_or_none(payload.get("signed_at"))
    valid_from = _parse_iso_or_none(record.get("valid_from") or record.get("active_from"))
    valid_until = _parse_iso_or_none(
        record.get("valid_until") if "valid_until" in record else record.get("valid_to")
    )
    if signed_at is None or valid_from is None:
        return "authority_chain.signing_key_not_valid_at_signed_at"
    if signed_at < valid_from:
        return "authority_chain.signing_key_not_valid_at_signed_at"
    if valid_until is not None and signed_at >= valid_until:
        return "authority_chain.signing_key_not_valid_at_signed_at"
    signing_key = payload.get("signing_key")
    custody_tier = signing_key.get("custody_tier") if isinstance(signing_key, dict) else None
    if custody_tier != record.get("custody_tier"):
        return "authority_chain.signing_key_not_valid_at_signed_at"
    return None


def _authority_revocation_temporal_code(
    payload: dict[str, Any],
    record: dict[str, Any],
) -> str | None:
    # An undated revoked or compromised key is refused whatever the edge
    # claims, including an edge with no readable signed_at.
    terminal = _terminal_status_at(record, _parse_iso_or_none(payload.get("signed_at")))
    if terminal == "revoked":
        return "authority_revocation.signed_at_at_or_after_revoked_at"
    if terminal == "compromised":
        return "authority_revocation.compromised_key_retroactive_taint"
    return None


def _authority_subject_type(permit: dict[str, Any]) -> str | None:
    value = permit.get("subject_type")
    return value.strip().lower() if isinstance(value, str) and value.strip() else None


def _authority_digest(permit: dict[str, Any]) -> str | None:
    value = permit.get("authority_chain_digest")
    return value if isinstance(value, str) and _SHA256_HEX_RE.fullmatch(value) else None


def _adjudicate_permit_authority_chain_v1(
    *,
    export_document: dict[str, Any],
    key_manifest_source: str | None = None,
    trust_root: dict[str, Any] | None = None,
) -> ClaimVerdict:
    input_doc = export_document
    permit = input_doc.get("permit")
    if not isinstance(permit, dict):
        return _authority_chain_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_chain.evidence_incomplete",
            message="permit authority-chain evidence is missing",
            evidence=["permit"],
        )

    binding_version = _permit_v2_envelope_version(permit)
    chain_digest = _authority_digest(permit)
    # v8 is v7 plus the covering standing approval; it carries the same
    # authority-chain subject fields.
    if binding_version not in {"v7", "v8", "v9", "v10", "v11"}:
        return _authority_chain_claim(
            input_doc=input_doc,
            verdict=_authority_code_verdict("authority_chain.typed_absence"),
            reason_code="authority_chain.typed_absence",
            message="binding version does not carry v7 authority-chain subject fields",
            evidence=["permit.binding_version"],
        )
    if chain_digest is None:
        if _authority_subject_type(permit) == AUTHORITY_CHAIN_AGENT_SUBJECT_TYPE:
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.agent_without_chain"),
                reason_code="authority_chain.agent_without_chain",
                message="v7 agent permit carries no authority-chain evidence",
                evidence=["permit.subject_type", "permit.authority_chain_digest"],
            )
        return _authority_chain_claim(
            input_doc=input_doc,
            verdict=_authority_code_verdict("authority_chain.typed_absence"),
            reason_code="authority_chain.typed_absence",
            message="non-agent v7 permit claims no delegation chain",
            evidence=["permit.subject_type", "permit.authority_chain_digest"],
        )

    records = _authority_key_records(
        trust_root=trust_root,
        key_manifest_source=key_manifest_source,
    )
    chain = input_doc.get("authority_chain")
    edges = _authority_chain_edges_in_order(input_doc, records)
    if not isinstance(chain, dict) or edges is None:
        return _authority_chain_claim(
            input_doc=input_doc,
            verdict=_authority_code_verdict("authority_chain.evidence_incomplete"),
            reason_code="authority_chain.evidence_incomplete",
            message="authority chain, edge, or signing-key evidence is incomplete",
            evidence=["authority_chain", "authority_edges", "trust_root"],
        )

    for edge in edges:
        payload = edge["payload"]
        payload_bytes = _authority_edge_payload_bytes(edge)
        if _authority_sha256_hex(payload_bytes) != edge.get("edge_digest"):
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.edge_digest_mismatch"),
                reason_code="authority_chain.edge_digest_mismatch",
                message="edge digest does not match RFC 8785 payload bytes",
                evidence=["authority_edges.edge_digest", "authority_edges.payload"],
            )
        signing_key = payload["signing_key"]
        record = records[signing_key["key_id"]]
        if record.get("signer_id") != payload.get("delegator", {}).get("principal_id"):
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.edge_signature_invalid"),
                reason_code="authority_chain.edge_signature_invalid",
                message="edge signing key is not bound to the delegator principal",
                evidence=["authority_edges.payload.delegator", "trust_root.keys"],
            )
        public_key = _authority_public_key(record)
        if public_key is None or not _verify_ed25519(
            public_key, payload_bytes, str(edge.get("signature"))
        ):
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.edge_signature_invalid"),
                reason_code="authority_chain.edge_signature_invalid",
                message="edge signature does not verify over RFC 8785 payload bytes",
                evidence=["authority_edges.signature", "trust_root.keys"],
            )
        validity_code = _authority_signing_key_validity_code(payload, record)
        if validity_code is not None:
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict(validity_code),
                reason_code=validity_code,
                message="edge signing key was not valid at signed_at",
                evidence=["authority_edges.payload.signed_at", "trust_root.keys"],
            )
        constraints = payload.get("scope", {}).get("constraints")
        if not isinstance(constraints, dict) or any(
            key not in AUTHORITY_CHAIN_CONSTRAINT_KEYS for key in constraints
        ) or ("tools" in constraints and read_tool_limits(constraints["tools"]) is None):
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.unknown_constraint_key"),
                reason_code="authority_chain.unknown_constraint_key",
                message="edge scope contains a constraint outside the v1 vocabulary",
                evidence=["authority_edges.payload.scope.constraints"],
            )

    chain_payload = chain.get("payload")
    if not isinstance(chain_payload, dict):
        return _authority_chain_claim(
            input_doc=input_doc,
            verdict=_authority_code_verdict("authority_chain.evidence_incomplete"),
            reason_code="authority_chain.evidence_incomplete",
            message="authority_chain.payload is missing",
            evidence=["authority_chain.payload"],
        )
    if _authority_sha256_hex(_authority_rfc8785_bytes(chain_payload)) != chain_digest:
        return _authority_chain_claim(
            input_doc=input_doc,
            verdict=_authority_code_verdict("authority_chain.chain_digest_mismatch"),
            reason_code="authority_chain.chain_digest_mismatch",
            message="authority_chain_digest does not match chain payload bytes",
            evidence=["permit.authority_chain_digest", "authority_chain.payload"],
        )
    # Issuance binds the Permit's policy version in the chain digest. Each
    # edge independently signs its grant policy version (which may be null).
    # Never substitute that edge field for the already Permit-bound value.
    chain_policy_version = chain_payload.get("policy_version")
    expected_chain_payload = _authority_chain_payload_for_edges(edges)
    expected_chain_payload["policy_version"] = chain_policy_version
    # A customer may sign a time in another spelling than Keel's, for example without fractional seconds.
    # The digest above already fixes the chain payload's bytes; here only the instants must agree.
    for bound in ("effective_not_before", "effective_not_after"):
        if _authority_same_time(chain_payload.get(bound), expected_chain_payload[bound]):
            expected_chain_payload[bound] = chain_payload.get(bound)
    if (
        (chain_policy_version is not None and not isinstance(chain_policy_version, str))
        or (
            "policy_version" in permit
            and permit["policy_version"] != chain_policy_version
        )
        or chain_payload != expected_chain_payload
    ):
        return _authority_chain_claim(
            input_doc=input_doc,
            verdict=_authority_code_verdict("authority_chain.chain_digest_mismatch"),
            reason_code="authority_chain.chain_digest_mismatch",
            message="authority_chain.payload does not match the ordered edges and Permit-bound policy",
            evidence=["authority_chain.payload", "authority_edges", "permit.policy_version"],
        )

    if chain_payload.get("leaf_principal_id") != permit.get("subject_id"):
        return _authority_chain_claim(
            input_doc=input_doc,
            verdict=_authority_code_verdict("authority_chain.leaf_subject_mismatch"),
            reason_code="authority_chain.leaf_subject_mismatch",
            message="authority-chain leaf principal does not match permit subject_id",
            evidence=["authority_chain.payload.leaf_principal_id", "permit.subject_id"],
        )

    root_payload = edges[0]["payload"]
    if root_payload.get("parent_edge_digest") is not None or root_payload.get("delegator", {}).get(
        "principal_type"
    ) not in {"user", "service_principal"}:
        return _authority_chain_claim(
            input_doc=input_doc,
            verdict=_authority_code_verdict("authority_chain.root_anchor_invalid"),
            reason_code="authority_chain.root_anchor_invalid",
            message="root edge is not anchored by a user or service-principal delegator",
            evidence=[
                "authority_edges[0].payload.delegator",
                "authority_edges[0].payload.parent_edge_digest",
            ],
        )

    seen_principals = {root_payload["delegator"]["principal_id"]}
    for index, edge in enumerate(edges):
        payload = edge["payload"]
        if index > 0:
            previous_edge = edges[index - 1]
            previous = previous_edge["payload"]
            if payload.get("delegator") != previous.get("delegate"):
                return _authority_chain_claim(
                    input_doc=input_doc,
                    verdict=_authority_code_verdict("authority_chain.parent_edge_digest_broken"),
                    reason_code="authority_chain.parent_edge_digest_broken",
                    message="edge delegator does not equal the previous edge delegate",
                    evidence=["authority_edges.payload.delegator"],
                )
            if payload.get("parent_edge_digest") != previous_edge.get("edge_digest"):
                return _authority_chain_claim(
                    input_doc=input_doc,
                    verdict=_authority_code_verdict("authority_chain.parent_edge_digest_broken"),
                    reason_code="authority_chain.parent_edge_digest_broken",
                    message="edge parent_edge_digest does not equal the previous edge digest",
                    evidence=["authority_edges.payload.parent_edge_digest"],
                )
        delegate_id = payload.get("delegate", {}).get("principal_id")
        if delegate_id in seen_principals:
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.cycle_detected"),
                reason_code="authority_chain.cycle_detected",
                message="authority chain delegates back to an upstream principal",
                evidence=["authority_edges.payload.delegate"],
            )
        seen_principals.add(delegate_id)
        if index == 0:
            continue

        previous = edges[index - 1]["payload"]
        parent_scope = previous["scope"]
        child_scope = payload["scope"]
        if not _authority_action_verb_subset(
            child_scope.get("action_verbs"), parent_scope.get("action_verbs")
        ):
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.broadened_verbs"),
                reason_code="authority_chain.broadened_verbs",
                message="child edge broadens action verbs beyond the parent",
                evidence=["authority_edges.payload.scope.action_verbs"],
            )
        if not _authority_set_subset(
            child_scope.get("action_classes"), parent_scope.get("action_classes")
        ):
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.broadened_classes"),
                reason_code="authority_chain.broadened_classes",
                message="child edge broadens action classes beyond the parent",
                evidence=["authority_edges.payload.scope.action_classes"],
            )
        if not _authority_resource_subset(
            child_scope.get("resources"), parent_scope.get("resources")
        ):
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.broadened_resources"),
                reason_code="authority_chain.broadened_resources",
                message="child edge broadens resources beyond the parent",
                evidence=["authority_edges.payload.scope.resources"],
            )
        if not _authority_set_subset(
            child_scope.get("data_classes"), parent_scope.get("data_classes")
        ):
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.broadened_data_classes"),
                reason_code="authority_chain.broadened_data_classes",
                message="child edge broadens data classes beyond the parent",
                evidence=["authority_edges.payload.scope.data_classes"],
            )
        if not _authority_constraints_subset(
            child_scope.get("constraints"), parent_scope.get("constraints")
        ):
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.constraint_not_stricter"),
                reason_code="authority_chain.constraint_not_stricter",
                message="child edge constraints are not stricter than the parent",
                evidence=["authority_edges.payload.scope.constraints"],
            )

        parent_budget = previous.get("budget_partition")
        child_budget = payload.get("budget_partition")
        if isinstance(parent_budget, dict) and isinstance(child_budget, dict):
            if child_budget.get("parent_budget_envelope_id") != parent_budget.get(
                "budget_envelope_id"
            ):
                return _authority_chain_claim(
                    input_doc=input_doc,
                    verdict=_authority_code_verdict(
                        "authority_chain.budget_parent_envelope_mismatch"
                    ),
                    reason_code="authority_chain.budget_parent_envelope_mismatch",
                    message="child budget parent envelope does not match parent budget envelope",
                    evidence=["authority_edges.payload.budget_partition"],
                )
        if parent_budget is None and child_budget is not None:
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.budget_parent_envelope_mismatch"),
                reason_code="authority_chain.budget_parent_envelope_mismatch",
                message="child carries a budget partition when parent has none",
                evidence=["authority_edges.payload.budget_partition"],
            )
        if isinstance(parent_budget, dict) and isinstance(child_budget, dict):
            # Money only, as released. Calls are compared by authority.budget_attenuation.v1:
            # adding them here would change the verdict of older, valid exports.
            try:
                exceeds = child_budget.get("allocated_usd_micros") > parent_budget.get(
                    "allocated_usd_micros"
                )
            except TypeError:  # a missing or mistyped amount is never read as within the parent
                return _authority_chain_claim(
                    input_doc=input_doc,
                    verdict=_authority_code_verdict("authority_chain.evidence_incomplete"),
                    reason_code="authority_chain.evidence_incomplete",
                    message="a budget partition states no comparable allocated_usd_micros",
                    evidence=["authority_edges.payload.budget_partition.allocated_usd_micros"],
                )
            if exceeds:
                return _authority_chain_claim(
                    input_doc=input_doc,
                    verdict=_authority_code_verdict("authority_chain.budget_exceeds_parent"),
                    reason_code="authority_chain.budget_exceeds_parent",
                    message="child budget allocation exceeds the parent allocation",
                    evidence=["authority_edges.payload.budget_partition.allocated_usd_micros"],
                )

        child_depth = payload["creation_policy"]["remaining_depth"]
        if (
            not isinstance(child_depth, int)
            or isinstance(child_depth, bool)
            or child_depth < 0
            or child_depth >= previous["creation_policy"]["remaining_depth"]
        ):
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.remaining_depth_not_strict"),
                reason_code="authority_chain.remaining_depth_not_strict",
                message="child remaining_depth is not strictly less than parent remaining_depth",
                evidence=["authority_edges.payload.creation_policy.remaining_depth"],
            )
        parent_max = previous["creation_policy"]["max_children"]
        child_max = payload["creation_policy"]["max_children"]
        if parent_max is not None and child_max is not None and child_max > parent_max:
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.max_children_exceeds_parent"),
                reason_code="authority_chain.max_children_exceeds_parent",
                message="child max_children exceeds parent max_children",
                evidence=["authority_edges.payload.creation_policy.max_children"],
            )
        if _parse_iso_or_none(payload["validity"]["not_before"]) < _parse_iso_or_none(
            previous["validity"]["not_before"]
        ) or _parse_iso_or_none(payload["validity"]["not_after"]) > _parse_iso_or_none(
            previous["validity"]["not_after"]
        ):
            return _authority_chain_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict("authority_chain.validity_not_subset"),
                reason_code="authority_chain.validity_not_subset",
                message="child validity window is not contained in parent validity window",
                evidence=["authority_edges.payload.validity"],
            )

    resolution_time = _parse_iso_or_none(input_doc.get("resolution_time"))
    effective_not_before = _parse_iso_or_none(chain_payload.get("effective_not_before"))
    effective_not_after = _parse_iso_or_none(chain_payload.get("effective_not_after"))
    if (
        resolution_time is None
        or effective_not_before is None
        or effective_not_after is None
        or resolution_time < effective_not_before
        or resolution_time > effective_not_after
    ):
        return _authority_chain_claim(
            input_doc=input_doc,
            verdict=_authority_code_verdict("authority_chain.expired_at_resolution"),
            reason_code="authority_chain.expired_at_resolution",
            message="resolution time is outside the effective chain validity window",
            evidence=[
                "resolution_time",
                "authority_chain.payload.effective_not_before",
                "authority_chain.payload.effective_not_after",
            ],
        )

    requested_action = input_doc.get("requested_action")
    action_class_map = input_doc.get("action_class_map")
    requested_kind = requested_action.get("kind") if isinstance(requested_action, dict) else None
    raw_requested_kind = requested_kind
    if isinstance(requested_kind, str):
        requested_kind = _authority_canonical_action_verb(requested_kind)
    class_map_kind = requested_kind
    if (
        isinstance(action_class_map, dict)
        and isinstance(class_map_kind, str)
        and class_map_kind not in action_class_map
    ):
        class_map_kind = raw_requested_kind
    if (
        not isinstance(action_class_map, dict)
        or not isinstance(requested_kind, str)
        or class_map_kind not in action_class_map
    ):
        return _authority_chain_claim(
            input_doc=input_doc,
            verdict=_authority_code_verdict("authority_chain.unmapped_action_kind"),
            reason_code="authority_chain.unmapped_action_kind",
            message="requested action kind is absent from the action-class map",
            evidence=["requested_action.kind", "action_class_map"],
        )
    leaf_scope = edges[-1]["payload"]["scope"]
    requested_classes = action_class_map[class_map_kind]
    if not _authority_set_subset(
        requested_classes, leaf_scope.get("action_classes")
    ) or not _authority_action_verb_subset([requested_kind], leaf_scope.get("action_verbs")):
        return _authority_chain_claim(
            input_doc=input_doc,
            verdict=_authority_code_verdict("authority_chain.action_outside_chain_scope"),
            reason_code="authority_chain.action_outside_chain_scope",
            message="requested action is outside the leaf edge scope",
            evidence=["requested_action", "authority_edges[-1].payload.scope"],
        )

    return _authority_chain_claim(
        input_doc=input_doc,
        verdict="supported",
        reason_code=AUTHORITY_CHAIN_SUPPORTED_CODE,
        message="authority chain structure, signatures, attenuation, liveness, and action scope are supported",
    )


def _adjudicate_authority_revocation_temporal_v1(
    *,
    export_document: dict[str, Any],
    key_manifest_source: str | None = None,
    trust_root: dict[str, Any] | None = None,
) -> ClaimVerdict:
    input_doc = export_document
    records = _authority_key_records(
        trust_root=trust_root,
        key_manifest_source=key_manifest_source,
    )
    edges = _authority_chain_edges_in_order(input_doc, records)
    if not edges:
        return _authority_revocation_temporal_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code=None,
            message="authority chain, edge, or signing-key evidence is incomplete",
            evidence=["authority_chain", "authority_edges", "trust_root"],
        )

    for edge in edges:
        payload = edge["payload"]
        record = records[payload["signing_key"]["key_id"]]
        temporal_code = _authority_revocation_temporal_code(payload, record)
        if temporal_code is not None:
            return _authority_revocation_temporal_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict(temporal_code, revocation_temporal=True),
                reason_code=temporal_code,
                message=(
                    "edge signed_at is at or after signing-key revocation or compromise, "
                    "or the key is revoked or compromised with no usable date"
                ),
                evidence=["authority_edges.payload.signed_at", "trust_root.keys"],
            )

    return _authority_revocation_temporal_claim(
        input_doc=input_doc,
        verdict="supported",
        reason_code=AUTHORITY_REVOCATION_TEMPORAL_SUPPORTED_CODE,
        message="authority edge signatures predate signing-key revocation and compromise instants",
    )


def _root_status_event_from_payload(payload: dict[str, Any]) -> dict[str, Any] | None:
    nested = payload.get("root_status_event")
    if isinstance(nested, dict):
        return nested
    wrapped = payload.get("root_status")
    if isinstance(wrapped, dict):
        event = wrapped.get("event")
        return event if isinstance(event, dict) else wrapped
    if payload.get("status") in _ROOT_STATUS_VALUES and "signature" in payload:
        return payload
    return None


def _iter_root_status_events(
    document: dict[str, Any],
) -> list[tuple[dict[str, Any], str]]:
    result: list[tuple[dict[str, Any], str]] = []
    top_level = document.get("root_status_events")
    if isinstance(top_level, list):
        for index, item in enumerate(top_level):
            if isinstance(item, dict):
                event = _root_status_event_from_payload(item)
                if event is not None:
                    result.append((event, f"root_status_events[{index}]"))
    elif isinstance(top_level, dict):
        event = _root_status_event_from_payload(top_level)
        if event is not None:
            result.append((event, "root_status_events"))

    single = document.get("root_status_event")
    if isinstance(single, dict):
        event = _root_status_event_from_payload(single)
        if event is not None:
            result.append((event, "root_status_event"))

    for entry_index, entry in enumerate(_iter_export_entries(document)):
        payload = _entry_payload_any(entry)
        event = _root_status_event_from_payload(payload)
        if event is not None:
            result.append((event, f"entries[{entry_index}].payload_json"))
        event = _root_status_event_from_payload(entry)
        if event is not None:
            result.append((event, f"entries[{entry_index}]"))
    return result


def _root_status_schema_error(event: dict[str, Any]) -> tuple[str | None, str | None]:
    keys = set(event.keys())
    required = set(_ROOT_STATUS_REQUIRED_FIELDS)
    missing = sorted(required - keys)
    if missing:
        return (
            "authority_root_status.status_evidence_missing",
            "root.status event missing required field(s): " + ", ".join(missing),
        )
    extra = sorted(keys - required)
    if extra:
        return (
            "authority_root_status.status_evidence_missing",
            "root.status event has unsupported field(s): " + ", ".join(extra),
        )
    for field in ("project_id", "root_principal_id", "actor_id"):
        if not isinstance(event.get(field), str) or not event[field]:
            return (
                "authority_root_status.status_evidence_missing",
                f"{field} must be a non-empty string",
            )
    if event.get("root_principal_type") not in _ROOT_STATUS_PRINCIPAL_TYPES:
        return (
            "authority_root_status.status_evidence_missing",
            "root_principal_type is outside the v1 taxonomy",
        )
    if event.get("actor_kind") not in _PERMIT_REVOKED_ACTOR_KINDS:
        return (
            "authority_root_status.status_evidence_missing",
            "actor_kind is outside the v1 taxonomy",
        )
    if event.get("status") not in _ROOT_STATUS_VALUES:
        return (
            "authority_root_status.status_evidence_missing",
            "status is outside the v1 taxonomy",
        )
    if (
        event.get("previous_status") is not None
        and event.get("previous_status") not in _ROOT_STATUS_VALUES
    ):
        return (
            "authority_root_status.status_evidence_missing",
            "previous_status is outside the v1 taxonomy",
        )
    changed_at = _parse_iso_or_none(event.get("status_changed_at"))
    effective_at = _parse_iso_or_none(event.get("effective_at"))
    if changed_at is None:
        return (
            "authority_root_status.status_evidence_missing",
            "status_changed_at must be an RFC 3339 timestamp",
        )
    if effective_at is None:
        return (
            "authority_root_status.status_evidence_missing",
            "effective_at must be an RFC 3339 timestamp",
        )
    if effective_at != changed_at:
        return (
            "authority_root_status.status_evidence_missing",
            "root.status.v1 requires effective_at to equal status_changed_at",
        )
    for field in (
        "last_attested_at",
        "attestation_valid_until",
        "suspension_due_at",
        "needs_reattestation_at",
        "suspended_at",
    ):
        if event.get(field) is not None and _parse_iso_or_none(event.get(field)) is None:
            return (
                "authority_root_status.status_evidence_missing",
                f"{field} must be an RFC 3339 timestamp when present",
            )
    if not _raw_ed25519_signature_b64(event.get("signature")):
        return (
            "authority_root_status.status_evidence_missing",
            "signature must be raw base64 Ed25519 bytes",
        )
    return None, None


def _root_status_canonical_hash(event: dict[str, Any]) -> str:
    signed_payload = {key: event[key] for key in _ROOT_STATUS_REQUIRED_FIELDS if key != "signature"}
    return hashlib.sha256(_canonical_json_bytes(signed_payload)).hexdigest()


def _root_status_v2_event_from_payload(payload: dict[str, Any]) -> dict[str, Any] | None:
    nested = payload.get("root_status_v2_event")
    if isinstance(nested, dict):
        return nested
    wrapped = payload.get("root_status_v2")
    if isinstance(wrapped, dict):
        event = wrapped.get("event")
        return event if isinstance(event, dict) else wrapped
    if (
        payload.get("status") == "disabled"
        and payload.get("disabled_at") is not None
        and "signature" in payload
    ):
        return payload
    return None


def _iter_root_status_v2_events(
    document: dict[str, Any],
) -> list[tuple[dict[str, Any], str]]:
    result: list[tuple[dict[str, Any], str]] = []
    top_level = document.get("root_status_v2_events")
    if isinstance(top_level, list):
        for index, item in enumerate(top_level):
            if isinstance(item, dict):
                event = _root_status_v2_event_from_payload(item)
                if event is not None:
                    result.append((event, f"root_status_v2_events[{index}]"))
    elif isinstance(top_level, dict):
        event = _root_status_v2_event_from_payload(top_level)
        if event is not None:
            result.append((event, "root_status_v2_events"))

    single = document.get("root_status_v2_event")
    if isinstance(single, dict):
        event = _root_status_v2_event_from_payload(single)
        if event is not None:
            result.append((event, "root_status_v2_event"))

    for entry_index, entry in enumerate(_iter_export_entries(document)):
        payload = _entry_payload_any(entry)
        event = _root_status_v2_event_from_payload(payload)
        if event is not None:
            result.append((event, f"entries[{entry_index}].payload_json"))
        event = _root_status_v2_event_from_payload(entry)
        if event is not None:
            result.append((event, f"entries[{entry_index}]"))
    return result


def _root_status_v2_schema_error(
    event: dict[str, Any],
) -> tuple[str | None, str | None]:
    keys = set(event.keys())
    required = set(_ROOT_STATUS_V2_REQUIRED_FIELDS)
    missing = sorted(required - keys)
    if missing:
        return (
            "authority_root_status.status_evidence_missing",
            "root.status.v2 event missing required field(s): " + ", ".join(missing),
        )
    extra = sorted(keys - required)
    if extra:
        return (
            "authority_root_status.status_evidence_missing",
            "root.status.v2 event has unsupported field(s): " + ", ".join(extra),
        )
    for field in ("project_id", "root_principal_id", "actor_id"):
        if not isinstance(event.get(field), str) or not event[field]:
            return (
                "authority_root_status.status_evidence_missing",
                f"{field} must be a non-empty string",
            )
    if event.get("root_principal_type") not in _ROOT_STATUS_PRINCIPAL_TYPES:
        return (
            "authority_root_status.status_evidence_missing",
            "root_principal_type is outside the v2 taxonomy",
        )
    if event.get("actor_kind") not in _PERMIT_REVOKED_ACTOR_KINDS:
        return (
            "authority_root_status.status_evidence_missing",
            "actor_kind is outside the v2 taxonomy",
        )
    if event.get("status") != "disabled":
        return (
            "authority_root_status.status_evidence_missing",
            "root.status.v2 currently requires status=disabled",
        )
    if (
        event.get("previous_status") is not None
        and event.get("previous_status") not in _ROOT_STATUS_V2_VALUES
    ):
        return (
            "authority_root_status.status_evidence_missing",
            "previous_status is outside the v2 taxonomy",
        )
    changed_at = _parse_iso_or_none(event.get("status_changed_at"))
    effective_at = _parse_iso_or_none(event.get("effective_at"))
    disabled_at = _parse_iso_or_none(event.get("disabled_at"))
    if changed_at is None:
        return (
            "authority_root_status.status_evidence_missing",
            "status_changed_at must be an RFC 3339 timestamp",
        )
    if effective_at is None:
        return (
            "authority_root_status.status_evidence_missing",
            "effective_at must be an RFC 3339 timestamp",
        )
    if disabled_at is None:
        return (
            "authority_root_status.status_evidence_missing",
            "disabled_at must be an RFC 3339 timestamp",
        )
    if not (disabled_at == effective_at == changed_at):
        return (
            "authority_root_status.status_evidence_missing",
            "root.status.v2 disabled events require disabled_at == effective_at == status_changed_at",
        )
    for field in ("terminal_disable_reason_code", "terminal_disable_source_event_id"):
        if not isinstance(event.get(field), str) or not event[field]:
            return (
                "authority_root_status.status_evidence_missing",
                f"{field} must be a non-empty string",
            )
    for field in (
        "last_attested_at",
        "attestation_valid_until",
        "suspension_due_at",
        "needs_reattestation_at",
        "suspended_at",
    ):
        if event.get(field) is not None and _parse_iso_or_none(event.get(field)) is None:
            return (
                "authority_root_status.status_evidence_missing",
                f"{field} must be an RFC 3339 timestamp when present",
            )
    if not _raw_ed25519_signature_b64(event.get("signature")):
        return (
            "authority_root_status.status_evidence_missing",
            "signature must be raw base64 Ed25519 bytes",
        )
    return None, None


def _root_status_v2_canonical_hash(event: dict[str, Any]) -> str:
    signed_payload = {key: event[key] for key in _ROOT_STATUS_V2_SIGNED_FIELDS}
    return hashlib.sha256(_canonical_json_bytes(signed_payload)).hexdigest()


def _adjudicate_authority_root_status_temporal_v1(
    *,
    export_document: dict[str, Any],
    key_manifest_source: str | None = None,
    trust_root: dict[str, Any] | None = None,
) -> ClaimVerdict:
    input_doc = export_document
    records = _authority_key_records(
        trust_root=trust_root,
        key_manifest_source=key_manifest_source,
    )
    edges = _authority_chain_edges_in_order(input_doc, records)
    resolution_time = _parse_iso_or_none(input_doc.get("resolution_time"))
    if not edges or resolution_time is None:
        return _authority_root_status_temporal_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_root_status.status_evidence_missing",
            message="authority chain, root status event, or resolution_time evidence is incomplete",
            evidence=["authority_edges", "root_status_events", "resolution_time"],
        )

    root_payload = edges[0]["payload"]
    root_principal = root_payload.get("delegator")
    if not isinstance(root_principal, dict):
        return _authority_root_status_temporal_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_root_status.status_evidence_missing",
            message="authority root principal evidence is incomplete",
            evidence=["authority_edges[0].payload.delegator"],
        )
    root_type = root_principal.get("principal_type")
    root_id = root_principal.get("principal_id")
    project_id = root_payload.get("project_id")

    matching: list[tuple[datetime, dict[str, Any], str]] = []
    saw_matching_identity = False
    for event, evidence_path in _iter_root_status_events(input_doc):
        reason, schema_message = _root_status_schema_error(event)
        if reason is not None:
            return _authority_root_status_temporal_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict(reason, root_status_temporal=True),
                reason_code=reason,
                message=schema_message or "root.status event schema validation failed",
                evidence=[evidence_path],
            )
        if (
            event.get("root_principal_type") != root_type
            or event.get("root_principal_id") != root_id
            or (project_id is not None and event.get("project_id") != project_id)
        ):
            continue
        saw_matching_identity = True
        effective_at = _parse_iso_or_none(event.get("effective_at"))
        assert effective_at is not None
        canonical_hash = _root_status_canonical_hash(event)
        candidates, key_error = _permit_binding_key_candidates(
            key_manifest_source=key_manifest_source,
            signing_time=effective_at,
        )
        if key_error is not None:
            return _authority_root_status_temporal_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_root_status.status_evidence_missing",
                message=key_error,
                evidence=[evidence_path, "trust_root"],
            )
        if not any(
            _verify_ed25519(
                str(candidate["public_key"]),
                canonical_hash.encode("utf-8"),
                str(event["signature"]),
            )
            for candidate in candidates
        ):
            return _authority_root_status_temporal_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_root_status.status_evidence_missing",
                message="root.status signature does not verify under an active permit-binding key",
                evidence=[evidence_path, "signature", "trust_root"],
            )
        if effective_at <= resolution_time:
            matching.append((effective_at, event, evidence_path))

    if not matching:
        message = (
            "no root.status event for the authority root is effective at resolution_time"
            if saw_matching_identity
            else "root.status event evidence for the authority root is absent"
        )
        return _authority_root_status_temporal_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_root_status.status_evidence_missing",
            message=message,
            evidence=["root_status_events"],
        )

    _effective_at, latest, evidence_path = max(matching, key=lambda item: item[0])
    if latest.get("status") == "suspended":
        return _authority_root_status_temporal_claim(
            input_doc=input_doc,
            verdict="disproved",
            reason_code="authority_root_status.root_suspended_at_resolution",
            message="authority root was suspended at resolution_time",
            evidence=[evidence_path, "resolution_time"],
        )
    return _authority_root_status_temporal_claim(
        input_doc=input_doc,
        verdict="supported",
        reason_code=AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED_CODE,
        message="authority root status evidence is not suspended at resolution_time",
        evidence=[evidence_path, "resolution_time", "trust_root"],
    )


def _adjudicate_authority_root_status_temporal_v2(
    *,
    export_document: dict[str, Any],
    key_manifest_source: str | None = None,
    trust_root: dict[str, Any] | None = None,
) -> ClaimVerdict:
    input_doc = export_document
    records = _authority_key_records(
        trust_root=trust_root,
        key_manifest_source=key_manifest_source,
    )
    edges = _authority_chain_edges_in_order(input_doc, records)
    resolution_time = _parse_iso_or_none(input_doc.get("resolution_time"))
    if not edges or resolution_time is None:
        return _authority_root_status_temporal_v2_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_root_status.status_evidence_missing",
            message="authority chain, root status event, or resolution_time evidence is incomplete",
            evidence=[
                "authority_edges",
                "root_status_events",
                "root_status_v2_events",
                "resolution_time",
            ],
        )

    root_payload = edges[0]["payload"]
    root_principal = root_payload.get("delegator")
    if not isinstance(root_principal, dict):
        return _authority_root_status_temporal_v2_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_root_status.status_evidence_missing",
            message="authority root principal evidence is incomplete",
            evidence=["authority_edges[0].payload.delegator"],
        )
    root_type = root_principal.get("principal_type")
    root_id = root_principal.get("principal_id")
    project_id = root_payload.get("project_id")

    matching: list[tuple[datetime, int, dict[str, Any], str, str]] = []
    terminal_disable_at_resolution: tuple[datetime, dict[str, Any], str] | None = None
    future_disable: tuple[datetime, dict[str, Any], str] | None = None
    saw_matching_identity = False

    for event, evidence_path in _iter_root_status_events(input_doc):
        reason, schema_message = _root_status_schema_error(event)
        if reason is not None:
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict(reason, root_status_temporal=True),
                reason_code=reason,
                message=schema_message or "root.status event schema validation failed",
                evidence=[evidence_path],
            )
        if (
            event.get("root_principal_type") != root_type
            or event.get("root_principal_id") != root_id
            or (project_id is not None and event.get("project_id") != project_id)
        ):
            continue
        saw_matching_identity = True
        effective_at = _parse_iso_or_none(event.get("effective_at"))
        assert effective_at is not None
        canonical_hash = _root_status_canonical_hash(event)
        candidates, key_error = _permit_binding_key_candidates(
            key_manifest_source=key_manifest_source,
            signing_time=effective_at,
        )
        if key_error is not None:
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_root_status.status_evidence_missing",
                message=key_error,
                evidence=[evidence_path, "trust_root"],
            )
        if not any(
            _verify_ed25519(
                str(candidate["public_key"]),
                canonical_hash.encode("utf-8"),
                str(event["signature"]),
            )
            for candidate in candidates
        ):
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_root_status.status_evidence_missing",
                message="root.status signature does not verify under an active permit-binding key",
                evidence=[evidence_path, "signature", "trust_root"],
            )
        if effective_at <= resolution_time:
            matching.append((effective_at, 0, event, evidence_path, "v1"))

    for event, evidence_path in _iter_root_status_v2_events(input_doc):
        reason, schema_message = _root_status_v2_schema_error(event)
        if reason is not None:
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict(reason, root_status_temporal=True),
                reason_code=reason,
                message=schema_message or "root.status.v2 event schema validation failed",
                evidence=[evidence_path],
            )
        if (
            event.get("root_principal_type") != root_type
            or event.get("root_principal_id") != root_id
            or (project_id is not None and event.get("project_id") != project_id)
        ):
            continue
        saw_matching_identity = True
        disabled_at = _parse_iso_or_none(event.get("disabled_at"))
        assert disabled_at is not None
        canonical_hash = _root_status_v2_canonical_hash(event)
        candidates, key_error = _permit_binding_key_candidates(
            key_manifest_source=key_manifest_source,
            signing_time=disabled_at,
        )
        if key_error is not None:
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_root_status.status_evidence_missing",
                message=key_error,
                evidence=[evidence_path, "trust_root"],
            )
        if not any(
            _verify_ed25519(
                str(candidate["public_key"]),
                canonical_hash.encode("utf-8"),
                str(event["signature"]),
            )
            for candidate in candidates
        ):
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_root_status.status_evidence_missing",
                message="root.status.v2 signature does not verify under an active permit-binding key",
                evidence=[evidence_path, "signature", "trust_root"],
            )
        if disabled_at <= resolution_time:
            if (
                terminal_disable_at_resolution is None
                or disabled_at > terminal_disable_at_resolution[0]
            ):
                terminal_disable_at_resolution = (disabled_at, event, evidence_path)
            matching.append((disabled_at, 1, event, evidence_path, "v2"))
        elif future_disable is None or disabled_at < future_disable[0]:
            future_disable = (disabled_at, event, evidence_path)

    if terminal_disable_at_resolution is not None:
        _disabled_at, _event, evidence_path = terminal_disable_at_resolution
        return _authority_root_status_temporal_v2_claim(
            input_doc=input_doc,
            verdict="disproved",
            reason_code="authority_root_status.root_disabled_at_resolution",
            message="authority root was disabled at or before resolution_time",
            evidence=[evidence_path, "resolution_time"],
        )

    if not matching:
        if future_disable is not None:
            _disabled_at, _event, evidence_path = future_disable
            return _authority_root_status_temporal_v2_claim(
                input_doc=input_doc,
                verdict="supported",
                reason_code=AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED_CODE,
                message="authority root disabled after resolution_time",
                evidence=[evidence_path, "resolution_time", "trust_root"],
            )
        message = (
            "no root.status event for the authority root is effective at resolution_time"
            if saw_matching_identity
            else "root.status event evidence for the authority root is absent"
        )
        return _authority_root_status_temporal_v2_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_root_status.status_evidence_missing",
            message=message,
            evidence=["root_status_events", "root_status_v2_events"],
        )

    _effective_at, _priority, latest, evidence_path, event_version = max(
        matching,
        key=lambda item: (item[0], item[1]),
    )
    if event_version == "v2":
        raise AssertionError("terminal disable should be handled before latest-event selection")
    if latest.get("status") == "suspended":
        return _authority_root_status_temporal_v2_claim(
            input_doc=input_doc,
            verdict="disproved",
            reason_code="authority_root_status.root_suspended_at_resolution",
            message="authority root was suspended at resolution_time",
            evidence=[evidence_path, "resolution_time"],
        )
    return _authority_root_status_temporal_v2_claim(
        input_doc=input_doc,
        verdict="supported",
        reason_code=AUTHORITY_ROOT_STATUS_TEMPORAL_SUPPORTED_CODE,
        message="authority root status evidence is not suspended or disabled at resolution_time",
        evidence=[evidence_path, "resolution_time", "trust_root"],
    )


def _edge_status_event_from_payload(
    payload: dict[str, Any],
) -> dict[str, Any] | None:
    """Extract a signed ``key.status.v1`` edge-revocation event from a payload.

    Mirror of ``_root_status_event_from_payload``. The R3 revoke producer
    persists the signed event under ``payload_json.key_status_event`` on an
    ``ADMIN_GLOBAL_SCOPE`` governance record; a bare signed event dict is also
    accepted. Only ``key_scope="authority_edge"`` events are returned — events
    for other key scopes (operator/buyer_principal/…) are filtered out here so
    the edge-revocation iterator never adjudicates non-edge key-status rows.
    """

    nested = payload.get("key_status_event")
    if isinstance(nested, dict):
        candidate = nested
    elif (
        payload.get("event_type") == KEY_STATUS_EVENT_TYPE
        and "signature" in payload
        and "status" in payload
    ):
        candidate = payload
    else:
        return None
    if candidate.get("key_scope") != _EDGE_STATUS_KEY_SCOPE:
        return None
    return candidate


def _iter_edge_status_events(
    document: dict[str, Any],
) -> list[tuple[dict[str, Any], str]]:
    """Yield ``(event, evidence_path)`` for every edge-scoped key-status event.

    Mirror of ``_iter_root_status_events``: scans the optional top-level
    ``edge_status_events`` / ``edge_status_event`` projections and every export
    chain entry's ``payload_json``, filtering to ``key_scope="authority_edge"``
    via ``_edge_status_event_from_payload``.
    """

    result: list[tuple[dict[str, Any], str]] = []
    top_level = document.get("edge_status_events")
    if isinstance(top_level, list):
        for index, item in enumerate(top_level):
            if isinstance(item, dict):
                event = _edge_status_event_from_payload(item)
                if event is not None:
                    result.append((event, f"edge_status_events[{index}]"))
    elif isinstance(top_level, dict):
        event = _edge_status_event_from_payload(top_level)
        if event is not None:
            result.append((event, "edge_status_events"))

    single = document.get("edge_status_event")
    if isinstance(single, dict):
        event = _edge_status_event_from_payload(single)
        if event is not None:
            result.append((event, "edge_status_event"))

    for entry_index, entry in enumerate(_iter_export_entries(document)):
        payload = _entry_payload_any(entry)
        event = _edge_status_event_from_payload(payload)
        if event is not None:
            result.append((event, f"entries[{entry_index}].payload_json"))
        event = _edge_status_event_from_payload(entry)
        if event is not None:
            result.append((event, f"entries[{entry_index}]"))
    return result


def _edge_status_schema_error(
    event: dict[str, Any],
) -> tuple[str | None, str | None]:
    """Strict schema check for a ``key.status.v1`` edge-revocation event.

    Mirror of ``_root_status_schema_error`` and a faithful offline copy of
    keel-api ``key_status_signing.verify_key_status_event``'s field-set and
    signer checks for the ``revoked`` variant.
    """

    keys = set(event.keys())
    required = set(_EDGE_STATUS_REQUIRED_FIELDS)
    missing = sorted(required - keys)
    if missing:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "key.status event missing required field(s): " + ", ".join(missing),
        )
    extra = sorted(keys - required)
    if extra:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "key.status event has unsupported field(s): " + ", ".join(extra),
        )
    if event.get("event_type") != KEY_STATUS_EVENT_TYPE:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "event_type must be key.status.v1",
        )
    if event.get("key_scope") != _EDGE_STATUS_KEY_SCOPE:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "key_scope must be authority_edge",
        )
    if event.get("status") not in _EDGE_STATUS_VALUES:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "status is outside the edge-revocation taxonomy",
        )
    for field in ("account_id", "key_id"):
        if not isinstance(event.get(field), str) or not event[field]:
            return (
                "authority_edge_revocation.status_evidence_missing",
                f"{field} must be a non-empty string",
            )
    if not _SHA256_HEX_RE.fullmatch(str(event.get("key_id") or "")):
        return (
            "authority_edge_revocation.status_evidence_missing",
            "key_id must be a lowercase sha256 hex digest",
        )
    if _parse_iso_or_none(event.get("revoked_at")) is None:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "revoked_at must be an RFC 3339 timestamp",
        )
    signer = event.get("signer")
    if not isinstance(signer, dict):
        return (
            "authority_edge_revocation.status_evidence_missing",
            "signer must be an object",
        )
    if set(signer.keys()) != {"purpose", "key_id", "algorithm"}:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "signer must carry exactly purpose, key_id, and algorithm",
        )
    if signer.get("purpose") != _EDGE_STATUS_SIGNER_PURPOSE:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "signer.purpose must be the permit-binding signing purpose",
        )
    if signer.get("algorithm") != _EDGE_STATUS_SIGNER_ALGORITHM:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "signer.algorithm must be ed25519",
        )
    if not isinstance(signer.get("key_id"), str) or not signer["key_id"]:
        return (
            "authority_edge_revocation.status_evidence_missing",
            "signer.key_id must be a non-empty string",
        )
    if not isinstance(event.get("event_hash"), str) or not _SHA256_HEX_RE.fullmatch(
        str(event.get("event_hash") or "")
    ):
        return (
            "authority_edge_revocation.status_evidence_missing",
            "event_hash must be a lowercase sha256 hex digest",
        )
    if not _raw_ed25519_signature_b64(event.get("signature")):
        return (
            "authority_edge_revocation.status_evidence_missing",
            "signature must be raw base64 Ed25519 bytes",
        )
    return None, None


def _edge_status_canonical_hash(event: dict[str, Any]) -> str:
    """Recompute the ``key.status.v1`` signed-payload hash.

    Byte-faithful mirror of keel-api ``key_status_event_hash_from_payload``:
    sha256 over the canonical JSON of the signed fields (the ``revoked`` variant
    carries ``revoked_at`` and never ``compromised_at``).
    """

    signed_payload = {key: event[key] for key in _EDGE_STATUS_SIGNED_FIELDS if key in event}
    return hashlib.sha256(_canonical_json_bytes(signed_payload)).hexdigest()


def _adjudicate_authority_edge_revocation_v1(
    *,
    export_document: dict[str, Any],
    key_manifest_source: str | None = None,
    trust_root: dict[str, Any] | None = None,
    expected_public_key: str | None = None,
) -> ClaimVerdict:
    """Offline mirror of keel-api's dispatch-time ``_edge_status`` refusal.

    1:1 structural mirror of ``_adjudicate_authority_root_status_temporal_v1``:
    resolves the authority-chain edges + ``resolution_time``, then iterates the
    signed ``key.status.v1`` edge-revocation evidence. If a signed revocation
    for an in-chain edge digest is effective at/before ``resolution_time`` the
    claim is **disproved**; otherwise it is **supported**.
    """

    input_doc = export_document
    records = _authority_key_records(
        trust_root=trust_root,
        key_manifest_source=key_manifest_source,
    )
    edges = _authority_chain_edges_in_order(input_doc, records)
    resolution_time = _parse_iso_or_none(input_doc.get("resolution_time"))
    if not edges or resolution_time is None:
        return _authority_edge_revocation_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="authority_edge_revocation.status_evidence_missing",
            message="authority chain, edge status events, or resolution_time evidence is incomplete",
            evidence=["authority_edges", "edge_status_events", "resolution_time"],
        )

    project_id = edges[0]["payload"].get("project_id")
    edge_digests = {
        edge.get("edge_digest") for edge in edges if isinstance(edge.get("edge_digest"), str)
    }

    matching: list[tuple[datetime, dict[str, Any], str]] = []
    saw_matching_identity = False
    for event, evidence_path in _iter_edge_status_events(input_doc):
        reason, schema_message = _edge_status_schema_error(event)
        if reason is not None:
            return _authority_edge_revocation_claim(
                input_doc=input_doc,
                verdict=_authority_code_verdict(reason, edge_revocation=True),
                reason_code=reason,
                message=schema_message or "key.status event schema validation failed",
                evidence=[evidence_path],
            )
        if event.get("key_id") not in edge_digests:
            continue
        if project_id is not None and event.get("account_id") != project_id:
            continue
        saw_matching_identity = True
        revoked_at = _parse_iso_or_none(event.get("revoked_at"))
        assert revoked_at is not None
        canonical_hash = _edge_status_canonical_hash(event)
        if canonical_hash != event.get("event_hash"):
            return _authority_edge_revocation_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_edge_revocation.status_evidence_missing",
                message="key.status event_hash does not match its signed fields",
                evidence=[evidence_path, "event_hash"],
            )
        if expected_public_key is not None:
            candidates, key_error = [{"public_key": expected_public_key}], None
        else:
            candidates, key_error = _permit_binding_key_candidates(
                key_manifest_source=key_manifest_source,
                signing_time=revoked_at,
            )
        if key_error is not None:
            return _authority_edge_revocation_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_edge_revocation.status_evidence_missing",
                message=key_error,
                evidence=[evidence_path, "trust_root"],
            )
        if not any(
            _verify_ed25519(
                str(candidate["public_key"]),
                canonical_hash.encode("utf-8"),
                str(event["signature"]),
            )
            for candidate in candidates
        ):
            return _authority_edge_revocation_claim(
                input_doc=input_doc,
                verdict="insufficient_evidence",
                reason_code="authority_edge_revocation.status_evidence_missing",
                message="key.status signature does not verify under an active permit-binding key",
                evidence=[evidence_path, "signature", "trust_root"],
            )
        if revoked_at <= resolution_time:
            matching.append((revoked_at, event, evidence_path))

    # Unlike root status (whose root always carries a status lifecycle), a
    # never-revoked edge legitimately has no signed revocation. Absence of an
    # effective revocation is therefore the SUPPORTED case, mirroring the live
    # ``_edge_status`` runtime check returning no refusal.
    if not matching:
        message = (
            "no signed key.status revocation for an authority edge is effective at resolution_time"
            if saw_matching_identity
            else "no signed key.status edge revocation is bound to the authority chain"
        )
        return _authority_edge_revocation_claim(
            input_doc=input_doc,
            verdict="supported",
            reason_code=AUTHORITY_EDGE_REVOCATION_SUPPORTED_CODE,
            message=message,
            evidence=["edge_status_events", "resolution_time", "trust_root"],
        )

    _revoked_at, _event, evidence_path = max(matching, key=lambda item: item[0])
    return _authority_edge_revocation_claim(
        input_doc=input_doc,
        verdict="disproved",
        reason_code="authority_edge_revocation.edge_revoked_at_or_before_resolution",
        message="an authority edge was revoked at or before resolution_time",
        evidence=[evidence_path, "resolution_time"],
    )


def _rail_settlement_record_from_payload(
    payload: Any,
) -> dict[str, Any] | None:
    """Return an embedded ``rail_settlement`` block from a payload, if present.

    Mirror of ``_edge_status_event_from_payload``: accepts either a nested
    ``rail_settlement`` object or a payload that is itself a settlement block
    (identified by carrying both ``reconciliation_digest`` and a
    ``settlement_reference``).
    """

    if not isinstance(payload, dict):
        return None
    nested = payload.get("rail_settlement")
    if isinstance(nested, dict):
        return nested
    if "reconciliation_digest" in payload and isinstance(payload.get("settlement_reference"), dict):
        return payload
    return None


def _iter_rail_settlement_records(
    document: dict[str, Any],
) -> list[tuple[dict[str, Any], str]]:
    """Yield ``(record, evidence_path)`` for every bound rail-settlement record.

    Mirror of ``_iter_edge_status_events``: scans the optional top-level
    ``rail_settlement`` / ``rail_settlements`` projections and every export chain
    entry's ``payload_json`` for the settlement evidence the keel-api producer
    binds into the receipt + execution-record hash. Today's exports carry no
    such block (the producer binds the settlement reference into the v2 record
    hash only), so this iterator legitimately returns an empty list for every
    execution recorded so far — the adjudicator maps that to
    ``insufficient_evidence``.
    """

    result: list[tuple[dict[str, Any], str]] = []
    top_level = document.get("rail_settlements")
    if isinstance(top_level, list):
        for index, item in enumerate(top_level):
            record = _rail_settlement_record_from_payload(item)
            if record is not None:
                result.append((record, f"rail_settlements[{index}]"))
    single = document.get("rail_settlement")
    if isinstance(single, dict):
        record = _rail_settlement_record_from_payload(single)
        if record is not None:
            result.append((record, "rail_settlement"))

    for entry_index, entry in enumerate(_iter_export_entries(document)):
        payload = _entry_payload_any(entry)
        record = _rail_settlement_record_from_payload(payload)
        if record is not None:
            result.append((record, f"entries[{entry_index}].payload_json"))
        record = _rail_settlement_record_from_payload(entry)
        if record is not None:
            result.append((record, f"entries[{entry_index}]"))
    return result


def _rail_settlement_int_or_none(value: Any) -> int | None:
    """Parse an integer settlement amount the way the producer does.

    Byte-faithful to keel-api ``reconcile_x402_settlement``: the settled amount
    and ``amount_max`` are integer strings; non-integer input yields ``None``
    (the producer treats it as ``amount_ok=False``).
    """

    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(text)
    except (ValueError, TypeError):
        return None


def _rail_settlement_reconciliation_digest(result: dict[str, Any]) -> str:
    """Recompute the producer's ``reconciliation_digest`` byte-for-byte.

    Faithful offline mirror of keel-api ``reconcile_x402_settlement``: the digest
    is ``sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")))``
    over the reconciliation result dict (without the digest key). Uses the same
    compact, key-sorted, default-``ensure_ascii`` encoding the producer emits.
    """

    material = json.dumps(result, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _recompute_rail_settlement_reconciliation(
    *,
    settlement_record: dict[str, Any],
    settlement_reference: dict[str, Any],
    authority: dict[str, Any],
) -> dict[str, Any]:
    """Reproduce keel-api ``reconcile_x402_settlement`` offline.

    1:1 reproduction of the producer's reconciliation so the verifier can
    independently recompute the result dict and its ``reconciliation_digest``
    from the bound settlement record + the permit's spend authority, then check
    them against what the producer bound.
    """

    transaction = str(settlement_record.get("transaction") or "").strip()
    network = str(settlement_record.get("network") or "").strip()
    settled_amount_raw = str(settlement_record.get("amount") or "").strip()
    payer = str(settlement_record.get("payer") or "").strip() or None
    success = bool(settlement_record.get("success", False))

    settled_amount_int = _rail_settlement_int_or_none(settled_amount_raw)
    amount_max = _rail_settlement_int_or_none(authority.get("amount_max"))
    amount_ok = (
        settled_amount_int is not None
        and amount_max is not None
        and settled_amount_int <= amount_max
    )

    network_ok = bool(network)
    recipient_ok = payer is not None

    failure_code: str | None = None
    if not success:
        failure_code = "settlement_not_successful"
    elif not amount_ok:
        failure_code = "amount_exceeds_authority"
    elif not network_ok:
        failure_code = "network_missing"

    reconciled = success and amount_ok and network_ok

    result: dict[str, Any] = {
        "reconciled": reconciled,
        "source_class": RAIL_SETTLEMENT_FACILITATOR_ATTESTED_SOURCE,
        "settlement_reference": {"transaction": transaction, "network": network},
        "amount_ok": amount_ok,
        "network_ok": network_ok,
        "recipient_ok": recipient_ok,
    }
    if failure_code is not None:
        result["failure_code"] = failure_code
    if payer is not None:
        result["payer"] = payer
    if settled_amount_raw:
        result["settled_amount"] = settled_amount_raw
    return result


def _adjudicate_rail_settlement_reconciled_v1(
    *,
    export_document: dict[str, Any],
) -> ClaimVerdict:
    """Offline adjudicator for facilitator-attested x402 settlement (C1a).

    Structural mirror of ``_adjudicate_authority_edge_revocation_v1``: iterates
    the bound rail-settlement evidence and reconciles the settled amount against
    the permit's spend authority, independently recomputing the producer's
    reconciliation digest.

    Verdicts:
      * ``insufficient_evidence`` — no bound settlement record (the default for
        every x402 execution recorded today; the producer binds only the
        settlement reference + digest into the v2 record hash so far).
      * ``unverifiable_scope`` — the rail is not a settlement-bearing rail, or
        ``source_class`` is not adjudicable by this verifier (``chain_read`` is
        C1b and not yet supported here).
      * ``disproved`` — the settlement contradicts the authorized spend (amount
        exceeds authority, settlement unsuccessful, bound reference mismatch, or
        the producer's reconciliation digest does not reproduce).
      * ``supported`` — the settlement reconciles within authority and the bound
        digest reproduces.
    """

    input_doc = export_document
    records = _iter_rail_settlement_records(input_doc)
    if not records:
        return _rail_settlement_reconciled_claim(
            input_doc=input_doc,
            verdict="insufficient_evidence",
            reason_code="rail_settlement_reconciled.settlement_evidence_missing",
            message=(
                "no bound rail settlement record is present; the execution "
                "carries no parsed settlement reference to reconcile"
            ),
            evidence=["rail_settlement", "reconciliation_digest"],
        )

    record, evidence_path = records[0]

    rail = str(record.get("rail") or "").strip()
    if rail and rail not in RAIL_SETTLEMENT_SUPPORTED_RAILS:
        return _rail_settlement_reconciled_claim(
            input_doc=input_doc,
            verdict="unverifiable_scope",
            reason_code=None,
            message=(
                f"rail {rail!r} is not a settlement-bearing rail adjudicated by "
                "rail.settlement_reconciled.v1"
            ),
            evidence=[evidence_path],
        )

    source_class = str(record.get("source_class") or "").strip()
    if source_class and source_class not in RAIL_SETTLEMENT_SUPPORTED_SOURCE_CLASSES:
        message = (
            "source_class=chain_read settlement proofs are not adjudicable by "
            "this verifier (C1b on-chain reconciliation is not yet supported)"
            if source_class == RAIL_SETTLEMENT_CHAIN_READ_SOURCE
            else f"settlement source_class {source_class!r} is not supported"
        )
        return _rail_settlement_reconciled_claim(
            input_doc=input_doc,
            verdict="unverifiable_scope",
            reason_code=None,
            message=message,
            evidence=[evidence_path, "source_class"],
        )

    settlement_record = record.get("settlement_record")
    settlement_reference = record.get("settlement_reference")
    if not isinstance(settlement_record, dict) or not isinstance(settlement_reference, dict):
        return _rail_settlement_reconciled_claim(
            input_doc=input_doc,
            verdict=_rail_settlement_code_verdict(
                "rail_settlement_reconciled.settlement_evidence_missing"
            ),
            reason_code="rail_settlement_reconciled.settlement_evidence_missing",
            message=(
                "settlement record or bound settlement reference is missing from "
                "the rail-settlement evidence"
            ),
            evidence=[evidence_path],
        )

    bound_digest = record.get("reconciliation_digest")
    if not isinstance(bound_digest, str) or not bound_digest:
        return _rail_settlement_reconciled_claim(
            input_doc=input_doc,
            verdict=_rail_settlement_code_verdict(
                "rail_settlement_reconciled.settlement_evidence_missing"
            ),
            reason_code="rail_settlement_reconciled.settlement_evidence_missing",
            message="the rail-settlement evidence carries no reconciliation_digest",
            evidence=[evidence_path, "reconciliation_digest"],
        )

    authority = record.get("authority")
    if not isinstance(authority, dict):
        authority = {}

    # Independently recompute the producer's reconciliation result + digest from
    # the bound settlement record and the permit's spend authority.
    recomputed = _recompute_rail_settlement_reconciliation(
        settlement_record=settlement_record,
        settlement_reference=settlement_reference,
        authority=authority,
    )
    recomputed_digest = _rail_settlement_reconciliation_digest(recomputed)

    # The bound settlement reference must equal the settlement record's own
    # transaction/network (the reference the producer derived from the record).
    record_reference = {
        "transaction": str(settlement_record.get("transaction") or "").strip(),
        "network": str(settlement_record.get("network") or "").strip(),
    }
    bound_reference = {
        "transaction": str(settlement_reference.get("transaction") or "").strip(),
        "network": str(settlement_reference.get("network") or "").strip(),
    }
    if record_reference != bound_reference:
        return _rail_settlement_reconciled_claim(
            input_doc=input_doc,
            verdict=_rail_settlement_code_verdict("rail_settlement_reconciled.reference_mismatch"),
            reason_code="rail_settlement_reconciled.reference_mismatch",
            message=(
                "the bound settlement reference does not match the settlement "
                "record's transaction/network"
            ),
            evidence=[evidence_path, "settlement_reference"],
        )

    if recomputed_digest != bound_digest:
        return _rail_settlement_reconciled_claim(
            input_doc=input_doc,
            verdict=_rail_settlement_code_verdict("rail_settlement_reconciled.reference_mismatch"),
            reason_code="rail_settlement_reconciled.reference_mismatch",
            message=(
                "the recomputed reconciliation digest does not reproduce the "
                "bound reconciliation_digest"
            ),
            evidence=[evidence_path, "reconciliation_digest"],
        )

    if not bool(settlement_record.get("success", False)):
        return _rail_settlement_reconciled_claim(
            input_doc=input_doc,
            verdict=_rail_settlement_code_verdict(
                "rail_settlement_reconciled.settlement_not_successful"
            ),
            reason_code="rail_settlement_reconciled.settlement_not_successful",
            message="the attested settlement record reports success=false",
            evidence=[evidence_path],
        )

    settled_amount = _rail_settlement_int_or_none(settlement_record.get("amount"))
    amount_max = _rail_settlement_int_or_none(authority.get("amount_max"))
    if settled_amount is None or amount_max is None or settled_amount > amount_max:
        return _rail_settlement_reconciled_claim(
            input_doc=input_doc,
            verdict=_rail_settlement_code_verdict(
                "rail_settlement_reconciled.amount_exceeds_authority"
            ),
            reason_code="rail_settlement_reconciled.amount_exceeds_authority",
            message=("the settled amount exceeds the permit's authorized spend (amount_max)"),
            evidence=[evidence_path, "authority"],
        )

    return _rail_settlement_reconciled_claim(
        input_doc=input_doc,
        verdict="supported",
        reason_code=RAIL_SETTLEMENT_RECONCILED_SUPPORTED_CODE,
        message=(
            "the facilitator-attested settlement reconciles within the permit's "
            "spend authority and the bound reconciliation digest reproduces"
        ),
        evidence=[evidence_path, "authority", "reconciliation_digest"],
    )


def _permit_v2_slot_claim(
    spec: PermitV2SlotSpec,
    *,
    permit_id: str | None,
    verdict: str,
    reason_code: str,
    message: str,
    evidence: list[str] | None = None,
    epistemic_state: str | None = None,
) -> ClaimVerdict:
    slot_state = epistemic_state
    if slot_state is None:
        slot_state = "verified" if verdict == "supported" else "observed"
    return _permit_claim(
        spec.claim_name,
        subject_type=spec.subject_type,
        subject_id=permit_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence or [f"permit.{spec.slot_name}"],
        epistemic_state={spec.slot_name: slot_state},
    )


def _permit_v2_key_scope_for_slot(spec: PermitV2SlotSpec) -> str:
    if spec.slot_name == PERMIT_OPERATOR_APPROVAL_SLOT:
        return "operator"
    return "buyer_principal"


def _first_dict_from_sources(
    sources: tuple[Mapping[str, Any] | None, ...],
    keys: tuple[str, ...],
) -> dict[str, Any] | None:
    for source in sources:
        if not isinstance(source, Mapping):
            continue
        for key in keys:
            value = source.get(key)
            if isinstance(value, dict):
                return value
    return None


def _permit_v2_key_status_evidence_from_documents(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
    sources: tuple[Mapping[str, Any] | None, ...] = (export_document, manifest)
    key_status_manifest = _first_dict_from_sources(
        sources,
        (
            "key_status_manifest",
            "key_status_manifest_v1",
            "permit_v2_key_status_manifest",
        ),
    )
    sidecar = _first_dict_from_sources(
        sources,
        (
            "checkpoint_scope_state",
            "scope_state_sidecar",
            "key_status_scope_state",
            "key_status_scope_state_sidecar",
        ),
    )
    checkpoint = _first_dict_from_sources(
        sources,
        (
            "key_status_checkpoint",
            "integrity_checkpoint",
            "checkpoint",
        ),
    )
    return key_status_manifest, sidecar, checkpoint


def _adjudicate_permit_v2_slot_key_status_completeness(
    *,
    account_id: str,
    slot: Mapping[str, Any],
    spec: PermitV2SlotSpec,
    key_status_manifest: dict[str, Any] | None,
    key_status_sidecar: dict[str, Any] | None,
    key_status_checkpoint: dict[str, Any] | None,
    pinned_key_manifest_source: str | None = None,
) -> ClaimVerdict:
    return _adjudicate_key_status_completeness_v1(
        key_status_manifest=key_status_manifest,
        subject={
            "account_id": account_id,
            "key_scope": _permit_v2_key_scope_for_slot(spec),
            "key_id": str(slot.get("key_id")),
            "comparison_instant": str(slot.get("signed_at")),
            "comparison_instant_source": "signed_bytes",
            "expected_status": "not_revoked",
        },
        sidecar=key_status_sidecar,
        checkpoint=key_status_checkpoint,
        pinned_key_manifest_source=pinned_key_manifest_source,
    )


def _permit_v2_required_envelope_fields(spec: PermitV2SlotSpec) -> set[str]:
    fields = {
        "payload_type",
        "signer_id",
        "key_id",
        "signed_at",
        "signed_payload_hash",
        "signature",
    }
    if spec.extra_field is not None:
        fields.add(spec.extra_field)
    return fields


def _permit_v2_sha256_hex(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text if _SHA256_HEX_RE.fullmatch(text) else None


def _permit_v2_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def _permit_v2_parse_signed_at(value: Any) -> datetime | None:
    if not isinstance(value, str) or _PERMIT_V2_UTC_MICROSECOND_RE.fullmatch(value) is None:
        return None
    return _parse_iso_or_none(value)


def _permit_v2_key_id_from_public_key(public_key: str) -> str:
    raw = base64.b64decode(public_key.removeprefix("ed25519:"))
    return hashlib.sha256(raw).hexdigest()


def _permit_v2_public_key_b64(public_key: str) -> str | None:
    try:
        raw = base64.b64decode(public_key.removeprefix("ed25519:"), validate=True)
        if len(raw) != 32:
            return None
        return base64.b64encode(raw).decode("ascii")
    except Exception:
        return None


def _permit_v2_payload_hash(payload_bytes: bytes) -> str:
    return hashlib.sha256(payload_bytes).hexdigest()


def _permit_v2_canonical_bytes(
    envelope_version: str | None,
    payload: Mapping[str, Any],
) -> bytes:
    if str(envelope_version or "").strip() in {"v5", "v6", "v7", "v8", "v9", "v10", "v11"}:
        return rfc8785.dumps(dict(payload))
    return _canonical_json_bytes(dict(payload))


def _permit_v2_permit_id(permit: dict[str, Any]) -> str | None:
    value = _string_field(permit.get("id"), permit.get("permit_id"))
    return value if _is_uuid_text(value) else None


def _permit_v2_identity_value(
    source: Mapping[str, Any] | None,
    fields: tuple[str, ...],
) -> tuple[str | None, str | None]:
    if not isinstance(source, Mapping):
        return None, None
    for field in fields:
        value = source.get(field)
        if _is_uuid_text(value):
            return str(value), field
    return None, None


def _permit_v2_account_id(
    *,
    permit: dict[str, Any],
    manifest: dict[str, Any],
) -> tuple[str | None, str | None]:
    envelope_version = str(_permit_v2_envelope_version(permit) or "").strip()
    manifest_id, manifest_field = _permit_v2_identity_value(
        manifest,
        ("account_id", "organization_id", "org_id", "tenant_id", "project_id"),
    )
    if envelope_version in {"v7", "v8", "v9", "v10", "v11"}:
        canonical_payload = permit.get("canonical_payload")
        signed_id, signed_field = _permit_v2_identity_value(
            canonical_payload if isinstance(canonical_payload, Mapping) else None,
            ("account_id", "org_id", "organization_id"),
        )
        if signed_id is None:
            signed_id, signed_field = _permit_v2_identity_value(
                permit,
                ("account_id", "org_id", "organization_id"),
            )
        if signed_id is None:
            return (
                None,
                "signed canonical_payload.account_id is required to resolve permit v2 signer keys",
            )
        if manifest_id is not None and manifest_id != signed_id:
            return (
                None,
                (
                    f"manifest {manifest_field or 'account_id'} does not match "
                    f"signed {signed_field or 'canonical_payload.account_id'}"
                ),
            )
        return signed_id, None

    permit_id, _permit_field = _permit_v2_identity_value(
        permit,
        ("account_id", "organization_id", "org_id", "tenant_id", "project_id"),
    )
    if permit_id is not None:
        return permit_id, None
    return manifest_id, None


def _iter_permit_v2_candidates(
    document: dict[str, Any],
) -> list[tuple[dict[str, Any], str]]:
    candidates: list[tuple[dict[str, Any], str]] = []
    if document.get("permit_format_version") == PERMIT_V2_FORMAT_VERSION:
        candidates.append((document, "export"))
    for key in ("permit", "permit_v2", "permit_record"):
        nested = document.get(key)
        if (
            isinstance(nested, dict)
            and nested.get("permit_format_version") == PERMIT_V2_FORMAT_VERSION
        ):
            candidates.append((nested, f"export.{key}"))
    for entry_index, entry in enumerate(_iter_export_entries(document)):
        if entry.get("permit_format_version") == PERMIT_V2_FORMAT_VERSION:
            candidates.append((entry, f"chain_entries[{entry_index}]"))
        payload = _entry_payload_any(entry)
        if payload.get("permit_format_version") == PERMIT_V2_FORMAT_VERSION:
            candidates.append((payload, f"chain_entries[{entry_index}].payload_json"))
        for key in ("permit", "permit_v2", "permit_record"):
            nested = payload.get(key)
            if (
                isinstance(nested, dict)
                and nested.get("permit_format_version") == PERMIT_V2_FORMAT_VERSION
            ):
                candidates.append((nested, f"chain_entries[{entry_index}].payload_json.{key}"))
    return candidates


def _find_permit_v2_slot(
    document: dict[str, Any],
    slot_name: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str]:
    fallback = f"permit.{slot_name}"
    for permit, path in _iter_permit_v2_candidates(document):
        slot = permit.get(slot_name)
        if isinstance(slot, dict):
            return permit, slot, f"{path}.{slot_name}"
        fallback = f"{path}.{slot_name}"
    return None, None, fallback


def _iter_permit_v2_present_slots(
    document: dict[str, Any],
) -> list[tuple[dict[str, Any], dict[str, Any], PermitV2SlotSpec, str]]:
    present: list[tuple[dict[str, Any], dict[str, Any], PermitV2SlotSpec, str]] = []
    for permit, path in _iter_permit_v2_candidates(document):
        for slot_name, spec in PERMIT_V2_SLOT_SPECS.items():
            slot = permit.get(slot_name)
            if isinstance(slot, dict):
                present.append((permit, slot, spec, f"{path}.{slot_name}"))
    return present


def _permit_v2_auto_required_claims(document: dict[str, Any] | None) -> set[str]:
    if document is None:
        return set()
    claims: set[str] = set()
    for _permit, _slot, spec, _path in _iter_permit_v2_present_slots(document):
        claims.add(spec.claim_name)
        claims.add(PERMIT_V2_SLOT_V2_SPECS[spec.slot_name].claim_name)
        claims.add(KEY_STATUS_COMPLETENESS_CLAIM_NAME)
    return claims


def _adjudicate_permit_v2_auto_key_status_completeness_claims(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
) -> list[ClaimVerdict]:
    key_status_manifest, sidecar, checkpoint = _permit_v2_key_status_evidence_from_documents(
        export_document=export_document,
        manifest=manifest,
    )
    claims: list[ClaimVerdict] = []
    for permit, slot, spec, _path in _iter_permit_v2_present_slots(export_document):
        account_id, _account_error = _permit_v2_account_id(
            permit=permit,
            manifest=manifest,
        )
        subject = {
            "account_id": account_id,
            "key_scope": _permit_v2_key_scope_for_slot(spec),
            "key_id": slot.get("key_id"),
            "comparison_instant": slot.get("signed_at"),
            "comparison_instant_source": "signed_bytes",
            "expected_status": "not_revoked",
        }
        claims.append(
            _adjudicate_key_status_completeness_v1(
                key_status_manifest=key_status_manifest,
                subject=subject,
                sidecar=sidecar,
                checkpoint=checkpoint,
            )
        )
    return claims


def _synthesize_missing_bundled_required_claims(
    *,
    claims: list[ClaimVerdict],
    required_names: set[str],
    semantics: ResolvedSemantics,
    subject_id: str | None,
) -> list[ClaimVerdict]:
    emitted = {claim.name for claim in claims}
    missing = [
        _missing_required_claim(
            name,
            semantics=semantics,
            subject_type="permit_v2_auto_required_claim",
            subject_id=subject_id,
            evidence=["permit_v2.slot_presence"],
        )
        for name in sorted(required_names)
        if name not in emitted
    ]
    if not missing:
        return claims
    return _merge_claims([*claims, *missing])


def _permit_v2_required_claim_priority(name: str) -> int:
    first_order_claims = {
        PERMIT_OPERATOR_APPROVAL_CLAIM_NAME,
        PERMIT_COUNTER_SIGNATURE_CLAIM_NAME,
        PERMIT_AUDIT_ATTESTATION_CLAIM_NAME,
        PERMIT_OPERATOR_APPROVED_CLAIM_NAME,
        PERMIT_COUNTER_SIGNED_CLAIM_NAME,
        PERMIT_AUDIT_ATTESTED_CLAIM_NAME,
    }
    second_order_claims = {
        KEY_STATUS_COMPLETENESS_CLAIM_NAME,
    }
    third_order_claims = {
        PERMIT_OPERATOR_APPROVAL_V2_CLAIM_NAME,
        PERMIT_COUNTER_SIGNATURE_V2_CLAIM_NAME,
        PERMIT_AUDIT_ATTESTATION_V2_CLAIM_NAME,
    }
    if name in first_order_claims:
        return 0
    if name in second_order_claims:
        return 1
    if name in third_order_claims:
        return 2
    return 3


def _permit_v2_slot_schema_error(
    slot: dict[str, Any],
    spec: PermitV2SlotSpec,
) -> tuple[str, str] | None:
    if slot.get("payload_type") != spec.payload_type:
        return (
            "PAYLOAD_TYPE_MISMATCH",
            f"{spec.slot_name}.payload_type must be {spec.payload_type}",
        )
    expected = _permit_v2_required_envelope_fields(spec)
    actual = set(slot.keys())
    missing = sorted(expected - actual)
    if missing:
        return (
            spec.invalid_code,
            f"{spec.slot_name} missing required field(s): " + ", ".join(missing),
        )
    extra = sorted(actual - expected)
    if extra:
        return (
            spec.invalid_code,
            f"{spec.slot_name} has unsupported field(s): " + ", ".join(extra),
        )
    if not _is_uuid_text(slot.get("signer_id")):
        return spec.invalid_code, f"{spec.slot_name}.signer_id must be a UUID string"
    if _permit_v2_sha256_hex(slot.get("key_id")) is None:
        return spec.invalid_code, f"{spec.slot_name}.key_id must be lowercase SHA-256 hex"
    if _permit_v2_parse_signed_at(slot.get("signed_at")) is None:
        return (
            spec.invalid_code,
            f"{spec.slot_name}.signed_at must be UTC ISO 8601 with microsecond precision",
        )
    if _permit_v2_sha256_hex(slot.get("signed_payload_hash")) is None:
        return (
            spec.invalid_code,
            f"{spec.slot_name}.signed_payload_hash must be lowercase SHA-256 hex",
        )
    if not _raw_ed25519_signature_b64(slot.get("signature")):
        return spec.invalid_code, f"{spec.slot_name}.signature must be base64 Ed25519 bytes"
    if (
        spec.extra_field == "execution_intent_hash"
        and _permit_v2_sha256_hex(slot.get("execution_intent_hash")) is None
    ):
        return (
            spec.invalid_code,
            f"{spec.slot_name}.execution_intent_hash must be lowercase SHA-256 hex",
        )
    if spec.extra_field == "batch_id" and not _is_nonempty_str(slot.get("batch_id")):
        return spec.invalid_code, f"{spec.slot_name}.batch_id must be a non-empty string"
    return None


def _explicit_permit_v2_signed_payload(
    *,
    export_document: dict[str, Any],
    permit: dict[str, Any],
    spec: PermitV2SlotSpec,
) -> dict[str, Any] | None:
    for source in (permit, export_document):
        for key in ("permit_v2_signed_payloads", "signature_payloads"):
            payloads = source.get(key)
            if isinstance(payloads, dict):
                payload = payloads.get(spec.slot_name)
                if isinstance(payload, dict):
                    return payload
    return None


def _permit_v2_issuer_signature_hash(permit: dict[str, Any]) -> str | None:
    explicit = _permit_v2_sha256_hex(permit.get("issuer_signature_hash"))
    if explicit is not None:
        return explicit
    signature = permit.get("signature")
    if isinstance(signature, dict):
        return _permit_v2_payload_hash(
            _permit_v2_canonical_bytes(
                _permit_v2_envelope_version(permit),
                signature,
            )
        )
    if isinstance(signature, str) and signature.strip():
        return _permit_v2_payload_hash(signature.strip().encode("utf-8"))
    return None


def _permit_v2_canonical_permit_hash(permit: dict[str, Any]) -> str | None:
    explicit = _permit_v2_sha256_hex(
        permit.get("permit_canonical_hash") or permit.get("canonical_hash")
    )
    if explicit is not None:
        return explicit
    excluded = {
        *PERMIT_V2_SIGNATURE_SLOTS,
        "permit_format_version",
        "issuer_signature_hash",
        "permit_canonical_hash",
        "permit_v2_signed_payloads",
        "signature_payloads",
        "revocation",
        "audit_batch",
        "audit_batches",
        "known_audit_batches",
        "batches",
        "counter_signature_execution_intent",
        "counter_signature_execution_intent_v1",
        "execution_intent",
        "dispatch_facts",
    }
    canonical_payload = {key: value for key, value in permit.items() if key not in excluded}
    if not canonical_payload:
        return None
    return _permit_v2_payload_hash(
        _permit_v2_canonical_bytes(
            _permit_v2_envelope_version(permit),
            canonical_payload,
        )
    )


def _permit_v2_signed_payload(
    *,
    export_document: dict[str, Any],
    permit: dict[str, Any],
    slot: dict[str, Any],
    spec: PermitV2SlotSpec,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    explicit = _explicit_permit_v2_signed_payload(
        export_document=export_document,
        permit=permit,
        spec=spec,
    )
    if explicit is not None:
        return explicit, None, None

    permit_id = _permit_v2_permit_id(permit)
    issuer_signature_hash = _permit_v2_issuer_signature_hash(permit)
    permit_canonical_hash = _permit_v2_canonical_permit_hash(permit)
    missing = [
        field
        for field, value in (
            ("permit_id", permit_id),
            ("issuer_signature_hash", issuer_signature_hash),
            ("permit_canonical_hash", permit_canonical_hash),
        )
        if value is None
    ]
    if missing:
        return (
            None,
            spec.invalid_code,
            "cannot reconstruct canonical signed payload; missing " + ", ".join(missing),
        )
    payload: dict[str, Any] = {
        "payload_type": spec.payload_type,
        "permit_id": permit_id,
        "issuer_signature_hash": issuer_signature_hash,
        "permit_canonical_hash": permit_canonical_hash,
        spec.signer_payload_field: slot["signer_id"],
        "signed_at": slot["signed_at"],
    }
    if spec.extra_field is not None:
        payload[spec.extra_field] = slot[spec.extra_field]
    return payload, None, None


def _permit_v2_signed_payload_error(
    *,
    payload: dict[str, Any],
    permit: dict[str, Any],
    slot: dict[str, Any],
    spec: PermitV2SlotSpec,
) -> tuple[str, str] | None:
    expected = {
        "payload_type",
        "permit_id",
        "issuer_signature_hash",
        "permit_canonical_hash",
        spec.signer_payload_field,
        "signed_at",
    }
    if spec.extra_field is not None:
        expected.add(spec.extra_field)
    actual = set(payload.keys())
    missing = sorted(expected - actual)
    if missing:
        return spec.invalid_code, "signed payload missing field(s): " + ", ".join(missing)
    extra = sorted(actual - expected)
    if extra:
        return spec.invalid_code, "signed payload has unsupported field(s): " + ", ".join(extra)
    if payload.get("payload_type") != spec.payload_type:
        return (
            "PAYLOAD_TYPE_MISMATCH",
            f"signed payload payload_type must be {spec.payload_type}",
        )
    permit_id = _permit_v2_permit_id(permit)
    if payload.get("permit_id") != permit_id:
        return spec.invalid_code, "signed payload permit_id does not match the permit"
    if _permit_v2_sha256_hex(payload.get("issuer_signature_hash")) is None:
        return (
            spec.invalid_code,
            "signed payload issuer_signature_hash must be lowercase SHA-256 hex",
        )
    if _permit_v2_sha256_hex(payload.get("permit_canonical_hash")) is None:
        return (
            spec.invalid_code,
            "signed payload permit_canonical_hash must be lowercase SHA-256 hex",
        )
    if not _is_uuid_text(payload.get(spec.signer_payload_field)):
        return (
            spec.invalid_code,
            f"signed payload {spec.signer_payload_field} must be a UUID string",
        )
    if payload.get(spec.signer_payload_field) != slot.get("signer_id"):
        return (
            spec.signer_mismatch_code,
            f"{spec.slot_name}.signer_id does not match signed payload {spec.signer_payload_field}",
        )
    if payload.get("signed_at") != slot.get("signed_at"):
        return spec.invalid_code, "signed payload signed_at does not match the envelope"
    if spec.extra_field is not None and payload.get(spec.extra_field) != slot.get(spec.extra_field):
        return (
            spec.extra_mismatch_code or spec.invalid_code,
            f"{spec.slot_name}.{spec.extra_field} does not match signed payload {spec.extra_field}",
        )
    return None


def _permit_v2_window_bounds(permit: dict[str, Any]) -> tuple[datetime | None, datetime | None]:
    valid_from = _parse_iso_or_none(
        permit.get("valid_from") or permit.get("issued_at") or permit.get("created_at")
    )
    valid_until = _parse_iso_or_none(
        permit.get("valid_until") or permit.get("valid_to") or permit.get("expires_at")
    )
    return valid_from, valid_until


def _permit_v2_slot_window_error(
    *,
    permit: dict[str, Any],
    signing_time: datetime,
    spec: PermitV2SlotSpec,
) -> tuple[str, str] | None:
    valid_from, valid_until = _permit_v2_window_bounds(permit)
    if valid_from is None:
        return spec.invalid_code, "permit valid_from/issued_at/created_at is missing or malformed"
    if spec.slot_name in {PERMIT_OPERATOR_APPROVAL_SLOT, PERMIT_COUNTER_SIGNATURE_SLOT}:
        if valid_until is None:
            return spec.invalid_code, "permit valid_until/expires_at is missing or malformed"
        if signing_time < valid_from or signing_time > valid_until:
            return (
                spec.invalid_code,
                f"{spec.slot_name}.signed_at is outside the permit validity window",
            )
    elif spec.slot_name == PERMIT_AUDIT_ATTESTATION_SLOT and signing_time < valid_from:
        return spec.invalid_code, "audit_attestation.signed_at is before permit valid_from"
    return None


def _permit_v2_revocation_effective_at(
    *,
    export_document: dict[str, Any],
    permit: dict[str, Any],
) -> datetime | None:
    for source in (permit.get("revocation"), export_document.get("revocation")):
        if isinstance(source, dict):
            effective_at = _parse_iso_or_none(source.get("effective_at"))
            if effective_at is not None:
                return effective_at
    event, _declared_hash, _path = _find_revocation_evidence(export_document)
    if event is None:
        return None
    permit_id = _permit_v2_permit_id(permit)
    if permit_id is not None and event.get("permit_id") != permit_id:
        return None
    return _parse_iso_or_none(event.get("effective_at"))


def _permit_v2_counter_signature_intent_candidates(
    *,
    export_document: dict[str, Any],
    permit: dict[str, Any],
) -> list[tuple[dict[str, Any], str]]:
    candidates: list[tuple[dict[str, Any], str]] = []

    def add(value: Any, path: str) -> None:
        if isinstance(value, dict):
            candidates.append((value, path))

    for source, source_path in (
        (permit, "permit"),
        (export_document, "export"),
    ):
        for key in (
            "counter_signature_execution_intent",
            "counter_signature_execution_intent_v1",
            "execution_intent",
            "dispatch_facts",
            "dispatch",
        ):
            add(source.get(key), f"{source_path}.{key}")

    for entry_index, entry in enumerate(_iter_export_entries(export_document)):
        payload = _entry_payload_any(entry)
        event_type = _permit_v2_text(entry.get("event_type")) or _permit_v2_text(
            payload.get("event_type")
        )
        merged = {**entry, **payload}
        if (
            event_type in {"dispatch.egress_bound", "execution.completed"}
            or any(
                field in merged
                for field in (
                    "dispatch_request_hash",
                    "dispatch_request_digest_v1",
                    "binding_request_hash",
                )
            )
        ):
            candidates.append((merged, f"chain_entries[{entry_index}]"))

    candidates.append((permit, "permit"))
    return candidates


def _permit_v2_nested_mapping(value: Any, *keys: str) -> dict[str, Any] | None:
    current = value
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current if isinstance(current, dict) else None


def _permit_v2_counter_signature_intent_hashes(
    *,
    export_document: dict[str, Any],
    permit: dict[str, Any],
) -> tuple[list[tuple[str, str]], str | None]:
    permit_id = _permit_v2_permit_id(permit)
    permit_canonical_hash = _permit_v2_canonical_permit_hash(permit)
    if permit_id is None or permit_canonical_hash is None:
        return [], "cannot reconstruct execution intent; missing permit_id or permit_canonical_hash"

    hashes: list[tuple[str, str]] = []
    for candidate, path in _permit_v2_counter_signature_intent_candidates(
        export_document=export_document,
        permit=permit,
    ):
        target = _permit_v2_nested_mapping(candidate, "target") or {}
        resource_attributes = (
            _permit_v2_nested_mapping(candidate, "resource_attributes")
            or _permit_v2_nested_mapping(candidate, "resource_attributes_json")
            or {}
        )
        dispatch_request_hash = _permit_v2_sha256_hexish(
            candidate.get("dispatch_request_hash")
            or candidate.get("dispatch_request_digest_v1")
            or candidate.get("binding_request_hash")
            or candidate.get("final_request_hash")
            or permit.get("binding_request_hash")
            or permit.get("final_request_hash")
        )
        resource_provider = _permit_v2_text(
            candidate.get("resource_provider")
            or candidate.get("provider")
            or target.get("provider")
            or permit.get("resource_provider")
            or permit.get("provider")
        )
        resource_model = _permit_v2_text(
            candidate.get("resource_model")
            or candidate.get("model")
            or target.get("model")
            or permit.get("resource_model")
            or permit.get("model")
        )
        resource_operation = _permit_v2_text(
            candidate.get("resource_operation")
            or candidate.get("operation")
            or target.get("operation")
            or resource_attributes.get("operation")
            or permit.get("resource_operation")
            or permit.get("operation")
        )
        if resource_operation is None:
            permit_attributes = (
                _permit_v2_nested_mapping(permit, "resource_attributes")
                or _permit_v2_nested_mapping(permit, "resource_attributes_json")
                or {}
            )
            resource_operation = _permit_v2_text(
                permit_attributes.get("operation") or permit.get("action_name")
            )
        if dispatch_request_hash is None or resource_provider is None or resource_model is None:
            continue
        payload = {
            "payload_type": PERMIT_COUNTER_SIGNATURE_EXECUTION_INTENT_PAYLOAD_TYPE,
            "permit_id": permit_id,
            "permit_canonical_hash": permit_canonical_hash,
            "dispatch_request_hash": dispatch_request_hash,
            "resource_provider": resource_provider,
            "resource_model": resource_model,
            "resource_operation": resource_operation,
        }
        hashes.append(
            (
                _permit_v2_payload_hash(
                    _permit_v2_canonical_bytes(
                        _permit_v2_envelope_version(permit),
                        payload,
                    )
                ),
                path,
            )
        )
    if not hashes:
        return [], "counter_signature execution-intent dispatch facts are absent"
    return hashes, None


def _known_audit_batch_ids(*sources: dict[str, Any]) -> set[str]:
    ids: set[str] = set()

    def collect(value: Any) -> None:
        if isinstance(value, str) and value.strip():
            ids.add(value.strip())
        elif isinstance(value, dict):
            for field in ("batch_id", "id", "audit_batch_id"):
                raw = value.get(field)
                if isinstance(raw, str) and raw.strip():
                    ids.add(raw.strip())
            for field in ("audit_batches", "known_audit_batches", "batches"):
                collect(value.get(field))
        elif isinstance(value, list):
            for item in value:
                collect(item)

    for source in sources:
        for field in ("audit_batch", "audit_batches", "known_audit_batches", "batches"):
            collect(source.get(field))
    return ids


def _permit_v2_entry_identity(entry: dict[str, Any], *fields: str) -> str | None:
    for field in fields:
        value = entry.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _permit_v2_key_entry_active_at(entry: dict[str, Any], signing_time: datetime) -> bool:
    if not _entry_status_known(entry):
        return False
    valid_from = _parse_iso_or_none(entry.get("valid_from") or entry.get("active_from"))
    if valid_from is not None and signing_time < valid_from:
        return False
    valid_until = _parse_iso_or_none(
        entry.get("valid_until") or entry.get("valid_to") or entry.get("active_to")
    )
    if valid_until is not None and signing_time >= valid_until:
        return False
    return _terminal_status_at(entry, signing_time) is None


def _permit_v2_key_entry_matches(
    entry: dict[str, Any],
    *,
    spec: PermitV2SlotSpec,
    account_id: str,
    signer_id: str,
    key_id: str,
    signing_time: datetime,
) -> bool:
    purpose = entry.get("purpose")
    signer_role = entry.get("signer_role")
    expected_role = (
        "operator" if spec.slot_name == PERMIT_OPERATOR_APPROVAL_SLOT else "buyer_principal"
    )
    if purpose not in spec.key_purposes and signer_role != expected_role:
        return False
    if entry.get("key_id") != key_id:
        return False
    entry_account_id = _permit_v2_entry_identity(
        entry,
        "account_id",
        "organization_id",
        "org_id",
        "tenant_id",
        "project_id",
    )
    if entry_account_id != account_id:
        return False
    entry_signer_id = _permit_v2_entry_identity(
        entry,
        "signer_id",
        "operator_id",
        "buyer_principal_id",
    )
    if entry_signer_id != signer_id:
        return False
    return _permit_v2_key_entry_active_at(entry, signing_time)


def _resolve_permit_v2_slot_key(
    *,
    slot: dict[str, Any],
    spec: PermitV2SlotSpec,
    account_id: str,
    signing_time: datetime,
    key_manifest_source: str | None,
) -> tuple[str | None, str | None]:
    source = key_manifest_source or _pinned_key_manifest_source()
    if source is None:
        return None, "no permit v2 key registry evidence available"
    try:
        entries = _load_key_manifest(source)
    except Exception as exc:
        return None, f"could not load key registry evidence: {exc}"

    matches = [
        entry
        for entry in entries
        if _permit_v2_key_entry_matches(
            entry,
            spec=spec,
            account_id=account_id,
            signer_id=str(slot["signer_id"]),
            key_id=str(slot["key_id"]),
            signing_time=signing_time,
        )
    ]
    if len(matches) != 1:
        return None, "no unique trusted permit v2 signer key resolved at signing time"
    public_key = matches[0].get("public_key")
    if not isinstance(public_key, str):
        return None, "resolved permit v2 key has no public_key"
    if _permit_v2_public_key_b64(public_key) is None:
        return None, "resolved permit v2 key is not a valid Ed25519 public key"
    # Defense-in-depth invariant: a resolved key_id must commit to its public
    # key (key_id == sha256(public_key)). Mirrors the binding-key guard. NOTE:
    # this is NOT a forgery closure — a caller that controls the slot can present
    # a self-consistent (key_id, public_key, signature) triple. Closing that
    # requires the signer-key manifest to be signed / anchored to a trusted
    # source (not yet enforced; see the signer-key trust-root work).
    if _permit_v2_key_id_from_public_key(public_key) != str(slot["key_id"]):
        return None, "permit v2 signer key_id does not match resolved public key"
    return public_key, None


def _adjudicate_permit_v2_signature_slot(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
    spec: PermitV2SlotSpec,
    key_status_manifest: dict[str, Any] | None = None,
    key_status_sidecar: dict[str, Any] | None = None,
    key_status_checkpoint: dict[str, Any] | None = None,
    pinned_key_manifest_source: str | None = None,
) -> ClaimVerdict:
    permit, slot, evidence_path = _find_permit_v2_slot(export_document, spec.slot_name)
    if permit is None or slot is None:
        return _permit_v2_slot_claim(
            spec,
            permit_id=None,
            verdict="insufficient_evidence",
            reason_code=spec.invalid_code,
            message=f"Permit v2 {spec.slot_name} evidence is absent",
            evidence=[evidence_path],
            epistemic_state="unverifiable",
        )

    permit_id = _permit_v2_permit_id(permit)
    if permit_id is None:
        return _permit_v2_slot_claim(
            spec,
            permit_id=None,
            verdict="insufficient_evidence",
            reason_code=spec.invalid_code,
            message="Permit v2 permit_id/id is missing or malformed",
            evidence=[evidence_path, "permit.id"],
            epistemic_state="unverifiable",
        )

    schema_error = _permit_v2_slot_schema_error(slot, spec)
    if schema_error is not None:
        reason, message = schema_error
        return _permit_v2_slot_claim(
            spec,
            permit_id=permit_id,
            verdict="disproved",
            reason_code=reason,
            message=message,
            evidence=[evidence_path],
        )

    signed_at = _permit_v2_parse_signed_at(slot["signed_at"])
    assert signed_at is not None
    payload, payload_reason, payload_message = _permit_v2_signed_payload(
        export_document=export_document,
        permit=permit,
        slot=slot,
        spec=spec,
    )
    if payload is None:
        return _permit_v2_slot_claim(
            spec,
            permit_id=permit_id,
            verdict="insufficient_evidence",
            reason_code=payload_reason or spec.invalid_code,
            message=payload_message or "canonical signed payload evidence is absent",
            evidence=[evidence_path, "canonical_payload"],
            epistemic_state="unverifiable",
        )

    payload_error = _permit_v2_signed_payload_error(
        payload=payload,
        permit=permit,
        slot=slot,
        spec=spec,
    )
    if payload_error is not None:
        reason, message = payload_error
        return _permit_v2_slot_claim(
            spec,
            permit_id=permit_id,
            verdict="disproved",
            reason_code=reason,
            message=message,
            evidence=[evidence_path, "canonical_payload"],
        )

    account_id: str | None = None
    if _permit_v2_envelope_version(permit) == "v7":
        account_id, account_error = _permit_v2_account_id(
            permit=permit,
            manifest=manifest,
        )
        if account_error is not None:
            account_drift = "does not match" in account_error
            return _permit_v2_slot_claim(
                spec,
                permit_id=permit_id,
                verdict="disproved" if account_drift else "insufficient_evidence",
                reason_code=(spec.invalid_code if account_drift else spec.key_not_trusted_code),
                message=account_error,
                evidence=[evidence_path, "key_registry", "account_id"],
                epistemic_state=None if account_drift else "unverifiable",
            )
        if account_id is None:
            return _permit_v2_slot_claim(
                spec,
                permit_id=permit_id,
                verdict="insufficient_evidence",
                reason_code=spec.key_not_trusted_code,
                message="account_id is required to resolve permit v2 signer keys",
                evidence=[evidence_path, "key_registry"],
                epistemic_state="unverifiable",
            )

    payload_bytes = _permit_v2_canonical_bytes(
        _permit_v2_envelope_version(permit),
        payload,
    )
    if _permit_v2_payload_hash(payload_bytes) != slot["signed_payload_hash"]:
        return _permit_v2_slot_claim(
            spec,
            permit_id=permit_id,
            verdict="disproved",
            reason_code=spec.invalid_code,
            message=f"{spec.slot_name}.signed_payload_hash does not match canonical signed payload bytes",
            evidence=[evidence_path, "signed_payload_hash"],
        )

    window_error = _permit_v2_slot_window_error(
        permit=permit,
        signing_time=signed_at,
        spec=spec,
    )
    if window_error is not None:
        reason, message = window_error
        return _permit_v2_slot_claim(
            spec,
            permit_id=permit_id,
            verdict="disproved",
            reason_code=reason,
            message=message,
            evidence=[evidence_path, "signed_at"],
        )

    if spec.slot_name == PERMIT_COUNTER_SIGNATURE_SLOT:
        intent_hashes, intent_error = _permit_v2_counter_signature_intent_hashes(
            export_document=export_document,
            permit=permit,
        )
        if not intent_hashes:
            return _permit_v2_slot_claim(
                spec,
                permit_id=permit_id,
                verdict="insufficient_evidence",
                reason_code="PERMIT_COUNTER_SIGNATURE_EXECUTION_INTENT_MISSING",
                message=intent_error or "counter_signature execution intent is absent",
                evidence=[evidence_path, "execution_intent"],
                epistemic_state="unverifiable",
            )
        if slot["execution_intent_hash"] not in {
            intent_hash for intent_hash, _path in intent_hashes
        }:
            return _permit_v2_slot_claim(
                spec,
                permit_id=permit_id,
                verdict="disproved",
                reason_code="counter_signature.execution_intent_mismatch",
                message=(
                    "counter_signature.execution_intent_hash does not match "
                    "canonical permit.counter_signature.execution_intent.v1 bytes"
                ),
                evidence=[
                    evidence_path,
                    *(path for _intent_hash, path in intent_hashes),
                ],
            )

        effective_at = _permit_v2_revocation_effective_at(
            export_document=export_document,
            permit=permit,
        )
        if effective_at is not None and signed_at >= effective_at:
            return _permit_v2_slot_claim(
                spec,
                permit_id=permit_id,
                verdict="disproved",
                reason_code=spec.invalid_code,
                message="counter_signature.signed_at is not before revocation.effective_at",
                evidence=[evidence_path, "revocation.effective_at"],
            )

    if spec.slot_name == PERMIT_AUDIT_ATTESTATION_SLOT:
        known_batches = _known_audit_batch_ids(permit, export_document, manifest)
        if slot["batch_id"] not in known_batches:
            return _permit_v2_slot_claim(
                spec,
                permit_id=permit_id,
                verdict="disproved",
                reason_code="PERMIT_AUDIT_ATTESTATION_BATCH_MISMATCH",
                message="audit_attestation.batch_id does not resolve to a known audit batch",
                evidence=[evidence_path, "audit_batches"],
            )

    if account_id is None:
        account_id, account_error = _permit_v2_account_id(
            permit=permit,
            manifest=manifest,
        )
        if account_error is not None:
            account_drift = "does not match" in account_error
            return _permit_v2_slot_claim(
                spec,
                permit_id=permit_id,
                verdict="disproved" if account_drift else "insufficient_evidence",
                reason_code=(spec.invalid_code if account_drift else spec.key_not_trusted_code),
                message=account_error,
                evidence=[evidence_path, "key_registry", "account_id"],
                epistemic_state=None if account_drift else "unverifiable",
            )
        if account_id is None:
            return _permit_v2_slot_claim(
                spec,
                permit_id=permit_id,
                verdict="insufficient_evidence",
                reason_code=spec.key_not_trusted_code,
                message="account_id is required to resolve permit v2 signer keys",
                evidence=[evidence_path, "key_registry"],
                epistemic_state="unverifiable",
            )
    public_key, key_error = _resolve_permit_v2_slot_key(
        slot=slot,
        spec=spec,
        account_id=account_id,
        signing_time=signed_at,
        key_manifest_source=key_manifest_source,
    )
    if public_key is None:
        return _permit_v2_slot_claim(
            spec,
            permit_id=permit_id,
            verdict="insufficient_evidence",
            reason_code=spec.key_not_trusted_code,
            message=key_error or "permit v2 signer key could not be resolved",
            evidence=[evidence_path, "key_registry"],
            epistemic_state="unverifiable",
        )

    if not _verify_ed25519(public_key, payload_bytes, str(slot["signature"])):
        return _permit_v2_slot_claim(
            spec,
            permit_id=permit_id,
            verdict="disproved",
            reason_code=spec.invalid_code,
            message=f"{spec.slot_name} signature does not verify over canonical signed payload bytes",
            evidence=[evidence_path, "signature", "key_registry"],
        )

    supported_evidence = [evidence_path, "key_registry"]
    if spec.requires_key_status_completeness:
        if (
            key_status_manifest is None
            or key_status_sidecar is None
            or key_status_checkpoint is None
        ):
            (
                discovered_manifest,
                discovered_sidecar,
                discovered_checkpoint,
            ) = _permit_v2_key_status_evidence_from_documents(
                export_document=export_document,
                manifest=manifest,
            )
            key_status_manifest = key_status_manifest or discovered_manifest
            key_status_sidecar = key_status_sidecar or discovered_sidecar
            key_status_checkpoint = key_status_checkpoint or discovered_checkpoint
        completeness_claim = _adjudicate_permit_v2_slot_key_status_completeness(
            account_id=account_id,
            slot=slot,
            spec=spec,
            key_status_manifest=key_status_manifest,
            key_status_sidecar=key_status_sidecar,
            key_status_checkpoint=key_status_checkpoint,
            pinned_key_manifest_source=pinned_key_manifest_source,
        )
        if completeness_claim.aggregate_verdict != verdict_value("supported"):
            return _permit_v2_slot_claim(
                spec,
                permit_id=permit_id,
                verdict="insufficient_evidence",
                reason_code=(
                    spec.completeness_unsupported_code
                    or f"{spec.slot_name}.key_status_completeness_unsupported"
                ),
                message=(
                    "Permit v2 signature slot requires supported "
                    f"{KEY_STATUS_COMPLETENESS_CLAIM_NAME}: "
                    f"{completeness_claim.reason_code or completeness_claim.message}"
                ),
                evidence=[
                    evidence_path,
                    "key_registry",
                    KEY_STATUS_COMPLETENESS_CLAIM_NAME,
                    "key_status_manifest",
                    "checkpoint_scope_state",
                ],
                epistemic_state="unverifiable",
            )
        supported_evidence.append(KEY_STATUS_COMPLETENESS_CLAIM_NAME)

    return _permit_v2_slot_claim(
        spec,
        permit_id=permit_id,
        verdict="supported",
        reason_code=spec.supported_code,
        message=f"Permit v2 {spec.slot_name} payload hash, signer key, timing, and signature are supported",
        evidence=supported_evidence,
    )


def _adjudicate_permit_operator_approval_v1(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
) -> ClaimVerdict:
    return _adjudicate_permit_v2_signature_slot(
        export_document=export_document,
        manifest=manifest,
        key_manifest_source=key_manifest_source,
        spec=PERMIT_V2_OPERATOR_APPROVAL_SPEC,
    )


def _adjudicate_permit_counter_signature_v1(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
) -> ClaimVerdict:
    return _adjudicate_permit_v2_signature_slot(
        export_document=export_document,
        manifest=manifest,
        key_manifest_source=key_manifest_source,
        spec=PERMIT_V2_COUNTER_SIGNATURE_SPEC,
    )


def _adjudicate_permit_audit_attestation_v1(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
) -> ClaimVerdict:
    return _adjudicate_permit_v2_signature_slot(
        export_document=export_document,
        manifest=manifest,
        key_manifest_source=key_manifest_source,
        spec=PERMIT_V2_AUDIT_ATTESTATION_SPEC,
    )


def _adjudicate_permit_operator_approval_v2(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
    key_status_manifest: dict[str, Any] | None = None,
    key_status_sidecar: dict[str, Any] | None = None,
    key_status_checkpoint: dict[str, Any] | None = None,
    pinned_key_manifest_source: str | None = None,
) -> ClaimVerdict:
    return _adjudicate_permit_v2_signature_slot(
        export_document=export_document,
        manifest=manifest,
        key_manifest_source=key_manifest_source,
        spec=PERMIT_V2_OPERATOR_APPROVAL_V2_SPEC,
        key_status_manifest=key_status_manifest,
        key_status_sidecar=key_status_sidecar,
        key_status_checkpoint=key_status_checkpoint,
        pinned_key_manifest_source=pinned_key_manifest_source,
    )


def _adjudicate_permit_counter_signature_v2(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
    key_status_manifest: dict[str, Any] | None = None,
    key_status_sidecar: dict[str, Any] | None = None,
    key_status_checkpoint: dict[str, Any] | None = None,
) -> ClaimVerdict:
    return _adjudicate_permit_v2_signature_slot(
        export_document=export_document,
        manifest=manifest,
        key_manifest_source=key_manifest_source,
        spec=PERMIT_V2_COUNTER_SIGNATURE_V2_SPEC,
        key_status_manifest=key_status_manifest,
        key_status_sidecar=key_status_sidecar,
        key_status_checkpoint=key_status_checkpoint,
    )


def _adjudicate_permit_audit_attestation_v2(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
    key_status_manifest: dict[str, Any] | None = None,
    key_status_sidecar: dict[str, Any] | None = None,
    key_status_checkpoint: dict[str, Any] | None = None,
) -> ClaimVerdict:
    return _adjudicate_permit_v2_signature_slot(
        export_document=export_document,
        manifest=manifest,
        key_manifest_source=key_manifest_source,
        spec=PERMIT_V2_AUDIT_ATTESTATION_V2_SPEC,
        key_status_manifest=key_status_manifest,
        key_status_sidecar=key_status_sidecar,
        key_status_checkpoint=key_status_checkpoint,
    )


def _adjudicate_operator_approved_v1(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
) -> ClaimVerdict:
    return _adjudicate_permit_v2_signature_slot(
        export_document=export_document,
        manifest=manifest,
        key_manifest_source=key_manifest_source,
        spec=PERMIT_V2_LEGACY_OPERATOR_APPROVED_SPEC,
    )


def _adjudicate_pre_dispatch_counter_signed_v1(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
) -> ClaimVerdict:
    return _adjudicate_permit_v2_signature_slot(
        export_document=export_document,
        manifest=manifest,
        key_manifest_source=key_manifest_source,
        spec=PERMIT_V2_LEGACY_COUNTER_SIGNED_SPEC,
    )


def _adjudicate_audit_attested_v1(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
) -> ClaimVerdict:
    return _adjudicate_permit_v2_signature_slot(
        export_document=export_document,
        manifest=manifest,
        key_manifest_source=key_manifest_source,
        spec=PERMIT_V2_LEGACY_AUDIT_ATTESTED_SPEC,
    )


def _permit_binding_key_candidates(
    *,
    key_manifest_source: str | None,
    signing_time: datetime | None,
) -> tuple[list[dict[str, Any]], str | None]:
    source = key_manifest_source or _pinned_key_manifest_source()
    if source is None:
        return [], "no permit-binding trust root available"
    try:
        entries = _load_key_manifest(source)
    except Exception as exc:
        return [], f"could not load key manifest: {exc}"
    candidates = [
        entry
        for entry in entries
        if entry.get("purpose") == PERMIT_BINDING_SIGNING_PURPOSE
        and isinstance(entry.get("public_key"), str)
    ]
    if signing_time is not None:
        candidates = _filter_by_active_window(candidates, signing_time)
    # A revoked or compromised key is not a candidate from that time on.
    candidates = [
        entry
        for entry in candidates
        if _key_entry_trusted_at(entry, PERMIT_BINDING_SIGNING_PURPOSE, signing_time)
    ]
    if not candidates:
        return [], "no active permit-binding key found in trust root"
    return candidates, None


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

    from .decision_context import valid_context_v2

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
        from .decision_context import valid_context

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
        from .decision_context import present_context

        binding_message += ". Issuer statement: " + present_context(context)
    elif (
        canonical_payload.get("binding_version") in FIXED_FIELD_BINDING_VERSIONS
        and canonical_payload["decision_context"] is not None
    ):
        from .decision_context import present_context_v2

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


def _find_revocation_evidence(
    document: dict[str, Any],
) -> tuple[dict[str, Any] | None, str | None, str]:
    top_level = document.get("revocation_event")
    if isinstance(top_level, dict):
        event = top_level.get("event")
        if isinstance(event, dict):
            canonical_hash = top_level.get("canonical_hash")
            return (
                event,
                canonical_hash if isinstance(canonical_hash, str) else None,
                "export.revocation_event.event",
            )
        return top_level, None, "export.revocation_event"
    if document.get("event_type") == PERMIT_REVOKED_EVENT_TYPE and "signature" in document:
        return document, None, "export"

    for entry in _iter_export_entries(document):
        payload = _entry_payload_any(entry)
        nested = payload.get("revocation_event")
        if isinstance(nested, dict):
            wrapped_event = nested.get("event")
            canonical_hash = nested.get("canonical_hash")
            if not isinstance(canonical_hash, str):
                canonical_hash = payload.get("revocation_canonical_hash")
            if isinstance(wrapped_event, dict):
                return (
                    wrapped_event,
                    canonical_hash if isinstance(canonical_hash, str) else None,
                    "payload_json.revocation_event.event",
                )
            return (
                nested,
                canonical_hash if isinstance(canonical_hash, str) else None,
                "payload_json.revocation_event",
            )
        if entry.get("event_type") == PERMIT_REVOKED_EVENT_TYPE and "signature" in payload:
            return payload, None, "payload_json"
        if entry.get("event_type") == PERMIT_REVOKED_EVENT_TYPE and "signature" in entry:
            return entry, None, "chain_entry"
    return None, None, "export.revocation_event"


def _permit_revoked_schema_error(event: dict[str, Any]) -> tuple[str | None, str | None]:
    keys = set(event.keys())
    required = set(_PERMIT_REVOKED_REQUIRED_FIELDS)
    missing = sorted(required - keys)
    if missing:
        return (
            "PERMIT_REVOKED_EVIDENCE_MISSING",
            "revocation event missing required field(s): " + ", ".join(missing),
        )
    extra = sorted(keys - required)
    if extra:
        return (
            "PERMIT_REVOKED_SCHEMA_INVALID",
            "revocation event has unsupported field(s): " + ", ".join(extra),
        )
    for field in ("permit_id", "project_id", "actor_id"):
        if not isinstance(event.get(field), str) or not event[field]:
            return "PERMIT_REVOKED_SCHEMA_INVALID", f"{field} must be a non-empty string"
    if _actor_id_has_pii_shape(event.get("actor_id")):
        return (
            "PERMIT_REVOKED_ACTOR_PII_DETECTED",
            "actor_id appears to contain PII rather than an opaque UUID",
        )
    for field in ("permit_id", "project_id", "actor_id"):
        if not _is_uuid_text(event.get(field)):
            return "PERMIT_REVOKED_SCHEMA_INVALID", f"{field} must be a UUID string"
    if event.get("actor_kind") not in _PERMIT_REVOKED_ACTOR_KINDS:
        return "PERMIT_REVOKED_ACTOR_KIND_UNSUPPORTED", "actor_kind is outside the v1 taxonomy"
    reason_code = event.get("reason_code")
    if not isinstance(reason_code, str) or not _REASON_CODE_RE.fullmatch(reason_code):
        return "PERMIT_REVOKED_SCHEMA_INVALID", "reason_code must be a taxonomy code"
    for field in ("revoked_at", "effective_at"):
        if _parse_iso_or_none(event.get(field)) is None:
            return "PERMIT_REVOKED_SCHEMA_INVALID", f"{field} must be an RFC 3339 timestamp"
    if not _raw_ed25519_signature_b64(event.get("signature")):
        return "PERMIT_REVOKED_SCHEMA_INVALID", "signature must be raw base64 Ed25519 bytes"
    return None, None


def _adjudicate_permit_revoked_v1(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
    issuer_key_id: str | None = None,
    expected_public_key: str | None = None,
) -> ClaimVerdict:
    event, declared_canonical_hash, evidence_path = _find_revocation_evidence(export_document)
    if event is None:
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=None,
            verdict="insufficient_evidence",
            reason_code="PERMIT_REVOKED_EVIDENCE_MISSING",
            message="permit.revoked event evidence is absent",
            evidence=[evidence_path],
        )
    permit_id = event.get("permit_id") if isinstance(event.get("permit_id"), str) else None
    reason, schema_message = _permit_revoked_schema_error(event)
    if reason is not None:
        verdict = (
            "insufficient_evidence"
            if reason == "PERMIT_REVOKED_EVIDENCE_MISSING"
            else "unverifiable_scope"
            if reason == "PERMIT_REVOKED_ACTOR_KIND_UNSUPPORTED"
            else "disproved"
        )
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict=verdict,
            reason_code=reason,
            message=schema_message or "revocation event schema validation failed",
            evidence=[evidence_path],
        )

    declared_project_id = _string_field(
        export_document.get("project_id"), manifest.get("project_id")
    )
    declared_permit_id = _string_field(export_document.get("permit_id"))
    if declared_project_id is not None and event["project_id"] != declared_project_id:
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVOKED_PROJECT_ID_MISMATCH",
            message="revocation project_id does not match the declared project scope",
            evidence=[evidence_path, "project_id"],
        )
    if declared_permit_id is not None and event["permit_id"] != declared_permit_id:
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVOKED_PERMIT_ID_MISMATCH",
            message="revocation permit_id does not match the declared permit scope",
            evidence=[evidence_path, "permit_id"],
        )
    if event["effective_at"] != event["revoked_at"]:
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVOKED_EFFECTIVE_AT_MISMATCH",
            message="v1 revocation requires effective_at to equal revoked_at",
            evidence=[evidence_path, "effective_at", "revoked_at"],
        )

    signed_payload = {
        key: event[key] for key in _PERMIT_REVOKED_REQUIRED_FIELDS if key != "signature"
    }
    canonical_hash = _compute_canonical_binding_hash(signed_payload)
    if declared_canonical_hash is not None and declared_canonical_hash != canonical_hash:
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVOKED_SIGNATURE_INVALID",
            message="declared revocation canonical hash does not match the signed payload",
            evidence=[evidence_path, "revocation_canonical_hash"],
        )

    signed_at = _parse_iso_or_none(event["revoked_at"])
    if issuer_key_id is None:
        candidates, key_error = _permit_binding_key_candidates(
            key_manifest_source=key_manifest_source, signing_time=signed_at
        )
    else:
        key, _, key_error = _resolve_trust_key(
            artifact_pub=None,
            artifact_key_id=issuer_key_id,
            purpose=PERMIT_BINDING_SIGNING_PURPOSE,
            expected_public_key=expected_public_key,
            public_key_url=None,
            key_manifest_source=key_manifest_source,
            signing_time=signed_at,
        )
        if key and _binding_key_id_from_public_key(key) != issuer_key_id:
            key_error = "The revocation signing key differs from its pinned issuer key."
        candidates = [{"public_key": key}] if key and not key_error else []
    if key_error is not None:
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict="insufficient_evidence",
            reason_code="PERMIT_REVOKED_TRUST_ROOT_UNRESOLVABLE",
            message=key_error,
            evidence=[evidence_path, "trust_root"],
        )
    signature = str(event["signature"])
    if not any(
        _verify_ed25519(
            str(candidate["public_key"]),
            canonical_hash.encode("utf-8"),
            signature,
        )
        for candidate in candidates
    ):
        return _permit_claim(
            PERMIT_REVOKED_CLAIM_NAME,
            subject_type="permit_revocation",
            subject_id=permit_id,
            verdict="disproved",
            reason_code="PERMIT_REVOKED_SIGNATURE_INVALID",
            message="permit.revoked signature does not verify under an active permit-binding key",
            evidence=[evidence_path, "signature", "trust_root"],
        )

    return _permit_claim(
        PERMIT_REVOKED_CLAIM_NAME,
        subject_type="permit_revocation",
        subject_id=permit_id,
        verdict="supported",
        reason_code="PERMIT_REVOKED_SUPPORTED",
        message="permit.revoked event schema, identity binding, temporal rule, and signature are supported",
        evidence=[evidence_path, "trust_root"],
    )


def _revocation_event_from_supported_claim(
    export_document: dict[str, Any],
) -> dict[str, Any] | None:
    event, _declared_hash, _path = _find_revocation_evidence(export_document)
    return event


def _absence_claim(
    *,
    segment_id: str | None,
    verdict: str,
    reason_code: str,
    message: str,
    evidence: list[str] | None = None,
) -> ClaimVerdict:
    return _permit_claim(
        PERMIT_DISPATCH_ABSENCE_CLAIM_NAME,
        subject_type="permit_dispatch_absence_after_revocation",
        subject_id=segment_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence or ["export.scope_faithfulness", "checkpoint_scope_state"],
    )


def _absence_predicate_out_of_grammar(predicate: Any) -> bool:
    if not isinstance(predicate, dict):
        return True
    if set(predicate.keys()) != {"version", "operator", "equals", "ranges"}:
        return True
    if predicate.get("version") != SCOPE_PREDICATE_VERSION or predicate.get("operator") != "and":
        return True
    equals = predicate.get("equals")
    ranges = predicate.get("ranges")
    if not isinstance(equals, dict) or not isinstance(ranges, dict):
        return True
    if set(equals.keys()) != {"project_id", "permit_id", "event_type"}:
        return True
    if any(
        not isinstance(equals.get(field), str)
        for field in ("project_id", "permit_id", "event_type")
    ):
        return True
    if set(ranges.keys()) != {"occurred_at"}:
        return True
    occurred = ranges.get("occurred_at")
    return not (
        isinstance(occurred, dict)
        and set(occurred.keys()) == {"gte", "lt"}
        and isinstance(occurred.get("gte"), str)
        and isinstance(occurred.get("lt"), str)
    )


def _absence_predicate_matches_revocation(
    *,
    predicate: dict[str, Any],
    revocation_event: dict[str, Any],
    checkpoint: dict[str, Any],
) -> bool:
    equals = predicate["equals"]
    occurred = predicate["ranges"]["occurred_at"]
    return (
        equals.get("project_id") == revocation_event.get("project_id")
        and equals.get("permit_id") == revocation_event.get("permit_id")
        and equals.get("event_type") == DISPATCH_EGRESS_BOUND_EVENT_TYPE
        and occurred.get("gte") == revocation_event.get("effective_at")
        and occurred.get("lt") == checkpoint.get("computed_at")
    )


def _absence_bridge_record_matches_predicate(
    record: dict[str, Any],
    predicate: dict[str, Any],
) -> bool:
    return _scope_predicate_matches(record, predicate)


def _pinned_claim_requested(
    semantics: ResolvedSemantics,
    requested: set[str],
    claim_name: str,
) -> bool:
    return semantics.mode == "pinned" and claim_name in requested


def _adjudicate_permit_dispatch_absence_after_revocation_v1(
    *,
    export_document: dict[str, Any],
    manifest: dict[str, Any],
    manifest_path: Path,
    key_manifest_source: str | None,
    semantics_dispatch: SemanticsDispatch | None = None,
    explicit_sidecar: str | None = None,
    explicit_checkpoint: str | None = None,
    scope_claims: list[ClaimVerdict] | None = None,
    revocation_claim: ClaimVerdict | None = None,
) -> ClaimVerdict:
    if revocation_claim is None:
        revocation_claim = _adjudicate_permit_revoked_v1(
            export_document=export_document,
            manifest=manifest,
            key_manifest_source=key_manifest_source,
        )
    if revocation_claim.aggregate_verdict != verdict_value("supported"):
        reason = revocation_claim.reason_code or "PERMIT_REVOKED_EVIDENCE_MISSING"
        return _absence_claim(
            segment_id=None,
            verdict="insufficient_evidence",
            reason_code=reason,
            message="permit.revoked.v1 evidence is required before absence can be adjudicated",
            evidence=["permit.revoked.v1"],
        )
    revocation_event = _revocation_event_from_supported_claim(export_document)
    if revocation_event is None:
        return _absence_claim(
            segment_id=None,
            verdict="insufficient_evidence",
            reason_code="PERMIT_REVOKED_EVIDENCE_MISSING",
            message="supported revocation claim did not expose revocation event evidence",
            evidence=["permit.revoked.v1"],
        )

    checkpoint = _resolve_scope_checkpoint(
        manifest_path=manifest_path,
        explicit_checkpoint=explicit_checkpoint,
    )
    if checkpoint is None:
        return _absence_claim(
            segment_id=None,
            verdict="insufficient_evidence",
            reason_code="CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISSING",
            message="referenced checkpoint artifact is absent",
            evidence=["checkpoint"],
        )
    if scope_claims is None:
        scope_claims = _adjudicate_export_scope_faithfulness_v1(
            export_data=_canonical_json_bytes(export_document),
            manifest=manifest,
            manifest_path=manifest_path,
            key_manifest_source=key_manifest_source,
            semantics_dispatch=semantics_dispatch,
            explicit_sidecar=explicit_sidecar,
            explicit_checkpoint=explicit_checkpoint,
        )
    blocking_scope = [
        claim
        for claim in scope_claims
        if claim.name in {"checkpoint.scope_state.v1", "export.scope_faithfulness.v1"}
        and claim.aggregate_verdict != verdict_value("supported")
        and claim.reason_code != "EXPORT_PROOF_BRIDGE_MISCLASSIFIED"
    ]
    if blocking_scope:
        first = blocking_scope[0]
        return _absence_claim(
            segment_id=None,
            verdict="insufficient_evidence",
            reason_code=first.reason_code or "EXPORT_SCOPE_DECLARATION_MISSING",
            message=first.message or "scope dependency is not supported",
            evidence=[first.name],
        )

    block = export_document.get("scope_faithfulness")
    segments = block.get("segments") if isinstance(block, dict) else None
    if not isinstance(segments, list):
        return _absence_claim(
            segment_id=None,
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_DECLARATION_MISSING",
            message="absence claim requires a scope_faithfulness segment",
            evidence=["export.scope_faithfulness"],
        )

    matching_segment: dict[str, Any] | None = None
    for raw_segment in segments:
        segment = _normalize_scope_segment(raw_segment)
        if not isinstance(segment, dict):
            continue
        declared_scope = segment.get("declared_scope")
        predicate = declared_scope.get("predicate") if isinstance(declared_scope, dict) else None
        if _absence_predicate_out_of_grammar(predicate):
            return _absence_claim(
                segment_id=segment.get("segment_id")
                if isinstance(segment.get("segment_id"), str)
                else None,
                verdict="unverifiable_scope",
                reason_code="EXPORT_SCOPE_PREDICATE_OUT_OF_GRAMMAR",
                message="absence predicate must use v1 equality on project_id, permit_id, event_type and a bounded occurred_at range",
                evidence=["export.scope_faithfulness.declared_scope.predicate"],
            )
        assert isinstance(predicate, dict)
        if _absence_predicate_matches_revocation(
            predicate=predicate,
            revocation_event=revocation_event,
            checkpoint=checkpoint,
        ):
            matching_segment = segment
            break

    if matching_segment is None:
        return _absence_claim(
            segment_id=None,
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_COMMITMENT_MISSING",
            message="no scope-faithfulness segment declares the required post-revocation dispatch predicate",
            evidence=["export.scope_faithfulness.segments"],
        )

    segment_id = (
        matching_segment.get("segment_id")
        if isinstance(matching_segment.get("segment_id"), str)
        else None
    )
    reference = matching_segment.get("scope_state_reference")
    if not isinstance(reference, dict):
        return _absence_claim(
            segment_id=segment_id,
            verdict="insufficient_evidence",
            reason_code="CHECKPOINT_SCOPE_STATE_MISSING",
            message="absence segment has no scope-state reference",
            evidence=["export.scope_faithfulness.scope_state_reference"],
        )
    sidecar, _sidecar_bytes = _resolve_scope_sidecar(
        manifest_path=manifest_path,
        reference=reference,
        explicit_sidecar=explicit_sidecar,
    )
    if sidecar is None:
        return _absence_claim(
            segment_id=segment_id,
            verdict="insufficient_evidence",
            reason_code="CHECKPOINT_SCOPE_STATE_MISSING",
            message="absence segment references an absent scope-state sidecar",
            evidence=["checkpoint_scope_state"],
        )

    predicate = matching_segment["declared_scope"]["predicate"]
    predicate_value_hash = _predicate_hash(predicate)
    commitments = sidecar.get("scope_commitments")
    commitment = next(
        (
            item
            for item in commitments
            if isinstance(item, dict)
            and item.get("predicate_value_hash") == predicate_value_hash
        ),
        None,
    ) if isinstance(commitments, list) else None
    if commitment is None:
        return _absence_claim(
            segment_id=segment_id,
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_COMMITMENT_MISSING",
            message="sidecar has no commitment for the absence predicate",
            evidence=["checkpoint_scope_state.scope_commitments"],
        )

    evidence = matching_segment.get("chain_evidence")
    disclosures = evidence.get("disclosure_records") if isinstance(evidence, dict) else []
    bridges = evidence.get("proof_bridge_records") if isinstance(evidence, dict) else []
    if not isinstance(disclosures, list) or not isinstance(bridges, list):
        return _absence_claim(
            segment_id=segment_id,
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_DECLARATION_SCHEMA_INVALID",
            message="absence segment chain_evidence is malformed",
            evidence=["export.scope_faithfulness.chain_evidence"],
        )
    for record in disclosures:
        if isinstance(record, dict) and _scope_predicate_matches(record, predicate):
            return _absence_claim(
                segment_id=segment_id,
                verdict="disproved",
                reason_code="EXPORT_SCOPE_POST_REVOCATION_DISPATCH_PRESENT",
                message="a disclosed dispatch.egress_bound record is at or after revocation effective_at",
                evidence=["export.scope_faithfulness.chain_evidence.disclosure_records"],
            )
    for record in bridges:
        if isinstance(record, dict) and _absence_bridge_record_matches_predicate(record, predicate):
            return _absence_claim(
                segment_id=segment_id,
                verdict="disproved",
                reason_code="EXPORT_SCOPE_BRIDGE_RECORD_MATCHES_PREDICATE",
                message="a bridge or proof record satisfies the post-revocation dispatch predicate",
                evidence=["export.scope_faithfulness.chain_evidence.proof_bridge_records"],
            )

    matching_count = commitment.get("matching_count")
    if not _is_nonbool_int(matching_count):
        return _absence_claim(
            segment_id=segment_id,
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_COMMITMENT_MISSING",
            message="sidecar matching_count is missing or malformed for the absence predicate",
            evidence=["checkpoint_scope_state.scope_commitments.matching_count"],
        )
    if int(matching_count) > 0:
        return _absence_claim(
            segment_id=segment_id,
            verdict="disproved",
            reason_code="EXPORT_SCOPE_POST_REVOCATION_DISPATCH_PRESENT",
            message="sidecar matching_count reports one or more post-revocation dispatch records",
            evidence=["checkpoint_scope_state.scope_commitments.matching_count"],
        )

    return _absence_claim(
        segment_id=segment_id,
        verdict="supported",
        reason_code="PERMIT_DISPATCH_ABSENCE_AFTER_REVOCATION_SUPPORTED",
        message="scope-faithful absence adjudication found no matching post-revocation dispatch initiation",
        evidence=["permit.revoked.v1", "checkpoint.scope_state.v1", "export.scope_faithfulness.v1"],
    )


def _recorded_dispatch_after_revocation_claims(
    *,
    document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
) -> list[ClaimVerdict]:
    """Report a dispatch the signed records place at or after a revocation.

    Runs whatever the pack claims about itself, so a file that lists no such
    claim (a single-file bundle has no claim list) cannot stay silent about a
    violation its own records show. It never establishes absence: with no such
    record it returns nothing.
    """

    entries = _iter_export_entries(document)
    dispatches = list(entries)
    block = document.get("scope_faithfulness")
    segments = block.get("segments") if isinstance(block, dict) else None
    for segment in segments if isinstance(segments, list) else []:
        evidence = segment.get("chain_evidence") if isinstance(segment, dict) else None
        for field in ("disclosure_records", "proof_bridge_records"):
            records = evidence.get(field) if isinstance(evidence, dict) else None
            if isinstance(records, list):
                dispatches.extend(record for record in records if isinstance(record, dict))
    candidates = [{key: value for key, value in document.items() if key != "records"}]
    candidates[0].pop("chain_entries", None)
    candidates.extend({"chain_entries": [entry]} for entry in entries)
    seen: set[str] = set()
    for candidate in candidates:
        event, _hash, _path = _find_revocation_evidence(candidate)
        if event is None or not isinstance(event.get("permit_id"), str):
            continue
        if event["permit_id"] in seen or _parse_iso_or_none(event.get("effective_at")) is None:
            continue
        predicate = {
            "equals": {
                "project_id": event.get("project_id"),
                "permit_id": event["permit_id"],
                "event_type": "dispatch.egress_bound",
            },
            "ranges": {
                "occurred_at": {"gte": event["effective_at"], "lt": "9999-12-31T00:00:00Z"}
            },
        }
        if not any(_scope_predicate_matches(record, predicate) for record in dispatches):
            continue
        seen.add(event["permit_id"])
        revocation = _adjudicate_permit_revoked_v1(
            export_document={"project_id": document.get("project_id"), **candidate},
            manifest=manifest,
            key_manifest_source=key_manifest_source,
        )
        if revocation.aggregate_verdict != verdict_value("supported"):
            return [
                revocation,
                _absence_claim(
                    segment_id=None,
                    verdict="insufficient_evidence",
                    reason_code=revocation.reason_code or "PERMIT_REVOKED_EVIDENCE_MISSING",
                    message=(
                        "the records show a dispatch after a recorded revocation, but the "
                        "revocation itself could not be verified"
                    ),
                    evidence=["permit.revoked.v1"],
                ),
            ]
        return [
            revocation,
            _absence_claim(
                segment_id=None,
                verdict="disproved",
                reason_code="EXPORT_SCOPE_POST_REVOCATION_DISPATCH_PRESENT",
                message="a signed dispatch.egress_bound record is at or after revocation effective_at",
                evidence=["export.records"],
            ),
        ]
    return []


def _recorded_dispatch_violation(
    *,
    document: dict[str, Any],
    manifest: dict[str, Any],
    key_manifest_source: str | None,
    claims: list[ClaimVerdict],
    diagnostics: list[str],
) -> tuple[list[ClaimVerdict], str | None]:
    """The claims to add to a report for recorded dispatches, and the violation if proven."""

    found = _recorded_dispatch_after_revocation_claims(
        document=document,
        manifest=manifest,
        key_manifest_source=key_manifest_source,
    )
    if not found:
        return [], None
    present = {claim.name for claim in claims}
    absence = found[-1]
    if absence.aggregate_verdict == verdict_value("disproved"):
        return (
            [claim for claim in found if claim.name not in present],
            absence.message or absence.reason_code,
        )
    diagnostics.append(f"WARNING: {absence.message}")
    return [replace(claim, required=False) for claim in found if claim.name not in present], None


def _verify_closure_digest_reference(
    *,
    closure_payload: dict[str, Any],
    contexts: list[dict[str, Any]],
    permit_id: str,
    field: str,
    event_types: tuple[str, ...],
) -> int | None:
    closure_status = str(closure_payload.get("closure_status") or "").strip().lower()
    if closure_status == CLOSURE_STATUS_MISSING_CLOSURE:
        return None

    closure_digest = _digest_value(closure_payload.get(field))
    if closure_digest is None:
        if closure_status == CLOSURE_STATUS_CLOSED:
            return _walk_fail(
                WALK_CLOSURE_DIGEST_MISSING,
                f"permit_id={permit_id} closure_status=closed missing {field}",
            )
        return None

    candidates = _digest_candidates(
        contexts,
        permit_id=permit_id,
        event_types=event_types,
    )
    if not candidates:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISSING,
            (f"permit_id={permit_id} missing {'/'.join(event_types)} evidence for {field}"),
        )

    candidate_values = [
        _digest_value(_entry_payload(context["entry"]).get(field)) for context in candidates
    ]
    present_values = [value for value in candidate_values if value is not None]
    if not present_values:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISSING,
            (f"permit_id={permit_id} {'/'.join(event_types)} evidence missing {field}"),
        )
    if closure_digest not in present_values:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISMATCH,
            (
                f"permit_id={permit_id} {field} mismatch "
                f"closure={closure_digest} events={present_values}"
            ),
        )
    return None


def _verify_closure_dispatch_digest_reference(
    *,
    closure_payload: dict[str, Any],
    closure_context: dict[str, Any],
    permit_id: str,
) -> int | None:
    closure_status = str(closure_payload.get("closure_status") or "").strip().lower()
    if closure_status == CLOSURE_STATUS_MISSING_CLOSURE:
        return None

    closure_digest = _digest_value(closure_payload.get("dispatch_request_digest_v1"))
    if closure_digest is None:
        if closure_status == CLOSURE_STATUS_CLOSED:
            return _walk_fail(
                WALK_CLOSURE_DIGEST_MISSING,
                (f"permit_id={permit_id} closure_status=closed missing dispatch_request_digest_v1"),
            )
        print(
            "WARNING: "
            f"permit_id={permit_id} closure_status={closure_status or 'unknown'} "
            "missing dispatch_request_digest_v1; abnormal closures should carry "
            "the dispatch-time request digest when dispatch occurred.",
            file=sys.stderr,
        )
        return None

    record_digest = _digest_value(closure_context.get("record_binding_request_hash"))
    if record_digest is None:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISSING,
            (
                f"permit_id={permit_id} export permit missing binding_request_hash "
                "for dispatch_request_digest_v1"
            ),
        )
    if closure_digest != record_digest:
        return _walk_fail(
            WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH,
            (
                "permit_id="
                f"{permit_id} dispatch_request_digest_v1 mismatch "
                f"closure={closure_digest} binding_request_hash={record_digest}"
            ),
        )
    return None


def _verify_closure_v1(
    *,
    closure_context: dict[str, Any],
    contexts: list[dict[str, Any]],
    args: argparse.Namespace,
) -> int | None:
    closure_entry = closure_context["entry"]
    closure_payload = _entry_payload(closure_entry)
    permit_id = closure_payload.get("permit_id")
    if not isinstance(permit_id, str) or not permit_id:
        return _walk_fail(
            WALK_CLOSURE_SIGNATURE_INVALID,
            f"event_id={_entry_id(closure_entry)} permit_id missing",
        )

    ok, reason = _verify_closure_v1_signature(payload=closure_payload, args=args)
    if not ok:
        return _walk_fail(
            WALK_CLOSURE_SIGNATURE_INVALID,
            f"permit_id={permit_id} event_id={_entry_id(closure_entry)} {reason}",
        )

    if closure_payload.get("provider_response_digest_semantics") not in {
        PROVIDER_RESPONSE_DIGEST_SEMANTICS,
        None,
    }:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISMATCH,
            f"permit_id={permit_id} provider_response_digest_semantics mismatch",
        )
    if closure_payload.get("client_response_digest_semantics") not in {
        CLIENT_RESPONSE_DIGEST_SEMANTICS,
        None,
    }:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISMATCH,
            f"permit_id={permit_id} client_response_digest_semantics mismatch",
        )

    for field, event_types in (
        (
            "provider_response_digest_v1",
            ("provider.response.received", "execution.completed"),
        ),
        (
            "client_response_digest_v1",
            ("client.response.delivered", "execution.completed"),
        ),
    ):
        failure = _verify_closure_digest_reference(
            closure_payload=closure_payload,
            contexts=contexts,
            permit_id=permit_id,
            field=field,
            event_types=event_types,
        )
        if failure is not None:
            return failure
    return None


def _verify_closure_v2(
    *,
    closure_context: dict[str, Any],
    contexts: list[dict[str, Any]],
    args: argparse.Namespace,
) -> int | None:
    closure_entry = closure_context["entry"]
    closure_payload = _entry_payload(closure_entry)
    permit_id = closure_payload.get("permit_id")
    if not isinstance(permit_id, str) or not permit_id:
        return _walk_fail(
            WALK_CLOSURE_SIGNATURE_INVALID,
            f"event_id={_entry_id(closure_entry)} permit_id missing",
        )

    ok, reason = _verify_closure_v2_signature(payload=closure_payload, args=args)
    if not ok:
        return _walk_fail(
            WALK_CLOSURE_SIGNATURE_INVALID,
            f"permit_id={permit_id} event_id={_entry_id(closure_entry)} {reason}",
        )

    if (
        closure_payload.get("dispatch_request_digest_semantics")
        != DISPATCH_REQUEST_DIGEST_SEMANTICS
    ):
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISMATCH,
            f"permit_id={permit_id} dispatch_request_digest_semantics mismatch",
        )
    if closure_payload.get("provider_response_digest_semantics") not in {
        PROVIDER_RESPONSE_DIGEST_SEMANTICS,
        None,
    }:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISMATCH,
            f"permit_id={permit_id} provider_response_digest_semantics mismatch",
        )
    if closure_payload.get("client_response_digest_semantics") not in {
        CLIENT_RESPONSE_DIGEST_SEMANTICS,
        None,
    }:
        return _walk_fail(
            WALK_CLOSURE_DIGEST_MISMATCH,
            f"permit_id={permit_id} client_response_digest_semantics mismatch",
        )

    failure = _verify_closure_dispatch_digest_reference(
        closure_payload=closure_payload,
        closure_context=closure_context,
        permit_id=permit_id,
    )
    if failure is not None:
        return failure

    for field, event_types in (
        (
            "provider_response_digest_v1",
            ("provider.response.received", "execution.completed"),
        ),
        (
            "client_response_digest_v1",
            ("client.response.delivered", "execution.completed"),
        ),
    ):
        failure = _verify_closure_digest_reference(
            closure_payload=closure_payload,
            contexts=contexts,
            permit_id=permit_id,
            field=field,
            event_types=event_types,
        )
        if failure is not None:
            return failure
    return None


PERMANENT_ALLOWLIST = make_permanent_allowlist(
    record_hash_v1=_compute_record_hash_v1,
    closure_v1=_verify_closure_v1,
    closure_v2=_verify_closure_v2,
    composite_hash=_composite_hash,
    governance_event_integrity_hash=_compute_governance_event_integrity_hash,
    governance_event_integrity_hash_v2=_compute_governance_event_integrity_hash_v2,
    integrity_batch_hash=_compute_integrity_batch_hash,
    authority_envelope_v0=compare_authority_envelopes,
)


def _legacy_dispatch() -> SemanticsDispatch:
    semantics = resolve_pack_semantics(
        {},
        pack_root=None,
        default_claim_names=tuple(CLAIM_SEMANTICS),
        allowlist=PERMANENT_ALLOWLIST,
    )
    if not semantics.ok:
        failure = semantics.failure
        raise RuntimeError(
            failure.message if failure is not None else "legacy semantics unresolved"
        )
    return semantics.dispatch()


def _verify_work_authority_end(context: dict[str, Any], args: argparse.Namespace) -> int | None:
    """Authenticate authority termination separately from execution closure."""
    entry = context["entry"]
    signed = _entry_payload(entry).get("work_authority_ended_event")
    fields = {"version", "project_id", "root_permit_id", "actor_id", "actor_kind",
              "reason_code", "close_request_hash", "ended_at", "released_reservation_count",
              "asserts_business_job_completed", "binding_key_id"}
    if not isinstance(signed, dict) or set(signed) != fields | {"canonical_hash", "signature"}:
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end signed fields missing or unknown")
    root_id = signed.get("root_permit_id")
    if (signed.get("version") != "keel.work_authority_ended.v1"
        or signed.get("asserts_business_job_completed") is not False
        or not isinstance(root_id, str) or not root_id
        or root_id != context.get("record_permit_id")
        or entry.get("chain_scope") != "project:" + str(signed.get("project_id"))
        or (entry.get("project_id") is not None and signed.get("project_id") != entry["project_id"])
        or (entry.get("actor_id") is not None and signed.get("actor_id") != entry["actor_id"])
        or (entry.get("actor_type") is not None and signed.get("actor_kind") != entry["actor_type"])
        or signed.get("actor_kind") not in {"user", "api_key", "service_account", "system"}
        or signed.get("reason_code") not in {"customer_requested", "job_no_longer_authorized", "replaced"}
        or not isinstance(signed.get("close_request_hash"), str)
        or re.fullmatch(r"sha256:[0-9a-f]{64}", signed["close_request_hash"]) is None
        or not _is_nonbool_int(signed.get("released_reservation_count"))
        or signed["released_reservation_count"] < 0):
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end identity or lifecycle fields conflict")
    try:
        for field_name in ("project_id", "root_permit_id", "actor_id"):
            uuid.UUID(signed[field_name])
    except (ValueError, TypeError, AttributeError):
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end identifiers are malformed")
    ended_at = _parse_iso_or_none(signed.get("ended_at"))
    event_at = _parse_iso_or_none(entry.get("occurred_at") or entry.get("created_at"))
    if ended_at is None or event_at is None or ended_at > event_at:
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end time conflicts with its governance event")
    digest = _compute_canonical_binding_hash({key: signed[key] for key in fields})
    if signed.get("canonical_hash") != digest:
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end canonical hash mismatch")
    key, _source, error = _resolve_trust_key(
        artifact_pub=None, artifact_key_id=signed["binding_key_id"],
        purpose=PERMIT_BINDING_SIGNING_PURPOSE, expected_public_key=None,
        public_key_url=None, key_manifest_source=_key_manifest_source_for_args(args),
        signing_time=ended_at,
    )
    if error or key is None or _binding_key_id_from_public_key(key) != signed["binding_key_id"]:
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end trusted signing key unavailable")
    if not _verify_ed25519(key, digest.encode("utf-8"), str(signed.get("signature") or "")):
        return _walk_fail(WALK_UNKNOWN_CLOSURE_FORMAT, "Work authority-end signature invalid")
    return None


def _verify_export_closures(
    export_data: bytes,
    args: argparse.Namespace,
    semantics_dispatch: SemanticsDispatch | None = None,
) -> int:
    if semantics_dispatch is None:
        semantics_dispatch = _legacy_dispatch()
    closure_verifiers = semantics_dispatch.closure_verifiers
    bundle, bundle_result = _load_audit_export_bundle_for_optional_check(
        export_data,
        label="VERIFY-CLOSURE",
    )
    if bundle_result is not None:
        return bundle_result
    assert bundle is not None

    contexts, flatten_result = _flatten_chain_entries(bundle)
    if flatten_result is not None:
        return flatten_result
    assert contexts is not None

    closures_checked = 0
    authority_lifecycles_checked = 0
    digest_checks = 0
    dispatch_digest_checks = 0
    dispatch_digest_warnings = 0
    chain_scopes: set[str] = set()
    for context in contexts:
        entry = context["entry"]
        if entry.get("event_type") != "permit.closed":
            continue
        payload = _entry_payload(entry)
        if payload.get("closure_status") == "authority_ended":
            failure = _verify_work_authority_end(context, args)
            if failure is not None:
                return failure
            authority_lifecycles_checked += 1
            continue
        binding_version = payload.get("binding_version")
        verifier = closure_verifiers.get(binding_version)
        if verifier is None:
            return _walk_fail(
                WALK_UNKNOWN_CLOSURE_FORMAT,
                (
                    f"event_id={_entry_id(entry)} "
                    f"permit_id={payload.get('permit_id')} "
                    f"binding_version={binding_version!r}"
                ),
            )
        failure = verifier(closure_context=context, contexts=contexts, args=args)
        if failure is not None:
            return failure
        closures_checked += 1
        chain_scopes.add(_scope_label(entry.get("chain_scope")))
        closure_status = str(payload.get("closure_status") or "").strip().lower()
        if closure_status != CLOSURE_STATUS_MISSING_CLOSURE:
            if _digest_value(payload.get("provider_response_digest_v1")) is not None:
                digest_checks += 1
            if _digest_value(payload.get("client_response_digest_v1")) is not None:
                digest_checks += 1
            if binding_version in {"closure_v2", CLOSURE_RFC8785_BINDING_VERSION}:
                if _digest_value(payload.get("dispatch_request_digest_v1")) is not None:
                    dispatch_digest_checks += 1
                elif closure_status != CLOSURE_STATUS_CLOSED:
                    dispatch_digest_warnings += 1

    print("VERIFY-CLOSURE: VERIFIED")
    print(f"  chain_scopes:        {len(chain_scopes)}")
    print(f"  closures_verified:   {closures_checked}")
    print(f"  authority_lifecycles_verified: {authority_lifecycles_checked} (not execution closure or business completion)")
    print(f"  signature_checks:    {closures_checked} PASS")
    print(f"  digest_checks:       {digest_checks} PASS")
    if dispatch_digest_checks:
        print("  dispatch_digest_check: PASS")
    else:
        print("  dispatch_digest_check: SKIPPED")
    if dispatch_digest_warnings:
        print(f"  dispatch_digest_warnings: {dispatch_digest_warnings}")
    return 0


@dataclass(frozen=True)
class _WorkflowEvidenceIndex:
    declarations: dict[str, dict[str, Any]]
    amendments_by_declaration: dict[str, list[dict[str, Any]]]


def _workflow_fail(code: str, message: str) -> int:
    print(f"FAILED: {code}: {message}", file=sys.stderr)
    return 1


def _strip_none(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _strip_none(item) for key, item in value.items() if item is not None}
    if isinstance(value, list):
        return [_strip_none(item) for item in value]
    return value


def _canonical_workflow_json(value: Any) -> str:
    return json.dumps(
        _strip_none(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _normalize_sha256_hex(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith("sha256:"):
        text = text.removeprefix("sha256:")
    return text or None


def _required_workflow_str(record: dict[str, Any], field: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value.strip()


def _optional_workflow_str(record: dict[str, Any], field: str) -> str | None:
    value = record.get(field)
    if value is None:
        return None
    if isinstance(value, str):
        return value
    raise ValueError(f"{field} must be a string or null")


def _optional_workflow_int(record: dict[str, Any], field: str) -> int | None:
    value = record.get(field)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field} must be an integer or null")
    if value < 0:
        raise ValueError(f"{field} must be non-negative")
    return value


def _required_workflow_int(record: dict[str, Any], field: str) -> int:
    value = _optional_workflow_int(record, field)
    if value is None:
        raise ValueError(f"{field} must be an integer")
    return value


def _workflow_declaration_id(record: dict[str, Any]) -> str:
    value = record.get("workflow_declaration_id", record.get("id"))
    if not isinstance(value, str) or not value.strip():
        raise ValueError("workflow_declaration_id must be a non-empty string")
    return value.strip()


def _workflow_amendment_id(record: dict[str, Any]) -> str:
    value = record.get("workflow_amendment_id", record.get("id"))
    if not isinstance(value, str) or not value.strip():
        raise ValueError("workflow_amendment_id must be a non-empty string")
    return value.strip()


def _workflow_project_id(record: dict[str, Any]) -> str:
    return _required_workflow_str(record, "project_id")


def _workflow_datetime_sort_key(record: dict[str, Any], field: str) -> datetime:
    parsed = _parse_iso_or_none(record.get(field))
    if parsed is None:
        raise ValueError(f"{field} must be an ISO-8601 timestamp")
    return parsed


def _workflow_issued_at_candidates(value: Any) -> list[str]:
    candidates: list[str] = []
    if isinstance(value, str) and value.strip():
        candidates.append(value.strip())
    parsed = _parse_iso_or_none(value)
    if parsed is not None:
        normalized = parsed.astimezone(timezone.utc).isoformat()
        if normalized not in candidates:
            candidates.append(normalized)
    return candidates


def _workflow_principal_payload(
    record: dict[str, Any],
    *,
    object_field: str,
    api_key_field: str,
    dashboard_session_field: str,
) -> dict[str, Any]:
    principal = record.get(object_field)
    if isinstance(principal, dict):
        principal_type = principal.get("type")
        principal_id = principal.get("id")
        if principal_type == "api_key" and isinstance(principal_id, str):
            return {"api_key_id": principal_id}
        if principal_type == "dashboard_session" and isinstance(principal_id, str):
            return {"dashboard_session_id": principal_id}

    return _strip_none(
        {
            "api_key_id": record.get(api_key_field),
            "dashboard_session_id": record.get(dashboard_session_field),
        }
    )


def _workflow_declaration_intent(record: dict[str, Any]) -> dict[str, Any]:
    for field in ("intent_json", "intent"):
        value = record.get(field)
        if isinstance(value, dict):
            return _strip_none(dict(value))

    intent = _strip_none(
        {
            "expected_calls": record.get("expected_calls"),
            "max_calls": record.get("max_calls"),
            "expected_model": record.get("expected_model"),
            "expected_input_tokens_per_call": record.get("expected_input_tokens_per_call"),
            "expected_output_tokens_per_call": record.get("expected_output_tokens_per_call"),
            "max_duration_seconds": record.get("max_duration_seconds"),
        }
    )
    if not isinstance(intent, dict):
        raise ValueError("workflow intent must be an object")
    return intent


def _validate_workflow_intent(intent: dict[str, Any]) -> None:
    expected_calls = intent.get("expected_calls")
    max_calls = intent.get("max_calls")
    for field, value in (
        ("expected_calls", expected_calls),
        ("max_calls", max_calls),
        ("expected_input_tokens_per_call", intent.get("expected_input_tokens_per_call")),
        ("expected_output_tokens_per_call", intent.get("expected_output_tokens_per_call")),
        ("max_duration_seconds", intent.get("max_duration_seconds")),
    ):
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"intent.{field} must be a non-negative integer")
    if expected_calls is None and max_calls is None:
        raise ValueError("intent requires expected_calls or max_calls")
    if expected_calls is not None and max_calls is not None and expected_calls > max_calls:
        raise ValueError("intent.expected_calls must be <= intent.max_calls")
    expected_model = intent.get("expected_model")
    if expected_model is not None and not isinstance(expected_model, str):
        raise ValueError("intent.expected_model must be a string or null")


def _workflow_projected_cost(record: dict[str, Any]) -> dict[str, Any]:
    projected = record.get("projected_cost")
    if isinstance(projected, dict):
        return _strip_none(dict(projected))
    return _strip_none(
        {
            "amount_micros": record.get("projection_amount_micros"),
            "currency": record.get("projection_currency", "USD"),
            "methodology": record.get("projection_methodology"),
        }
    )


def _workflow_declaration_payload_candidates(
    record: dict[str, Any],
    *,
    binding_key_id: str,
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    signed_payload = record.get("signed_payload")
    if isinstance(signed_payload, dict):
        payload = dict(signed_payload)
        payload.setdefault("binding_key_id", binding_key_id)
        candidates.append(payload)

    intent = _workflow_declaration_intent(record)
    declared_by = _workflow_principal_payload(
        record,
        object_field="declared_by",
        api_key_field="declared_by_api_key_id",
        dashboard_session_field="declared_by_dashboard_session_id",
    )
    issued_at_values = _workflow_issued_at_candidates(
        record.get("declaration_signed_at") or record.get("declared_at") or record.get("created_at")
    )
    for issued_at in issued_at_values:
        candidates.append(
            {
                "binding_version": WORKFLOW_DECLARATION_BINDING_VERSION,
                "project_id": _workflow_project_id(record),
                "workflow_id": _required_workflow_str(record, "workflow_id"),
                "intent": intent,
                "budget_envelope_id": record.get("budget_envelope_id"),
                "declared_by": declared_by,
                "projected_cost": _workflow_projected_cost(record),
                "status": _required_workflow_str(record, "status"),
                "issued_at": issued_at,
                "binding_key_id": binding_key_id,
            }
        )
    return candidates


def _workflow_amendment_delta(record: dict[str, Any]) -> dict[str, Any]:
    delta = record.get("delta")
    if isinstance(delta, dict):
        return _strip_none(dict(delta))
    return _strip_none(
        {
            "applied_against_version": record.get("applied_against_version"),
            "previous_max_calls": record.get("previous_max_calls"),
            "new_max_calls": record.get("new_max_calls"),
            "previous_expected_calls": record.get("previous_expected_calls"),
            "new_expected_calls": record.get("new_expected_calls"),
            "reason_provided": record.get("reason_provided"),
        }
    )


def _workflow_amendment_payload_candidates(
    record: dict[str, Any],
    *,
    binding_key_id: str,
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    signed_payload = record.get("signed_payload")
    if isinstance(signed_payload, dict):
        payload = dict(signed_payload)
        payload.setdefault("binding_key_id", binding_key_id)
        candidates.append(payload)

    amendment_id = _workflow_amendment_id(record)
    declaration_id = _workflow_declaration_id(record)
    project_id = _workflow_project_id(record)
    delta = _workflow_amendment_delta(record)
    amended_by = _workflow_principal_payload(
        record,
        object_field="amended_by",
        api_key_field="amended_by_api_key_id",
        dashboard_session_field="amended_by_dashboard_session_id",
    )
    issued_at_values = _workflow_issued_at_candidates(
        record.get("amendment_signed_at") or record.get("created_at")
    )
    for issued_at in issued_at_values:
        base = {
            "binding_version": WORKFLOW_AMENDMENT_BINDING_VERSION,
            "project_id": project_id,
            "workflow_declaration_id": declaration_id,
            "amended_by": amended_by,
            "issued_at": issued_at,
            "binding_key_id": binding_key_id,
        }
        candidates.append({**base, "delta": delta})
        candidates.append({**base, "workflow_amendment_id": amendment_id, "delta": delta})
        candidates.append({**base, **delta})
        candidates.append({**base, "workflow_amendment_id": amendment_id, **delta})
    return candidates


def _verify_workflow_signed_record(
    *,
    record: dict[str, Any],
    canonical_hash_field: str,
    signature_field: str,
    signing_time_field: str,
    args: argparse.Namespace,
    payload_candidates,
    record_label: str,
) -> int | None:
    canonical_hash = _normalize_sha256_hex(record.get(canonical_hash_field))
    signature = record.get(signature_field)
    if canonical_hash is None:
        return _workflow_fail(
            WORKFLOW_SIGNATURE_INVALID,
            f"{record_label} missing {canonical_hash_field}",
        )
    if not isinstance(signature, str) or not signature.strip():
        return _workflow_fail(
            WORKFLOW_SIGNATURE_INVALID,
            f"{record_label} missing {signature_field}",
        )

    artifact_key_id = (
        record.get("binding_key_id")
        if isinstance(record.get("binding_key_id"), str)
        else record.get("key_id")
        if isinstance(record.get("key_id"), str)
        else None
    )
    signing_time = _parse_iso_or_none(record.get(signing_time_field))
    trusted_pub, trust_source, err = _resolve_trust_key(
        artifact_pub=None,
        artifact_key_id=artifact_key_id,
        purpose=PERMIT_BINDING_SIGNING_PURPOSE,
        expected_public_key=None,
        public_key_url=None,
        key_manifest_source=_key_manifest_source_for_args(args),
        signing_time=signing_time,
    )
    if err is not None or trusted_pub is None:
        return _workflow_fail(
            WORKFLOW_SIGNATURE_INVALID,
            f"{record_label} {err}",
        )

    try:
        binding_key_id = _binding_key_id_from_public_key(trusted_pub)
    except Exception as exc:
        return _workflow_fail(
            WORKFLOW_SIGNATURE_INVALID,
            f"{record_label} invalid permit-binding public key: {exc}",
        )
    if artifact_key_id is not None and artifact_key_id != binding_key_id:
        return _workflow_fail(
            WORKFLOW_SIGNATURE_INVALID,
            (
                f"{record_label} binding_key_id mismatch "
                f"expected={artifact_key_id} actual={binding_key_id}"
            ),
        )

    candidates = payload_candidates(record, binding_key_id=binding_key_id)
    recomputed_hashes = [_compute_canonical_binding_hash(candidate) for candidate in candidates]
    if canonical_hash not in recomputed_hashes:
        return _workflow_fail(
            WORKFLOW_SIGNATURE_INVALID,
            (f"{record_label} canonical_hash mismatch actual={canonical_hash}"),
        )

    if not _verify_ed25519(trusted_pub, canonical_hash.encode("utf-8"), signature):
        return _workflow_fail(
            WORKFLOW_SIGNATURE_INVALID,
            f"{record_label} Ed25519 signature invalid ({trust_source})",
        )
    return None


def _validate_workflow_declaration_record(
    record: dict[str, Any],
    *,
    require_effective_hash: bool,
) -> None:
    _required_workflow_str(record, "workflow_id")
    _workflow_declaration_id(record)
    _workflow_project_id(record)
    status = _required_workflow_str(record, "status")
    if status not in {"active", "completed", "expired", "rejected"}:
        raise ValueError("status must be active, completed, expired, or rejected")
    intent = _workflow_declaration_intent(record)
    _validate_workflow_intent(intent)
    _required_workflow_int(record, "version")
    _optional_workflow_int(record, "cached_actual_calls")
    _optional_workflow_int(record, "projection_amount_micros")
    _optional_workflow_str(record, "declaration_canonical_hash")
    _optional_workflow_str(record, "declaration_signature_b64")
    if _parse_iso_or_none(record.get("declaration_signed_at")) is None:
        raise ValueError("declaration_signed_at must be an ISO-8601 timestamp")
    if (
        require_effective_hash
        and _normalize_sha256_hex(record.get("effective_intent_hash")) is None
    ):
        raise ValueError("effective_intent_hash must be a non-empty string")


def _validate_workflow_amendment_record(record: dict[str, Any]) -> None:
    _workflow_amendment_id(record)
    _workflow_declaration_id(record)
    _workflow_project_id(record)
    _required_workflow_int(record, "applied_against_version")
    _optional_workflow_int(record, "previous_max_calls")
    _optional_workflow_int(record, "new_max_calls")
    _optional_workflow_int(record, "previous_expected_calls")
    _optional_workflow_int(record, "new_expected_calls")
    reason = record.get("reason_provided")
    if reason is not None and not isinstance(reason, str):
        raise ValueError("reason_provided must be a string or null")
    if _parse_iso_or_none(record.get("created_at")) is None:
        raise ValueError("created_at must be an ISO-8601 timestamp")
    _optional_workflow_str(record, "amendment_canonical_hash")
    _optional_workflow_str(record, "amendment_signature_b64")


def _compute_effective_intent_hash_from_records(
    declaration: dict[str, Any],
    amendments: list[dict[str, Any]],
    *,
    before_created_at: datetime | None = None,
) -> str:
    selected: list[dict[str, Any]] = []
    for amendment in amendments:
        created_at = _workflow_datetime_sort_key(amendment, "created_at")
        if before_created_at is not None and created_at >= before_created_at:
            continue
        selected.append(amendment)

    selected.sort(
        key=lambda item: (
            _workflow_datetime_sort_key(item, "created_at"),
            _workflow_amendment_id(item),
        )
    )
    hasher = hashlib.sha256()
    hasher.update(
        _canonical_workflow_json(_workflow_declaration_intent(declaration)).encode("utf-8")
    )
    for amendment in selected:
        hasher.update(
            _canonical_workflow_json(_workflow_amendment_delta(amendment)).encode("utf-8")
        )
    return hasher.hexdigest()


def _verify_workflow_amendment_chains(
    declarations: dict[str, dict[str, Any]],
    amendments_by_declaration: dict[str, list[dict[str, Any]]],
) -> int | None:
    for declaration_id, amendments in sorted(amendments_by_declaration.items()):
        if declaration_id not in declarations:
            return _workflow_fail(
                WORKFLOW_AMENDMENT_ORDER_INVALID,
                f"workflow_declaration_id={declaration_id} has no declaration record",
            )
        previous_sort_key: tuple[datetime, str] | None = None
        expected_version = 1
        for amendment in amendments:
            amendment_id = _workflow_amendment_id(amendment)
            sort_key = (
                _workflow_datetime_sort_key(amendment, "created_at"),
                amendment_id,
            )
            if previous_sort_key is not None and sort_key < previous_sort_key:
                return _workflow_fail(
                    WORKFLOW_AMENDMENT_ORDER_INVALID,
                    (
                        f"workflow_declaration_id={declaration_id} "
                        f"workflow_amendment_id={amendment_id} is out of order"
                    ),
                )
            applied_against_version = _required_workflow_int(
                amendment,
                "applied_against_version",
            )
            if applied_against_version != expected_version:
                return _workflow_fail(
                    WORKFLOW_AMENDMENT_ORDER_INVALID,
                    (
                        f"workflow_declaration_id={declaration_id} "
                        f"workflow_amendment_id={amendment_id} "
                        f"expected_applied_against_version={expected_version} "
                        f"actual={applied_against_version}"
                    ),
                )
            previous_sort_key = sort_key
            expected_version += 1

        declaration_version = _required_workflow_int(
            declarations[declaration_id],
            "version",
        )
        if declaration_version != expected_version:
            return _workflow_fail(
                WORKFLOW_AMENDMENT_ORDER_INVALID,
                (
                    f"workflow_declaration_id={declaration_id} "
                    f"declaration version={declaration_version} does not match "
                    f"amendment history version={expected_version}"
                ),
            )
    return None


def _verify_workflow_effective_hashes(
    declarations: dict[str, dict[str, Any]],
    amendments_by_declaration: dict[str, list[dict[str, Any]]],
) -> int | None:
    for declaration_id, declaration in sorted(declarations.items()):
        expected = _compute_effective_intent_hash_from_records(
            declaration,
            amendments_by_declaration.get(declaration_id, []),
        )
        actual = _normalize_sha256_hex(declaration.get("effective_intent_hash"))
        if actual is None:
            continue
        if actual != expected:
            return _workflow_fail(
                WORKFLOW_EFFECTIVE_INTENT_HASH_MISMATCH,
                (f"workflow_declaration_id={declaration_id} expected={expected} actual={actual}"),
            )
    return None


def _verify_workflow_records(
    *,
    declarations: list[dict[str, Any]],
    amendments: list[dict[str, Any]],
    args: argparse.Namespace,
    require_declaration_effective_hash: bool,
) -> tuple[_WorkflowEvidenceIndex | None, int | None]:
    declarations_by_id: dict[str, dict[str, Any]] = {}
    amendments_by_declaration: dict[str, list[dict[str, Any]]] = {}

    for index, declaration in enumerate(declarations):
        if not isinstance(declaration, dict):
            return None, _workflow_fail(
                WORKFLOW_EVIDENCE_SCHEMA_INVALID,
                f"declarations[{index}] must be an object",
            )
        try:
            _validate_workflow_declaration_record(
                declaration,
                require_effective_hash=require_declaration_effective_hash,
            )
            declaration_id = _workflow_declaration_id(declaration)
        except ValueError as exc:
            return None, _workflow_fail(
                WORKFLOW_EVIDENCE_SCHEMA_INVALID,
                f"declarations[{index}] {exc}",
            )
        if declaration_id in declarations_by_id:
            return None, _workflow_fail(
                WORKFLOW_EVIDENCE_SCHEMA_INVALID,
                f"duplicate workflow_declaration_id={declaration_id}",
            )
        failure = _verify_workflow_signed_record(
            record=declaration,
            canonical_hash_field="declaration_canonical_hash",
            signature_field="declaration_signature_b64",
            signing_time_field="declaration_signed_at",
            args=args,
            payload_candidates=_workflow_declaration_payload_candidates,
            record_label=f"workflow_declaration_id={declaration_id}",
        )
        if failure is not None:
            return None, failure
        declarations_by_id[declaration_id] = declaration

    for index, amendment in enumerate(amendments):
        if not isinstance(amendment, dict):
            return None, _workflow_fail(
                WORKFLOW_EVIDENCE_SCHEMA_INVALID,
                f"amendments[{index}] must be an object",
            )
        try:
            _validate_workflow_amendment_record(amendment)
            declaration_id = _workflow_declaration_id(amendment)
            amendment_id = _workflow_amendment_id(amendment)
        except ValueError as exc:
            return None, _workflow_fail(
                WORKFLOW_EVIDENCE_SCHEMA_INVALID,
                f"amendments[{index}] {exc}",
            )
        failure = _verify_workflow_signed_record(
            record=amendment,
            canonical_hash_field="amendment_canonical_hash",
            signature_field="amendment_signature_b64",
            signing_time_field="created_at",
            args=args,
            payload_candidates=_workflow_amendment_payload_candidates,
            record_label=f"workflow_amendment_id={amendment_id}",
        )
        if failure is not None:
            return None, failure
        amendments_by_declaration.setdefault(declaration_id, []).append(amendment)

    chain_failure = _verify_workflow_amendment_chains(
        declarations_by_id,
        amendments_by_declaration,
    )
    if chain_failure is not None:
        return None, chain_failure
    hash_failure = _verify_workflow_effective_hashes(
        declarations_by_id,
        amendments_by_declaration,
    )
    if hash_failure is not None:
        return None, hash_failure

    return (
        _WorkflowEvidenceIndex(
            declarations=declarations_by_id,
            amendments_by_declaration=amendments_by_declaration,
        ),
        None,
    )


def _verify_workflow_evidence_document(
    document: dict[str, Any],
    *,
    args: argparse.Namespace,
    label: str,
) -> tuple[_WorkflowEvidenceIndex | None, int | None]:
    if not _is_workflow_evidence_schema(document.get("schema")):
        return None, _workflow_fail(
            WORKFLOW_EVIDENCE_SCHEMA_INVALID,
            f"{label} schema must be {WORKFLOW_EVIDENCE_SCHEMA!r}",
        )
    declarations = document.get("declarations")
    amendments = document.get("amendments")
    if not isinstance(declarations, list):
        return None, _workflow_fail(
            WORKFLOW_EVIDENCE_SCHEMA_INVALID,
            f"{label} declarations must be a list",
        )
    if not isinstance(amendments, list):
        return None, _workflow_fail(
            WORKFLOW_EVIDENCE_SCHEMA_INVALID,
            f"{label} amendments must be a list",
        )
    if document.get("declaration_count") != len(declarations):
        return None, _workflow_fail(
            WORKFLOW_EVIDENCE_SCHEMA_INVALID,
            (
                f"{label} declaration_count={document.get('declaration_count')} "
                f"does not match declarations length={len(declarations)}"
            ),
        )
    if document.get("amendment_count") != len(amendments):
        return None, _workflow_fail(
            WORKFLOW_EVIDENCE_SCHEMA_INVALID,
            (
                f"{label} amendment_count={document.get('amendment_count')} "
                f"does not match amendments length={len(amendments)}"
            ),
        )
    index, failure = _verify_workflow_records(
        declarations=declarations,
        amendments=amendments,
        args=args,
        require_declaration_effective_hash=True,
    )
    if failure is not None:
        return None, failure
    assert index is not None
    print(f"{label}: VERIFIED")
    print(f"  declarations_verified: {len(declarations)}")
    print(f"  amendments_verified:   {len(amendments)}")
    return index, None


def _extract_permit_workflow_snapshot(record: dict[str, Any]) -> dict[str, Any] | None:
    for key in ("workflow_state_json", "workflow_state"):
        value = record.get(key)
        if isinstance(value, dict):
            return value
    permit = record.get("permit")
    if isinstance(permit, dict):
        for key in ("workflow_state_json", "workflow_state"):
            value = permit.get(key)
            if isinstance(value, dict):
                return value
    return None


def _permit_created_at(record: dict[str, Any]) -> datetime | None:
    for key in ("created_at", "timestamp", "permit_created_at"):
        parsed = _parse_iso_or_none(record.get(key))
        if parsed is not None:
            return parsed
    permit = record.get("permit")
    if isinstance(permit, dict):
        for key in ("created_at", "timestamp", "permit_created_at"):
            parsed = _parse_iso_or_none(permit.get(key))
            if parsed is not None:
                return parsed
    return None


def _verify_permit_workflow_snapshots(
    permit_records: list[dict[str, Any]],
    index: _WorkflowEvidenceIndex,
    *,
    label: str,
) -> int | None:
    checked = 0
    for record_index, record in enumerate(permit_records):
        if not isinstance(record, dict):
            return _workflow_fail(
                WORKFLOW_EVIDENCE_SCHEMA_INVALID,
                f"{label} permit_records[{record_index}] must be an object",
            )
        snapshot = _extract_permit_workflow_snapshot(record)
        if snapshot is None:
            continue
        declaration_id = snapshot.get("workflow_declaration_id") or record.get(
            "workflow_declaration_id"
        )
        if not isinstance(declaration_id, str) or not declaration_id.strip():
            if snapshot.get("admission_state") == "unknown_or_inactive":
                continue
            return _workflow_fail(
                WORKFLOW_EFFECTIVE_INTENT_HASH_MISMATCH,
                f"{label} permit_records[{record_index}] missing workflow_declaration_id",
            )
        declaration_id = declaration_id.strip()
        declaration = index.declarations.get(declaration_id)
        if declaration is None:
            return _workflow_fail(
                WORKFLOW_EFFECTIVE_INTENT_HASH_MISMATCH,
                (
                    f"{label} permit_records[{record_index}] "
                    f"workflow_declaration_id={declaration_id} missing declaration"
                ),
            )
        created_at = _permit_created_at(record)
        if created_at is None:
            return _workflow_fail(
                WORKFLOW_EFFECTIVE_INTENT_HASH_MISMATCH,
                f"{label} permit_records[{record_index}] missing permit created_at",
            )
        expected_hash = _compute_effective_intent_hash_from_records(
            declaration,
            index.amendments_by_declaration.get(declaration_id, []),
            before_created_at=created_at,
        )
        actual_hash = _normalize_sha256_hex(snapshot.get("effective_intent_hash"))
        if actual_hash != expected_hash:
            return _workflow_fail(
                WORKFLOW_EFFECTIVE_INTENT_HASH_MISMATCH,
                (
                    f"{label} permit_records[{record_index}] "
                    f"workflow_declaration_id={declaration_id} "
                    f"expected={expected_hash} actual={actual_hash}"
                ),
            )
        expected_version = (
            len(
                [
                    amendment
                    for amendment in index.amendments_by_declaration.get(
                        declaration_id,
                        [],
                    )
                    if _workflow_datetime_sort_key(amendment, "created_at") < created_at
                ]
            )
            + 1
        )
        snapshot_version = snapshot.get("declaration_version_at_decision")
        if snapshot_version != expected_version:
            return _workflow_fail(
                WORKFLOW_EFFECTIVE_INTENT_HASH_MISMATCH,
                (
                    f"{label} permit_records[{record_index}] "
                    f"workflow_declaration_id={declaration_id} "
                    f"expected_version={expected_version} actual={snapshot_version}"
                ),
            )
        checked += 1
    if checked:
        print(f"{label}: workflow_state_json checks: {checked} PASS")
    return None


def _json_document_or_none(data: bytes) -> dict[str, Any] | None:
    try:
        value = strict_json.loads(data.decode("utf-8"))
    except Exception:
        return None
    return value if isinstance(value, dict) else None


def _resolve_sibling_path(
    *,
    manifest: dict[str, Any],
    manifest_path: Path,
    export_path: Path,
    sibling: dict[str, Any],
) -> Path | None:
    descriptor = sibling.get("workflow_evidence")
    file_name = "workflow_evidence.json"
    if isinstance(descriptor, dict) and isinstance(descriptor.get("file_name"), str):
        file_name = descriptor["file_name"]

    candidates: list[Path] = []
    explicit = sibling.get("workflow_evidence_file")
    if isinstance(explicit, str) and explicit:
        explicit_path = Path(explicit)
        candidates.append(explicit_path)
        if not explicit_path.is_absolute():
            candidates.append(manifest_path.parent / explicit_path)

    bundle_dir = sibling.get("bundle_dir")
    if isinstance(bundle_dir, str) and bundle_dir:
        bundle_path = Path(bundle_dir)
        candidates.append(bundle_path / file_name)
        if not bundle_path.is_absolute():
            candidates.append(manifest_path.parent / bundle_path / file_name)

    export_id = manifest.get("export_id")
    candidates.extend(
        [
            manifest_path.parent / file_name,
            export_path.parent / file_name,
        ]
    )
    if isinstance(export_id, str) and export_id:
        candidates.extend(
            [
                manifest_path.parent / export_id / file_name,
                export_path.parent / export_id / file_name,
            ]
        )

    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.expanduser()
        if resolved in seen:
            continue
        seen.add(resolved)
        if resolved.exists():
            return resolved
    return None


def _verify_signed_workflow_sibling(
    *,
    workflow_path: Path,
    descriptor: dict[str, Any],
    args: argparse.Namespace,
) -> tuple[dict[str, Any] | None, int | None]:
    workflow_data = workflow_path.read_bytes()
    expected_hash = descriptor.get("content_hash")
    actual_hash = _content_hash(workflow_data)
    if expected_hash != actual_hash:
        return None, _workflow_fail(
            WORKFLOW_EVIDENCE_SCHEMA_INVALID,
            (
                f"workflow_evidence content_hash mismatch "
                f"expected={expected_hash} actual={actual_hash}"
            ),
        )
    signature = descriptor.get("signature")
    if not isinstance(signature, str) or not signature.strip():
        return None, _workflow_fail(
            WORKFLOW_SIGNATURE_INVALID,
            "workflow_evidence sibling manifest is unsigned",
        )
    embedded_pub = descriptor.get("public_key")
    artifact_key_id = (
        descriptor.get("key_id") if isinstance(descriptor.get("key_id"), str) else None
    )
    signing_time = _parse_iso_or_none(descriptor.get("signed_at"))
    trusted_pub, _trust_source, err = _resolve_trust_key(
        artifact_pub=embedded_pub if isinstance(embedded_pub, str) else None,
        artifact_key_id=artifact_key_id,
        purpose="export_signing",
        expected_public_key=getattr(args, "expected_public_key", None),
        public_key_url=None,
        key_manifest_source=_key_manifest_source_for_args(args),
        signing_time=signing_time,
    )
    if err is not None or trusted_pub is None:
        return None, _workflow_fail(WORKFLOW_SIGNATURE_INVALID, str(err))
    if isinstance(embedded_pub, str) and embedded_pub != trusted_pub:
        return None, _workflow_fail(
            WORKFLOW_SIGNATURE_INVALID,
            "workflow_evidence public_key does not match trusted key",
        )
    problem = _digest_signature_problem(
        descriptor,
        name=_signature_message.WORKFLOW_EVIDENCE,
        digest=actual_hash,
        public_key=trusted_pub,
        signature=signature,
        signed_at=signing_time,
    )
    if problem is not None:
        return None, _workflow_fail(
            WORKFLOW_SIGNATURE_INVALID,
            problem.text("workflow_evidence sibling signature invalid"),
        )
    document = _json_document_or_none(workflow_data)
    if document is None:
        return None, _workflow_fail(
            WORKFLOW_EVIDENCE_SCHEMA_INVALID,
            "workflow_evidence sibling is not a JSON object",
        )
    return document, None


def _verify_vanta_workflow_extension(
    *,
    export_document: dict[str, Any] | None,
    export_path: Path,
    manifest_path: Path,
    manifest: dict[str, Any],
    args: argparse.Namespace,
) -> int | None:
    sibling_artifacts = manifest.get("sibling_artifacts")
    if not isinstance(sibling_artifacts, dict):
        return None
    sibling = sibling_artifacts.get("workflow_evidence")
    if not isinstance(sibling, dict):
        return None
    if not _is_workflow_evidence_schema(sibling.get("schema")):
        return _workflow_fail(
            WORKFLOW_EVIDENCE_SCHEMA_INVALID,
            "workflow_evidence sibling schema is invalid",
        )
    descriptor = sibling.get("workflow_evidence")
    if not isinstance(descriptor, dict):
        return _workflow_fail(
            WORKFLOW_EVIDENCE_SCHEMA_INVALID,
            "workflow_evidence sibling descriptor missing",
        )
    workflow_path = _resolve_sibling_path(
        manifest=manifest,
        manifest_path=manifest_path,
        export_path=export_path,
        sibling=sibling,
    )
    if workflow_path is None:
        return _workflow_fail(
            WORKFLOW_EVIDENCE_SCHEMA_INVALID,
            "workflow_evidence file could not be found next to export/manifest",
        )
    workflow_document, failure = _verify_signed_workflow_sibling(
        workflow_path=workflow_path,
        descriptor=descriptor,
        args=args,
    )
    if failure is not None:
        return failure
    assert workflow_document is not None
    index, failure = _verify_workflow_evidence_document(
        workflow_document,
        args=args,
        label="WORKFLOW-EVIDENCE",
    )
    if failure is not None:
        return failure
    assert index is not None
    if isinstance(export_document, dict) and isinstance(export_document.get("records"), list):
        snapshot_failure = _verify_permit_workflow_snapshots(
            export_document["records"],
            index,
            label="WORKFLOW-EVIDENCE",
        )
        if snapshot_failure is not None:
            return snapshot_failure
    return None


def _read_jsonl_from_zip(
    zip_file: zipfile.ZipFile,
    name: str,
) -> list[dict[str, Any]]:
    raw = zip_file.read(name).decode("utf-8")
    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        value = strict_json.loads(line)
        if not isinstance(value, dict):
            raise ValueError(f"{name}:{line_number} must be a JSON object")
        records.append(value)
    return records


def _incident_manifest_from_zip(zip_file: zipfile.ZipFile) -> dict[str, Any] | None:
    for name in ("manifest.json", "bundle_manifest.json"):
        if name not in zip_file.namelist():
            continue
        value = strict_json.loads(zip_file.read(name).decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError(f"{name} must be a JSON object")
        return value
    return None


def _manifest_file_schemas(bundle_manifest: dict[str, Any]) -> dict[str, str | None]:
    files = bundle_manifest.get("files")
    if not isinstance(files, list):
        raise ValueError("files must be a list")
    schemas: dict[str, str | None] = {}
    for index, entry in enumerate(files):
        if not isinstance(entry, dict):
            raise ValueError(f"files[{index}] must be an object")
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"files[{index}].name must be a non-empty string")
        schema = entry.get("schema")
        if schema is not None and not isinstance(schema, str):
            raise ValueError(f"files[{index}].schema must be a string or null")
        schemas[name] = schema
    return schemas


def _verify_incident_bundle(
    *,
    export_path: Path,
    manifest: dict[str, Any],
    args: argparse.Namespace,
) -> int | None:
    if not zipfile.is_zipfile(export_path):
        if manifest.get("export_type") == "incident_evidence":
            return _workflow_fail(
                INCIDENT_MANIFEST_SCHEMA_INVALID,
                "incident_evidence export payload must be a zip bundle",
            )
        return None

    with zipfile.ZipFile(export_path) as zip_file:
        try:
            bundle_manifest = (
                manifest
                if "manifest_version" in manifest
                else _incident_manifest_from_zip(zip_file)
            )
        except Exception as exc:
            return _workflow_fail(
                INCIDENT_MANIFEST_SCHEMA_INVALID,
                f"could not read incident bundle manifest: {exc}",
            )
        if bundle_manifest is None:
            return None

        manifest_version = bundle_manifest.get("manifest_version")
        if manifest_version == 1:
            return None
        if manifest_version != 2:
            return _workflow_fail(
                INCIDENT_UNKNOWN_MANIFEST_VERSION,
                f"unsupported incident bundle manifest_version={manifest_version!r}",
            )

        try:
            schemas = _manifest_file_schemas(bundle_manifest)
        except ValueError as exc:
            return _workflow_fail(INCIDENT_MANIFEST_SCHEMA_INVALID, str(exc))

        for name, schema in INCIDENT_V2_REQUIRED_FILES.items():
            if schemas.get(name) != schema:
                return _workflow_fail(
                    INCIDENT_MANIFEST_SCHEMA_INVALID,
                    f"{name} manifest schema must be {schema!r}",
                )
            if name not in zip_file.namelist():
                return _workflow_fail(
                    INCIDENT_MANIFEST_SCHEMA_INVALID,
                    f"{name} listed in manifest but missing from zip",
                )
        if "permits.jsonl" not in schemas or "permits.jsonl" not in zip_file.namelist():
            return _workflow_fail(
                INCIDENT_MANIFEST_SCHEMA_INVALID,
                "manifest_version=2 requires permits.jsonl",
            )

        try:
            metadata = strict_json.loads(zip_file.read("incident_metadata.json").decode("utf-8"))
            if not isinstance(metadata, dict):
                raise ValueError("incident_metadata.json must be an object")
            if metadata.get("schema") != "keel.incident_evidence/v1":
                raise ValueError("incident_metadata.json schema must be keel.incident_evidence/v1")
            declarations = _read_jsonl_from_zip(
                zip_file,
                "workflow_declarations.jsonl",
            )
            amendments = _read_jsonl_from_zip(zip_file, "workflow_amendments.jsonl")
            permits = _read_jsonl_from_zip(zip_file, "permits.jsonl")
            _read_jsonl_from_zip(zip_file, "mcp_tool_decisions.jsonl")
        except Exception as exc:
            return _workflow_fail(
                INCIDENT_MANIFEST_SCHEMA_INVALID,
                f"could not read incident bundle jsonl: {exc}",
            )

    index, failure = _verify_workflow_records(
        declarations=declarations,
        amendments=amendments,
        args=args,
        require_declaration_effective_hash=False,
    )
    if failure is not None:
        return failure
    assert index is not None
    snapshot_failure = _verify_permit_workflow_snapshots(
        permits,
        index,
        label="INCIDENT-BUNDLE",
    )
    if snapshot_failure is not None:
        return snapshot_failure
    print("INCIDENT-BUNDLE: VERIFIED")
    print("  manifest_version:    2")
    print(f"  declarations_verified: {len(declarations)}")
    print(f"  amendments_verified:   {len(amendments)}")
    return None


def _verify_export_workflow_extensions(
    *,
    export_data: bytes,
    export_path: Path,
    manifest_path: Path,
    manifest: dict[str, Any],
    args: argparse.Namespace,
) -> int | None:
    export_document = _json_document_or_none(export_data)
    if isinstance(export_document, dict):
        _warn_if_legacy_evidence_schema(export_document.get("schema"))
    if isinstance(export_document, dict) and _is_workflow_evidence_schema(
        export_document.get("schema")
    ):
        _index, failure = _verify_workflow_evidence_document(
            export_document,
            args=args,
            label="WORKFLOW-EVIDENCE",
        )
        return failure

    sibling_failure = _verify_vanta_workflow_extension(
        export_document=export_document,
        export_path=export_path,
        manifest_path=manifest_path,
        manifest=manifest,
        args=args,
    )
    if sibling_failure is not None:
        return sibling_failure

    incident_failure = _verify_incident_bundle(
        export_path=export_path,
        manifest=manifest,
        args=args,
    )
    if incident_failure is not None:
        return incident_failure
    return None


def _fetch_manifest_bytes(url: str) -> bytes:
    """Fetch raw manifest bytes from a URL with a short timeout."""
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.read()


def _validate_manifest_payload(payload: dict[str, Any]) -> int:
    """Validate that ``payload`` looks like a Keel public-key manifest.

    Returns the number of keys when valid; raises ``ValueError`` otherwise. A
    valid manifest is a JSON object with a non-empty ``keys`` list, where each
    entry has at minimum a ``public_key`` (or ``public_key_b64``) string.
    """
    if not isinstance(payload, dict):
        raise ValueError("manifest is not a JSON object")
    keys = payload.get("keys")
    if not isinstance(keys, list) or not keys:
        raise ValueError("manifest has no 'keys' list or it is empty")
    for entry in keys:
        if not isinstance(entry, dict):
            raise ValueError("manifest 'keys' entries must be JSON objects")
        pub = entry.get("public_key")
        pub_b64 = entry.get("public_key_b64")
        if not (isinstance(pub, str) and pub.strip()) and not (
            isinstance(pub_b64, str) and pub_b64.strip()
        ):
            raise ValueError("manifest 'keys' entries must include 'public_key'")
    return len(keys)


def _failure_from_output(stdout: str, stderr: str) -> tuple[str, str]:
    text = f"{stderr}\n{stdout}"
    match = re.search(r"FAILED:\s+([A-Z][A-Z0-9_]+):\s*(.*)", text)
    if match:
        return match.group(1), match.group(2).strip()
    lowered = text.lower()
    if "content hash mismatch" in lowered:
        return "CONTENT_HASH_MISMATCH", "content hash mismatch"
    if "signature verification failed" in lowered:
        return "SIGNATURE_VERIFICATION_FAILED", "signature verification failed"
    if "export manifest is unsigned" in lowered:
        return "MANIFEST_SIGNATURE_MISSING", "export manifest is unsigned"
    if "export is not json" in lowered:
        return "EXPORT_STRUCTURE_INVALID", "export is not JSON"
    match = re.search(r"FAILED:\s*(.*)", text)
    return "VERIFICATION_FAILED", (match.group(1).strip() if match else text.strip())


def _export_artifact_dict(
    *,
    export_path: Path,
    manifest_path: Path,
    export_data: bytes | None = None,
    manifest_data: bytes | None = None,
    artifact_ref: ArtifactRef | None = None,
) -> dict[str, Any]:
    artifact: dict[str, Any] = {
        "kind": "export",
        "manifest_path": str(manifest_path),
        "payload_path": str(export_path),
    }
    if manifest_data is not None:
        artifact["manifest_hash"] = _content_hash(manifest_data)
    if export_data is not None:
        artifact["payload_hash"] = _content_hash(export_data)
    if artifact_ref is not None:
        artifact["artifact_ref"] = _artifact_ref_to_dict(artifact_ref)
    return artifact


_PERMIT_VIEW_CANONICAL_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("permit_id", ("permit_id",)),
    ("decision", ("decision",)),
    ("issued_at", ("issued_at",)),
    ("expires_at", ("expires_at",)),
    ("authorized_action", ("action_name", "operation")),
    ("provider", ("provider",)),
    ("model", ("model",)),
    ("scope", ("project_id",)),
    ("policy", ("policy_id", "reason")),
    ("subject", ("subject_id",)),
    ("account", ("account_id",)),
    # The signed reason code on its own, even when ``policy`` holds the
    # policy id: the human view tells a throttle or a Keel-side failure from
    # a policy denial by it. ``authorization_outcome`` is read when signed.
    ("reason", ("reason",)),
    ("authorization_outcome", ("authorization_outcome",)),
)

_PERMIT_VIEW_V2_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("permit_id", ("id", "permit_id")),
    ("decision", ("decision",)),
    ("issued_at", ("created_at", "issued_at")),
    ("expires_at", ("expires_at",)),
    ("authorized_action", ("action_name", "operation")),
    ("provider", ("resource_provider", "provider")),
    ("model", ("resource_model", "model")),
    ("scope", ("project_id",)),
    ("policy", ("policy_id", "reason")),
    ("subject", ("subject_id",)),
    ("account", ("account_id",)),
    # The signed reason code on its own, even when ``policy`` holds the
    # policy id: the human view tells a throttle or a Keel-side failure from
    # a policy denial by it. ``authorization_outcome`` is read when signed.
    ("reason", ("reason",)),
    ("authorization_outcome", ("authorization_outcome",)),
)

_PERMIT_V2_SLOT_CLAIMS: tuple[str, ...] = (
    "permit.operator_approval.v1",
    "permit.operator_approval.v2",
    "permit.operator_approved.v1",
    "permit.counter_signature.v1",
    "permit.counter_signature.v2",
    "permit.counter_signed.v1",
    "permit.audit_attestation.v1",
    "permit.audit_attestation.v2",
    "permit.audit_attested.v1",
)


def _permit_view_fields(
    source: dict[str, Any],
    mapping: tuple[tuple[str, tuple[str, ...]], ...],
) -> dict[str, Any]:
    view: dict[str, Any] = {}
    for key, names in mapping:
        for name in names:
            value = source.get(name)
            if isinstance(value, bool):
                continue
            if isinstance(value, str) and value:
                view[key] = value
                break
            if isinstance(value, (int, float)):
                view[key] = value
                break
    return view


def _standing_approval_permit_view(document: Any) -> dict[str, Any] | None:
    """Coverage view for a permit whose signed reason is standing-approval coverage.

    Call only after ``permit.decision.v1`` is ``supported`` for ``document``:
    that claim already validated the receipt block against the signed binding,
    so a failure here means the inputs changed and nothing is projected.
    """

    if not isinstance(document, dict):
        return None
    evidence, _ = _find_permit_decision_evidence(document)
    canonical = evidence.get("canonical_payload") if isinstance(evidence, dict) else None
    if not isinstance(canonical, dict) or not _standing_approval.is_covered_reason(
        canonical.get("reason")
    ):
        return None
    try:
        receipt = _standing_approval.check_against_signed(canonical, document)
    except _standing_approval.StandingApprovalError:
        return None
    return _standing_approval.coverage_view(canonical, receipt)


def _permit_decision_context_view(canonical: Mapping[str, Any]) -> dict[str, Any]:
    """The signed decision context of a verified binding, or the statement that none was recorded.

    v10 (and v11, unless it signs null) signs a permit-decision-context-v2 block at the top level. An older binding may carry a v1
    block in its constraints (validated when the binding was checked). A valid binding with neither
    is legacy: its context was not recorded, and nothing is inferred or added.
    """

    from .decision_context import NOT_RECORDED, present_context, present_context_v2, valid_context_v2

    context = canonical.get("decision_context")
    if canonical.get("binding_version") in FIXED_FIELD_BINDING_VERSIONS and valid_context_v2(context, mode="online"):
        return {"status": "recorded", "version": "keel.permit_decision_context.v2", "mode": "online",
                "statement": present_context_v2(context)}
    constraints = canonical.get("constraints")
    legacy = constraints.get("decision_context") if isinstance(constraints, dict) else None
    if isinstance(legacy, dict):
        return {"status": "recorded", "version": "keel.permit_decision_context.v1", "mode": legacy.get("mode"),
                "statement": [present_context(legacy)]}
    return {"status": "not_recorded", "statement": [NOT_RECORDED]}


def _attach_permit_view(
    artifact: dict[str, Any],
    claims: list[ClaimVerdict],
    export_document: Any,
) -> None:
    """Surface a permit's VERIFIED signed fields into ``artifact["permit"]``.

    Populated only when the signature over those fields verified (the relevant
    claim is ``supported``), so the human report never shows permit identity or
    action fields the verifier did not actually authenticate. Purely additive to
    the artifact dict; it does not affect any verdict, exit code, or claim.
    """
    if not isinstance(export_document, dict):
        return
    verdicts = {claim.name: claim.aggregate_verdict for claim in claims}

    if verdicts.get(PERMIT_DECISION_CLAIM_NAME) == "supported":
        evidence, _ = _find_permit_decision_evidence(export_document)
        canonical = evidence.get("canonical_payload") if isinstance(evidence, dict) else None
        if isinstance(canonical, dict):
            view = _permit_view_fields(canonical, _PERMIT_VIEW_CANONICAL_FIELDS)
            if view:
                coverage = _standing_approval_permit_view(export_document)
                if coverage is not None:
                    view["standing_approval"] = coverage
                view["decision_context"] = _permit_decision_context_view(canonical)
                basis_block = _classification_basis.block_from_constraints(
                    canonical.get("constraints")
                )
                if basis_block is not None:
                    try:
                        view["classification_basis"] = _classification_basis.adjudicate(
                            basis_block
                        ).as_dict()
                    except _classification_basis.ClassificationBasisError:
                        pass
                artifact["permit"] = view
                return

    if any(verdicts.get(name) == "supported" for name in _PERMIT_V2_SLOT_CLAIMS):
        view = _permit_view_fields(export_document, _PERMIT_VIEW_V2_FIELDS)
        if view:
            artifact["permit"] = view


def _export_report(
    *,
    ok: bool,
    exit_code: int,
    artifact: dict[str, Any],
    claims: list[ClaimVerdict],
    semantics: ResolvedSemantics | None = None,
    error: str | None = None,
    diagnostics: list[str] | None = None,
    requested_claims: Collection[str] = (),
) -> VerificationReport:
    claims, ok, enforced_exit_code, error = _enforce_required_claims(
        claims=claims,
        semantics=semantics,
        ok=ok,
        exit_code=exit_code,
        error=error,
        subject_type="claim_set_requirement",
        subject_id=artifact.get("manifest_path"),
        evidence=["manifest.claim_set"],
    )
    if enforced_exit_code is not None:
        exit_code = enforced_exit_code
    # A claim the caller explicitly asked for (for example with --walk-events
    # or --verify-closure) is part of what "ok" asserts: if it is required and
    # not supported, the verification as a whole did not succeed.
    unsupported_requested = sorted(
        {
            claim.name
            for claim in claims
            if claim.name in requested_claims
            and claim.required
            and claim.aggregate_verdict != verdict_value("supported")
        }
    )
    # A disproved claim fails the run even when nobody asked for it: the
    # evidence contradicts itself, whatever else about it checks out.
    disproved = [
        claim for claim in claims if claim.aggregate_verdict == verdict_value("disproved")
    ]
    if disproved:
        ok = False
        if exit_code == 0:
            exit_code = 1
        if error is None:
            first = disproved[0]
            error = f"{first.reason_code or first.name}: {first.message or 'claim disproved'}"
    if unsupported_requested:
        ok = False
        if exit_code == 0:
            exit_code = 1
        if error is None:
            error = "requested claims not supported: " + ", ".join(unsupported_requested)
    return VerificationReport(
        ok=ok,
        exit_code=exit_code,
        artifact=artifact,
        claims=claims,
        error=error,
        diagnostics=_report_diagnostics(diagnostics, semantics),
        semantics=semantics.report_semantics() if semantics is not None else legacy_semantics(),
    )


MANIFEST_COMMITMENT_VERSION = "keel.export_manifest_commitment.v1"


def _export_signed_details(
    export_data: bytes, manifest: Mapping[str, Any], *, trusted_pub: str
) -> SignedDetails:
    """Whether Keel signed the manifest's own fields, and whether they describe this export.

    ``manifest.signature`` covers ``content_hash`` only. ``claim_set`` decides
    which checks run, and the project, dates and labels say what the export is
    about, so they need a signature of their own.
    """

    ambiguity = _export_json_ambiguity(export_data)
    if ambiguity is not None:
        return SignedDetails("unsupported", ambiguity, reason_code="EXPORT_JSON_AMBIGUOUS")
    details = check_export_envelope(manifest, public_key=trusted_pub, verify=_verify_ed25519)
    if details.status == "disproved":
        return details
    if details.status == "unauthenticated" and _export_must_have_envelope(
        _json_or_none(export_data)
    ):
        return SignedDetails(
            "disproved",
            "the manifest has no envelope_signature, but Keel signs one for every compliance "
            "export of this date: it was removed, so the manifest's fields cannot be trusted",
            reason_code="MANIFEST_ENVELOPE_SIGNATURE_REMOVED",
        )
    return _manifest_commitment_problem(export_data, manifest) or details


def _manifest_commitment_problem(
    export_data: bytes, manifest: Mapping[str, Any], *, unsigned: bool = False
) -> SignedDetails | None:
    """Why a manifest is not the one its signed export says it must have, or None.

    An export can state, in its own signed bytes, that its manifest is signed
    too, in which format, and which export it describes. An export that states
    nothing is an older one, or in a format with no place for the statement.
    ``unsigned`` says that no signature of this manifest was checked.
    """

    try:
        document = _load_export_json_document(export_data)
    except Exception:
        return None
    if not isinstance(document, dict) or "manifest_commitment" not in document:
        return None
    commitment = document["manifest_commitment"]
    version = commitment.get("version") if isinstance(commitment, dict) else None
    if isinstance(version, str) and version != MANIFEST_COMMITMENT_VERSION:
        return SignedDetails(
            "unsupported",
            f"this verifier does not read manifest commitment format {version!r}, so the "
            "manifest was not checked against the export; use a newer keel-verifier",
            reason_code="MANIFEST_COMMITMENT_VERSION_UNSUPPORTED",
        )
    identity = commitment.get("manifest_identity") if isinstance(commitment, dict) else None
    if (
        version is None
        or commitment.get("envelope_required") is not True
        or not isinstance(commitment.get("envelope_version"), str)
        or not isinstance(identity, dict)
    ):
        problem = "the signed export's manifest_commitment is malformed"
    elif unsigned or not manifest.get("envelope_signature"):
        problem = "the export says its manifest is signed, but this manifest is not"
    elif manifest.get("envelope_version") != commitment["envelope_version"]:
        problem = "the manifest's envelope_version is not the one the signed export names"
    else:
        # A member that the manifest lacks must be null in the commitment.
        different = sorted(k for k, value in identity.items() if manifest.get(k) != value)
        if not different:
            return None
        problem = f"the manifest does not describe this export: {', '.join(different)} differ"
    return SignedDetails("disproved", problem, reason_code="MANIFEST_COMMITMENT_MISMATCH")


def _export_integrity_claim(
    *,
    export_path: Path,
    manifest_path: Path,
    content_verdict: str,
    signature_verdict: str,
    reason_code: str,
    message: str,
    signature_message: str | None = None,
) -> ClaimVerdict:
    return ClaimVerdict(
        name="export.integrity.v1",
        subjects=[
            _subject(
                subject_type="payload_content_hash",
                subject_id=export_path.name,
                verdict=content_verdict,
                reason_code=(
                    "CONTENT_HASH_MATCH" if content_verdict == "supported" else reason_code
                ),
                message=(
                    "export bytes match manifest content_hash"
                    if content_verdict == "supported"
                    else message
                ),
                evidence=["manifest.content_hash", str(export_path)],
            ),
            _subject(
                subject_type="manifest_signature",
                subject_id=manifest_path.name,
                verdict=signature_verdict,
                reason_code=reason_code,
                message=signature_message or message,
                evidence=["manifest.signature", "manifest.public_key", "manifest.key_id"],
            ),
        ],
        reason_code=reason_code,
        message=message,
        evidence=["manifest.content_hash", "manifest.signature", str(export_path)],
    )


UNSIGNED_MANIFEST_MESSAGE = (
    "MANIFEST_SIGNATURE_MISSING: the manifest is unsigned. The export matches the hash "
    "in the manifest, but nothing shows that Keel produced either file"
)


def _hold_back_unproven_success(report: VerificationReport) -> VerificationReport:
    """Turn a success that rests on nothing Keel signed into exit code 2.

    That is an unsigned manifest, or a key list nothing vouches for. Every
    caller of ``verify_export_structured`` gets this, whatever it prints.
    """

    if not report.ok:
        return report
    mismatch = next(
        (
            claim
            for claim in report.claims
            if claim.name == "export.scope_identity.v1"
            and claim.aggregate_verdict == verdict_value("disproved")
        ),
        None,
    )
    if mismatch is not None:
        return replace(report, ok=False, exit_code=1, error=mismatch.message)
    reasons: list[str] = []
    if _UNAUTHENTICATED_KEY_LIST.get():
        reasons.append(f"KEY_LIST_UNAUTHENTICATED: {UNAUTHENTICATED_KEY_LIST_WARNING}")
    if report.artifact.get("manifest_signature") == "missing":
        reasons.append(UNSIGNED_MANIFEST_MESSAGE)
    if not reasons:
        return report
    artifact = dict(report.artifact)
    if artifact.get("evidence_verdict") == "VERIFIED":
        artifact["evidence_verdict"] = "INCOMPLETE"
        artifact["reason_code"] = reasons[0].partition(":")[0]
    return replace(
        report,
        ok=False,
        exit_code=EXIT_NOT_PROVEN,
        artifact=artifact,
        error=". ".join(reasons),
        diagnostics=[*report.diagnostics, *reasons],
    )


def _payload_record_count(export_data: bytes) -> int | None:
    try:
        document = _load_export_json_document(export_data)
    except Exception:
        return None
    if not isinstance(document, dict):
        return None
    records = document.get("records")
    if isinstance(records, list):
        return len(records)
    return None


def _evaluate_export_scope_identity(
    *,
    manifest: dict[str, Any],
    export_data: bytes,
    metadata_signed: bool = False,
) -> ClaimVerdict | None:
    identity_fields = (
        "export_id",
        "project_id",
        "export_type",
        "format",
        "compressed",
        "record_count",
    )
    if not any(field in manifest for field in identity_fields):
        return None
    missing = [field for field in identity_fields if field not in manifest]
    if missing:
        return _single_subject_claim(
            "export.scope_identity.v1",
            subject_type="manifest_identity",
            subject_id=str(manifest.get("export_id") or "<unknown>"),
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_IDENTITY_INCOMPLETE",
            message=f"manifest identity fields missing: {', '.join(missing)}",
            evidence=["manifest"],
            required=False,
        )

    record_count = _payload_record_count(export_data)
    if record_count is None:
        return _single_subject_claim(
            "export.scope_identity.v1",
            subject_type="manifest_identity",
            subject_id=str(manifest.get("export_id") or "<unknown>"),
            verdict="unverifiable_scope",
            reason_code="EXPORT_SCOPE_IDENTITY_UNVERIFIABLE",
            message="export payload shape does not expose a verifiable record_count",
            evidence=["manifest", "export.records"],
            required=False,
        )
    if record_count != manifest.get("record_count"):
        return _single_subject_claim(
            "export.scope_identity.v1",
            subject_type="manifest_identity",
            subject_id=str(manifest.get("export_id") or "<unknown>"),
            verdict="disproved",
            reason_code="EXPORT_SCOPE_RECORD_COUNT_MISMATCH",
            message=(
                f"manifest record_count={manifest.get('record_count')} "
                f"does not match payload records={record_count}"
            ),
            evidence=["manifest.record_count", "export.records"],
        )

    try:
        document = _load_export_json_document(export_data)
    except Exception:
        document = None
    project_id = document.get("project_id") if isinstance(document, dict) else None
    if (
        isinstance(manifest.get("project_id"), str)
        and isinstance(project_id, str)
        and manifest["project_id"] != project_id
    ):
        return _single_subject_claim(
            "export.scope_identity.v1",
            subject_type="manifest_identity",
            subject_id=str(manifest.get("export_id") or "<unknown>"),
            verdict="disproved",
            reason_code="EXPORT_SCOPE_PROJECT_ID_MISMATCH",
            message="manifest project_id does not match payload project_id",
            evidence=["manifest.project_id", "export.project_id"],
        )
    if not metadata_signed and not isinstance(project_id, str):
        return _single_subject_claim(
            "export.scope_identity.v1",
            subject_type="manifest_identity",
            subject_id=str(manifest.get("export_id") or "<unknown>"),
            verdict="insufficient_evidence",
            reason_code="EXPORT_SCOPE_PROJECT_ID_UNCONFIRMED",
            message=(
                "the manifest names a project but nothing signed confirms it: the "
                "export payload has no project_id and the manifest fields are not signed"
            ),
            evidence=["manifest.project_id", "export.project_id"],
            required=False,
        )

    return _single_subject_claim(
        "export.scope_identity.v1",
        subject_type="manifest_identity",
        subject_id=str(manifest.get("export_id") or "<unknown>"),
        verdict="supported",
        reason_code="EXPORT_SCOPE_IDENTITY_SUPPORTED",
        # The claim compares the manifest with the payload. Whether Keel signed
        # these fields is artifact.manifest_details.
        message="manifest identity fields match the export payload shape"
        + ("" if metadata_signed else "; Keel did not sign them"),
        evidence=["manifest", "export.records"],
        required=False,
    )


# From here on every compliance export Keel issues has an envelope signature.
# Keel's service has signed them since 2026-11-06, and the release that was
# deployed on 2026-12-24 does.
EXPORT_ENVELOPE_REQUIRED_FROM = datetime(2026, 12, 25, tzinfo=timezone.utc)


def _export_signed_date(export_data: bytes, manifest: Mapping[str, Any]) -> datetime | None:
    """When the export says it was made; its own signed bytes come first."""

    document = _json_or_none(export_data)
    generated_at = document.get("generated_at") if isinstance(document, dict) else None
    return _parse_iso_or_none(generated_at) or _parse_iso_or_none(manifest.get("signed_at"))


def _export_must_have_envelope(document: Any) -> bool:
    """Whether the signed export bytes themselves say an envelope was issued.

    Reads the export document, which ``manifest.signature`` covers, and never
    the manifest: whoever removed the envelope can edit that too.
    """

    if not isinstance(document, dict):
        return False
    artifact_ref = document.get("artifact_ref")
    generated_at = _parse_iso_or_none(document.get("generated_at"))
    return (
        isinstance(artifact_ref, dict)
        and artifact_ref.get("type") == "compliance_export"
        and generated_at is not None
        and generated_at >= EXPORT_ENVELOPE_REQUIRED_FROM
    )


SCOPE_FAITHFULNESS_VERSION = "keel.export_scope_faithfulness.v1"
SCOPE_STATE_SIDECAR_VERSION = "checkpoint_scope_state.v1"
SCOPE_DECLARATION_VERSION = "keel.scope_declaration.v1"
PRESENTATION_POLICY_VERSION = "keel.presentation_policy.v1"
SCOPE_EMPTY_TREE_HASH = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SCOPE_STATE_SIDECAR_FILE = "checkpoint-scope-state-v1.json"
SCOPE_SUPPORTED_PREDICATE_KINDS = {
    "project_id",
    "permit_id",
    "request_id",
    "event_type",
    "category",
    "severity",
    "decision_type",
    "policy_id",
    "provider",
    "sequence_number",
    "created_at",
    "occurred_at",
    "section",
    "export_type",
}
SCOPE_RESERVED_PREDICATE_KINDS = {
    "subject_id",
    "model",
    "requested_by",
    "incident_id",
}
SCOPE_ALLOWED_RESERVED_NAMESPACES = {"non_membership_profile"}
_SCOPE_RECORD_FIELDS = {
    "event_id",
    "event_type",
    "chain_scope",
    "sequence_number",
    "record_hash",
    "prev_hash",
    "created_at",
    "chain_format_version",
}
_SCOPE_RECORD_PAYLOAD_FALLBACK_FIELDS = {
    "project_id",
    "permit_id",
    "resource_type",
    "resource_id",
    "outcome",
    "severity",
    "category",
    "occurred_at",
    "request_id",
    "policy_id",
    "provider",
    "section",
    "export_type",
}


@dataclass(frozen=True)
class ScopeClaimResult:
    claim: ClaimVerdict
    sidecar: dict[str, Any] | None = None
    sidecar_bytes: bytes | None = None


def _scope_claim(
    name: str,
    *,
    subject_type: str,
    subject_id: str | None,
    verdict: str,
    reason_code: str,
    message: str,
    evidence: list[str] | None = None,
    subjects: list[VerdictSubject] | None = None,
) -> ClaimVerdict:
    if subjects is not None:
        return ClaimVerdict(
            name=name,
            subjects=subjects,
            verdict=verdict,
            reason_code=reason_code,
            message=message,
            evidence=list(evidence or []),
        )
    return _single_subject_claim(
        name,
        subject_type=subject_type,
        subject_id=subject_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence or [],
    )


def _scope_state_claim(
    *,
    sidecar: dict[str, Any] | None,
    verdict: str,
    reason_code: str,
    message: str,
    evidence: list[str] | None = None,
) -> ClaimVerdict:
    sidecar_id = None
    if isinstance(sidecar, dict):
        value = sidecar.get("scope_state_id")
        sidecar_id = value if isinstance(value, str) else None
    return _scope_claim(
        "checkpoint.scope_state.v1",
        subject_type="checkpoint_scope_state",
        subject_id=sidecar_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence or ["checkpoint_scope_state"],
    )


def _key_status_completeness_claim(
    *,
    subject: Mapping[str, Any] | None,
    verdict: str,
    reason_code: str,
    message: str,
    evidence: list[str] | None = None,
) -> ClaimVerdict:
    subject_id = None
    if isinstance(subject, Mapping):
        parts = [
            subject.get("account_id"),
            subject.get("key_scope"),
            subject.get("key_id"),
        ]
        if all(isinstance(part, str) and part for part in parts):
            subject_id = ":".join(str(part) for part in parts)
    return _scope_claim(
        KEY_STATUS_COMPLETENESS_CLAIM_NAME,
        subject_type="key_status",
        subject_id=subject_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence or ["key_status_manifest", "checkpoint_scope_state"],
    )


def _export_scope_claim(
    *,
    segment_id: str | None,
    verdict: str,
    reason_code: str,
    message: str,
    evidence: list[str] | None = None,
) -> ClaimVerdict:
    return _scope_claim(
        "export.scope_faithfulness.v1",
        subject_type="scope_faithfulness_segment",
        subject_id=segment_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence or ["export.scope_faithfulness"],
    )


def _load_bundled_semantic(relative_path: str) -> dict[str, Any]:
    path = Path(relative_path)
    raw = resources.files("keel_verifier").joinpath("data", *path.parts).read_bytes()
    value = strict_json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{relative_path} must be a JSON object")
    return value


def _scope_merkle_semantic() -> dict[str, Any]:
    return _load_bundled_semantic("semantics/scope_state/merkle_v1.json")


def _lookup_hierarchy_from_merkle_semantic() -> dict[str, list[tuple[str, str | None]]]:
    semantic = _scope_merkle_semantic()
    body = semantic.get("body")
    raw = body.get("predicate_field_lookup_hierarchy") if isinstance(body, dict) else None
    if not isinstance(raw, list):
        raise ValueError("keel.scope_state.merkle.v1 has no predicate lookup hierarchy")
    hierarchy: dict[str, list[tuple[str, str | None]]] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        kind = item.get("kind")
        text = item.get("ordered_lookup_chain")
        if not isinstance(kind, str) or not isinstance(text, str):
            continue
        paths: list[tuple[str, str | None]] = []
        for segment in text.split("; "):
            match = re.match(r"\d+\. `([^`]+)`(?: when `([^`]+)`)?$", segment)
            if match is None:
                raise ValueError(f"cannot parse lookup segment {segment!r}")
            paths.append((match.group(1), match.group(2)))
        hierarchy[kind] = paths
    return hierarchy


def _get_entry_path(entry: dict[str, Any], path: str) -> Any:
    if not path.startswith("entry."):
        return None
    current: Any = entry
    for part in path.removeprefix("entry.").split("."):
        if not isinstance(current, dict):
            return None
        if part not in current:
            if part == "payload_json" and isinstance(current.get("payload"), dict):
                current = current["payload"]
                continue
            return None
        current = current[part]
    return current


def _lookup_condition_matches(entry: dict[str, Any], condition: str | None) -> bool:
    if condition is None:
        return True
    if condition == 'entry.resource_type == "permit"':
        return _get_entry_path(entry, "entry.resource_type") == "permit"
    return False


def _resolve_scope_predicate_value(entry: dict[str, Any], kind: str) -> Any:
    hierarchy = _lookup_hierarchy_from_merkle_semantic()
    for path, condition in hierarchy.get(kind, []):
        if not _lookup_condition_matches(entry, condition):
            continue
        value = _get_entry_path(entry, path)
        if isinstance(value, (str, int, float, bool)) and not isinstance(value, bool):
            return value
        if isinstance(value, bool):
            return value
    return None


def _scope_timestamp_in_half_open_range(actual: Any, range_value: dict[str, Any]) -> bool:
    actual_time = _parse_iso_or_none(str(actual))
    lower = _parse_iso_or_none(str(range_value["gte"]))
    upper = _parse_iso_or_none(str(range_value["lt"]))
    if actual_time is None or lower is None or upper is None:
        return False
    return lower <= actual_time < upper


def _predicate_hash(predicate: dict[str, Any]) -> str:
    return _prefixed_sha256(_canonical_json_bytes(predicate))


def _validate_scope_predicate(
    predicate: Any,
    *,
    sidecar_context: bool = False,
) -> tuple[str | None, str | None]:
    if not isinstance(predicate, dict):
        return "EXPORT_SCOPE_PREDICATE_MALFORMED", "predicate must be an object"
    required = {"version", "operator", "equals", "ranges"}
    if set(predicate.keys()) != required:
        return (
            "EXPORT_SCOPE_PREDICATE_MALFORMED",
            "predicate must contain version, operator, equals, and ranges",
        )
    if predicate.get("version") != SCOPE_PREDICATE_VERSION:
        return "EXPORT_SCOPE_PREDICATE_UNSUPPORTED", "predicate grammar version is unsupported"
    if predicate.get("operator") != "and":
        return "EXPORT_SCOPE_PREDICATE_UNSUPPORTED", "predicate operator is unsupported"
    equals = predicate.get("equals")
    ranges = predicate.get("ranges")
    if not isinstance(equals, dict) or not isinstance(ranges, dict):
        return "EXPORT_SCOPE_PREDICATE_MALFORMED", "predicate equals and ranges must be objects"
    for kind, value in equals.items():
        if kind in SCOPE_RESERVED_PREDICATE_KINDS or kind not in SCOPE_SUPPORTED_PREDICATE_KINDS:
            return "EXPORT_SCOPE_PREDICATE_UNSUPPORTED", f"predicate kind {kind!r} is unsupported"
        if kind in {"sequence_number", "created_at", "occurred_at"}:
            return "EXPORT_SCOPE_PREDICATE_MALFORMED", f"predicate kind {kind!r} must use ranges"
        if isinstance(value, (dict, list)):
            return (
                "EXPORT_SCOPE_PREDICATE_MALFORMED",
                f"predicate equals value for {kind!r} must be scalar",
            )
    for kind, value in ranges.items():
        if kind in SCOPE_RESERVED_PREDICATE_KINDS or kind not in SCOPE_SUPPORTED_PREDICATE_KINDS:
            return (
                "EXPORT_SCOPE_PREDICATE_UNSUPPORTED",
                f"predicate range kind {kind!r} is unsupported",
            )
        if kind not in {"sequence_number", "created_at", "occurred_at"}:
            return "EXPORT_SCOPE_PREDICATE_MALFORMED", f"predicate kind {kind!r} must use equals"
        if not isinstance(value, dict):
            return (
                "EXPORT_SCOPE_PREDICATE_MALFORMED",
                f"predicate range for {kind!r} must be an object",
            )
        if kind == "sequence_number":
            if (
                set(value.keys()) != {"gte", "lte"}
                or not _is_nonbool_int(value.get("gte"))
                or not _is_nonbool_int(value.get("lte"))
            ):
                return (
                    "EXPORT_SCOPE_PREDICATE_MALFORMED",
                    "sequence_number range must contain integer gte and lte",
                )
            if int(value["gte"]) > int(value["lte"]):
                return "EXPORT_SCOPE_PREDICATE_MALFORMED", "sequence_number range has gte after lte"
        else:
            if (
                set(value.keys()) != {"gte", "lt"}
                or not isinstance(value.get("gte"), str)
                or not isinstance(value.get("lt"), str)
            ):
                return (
                    "EXPORT_SCOPE_PREDICATE_MALFORMED",
                    f"{kind} range must contain timestamp gte and lt",
                )
            if _parse_iso_or_none(value["gte"]) is None or _parse_iso_or_none(value["lt"]) is None:
                return "EXPORT_SCOPE_PREDICATE_MALFORMED", f"{kind} range timestamps are invalid"
    if sidecar_context:
        return None, None
    return None, None


def _scope_predicate_matches(entry: dict[str, Any], predicate: dict[str, Any]) -> bool:
    for kind, expected in predicate["equals"].items():
        actual = _resolve_scope_predicate_value(entry, kind)
        if actual != expected:
            return False
    for kind, range_value in predicate["ranges"].items():
        actual = _resolve_scope_predicate_value(entry, kind)
        if actual is None:
            return False
        if kind == "sequence_number":
            try:
                actual_int = int(actual)
            except (TypeError, ValueError):
                return False
            if actual_int < int(range_value["gte"]) or actual_int > int(range_value["lte"]):
                return False
            continue
        if not _scope_timestamp_in_half_open_range(actual, range_value):
            return False
    return True


def _scope_merkle_root(
    disclosure_records: list[dict[str, Any]],
    predicate_value_hash: str,
) -> str:
    if not disclosure_records:
        return SCOPE_EMPTY_TREE_HASH
    leaves: list[bytes] = []
    for record in sorted(
        disclosure_records,
        key=lambda item: (
            int(item["sequence_number"]),
            str(item["event_id"]),
            str(item["record_hash"]),
        ),
    ):
        leaf_object = {
            "canonical_predicate_value_hash": predicate_value_hash,
            "event_id": record["event_id"],
            "record_hash": record["record_hash"],
            "sequence_number": record["sequence_number"],
        }
        leaves.append(hashlib.sha256(b"\x00" + _canonical_json_bytes(leaf_object)).digest())

    def merkle_hash(nodes: list[bytes]) -> bytes:
        if len(nodes) == 1:
            return nodes[0]
        split = 1 << ((len(nodes) - 1).bit_length() - 1)
        left = merkle_hash(nodes[:split])
        right = merkle_hash(nodes[split:])
        return hashlib.sha256(b"\x01" + left + right).digest()

    return f"sha256:{merkle_hash(leaves).hex()}"


def _scope_sidecar_signed_bytes(sidecar: dict[str, Any]) -> bytes:
    signed = strict_json.loads(_canonical_json(sidecar))
    del signed["signature"]["signature"]
    return _canonical_json_bytes(signed)


def _scope_sidecar_schema_error(sidecar: Any) -> str | None:
    if not _exact_keys(
        sidecar,
        {
            "artifact_type",
            "version",
            "scope_state_id",
            "checkpoint_id",
            "chain_scope",
            "predicate_grammar_version",
            "predicate_basis",
            "commitment_profile",
            "scope_commitments",
            "tree_size",
            "signed_at",
            "signature",
            "trust_root_reference",
        },
    ):
        return "sidecar top-level fields do not match checkpoint_scope_state.v1"
    if sidecar.get("artifact_type") != "checkpoint_scope_state":
        return "artifact_type must be checkpoint_scope_state"
    if sidecar.get("version") != SCOPE_STATE_SIDECAR_VERSION:
        return "version must be checkpoint_scope_state.v1"
    for field in (
        "scope_state_id",
        "checkpoint_id",
        "chain_scope",
        "predicate_grammar_version",
        "commitment_profile",
        "signed_at",
    ):
        if not _is_nonempty_str(sidecar.get(field)):
            return f"{field} must be a non-empty string"
    if not _is_nonbool_int(sidecar.get("tree_size")) or int(sidecar["tree_size"]) < 0:
        return "tree_size must be a non-negative integer"

    basis = sidecar.get("predicate_basis")
    if not _exact_keys(
        basis, {"canonicalization_profile", "supported_predicate_kinds", "reserved_namespaces"}
    ):
        return "predicate_basis must contain canonicalization_profile, supported_predicate_kinds, and reserved_namespaces"
    if basis.get("canonicalization_profile") != "keel.canonical_json.payload.v1":
        return "predicate_basis canonicalization_profile is unsupported"
    supported = basis.get("supported_predicate_kinds")
    if not isinstance(supported, list) or len(set(supported)) != len(supported):
        return "supported_predicate_kinds must be a unique array"
    if any(
        not isinstance(kind, str) or kind not in SCOPE_SUPPORTED_PREDICATE_KINDS
        for kind in supported
    ):
        return "supported_predicate_kinds contains an unsupported kind"
    reserved = basis.get("reserved_namespaces")
    if (
        not isinstance(reserved, list)
        or len(set(reserved)) != len(reserved)
        or any(
            not isinstance(item, str)
            or not (item.startswith("keel.") or item in SCOPE_ALLOWED_RESERVED_NAMESPACES)
            for item in reserved
        )
    ):
        return "reserved_namespaces must be unique supported namespace strings"

    signature = sidecar.get("signature")
    if not isinstance(signature, dict) or not _exact_keys(
        {k: v for k, v in signature.items() if k != _signature_message.SIGNATURE_MESSAGE_FIELD},
        {"algorithm", "key_id", "signature"},
    ):
        return "signature block must contain algorithm, key_id, and signature"
    if signature.get("algorithm") != "Ed25519":
        return "signature algorithm must be Ed25519"
    if not _is_nonempty_str(signature.get("key_id")):
        return "signature.key_id must be a non-empty string"
    if not _is_nonempty_str(signature.get("signature")) or not str(
        signature["signature"]
    ).startswith("ed25519:"):
        return "signature.signature must be ed25519:<base64>"

    trust = sidecar.get("trust_root_reference")
    if not _exact_keys(trust, {"manifest_version", "purpose", "key_id"}):
        return "trust_root_reference must contain manifest_version, purpose, and key_id"
    if trust.get("manifest_version") != "keel.public_key_manifest.v1":
        return "trust_root_reference.manifest_version is unsupported"
    if trust.get("purpose") not in {"scope_state", "integrity_checkpoint"}:
        return "trust_root_reference.purpose is unsupported"
    if not _is_nonempty_str(trust.get("key_id")):
        return "trust_root_reference.key_id must be a non-empty string"

    commitments = sidecar.get("scope_commitments")
    if not isinstance(commitments, list) or not commitments:
        return "scope_commitments must be a non-empty array"
    for index, commitment in enumerate(commitments):
        if not _exact_keys(
            commitment,
            {
                "predicate_value",
                "predicate_value_hash",
                "first_matching_sequence",
                "last_matching_sequence",
                "matching_count",
                "membership_root_hash",
            },
        ):
            return f"scope_commitments[{index}] fields do not match v1"
        if not _is_hash(commitment.get("predicate_value_hash")):
            return f"scope_commitments[{index}].predicate_value_hash must be sha256:<hex>"
        if not _is_hash(commitment.get("membership_root_hash")):
            return f"scope_commitments[{index}].membership_root_hash must be sha256:<hex>"
        count = commitment.get("matching_count")
        if not _is_nonbool_int(count) or int(count) < 0:
            return f"scope_commitments[{index}].matching_count must be a non-negative integer"
        for field in ("first_matching_sequence", "last_matching_sequence"):
            value = commitment.get(field)
            if value is not None and (not _is_nonbool_int(value) or int(value) < 1):
                return f"scope_commitments[{index}].{field} must be a positive integer or null"
        predicate_error, _message = _validate_scope_predicate(
            commitment.get("predicate_value"),
            sidecar_context=True,
        )
        if predicate_error == "EXPORT_SCOPE_PREDICATE_MALFORMED":
            return f"scope_commitments[{index}].predicate_value is malformed"
    return None


def _resolve_scope_trust_key(
    *,
    key_id: str,
    purpose: str,
    signing_time: datetime | None,
    key_manifest_source: str | None,
) -> tuple[str | None, str | None, str | None]:
    source = key_manifest_source or _pinned_key_manifest_source()
    if source is None:
        return None, None, "CHECKPOINT_SCOPE_STATE_KEY_UNRESOLVED"
    try:
        entries = _load_key_manifest(source)
    except Exception:
        return None, None, "CHECKPOINT_SCOPE_STATE_KEY_UNRESOLVED"
    purpose_entries = [entry for entry in entries if entry.get("purpose") == purpose]
    matches = [entry for entry in purpose_entries if entry.get("key_id") == key_id]
    if not matches:
        return None, None, "CHECKPOINT_SCOPE_STATE_KEY_UNRESOLVED"
    if _key_withdrawn(matches, purpose):
        return None, None, "CHECKPOINT_SCOPE_STATE_KEY_NOT_ACTIVE"
    if signing_time is not None:
        active = _filter_by_active_window(matches, signing_time)
        if not active:
            return None, None, "CHECKPOINT_SCOPE_STATE_KEY_NOT_ACTIVE"
        matches = active
    # A key the manifest marks revoked or compromised is not active.
    matches = [
        entry for entry in matches if _key_entry_trusted_at(entry, purpose, signing_time)
    ]
    if not matches:
        return None, None, "CHECKPOINT_SCOPE_STATE_KEY_NOT_ACTIVE"
    if len(matches) != 1:
        return None, None, "CHECKPOINT_SCOPE_STATE_KEY_UNRESOLVED"
    pub = matches[0].get("public_key")
    if not isinstance(pub, str):
        return None, None, "CHECKPOINT_SCOPE_STATE_KEY_UNRESOLVED"
    return pub, f"key manifest ({source}) purpose={purpose!r} key_id={key_id!r}", None


def _verify_checkpoint_for_scope_state(
    *,
    sidecar: dict[str, Any],
    checkpoint: dict[str, Any] | None,
    key_manifest_source: str | None,
    semantics_dispatch: SemanticsDispatch | None,
) -> tuple[str | None, str | None]:
    if checkpoint is None:
        return (
            "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISSING",
            "referenced checkpoint artifact is absent",
        )
    if not isinstance(checkpoint, dict):
        return (
            "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISMATCH",
            "checkpoint artifact must be a JSON object",
        )
    if checkpoint.get("checkpoint_id") != sidecar.get("checkpoint_id"):
        return (
            "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISMATCH",
            "sidecar checkpoint_id does not match checkpoint artifact",
        )
    chain_heads = checkpoint.get("chain_heads")
    if not isinstance(chain_heads, dict):
        return (
            "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISMATCH",
            "checkpoint chain_heads are missing or malformed",
        )
    composite = checkpoint.get("composite_hash")
    if not isinstance(composite, str) or not composite.startswith("sha256:"):
        return (
            "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISMATCH",
            "checkpoint composite_hash is missing or malformed",
        )
    try:
        hasher = semantics_dispatch.composite_hash if semantics_dispatch else _composite_hash
        if hasher is None:
            hasher = _composite_hash
        recomputed = hasher(chain_heads)
    except Exception as exc:
        return (
            "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISMATCH",
            f"could not recompute checkpoint composite_hash: {exc}",
        )
    if recomputed != composite:
        return (
            "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISMATCH",
            "checkpoint composite_hash does not match chain_heads",
        )

    signature = checkpoint.get("signature")
    if not isinstance(signature, str):
        return "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISMATCH", "checkpoint signature is missing"
    key_id = checkpoint.get("key_id") if isinstance(checkpoint.get("key_id"), str) else None
    signing_time = _parse_iso_or_none(checkpoint.get("computed_at"))
    trusted_pub, _trust_source, err = _resolve_trust_key(
        artifact_pub=checkpoint.get("public_key")
        if isinstance(checkpoint.get("public_key"), str)
        else None,
        artifact_key_id=key_id,
        purpose="integrity_checkpoint",
        expected_public_key=None,
        public_key_url=None,
        key_manifest_source=key_manifest_source
        or _pinned_key_manifest_source(),
        signing_time=signing_time,
    )
    if err is not None or trusted_pub is None:
        return (
            "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISMATCH",
            err or "checkpoint trust key could not be resolved",
        )
    if isinstance(checkpoint.get("public_key"), str) and checkpoint["public_key"] != trusted_pub:
        return (
            "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISMATCH",
            "checkpoint public_key does not match trust root",
        )
    problem = _digest_signature_problem(
        checkpoint,
        name=_signature_message.INTEGRITY_CHECKPOINT,
        digest=composite,
        public_key=trusted_pub,
        signature=signature,
        signed_at=signing_time,
    )
    if problem is not None:
        return (
            "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISMATCH",
            problem.text("checkpoint signature does not verify"),
        )
    details = check_checkpoint_identity(checkpoint, public_key=trusted_pub, verify=_verify_ed25519)
    if details.failed:
        return "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISMATCH", details.message
    return None, None


def _adjudicate_checkpoint_scope_state_v1(
    sidecar: dict[str, Any] | None,
    *,
    checkpoint: dict[str, Any] | None,
    key_manifest_source: str | None = None,
    semantics_dispatch: SemanticsDispatch | None = None,
) -> ScopeClaimResult:
    if sidecar is None:
        claim = _scope_state_claim(
            sidecar=None,
            verdict="insufficient_evidence",
            reason_code="CHECKPOINT_SCOPE_STATE_MISSING",
            message="required scope-state sidecar artifact is absent",
        )
        return ScopeClaimResult(claim=claim)
    if not isinstance(sidecar, dict):
        claim = _scope_state_claim(
            sidecar=None,
            verdict="disproved",
            reason_code="CHECKPOINT_SCOPE_STATE_SCHEMA_INVALID",
            message="scope-state sidecar must be a JSON object",
        )
        return ScopeClaimResult(claim=claim)

    signature = sidecar.get("signature")
    signature_value = signature.get("signature") if isinstance(signature, dict) else None
    if not isinstance(signature, dict) or not _is_nonempty_str(signature_value):
        claim = _scope_state_claim(
            sidecar=sidecar,
            verdict="insufficient_evidence",
            reason_code="CHECKPOINT_SCOPE_STATE_SIGNATURE_MISSING",
            message="scope-state sidecar signature block or signature value is absent",
        )
        return ScopeClaimResult(claim=claim, sidecar=sidecar)

    schema_error = _scope_sidecar_schema_error(sidecar)
    if schema_error is not None:
        claim = _scope_state_claim(
            sidecar=sidecar,
            verdict="disproved",
            reason_code="CHECKPOINT_SCOPE_STATE_SCHEMA_INVALID",
            message=schema_error,
        )
        return ScopeClaimResult(claim=claim, sidecar=sidecar)

    signing_time = _parse_iso_or_none(sidecar.get("signed_at"))
    trust = sidecar["trust_root_reference"]
    trusted_pub, _trust_source, key_error = _resolve_scope_trust_key(
        key_id=sidecar["signature"]["key_id"],
        purpose=str(trust["purpose"]),
        signing_time=signing_time,
        key_manifest_source=key_manifest_source,
    )
    if key_error is not None or trusted_pub is None:
        verdict = (
            "disproved"
            if key_error == "CHECKPOINT_SCOPE_STATE_KEY_NOT_ACTIVE"
            else "insufficient_evidence"
        )
        claim = _scope_state_claim(
            sidecar=sidecar,
            verdict=verdict,
            reason_code=key_error or "CHECKPOINT_SCOPE_STATE_KEY_UNRESOLVED",
            message="scope-state signing key could not be resolved in an active trust-root window",
        )
        return ScopeClaimResult(claim=claim, sidecar=sidecar)
    signed_bytes = _scope_sidecar_signed_bytes(sidecar)
    problem = _digest_signature_problem(
        sidecar["signature"],
        name=_signature_message.SCOPE_STATE,
        digest=_content_hash(signed_bytes),
        public_key=trusted_pub,
        signature=sidecar["signature"]["signature"],
        signed_at=signing_time,
        old_message=signed_bytes,
    )
    if problem is not None:
        claim = _scope_state_claim(
            sidecar=sidecar,
            verdict=problem.verdict,
            reason_code=problem.code("CHECKPOINT_SCOPE_STATE_SIGNATURE_INVALID"),
            message=problem.text(
                "scope-state sidecar signature does not verify over the signed v1 field set"
            ),
        )
        return ScopeClaimResult(claim=claim, sidecar=sidecar)

    checkpoint_error, checkpoint_message = _verify_checkpoint_for_scope_state(
        sidecar=sidecar,
        checkpoint=checkpoint,
        key_manifest_source=key_manifest_source,
        semantics_dispatch=semantics_dispatch,
    )
    if checkpoint_error is not None:
        verdict = (
            "insufficient_evidence"
            if checkpoint_error == "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISSING"
            else "disproved"
        )
        claim = _scope_state_claim(
            sidecar=sidecar,
            verdict=verdict,
            reason_code=checkpoint_error,
            message=checkpoint_message or "referenced checkpoint did not verify",
        )
        return ScopeClaimResult(claim=claim, sidecar=sidecar)

    chain_heads = checkpoint.get("chain_heads") if isinstance(checkpoint, dict) else {}
    if sidecar["chain_scope"] not in chain_heads:
        claim = _scope_state_claim(
            sidecar=sidecar,
            verdict="disproved",
            reason_code="CHECKPOINT_SCOPE_STATE_CHAIN_SCOPE_NOT_IN_CHECKPOINT",
            message="checkpoint chain_heads do not contain the sidecar chain_scope",
        )
        return ScopeClaimResult(claim=claim, sidecar=sidecar)
    head = chain_heads[sidecar["chain_scope"]]
    head_sequence = head.get("sequence_number") if isinstance(head, dict) else None
    if not _is_nonbool_int(head_sequence):
        claim = _scope_state_claim(
            sidecar=sidecar,
            verdict="disproved",
            reason_code="CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISMATCH",
            message="checkpoint head sequence_number is malformed",
        )
        return ScopeClaimResult(claim=claim, sidecar=sidecar)

    for commitment in sidecar["scope_commitments"]:
        count = commitment["matching_count"]
        first = commitment["first_matching_sequence"]
        last = commitment["last_matching_sequence"]
        if count == 0:
            if first is not None or last is not None:
                claim = _scope_state_claim(
                    sidecar=sidecar,
                    verdict="disproved",
                    reason_code="CHECKPOINT_SCOPE_STATE_LAST_SEQUENCE_AFTER_CHECKPOINT",
                    message="zero-count scope commitments must have null matching range",
                )
                return ScopeClaimResult(claim=claim, sidecar=sidecar)
        elif not isinstance(last, int) or last > int(head_sequence):
            claim = _scope_state_claim(
                sidecar=sidecar,
                verdict="disproved",
                reason_code="CHECKPOINT_SCOPE_STATE_LAST_SEQUENCE_AFTER_CHECKPOINT",
                message="scope commitment range exceeds checkpoint head sequence",
            )
            return ScopeClaimResult(claim=claim, sidecar=sidecar)

    if sidecar.get("predicate_grammar_version") != SCOPE_PREDICATE_VERSION:
        claim = _scope_state_claim(
            sidecar=sidecar,
            verdict="unverifiable_scope",
            reason_code="CHECKPOINT_SCOPE_STATE_GRAMMAR_UNSUPPORTED",
            message="scope-state sidecar names an unsupported predicate grammar",
        )
        return ScopeClaimResult(claim=claim, sidecar=sidecar)

    for commitment in sidecar["scope_commitments"]:
        predicate_error, predicate_message = _validate_scope_predicate(
            commitment["predicate_value"],
            sidecar_context=True,
        )
        if predicate_error == "EXPORT_SCOPE_PREDICATE_UNSUPPORTED":
            claim = _scope_state_claim(
                sidecar=sidecar,
                verdict="unverifiable_scope",
                reason_code="CHECKPOINT_SCOPE_STATE_GRAMMAR_UNSUPPORTED",
                message=predicate_message
                or "scope-state sidecar names an unsupported predicate grammar",
            )
            return ScopeClaimResult(claim=claim, sidecar=sidecar)

    if (
        sidecar.get("commitment_profile") != SCOPE_STATE_MERKLE_ID
        or (SCOPE_STATE_MERKLE_ID, SCOPE_STATE_MERKLE_HASH) not in PERMANENT_ALLOWLIST
    ):
        claim = _scope_state_claim(
            sidecar=sidecar,
            verdict="unverifiable_scope",
            reason_code="CHECKPOINT_SCOPE_STATE_COMMITMENT_PROFILE_UNKNOWN",
            message="scope-state sidecar names an unknown commitment profile",
        )
        return ScopeClaimResult(claim=claim, sidecar=sidecar)

    seen_hashes: set[str] = set()
    for commitment in sidecar["scope_commitments"]:
        actual_hash = _predicate_hash(commitment["predicate_value"])
        if actual_hash != commitment["predicate_value_hash"]:
            claim = _scope_state_claim(
                sidecar=sidecar,
                verdict="disproved",
                reason_code="CHECKPOINT_SCOPE_STATE_PREDICATE_HASH_MISMATCH",
                message="scope commitment predicate_value_hash does not match predicate_value",
            )
            return ScopeClaimResult(claim=claim, sidecar=sidecar)
        if actual_hash in seen_hashes:
            claim = _scope_state_claim(
                sidecar=sidecar,
                verdict="disproved",
                reason_code="CHECKPOINT_SCOPE_STATE_COMMITMENT_PREDICATE_DUPLICATE",
                message="scope-state sidecar has duplicate predicate commitments",
            )
            return ScopeClaimResult(claim=claim, sidecar=sidecar)
        seen_hashes.add(actual_hash)

    claim = _scope_state_claim(
        sidecar=sidecar,
        verdict="supported",
        reason_code="CHECKPOINT_SCOPE_STATE_SUPPORTED",
        message="scope-state sidecar signature, checkpoint binding, predicate grammar, and commitment profile are supported",
    )
    return ScopeClaimResult(claim=claim, sidecar=sidecar)


def _key_status_manifest_hash_from_payload(manifest: Mapping[str, Any]) -> str:
    unsigned = {field: manifest[field] for field in KEY_STATUS_MANIFEST_SIGNED_FIELDS}
    return hashlib.sha256(_canonical_json_bytes(unsigned)).hexdigest()


def _key_status_manifest_schema_error(manifest: Any) -> str | None:
    if not _exact_keys(manifest, set(KEY_STATUS_MANIFEST_FIELDS)):
        return "key-status manifest top-level fields do not match v1"
    if manifest.get("manifest_type") != KEY_STATUS_MANIFEST_TYPE:
        return "key-status manifest_type is unsupported"
    if manifest.get("canonicalization_profile") != KEY_STATUS_MANIFEST_CANONICALIZATION_PROFILE:
        return "key-status canonicalization_profile is unsupported"
    if _parse_iso_or_none(manifest.get("computed_at")) is None:
        return "key-status computed_at is missing or malformed"
    if manifest.get("account_id") is not None and not _is_uuid_str(manifest.get("account_id")):
        return "key-status account_id must be a UUID string or null"
    key_scopes = manifest.get("key_scopes")
    if key_scopes not in (
        list(LEGACY_KEY_STATUS_MANIFEST_SCOPES),
        list(KEY_STATUS_MANIFEST_SCOPES),
    ):
        return "key-status key_scopes do not match v1"
    signer = manifest.get("signer")
    if not _exact_keys(signer, {"purpose", "key_id", "algorithm"}):
        return "key-status signer fields do not match v1"
    if signer.get("purpose") != PERMIT_BINDING_SIGNING_PURPOSE:
        return "key-status manifest signer purpose must be permit_binding_signing"
    if signer.get("algorithm") != "ed25519" or not _is_nonempty_str(signer.get("key_id")):
        return "key-status manifest signer is malformed"
    if not _SHA256_HEX_RE.fullmatch(str(manifest.get("manifest_hash") or "")):
        return "key-status manifest_hash must be lowercase sha256 hex"
    if not _is_nonempty_str(manifest.get("signature")):
        return "key-status signature is missing"
    keys = manifest.get("keys")
    if not isinstance(keys, list):
        return "key-status keys must be an array"
    if any(
        isinstance(entry, dict) and entry.get("key_scope") == "co_signer" for entry in keys
    ) and key_scopes != list(KEY_STATUS_MANIFEST_SCOPES):
        return "co-signer key-status entries require the extended key_scopes list"
    for index, entry in enumerate(keys):
        if not isinstance(entry, dict):
            return f"key-status keys[{index}] must be an object"
        base_required = {
            "account_id",
            "key_scope",
            "key_id",
            "algorithm",
            "public_key",
            "status",
            "valid_from",
            "valid_until",
            "revoked_at",
            "compromised_at",
            "metadata",
            "event_refs",
            "principal",
        }
        co_signer_required = {
            "account_id",
            "key_scope",
            "key_id",
            "credential_id",
            "public_key_cose",
            "cose_alg",
            "rp_id",
            "allowed_origins",
            "custody_tier",
            "status",
            "valid_from",
            "valid_until",
            "revoked_at",
            "compromised_at",
            "aaguid",
            "attestation_format",
            "attestation_statement",
            "backup_eligible",
            "backup_state",
            "metadata",
            "event_refs",
            "principal",
        }
        is_co_signer = entry.get("key_scope") == "co_signer"
        required = co_signer_required if is_co_signer else base_required
        # Protected registration manifests omit both identifying attestation fields.
        allowed_shapes = [required]
        if is_co_signer:
            allowed_shapes.append(required - {"aaguid", "attestation_statement"})
        if set(entry) not in allowed_shapes:
            return f"key-status keys[{index}] fields do not match v1"
        if not _is_uuid_str(entry.get("account_id")):
            return f"key-status keys[{index}].account_id must be a UUID string"
        if entry.get("key_scope") not in KEY_STATUS_MANIFEST_SCOPES:
            return f"key-status keys[{index}].key_scope is unsupported"
        key_id = str(entry.get("key_id") or "")
        if is_co_signer:
            if not re.fullmatch(r"sha256:[a-f0-9]{64}", key_id):
                return f"key-status keys[{index}].key_id must be a sha256 COSE fingerprint"
            if not all(
                _is_nonempty_str(entry.get(field))
                for field in ("credential_id", "public_key_cose", "rp_id")
            ):
                return f"key-status keys[{index}] co-signer key material is malformed"
            if isinstance(entry.get("cose_alg"), bool) or not isinstance(
                entry.get("cose_alg"), int
            ):
                return f"key-status keys[{index}].cose_alg must be an integer"
            if entry.get("custody_tier") != "human_passkey":
                return f"key-status keys[{index}].custody_tier is unsupported"
            origins = entry.get("allowed_origins")
            if (
                not isinstance(origins, list)
                or not origins
                or not all(_is_nonempty_str(origin) for origin in origins)
            ):
                return f"key-status keys[{index}].allowed_origins must be non-empty"
        else:
            if not _SHA256_HEX_RE.fullmatch(key_id):
                return f"key-status keys[{index}].key_id must be lowercase sha256 hex"
            if entry.get("algorithm") != "ed25519" or not _is_nonempty_str(
                entry.get("public_key")
            ):
                return f"key-status keys[{index}] public key is malformed"
        status = entry.get("status")
        if status not in {"active", "revoked", "compromised"}:
            return f"key-status keys[{index}].status is unsupported"
        if _parse_iso_or_none(entry.get("valid_from")) is None:
            return f"key-status keys[{index}].valid_from is malformed"
        for optional_time in ("valid_until", "revoked_at", "compromised_at"):
            if (
                entry.get(optional_time) is not None
                and _parse_iso_or_none(entry.get(optional_time)) is None
            ):
                return f"key-status keys[{index}].{optional_time} is malformed"
        if status == "revoked" and entry.get("revoked_at") is None:
            return f"key-status keys[{index}] revoked status requires revoked_at"
        if status == "compromised" and entry.get("compromised_at") is None:
            return f"key-status keys[{index}] compromised status requires compromised_at"
        if not isinstance(entry.get("event_refs"), list):
            return f"key-status keys[{index}].event_refs must be an array"
        if not isinstance(entry.get("metadata"), dict) or not isinstance(
            entry.get("principal"), dict
        ):
            return f"key-status keys[{index}].metadata and principal must be objects"
        for ref_index, ref in enumerate(entry["event_refs"]):
            if not _exact_keys(
                ref, {"event_type", "event_id", "record_hash", "sequence_number", "status"}
            ):
                return f"key-status keys[{index}].event_refs[{ref_index}] fields do not match v1"
            if ref.get("event_type") != KEY_STATUS_EVENT_TYPE:
                return f"key-status keys[{index}].event_refs[{ref_index}].event_type is unsupported"
            if not _is_nonempty_str(ref.get("event_id")) or not _SHA256_HEX_RE.fullmatch(
                str(ref.get("record_hash") or "")
            ):
                return f"key-status keys[{index}].event_refs[{ref_index}] identity fields are malformed"
            if not _is_nonbool_int(ref.get("sequence_number")) or int(ref["sequence_number"]) < 1:
                return f"key-status keys[{index}].event_refs[{ref_index}].sequence_number must be positive"
            if ref.get("status") not in {"revoked", "compromised"}:
                return f"key-status keys[{index}].event_refs[{ref_index}].status is unsupported"
    return None


def _verify_key_status_manifest_signature(
    manifest: Mapping[str, Any],
    *,
    pinned_key_manifest_source: str | None,
) -> tuple[bool, str | None]:
    computed_at = _parse_iso_or_none(manifest.get("computed_at"))
    if computed_at is None:
        return False, "key-status computed_at is missing or malformed"
    recomputed = _key_status_manifest_hash_from_payload(manifest)
    if recomputed != manifest.get("manifest_hash"):
        return False, "key-status manifest_hash does not match signed fields"
    source = pinned_key_manifest_source or _pinned_key_manifest_source()
    if source is None:
        return False, "no pinned trust root available for key-status manifest"
    try:
        trust_entries = _load_key_manifest(source)
    except Exception as exc:
        return False, f"could not load pinned trust root: {exc}"
    signer = manifest["signer"]
    public_key, error = _select_pinned_trust_key(
        trust_entries,
        key_id=str(signer["key_id"]),
        purpose=PERMIT_BINDING_SIGNING_PURPOSE,
        signing_time=computed_at,
    )
    if public_key is None:
        return False, error or "key-status signer is not pinned"
    if not _verify_ed25519(public_key, recomputed.encode("utf-8"), str(manifest["signature"])):
        return False, "key-status manifest signature does not verify"
    return True, None


def _load_strict_signed_trust_entries(source: str) -> list[dict[str, Any]]:
    body = _read_key_list(str(source))
    if body.get("manifest_version") != "keel.public_key_manifest.v1":
        raise ValueError("unsigned or legacy trust manifests are not accepted for co-signatures")
    if not isinstance(body.get("manifest_signature"), Mapping):
        raise ValueError("Keel trust manifest is unsigned")
    _verify_public_key_manifest_signature(body, source=source)
    return _with_withdrawals(_normalize_key_manifest_entries(body), _known_withdrawals())


def _verify_co_signer_key_manifest_signature(
    manifest: Mapping[str, Any],
    *,
    pinned_key_manifest_source: str | None,
) -> tuple[bool, str | None]:
    computed_at = _parse_iso_or_none(manifest.get("computed_at"))
    if computed_at is None:
        return False, "co-signer key manifest computed_at is missing or malformed"
    recomputed = _key_status_manifest_hash_from_payload(manifest)
    if recomputed != manifest.get("manifest_hash"):
        return False, "co-signer key manifest_hash does not match signed fields"
    source = pinned_key_manifest_source or _pinned_key_manifest_source()
    if source is None:
        return False, "no pinned Keel trust root is available"
    try:
        trust_entries = _load_strict_signed_trust_entries(source)
    except Exception as exc:
        return False, f"could not load signed Keel trust root: {exc}"
    signer = manifest.get("signer")
    if not isinstance(signer, Mapping):
        return False, "co-signer key manifest signer is missing"
    public_key, error = _select_pinned_trust_key(
        trust_entries,
        key_id=str(signer.get("key_id") or ""),
        purpose=PERMIT_BINDING_SIGNING_PURPOSE,
        signing_time=computed_at,
    )
    if public_key is None:
        return False, error or "co-signer key manifest signer is not Keel-pinned"
    if not _verify_ed25519(
        public_key,
        recomputed.encode("utf-8"),
        str(manifest.get("signature") or ""),
    ):
        return False, "co-signer key manifest signature does not verify"
    return True, None


def _co_signature_evidence_entries(
    document: Mapping[str, Any] | None,
    *,
    payload_type: str | None = None,
) -> list[dict[str, Any]]:
    if not isinstance(document, Mapping):
        return []
    entries = document.get("co_signature_evidence")
    if not isinstance(entries, list):
        return []
    normalized = [dict(entry) for entry in entries if isinstance(entry, Mapping)]
    if payload_type is None:
        return normalized
    return [
        entry
        for entry in normalized
        if isinstance(entry.get("claim"), Mapping)
        and entry["claim"].get("payload_type") == payload_type
    ]


def _find_co_signer_key_entry(
    manifest: Mapping[str, Any],
    *,
    key_id: Any,
    co_signer_id: Any,
) -> dict[str, Any] | None:
    for entry in manifest.get("keys", []):
        if not isinstance(entry, dict) or entry.get("key_scope") != "co_signer":
            continue
        principal = entry.get("principal")
        if (
            entry.get("key_id") == key_id
            and isinstance(principal, Mapping)
            and principal.get("kind") == "co_signer"
            and principal.get("id") == co_signer_id
        ):
            return entry
    return None


def _co_signer_key_valid_for_claim(
    entry: Mapping[str, Any], claim: Mapping[str, Any]
) -> tuple[bool, str | None]:
    signed_at = _parse_iso_or_none(claim.get("signed_at"))
    valid_from = _parse_iso_or_none(entry.get("valid_from"))
    valid_until = _parse_iso_or_none(entry.get("valid_until"))
    if signed_at is None or valid_from is None:
        return False, "co-signer key validity timestamps are incomplete"
    if signed_at < valid_from or (valid_until is not None and signed_at > valid_until):
        return False, "co-signer key was outside its validity window"
    if entry.get("status") != "active":
        return False, "co-signer key is revoked or compromised"
    if entry.get("revoked_at") is not None or entry.get("compromised_at") is not None:
        return False, "co-signer key carries terminal status evidence"
    return True, None


def _co_signature_claim_from_document(
    *,
    export_document: Mapping[str, Any],
    pack_integrity_verified: bool,
    pinned_key_manifest_source: str | None,
    claim_name: str = PERMIT_CO_SIGNATURE_CLAIM_NAME,
    decision_claim: ClaimVerdict | None = None,
    integrity_reason: str | None = None,
    enforce_user_verification: bool = False,
) -> ClaimVerdict:
    if claim_name not in {
        PERMIT_CO_SIGNATURE_CLAIM_NAME,
        PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    }:
        raise ValueError(f"unsupported co-signature claim name: {claim_name}")
    evidence_entries = _co_signature_evidence_entries(
        export_document,
        payload_type=claim_name,
    )
    if not evidence_entries:
        return _permit_claim(
            claim_name,
            subject_type="permit_co_signature",
            subject_id=None,
            verdict="insufficient_evidence",
            reason_code=CO_SIGNATURE_EVIDENCE_MISSING,
            message="permit co-signature evidence is absent",
            evidence=["export.co_signature_evidence"],
        )

    if not pack_integrity_verified:
        return ClaimVerdict(
            name=claim_name,
            subjects=[
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=str(
                        entry.get("claim", {}).get("permit_id")
                        if isinstance(entry.get("claim"), Mapping)
                        else ""
                    ),
                    verdict="insufficient_evidence",
                    reason_code="CO_SIGNATURE_PACK_INTEGRITY_UNVERIFIABLE",
                    message=integrity_reason or "signed pack integrity is not verified",
                    evidence=["manifest.content_hash", "manifest.signature"],
                )
                for entry in evidence_entries
            ],
            reason_code="CO_SIGNATURE_PACK_INTEGRITY_UNVERIFIABLE",
            message=integrity_reason or "signed pack integrity is not verified",
            evidence=["manifest.content_hash", "manifest.signature"],
        )

    key_status_manifest = export_document.get("key_status_manifest")
    if not isinstance(key_status_manifest, dict):
        manifest_error = "signed co-signer key manifest is absent"
    else:
        manifest_error = _key_status_manifest_schema_error(key_status_manifest)
        if manifest_error is None:
            signature_ok, signature_error = _verify_co_signer_key_manifest_signature(
                key_status_manifest,
                pinned_key_manifest_source=pinned_key_manifest_source,
            )
            if not signature_ok:
                manifest_error = signature_error or "co-signer key manifest is untrusted"
    if manifest_error is not None:
        return ClaimVerdict(
            name=claim_name,
            subjects=[
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=str(
                        entry.get("claim", {}).get("permit_id")
                        if isinstance(entry.get("claim"), Mapping)
                        else ""
                    ),
                    verdict="insufficient_evidence",
                    reason_code="CO_SIGNATURE_KEY_MANIFEST_UNTRUSTED",
                    message=manifest_error,
                    evidence=["export.key_status_manifest", "trust_root"],
                )
                for entry in evidence_entries
            ],
            reason_code="CO_SIGNATURE_KEY_MANIFEST_UNTRUSTED",
            message=manifest_error,
            evidence=["export.key_status_manifest", "trust_root"],
        )

    assert isinstance(key_status_manifest, dict)
    subjects: list[VerdictSubject] = []
    for evidence_index, evidence_entry in enumerate(evidence_entries):
        claim = evidence_entry.get("claim")
        allowed_origins = evidence_entry.get("allowed_origins")
        require_uv = evidence_entry.get("require_user_verification", True)
        permit_id = claim.get("permit_id") if isinstance(claim, Mapping) else None
        subject_id = str(
            (
                claim.get("co_signer_id")
                if claim_name == PERMIT_CO_SIGNATURE_V2_CLAIM_NAME
                else permit_id
            )
            or evidence_index
        )
        if not isinstance(claim, Mapping):
            subjects.append(
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=subject_id,
                    verdict="insufficient_evidence",
                    reason_code=CO_SIGNATURE_EVIDENCE_MISSING,
                    message="co-signature claim is absent",
                    evidence=[f"export.co_signature_evidence[{evidence_index}]"],
                )
            )
            continue
        if claim_name == PERMIT_CO_SIGNATURE_CLAIM_NAME:
            # v1 can establish the WebAuthn ceremony against the target declared
            # in the signed outer pack. It cannot establish that the target is a
            # separately signed Permit decision, so no unsigned export record is
            # treated as an independent target authority.
            declared_target = evidence_entry.get("target_permit")
            if not isinstance(declared_target, Mapping):
                subjects.append(
                    _subject(
                        subject_type="permit_co_signature",
                        subject_id=subject_id,
                        verdict="insufficient_evidence",
                        reason_code=CO_SIGNATURE_EVIDENCE_MISSING,
                        message="v1 ceremony target context is absent",
                        evidence=[
                            f"export.co_signature_evidence[{evidence_index}].target_permit"
                        ],
                    )
                )
                continue
            target: Mapping[str, Any] = declared_target
        else:
            if (
                decision_claim is None
                or decision_claim.aggregate_verdict != verdict_value("supported")
            ):
                decision_verdict = (
                    decision_claim.aggregate_verdict
                    if decision_claim is not None
                    else verdict_value("insufficient_evidence")
                )
                subjects.append(
                    _subject(
                        subject_type="permit_co_signature",
                        subject_id=subject_id,
                        verdict=(
                            "disproved"
                            if decision_verdict == verdict_value("disproved")
                            else "unverifiable_scope"
                            if decision_verdict == verdict_value("unverifiable_scope")
                            else "insufficient_evidence"
                        ),
                        reason_code="CO_SIGNATURE_TARGET_DECISION_UNSUPPORTED",
                        message=(
                            "v2 requires a separately supported signed Permit decision"
                        ),
                        evidence=[
                            "export.permit_decision",
                            "claim.permit.decision.v1",
                        ],
                    )
                )
                continue
            permit_decision, _ = _find_permit_decision_evidence(export_document)
            canonical_payload = (
                permit_decision.get("canonical_payload")
                if isinstance(permit_decision, Mapping)
                else None
            )
            binding_hash = (
                permit_decision.get("binding_canonical_hash")
                if isinstance(permit_decision, Mapping)
                else None
            )
            if not isinstance(canonical_payload, Mapping) or not isinstance(
                binding_hash, str
            ):
                subjects.append(
                    _subject(
                        subject_type="permit_co_signature",
                        subject_id=subject_id,
                        verdict="insufficient_evidence",
                        reason_code="CO_SIGNATURE_TARGET_DECISION_UNSUPPORTED",
                        message="supported target decision fields are unavailable",
                        evidence=["export.permit_decision"],
                    )
                )
                continue
            target = {
                "claim_name": PERMIT_DECISION_CLAIM_NAME,
                "verdict": "supported",
                "permit_id": canonical_payload.get("permit_id"),
                "binding_canonical_hash": binding_hash,
            }
        key_entry = _find_co_signer_key_entry(
            key_status_manifest,
            key_id=claim.get("key_id"),
            co_signer_id=claim.get("co_signer_id"),
        )
        if key_entry is None:
            subjects.append(
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=subject_id,
                    verdict="insufficient_evidence",
                    reason_code="CO_SIGNATURE_KEY_NOT_TRUSTED",
                    message="signed key manifest does not resolve the co-signer key",
                    evidence=["export.key_status_manifest.keys"],
                )
            )
            continue
        key_valid, key_error = _co_signer_key_valid_for_claim(key_entry, claim)
        if not key_valid:
            subjects.append(
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=subject_id,
                    verdict="insufficient_evidence",
                    reason_code="CO_SIGNATURE_KEY_NOT_VALID",
                    message=key_error or "co-signer key is not valid",
                    evidence=["export.key_status_manifest.keys"],
                )
            )
            continue
        if enforce_user_verification and require_uv is not True:
            # A single-file self-attesting bundle carries its ceremony
            # parameters under an envelope key that is not itself pinned to the
            # Keel trust root. A body-supplied user-verification downgrade must
            # therefore never weaken the ceremony: reject it explicitly rather
            # than silently re-verifying under the stricter setting.
            subjects.append(
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=subject_id,
                    verdict="disproved",
                    reason_code="CO_SIGNATURE_USER_VERIFICATION_DOWNGRADED",
                    message=(
                        "self-attesting co-signature evidence must require "
                        "WebAuthn user verification"
                    ),
                    evidence=[
                        f"export.co_signature_evidence[{evidence_index}]."
                        "require_user_verification"
                    ],
                )
            )
            continue
        if allowed_origins != key_entry.get("allowed_origins"):
            subjects.append(
                _subject(
                    subject_type="permit_co_signature",
                    subject_id=subject_id,
                    verdict="disproved",
                    reason_code="CO_SIGNATURE_ORIGIN_NOT_ALLOWED",
                    message="pack ceremony origins differ from the signed key record",
                    evidence=[
                        f"export.co_signature_evidence[{evidence_index}].allowed_origins",
                        "export.key_status_manifest.keys[].allowed_origins",
                    ],
                )
            )
            continue
        protocol = verify_permit_co_signature_protocol(
            claim=claim,
            target_permit=target,
            registered_key=key_entry,
            allowed_origins=allowed_origins if isinstance(allowed_origins, list) else None,
            require_user_verification=require_uv is not False,
        )
        subjects.append(
            _subject(
                subject_type="permit_co_signature",
                subject_id=subject_id,
                verdict=protocol.verdict,
                reason_code=protocol.reason,
                message=(
                    (
                        "WebAuthn co-signature ceremony is supported"
                        if claim_name == PERMIT_CO_SIGNATURE_CLAIM_NAME
                        else (
                            "WebAuthn co-signature and signed Permit target "
                            "binding are supported"
                        )
                    )
                    if protocol.verdict == "supported"
                    else f"permit co-signature failed: {protocol.reason}"
                ),
                evidence=[
                    f"export.co_signature_evidence[{evidence_index}]",
                    "export.key_status_manifest",
                    "manifest.signature",
                ],
            )
        )
    all_supported = bool(subjects) and all(subject.verdict == "supported" for subject in subjects)
    aggregate_reason = (
        "CO_SIGNATURE_VERIFIED"
        if all_supported
        else subjects[0].reason_code
        if len(subjects) == 1
        else "CO_SIGNATURE_MULTIPLE_RESULTS"
    )
    return ClaimVerdict(
        name=claim_name,
        subjects=subjects,
        reason_code=aggregate_reason,
        message=(
            "all v1 WebAuthn ceremonies are supported; signed Permit target binding is not established"
            if all_supported and claim_name == PERMIT_CO_SIGNATURE_CLAIM_NAME
            else "all v2 WebAuthn co-signatures and signed Permit target bindings are supported"
            if all_supported
            else "one or more permit co-signatures are not supported"
        ),
        evidence=[
            "export.co_signature_evidence",
            "export.key_status_manifest",
            "manifest.signature",
        ],
        epistemic_state=(
            {
                "webauthn_ceremony": "verified",
                "target_binding": (
                    "unverifiable"
                    if claim_name == PERMIT_CO_SIGNATURE_CLAIM_NAME
                    else "verified"
                ),
            }
            if all_supported
            else None
        ),
    )


def _hardware_credential_attested(document, key_id, signer_id, allowed_aaguids):
    manifest = document.get("key_status_manifest")
    key = (
        _find_co_signer_key_entry(manifest, key_id=key_id, co_signer_id=signer_id)
        if isinstance(manifest, dict)
        else None
    )
    # The member claim authenticates the registry and the assertion before this check.
    return bool(
        key and (key.get("metadata") or {}).get("attestation_verified_by_keel") is True
        and key.get("attestation_format") == "packed"
        and key.get("backup_eligible") is False
        and key.get("attestation_statement")
        and isinstance(key.get("aaguid"), str) and key["aaguid"]
        and (allowed_aaguids is None or (
            isinstance(allowed_aaguids, list) and key["aaguid"] in allowed_aaguids
        ))
    )


def _adjudicate_permit_co_signature_quorum_v1(
    *,
    export_document: Mapping[str, Any],
    decision_claim: ClaimVerdict | None,
    member_claim: ClaimVerdict | None,
) -> ClaimVerdict:
    """Adjudicate a target-bound quorum from supported v2 member claims."""

    evidence = export_document.get("co_signature_quorum_evidence")
    permit_id = (
        str(evidence.get("permit_id") or "")
        if isinstance(evidence, Mapping)
        else None
    )

    def result(
        verdict: str,
        reason_code: str,
        message: str,
        paths: list[str],
    ) -> ClaimVerdict:
        return _permit_claim(
            PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME,
            subject_type="permit_co_signature_quorum",
            subject_id=permit_id,
            verdict=verdict,
            reason_code=reason_code,
            message=message,
            evidence=paths,
        )

    if not isinstance(evidence, Mapping):
        return result(
            "insufficient_evidence",
            "CO_SIGNATURE_QUORUM_EVIDENCE_MISSING",
            "co-signature quorum evidence is absent",
            ["export.co_signature_quorum_evidence"],
        )
    if evidence.get("payload_type") != "permit.co_signature.quorum_evidence.v1":
        return result(
            "unverifiable_scope",
            "CO_SIGNATURE_QUORUM_VERSION_UNSUPPORTED",
            "co-signature quorum evidence version is unsupported",
            ["export.co_signature_quorum_evidence.payload_type"],
        )
    if (
        decision_claim is None
        or decision_claim.aggregate_verdict != verdict_value("supported")
    ):
        decision_verdict = (
            decision_claim.aggregate_verdict
            if decision_claim is not None
            else verdict_value("insufficient_evidence")
        )
        return result(
            (
                "disproved"
                if decision_verdict == verdict_value("disproved")
                else "unverifiable_scope"
                if decision_verdict == verdict_value("unverifiable_scope")
                else "insufficient_evidence"
            ),
            "CO_SIGNATURE_QUORUM_TARGET_DECISION_UNSUPPORTED",
            "quorum requires a separately supported signed Permit decision",
            ["export.permit_decision", "claim.permit.decision.v1"],
        )

    permit_decision, _ = _find_permit_decision_evidence(export_document)
    canonical_payload = (
        permit_decision.get("canonical_payload")
        if isinstance(permit_decision, Mapping)
        else None
    )
    decision_hash = (
        permit_decision.get("binding_canonical_hash")
        if isinstance(permit_decision, Mapping)
        else None
    )
    if not isinstance(canonical_payload, Mapping) or not isinstance(
        decision_hash, str
    ):
        return result(
            "insufficient_evidence",
            "CO_SIGNATURE_QUORUM_TARGET_DECISION_UNSUPPORTED",
            "supported target decision fields are unavailable",
            ["export.permit_decision"],
        )
    if (
        evidence.get("permit_id") != canonical_payload.get("permit_id")
        or evidence.get("permit_decision_canonical_hash") != decision_hash
    ):
        return result(
            "disproved",
            "CO_SIGNATURE_QUORUM_TARGET_MISMATCH",
            "quorum target does not match the supported signed Permit decision",
            [
                "export.co_signature_quorum_evidence",
                "export.permit_decision",
            ],
        )

    requirement = evidence.get("requirement")
    if not isinstance(requirement, Mapping):
        return result(
            "insufficient_evidence",
            "CO_SIGNATURE_QUORUM_REQUIREMENT_MISSING",
            "co-signature requirement is absent",
            ["export.co_signature_quorum_evidence.requirement"],
        )
    if evidence.get("requirement_canonicalization") != "rfc8785":
        return result(
            "unverifiable_scope",
            "CO_SIGNATURE_QUORUM_CANONICALIZATION_UNSUPPORTED",
            "co-signature requirement canonicalization is unsupported",
            ["export.co_signature_quorum_evidence.requirement_canonicalization"],
        )
    computed_requirement_digest = _prefixed_sha256(rfc8785.dumps(dict(requirement)))
    if evidence.get("requirement_digest") != computed_requirement_digest:
        return result(
            "disproved",
            "CO_SIGNATURE_QUORUM_REQUIREMENT_DIGEST_MISMATCH",
            "requirement digest does not match the RFC 8785 requirement bytes",
            [
                "export.co_signature_quorum_evidence.requirement",
                "export.co_signature_quorum_evidence.requirement_digest",
            ],
        )

    decision_attributes, attributes_failure = _permit_decision_resource_attributes(
        dict(permit_decision)
    )
    signed_requirement = (
        decision_attributes.get("permit_co_signature_requirement_v1")
        if isinstance(decision_attributes, Mapping)
        else None
    )
    if attributes_failure is not None or not isinstance(
        signed_requirement, Mapping
    ):
        return result(
            "insufficient_evidence",
            "CO_SIGNATURE_QUORUM_SIGNED_REQUIREMENT_MISSING",
            (
                "signed Permit decision does not expose "
                "permit_co_signature_requirement_v1"
            ),
            [
                "export.permit_decision.resource_attributes_json."
                "permit_co_signature_requirement_v1"
            ],
        )
    if (
        signed_requirement.get("requirement_digest")
        != computed_requirement_digest
        or signed_requirement.get("requirement") != requirement
        or signed_requirement.get("requirement_canonicalization") != "rfc8785"
    ):
        return result(
            "disproved",
            "CO_SIGNATURE_QUORUM_SIGNED_REQUIREMENT_MISMATCH",
            "quorum requirement does not match signed Permit resource attributes",
            [
                "export.co_signature_quorum_evidence.requirement",
                "export.permit_decision.resource_attributes_json."
                "permit_co_signature_requirement_v1",
            ],
        )

    role = requirement.get("role")
    phase = requirement.get("phase")
    if (
        requirement.get("type") != "require_co_signature"
        or role not in {"approver", "witness"}
        or (role == "approver" and phase != "pre_execution")
        or (role == "witness" and phase != "post_execution")
    ):
        return result(
            "disproved",
            "CO_SIGNATURE_QUORUM_REQUIREMENT_INVALID",
            "co-signature role and phase requirement is invalid",
            ["export.co_signature_quorum_evidence.requirement"],
        )
    approval = decision_attributes.get("approval_requirement")
    auth = approval.get("auth") if isinstance(approval, Mapping) else None
    methods = auth.get("methods") if isinstance(auth, Mapping) else None
    check_hardware = isinstance(methods, list) and "webauthn_hardware" in methods
    assurance = requirement.get("min_assurance", "any")
    hardware = check_hardware and assurance == "hardware_attested"
    if not hardware and (assurance != "any" or requirement.get("allowed_aaguids")):
        return result(
            "unverifiable_scope",
            "CO_SIGNATURE_QUORUM_ASSURANCE_UNSUPPORTED",
            "device-bound or hardware-attested assurance is not adjudicated by v1",
            ["export.co_signature_quorum_evidence.requirement"],
        )

    eligible_raw = evidence.get("eligible_co_signer_ids")
    refs_raw = evidence.get("co_signature_refs")
    if (
        not isinstance(eligible_raw, list)
        or not eligible_raw
        or not all(isinstance(value, str) and value for value in eligible_raw)
        or len(set(eligible_raw)) != len(eligible_raw)
        or not isinstance(refs_raw, list)
    ):
        return result(
            "insufficient_evidence",
            "CO_SIGNATURE_QUORUM_SIGNER_EXPANSION_MISSING",
            "trusted eligible-signer expansion or member references are incomplete",
            [
                "export.co_signature_quorum_evidence.eligible_co_signer_ids",
                "export.co_signature_quorum_evidence.co_signature_refs",
            ],
        )
    eligible = set(eligible_raw)
    if "eligible_co_signer_ids" in signed_requirement:
        frozen = signed_requirement["eligible_co_signer_ids"]
        commitments = signed_requirement.get("eligible_selector_digests", [])
        if (
            not isinstance(frozen, list) or not all(isinstance(value, str) for value in frozen)
            or not isinstance(commitments, list)
            or not set(frozen) <= eligible
            or len(eligible - set(frozen)) > len(commitments)
            or signed_requirement.get("requester_id") != evidence.get("requester_id")
        ):
            return result(
                "disproved", "CO_SIGNATURE_QUORUM_MEMBER_INELIGIBLE",
                "Trusted signer expansion differs from the signed approval roster.",
                ["export.co_signature_quorum_evidence.eligible_co_signer_ids"],
            )
    selectors = requirement.get("signer_set")
    if isinstance(selectors, list) and selectors and all(
        isinstance(selector, dict) and set(selector) == {"user_id"}
        and isinstance(selector["user_id"], str)
        for selector in selectors
    ) and not eligible <= {selector["user_id"] for selector in selectors}:
        return result(
            "disproved", "CO_SIGNATURE_QUORUM_MEMBER_INELIGIBLE",
            "Trusted expansion names a signer outside the signed principal set.",
            ["export.co_signature_quorum_evidence.eligible_co_signer_ids"],
        )


    member_entries = _co_signature_evidence_entries(
        export_document,
        payload_type=PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    )
    member_subjects = member_claim.subjects if member_claim is not None else []
    member_results: dict[tuple[str, str], VerdictSubject] = {}
    member_roles: dict[tuple[str, str], str] = {}
    member_times: dict[tuple[str, str], datetime] = {}
    member_keys: dict[tuple[str, str], str] = {}
    for index, entry in enumerate(member_entries):
        claim = entry.get("claim")
        if not isinstance(claim, Mapping):
            continue
        signer_id = claim.get("co_signer_id")
        digest = _prefixed_sha256(rfc8785.dumps(dict(claim)))
        if not isinstance(signer_id, str) or index >= len(member_subjects):
            continue
        key = (signer_id, digest)
        member_results[key] = member_subjects[index]
        member_roles[key] = str(claim.get("role") or "")
        member_keys[key] = claim.get("key_id")
        parsed_time = _parse_iso_or_none(claim.get("signed_at"))
        if parsed_time is not None:
            member_times[key] = parsed_time

    counted: set[str] = set()
    requester_id = evidence.get("requester_id")
    if check_hardware and "webauthn_passkey" not in methods and not hardware:
        return result(
            "insufficient_evidence", "CREDENTIAL_HARDWARE_ATTESTATION_MISSING",
            "The signed credential policy does not require verified hardware attestation.",
            ["export.co_signature_quorum_evidence.requirement"],
        )
    decision_time = _parse_iso_or_none(canonical_payload.get("issued_at"))
    timeout_seconds = requirement.get("timeout_seconds")
    for ref in refs_raw:
        if not isinstance(ref, Mapping):
            return result(
                "insufficient_evidence",
                "CO_SIGNATURE_QUORUM_MEMBER_MISSING",
                "quorum member reference is malformed",
                ["export.co_signature_quorum_evidence.co_signature_refs"],
            )
        signer_id = ref.get("co_signer_id")
        claim_digest = ref.get("claim_digest")
        if not isinstance(signer_id, str) or not isinstance(claim_digest, str):
            return result(
                "insufficient_evidence",
                "CO_SIGNATURE_QUORUM_MEMBER_MISSING",
                "quorum member reference is incomplete",
                ["export.co_signature_quorum_evidence.co_signature_refs"],
            )
        if signer_id in counted:
            return result(
                "disproved",
                "CO_SIGNATURE_QUORUM_DUPLICATE_SIGNER",
                "one co-signer is counted more than once",
                ["export.co_signature_quorum_evidence.co_signature_refs"],
            )
        key = (signer_id, claim_digest)
        subject = member_results.get(key)
        if subject is None:
            return result(
                "insufficient_evidence",
                "CO_SIGNATURE_QUORUM_MEMBER_MISSING",
                "referenced v2 co-signature evidence is absent",
                [
                    "export.co_signature_quorum_evidence.co_signature_refs",
                    "export.co_signature_evidence",
                ],
            )
        if subject.verdict != verdict_value("supported"):
            return result(
                (
                    "disproved"
                    if subject.verdict == verdict_value("disproved")
                    else "unverifiable_scope"
                    if subject.verdict == verdict_value("unverifiable_scope")
                    else "insufficient_evidence"
                ),
                "CO_SIGNATURE_QUORUM_MEMBER_UNSUPPORTED",
                "a counted v2 co-signature is not supported",
                ["claim.permit.co_signature.v2"],
            )
        if signer_id not in eligible or member_roles.get(key) != role:
            return result(
                "disproved",
                "CO_SIGNATURE_QUORUM_MEMBER_INELIGIBLE",
                "a counted co-signer is ineligible or has the wrong role",
                [
                    "export.co_signature_quorum_evidence.eligible_co_signer_ids",
                    "export.co_signature_evidence",
                ],
            )
        if hardware and not _hardware_credential_attested(
            export_document, member_keys[key], signer_id, requirement.get("allowed_aaguids")
        ):
            return result(
                "insufficient_evidence", "CREDENTIAL_HARDWARE_ATTESTATION_MISSING",
                "The counted credential has no verified hardware attestation for this policy.",
                ["export.key_status_manifest"],
            )
        if requirement.get("separation_of_duties") is True and signer_id == requester_id:
            return result(
                "disproved",
                "CO_SIGNATURE_QUORUM_SEPARATION_OF_DUTIES_VIOLATED",
                "the requester cannot satisfy a separated co-signature requirement",
                ["export.co_signature_quorum_evidence.requester_id"],
            )
        signed_at = member_times.get(key)
        if (
            decision_time is None
            or signed_at is None
            or isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, int)
            or timeout_seconds < 1
        ):
            return result(
                "insufficient_evidence",
                "CO_SIGNATURE_QUORUM_TIME_EVIDENCE_MISSING",
                "decision or co-signature timing evidence is incomplete",
                [
                    "export.permit_decision.canonical_payload.issued_at",
                    "export.co_signature_evidence[].claim.signed_at",
                ],
            )
        elapsed = (signed_at - decision_time).total_seconds()
        if elapsed < 0 or elapsed > timeout_seconds:
            return result(
                "disproved",
                "CO_SIGNATURE_QUORUM_TIMEOUT",
                "a counted co-signature is outside the permitted time window",
                [
                    "export.co_signature_quorum_evidence.requirement.timeout_seconds",
                    "export.co_signature_evidence[].claim.signed_at",
                ],
            )
        counted.add(signer_id)

    minimum = requirement.get("min_approvals")
    if minimum == "all":
        required_count = len(eligible)
    elif isinstance(minimum, int) and not isinstance(minimum, bool):
        required_count = minimum
    elif isinstance(minimum, Mapping):
        n = minimum.get("n")
        of = minimum.get("of")
        if (
            isinstance(n, bool)
            or not isinstance(n, int)
            or isinstance(of, bool)
            or not isinstance(of, int)
            or n < 1
            or of != len(eligible)
            or n > of
        ):
            return result(
                "disproved",
                "CO_SIGNATURE_QUORUM_THRESHOLD_INVALID",
                "n-of-m threshold does not match the trusted eligible signer set",
                ["export.co_signature_quorum_evidence.requirement.min_approvals"],
            )
        required_count = n
    else:
        return result(
            "disproved",
            "CO_SIGNATURE_QUORUM_THRESHOLD_INVALID",
            "co-signature threshold is invalid",
            ["export.co_signature_quorum_evidence.requirement.min_approvals"],
        )
    if required_count < 1 or required_count > len(eligible):
        return result(
            "disproved",
            "CO_SIGNATURE_QUORUM_THRESHOLD_INVALID",
            "co-signature threshold exceeds the eligible signer set",
            ["export.co_signature_quorum_evidence.requirement.min_approvals"],
        )
    if len(counted) < required_count:
        return result(
            "insufficient_evidence",
            "CO_SIGNATURE_QUORUM_NOT_SATISFIED",
            (
                f"supported eligible co-signatures {len(counted)} are below "
                f"required threshold {required_count}"
            ),
            ["claim.permit.co_signature.v2"],
        )
    return result(
        "supported",
        "CO_SIGNATURE_QUORUM_SUPPORTED",
        (
            f"co-signature quorum is satisfied by {len(counted)} distinct "
            f"eligible signer(s)"
        ),
        [
            "export.permit_decision",
            "export.co_signature_quorum_evidence",
            "claim.permit.co_signature.v2",
        ],
    )


def _flatten_key_status_event_refs(manifest: Mapping[str, Any]) -> list[dict[str, Any]]:
    refs: list[dict[str, Any]] = []
    for entry in manifest.get("keys", []):
        if not isinstance(entry, dict):
            continue
        for ref in entry.get("event_refs", []):
            if isinstance(ref, dict):
                refs.append(ref)
    return refs


def _find_key_status_entry(
    manifest: Mapping[str, Any],
    *,
    account_id: str,
    key_scope: str,
    key_id: str,
) -> dict[str, Any] | None:
    for entry in manifest.get("keys", []):
        if not isinstance(entry, dict):
            continue
        if (
            entry.get("account_id") == account_id
            and entry.get("key_scope") == key_scope
            and entry.get("key_id") == key_id
        ):
            return entry
    return None


def _key_status_predicate_for_head(head_sequence: int) -> dict[str, Any]:
    predicate = strict_json.loads(_canonical_json(KEY_STATUS_COMPLETENESS_PREDICATE))
    predicate["ranges"] = {"sequence_number": {"gte": 0, "lte": head_sequence}}
    return predicate


def _key_status_scope_commitment(
    sidecar: Mapping[str, Any],
    *,
    head_sequence: int,
) -> Mapping[str, Any] | None:
    expected_hash = _predicate_hash(_key_status_predicate_for_head(head_sequence))
    for commitment in sidecar.get("scope_commitments", []):
        if not isinstance(commitment, dict):
            continue
        if commitment.get("predicate_value_hash") == expected_hash:
            return commitment
    return None


def _key_status_subject_error(subject: Any) -> str | None:
    if not isinstance(subject, Mapping):
        return "key-status subject is missing"
    required = {
        "account_id",
        "key_scope",
        "key_id",
        "comparison_instant",
        "comparison_instant_source",
    }
    if not required <= set(subject):
        return "key-status subject is missing required fields"
    if not _is_uuid_str(subject.get("account_id")):
        return "key-status subject account_id must be a UUID string"
    if not all(_is_nonempty_str(subject.get(field)) for field in ("key_scope", "key_id")):
        return "key-status subject identity fields are malformed"
    if subject.get("key_scope") not in KEY_STATUS_MANIFEST_SCOPES:
        return "key-status subject key_scope is unsupported"
    if not _SHA256_HEX_RE.fullmatch(str(subject.get("key_id") or "")):
        return "key-status subject key_id must be lowercase sha256 hex"
    if subject.get("comparison_instant_source") != "signed_bytes":
        return "key-status comparison_instant must be resolved from signed bytes"
    if _parse_iso_or_none(subject.get("comparison_instant")) is None:
        return "key-status comparison_instant is malformed"
    expected_status = subject.get("expected_status", "revoked")
    if expected_status not in {"revoked", "not_revoked"}:
        return "key-status expected_status is unsupported"
    return None


def _adjudicate_key_status_completeness_v1(
    *,
    key_status_manifest: dict[str, Any] | None,
    subject: Mapping[str, Any] | None,
    sidecar: dict[str, Any] | None,
    checkpoint: dict[str, Any] | None,
    pinned_key_manifest_source: str | None = None,
    semantics_dispatch: SemanticsDispatch | None = None,
) -> ClaimVerdict:
    subject_error = _key_status_subject_error(subject)
    if subject_error is not None:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="insufficient_evidence",
            reason_code="KEY_STATUS_COMPLETENESS_SUBJECT_MISSING",
            message=subject_error,
        )
    assert subject is not None
    comparison_instant = _parse_iso_or_none(subject.get("comparison_instant"))
    assert comparison_instant is not None

    if key_status_manifest is None or not isinstance(key_status_manifest, dict):
        return _key_status_completeness_claim(
            subject=subject,
            verdict="insufficient_evidence",
            reason_code="KEY_STATUS_COMPLETENESS_MANIFEST_MISSING",
            message="key-status manifest evidence is absent",
        )
    schema_error = _key_status_manifest_schema_error(key_status_manifest)
    if schema_error is not None:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="disproved",
            reason_code="KEY_STATUS_COMPLETENESS_MANIFEST_INVALID",
            message=schema_error,
        )
    signature_ok, signature_error = _verify_key_status_manifest_signature(
        key_status_manifest,
        pinned_key_manifest_source=pinned_key_manifest_source,
    )
    if not signature_ok:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="disproved",
            reason_code="KEY_STATUS_COMPLETENESS_MANIFEST_SIGNATURE_INVALID",
            message=signature_error or "key-status manifest signature is invalid",
        )

    computed_at = _parse_iso_or_none(key_status_manifest["computed_at"])
    assert computed_at is not None
    if computed_at <= comparison_instant:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="insufficient_evidence",
            reason_code="KEY_STATUS_COMPLETENESS_STALE_MANIFEST",
            message="key-status manifest computed_at must be strictly after comparison_instant",
        )
    manifest_account_id = key_status_manifest.get("account_id")
    if manifest_account_id is not None and manifest_account_id != subject["account_id"]:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="disproved",
            reason_code="KEY_STATUS_COMPLETENESS_SUBJECT_MISMATCH",
            message="key-status manifest account_id does not match subject account_id",
        )

    scope_result = _adjudicate_checkpoint_scope_state_v1(
        sidecar,
        checkpoint=checkpoint,
        key_manifest_source=pinned_key_manifest_source or _pinned_key_manifest_source(),
        semantics_dispatch=semantics_dispatch,
    )
    if scope_result.claim.aggregate_verdict != verdict_value("supported"):
        return _key_status_completeness_claim(
            subject=subject,
            verdict=scope_result.claim.aggregate_verdict,
            reason_code=scope_result.claim.reason_code
            or "KEY_STATUS_COMPLETENESS_SCOPE_STATE_UNSUPPORTED",
            message=scope_result.claim.message
            or "checkpoint.scope_state.v1 did not support key-status completeness",
            evidence=["checkpoint.scope_state.v1", "key_status_manifest"],
        )
    assert sidecar is not None and checkpoint is not None
    chain_heads = checkpoint.get("chain_heads") if isinstance(checkpoint, dict) else {}
    head = chain_heads.get(sidecar.get("chain_scope")) if isinstance(chain_heads, dict) else None
    head_sequence = head.get("sequence_number") if isinstance(head, dict) else None
    if not _is_nonbool_int(head_sequence) or int(head_sequence) < 0:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="disproved",
            reason_code="KEY_STATUS_COMPLETENESS_SCOPE_BOUNDARY_INVALID",
            message="checkpoint head sequence_number is malformed",
        )
    commitment = _key_status_scope_commitment(sidecar, head_sequence=int(head_sequence))
    if commitment is None:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="insufficient_evidence",
            reason_code="KEY_STATUS_COMPLETENESS_SCOPE_COMMITMENT_MISSING",
            message="scope-state sidecar has no [0, head] key.status.v1 commitment",
        )

    event_refs = _flatten_key_status_event_refs(key_status_manifest)
    seen_refs: set[tuple[str, str]] = set()
    for ref in event_refs:
        seq = ref.get("sequence_number")
        if not _is_nonbool_int(seq) or int(seq) < 1 or int(seq) > int(head_sequence):
            return _key_status_completeness_claim(
                subject=subject,
                verdict="disproved",
                reason_code="KEY_STATUS_COMPLETENESS_EVENT_REF_OUT_OF_SCOPE",
                message="key-status event_ref sequence_number is outside [1, checkpoint head]",
            )
        identity = (str(ref.get("event_id")), str(ref.get("record_hash")))
        if identity in seen_refs:
            return _key_status_completeness_claim(
                subject=subject,
                verdict="disproved",
                reason_code="KEY_STATUS_COMPLETENESS_EVENT_REF_DUPLICATE",
                message="key-status manifest contains duplicate event_refs",
            )
        seen_refs.add(identity)

    matching_count = commitment.get("matching_count")
    if not _is_nonbool_int(matching_count) or int(matching_count) != len(event_refs):
        return _key_status_completeness_claim(
            subject=subject,
            verdict="disproved",
            reason_code="KEY_STATUS_COMPLETENESS_EVENT_REF_COUNT_MISMATCH",
            message="key-status manifest event_refs do not match scope-state key.status.v1 count",
        )

    entry = _find_key_status_entry(
        key_status_manifest,
        account_id=str(subject["account_id"]),
        key_scope=str(subject["key_scope"]),
        key_id=str(subject["key_id"]),
    )
    if entry is None:
        return _key_status_completeness_claim(
            subject=subject,
            verdict="insufficient_evidence",
            reason_code="KEY_STATUS_COMPLETENESS_KEY_MISSING",
            message="key-status manifest has no entry for the subject key",
        )
    expected_status = subject.get("expected_status", "revoked")
    if expected_status == "revoked":
        if entry.get("status") != "revoked":
            return _key_status_completeness_claim(
                subject=subject,
                verdict="disproved",
                reason_code="KEY_STATUS_COMPLETENESS_STATUS_NOT_REVOKED",
                message="subject key status is not revoked in the signed key-status manifest",
            )
        revoked_at = _parse_iso_or_none(entry.get("revoked_at"))
        if revoked_at is None or revoked_at > comparison_instant:
            return _key_status_completeness_claim(
                subject=subject,
                verdict="disproved",
                reason_code="KEY_STATUS_COMPLETENESS_REVOKED_AFTER_COMPARISON",
                message="subject key was not revoked at or before the signed comparison instant",
            )
        subject_refs = [
            ref
            for ref in entry.get("event_refs", [])
            if isinstance(ref, dict) and ref.get("status") == "revoked"
        ]
        if not subject_refs:
            return _key_status_completeness_claim(
                subject=subject,
                verdict="insufficient_evidence",
                reason_code="KEY_STATUS_COMPLETENESS_EVENT_REF_MISSING",
                message="revoked subject key has no key.status.v1 event_ref",
            )
    else:
        terminal_times = [
            parsed
            for field in ("revoked_at", "compromised_at")
            if (parsed := _parse_iso_or_none(entry.get(field))) is not None
        ]
        if any(terminal_time <= comparison_instant for terminal_time in terminal_times):
            return _key_status_completeness_claim(
                subject=subject,
                verdict="disproved",
                reason_code="KEY_STATUS_COMPLETENESS_TERMINAL_STATUS_AT_COMPARISON",
                message="subject key was revoked or compromised at or before the signed comparison instant",
            )

    return _key_status_completeness_claim(
        subject=subject,
        verdict="supported",
        reason_code="KEY_STATUS_COMPLETENESS_SUPPORTED",
        message="signed key-status manifest is fresh, pinned, and complete against checkpoint scope-state count",
    )


def _load_json_file_if_present(path: Path) -> tuple[dict[str, Any] | None, bytes | None]:
    try:
        raw = path.read_bytes()
        value = strict_json.loads(raw.decode("utf-8"))
    except Exception:
        return None, None
    return (value if isinstance(value, dict) else None), raw


def _resolve_scope_checkpoint(
    *,
    manifest_path: Path,
    explicit_checkpoint: str | None = None,
) -> dict[str, Any] | None:
    candidates: list[Path] = []
    if explicit_checkpoint:
        candidates.append(Path(explicit_checkpoint))
    candidates.extend(
        [
            manifest_path.parent / "checkpoint.json",
            manifest_path.parent.parent / "checkpoint.json",
            manifest_path.parent.parent / "pack" / "checkpoint.json",
        ]
    )
    for candidate in candidates:
        value, _raw = _load_json_file_if_present(candidate)
        if value is not None:
            return value
    return None


def _sidecar_candidate_paths(
    *,
    manifest_path: Path,
    reference: dict[str, Any],
    explicit_sidecar: str | None = None,
) -> list[Path]:
    candidates: list[Path] = []
    if explicit_sidecar:
        candidates.append(Path(explicit_sidecar))
    storage_uri = reference.get("storage_uri")
    if isinstance(storage_uri, str) and storage_uri:
        storage_path = Path(storage_uri)
        if storage_path.is_absolute():
            candidates.append(storage_path)
        else:
            candidates.append(manifest_path.parent / storage_path)
            candidates.append(manifest_path.parent.parent / storage_path)
    candidates.extend(
        [
            manifest_path.parent / "sidecars" / SCOPE_STATE_SIDECAR_FILE,
            manifest_path.parent.parent / "sidecars" / SCOPE_STATE_SIDECAR_FILE,
            manifest_path.parent / SCOPE_STATE_SIDECAR_FILE,
        ]
    )
    unique: list[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        key = str(candidate)
        if key not in seen:
            unique.append(candidate)
            seen.add(key)
    return unique


def _resolve_scope_sidecar(
    *,
    manifest_path: Path,
    reference: dict[str, Any],
    explicit_sidecar: str | None = None,
) -> tuple[dict[str, Any] | None, bytes | None]:
    for candidate in _sidecar_candidate_paths(
        manifest_path=manifest_path,
        reference=reference,
        explicit_sidecar=explicit_sidecar,
    ):
        value, raw = _load_json_file_if_present(candidate)
        if value is not None and raw is not None:
            return value, raw
    return None, None


def _scope_export_declaration_present(export_data: bytes) -> bool:
    try:
        document = _load_export_json_document(export_data)
    except Exception:
        return False
    return (
        isinstance(document, dict)
        and isinstance(document.get("scope_faithfulness"), dict)
        and document["scope_faithfulness"].get("version") == SCOPE_FAITHFULNESS_VERSION
    )


def _normalize_scope_record(record: Any) -> Any:
    if not isinstance(record, dict):
        return record
    source = record.get("chain_entry_ref")
    if not isinstance(source, dict):
        source = record

    payload: dict[str, Any] = {}
    for candidate in (
        record.get("payload_json"),
        source.get("payload_json"),
        record.get("payload"),
        source.get("payload"),
    ):
        if isinstance(candidate, dict):
            payload.update(candidate)
    for field in _SCOPE_RECORD_PAYLOAD_FALLBACK_FIELDS:
        if field not in payload and field in record:
            payload[field] = record[field]
        if field not in payload and field in source:
            payload[field] = source[field]
    if "event_type" not in payload:
        event_type = _first_present(record, "event_type")
        if event_type is None:
            event_type = _first_present(source, "event_type")
        if isinstance(event_type, str):
            payload["event_type"] = event_type

    normalized: dict[str, Any] = {}
    aliases = {
        "record_hash": ("record_hash", "chain_entry_hash"),
        "prev_hash": ("prev_hash", "previous_record_hash"),
        "chain_format_version": ("chain_format_version", "format_version"),
    }
    for field in _SCOPE_RECORD_FIELDS:
        keys = aliases.get(field, (field,))
        value = _first_present(record, *keys)
        if value is None:
            value = _first_present(source, *keys)
        normalized[field] = value
    normalized["payload_json"] = payload
    return normalized


def _normalize_scope_segment(segment: Any) -> Any:
    if not isinstance(segment, dict):
        return segment
    normalized = dict(segment)
    end = normalized.get("declared_end")
    if isinstance(end, dict):
        normalized["declared_end"] = {
            key: end.get(key)
            for key in (
                "checkpoint_id",
                "chain_scope",
                "sequence_number",
                "last_record_hash",
                "boundary_policy",
            )
        }
    evidence = normalized.get("chain_evidence")
    if isinstance(evidence, dict):
        normalized_evidence = dict(evidence)
        for list_name in ("disclosure_records", "proof_bridge_records"):
            records = evidence.get(list_name)
            if isinstance(records, list):
                normalized_evidence[list_name] = [
                    _normalize_scope_record(record) for record in records
                ]
        normalized["chain_evidence"] = normalized_evidence
    return normalized


def _scope_segment_schema_error(segment: Any) -> str | None:
    if not _exact_keys(
        segment,
        {
            "segment_id",
            "declared_scope",
            "declared_start",
            "declared_end",
            "scope_state_reference",
            "canonical_filters",
            "chain_evidence",
        },
    ):
        return "scope_faithfulness segment fields do not match v1"
    if not _is_nonempty_str(segment.get("segment_id")):
        return "segment_id must be a non-empty string"
    scope = segment.get("declared_scope")
    if not _exact_keys(
        scope,
        {
            "version",
            "scope_kind",
            "chain_scope",
            "population_label",
            "predicate",
            "presentation_policy",
        },
    ):
        return "declared_scope fields do not match v1"
    if scope.get("version") != SCOPE_DECLARATION_VERSION or scope.get("scope_kind") not in {
        "declared_population",
        "declared_sample",
    }:
        return "declared_scope version or scope_kind is unsupported"
    if not _is_nonempty_str(scope.get("chain_scope")) or not _is_nonempty_str(
        scope.get("population_label")
    ):
        return "declared_scope chain_scope and population_label must be non-empty strings"
    policy = scope.get("presentation_policy")
    if not _exact_keys(policy, {"version", "policy_kind", "policy_parameters"}):
        return "presentation_policy fields do not match v1"
    if policy.get("version") != PRESENTATION_POLICY_VERSION or policy.get("policy_kind") not in {
        "none",
        "plan_tier",
        "section",
        "field_redaction",
    }:
        return "presentation_policy is unsupported"
    if not isinstance(policy.get("policy_parameters"), dict):
        return "presentation_policy.policy_parameters must be an object"

    start = segment.get("declared_start")
    if not isinstance(start, dict) or not _is_nonempty_str(start.get("kind")):
        return "declared_start must be an object with a kind"
    if start["kind"] == "genesis":
        if (
            not _exact_keys(start, {"kind", "chain_scope", "sequence_number", "genesis_prev_hash"})
            or start.get("sequence_number") != 1
        ):
            return "genesis declared_start fields do not match v1"
    elif start["kind"] == "predecessor_proof":
        if not _exact_keys(
            start,
            {
                "kind",
                "chain_scope",
                "predecessor_sequence_number",
                "predecessor_record_hash",
                "first_evidence_sequence_number",
            },
        ):
            return "predecessor_proof declared_start fields do not match v1"
    elif start["kind"] == "checkpoint_anchor":
        if not _exact_keys(
            start, {"kind", "checkpoint_id", "chain_scope", "sequence_number", "last_record_hash"}
        ):
            return "checkpoint_anchor declared_start fields do not match v1"
    else:
        return "declared_start kind is unsupported"
    if not _is_nonempty_str(start.get("chain_scope")):
        return "declared_start.chain_scope must be a non-empty string"

    end = segment.get("declared_end")
    if not _exact_keys(
        end,
        {"checkpoint_id", "chain_scope", "sequence_number", "last_record_hash", "boundary_policy"},
    ):
        return "declared_end fields do not match v1"
    if (
        not _is_nonempty_str(end.get("checkpoint_id"))
        or not _is_nonempty_str(end.get("chain_scope"))
        or not _is_nonempty_str(end.get("last_record_hash"))
    ):
        return "declared_end checkpoint_id, chain_scope, and last_record_hash must be non-empty strings"
    if not _is_nonbool_int(end.get("sequence_number")) or end["sequence_number"] < 0:
        return "declared_end.sequence_number must be a non-negative integer"
    if end.get("boundary_policy") not in {"explicit_checkpoint", "latest_checkpoint_at_export"}:
        return "declared_end.boundary_policy is unsupported"

    reference = segment.get("scope_state_reference")
    if not _exact_keys(
        reference,
        {"artifact_type", "scope_state_id", "checkpoint_id", "chain_scope", "artifact_hash"},
    ) and not _exact_keys(
        reference,
        {
            "artifact_type",
            "scope_state_id",
            "checkpoint_id",
            "chain_scope",
            "artifact_hash",
            "storage_uri",
        },
    ):
        return "scope_state_reference fields do not match v1"
    if reference.get("artifact_type") != "checkpoint_scope_state":
        return "scope_state_reference.artifact_type must be checkpoint_scope_state"
    for field in ("scope_state_id", "checkpoint_id", "chain_scope"):
        if not _is_nonempty_str(reference.get(field)):
            return f"scope_state_reference.{field} must be a non-empty string"
    if not _is_hash(reference.get("artifact_hash")):
        return "scope_state_reference.artifact_hash must be sha256:<hex>"

    filters = segment.get("canonical_filters")
    if not _exact_keys(filters, {"canonicalization_profile", "raw_filters", "filters_hash"}):
        return "canonical_filters fields do not match v1"
    if filters.get("canonicalization_profile") != "keel.canonical_json.payload.v1":
        return "canonical_filters canonicalization_profile is unsupported"
    if not isinstance(filters.get("raw_filters"), dict) or not _is_hash(
        filters.get("filters_hash")
    ):
        return "canonical_filters raw_filters and filters_hash are malformed"

    evidence = segment.get("chain_evidence")
    if not _exact_keys(evidence, {"disclosure_records", "proof_bridge_records"}):
        return "chain_evidence fields do not match v1"
    for list_name in ("disclosure_records", "proof_bridge_records"):
        records = evidence.get(list_name)
        if not isinstance(records, list):
            return f"chain_evidence.{list_name} must be an array"
        for index, record in enumerate(records):
            if not _exact_keys(
                record,
                {
                    "event_id",
                    "event_type",
                    "chain_scope",
                    "sequence_number",
                    "record_hash",
                    "prev_hash",
                    "created_at",
                    "chain_format_version",
                    "payload_json",
                },
            ):
                return f"{list_name}[{index}] fields do not match v1"
            if (
                not _is_nonempty_str(record.get("event_id"))
                or not _is_nonempty_str(record.get("event_type"))
                or not _is_nonempty_str(record.get("chain_scope"))
            ):
                return f"{list_name}[{index}] identity fields must be non-empty strings"
            if (
                not _is_nonbool_int(record.get("sequence_number"))
                or int(record["sequence_number"]) < 1
            ):
                return f"{list_name}[{index}].sequence_number must be a positive integer"
            if not _is_nonempty_str(record.get("record_hash")) or not _is_nonempty_str(
                record.get("prev_hash")
            ):
                return f"{list_name}[{index}] hash fields must be non-empty strings"
            if not _is_nonempty_str(record.get("created_at")) or not _is_nonempty_str(
                record.get("chain_format_version")
            ):
                return f"{list_name}[{index}] created_at and chain_format_version must be non-empty strings"
            if not isinstance(record.get("payload_json"), dict):
                return f"{list_name}[{index}].payload_json must be an object"
    return None


def _declared_start_sequence(start: dict[str, Any]) -> int:
    if start["kind"] == "genesis":
        return 1
    if start["kind"] == "predecessor_proof":
        return int(start["first_evidence_sequence_number"])
    return int(start["sequence_number"]) + 1


def _ordered_scope_evidence(segment: dict[str, Any]) -> list[dict[str, Any]]:
    evidence = segment["chain_evidence"]
    return sorted(
        [*evidence["disclosure_records"], *evidence["proof_bridge_records"]],
        key=lambda item: (
            int(item["sequence_number"]),
            str(item["event_id"]),
            str(item["record_hash"]),
        ),
    )


def _check_scope_start(segment: dict[str, Any]) -> tuple[str | None, str | None]:
    start = segment["declared_start"]
    records = _ordered_scope_evidence(segment)
    if not records:
        if (
            segment["declared_scope"]["predicate"]
            and not segment["chain_evidence"]["disclosure_records"]
        ):
            return None, None
        return "EXPORT_CHAIN_PROOF_MISSING", "scope-faithfulness segment has no chain evidence"
    first = records[0]
    if start["kind"] == "genesis":
        if first["sequence_number"] != 1 or first["prev_hash"] != start["genesis_prev_hash"]:
            return (
                "EXPORT_BOUNDARY_START_MISMATCH",
                "first supplied evidence does not match declared genesis start",
            )
        return None, None
    if start["kind"] == "predecessor_proof":
        if (
            first["sequence_number"] != start["first_evidence_sequence_number"]
            or first["prev_hash"] != start["predecessor_record_hash"]
        ):
            return (
                "EXPORT_BOUNDARY_START_MISMATCH",
                "first supplied evidence does not chain from declared predecessor proof",
            )
        for bridge in segment["chain_evidence"]["proof_bridge_records"]:
            if (
                bridge["sequence_number"] == start["predecessor_sequence_number"]
                and bridge["record_hash"] != start["predecessor_record_hash"]
            ):
                return (
                    "EXPORT_BOUNDARY_START_MISMATCH",
                    "supplied predecessor bridge record hash does not match declared predecessor",
                )
        return None, None
    if start["kind"] == "checkpoint_anchor":
        if (
            first["sequence_number"] != start["sequence_number"] + 1
            or first["prev_hash"] != start["last_record_hash"]
        ):
            return (
                "EXPORT_BOUNDARY_START_MISMATCH",
                "first supplied evidence does not extend declared checkpoint anchor",
            )
        return None, None
    return "EXPORT_BOUNDARY_START_MISMATCH", "declared_start kind is unsupported"


def _check_scope_continuity(segment: dict[str, Any]) -> tuple[str | None, str | None]:
    records = _ordered_scope_evidence(segment)
    seen_sequences: set[int] = set()
    previous: dict[str, Any] | None = None
    for record in records:
        seq = int(record["sequence_number"])
        if seq in seen_sequences:
            return "EXPORT_CHAIN_PROOF_DISCONTINUITY", "duplicate sequence_number in chain evidence"
        seen_sequences.add(seq)
        if previous is not None:
            if seq <= int(previous["sequence_number"]):
                return (
                    "EXPORT_CHAIN_PROOF_DISCONTINUITY",
                    "chain evidence sequence numbers are not increasing",
                )
            if record["prev_hash"] != previous["record_hash"]:
                return (
                    "EXPORT_CHAIN_PROOF_DISCONTINUITY",
                    "chain evidence prev_hash does not match previous record_hash",
                )
        previous = record
    return None, None


def _latest_freshness_evidence(export_document: dict[str, Any], segment: dict[str, Any]) -> Any:
    # Only from the signed export: no signature covers these names in a manifest.
    segment_id = segment.get("segment_id")
    for source in (
        # Only from the signed export: no signature covers these manifest fields.
        export_document.get("scope_faithfulness_freshness"),
        export_document.get("checkpoint_selection_evidence"),
    ):
        if isinstance(source, dict):
            if isinstance(source.get(str(segment_id)), dict):
                return source[str(segment_id)]
            return source
    return None


def _check_latest_checkpoint_policy(
    export_document: dict[str, Any],
    segment: dict[str, Any],
) -> tuple[str | None, str | None]:
    end = segment["declared_end"]
    if end.get("boundary_policy") != "latest_checkpoint_at_export":
        return None, None
    evidence = _latest_freshness_evidence(export_document, segment)
    if evidence is None:
        return (
            "EXPORT_BOUNDARY_FRESHNESS_EVIDENCE_MISSING",
            "latest-at-export boundary policy lacks signed freshness evidence",
        )
    later_items: list[Any] = []
    if isinstance(evidence, dict):
        if isinstance(evidence.get("later_checkpoints"), list):
            later_items.extend(evidence["later_checkpoints"])
        if isinstance(evidence.get("observed_checkpoints"), list):
            later_items.extend(evidence["observed_checkpoints"])
        if "sequence_number" in evidence:
            later_items.append(evidence)
    elif isinstance(evidence, list):
        later_items.extend(evidence)
    for item in later_items:
        if not isinstance(item, dict):
            continue
        if item.get("chain_scope") not in {None, end["chain_scope"]}:
            continue
        sequence = item.get("sequence_number")
        if _is_nonbool_int(sequence) and int(sequence) > int(end["sequence_number"]):
            return (
                "EXPORT_BOUNDARY_STALE_CHECKPOINT",
                "freshness evidence shows a later checkpoint was available at export time",
            )
        checkpoint_id = item.get("checkpoint_id")
        if (
            isinstance(checkpoint_id, str)
            and checkpoint_id
            and checkpoint_id != end["checkpoint_id"]
            and _is_nonbool_int(sequence)
        ):
            return "EXPORT_BOUNDARY_STALE_CHECKPOINT", "freshness evidence names a later checkpoint"
    return None, None


def _adjudicate_export_scope_faithfulness_v1(
    *,
    export_data: bytes,
    manifest: dict[str, Any],
    manifest_path: Path,
    key_manifest_source: str | None,
    semantics_dispatch: SemanticsDispatch | None = None,
    explicit_sidecar: str | None = None,
    explicit_checkpoint: str | None = None,
) -> list[ClaimVerdict]:
    try:
        export_document = _load_export_json_document(export_data)
    except Exception as exc:
        return [
            _export_scope_claim(
                segment_id=None,
                verdict="disproved",
                reason_code="EXPORT_SCOPE_DECLARATION_SCHEMA_INVALID",
                message=f"export payload is not JSON: {exc}",
            )
        ]
    if not isinstance(export_document, dict):
        return [
            _export_scope_claim(
                segment_id=None,
                verdict="disproved",
                reason_code="EXPORT_SCOPE_DECLARATION_SCHEMA_INVALID",
                message="export payload must be a JSON object",
            )
        ]
    block = export_document.get("scope_faithfulness")
    if not isinstance(block, dict):
        return [
            _export_scope_claim(
                segment_id=None,
                verdict="insufficient_evidence",
                reason_code="EXPORT_SCOPE_DECLARATION_MISSING",
                message="signed export payload has no scope_faithfulness block",
            )
        ]
    if (
        set(block.keys()) != {"version", "segments"}
        or block.get("version") != SCOPE_FAITHFULNESS_VERSION
        or not isinstance(block.get("segments"), list)
        or not block["segments"]
    ):
        return [
            _export_scope_claim(
                segment_id=None,
                verdict="disproved",
                reason_code="EXPORT_SCOPE_DECLARATION_SCHEMA_INVALID",
                message="scope_faithfulness block violates v1 schema",
            )
        ]

    checkpoint = _resolve_scope_checkpoint(
        manifest_path=manifest_path,
        explicit_checkpoint=explicit_checkpoint,
    )
    sidecar_claims: list[ClaimVerdict] = []
    export_subjects: list[VerdictSubject] = []
    export_failure: tuple[str, str, str] | None = None
    for raw_segment in block["segments"]:
        segment = _normalize_scope_segment(raw_segment)
        segment_id = (
            segment.get("segment_id")
            if isinstance(segment, dict) and isinstance(segment.get("segment_id"), str)
            else None
        )
        schema_error = _scope_segment_schema_error(segment)
        if schema_error is not None:
            export_failure = ("disproved", "EXPORT_SCOPE_DECLARATION_SCHEMA_INVALID", schema_error)
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="disproved",
                    reason_code="EXPORT_SCOPE_DECLARATION_SCHEMA_INVALID",
                    message=schema_error,
                    evidence=["export.scope_faithfulness.segments"],
                )
            )
            break

        predicate_error, predicate_message = _validate_scope_predicate(
            segment["declared_scope"]["predicate"]
        )
        if predicate_error is not None:
            verdict = (
                "unverifiable_scope"
                if predicate_error == "EXPORT_SCOPE_PREDICATE_UNSUPPORTED"
                else "disproved"
            )
            export_failure = (
                verdict,
                predicate_error,
                predicate_message or "declared predicate is unsupported or malformed",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict=verdict,
                    reason_code=predicate_error,
                    message=predicate_message,
                    evidence=["export.scope_faithfulness.declared_scope.predicate"],
                )
            )
            break

        start_sequence = _declared_start_sequence(segment["declared_start"])
        if start_sequence > int(segment["declared_end"]["sequence_number"]):
            export_failure = (
                "disproved",
                "EXPORT_BOUNDARY_START_AFTER_END",
                "declared_start sequence is after declared_end sequence",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="disproved",
                    reason_code="EXPORT_BOUNDARY_START_AFTER_END",
                    message="declared_start sequence is after declared_end sequence",
                    evidence=[
                        "export.scope_faithfulness.declared_start",
                        "export.scope_faithfulness.declared_end",
                    ],
                )
            )
            break

        filters = segment["canonical_filters"]
        actual_filters_hash = _prefixed_sha256(_canonical_json_bytes(filters["raw_filters"]))
        if actual_filters_hash != filters["filters_hash"]:
            export_failure = (
                "disproved",
                "EXPORT_RAW_FILTERS_HASH_MISMATCH",
                "canonical_filters.raw_filters do not hash to filters_hash",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="disproved",
                    reason_code="EXPORT_RAW_FILTERS_HASH_MISMATCH",
                    message="canonical_filters.raw_filters do not hash to filters_hash",
                    evidence=["export.scope_faithfulness.canonical_filters"],
                )
            )
            break

        reference = segment["scope_state_reference"]
        sidecar, sidecar_bytes = _resolve_scope_sidecar(
            manifest_path=manifest_path,
            reference=reference,
            explicit_sidecar=explicit_sidecar,
        )
        if sidecar is None or sidecar_bytes is None:
            scope_state_claim = _scope_state_claim(
                sidecar=None,
                verdict="insufficient_evidence",
                reason_code="CHECKPOINT_SCOPE_STATE_MISSING",
                message="export references an absent scope-state sidecar",
            )
            sidecar_claims.append(scope_state_claim)
            export_failure = (
                "insufficient_evidence",
                "CHECKPOINT_SCOPE_STATE_MISSING",
                "export references an absent scope-state sidecar",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="insufficient_evidence",
                    reason_code="CHECKPOINT_SCOPE_STATE_MISSING",
                    message="export references an absent scope-state sidecar",
                    evidence=["export.scope_faithfulness.scope_state_reference"],
                )
            )
            break
        if _prefixed_sha256(sidecar_bytes) != reference["artifact_hash"]:
            export_failure = (
                "disproved",
                "EXPORT_SCOPE_STATE_REFERENCE_MISMATCH",
                "scope_state_reference artifact_hash does not match resolved sidecar bytes",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="disproved",
                    reason_code="EXPORT_SCOPE_STATE_REFERENCE_MISMATCH",
                    message="scope_state_reference artifact_hash does not match resolved sidecar bytes",
                    evidence=["export.scope_faithfulness.scope_state_reference"],
                )
            )
            break
        for field in ("artifact_type", "scope_state_id", "checkpoint_id", "chain_scope"):
            if sidecar.get(field) != reference.get(field):
                export_failure = (
                    "disproved",
                    "EXPORT_SCOPE_STATE_REFERENCE_MISMATCH",
                    f"scope_state_reference.{field} does not match resolved sidecar",
                )
                export_subjects.append(
                    _subject(
                        subject_type="scope_faithfulness_segment",
                        subject_id=segment_id,
                        verdict="disproved",
                        reason_code="EXPORT_SCOPE_STATE_REFERENCE_MISMATCH",
                        message=f"scope_state_reference.{field} does not match resolved sidecar",
                        evidence=["export.scope_faithfulness.scope_state_reference"],
                    )
                )
                break
        if export_failure is not None:
            break

        scope_state_result = _adjudicate_checkpoint_scope_state_v1(
            sidecar,
            checkpoint=checkpoint,
            key_manifest_source=key_manifest_source,
            semantics_dispatch=semantics_dispatch,
        )
        sidecar_claims.append(scope_state_result.claim)
        if scope_state_result.claim.aggregate_verdict != verdict_value("supported"):
            verdict = scope_state_result.claim.aggregate_verdict
            reason = scope_state_result.claim.reason_code or "CHECKPOINT_SCOPE_STATE_MISSING"
            message = (
                scope_state_result.claim.message
                or "scope-state sidecar did not support this segment"
            )
            export_failure = (verdict, reason, message)
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict=verdict,
                    reason_code=reason,
                    message=message,
                    evidence=[
                        "export.scope_faithfulness.scope_state_reference",
                        "checkpoint_scope_state",
                    ],
                )
            )
            break

        chain_scope_fields = {
            segment["declared_scope"]["chain_scope"],
            segment["declared_start"]["chain_scope"],
            segment["declared_end"]["chain_scope"],
            reference["chain_scope"],
            sidecar["chain_scope"],
        }
        for record in _ordered_scope_evidence(segment):
            chain_scope_fields.add(record["chain_scope"])
        if len(chain_scope_fields) != 1:
            export_failure = (
                "disproved",
                "EXPORT_SCOPE_CHAIN_SCOPE_MISMATCH",
                "segment fields or records disagree on chain_scope",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="disproved",
                    reason_code="EXPORT_SCOPE_CHAIN_SCOPE_MISMATCH",
                    message="segment fields or records disagree on chain_scope",
                    evidence=["export.scope_faithfulness.segments[].chain_scope"],
                )
            )
            break

        if checkpoint is None or not isinstance(checkpoint.get("chain_heads"), dict):
            export_failure = (
                "insufficient_evidence",
                "CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISSING",
                "referenced checkpoint artifact is absent",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="insufficient_evidence",
                    reason_code="CHECKPOINT_SCOPE_STATE_CHECKPOINT_MISSING",
                    message="referenced checkpoint artifact is absent",
                    evidence=["checkpoint"],
                )
            )
            break
        head = checkpoint["chain_heads"].get(sidecar["chain_scope"])
        end = segment["declared_end"]
        if not isinstance(head, dict):
            export_failure = (
                "disproved",
                "EXPORT_BOUNDARY_END_NOT_CHECKPOINT",
                "declared_end does not name a checkpoint chain head",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="disproved",
                    reason_code="EXPORT_BOUNDARY_END_NOT_CHECKPOINT",
                    message="declared_end does not name a checkpoint chain head",
                    evidence=["export.scope_faithfulness.declared_end", "checkpoint.chain_heads"],
                )
            )
            break
        if (
            end["checkpoint_id"] != sidecar["checkpoint_id"]
            or end["chain_scope"] != sidecar["chain_scope"]
            or end["sequence_number"] != head.get("sequence_number")
            or end["last_record_hash"] != head.get("last_record_hash")
        ):
            export_failure = (
                "disproved",
                "EXPORT_BOUNDARY_CHECKPOINT_MISMATCH",
                "declared_end differs from the sidecar checkpoint head",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="disproved",
                    reason_code="EXPORT_BOUNDARY_CHECKPOINT_MISMATCH",
                    message="declared_end differs from the sidecar checkpoint head",
                    evidence=["export.scope_faithfulness.declared_end", "checkpoint.chain_heads"],
                )
            )
            break

        boundary_error, boundary_message = _check_latest_checkpoint_policy(export_document, segment)
        if boundary_error is not None:
            verdict = (
                "insufficient_evidence"
                if boundary_error == "EXPORT_BOUNDARY_FRESHNESS_EVIDENCE_MISSING"
                else "disproved"
            )
            export_failure = (
                verdict,
                boundary_error,
                boundary_message or "latest checkpoint policy failed",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict=verdict,
                    reason_code=boundary_error,
                    message=boundary_message,
                    evidence=["export.scope_faithfulness.declared_end.boundary_policy"],
                )
            )
            break

        start_error, start_message = _check_scope_start(segment)
        if start_error is not None:
            verdict = (
                "insufficient_evidence"
                if start_error == "EXPORT_CHAIN_PROOF_MISSING"
                else "disproved"
            )
            export_failure = (
                verdict,
                start_error,
                start_message or "declared_start does not match supplied evidence",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict=verdict,
                    reason_code=start_error,
                    message=start_message,
                    evidence=[
                        "export.scope_faithfulness.declared_start",
                        "export.scope_faithfulness.chain_evidence",
                    ],
                )
            )
            break

        continuity_error, continuity_message = _check_scope_continuity(segment)
        if continuity_error is not None:
            export_failure = (
                "disproved",
                continuity_error,
                continuity_message or "chain evidence is discontinuous",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="disproved",
                    reason_code=continuity_error,
                    message=continuity_message,
                    evidence=["export.scope_faithfulness.chain_evidence"],
                )
            )
            break

        predicate = segment["declared_scope"]["predicate"]
        disclosures = segment["chain_evidence"]["disclosure_records"]
        bridges = segment["chain_evidence"]["proof_bridge_records"]
        for record in disclosures:
            if not _scope_predicate_matches(record, predicate):
                export_failure = (
                    "disproved",
                    "EXPORT_SCOPE_PREDICATE_VIOLATED",
                    "a disclosure record does not satisfy the declared predicate",
                )
                export_subjects.append(
                    _subject(
                        subject_type="scope_faithfulness_segment",
                        subject_id=segment_id,
                        verdict="disproved",
                        reason_code="EXPORT_SCOPE_PREDICATE_VIOLATED",
                        message="a disclosure record does not satisfy the declared predicate",
                        evidence=["export.scope_faithfulness.chain_evidence.disclosure_records"],
                    )
                )
                break
        if export_failure is not None:
            break
        for record in bridges:
            if _scope_predicate_matches(record, predicate):
                export_failure = (
                    "disproved",
                    "EXPORT_PROOF_BRIDGE_MISCLASSIFIED",
                    "a proof bridge record satisfies the declared predicate and is misclassified",
                )
                export_subjects.append(
                    _subject(
                        subject_type="scope_faithfulness_segment",
                        subject_id=segment_id,
                        verdict="disproved",
                        reason_code="EXPORT_PROOF_BRIDGE_MISCLASSIFIED",
                        message="a proof bridge record satisfies the declared predicate and is misclassified",
                        evidence=["export.scope_faithfulness.chain_evidence.proof_bridge_records"],
                    )
                )
                break
        if export_failure is not None:
            break

        predicate_value_hash = _predicate_hash(predicate)
        commitment = next(
            (
                item
                for item in sidecar["scope_commitments"]
                if item.get("predicate_value_hash") == predicate_value_hash
            ),
            None,
        )
        if commitment is None:
            export_failure = (
                "insufficient_evidence",
                "EXPORT_SCOPE_COMMITMENT_MISSING",
                "sidecar has no commitment for the declared predicate",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="insufficient_evidence",
                    reason_code="EXPORT_SCOPE_COMMITMENT_MISSING",
                    message="sidecar has no commitment for the declared predicate",
                    evidence=["checkpoint_scope_state.scope_commitments"],
                )
            )
            break

        if commitment["matching_count"] != len(disclosures):
            export_failure = (
                "disproved",
                "EXPORT_SCOPE_CARDINALITY_MISMATCH",
                "signed matching_count differs from disclosure record count",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="disproved",
                    reason_code="EXPORT_SCOPE_CARDINALITY_MISMATCH",
                    message="signed matching_count differs from disclosure record count",
                    evidence=[
                        "checkpoint_scope_state.scope_commitments.matching_count",
                        "export.scope_faithfulness.chain_evidence.disclosure_records",
                    ],
                )
            )
            break

        recomputed_root = _scope_merkle_root(disclosures, predicate_value_hash)
        if recomputed_root != commitment["membership_root_hash"]:
            export_failure = (
                "disproved",
                "EXPORT_SCOPE_MEMBERSHIP_ROOT_MISMATCH",
                "recomputed membership root differs from signed sidecar root",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="disproved",
                    reason_code="EXPORT_SCOPE_MEMBERSHIP_ROOT_MISMATCH",
                    message="recomputed membership root differs from signed sidecar root",
                    evidence=[
                        "checkpoint_scope_state.scope_commitments.membership_root_hash",
                        "export.scope_faithfulness.chain_evidence.disclosure_records",
                    ],
                )
            )
            break

        if not disclosures:
            first = last = None
        else:
            sequences = [int(record["sequence_number"]) for record in disclosures]
            first = min(sequences)
            last = max(sequences)
        if (
            commitment["first_matching_sequence"] != first
            or commitment["last_matching_sequence"] != last
        ):
            export_failure = (
                "disproved",
                "EXPORT_SCOPE_RANGE_MISMATCH",
                "signed matching range differs from disclosure record sequence range",
            )
            export_subjects.append(
                _subject(
                    subject_type="scope_faithfulness_segment",
                    subject_id=segment_id,
                    verdict="disproved",
                    reason_code="EXPORT_SCOPE_RANGE_MISMATCH",
                    message="signed matching range differs from disclosure record sequence range",
                    evidence=[
                        "checkpoint_scope_state.scope_commitments.matching_range",
                        "export.scope_faithfulness.chain_evidence.disclosure_records",
                    ],
                )
            )
            break

        export_subjects.append(
            _subject(
                subject_type="scope_faithfulness_segment",
                subject_id=segment_id,
                verdict="supported",
                reason_code="EXPORT_SCOPE_FAITHFULNESS_SUPPORTED",
                message="scope-faithfulness segment reconciles against the signed scope-state sidecar",
                evidence=["export.scope_faithfulness", "checkpoint_scope_state"],
            )
        )

    if export_failure is None:
        export_claim = ClaimVerdict(
            name="export.scope_faithfulness.v1",
            subjects=export_subjects,
            verdict="supported",
            reason_code="EXPORT_SCOPE_FAITHFULNESS_SUPPORTED",
            message="all scope-faithfulness segments are supported",
            evidence=["export.scope_faithfulness", "checkpoint_scope_state"],
        )
    else:
        verdict, reason_code, message = export_failure
        export_claim = ClaimVerdict(
            name="export.scope_faithfulness.v1",
            subjects=export_subjects,
            verdict=verdict,
            reason_code=reason_code,
            message=message,
            evidence=["export.scope_faithfulness", "checkpoint_scope_state"],
        )
    return [*sidecar_claims, export_claim]


def _count_from_output(stdout: str, label: str) -> int | None:
    match = re.search(rf"{re.escape(label)}:\s+(\d+)", stdout)
    if not match:
        return None
    return int(match.group(1))


def _workflow_claims_from_output(
    *,
    manifest: dict[str, Any],
    stdout: str,
    stderr: str,
    result: int | None,
) -> list[ClaimVerdict]:
    claims: list[ClaimVerdict] = []
    sibling_artifacts = manifest.get("sibling_artifacts")
    sibling_present = isinstance(sibling_artifacts, dict) and isinstance(
        sibling_artifacts.get("workflow_evidence"), dict
    )
    if sibling_present and "WORKFLOW-EVIDENCE: VERIFIED" in stdout:
        claims.append(
            _single_subject_claim(
                "workflow_evidence.sibling_integrity.v1",
                subject_type="workflow_evidence_sibling",
                subject_id="workflow_evidence",
                verdict="supported",
                reason_code="WORKFLOW_SIBLING_INTEGRITY_SUPPORTED",
                message="workflow evidence sibling content hash and signature are valid",
                evidence=["manifest.sibling_artifacts.workflow_evidence"],
            )
        )

    declarations = _count_from_output(stdout, "declarations_verified")
    amendments = _count_from_output(stdout, "amendments_verified")
    if declarations is not None and declarations > 0:
        claims.extend(
            [
                _single_subject_claim(
                    "workflow.declaration_signature.v1",
                    subject_type="workflow_declarations",
                    subject_id="declarations",
                    verdict="supported",
                    reason_code="WORKFLOW_DECLARATION_SIGNATURE_SUPPORTED",
                    message=f"{declarations} workflow declaration signature(s) verified",
                    evidence=["workflow_evidence.declarations"],
                ),
                _single_subject_claim(
                    "workflow.effective_intent_hash.v1",
                    subject_type="workflow_declarations",
                    subject_id="declarations",
                    verdict="supported",
                    reason_code="WORKFLOW_EFFECTIVE_INTENT_HASH_SUPPORTED",
                    message="workflow effective intent hash checks verified",
                    evidence=["workflow_evidence.declarations", "workflow_evidence.amendments"],
                ),
            ]
        )
    if amendments is not None and amendments > 0:
        claims.append(
            _single_subject_claim(
                "workflow.amendment_signature.v1",
                subject_type="workflow_amendments",
                subject_id="amendments",
                verdict="supported",
                reason_code="WORKFLOW_AMENDMENT_SIGNATURE_SUPPORTED",
                message=f"{amendments} workflow amendment signature(s) verified",
                evidence=["workflow_evidence.amendments"],
            )
        )
    snapshot_checks = _count_from_output(stdout, "workflow_state_json checks")
    if snapshot_checks is not None and snapshot_checks > 0:
        claims.append(
            _single_subject_claim(
                "workflow.permit_snapshot.v1",
                subject_type="permit_workflow_snapshot",
                subject_id="workflow_state_json",
                verdict="supported",
                reason_code="WORKFLOW_PERMIT_SNAPSHOT_SUPPORTED",
                message=f"{snapshot_checks} permit workflow snapshot(s) verified",
                evidence=["export.records.workflow_state_json"],
            )
        )
    if "INCIDENT-BUNDLE: VERIFIED" in stdout:
        claims.append(
            _single_subject_claim(
                "incident.bundle_manifest.v1",
                subject_type="incident_bundle",
                subject_id="incident.zip",
                verdict="supported",
                reason_code="INCIDENT_BUNDLE_MANIFEST_SUPPORTED",
                message="incident bundle manifest v2 file set and schemas verified",
                evidence=["incident.zip", "manifest"],
            )
        )

    if result is None:
        return claims
    if result == 0:
        return claims

    reason_code, message = _failure_from_output(stdout, stderr)
    lowered = message.lower()
    if reason_code == WORKFLOW_EVIDENCE_SCHEMA_INVALID:
        if "workflow_evidence content_hash mismatch" in lowered:
            claim_name = "workflow_evidence.sibling_integrity.v1"
            verdict = "disproved"
        elif "declaration_signed_at" in lowered or "declarations[" in lowered:
            claim_name = "workflow.declaration_signature.v1"
            verdict = "insufficient_evidence"
        else:
            claim_name = "workflow.effective_intent_hash.v1"
            verdict = "insufficient_evidence"
    elif reason_code == WORKFLOW_SIGNATURE_INVALID:
        if "amendment" in lowered:
            claim_name = "workflow.amendment_signature.v1"
        elif "workflow_evidence" in lowered:
            claim_name = "workflow_evidence.sibling_integrity.v1"
        else:
            claim_name = "workflow.declaration_signature.v1"
        verdict = "disproved"
    elif reason_code == WORKFLOW_AMENDMENT_ORDER_INVALID:
        claim_name = "workflow.effective_intent_hash.v1"
        verdict = "disproved"
    elif reason_code == WORKFLOW_EFFECTIVE_INTENT_HASH_MISMATCH:
        claim_name = (
            "workflow.permit_snapshot.v1"
            if "permit_records[" in lowered
            else "workflow.effective_intent_hash.v1"
        )
        verdict = "disproved"
    elif reason_code in {INCIDENT_MANIFEST_SCHEMA_INVALID, INCIDENT_UNKNOWN_MANIFEST_VERSION}:
        claim_name = "incident.bundle_manifest.v1"
        verdict = "disproved"
    else:
        claim_name = "workflow.effective_intent_hash.v1"
        verdict = "unverifiable_scope"
    claims.append(
        _single_subject_claim(
            claim_name,
            subject_type="workflow_or_incident",
            subject_id=None,
            verdict=verdict,
            reason_code=reason_code,
            message=message,
            evidence=["export", "manifest"],
        )
    )
    return claims


def _walk_claim_from_output(
    *,
    stdout: str,
    stderr: str,
    result: int,
) -> ClaimVerdict:
    if result == 0 and "WALK-EVENTS: VERIFIED" in stdout:
        # Counts are read from the summary the walk prints last. Earlier lines
        # echo export-supplied values such as chain_scope, which must not be
        # able to stand in for a count.
        summary = stdout.rsplit("WALK-EVENTS: VERIFIED", 1)[-1]
        entries = _count_from_output(summary, "entries_walked")
        bridges = _count_from_output(summary, "proof_bridge_entries") or 0
        evidence = ["export.chain_entries", "export.records.chain_entries"]
        # Proof-bridge entries prove the links between disclosed records; they
        # are not subjects in their own right, so a walk of bridges alone has
        # nothing to adjudicate.
        if entries is not None and entries - bridges <= 0:
            verdict = "insufficient_evidence"
            reason_code = "WALK_NO_EVALUABLE_SUBJECTS"
            message = "walk-events found zero evaluable chain entries"
        elif bridges:
            disclosed = (entries or 0) - bridges
            verdict = "supported"
            reason_code = "WALK_EVENTS_SUPPORTED"
            message = (
                "governance chain local continuity verified across "
                f"{disclosed} disclosed {'record' if disclosed == 1 else 'records'} "
                f"and {bridges} proof-bridge {'entry' if bridges == 1 else 'entries'} "
                "carrying selector metadata only"
            )
            evidence.append(
                "export.scope_faithfulness.segments.chain_evidence.proof_bridge_records"
            )
        else:
            verdict = "supported"
            reason_code = "WALK_EVENTS_SUPPORTED"
            message = "governance chain local continuity verified"
        partial = re.search(r"^  contents_not_checked: (\d+)", stdout, re.MULTILINE)
        if partial is not None and int(partial.group(1)):
            message += (
                f"; the contents of {partial.group(1)} "
                f"{'entry' if partial.group(1) == '1' else 'entries'} were not checked "
                "(payload partly shown or erased)"
            )
        claim = _single_subject_claim(
            "governance_chain.local_continuity.v1",
            subject_type="governance_chain",
            subject_id="chain_entries",
            verdict=verdict,
            reason_code=reason_code,
            message=message,
            evidence=evidence,
        )
        limits = [
            limit
            for limit in (WALK_LIMIT_PAYLOADS, WALK_LIMIT_END)
            if f"  NOT CHECKED: {limit}" in summary
        ]
        return replace(claim, does_not_establish=limits)

    if result == 0 and _NO_CHAIN_ENTRIES_MARKER in stdout:
        # Nothing was walked: the evidence scope carries no chain entries. That
        # is not a disproof, and it is not support either.
        return _single_subject_claim(
            "governance_chain.local_continuity.v1",
            subject_type="governance_chain",
            subject_id="chain_entries",
            verdict="unverifiable_scope",
            reason_code=WALK_NO_CHAIN_ENTRIES,
            message=stdout.strip(),
            evidence=["export.chain_entries", "export.records.chain_entries"],
        )
    reason_code, message = _failure_from_output(stdout, stderr)
    if reason_code in {WALK_END_NOT_CONFIRMED, WALK_CHECKPOINT_INVALID}:
        verdict = "insufficient_evidence"
    elif reason_code in {"EXPORT_STRUCTURE_INVALID", WALK_UNKNOWN_CHAIN_FORMAT}:
        verdict = "unverifiable_scope"
    else:
        verdict = "disproved"
    return _single_subject_claim(
        "governance_chain.local_continuity.v1",
        subject_type="governance_chain",
        subject_id="chain_entries",
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=["export.chain_entries", "export.records.chain_entries"],
    )


def _closure_claims_from_output(
    *,
    stdout: str,
    stderr: str,
    result: int,
) -> list[ClaimVerdict]:
    claims: list[ClaimVerdict] = []
    if result == 0 and "VERIFY-CLOSURE: VERIFIED" in stdout:
        closures = _count_from_output(stdout, "closures_verified") or 0
        digest_checks = _count_from_output(stdout, "digest_checks") or 0
        if closures > 0:
            claims.append(
                _single_subject_claim(
                    "closure.signature.v1",
                    subject_type="closure",
                    subject_id="permit.closed",
                    verdict="supported",
                    reason_code="CLOSURE_SIGNATURE_SUPPORTED",
                    message=f"{closures} closure signature(s) verified",
                    evidence=["export.chain_entries[permit.closed]"],
                )
            )
        else:
            claims.append(
                _single_subject_claim(
                    "closure.signature.v1",
                    subject_type="closure",
                    subject_id="permit.closed",
                    verdict="insufficient_evidence",
                    reason_code="CLOSURE_NO_EVALUABLE_SUBJECTS",
                    message="verify-closure found zero evaluable closure subjects",
                    evidence=["export.chain_entries[permit.closed]"],
                )
            )
        if digest_checks > 0:
            claims.append(
                _single_subject_claim(
                    "closure.digest_consistency.v1",
                    subject_type="closure_digest",
                    subject_id="provider_client_response",
                    verdict="supported",
                    reason_code="CLOSURE_DIGEST_CONSISTENCY_SUPPORTED",
                    message=f"{digest_checks} closure digest reference(s) verified",
                    evidence=["export.chain_entries[permit.closed]"],
                )
            )
        if "dispatch_digest_check: PASS" in stdout:
            claims.append(
                _single_subject_claim(
                    "closure.dispatch_binding.v1",
                    subject_type="closure_dispatch_digest",
                    subject_id="dispatch_request_digest_v1",
                    verdict="supported",
                    reason_code="CLOSURE_DISPATCH_BINDING_SUPPORTED",
                    message="closure dispatch request digest matches permit binding hash",
                    evidence=[
                        "export.records.permit.binding_request_hash",
                        "export.chain_entries[permit.closed]",
                    ],
                )
            )
        return claims

    reason_code, message = _failure_from_output(stdout, stderr)
    if result == 0 and _NO_CHAIN_ENTRIES_MARKER in stdout:
        reason_code, message = CLOSURE_NO_CHAIN_ENTRIES, stdout.strip()
    if reason_code == WALK_CLOSURE_SIGNATURE_INVALID:
        claim_name = "closure.signature.v1"
        verdict = "disproved"
    elif reason_code == WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH:
        claims.append(
            _single_subject_claim(
                "closure.signature.v1",
                subject_type="closure",
                subject_id="permit.closed",
                verdict="supported",
                reason_code="CLOSURE_SIGNATURE_SUPPORTED",
                message="closure signature checks passed before dispatch binding failure",
                evidence=["export.chain_entries[permit.closed]"],
            )
        )
        claim_name = "closure.dispatch_binding.v1"
        verdict = "disproved"
    elif reason_code == WALK_CLOSURE_DIGEST_MISSING:
        claims.append(
            _single_subject_claim(
                "closure.signature.v1",
                subject_type="closure",
                subject_id="permit.closed",
                verdict="supported",
                reason_code="CLOSURE_SIGNATURE_SUPPORTED",
                message="closure signature checks passed before digest evidence failure",
                evidence=["export.chain_entries[permit.closed]"],
            )
        )
        claim_name = (
            "closure.dispatch_binding.v1"
            if "dispatch_request_digest_v1" in message
            else "closure.digest_consistency.v1"
        )
        verdict = "insufficient_evidence"
    elif reason_code == WALK_CLOSURE_DIGEST_MISMATCH:
        claims.append(
            _single_subject_claim(
                "closure.signature.v1",
                subject_type="closure",
                subject_id="permit.closed",
                verdict="supported",
                reason_code="CLOSURE_SIGNATURE_SUPPORTED",
                message="closure signature checks passed before digest consistency failure",
                evidence=["export.chain_entries[permit.closed]"],
            )
        )
        claim_name = "closure.digest_consistency.v1"
        verdict = "disproved"
    else:
        claim_name = "closure.signature.v1"
        verdict = "unverifiable_scope"
    claims.append(
        _single_subject_claim(
            claim_name,
            subject_type="closure",
            subject_id="permit.closed",
            verdict=verdict,
            reason_code=reason_code,
            message=message,
            evidence=["export.chain_entries[permit.closed]"],
        )
    )
    return claims


def _co_signature_pack_integrity_claims(
    export_data: bytes,
    *,
    message: str,
) -> list[ClaimVerdict]:
    try:
        document = _load_export_json_document(export_data)
    except Exception:
        return []
    if not isinstance(document, dict):
        return []
    claim_names = {
        str(entry.get("claim", {}).get("payload_type"))
        for entry in _co_signature_evidence_entries(document)
        if isinstance(entry.get("claim"), Mapping)
    } & {
        PERMIT_CO_SIGNATURE_CLAIM_NAME,
        PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    }
    return [
        _co_signature_claim_from_document(
            export_document=document,
            pack_integrity_verified=False,
            pinned_key_manifest_source=None,
            claim_name=claim_name,
            integrity_reason=message,
        )
        for claim_name in sorted(claim_names)
    ]


def _adjudicate_permit_co_signature_bundle_v1(
    *,
    body: Mapping[str, Any],
    key_manifest_source: str | None,
) -> tuple[list[ClaimVerdict], bool, str | None, dict[str, Any] | None]:
    """Adjudicate a single-file ``keel.permit_co_signature/v1`` bundle body.

    The outer evidence-bundle envelope binds these parts together but its key
    is not pinned to the Keel trust root, so nothing here may rest on it. Every
    load-bearing fact is re-derived from independently pinned material: the
    signed Permit decision binding, the Keel-signed co-signer key status
    manifest, and the WebAuthn assertion itself.
    """

    claims: list[ClaimVerdict] = []
    decision_claim = _adjudicate_permit_decision_v1(
        export_document=body,
        key_manifest_source=key_manifest_source,
    )
    claims.append(decision_claim)
    member_claim = _co_signature_claim_from_document(
        export_document=body,
        pack_integrity_verified=True,
        pinned_key_manifest_source=key_manifest_source,
        claim_name=PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
        decision_claim=decision_claim,
        enforce_user_verification=True,
    )
    claims.append(member_claim)

    # A signed decision that declares a co-signature requirement must be
    # accompanied by quorum evidence. Otherwise stripping the quorum block
    # would convert an unsatisfied requirement into a silently narrower —
    # but still green — report.
    permit_decision, _ = _find_permit_decision_evidence(body)
    signed_requirement: Any = None
    attributes_bound = False
    if isinstance(permit_decision, Mapping):
        canonical_payload = permit_decision.get("canonical_payload")
        # Only v6+ bindings hash resource_attributes_json into the signed
        # canonical payload. Below that the attributes ride along unsigned, so
        # a requirement read from them would be attacker-authored, not signed.
        attributes_bound = (
            isinstance(canonical_payload, Mapping)
            and canonical_payload.get("binding_version") in {"v6", "v7", "v8", "v9", "v10", "v11"}
        )
        decision_attributes, attributes_failure = _permit_decision_resource_attributes(
            dict(permit_decision)
        )
        if (
            attributes_bound
            and attributes_failure is None
            and isinstance(decision_attributes, Mapping)
        ):
            signed_requirement = decision_attributes.get(
                "permit_co_signature_requirement_v1"
            )
    quorum_evidence = body.get("co_signature_quorum_evidence")
    if isinstance(quorum_evidence, Mapping) and not attributes_bound:
        claims.append(
            _permit_claim(
                PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME,
                subject_type="permit_co_signature_quorum",
                subject_id=str(body.get("permit_id") or "") or None,
                verdict="unverifiable_scope",
                reason_code="CO_SIGNATURE_QUORUM_ATTRIBUTES_UNBOUND",
                message=(
                    "quorum requires a v6+ Permit decision binding that hashes "
                    "resource attributes into the signed payload"
                ),
                evidence=[
                    "export.permit_decision.canonical_payload.binding_version",
                    "export.permit_decision.resource_attributes_json",
                ],
            )
        )
    elif isinstance(quorum_evidence, Mapping) or isinstance(signed_requirement, Mapping):
        claims.append(
            _adjudicate_permit_co_signature_quorum_v1(
                export_document=body,
                decision_claim=decision_claim,
                member_claim=member_claim,
            )
        )

    failed = next(
        (
            claim
            for claim in claims
            if claim.aggregate_verdict != verdict_value("supported")
        ),
        None,
    )
    if failed is not None:
        return (
            claims,
            False,
            (
                failed.message
                or failed.reason_code
                or "Permit co-signature verification did not complete."
            ),
            None,
        )

    entries = _co_signature_evidence_entries(
        body,
        payload_type=PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    )
    quorum_established = any(
        claim.name == PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME for claim in claims
    )
    summary: dict[str, Any] = {
        "permit_id": body.get("permit_id"),
        "project_id": body.get("project_id"),
        "co_signatures": [
            {
                # The WebAuthn assertion binds the Permit decision hash, not the
                # role label. Role is adjudicated only against a signed
                # requirement via the quorum claim, so it is reported as
                # established only when that claim is present.
                "role": entry.get("claim", {}).get("role"),
                "role_established": quorum_established,
                "custody_tier": entry.get("claim", {}).get("custody_tier"),
                "signed_at": entry.get("claim", {}).get("signed_at"),
            }
            for entry in entries
            if isinstance(entry.get("claim"), Mapping)
        ],
        "quorum_established": quorum_established,
    }
    if not quorum_established:
        summary["does_not_establish"] = [
            "that policy required this co-signature",
            "the approver/witness role recorded for this co-signature",
        ]
    return claims, True, None, summary


def _adjudicate_permit_exact_action_v1(
    *,
    body: dict[str, Any],
    decision_claim: ClaimVerdict,
) -> tuple[ClaimVerdict, dict[str, Any] | None]:
    """Adjudicate exact-action evidence only after the signed decision.

    The exact claim deliberately consumes the decision claim as a dependency:
    receipt projections never become an authority source and an invalid or
    unsupported decision can never be upgraded by a self-consistent exact pack.
    """

    permit_id = str(body.get("permit_id") or "") or None
    if decision_claim.aggregate_verdict != verdict_value("supported"):
        decision_verdict = decision_claim.aggregate_verdict
        claim_verdict = (
            "disproved"
            if decision_verdict == verdict_value("disproved")
            else "unverifiable_scope"
            if decision_verdict == verdict_value("unverifiable_scope")
            else "insufficient_evidence"
        )
        return (
            _permit_claim(
                PERMIT_EXACT_ACTION_CLAIM_NAME,
                subject_type="permit_exact_action",
                subject_id=permit_id,
                verdict=claim_verdict,
                reason_code="PERMIT_EXACT_ACTION_SIGNED_DECISION_UNSUPPORTED",
                message=(
                    "exact-action evidence requires a separately supported "
                    "signed Permit decision"
                ),
                evidence=[
                    "body.permit_decision",
                    "claim.permit.decision.v1",
                ],
            ),
            None,
        )

    from keel_verifier.permit_exact import verify_permit_exact_body

    try:
        summary = verify_permit_exact_body(body)
    except Exception as exc:
        detail = str(exc)
        lowered = detail.lower()
        if any(
            marker in lowered
            for marker in (
                " is required",
                " is missing",
                " must be present",
                "absent",
                "could not load",
            )
        ):
            claim_verdict = "insufficient_evidence"
            reason_code = "PERMIT_EXACT_ACTION_EVIDENCE_MISSING"
        elif "unsupported" in lowered:
            claim_verdict = "unverifiable_scope"
            reason_code = "PERMIT_EXACT_ACTION_UNSUPPORTED"
        else:
            claim_verdict = "disproved"
            reason_code = "PERMIT_EXACT_ACTION_DISPROVED"
        return (
            _permit_claim(
                PERMIT_EXACT_ACTION_CLAIM_NAME,
                subject_type="permit_exact_action",
                subject_id=permit_id,
                verdict=claim_verdict,
                reason_code=reason_code,
                message=f"exact-action verification failed: {detail}",
                evidence=[
                    "body.permit_decision.resource_attributes_json",
                    "body.permit_receipt.action.resource_attributes_json",
                    "body.permit_semantic_binding_v1",
                    "body.permit_authorization_facts_v1",
                ],
            ),
            None,
        )

    return (
        _permit_claim(
            PERMIT_EXACT_ACTION_CLAIM_NAME,
            subject_type="permit_exact_action",
            subject_id=permit_id,
            verdict="supported",
            reason_code="PERMIT_EXACT_ACTION_SUPPORTED",
            message=(
                "exact Permit type, authorization facts, and trusted action "
                "classification are bound to the supported signed decision"
            ),
            evidence=[
                "body.permit_decision",
                "body.permit_decision.resource_attributes_json",
                "body.permit_receipt.action.resource_attributes_json",
                "body.permit_semantic_binding_v1",
                "body.permit_authorization_facts_v1",
            ],
        ),
        summary,
    )


def _verify_permit_exact_v2_signed_artifact(
    artifact: Mapping[str, Any],
    purpose: str,
    signed_at_field: str,
    *,
    key_manifest_source: str | None,
) -> tuple[bool, str | None]:
    """Verify a universal-contract child artifact against pinned trust."""

    signed_at = _parse_iso_or_none(artifact.get(signed_at_field))
    if signed_at is None:
        return False, f"{signed_at_field} is missing or malformed"
    trust_purpose = _PERMIT_EXACT_CHILD_TRUST_PURPOSE_ALIASES.get(purpose, purpose)
    trusted_pub, trust_source, trust_error = _resolve_trust_key(
        artifact_pub=None,
        artifact_key_id=str(artifact.get("issuer_key_id") or "") or None,
        purpose=trust_purpose,
        expected_public_key=None,
        public_key_url=None,
        key_manifest_source=key_manifest_source,
        signing_time=signed_at,
    )
    if trusted_pub is None:
        return False, trust_error or "no pinned signing key is available"
    canonical_hash = artifact.get("canonical_hash")
    signature = artifact.get("signature")
    if not isinstance(canonical_hash, str) or not isinstance(signature, str):
        return False, "signed artifact hash or signature is missing"
    if not _verify_ed25519(
        trusted_pub,
        canonical_hash.encode("utf-8"),
        signature,
    ):
        return False, f"Ed25519 signature is invalid ({trust_source})"
    return True, None


def _adjudicate_permit_exact_v2(
    *,
    body: dict[str, Any],
    decision_claim: ClaimVerdict,
    key_manifest_source: str | None,
) -> tuple[list[ClaimVerdict], dict[str, Any]]:
    """Adjudicate the fact-profile-driven universal verification contract."""

    from keel_verifier.permit_exact_v2 import adjudicate_permit_exact_v2_body

    transition = body.get("review_transition")
    transition_verdict = "insufficient_evidence"
    if isinstance(transition, dict) and transition.get("status") == "present":
        transition_verdict = _adjudicate_permit_review_transition_v1(
            export_document=body,
            key_manifest_source=key_manifest_source,
        ).aggregate_verdict
    result = adjudicate_permit_exact_v2_body(
        body,
        decision_verdict=decision_claim.aggregate_verdict,
        review_transition_verdict=transition_verdict,
        signed_artifact_verifier=lambda artifact, purpose, signed_at_field: (
            _verify_permit_exact_v2_signed_artifact(
                artifact,
                purpose,
                signed_at_field,
                key_manifest_source=key_manifest_source,
            )
        ),
    )
    contract_pins = body.get("contract_pins")
    universal_pin = (
        contract_pins.get("universal_semantics")
        if isinstance(contract_pins, dict)
        else None
    )
    exact_semantics: list[dict[str, Any]] = []
    if isinstance(universal_pin, dict):
        artifact_id = universal_pin.get("artifact_id")
        artifact_hash = universal_pin.get("sha256")
        if isinstance(artifact_id, str) and isinstance(artifact_hash, str):
            exact_semantics = [{"id": artifact_id, "hash": artifact_hash}]
    claims: list[ClaimVerdict] = []
    for assessment in result.claims:
        claim = _permit_claim(
            assessment.name,
            subject_type="permit_exact",
            subject_id=result.permit_id or None,
            verdict=assessment.verdict,
            reason_code=assessment.reason_code,
            message=assessment.message,
            evidence=list(assessment.evidence),
        )
        if assessment.does_not_establish:
            claim = replace(
                claim,
                does_not_establish=list(assessment.does_not_establish),
            )
        claim = replace(claim, semantics=exact_semantics)
        claims.append(claim)
    return (
        claims,
        {
            "profile": body.get("profile"),
            "permit_id": result.permit_id,
            "project_id": result.project_id,
            "semantic_id": result.semantic_id,
            "fact_profile_id": result.fact_profile_id,
            "authorized_action": result.authorized_action,
            "semantic_binding": (
                dict(body["semantic_binding"])
                if isinstance(body.get("semantic_binding"), Mapping)
                else None
            ),
            "authorization_facts": dict(result.verifier_safe_facts),
            "decision": result.decision,
            "status": result.status,
            "issued_at": (
                body.get("permit_decision", {})
                .get("canonical_payload", {})
                .get("issued_at")
                if isinstance(body.get("permit_decision"), Mapping)
                and isinstance(
                    body.get("permit_decision", {}).get("canonical_payload"),
                    Mapping,
                )
                else None
            ),
            "expires_at": (
                body.get("permit_decision", {})
                .get("canonical_payload", {})
                .get("expires_at")
                if isinstance(body.get("permit_decision"), Mapping)
                and isinstance(
                    body.get("permit_decision", {}).get("canonical_payload"),
                    Mapping,
                )
                else None
            ),
            "subject_id": (
                body.get("permit_decision", {})
                .get("canonical_payload", {})
                .get("subject_id")
                if isinstance(body.get("permit_decision"), Mapping)
                and isinstance(
                    body.get("permit_decision", {}).get("canonical_payload"),
                    Mapping,
                )
                else None
            ),
            "subject_type": (
                body.get("permit_decision", {})
                .get("canonical_payload", {})
                .get("subject_type")
                if isinstance(body.get("permit_decision"), Mapping)
                and isinstance(
                    body.get("permit_decision", {}).get("canonical_payload"),
                    Mapping,
                )
                else None
            ),
            "account_id": (
                body.get("permit_decision", {})
                .get("canonical_payload", {})
                .get("account_id")
                if isinstance(body.get("permit_decision"), Mapping)
                and isinstance(
                    body.get("permit_decision", {}).get("canonical_payload"),
                    Mapping,
                )
                else None
            ),
            "key_id": (
                body.get("permit_decision", {})
                .get("canonical_payload", {})
                .get("binding_key_id")
                if isinstance(body.get("permit_decision"), Mapping)
                and isinstance(
                    body.get("permit_decision", {}).get("canonical_payload"),
                    Mapping,
                )
                else None
            ),
            "bounded_use_transitions": [
                dict(item)
                for item in body.get("bounded_use_transitions", [])
                if isinstance(item, Mapping)
            ],
            "provider_receipts": [
                dict(item)
                for item in body.get("provider_receipts", [])
                if isinstance(item, Mapping)
            ],
            "does_not_establish": [
                str(item)
                for item in body.get("does_not_establish", [])
                if isinstance(item, str)
            ],
        },
    )


def _adjudicate_mcp_review_journey_v1(
    *,
    body: dict[str, Any],
    args: argparse.Namespace,
) -> tuple[list[ClaimVerdict], dict[str, Any], str | None]:
    """Verify the review-to-execution link without claiming universal enforcement.

    The review hash and approval requirement hash cited by the execution
    Permit are opaque to this export. The checked link is the signed reviewed
    Permit ID plus the exact request hash signed by both Permit decisions.
    """

    claims: list[ClaimVerdict] = []
    reviewed_id = body.get("reviewed_permit_id")
    execution_id = body.get("execution_permit_id")
    project_id = body.get("project_id")

    def check(ok: bool, code: str, message: str, evidence: list[str]) -> None:
        claims.append(
            replace(
                _permit_claim(
                    "mcp.review_journey.v1",
                    subject_type="mcp_review_journey",
                    subject_id=str(reviewed_id or ""),
                    verdict="supported" if ok else "disproved",
                    reason_code=code,
                    message=message,
                    evidence=evidence,
                ),
                semantics=[
                    {"id": semantic_id, "hash": RELEASED_ARTIFACT_HASHES[semantic_id]}
                    for semantic_id in (
                        PERMIT_DECISION_ID,
                        PERMIT_REVIEW_TRANSITION_ID,
                        CLOSURE_FORMAT_V2_ID,
                    )
                ],
            )
        )

    def nested_bundle(name: str) -> dict[str, Any] | None:
        value = body.get(name)
        if not isinstance(value, dict):
            check(False, "MCP_JOURNEY_BUNDLE_MISSING", f"{name} is missing", [name])
            return None
        ok, error, inner, _, _, _ = _verify_self_attesting_bundle_payload(
            value,
            signer_trust=_bundle_signer_trust_for_args(args),
            artifact_id=name,
            check_tsa=True,
        )
        if not ok or not isinstance(inner, dict) or inner.get("profile") != "keel.permit_exact/v4":
            check(
                False,
                "MCP_JOURNEY_BUNDLE_INVALID",
                f"{name} has invalid signature, integrity, or profile: {error}",
                [name],
            )
            return None
        return inner

    reviewed = nested_bundle("reviewed_permit_bundle")
    if reviewed is None:
        return claims, {}, claims[-1].message
    reviewed_decision = reviewed.get("permit_decision")
    reviewed_attrs = (
        reviewed_decision.get("resource_attributes_json")
        if isinstance(reviewed_decision, dict)
        else None
    )
    reviewed_facts = (
        reviewed_attrs.get("permit_authorization_facts_v1")
        if isinstance(reviewed_attrs, dict)
        else None
    )
    reviewed_signed = (
        reviewed_decision.get("canonical_payload") if isinstance(reviewed_decision, dict) else None
    )
    reviewed_claim = _adjudicate_permit_decision_v1(
        export_document=reviewed,
        key_manifest_source=_key_manifest_source_for_args(args),
    )
    claims.append(reviewed_claim)
    if reviewed_claim.aggregate_verdict != verdict_value("supported"):
        return claims, {}, reviewed_claim.message
    check(
        isinstance(reviewed_signed, dict)
        and reviewed.get("permit_id") == reviewed_id
        and reviewed.get("project_id") == project_id
        and reviewed_signed.get("permit_id") == reviewed_id
        and reviewed_signed.get("project_id") == project_id
        and reviewed_signed.get("decision") == "challenge"
        and reviewed_signed.get("provider") == "mcp",
        "MCP_JOURNEY_REVIEW_IDENTITY",
        "reviewed Permit identity, project, and challenge decision agree",
        ["reviewed_permit_bundle.body.permit_decision"],
    )
    if claims[-1].aggregate_verdict != verdict_value("supported"):
        return claims, {}, claims[-1].message
    has_execution = (
        execution_id is not None
        or body.get("execution_permit_bundle") is not None
        or body.get("execution_closure") is not None
    )
    transition_payload = reviewed.get("review_transition")
    if (
        not has_execution
        and isinstance(transition_payload, dict)
        and transition_payload.get("status") == "not_present"
    ):
        return (
            claims,
            {
                "profile": "keel.mcp_review_journey/v1",
                "state": "review_without_approval_transition_in_export",
                "reviewed_permit_id": reviewed_id,
            },
            None,
        )
    approval_claim = _adjudicate_permit_review_transition_v1(
        export_document=reviewed,
        key_manifest_source=_key_manifest_source_for_args(args),
    )
    claims.append(approval_claim)
    if approval_claim.aggregate_verdict != verdict_value("supported"):
        return claims, {}, approval_claim.message
    transition = reviewed["review_transition"]["signed_event"]
    check(
        transition.get("permit_id") == reviewed_id
        and transition.get("project_id") == project_id
        and transition.get("to_decision") == "allow",
        "MCP_JOURNEY_APPROVAL_IDENTITY",
        "signed approval transition names the reviewed Permit",
        ["reviewed_permit_bundle.body.review_transition"],
    )
    if claims[-1].aggregate_verdict != verdict_value("supported"):
        return claims, {}, claims[-1].message

    if not has_execution:
        return (
            claims,
            {
                "profile": "keel.mcp_review_journey/v1",
                "state": "review_approved_execution_not_in_export",
                "reviewed_permit_id": reviewed_id,
            },
            None,
        )

    execution = nested_bundle("execution_permit_bundle")
    if execution is None:
        return claims, {}, claims[-1].message
    execution_claim = _adjudicate_permit_decision_v1(
        export_document=execution,
        key_manifest_source=_key_manifest_source_for_args(args),
    )
    claims.append(execution_claim)
    if execution_claim.aggregate_verdict != verdict_value("supported"):
        return claims, {}, execution_claim.message
    execution_decision = execution.get("permit_decision")
    execution_signed = (
        execution_decision.get("canonical_payload")
        if isinstance(execution_decision, dict)
        else None
    )
    execution_attrs = (
        execution_decision.get("resource_attributes_json")
        if isinstance(execution_decision, dict)
        else None
    )
    citation = (
        execution_attrs.get("mcp_review_resume_v1") if isinstance(execution_attrs, dict) else None
    )
    check(
        isinstance(execution_signed, dict)
        and isinstance(reviewed_signed, dict)
        and isinstance(citation, dict)
        and execution_id != reviewed_id
        and execution.get("permit_id") == execution_id
        and execution.get("project_id") == project_id
        and execution_signed.get("permit_id") == execution_id
        and execution_signed.get("project_id") == project_id
        and execution_signed.get("decision") == "allow"
        and execution_signed.get("provider") == "mcp"
        and citation.get("reviewed_permit_id") == reviewed_id
        and isinstance(reviewed_facts, dict)
        and isinstance(execution_signed.get("final_request_hash"), str)
        and reviewed_facts.get("request_digest")
        == f"sha256:{execution_signed.get('final_request_hash')}"
        and isinstance(execution_attrs.get("permit_authorization_facts_v1"), dict)
        and all(
            isinstance(reviewed_facts.get(field), str)
            and bool(reviewed_facts[field])
            and reviewed_facts[field]
            == execution_attrs["permit_authorization_facts_v1"].get(field)
            for field in ("action", "fact_profile_id", "request_digest")
        ),
        "MCP_JOURNEY_EXECUTION_LINK",
        "signed execution Permit cites the approved reviewed Permit and the same exact request",
        [
            "reviewed_permit_bundle.body.permit_decision",
            "execution_permit_bundle.body.permit_decision",
        ],
    )
    if claims[-1].aggregate_verdict != verdict_value("supported"):
        return claims, {}, claims[-1].message

    if reviewed_signed.get("org_id") != execution_signed.get("org_id"):
        check(
            False,
            "MCP_JOURNEY_TENANT",
            "Reviewed and execution decisions name different tenants.",
            ["canonical_payload.org_id"],
        )
        return claims, {}, claims[-1].message

    closure = body.get("execution_closure")
    closure_status = None
    receipt = execution.get("permit_receipt")
    digests = receipt.get("result_digests") if isinstance(receipt, dict) else None
    if closure is None and isinstance(digests, dict) and digests.get("closure_status") is not None:
        check(
            False,
            "MCP_JOURNEY_CLOSURE_MISSING",
            "execution receipt names a closure but the signed closure is absent",
            ["execution_closure", "execution_permit_bundle.body.permit_receipt"],
        )
        return claims, {}, claims[-1].message
    if closure is not None:
        closure_ok = False
        reason = "signed closure shape is invalid"
        if isinstance(closure, dict) and closure.get("binding_version") in {
            "closure_v2",
            CLOSURE_RFC8785_BINDING_VERSION,
        }:
            closure_ok, reason = _verify_closure_v2_signature(payload=closure, args=args)
        closure_fields_match = bool(
            closure_ok
            and isinstance(digests, dict)
            and closure.get("permit_id") == execution_id
            and closure.get("dispatch_request_digest_v1")
            == execution_signed.get("final_request_hash")
            and closure.get("closure_canonical_hash") == digests.get("closure_canonical_hash")
            and closure.get("closure_status") == digests.get("closure_status")
            and (
                closure.get("closure_status") != "closed"
                or (
                    isinstance(closure.get("provider_response_digest_v1"), str)
                    and bool(closure.get("provider_response_digest_v1"))
                    and isinstance(closure.get("client_response_digest_v1"), str)
                    and bool(closure.get("client_response_digest_v1"))
                )
            )
        )
        if closure_ok and not closure_fields_match:
            reason = "closure fields do not match the signed execution Permit"
        closure_ok = closure_fields_match
        check(
            closure_ok,
            "MCP_JOURNEY_CLOSURE_SIGNATURE",
            "signed closure verifies and binds the execution Permit request"
            if closure_ok
            else f"execution closure failed verification: {reason}",
            ["execution_closure", "execution_permit_bundle.body.permit_receipt"],
        )
        if not closure_ok:
            return claims, {}, claims[-1].message
        closure_status = closure.get("closure_status")
    return (
        claims,
        {
            "profile": "keel.mcp_review_journey/v1",
            "state": "execution_recorded"
            if execution_id
            else "review_approved_execution_not_in_export",
            "reviewed_permit_id": reviewed_id,
            "execution_permit_id": execution_id,
            "closure_status": closure_status,
            "does_not_establish": [
                "independent validity of the review hash or approval requirement hash",
                "provider completion or external real-world outcome",
            ],
        },
        None,
    )


def _evidence_trust_label(args):
    if getattr(args, "expected_public_key", None):
        return "--expected-public-key (pinned)"
    if getattr(args, "self_attested", False):
        return "self-attested (development only)"
    if _UNAUTHENTICATED_KEY_LIST.get():
        return f"{UNAUTHENTICATED_KEY_LIST_TRUST_SOURCE} (anyone can make one)"
    root = _SIGNED_KEY_MANIFEST_TRUST_ROOT.get()
    explicit = getattr(args, "key_manifest", None) or getattr(args, "key_manifest_url", None)
    if explicit:
        pinned_by = f"pinned by your trust root {root}" if root else "pinned by the built-in trust root"
        return f"key manifest {explicit}, {pinned_by}"
    if root:
        return f"trust root you supplied: {root} (not Keel's built-in one)"
    return (
        "cached trust root"
        if _cached_key_manifest_source()
        else "built-in trust root (Keel production trust root)"
    )


_EVIDENCE_VERDICT_BY_REASON = {
    "BUNDLE_SIGNATURE_MISSING": "TAMPERED",
    "APPROVAL_SIGNER_UNTRUSTED": "UNTRUSTED SIGNER",
    "BUNDLE_SIGNER_KEY_MISMATCH": "UNTRUSTED SIGNER",
    "BUNDLE_SIGNER_UNTRUSTED": "UNTRUSTED SIGNER",
    "CO_SIGNATURE_KEY_MANIFEST_UNTRUSTED": "UNTRUSTED SIGNER",
    "PERMIT_DECISION_KEY_ID_MISMATCH": "UNTRUSTED SIGNER",
    "PERMIT_DECISION_TRUST_ROOT_UNRESOLVABLE": "UNTRUSTED SIGNER",
    "PERMIT_DECISION_UNTRUSTED_KEY": "UNTRUSTED SIGNER",
    "PERMIT_REVIEW_TRANSITION_TRUST_ROOT_UNRESOLVABLE": "UNTRUSTED SIGNER",
    "PERMIT_REVOKED_TRUST_ROOT_UNRESOLVABLE": "UNTRUSTED SIGNER",
    "TRUST_ROOT_UNRESOLVABLE": "UNTRUSTED SIGNER",
    "BUNDLE_SCHEMA_UNSUPPORTED": "UNSUPPORTED",
    "CHECKPOINT_SCOPE_STATE_GRAMMAR_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_ALGORITHM_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_QUORUM_ASSURANCE_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_QUORUM_CANONICALIZATION_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_QUORUM_MEMBER_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_QUORUM_TARGET_DECISION_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_QUORUM_VERSION_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_TARGET_DECISION_UNSUPPORTED": "UNSUPPORTED",
    "CO_SIGNATURE_VERSION_UNSUPPORTED": "UNSUPPORTED",
    "ENFORCEMENT_PROOF_VERSION_UNSUPPORTED": "UNSUPPORTED",
    "EXPORT_SCOPE_PREDICATE_UNSUPPORTED": "UNSUPPORTED",
    "KEY_STATUS_COMPLETENESS_SCOPE_STATE_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_AUDIT_ATTESTATION_KEY_STATUS_COMPLETENESS_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_CLASSIFICATION_COMPARATOR_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_CONTRACT_PIN_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_COUNTER_SIGNATURE_KEY_STATUS_COMPLETENESS_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_DECISION_UNSUPPORTED_BINDING_VERSION": "UNSUPPORTED",
    "PERMIT_EXACT_ACTION_SIGNED_DECISION_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_EXACT_ACTION_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_EXACT_DECLARED_CLAIM_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_EXACT_REVIEW_TRANSITION_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_EXACT_SIGNED_DECISION_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_FACT_SCHEMA_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_OPERATOR_APPROVAL_KEY_STATUS_COMPLETENESS_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_PROFILE_UNSUPPORTED": "UNSUPPORTED",
    "PERMIT_REVOKED_ACTOR_KIND_UNSUPPORTED": "UNSUPPORTED",
}


def _evidence_failure(claims, artifact):
    if artifact.get("unsupported_profile"):
        return "UNSUPPORTED", "PERMIT_PROFILE_UNSUPPORTED"
    failed = [c for c in claims if c.aggregate_verdict != "supported" and c.required]
    if not failed:
        failed = [c for c in claims if c.aggregate_verdict != "supported"]
    for claim in failed:
        code = claim.reason_code or ""
        if code in _EVIDENCE_VERDICT_BY_REASON:
            return _EVIDENCE_VERDICT_BY_REASON[code], code
        if claim.aggregate_verdict == "unverifiable_scope":
            return "UNSUPPORTED", code
        if claim.aggregate_verdict == "disproved":
            return "TAMPERED", code
    return "INCOMPLETE", (failed[0].reason_code if failed else "PERMIT_EVIDENCE_MISSING")


def _permit_historical_key_eligible(entry, when):
    """Apply the permit binding key's validity window and dated revocation.

    A key marked compromised is never eligible: its holder can choose the time.
    """
    if _entry_compromise_label(entry) is not None:
        return False
    if when is None:
        return _entry_covers(entry, None) and _entry_not_terminal_at(entry, None)
    if not _entry_covers(entry, when):
        return False
    revoked_at = _parse_iso_or_none(entry.get("revoked_at"))
    if revoked_at is None:
        return entry.get("revoked_at") is None and entry.get("status") != "revoked"
    return revoked_at > when


def _permit_key_status(key_source, key_id, issued, explicit_pin):
    status = {"valid_at_issuance": "unknown", "trusted_today": "unknown"}
    if explicit_pin or not key_source:
        # A bare fingerprint has neither a validity window nor a dated status.
        return status
    try:
        entries = _load_key_manifest(key_source)
    except (OSError, ValueError):
        return status
    _, entry, _ = _resolve_from_manifest(
        entries, key_id=key_id, purpose=PERMIT_BINDING_SIGNING_PURPOSE, signing_time=issued
    )
    if entry is None or _binding_key_id_from_public_key(entry["public_key"]) != key_id:
        return status
    if issued and entry.get("valid_from"):
        status["valid_at_issuance"] = (
            "yes" if _permit_historical_key_eligible(entry, issued) else "no"
        )
    today = datetime.now(timezone.utc)
    if entry.get("status") in {"active", "retired", "revoked", "compromised"}:
        trusted = entry["status"] == "active" and _permit_historical_key_eligible(entry, today)
        status["trusted_today"] = "yes" if trusted else "no"
    return status


def _permit_decision_timestamp(row, decision, ca_bundle, integrity, dispatch_time, receipt_times):
    from keel_verifier.approval_evidence import require

    require(
        row.get("decision_hash") == "sha256:" + decision["binding_canonical_hash"],
        "TAMPERED",
        "TIMESTAMP_DECISION_MISMATCH",
        "Timestamp cites a different signed decision.",
    )
    signature = base64.b64decode(
        decision["binding_signature"].removeprefix("ed25519:"), validate=True
    )
    imprint = hashlib.sha256(signature).hexdigest()
    checked = _verify_tsa_receipt_authenticity_openssl(
        row,
        imprint,
        ca_bundle_path=ca_bundle,
        trust_bundle=None if ca_bundle else _load_tsa_trust_bundle(),
    )
    integrity["timestamp"] = checked
    if checked["reason_code"] == "not_validated_unsupported_openssl_runtime":
        require(
            False, "UNSUPPORTED", "TIMESTAMP_RUNTIME", "RFC 3161 verification requires OpenSSL 3."
        )
    # With an explicitly supplied CA the existing verifier validates CMS, chain,
    # EKU, imprint and certificate validity at genTime. Its CRL status remains unknown.
    authenticated = checked["tsa_chain_validation"] == TSA_CHAIN_VALIDATED or (
        ca_bundle
        and checked["reason_code"] == "not_validated_release_pinned_revocation_unavailable"
    )
    if not authenticated:
        failure = checked.get("verification_error") or ""
        unknown_ca = any(
            reason in failure.lower()
            for reason in (
                "unable to get local issuer certificate",
                "unable to get issuer certificate",
                "self-signed certificate",
                "self signed certificate",
            )
        )
        untrusted = unknown_ca or checked["tsa_trust_status"] == "not_validated"
        require(
            False,
            "UNTRUSTED SIGNER" if untrusted else "TAMPERED",
            "TIMESTAMP_UNVERIFIED",
            "The RFC 3161 token did not verify under the selected TSA trust source.",
        )
    details = _extract_rfc3161_token_details(row["receipt_b64"])
    checked["signer"] = details["signer_cert"].subject.rfc4514_string()
    checked["trust_source"] = str(ca_bundle) if ca_bundle else "release-pinned TSA trust bundle"
    issued = _parse_iso_or_none(decision["canonical_payload"]["issued_at"])
    require(
        issued and details["time_upper"] > issued,
        "UNSATISFIED",
        "TIMESTAMP_BEFORE_ISSUANCE",
        "The TSA time precedes the signed issuance time.",
    )
    link = receipt_times.get("decision_timestamp_receipt_hash")
    linked_at = _parse_iso_or_none(receipt_times.get("first_dispatch_at"))
    if link is not None:
        require(
            linked_at and link == "sha256:" + hashlib.sha256(details["token_der"]).hexdigest(),
            "TAMPERED",
            "TIMESTAMP_DISPATCH_LINK",
            "The first dispatch citation does not match the authenticated TSA token.",
        )
    if dispatch_time:
        require(
            dispatch_time >= issued and details["time_lower"] <= dispatch_time,
            "UNSATISFIED",
            "TIMESTAMP_AFTER_DISPATCH",
            "The TSA time follows the first recorded dispatch.",
        )
        if details["time_upper"] <= dispatch_time:
            checked["no_later_than_recorded_dispatch"] = True
            checked["ordering_source"] = "RFC 3161 time and recorded first dispatch"
        elif link is not None and linked_at == dispatch_time:
            checked["no_later_than_recorded_dispatch"] = True
            checked["ordering_source"] = "Attested by Keel at dispatch"
        else:
            checked["ordering_source"] = "indeterminate at TSA precision"


def _permit_revocation_statement(row, payload, key_source, explicit_pin):
    from keel_verifier.approval_evidence import require

    event = row.get("revocation_event")
    require(
        isinstance(event, dict), "INCOMPLETE", "REVOCATION_MISSING", "Missing revocation event."
    )
    key_id, canonical_hash = row.get("issuer_key_id"), row.get("revocation_canonical_hash")
    require(
        isinstance(key_id, str) and isinstance(canonical_hash, str),
        "INCOMPLETE",
        "REVOCATION_FIELDS",
        "The revocation signer or canonical hash is missing.",
    )
    claim = _adjudicate_permit_revoked_v1(
        export_document={
            "project_id": payload["project_id"],
            "permit_id": payload["permit_id"],
            "revocation_event": {"event": event, "canonical_hash": canonical_hash},
        },
        manifest={},
        key_manifest_source=key_source,
        issuer_key_id=key_id,
        expected_public_key=explicit_pin,
    )
    require(
        claim.aggregate_verdict == "supported",
        "UNTRUSTED SIGNER"
        if claim.reason_code == "PERMIT_REVOKED_TRUST_ROOT_UNRESOLVABLE"
        else "TAMPERED",
        claim.reason_code,
        claim.message,
    )
    return {
        "status": "verified",
        "effective_at": event["effective_at"],
        "issuer_key_id": row["issuer_key_id"],
    }


def _check_permit_integrity(body, args, dispatch_time, observed_dispatch, receipt_times, integrity):
    from keel_verifier.approval_evidence import require

    decision = body["permit_decision"]
    payload = decision["canonical_payload"]
    issued = _parse_iso_or_none(payload.get("issued_at"))
    source = _key_manifest_source_for_args(args)
    explicit_pin = (
        getattr(args, "expected_public_key", None) if getattr(args, "core_only", False) else None
    )
    integrity.update(
        decision_key=_permit_key_status(source, payload["binding_key_id"], issued, explicit_pin),
        revocation={"status": "unknown offline"},
        timestamp=None,
    )
    now = datetime.now(timezone.utc)
    expires = _parse_iso_or_none(payload.get("expires_at"))
    usable_now = "unknown offline"
    if issued and issued > now:
        usable_now = "not yet valid"
    elif expires and expires <= now:
        usable_now = "expired"
    elif payload.get("decision") != "allow" or payload.get("is_dry_run"):
        usable_now = "not authorized for dispatch"
    integrity["usable_now"] = usable_now
    rows = body.get("scope_evidence") or []
    for version in ("permit.decision_timestamp.v1", "permit.revoked.v1"):
        matching = [row for row in rows if isinstance(row, dict) and row.get("version") == version]
        require(
            len(matching) <= 1,
            "TAMPERED",
            "DURABLE_EVIDENCE_DUPLICATE",
            "Multiple statements occupy the same durable evidence slot.",
        )
        if not matching:
            continue
        if version == "permit.decision_timestamp.v1":
            _permit_decision_timestamp(
                matching[0],
                decision,
                getattr(args, "tsa_ca_bundle", None),
                integrity,
                dispatch_time,
                receipt_times,
            )
        else:
            revocation = _permit_revocation_statement(matching[0], payload, source, explicit_pin)
            integrity["revocation"] = revocation
            effective = _parse_iso_or_none(revocation["effective_at"])
            if effective <= now:
                integrity["usable_now"] = "revoked"
            require(
                not dispatch_time or dispatch_time < effective,
                "UNSATISFIED",
                "DISPATCH_AFTER_REVOCATION",
                "Recorded dispatch occurred after revocation took effect.",
            )
    stamp = integrity["timestamp"]
    require(
        "decision_timestamp_receipt_hash" not in receipt_times or stamp is not None,
        "INCOMPLETE",
        "TIMESTAMP_MISSING",
        "The first dispatch cites a timestamp whose token is missing.",
    )
    return bool(stamp and (not observed_dispatch or stamp.get("no_later_than_recorded_dispatch")))


def _approval_credentials(body, args, result, decision_claim, grants, required, claims):
    """Adjudicate the Keel-registered credential, then its distinct approver quorum."""
    from keel_verifier.approval_evidence import duration, require

    decision = body["permit_decision"]
    attrs = decision["resource_attributes_json"]
    supplemental = attrs.get("review_transaction_webauthn_requirement_v1")
    native = attrs.get("permit_co_signature_requirement_v1")
    if body.get("profile") not in SUPPORTED_CO_SIGNATURE_PROFILES:
        rows = [
            row
            for row in body.get("scope_evidence", [])
            if isinstance(row, dict) and row.get("version") == "permit.review_webauthn.v1"
        ]
        require(
            len(rows) <= 1,
            "TAMPERED",
            "CREDENTIAL_SLOT_DUPLICATE",
            "Multiple review credential slots were supplied.",
        )
        if rows:
            allowed = {
                "version",
                "key_status_manifest",
                "co_signature_evidence",
                "co_signature_quorum_evidence",
            }
            require(
                not (set(rows[0]) - allowed),
                "UNSUPPORTED",
                "CREDENTIAL_SLOT_FORMAT",
                "Unsupported review credential slot.",
            )
            body = {**body, **{k: v for k, v in rows[0].items() if k != "version"}}
    entries = _co_signature_evidence_entries(body, payload_type=PERMIT_CO_SIGNATURE_V2_CLAIM_NAME)
    quorum = body.get("co_signature_quorum_evidence")
    rule = supplemental if supplemental is not None else native
    if not entries and quorum is None and rule is None:
        return
    if getattr(args, "core_only", False):
        require(
            not rule or not required,
            "INCOMPLETE",
            "CREDENTIAL_ENVELOPE_MISSING",
            "The signed credential requirement needs its authenticated export context.",
        )
        return
    if not entries and not quorum:
        require(
            not rule or not required,
            "INCOMPLETE",
            "CREDENTIAL_APPROVAL_MISSING",
            "The signed credential requirement has no matching approval.",
        )
        return
    require(
        not getattr(args, "self_attested", False),
        "UNTRUSTED SIGNER",
        "CREDENTIAL_ENVELOPE_UNTRUSTED",
        "Credential registration and quorum context need an independently trusted export.",
    )
    manifest = body.get("key_status_manifest")
    require(
        isinstance(manifest, dict),
        "INCOMPLETE",
        "CREDENTIAL_MANIFEST_MISSING",
        "The signed credential registration manifest is absent.",
    )
    require(
        _key_status_manifest_hash_from_payload(manifest) == manifest.get("manifest_hash"),
        "TAMPERED",
        "CREDENTIAL_MANIFEST_HASH",
        "Credential registry content differs from its signed digest.",
    )
    member = _co_signature_claim_from_document(
        export_document=body,
        pack_integrity_verified=True,
        pinned_key_manifest_source=_key_manifest_source_for_args(args),
        claim_name=PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
        decision_claim=decision_claim,
        enforce_user_verification=True,
    )

    def checked(claim):
        if not any(existing.name == claim.name for existing in claims):
            claims.append(claim)
        failure = next(
            (subject for subject in claim.subjects if subject.verdict != "supported"), None
        )
        if failure is None and claim.aggregate_verdict == "supported":
            return
        code = failure.reason_code if failure else claim.reason_code
        verdict = {"insufficient_evidence": "INCOMPLETE", "unverifiable_scope": "UNSUPPORTED"}.get(
            claim.aggregate_verdict, "TAMPERED"
        )
        if code in {
            "CO_SIGNATURE_KEY_MANIFEST_UNTRUSTED",
            "CO_SIGNATURE_KEY_NOT_TRUSTED",
            "CO_SIGNATURE_KEY_NOT_VALID",
        }:
            verdict = "UNTRUSTED SIGNER"
        if code and any(
            word in code for word in ("DUPLICATE", "INELIGIBLE", "SEPARATION", "TIMEOUT")
        ):
            verdict = "UNSATISFIED"
        require(False, verdict, code, failure.message if failure else claim.message)

    checked(member)
    tenant = attrs.get("tenant_id", decision["canonical_payload"].get("org_id"))
    if supplemental is None and not tenant:
        tenant = decision["canonical_payload"].get("project_id")
    require(
        tenant and manifest.get("account_id") == tenant,
        "TAMPERED",
        "CREDENTIAL_TENANT",
        "The signed credential registry belongs to a different tenant.",
    )
    result["credential_approval"] = {
        "signatures": len(member.subjects),
        "quorum": 0,
        "provenance": "Signed by credential (WebAuthn)",
    }
    if not quorum and rule is None:
        if "approval_requirement" not in attrs:
            result["credential_approval"]["quorum_status"] = "not established for this permit version"
        return
    # Adjudicate the review-only alias using precisely the native requirement check.
    # The original signed attributes have already been verified against this decision.
    require(
        decision["canonical_payload"].get("resource_attributes_canonical_hash"),
        "INCOMPLETE",
        "CREDENTIAL_REQUIREMENT_UNBOUND",
        "This binding version does not authenticate the credential policy.",
    )
    document = body
    if supplemental is not None:
        require(
            native is None or native == supplemental,
            "TAMPERED",
            "CREDENTIAL_REQUIREMENT_CONFLICT",
            "Signed review and authority credential requirements disagree.",
        )
        document = {
            **body,
            "permit_decision": {
                **decision,
                "resource_attributes_json": {
                    **attrs,
                    "permit_co_signature_requirement_v1": supplemental,
                },
            },
        }
    pending = quorum is None and supplemental is not None
    native_methods = (result.get("requirement") or {}).get("auth", {}).get("methods", [])
    hardware = "webauthn_hardware" in native_methods
    if pending:
        require(
            not required and decision["canonical_payload"]["decision"] == "challenge",
            "INCOMPLETE",
            "CREDENTIAL_QUORUM_MISSING",
            "A completed approval needs its signed credential quorum evidence.",
        )
        quorum_rule = supplemental.get("requirement")
        require(
            isinstance(quorum_rule, dict)
            and supplemental.get("requirement_canonicalization") == "rfc8785"
            and supplemental.get("requirement_digest")
            == _prefixed_sha256(rfc8785.dumps(quorum_rule))
            and quorum_rule.get("type") == "require_co_signature"
            and quorum_rule.get("phase") == "pre_execution"
            and quorum_rule.get("role") == "approver"
            and type(quorum_rule.get("min_approvals")) is int
            and quorum_rule["min_approvals"] > 0
            and type(quorum_rule.get("timeout_seconds")) is int
            and quorum_rule["timeout_seconds"] > 0,
            "TAMPERED",
            "CREDENTIAL_PENDING_POLICY",
            "Pending votes do not match a signed approval policy.",
        )
        require(
            quorum_rule.get("min_assurance", "any") == "any"
            and not quorum_rule.get("allowed_aaguids"),
            "UNSUPPORTED",
            "CO_SIGNATURE_QUORUM_ASSURANCE_UNSUPPORTED",
            "Hardware-attested credential eligibility is outside native quorum v1.",
        )
        require(
            0 < len(entries) < quorum_rule["min_approvals"],
            "INCOMPLETE",
            "CREDENTIAL_QUORUM_MISSING",
            "A complete set of votes needs its credential quorum evidence.",
        )
        issued = _parse_iso_or_none(decision["canonical_payload"]["issued_at"])
        for entry in entries:
            claim = entry["claim"]
            signed = _parse_iso_or_none(claim["signed_at"])
            require(
                claim["role"] == "approver"
                and issued
                and signed
                and 0 <= (signed - issued).total_seconds() <= quorum_rule["timeout_seconds"],
                "UNSATISFIED",
                "CREDENTIAL_PENDING_VOTE",
                "The credential vote is ineligible or outside the signed review period.",
            )
        references = {
            (e["claim"]["co_signer_id"], _prefixed_sha256(rfc8785.dumps(e["claim"])))
            for e in entries
        }
    else:
        checked(
            _adjudicate_permit_co_signature_quorum_v1(
                export_document=document, decision_claim=decision_claim, member_claim=member,
            )
        )
        quorum_rule = quorum["requirement"]
        if quorum_rule["role"] != "approver":
            result["credential_approval"]["role"] = "witness"
            return
        references = {
            (ref["co_signer_id"], ref["claim_digest"]) for ref in quorum["co_signature_refs"]
        }
    counted = {signer for signer, _ in references}
    linked = set()
    distinct_keys = set()
    if native is not None and supplemental is None and result.get("requirement"):
        approval = result["requirement"]
        require(
            not approval["threshold"] or bool(
                {"webauthn_passkey", "webauthn_hardware"}.intersection(native_methods)
            ),
            "UNSATISFIED", "CREDENTIAL_METHOD_INELIGIBLE",
            "The signed requirement does not allow these credential approvals.",
        )
        require(
            "not_requester" not in approval["separation_of_duties"]
            or quorum_rule.get("separation_of_duties") is True,
            "UNSATISFIED", "CREDENTIAL_SEPARATION_MISSING",
            "The credential policy does not enforce the signed requester separation rule.",
        )
        require(
            quorum_rule["timeout_seconds"] <= duration(approval["timeout"]).total_seconds(),
            "UNSATISFIED", "CREDENTIAL_TIMEOUT_MISMATCH",
            "The credential policy exceeds the signed approval window.",
        )
    if supplemental is not None:
        approved = {
            row["approver"]["principal_id"]: row["eligibility"]["group"]
            for row in grants.values()
            if row["decision"] == "approve"
        }
        selectors = quorum_rule.get("signer_set")
        require(
            isinstance(selectors, list) and selectors,
            "INCOMPLETE",
            "CREDENTIAL_SELECTOR_MISSING",
            "The signed supplemental review policy must identify eligible signers.",
        )
        for entry in entries:
            claim = entry["claim"]
            if (claim["co_signer_id"], _prefixed_sha256(rfc8785.dumps(claim))) not in references:
                continue
            key = _find_co_signer_key_entry(
                manifest, key_id=claim["key_id"], co_signer_id=claim["co_signer_id"]
            )
            meta = key.get("metadata") or {}
            principal = meta.get("reviewer_principal_id")
            require(
                key["account_id"] == tenant and key["public_key_cose"] not in distinct_keys,
                "UNSATISFIED",
                "CREDENTIAL_REGISTRATION_SCOPE",
                "Distinct eligible signers require distinct registered keys in this tenant.",
            )
            distinct_keys.add(key["public_key_cose"])
            require(
                meta.get("project_id") == decision["canonical_payload"]["project_id"]
                and principal in approved,
                "UNSATISFIED",
                "CREDENTIAL_REVIEWER_MISMATCH",
                "Credential registration does not match an eligible signed approval in this project.",
            )
            require(
                any(
                    selector == {"group": approved[principal]}
                    or selector == {"user_id": claim["co_signer_id"]}
                    for selector in selectors
                ),
                "UNSATISFIED",
                "CREDENTIAL_SELECTOR_MISMATCH",
                "The registered signer and recorded eligibility do not satisfy the signed credential selector.",
            )
            if quorum_rule.get("separation_of_duties"):
                requester = attrs.get("requester_principal_id")
                require(
                    requester,
                    "INCOMPLETE",
                    "CREDENTIAL_REQUESTER_MISSING",
                    "The signed requester identity is missing.",
                )
                require(
                    principal != requester,
                    "UNSATISFIED",
                    "CREDENTIAL_REQUESTER_APPROVED",
                    "The registered requester cannot count toward a separated credential quorum.",
                )
            require(
                principal not in linked,
                "UNSATISFIED",
                "CREDENTIAL_REVIEWER_DUPLICATE",
                "Multiple credentials cannot count the same approving principal twice.",
            )
            linked.add(principal)
    proof = result["credential_approval"]
    minimum = quorum_rule["min_approvals"]
    if pending:
        require(
            len(counted) == len(entries),
            "UNSATISFIED",
            "CREDENTIAL_REVIEWER_DUPLICATE",
            "A signer cannot contribute two pending votes.",
        )
        proof.update(
            pending_votes=len(counted),
            required_quorum=minimum,
            role="approver",
            eligibility_provenance="Attested by Keel",
            linked_principals=sorted(linked),
        )
        return
    if minimum == "all":
        minimum = len(quorum["eligible_co_signer_ids"])
    elif isinstance(minimum, dict):
        minimum = minimum["n"]
    proof.update(
        quorum=len(counted),
        required_quorum=minimum,
        eligibility_provenance="Attested by Keel",
        role="approver",
        linked_principals=sorted(linked),
    )
    result["verified_assurance"]["phishing_resistant"] = bool(counted)
    if hardware and quorum_rule.get("min_assurance") == "hardware_attested":
        result["verified_assurance"]["hardware_key"] = bool(counted)
    result["verified_assurance"]["quorum"] = max(
        len(counted), result["verified_assurance"]["quorum"]
    )


def _approval_key_or_transition(body, args, result, claims):
    from keel_verifier.approval_evidence import duration, require

    requirement = result.get("requirement") or {}
    if not requirement.get("threshold") or getattr(args, "core_only", False):
        return
    methods = requirement["auth"]["methods"]
    eligible = requirement["eligible"]
    decision = body["permit_decision"]["canonical_payload"]
    trust = _key_manifest_source_for_args(args)
    if "keel_operator_key" in methods:
        slots = [
            row for row in body.get("scope_evidence", [])
            if isinstance(row, dict) and row.get("version") == "permit.operator_approval.v2"
            and isinstance(row.get("permit"), dict)
        ]
        if slots:
            require(not getattr(args, "self_attested", False), "UNTRUSTED SIGNER",
                    "OPERATOR_APPROVAL_UNTRUSTED", "Operator evidence requires a trusted export.")
            require(len(slots) == 1, "TAMPERED", "OPERATOR_APPROVAL_DUPLICATE",
                    "Multiple operator approval slots were supplied.")
            scope = slots[0]
            permit = scope["permit"]
            slot = permit.get("operator_approval")
            require(isinstance(slot, dict), "INCOMPLETE", "OPERATOR_APPROVAL_MISSING",
                    "The operator approval signature slot is missing.")
            binding = body["permit_decision"]
            tenant = binding["resource_attributes_json"]["tenant_id"]
            terms, _, _ = _permit_v2_signed_payload(
                export_document=body, permit=permit, slot=slot,
                spec=PERMIT_V2_OPERATOR_APPROVAL_V2_SPEC,
            )
            encoded_signature = binding["binding_signature"].removeprefix("ed25519:")
            signature = base64.b64decode(encoded_signature, validate=True)
            principal = slot.get("signer_id")
            issued = _parse_iso_or_none(decision["issued_at"])
            expires = _parse_iso_or_none(decision["expires_at"])
            approved = _parse_iso_or_none(slot.get("signed_at"))
            require(
                terms and len(signature) == 64
                and _permit_v2_permit_id(permit) == decision["permit_id"]
                and permit.get("account_id") == tenant
                and terms.get("permit_canonical_hash") == binding["binding_canonical_hash"]
                and terms.get("issuer_signature_hash") == hashlib.sha256(signature).hexdigest()
                and principal and (
                    principal == eligible.get("principal_id")
                    or (eligible.get("operator_registry") is True and "principal_id" not in eligible)
                )
                and issued and expires and approved and issued <= approved < expires
                and approved - issued <= duration(requirement["timeout"]),
                "UNSATISFIED", "OPERATOR_APPROVAL_INELIGIBLE",
                "The operator approval does not match the signed permit and eligible principal.",
            )
            claim = _adjudicate_permit_operator_approval_v2(
                export_document={**body, "permit": permit}, manifest={}, key_manifest_source=trust,
                key_status_manifest=scope.get("key_status_manifest"),
                key_status_sidecar=scope.get("checkpoint_scope_state"),
                key_status_checkpoint=scope.get("integrity_checkpoint"),
                pinned_key_manifest_source=getattr(args, "trust_root", None),
            )
            claims.append(claim)
            require(
                claim.aggregate_verdict == "supported",
                "TAMPERED" if claim.aggregate_verdict == "disproved" else "INCOMPLETE",
                claim.reason_code, claim.message,
            )
            _record_keel_approval(result, "keel_operator_key", principal)
    if "keel_review" in methods:
        # keel_review is one way to meet the signed quorum, not a rule over
        # every transition. When signed IdP or credential approvals already
        # meet it (a review-sheet approval), the Keel transition is not the
        # approval and is not judged as one. Below quorum it must qualify.
        if result["verified_assurance"]["quorum"] >= requirement["threshold"]:
            return
        transition = body.get("review_transition") or {}
        event = transition.get("signed_event") or {}
        if event.get("to_decision") != "allow":
            return
        require(not getattr(args, "self_attested", False), "UNTRUSTED SIGNER",
                "REVIEW_TRANSITION_UNTRUSTED", "Review evidence requires a trusted export.")
        claim = next(
            (c for c in claims if c.name == PERMIT_REVIEW_TRANSITION_CLAIM_NAME),
            None,
        )
        if claim is None:
            claim = _adjudicate_permit_review_transition_v1(
                export_document=body, key_manifest_source=trust,
            )
            claims.append(claim)
        require(claim.aggregate_verdict == "supported", "TAMPERED", claim.reason_code,
                claim.message)
        issued = _parse_iso_or_none(decision["issued_at"])
        expires = _parse_iso_or_none(decision["expires_at"])
        approved = _parse_iso_or_none(event.get("decision_at"))
        require(
            decision["decision"] == event.get("from_decision") == "challenge"
            and event.get("event_type") == "permit.challenge_approved"
            and event.get("permit_id") == decision["permit_id"]
            and event.get("project_id") == decision["project_id"]
            and event.get("actor_kind") == "user"
            and isinstance(event.get("actor_id"), str) and event["actor_id"]
            and (not eligible.get("principal_id") or eligible["principal_id"] == event["actor_id"])
            and issued and approved and expires and issued <= approved <= expires
            and approved - issued <= duration(requirement["timeout"]),
            "UNSATISFIED", "REVIEW_TRANSITION_INELIGIBLE",
            "The Keel review approval falls outside the signed permit or review requirement.",
        )
        _record_keel_approval(result, "keel_review", event["actor_id"])


def _record_keel_approval(result, method, principal):
    result["keel_approval"] = {
        "method": method,
        "principal_id": principal,
        "provenance": "Attested by Keel",
    }
    result["verified_assurance"]["quorum"] = max(1, result["verified_assurance"]["quorum"])


def _verify_native_review_parent(body, args, claims, nonce_digests):
    from keel_verifier.approval_evidence import EvidenceError, require
    from keel_verifier.native_action import verify_native_action_attribute

    scopes = [
        row for row in body.get("scope_evidence", [])
        if isinstance(row, dict) and row.get("version") == "permit.native_review_parent.v1"
    ]
    require(len(scopes) == 1, "INCOMPLETE", "REVIEWED_PERMIT_MISSING",
            "The signed successor cites a reviewed Permit whose proof is absent or ambiguous.")
    require(not getattr(args, "self_attested", False), "UNTRUSTED SIGNER",
            "REVIEW_PARENT_UNTRUSTED", "The review proof requires a trusted export.")
    parent = scopes[0]["reviewed_permit"]
    child_decision = body["permit_decision"]
    child_attrs = child_decision["resource_attributes_json"]
    child_payload = child_decision["canonical_payload"]
    parent_decision = parent["permit_decision"]
    parent_attrs = parent_decision["resource_attributes_json"]
    parent_payload = parent_decision["canonical_payload"]
    checked = _adjudicate_permit_decision_v1(
        export_document=parent, key_manifest_source=_key_manifest_source_for_args(args),
    )
    claims.append(checked)
    require(checked.aggregate_verdict == "supported", "TAMPERED",
            checked.reason_code, checked.message)
    citation = child_attrs["mcp_review_resume_v1"]
    inputs = child_payload["constraints"].get("native_decision_inputs_v1") or {}
    event = parent["review_transition"]["signed_event"]
    require(
        child_payload["decision"] == "allow"
        and parent_payload["decision"] == "challenge"
        and child_payload.get("provider") == parent_payload.get("provider") == "mcp"
        and child_payload["permit_id"] != parent_payload["permit_id"] == citation.get("reviewed_permit_id")
        and child_payload["project_id"] == parent_payload["project_id"]
        and child_payload.get("org_id") == parent_payload.get("org_id")
        and child_payload["constraints"].get("mcp_review_resume_v1") == citation
        and parent_attrs["native_action"] == child_attrs["native_action"]
        and verify_native_action_attribute(child_attrs["native_action"]) == inputs.get("action_binding_hash")
        and event.get("to_decision") == "allow"
        and event.get("permit_id") == parent_payload["permit_id"]
        and event.get("project_id") == parent_payload["project_id"]
        and _parse_iso_or_none(event["decision_at"]) <= _parse_iso_or_none(child_payload["issued_at"]),
        "TAMPERED", "NATIVE_REVIEW_PARENT_BINDING",
        "The reviewed Permit does not certify the cited native action.",
    )
    transition = _adjudicate_permit_review_transition_v1(
        export_document=parent, key_manifest_source=_key_manifest_source_for_args(args),
    )
    require(transition.aggregate_verdict == "supported", "TAMPERED",
            transition.reason_code, transition.message)
    checked_claims = [checked, transition]
    artifact = {}
    error = _apply_approval_evidence(
        parent, args, artifact, checked_claims, approval_needed=True,
        parent_verified=True, check_idp=False, nonce_digests=nonce_digests,
    )
    claims.extend(checked_claims[1:])
    if error:
        raise EvidenceError(artifact["evidence_verdict"], artifact["reason_code"], error)
    return artifact["permit_evidence"]


def _apply_approval_evidence(
    body,
    args,
    artifact,
    claims,
    *,
    approval_needed=None,
    parent_verified=False,
    check_idp=True,
    nonce_digests=None,
    reviewed_evidence=None,
):
    from keel_verifier.approval_evidence import EvidenceError, evaluate, require
    from keel_verifier.permit_exact_v2 import _signed_maximum_uses

    decision_claim = next((c for c in claims if c.name == PERMIT_DECISION_CLAIM_NAME), None)
    if decision_claim is None or decision_claim.aggregate_verdict != "supported":
        artifact["evidence_verdict"], artifact["reason_code"] = _evidence_failure(claims, artifact)
        return "The decision signature could not be verified."
    core = bool(getattr(args, "core_only", False))
    key_source = _key_manifest_source_for_args(args)

    def verify_statement(row, signed_at):
        key, _, _ = _resolve_trust_key(
            artifact_pub=None,
            artifact_key_id=row.get("issuer_key_id"),
            purpose=PERMIT_BINDING_SIGNING_PURPOSE,
            expected_public_key=getattr(args, "expected_public_key", None) if core else None,
            public_key_url=None,
            key_manifest_source=key_source,
            signing_time=signed_at,
        )
        require(
            key and _binding_key_id_from_public_key(key) == row.get("issuer_key_id"),
            "UNTRUSTED SIGNER",
            "APPROVAL_SIGNER_UNTRUSTED",
            "Approval signing key is outside the trusted manifest or pin.",
        )
        require(
            _verify_ed25519(key, row["canonical_hash"].encode("ascii"), row["signature"]),
            "TAMPERED",
            "APPROVAL_SIGNATURE",
            "Approval signature is invalid.",
        )

    permit = body["permit_decision"]
    payload = permit.get("canonical_payload", {})
    attrs, _ = _permit_decision_resource_attributes(permit)
    attrs = attrs or {}
    # Older native bindings serialize this object as a JSON string.
    body = {**body, "permit_decision": {**permit, "resource_attributes_json": attrs}}
    bounded_ok = any(
        c.name == "permit.bounded_use.v1" and c.aggregate_verdict == "supported" for c in claims
    )
    transitions = body.get("bounded_use_transitions", []) if not core else []
    if approval_needed is None and not core:
        final_choice = (artifact.get("permit") or {}).get("decision")
        if final_choice in ("allow", "deny", "challenge", "throttle"):
            approval_needed = final_choice == "allow"
    # The outer signature attests to its receipt. Stronger claims depend on their own checks.
    receipt = body.get("permit_receipt", {}) if not core else {}
    result_digests = receipt.get("result_digests") if isinstance(receipt, dict) else None
    if not isinstance(result_digests, dict):
        result_digests = {}
    times = receipt.get("timestamps") if isinstance(receipt, dict) else None
    dispatch_time = times.get("first_dispatch_at") if isinstance(times, dict) else None
    if bounded_ok and transitions:
        dispatch_times = [dispatch_time] + [
            row.get("occurred_at")
            for row in transitions
            if isinstance(row, dict) and row.get("dispatch_id")
        ]
        recorded = [
            (parsed, value) for value in dispatch_times if (parsed := _parse_iso_or_none(value))
        ]
        dispatch_time = min(recorded)[1] if recorded else None
    responded = bool(body.get("provider_receipts")) and not core
    dispatch = not core and (
        bool(
            transitions
            and bounded_ok
            and any(isinstance(t, dict) and t.get("dispatch_id") for t in transitions)
        )
        or bool(_parse_iso_or_none(dispatch_time))
        or bool(result_digests.get("provider_response_digest_v1"))
        or responded
    )
    artifact["evidence_mode"] = "core-only" if core else "full"
    evidence = {}

    def approval_checks(result, rows, required):
        from keel_verifier.review_key_vote import adjudicate as review_key_votes

        _approval_credentials(body, args, result, decision_claim, rows, required or dispatch, claims)
        review_key_votes(
            body, args, result, verify_signature=verify_statement,
            parent=reviewed_approval or reviewed_evidence,
        )
        _approval_key_or_transition(body, args, result, claims)

    try:
        reviewed_approval = None
        if not core and body.get("permit_id") and payload["permit_id"] != body["permit_id"]:
            raise EvidenceError(
                "TAMPERED",
                "PERMIT_ID_BINDING",
                "Exported Permit ID differs from its signed decision.",
            )
        if (
            "approval_requirement" in attrs
            and isinstance(attrs.get("mcp_review_resume_v1"), dict)
            and not parent_verified
        ):
            require(
                not core and isinstance(attrs.get("native_action"), dict),
                "INCOMPLETE", "REVIEWED_PERMIT_MISSING",
                "The signed successor cites a reviewed Permit whose proof is absent.",
            )
            if nonce_digests is None:
                nonce_digests = set()
            reviewed_approval = _verify_native_review_parent(body, args, claims, nonce_digests)
        evidence = evaluate(
            body,
            verify_signature=verify_statement,
            check_integrity=lambda integrity: _check_permit_integrity(
                body,
                args,
                _parse_iso_or_none(dispatch_time),
                dispatch,
                times if isinstance(times, dict) else {},
                integrity,
            ),
            check_credentials=approval_checks,
            customer_profile=getattr(args, "customer_profile", None),
            idp_records=getattr(args, "okta_records", None) if check_idp else None,
            compare_customer_profile=not parent_verified,
            external=getattr(args, "openings", None),
            core_only=core,
            observed_dispatch=dispatch,
            approval_needed=approval_needed,
            nonce_digests=nonce_digests,
            result=evidence,
        )
        if reviewed_approval is not None:
            evidence["reviewed_approval"] = reviewed_approval
        artifact["evidence_verdict"] = "VERIFIED"

        verdict, code, message = (
            "supported",
            "APPROVAL_REQUIREMENT_CHECKED",
            "Signed approval requirement checked against the review evidence.",
        )
    except EvidenceError as exc:
        artifact["evidence_verdict"], artifact["reason_code"] = exc.verdict, exc.code
        verdict = (
            "insufficient_evidence"
            if exc.verdict in ("INCOMPLETE", "UNTRUSTED SIGNER")
            else "unverifiable_scope"
            if exc.verdict == "UNSUPPORTED"
            else "disproved"
        )
        code, message = exc.code, str(exc)
    except (ValueError, TypeError, KeyError, OverflowError, AttributeError, RecursionError):
        artifact["evidence_verdict"], artifact["reason_code"] = (
            "INCOMPLETE",
            "APPROVAL_EVIDENCE_MALFORMED",
        )
        verdict, code, message = (
            "insufficient_evidence",
            "APPROVAL_EVIDENCE_MALFORMED",
            "Signed approval evidence is malformed.",
        )
    if evidence:
        evidence["execution"] = {
            "recorded_dispatch": dispatch,
            "first_dispatch_at": dispatch_time,
            "use_count": len(transitions) if bounded_ok else None,
            "provider_states": [
                r["state"]
                for r in ([] if core else body.get("provider_receipts", []))
                if isinstance(r, dict) and isinstance(r.get("state"), str)
            ],
            "response_digest": result_digests.get("provider_response_digest_v1")
            if not core
            else None,
            "closure_status": result_digests.get("closure_status") if not core else None,
        }
        issued = _parse_iso_or_none(payload.get("issued_at"))
        expires = _parse_iso_or_none(payload.get("expires_at"))
        dispatched = _parse_iso_or_none(dispatch_time)
        if issued and expires and dispatched:
            evidence["execution"]["within_validity"] = issued <= dispatched <= expires
        if not core and (artifact.get("permit") or {}).get("decision"):
            evidence["decision"]["decision"] = artifact["permit"]["decision"]
        evidence["max_uses"] = _signed_maximum_uses(payload)
        for field in ("policy_name", "rule_text"):
            if isinstance(attrs.get(field), str) and payload.get(
                "resource_attributes_canonical_hash"
            ):
                evidence["decision"][field] = attrs[field]
        citation = attrs.get("mcp_review_resume_v1")
        if isinstance(citation, dict):
            evidence["decision"]["reviewed_permit_id"] = citation.get("reviewed_permit_id")
        artifact["permit_evidence"] = evidence
    if verdict == "supported" and "approval_requirement" not in attrs:
        return None
    claim = _permit_claim(
        "permit.idp_approval.v1",
        subject_type="approval_requirement",
        subject_id=payload.get("permit_id"),
        verdict=verdict,
        reason_code=code,
        message=message,
        evidence=["body.permit_decision", "body.scope_evidence"],
    )
    claims.append(
        replace(
            claim,
            semantics=[
                {"id": PERMIT_DECISION_ID, "hash": RELEASED_ARTIFACT_HASHES[PERMIT_DECISION_ID]}
            ],
        )
    )
    return None if verdict == "supported" else message


def _core_permit_report(args, bundle, artifact):
    from keel_verifier.approval_evidence import EvidenceError, require
    from keel_verifier.permit_exact_v2 import SUPPORTED_PROFILES
    from keel_verifier.permit_presentation import resolve_permit_presentation

    artifact.update(
        kind="permit_exact", evidence_mode="core-only", evidence_trust=_evidence_trust_label(args)
    )
    claims = []
    error = None
    try:
        require(
            isinstance(bundle, dict)
            and bundle.get("schema_version") in SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS,
            "UNSUPPORTED",
            "BUNDLE_SCHEMA_UNSUPPORTED",
            "Unknown core container schema.",
        )
        body = bundle.get("body")
        require(
            isinstance(body, dict) and body.get("profile") in SUPPORTED_PROFILES,
            "UNSUPPORTED",
            "PERMIT_PROFILE_UNSUPPORTED",
            "Unsupported core Permit profile.",
        )
        decision = body.get("permit_decision")
        require(
            isinstance(decision, dict),
            "INCOMPLETE",
            "PERMIT_DECISION_EVIDENCE_MISSING",
            "Missing independently signed decision.",
        )
        claim = _adjudicate_permit_decision_v1(
            export_document={"permit_decision": decision},
            key_manifest_source=_key_manifest_source_for_args(args),
            expected_public_key=getattr(args, "expected_public_key", None),
        )
        claims.append(claim)
        error = _apply_approval_evidence(body, args, artifact, claims)
        if not error:
            attrs, _ = _permit_decision_resource_attributes(decision)
            attrs = attrs or {}
            binding = attrs.get("permit_semantic_binding_v2")
            if isinstance(binding, dict):
                selected = resolve_permit_presentation(binding)
                require(
                    selected.get("resolution") != "historical_or_unavailable_registry",
                    "UNSUPPORTED",
                    "SEMANTIC_REGISTRY_PIN",
                    "The signed selector registry pin could not be resolved.",
                )
            from keel_verifier.permit_exact_v2 import core_safe_facts

            artifact["permit"] = {
                "semantic_binding": binding,
                "authorization_facts": core_safe_facts(
                    binding, attrs.get("permit_authorization_facts_v1", {})
                ),
            }
            coverage = _standing_approval_permit_view({"permit_decision": decision})
            if coverage is not None:
                artifact["permit"]["standing_approval"] = coverage
            canonical = decision.get("canonical_payload")
            if claim.aggregate_verdict == "supported" and isinstance(canonical, dict):
                artifact["permit"]["decision_context"] = _permit_decision_context_view(canonical)
    except EvidenceError as exc:
        artifact.update(evidence_verdict=exc.verdict, reason_code=exc.code)
        error = str(exc)
    return _export_report(
        ok=not error, exit_code=int(bool(error)), artifact=artifact, claims=claims, error=error
    )


def _chain_checks_requested(args: argparse.Namespace) -> bool:
    return bool(getattr(args, "walk_events", False) or getattr(args, "verify_closure", False))


@dataclass
class _ChainChecks:
    """What ``--walk-events`` and ``--verify-closure`` found in one document."""

    claims: list[ClaimVerdict]
    requested: set[str]
    output: str
    error: str | None = None


def _run_requested_chain_checks(
    document: Any, args: argparse.Namespace, artifact: dict[str, Any] | None = None
) -> _ChainChecks:
    """Run the chain checks the caller asked for on an already checked document.

    ``document`` is the parsed export, or the signed body of a single-file
    bundle. A check that does not apply to it is an error, never a silent pass.
    """
    checks = _ChainChecks(claims=[], requested=set(), output="")
    fields = document if isinstance(document, dict) else {}
    is_audit = fields.get("bundle_type") == "audit_export_bundle"
    is_events = fields.get("schema") == "keel.governance_events/v1"
    data = _bundle_canonical_json_bytes(document)
    closure_claims = (
        "closure.signature.v1",
        "closure.digest_consistency.v1",
        "closure.dispatch_binding.v1",
    )
    plan = []
    if getattr(args, "walk_events", False):
        plan.append(
            ("--walk-events", ("governance_chain.local_continuity.v1",), is_audit or is_events)
        )
    if getattr(args, "verify_closure", False):
        plan.append(("--verify-closure", closure_claims, is_audit))
    for flag, names, applies in plan:
        checks.requested.update(names)
        if not applies:
            kind = fields.get("schema") or fields.get("bundle_type") or fields.get("profile")
            message = (
                f"{flag} does not apply to this file ({kind or 'unknown content'}): it has no "
                "audit chain entries to check. Run the command without the option, or use an "
                "audit export that includes chain entries"
            )
            checks.claims.append(
                _single_subject_claim(
                    names[0],
                    subject_type="requested_check",
                    subject_id=flag,
                    verdict="unverifiable_scope",
                    reason_code="REQUESTED_CHECK_NOT_APPLICABLE",
                    message=message,
                )
            )
            checks.error = checks.error or f"REQUESTED_CHECK_NOT_APPLICABLE: {message}"
            continue
        if flag == "--walk-events":
            result, stdout, stderr = _captured_check(_walk_requested_events, data, args)
            assert result is not None
            claims = [_walk_claim_from_output(stdout=stdout, stderr=stderr, result=result)]
        else:
            result, stdout, stderr = _captured_check(_verify_export_closures, data, args)
            assert result is not None
            claims = _closure_claims_from_output(stdout=stdout, stderr=stderr, result=result)
            outcomes = _execution_outcomes(document) if result == 0 else None
            if outcomes is not None and artifact is not None:
                artifact["execution_outcomes"] = outcomes
        checks.claims.extend(claims)
        checks.output += stdout + stderr
        if checks.error is None:
            if result != 0:
                code, message = _failure_from_output(stdout, stderr)
                checks.error = message if code == "VERIFICATION_FAILED" else f"{code}: {message}"
            else:
                checks.error = next(
                    (
                        f"{claim.reason_code}: {claim.message}"
                        for claim in claims
                        if claim.required and claim.aggregate_verdict != verdict_value("supported")
                    ),
                    None,
                )
    return checks


def _ledger_requested(args: argparse.Namespace) -> bool:
    return (getattr(args, "ledger_freshness_challenge", None) is not None
            or getattr(args, "ledger_minimum_last_sequence", None) is not None)


def verify_export_structured(args: argparse.Namespace) -> VerificationReport:
    try:
        with _key_source_options(args):
            return _hold_back_unproven_success(_verify_export_structured(args))
    except (OSError, RecursionError) as exc:
        # A directory, an unreadable file or JSON nested past what this process
        # can walk is a result to report, not a crash.
        message = (
            "input is nested too deeply to check"
            if isinstance(exc, RecursionError)
            else f"input could not be read: {exc}"
        )
        return _export_report(
            ok=False,
            exit_code=1,
            artifact={
                "kind": "export" if getattr(args, "manifest", None) else "evidence_bundle",
                "payload_path": str(args.export_file),
            },
            claims=[],
            error=message,
        )


def _execution_outcomes(export_document: Any) -> dict[str, Any] | None:
    """What the signed export records about how each execution ended.

    A supported closure check says a closure is genuine and names the permitted
    request. These are the facts it does not speak to.
    """
    if not isinstance(export_document, dict):
        return None
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        contexts, failure = _flatten_chain_entries(export_document)
    if failure is not None or contexts is None:
        return None
    statuses: dict[str, int] = {}
    closures: dict[tuple[str, str], set[str]] = {}
    closed: set[str] = set()
    ran: set[str] = set()
    failed_events: set[str] = set()
    for context in contexts:
        entry = context["entry"]
        payload = _entry_payload(entry)
        permit_id = str(
            payload.get("permit_id") or context.get("record_permit_id") or entry.get("resource_id")
        )
        event_type = str(entry.get("event_type") or "")
        if event_type == "permit.closed":
            status = str(payload.get("closure_status") or "unknown").strip().lower()
            if status == "authority_ended":
                continue
            statuses[status] = statuses.get(status, 0) + 1
            key = (permit_id, str(payload.get("execution_id") or ""))
            closures.setdefault(key, set()).add(
                str(payload.get("closure_canonical_hash") or _entry_id(entry))
            )
            closed.add(permit_id)
        elif event_type.startswith("provider.") or event_type in {
            DISPATCH_EGRESS_BOUND_EVENT_TYPE,
            "execution.completed",
        }:
            ran.add(permit_id)
            words = {
                str(value).strip().lower()
                for value in (entry.get("outcome"), payload.get("outcome"), payload.get("status"))
                if isinstance(value, str)
            }
            if words & {"error", "failed", "failure"} or event_type.endswith((".failed", ".error")):
                failed_events.add(permit_id)
    denied = {
        str(_record_permit_id(record))
        for record in export_document.get("records") or []
        if isinstance(record, dict)
        and str(
            (record.get("permit") or record).get("decision")
            if isinstance(record.get("permit") or record, dict)
            else ""
        ).lower()
        == "deny"
    }
    return {
        "closure_statuses": dict(sorted(statuses.items())),
        "denied_permits_with_execution": sorted(denied & (ran | closed)),
        "executions_without_closure": sorted(ran - closed),
        "conflicting_closures": sorted(
            permit_id for (permit_id, _), hashes in closures.items() if len(hashes) > 1
        ),
        "failed_provider_events": sorted(failed_events),
    }


_ASSURANCE_FLAGS = (
    ("customer_profile", "--require-profile"),
    ("okta_records", "--idp-records"),
    ("openings", "--openings"),
)


def _requested_check_not_run(args: argparse.Namespace, *names: str) -> str | None:
    """Name a check the caller asked for that this input gives no way to run."""
    flags = [flag for name, flag in _ASSURANCE_FLAGS if getattr(args, name, None) not in (None, "")]
    flags += [flag for name, flag in (("walk_events", "--walk-events"),
                                      ("verify_closure", "--verify-closure"))
              if name in names and getattr(args, name, False)]
    if not flags:
        return None
    return f"REQUESTED_CHECK_NOT_APPLICABLE: {', '.join(flags)} does not apply to this input"


def _verify_export_structured(args: argparse.Namespace) -> VerificationReport:
    export_path = Path(args.export_file)
    manifest_arg = getattr(args, "manifest", None)
    manifest_path = Path(manifest_arg) if manifest_arg else None
    if manifest_path is None:
        artifact = {
            "kind": "evidence_bundle",
            "payload_path": str(export_path),
        }
        if not export_path.exists():
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=[],
                error=f"Export file not found: {export_path}",
            )
        export_data = export_path.read_bytes()
        artifact["payload_hash"] = _content_hash(export_data)
        try:
            bundle = strict_json.loads(export_data, allow_nan=False)
        except Exception as exc:
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=[],
                error=(
                    f"evidence bundle is ambiguous: {exc}"
                    if isinstance(exc, strict_json.AmbiguousJSONError)
                    else "manifest is required for legacy split-file export input; "
                    f"single-file bundle JSON parse failed: {exc}"
                ),
            )
        candidate = bundle.get("body", {}) if isinstance(bundle, dict) else {}
        profile = candidate.get("profile") if isinstance(candidate, dict) else None
        is_exact = isinstance(profile, str) and profile.startswith("keel.permit_exact/")
        if getattr(args, "core_only", False):
            not_run = _requested_check_not_run(
                argparse.Namespace(
                    walk_events=getattr(args, "walk_events", False),
                    verify_closure=getattr(args, "verify_closure", False),
                ),
                "walk_events",
                "verify_closure",
            )
            if not_run is not None:
                return _export_report(
                    ok=False, exit_code=1, artifact=artifact, claims=[], error=not_run
                )
            return _core_permit_report(args, bundle, artifact)
        if (
            (
                getattr(args, "customer_profile", None) is not None
                or getattr(args, "okta_records", None) is not None
            )
            and not is_exact
            and profile not in (SUPPORTED_CO_SIGNATURE_PROFILES | {"keel.mcp_review_journey/v1"})
        ):
            artifact.update(
                evidence_verdict="UNSUPPORTED", reason_code="ASSURANCE_PROFILE_UNSUPPORTED"
            )
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=[],
                error="Customer assurance checks require a supported AI Permit.",
            )
        if getattr(args, "openings", None) and not is_exact:
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=[],
                error="External openings require a supported exact Permit.",
            )
        if not _is_self_attesting_bundle(bundle):
            message = (
                "manifest is required for legacy split-file export input; "
                "input is not keel.evidence_bundle/v1"
            )
            if is_exact:
                unsupported = (
                    bundle.get("schema_version")
                    not in SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS
                )
                artifact["evidence_verdict"] = "UNSUPPORTED" if unsupported else "TAMPERED"
                if not unsupported:
                    message = "The exact Permit export is missing its required signature envelope."
                artifact["reason_code"] = (
                    "BUNDLE_SCHEMA_UNSUPPORTED" if unsupported else "BUNDLE_SIGNATURE_MISSING"
                )
                artifact["evidence_trust"] = _evidence_trust_label(args)
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=_co_signature_pack_integrity_claims(
                    export_data,
                    message=message,
                ),
                error=message,
            )
        (
            ok,
            error,
            body,
            claims,
            diagnostics,
            bundle_context,
        ) = _verify_self_attesting_bundle_payload(
            bundle,
            signer_trust=_bundle_signer_trust_for_args(args),
            artifact_id=export_path.name,
            check_tsa=True,
        )
        if bundle_context is not None and bundle_context.signer_trust_source:
            artifact["trust_source"] = bundle_context.signer_trust_source
        elif _bundle_signer_untrusted(claims):
            artifact["trust_source"] = UNTRUSTED_BUNDLE_SIGNER_TRUST_SOURCE
        if body is not None:
            artifact["body_schema"] = body.get("schema")
            artifact["artifact_ref"] = body.get("artifact_ref")
        exact_profile = (
            str(body.get("profile"))
            if isinstance(body, dict) and isinstance(body.get("profile"), str)
            else None
        )
        supported_exact_profiles = {
            "keel.permit_exact/v1",
            "keel.permit_exact/v2",
            "keel.permit_exact/v3",
            "keel.permit_exact/v4",
        }
        if ok and exact_profile == "keel.mcp_review_journey/v1" and isinstance(body, dict):
            journey_claims, journey_summary, journey_error = _adjudicate_mcp_review_journey_v1(
                body=body, args=args
            )
            claims.extend(journey_claims)
            if journey_error is not None:
                ok = False
                error = journey_error
                diagnostics.append(journey_error)
            artifact.update(
                {
                    "kind": "mcp_review_journey",
                    "profile": exact_profile,
                    "journey": journey_summary,
                }
            )
        if (
            ok
            and exact_profile is not None
            and exact_profile.startswith("keel.permit_exact/")
            and exact_profile not in supported_exact_profiles
        ):
            ok = False
            error = (
                "PERMIT_EXACT_PROFILE_UNSUPPORTED: "
                f"this verifier does not adjudicate {exact_profile}"
            )
            diagnostics.append(error)
            artifact.update(
                {
                    "kind": "permit_exact",
                    "profile": exact_profile,
                    "unsupported_profile": True,
                }
            )
        if (
            ok
            and isinstance(body, dict)
            and exact_profile in supported_exact_profiles
        ):
            decision_claim = _adjudicate_permit_decision_v1(
                export_document=body,
                key_manifest_source=_key_manifest_source_for_args(args),
            )
            claims.append(decision_claim)
            profile = str(body.get("profile"))
            if profile in {
                "keel.permit_exact/v2",
                "keel.permit_exact/v3",
                "keel.permit_exact/v4",
            }:
                exact_claims, exact_summary = _adjudicate_permit_exact_v2(
                    body=body,
                    decision_claim=decision_claim,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            else:
                exact_claim, exact_summary = _adjudicate_permit_exact_action_v1(
                    body=body,
                    decision_claim=decision_claim,
                )
                exact_claims = [exact_claim]
            claims.extend(exact_claims)
            failed_exact_claim = next(
                (
                    claim
                    for claim in exact_claims
                    if claim.required
                    and claim.aggregate_verdict != verdict_value("supported")
                ),
                None,
            )
            if failed_exact_claim is not None:
                ok = False
                error = (
                    failed_exact_claim.message
                    or failed_exact_claim.reason_code
                    or "Exact Permit verification did not complete."
                )
                diagnostics.append(error)
            else:
                if (
                    isinstance(exact_summary, dict)
                    and decision_claim.aggregate_verdict
                    == verdict_value("supported")
                ):
                    coverage = _standing_approval_permit_view(body)
                    if coverage is not None:
                        exact_summary["standing_approval"] = coverage
                    evidence, _ = _find_permit_decision_evidence(body)
                    canonical = evidence.get("canonical_payload") if isinstance(evidence, dict) else None
                    if isinstance(canonical, dict):
                        exact_summary["decision_context"] = _permit_decision_context_view(canonical)
                artifact.update(
                    {
                        "kind": "permit_exact",
                        "profile": profile,
                        "permit": exact_summary,
                    }
                )
            transition = body.get("review_transition")
            if (
                isinstance(transition, dict)
                and transition.get("status") == "present"
            ):
                transition_claim = _adjudicate_permit_review_transition_v1(
                    export_document=body,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
                claims.append(transition_claim)
                if transition_claim.aggregate_verdict != verdict_value(
                    "supported"
                ):
                    ok = False
                    error = (
                        transition_claim.message
                        or transition_claim.reason_code
                        or "Human-review transition verification did not complete."
                    )
        if (
            ok
            and isinstance(body, dict)
            and exact_profile is not None
            and exact_profile.startswith("keel.permit_co_signature/")
            and exact_profile not in SUPPORTED_CO_SIGNATURE_PROFILES
        ):
            ok = False
            error = (
                "PERMIT_CO_SIGNATURE_PROFILE_UNSUPPORTED: "
                f"this verifier does not adjudicate {exact_profile}"
            )
            diagnostics.append(error)
            artifact.update(
                {
                    "kind": "permit_co_signature",
                    "profile": exact_profile,
                    "unsupported_profile": True,
                }
            )
        elif (
            ok
            and isinstance(body, dict)
            and exact_profile in SUPPORTED_CO_SIGNATURE_PROFILES
        ):
            (
                co_signature_claims,
                co_signature_ok,
                co_signature_error,
                co_signature_summary,
            ) = _adjudicate_permit_co_signature_bundle_v1(
                body=body,
                key_manifest_source=_key_manifest_source_for_args(args),
            )
            claims.extend(co_signature_claims)
            if not co_signature_ok:
                ok = False
                error = co_signature_error
                diagnostics.append(
                    co_signature_error
                    or "Permit co-signature verification did not complete."
                )
            else:
                artifact.update(
                    {
                        "kind": "permit_co_signature",
                        "profile": exact_profile,
                        "permit": co_signature_summary,
                    }
                )
        elif (
            ok
            and isinstance(body, dict)
            and _co_signature_evidence_entries(body)
        ):
            # Co-signature evidence rode along inside a bundle body that
            # declares no profile this verifier adjudicates. Reporting the
            # envelope as verified would present an unexamined ceremony as a
            # checked one, so refuse instead of narrowing silently.
            ok = False
            error = (
                "CO_SIGNATURE_PROFILE_UNDECLARED: bundle body carries "
                "co-signature evidence but declares no adjudicable "
                "co-signature profile"
            )
            diagnostics.append(error)
            artifact.update(
                {
                    "kind": "permit_co_signature",
                    "profile": exact_profile,
                    "unsupported_profile": True,
                }
            )
        if (
            ok
            and bundle.get("schema_version")
            == SELF_ATTESTING_BUNDLE_SCHEMA_VERSION_V2
            and exact_profile
            not in (
                SUPPORTED_CO_SIGNATURE_PROFILES
                | supported_exact_profiles
                | {"keel.mcp_review_journey/v1"}
            )
        ):
            # v2 exists precisely so that a body profile cannot be ignored.
            # Reaching here means the profile was never adjudicated, so the
            # envelope claim alone must not be reported as a verification.
            ok = False
            error = (
                "EVIDENCE_BUNDLE_V2_PROFILE_UNADJUDICATED: "
                f"this verifier does not adjudicate body profile {exact_profile!r}"
            )
            diagnostics.append(error)
            artifact["unsupported_profile"] = True
        elif (
            ok
            and isinstance(body, dict)
            and body.get("profile") is not None
            and exact_profile
            not in (
                SUPPORTED_CO_SIGNATURE_PROFILES
                | supported_exact_profiles
                | {"keel.mcp_review_journey/v1"}
            )
        ):
            # A v1 container keeps verifying, as every issued one must, but the
            # report says that only the signature was checked.
            artifact["profile_not_adjudicated"] = str(body.get("profile"))
            diagnostics.append(
                "EVIDENCE_BUNDLE_PROFILE_NOT_ADJUDICATED: the signature was checked, but this "
                f"verifier does not check the contents of body profile {body.get('profile')!r}"
            )
        if bundle_context is not None:
            claims = [
                *claims,
                *_adjudicate_quota_reservation_linkage_v1(
                    body,
                    bundle_context=bundle_context,
                ),
                *_adjudicate_budget_partition_ledger_v1(body),
                *_adjudicate_budget_partition_ledger_v2(
                    body,
                    require_bundle_project=True,
                    key_manifest_source=_key_manifest_source_for_args(args),
                    expected_freshness_challenge=getattr(
                        args, "ledger_freshness_challenge", None
                    ),
                    minimum_last_sequence=getattr(
                        args, "ledger_minimum_last_sequence", None
                    ),
                ),
            ]
        if exact_profile == "keel.mcp_review_journey/v1":
            artifact["evidence_trust"] = _evidence_trust_label(args)
            if ok:
                reviewed_evidence = {}
                nonce_digests = set()
                for slot in ("reviewed_permit_bundle", "execution_permit_bundle"):
                    nested = body.get(slot)
                    if not isinstance(nested, dict):
                        continue
                    inner = nested["body"]
                    checked = _adjudicate_permit_decision_v1(
                        export_document=inner,
                        key_manifest_source=_key_manifest_source_for_args(args),
                    )
                    child_claims = [checked]
                    permit = inner["permit_decision"]
                    attrs = permit.get("resource_attributes_json") or {}
                    transition = inner.get("review_transition") or {}
                    approved = (transition.get("signed_event") or {}).get("to_decision") == "allow"
                    if slot == "execution_permit_bundle":
                        approved = True
                    child = {
                        "permit": {
                            "authorization_facts": attrs.get("permit_authorization_facts_v1", {}),
                            "semantic_binding": attrs.get("permit_semantic_binding_v2"),
                        }
                    }
                    issue = _apply_approval_evidence(
                        inner,
                        args,
                        child,
                        child_claims,
                        approval_needed=approved,
                        parent_verified=True,
                        check_idp=slot == "reviewed_permit_bundle",
                        nonce_digests=nonce_digests,
                        # The execution Permit's citation authenticates the
                        # reviewed votes' frozen requirement and review hashes.
                        reviewed_evidence=reviewed_evidence or None,
                    )
                    claims.extend(child_claims[1:])
                    if issue:
                        error, ok = issue, False
                        artifact.update(
                            evidence_verdict=child["evidence_verdict"],
                            reason_code=child.get("reason_code"),
                        )
                        break
                    if slot == "reviewed_permit_bundle":
                        reviewed_evidence = child["permit_evidence"]
                    elif reviewed_evidence.get("quorum"):
                        child["permit_evidence"]["reviewed_approval"] = reviewed_evidence
                    artifact.update(child)
                if ok and getattr(args, "customer_profile", None) is not None:
                    from keel_verifier.permit_assurance import compare_profile
                    from keel_verifier.approval_evidence import EvidenceError

                    final = artifact["permit_evidence"]
                    # Review authority is bound to the reviewed Permit. The child
                    # carries its own execution timing and policy snapshot.
                    if final is not reviewed_evidence and reviewed_evidence:
                        for name in (
                            "quorum",
                            "phishing_resistant",
                            "hardware_key",
                            "identity_corroborated",
                        ):
                            if name in reviewed_evidence["verified_assurance"]:
                                final["verified_assurance"][name] = reviewed_evidence[
                                    "verified_assurance"
                                ][name]
                        if "credential_approval" in reviewed_evidence:
                            final["credential_approval"] = reviewed_evidence["credential_approval"]
                    try:
                        compare_profile(args.customer_profile, final)
                    except EvidenceError as exc:
                        ok, error = False, str(exc)
                        artifact.update(evidence_verdict=exc.verdict, reason_code=exc.code)
            else:
                artifact["evidence_verdict"], artifact["reason_code"] = _evidence_failure(
                    claims, artifact
                )
        if is_exact or exact_profile in SUPPORTED_CO_SIGNATURE_PROFILES:
            artifact["evidence_trust"] = _evidence_trust_label(args)
            if ok:
                artifact["export_key_id"]=bundle["signature_envelope"].get("public_key_id")
                contract_error = _apply_approval_evidence(body, args, artifact, claims)
                if contract_error:
                    error, ok = contract_error, False
            else:
                artifact["evidence_verdict"], artifact["reason_code"] = _evidence_failure(
                    claims, artifact
                )
        if ok and exact_profile is None and isinstance(body, dict):
            recorded, violation = _recorded_dispatch_violation(
                document=body,
                manifest={},
                key_manifest_source=_key_manifest_source_for_args(args),
                claims=claims,
                diagnostics=diagnostics,
            )
            claims.extend(recorded)
            if violation is not None:
                ok, error = False, violation
        requested = set()
        if _ledger_requested(args):
            requested.add(BUDGET_PARTITION_LEDGER_V2_CLAIM_NAME)
            ledger = next((c for c in claims if c.name in requested), None)
            if ledger is None:
                ledger = _adjudicate_budget_partition_ledger_v2(
                    {}, key_manifest_source=None,
                    expected_freshness_challenge=getattr(args, "ledger_freshness_challenge", None),
                    minimum_last_sequence=getattr(args, "ledger_minimum_last_sequence", None),
                )[0]
                claims.append(ledger)
            if ledger.aggregate_verdict != "supported" and not error:
                error = f"{ledger.subjects[0].reason_code}: {ledger.subjects[0].message}"
        if ok and _chain_checks_requested(args):
            chain = _run_requested_chain_checks(body, args, artifact)
            claims.extend(chain.claims)
            requested |= chain.requested
            if chain.error is not None:
                ok, error = False, error or chain.error
                if "evidence_verdict" in artifact:
                    artifact["evidence_verdict"], artifact["reason_code"] = _evidence_failure(
                        chain.claims, artifact
                    )
        return _export_report(
            requested_claims=requested,
            ok=ok,
            exit_code=0 if ok else 1,
            artifact=artifact,
            claims=claims,
            error=error,
            diagnostics=diagnostics,
        )
    artifact = _export_artifact_dict(
        export_path=export_path,
        manifest_path=manifest_path,
    )

    if not export_path.exists():
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=[],
            error=f"Export file not found: {export_path}",
        )
    if not manifest_path.exists():
        export_data = export_path.read_bytes()
        message = f"Manifest file not found: {manifest_path}"
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=_co_signature_pack_integrity_claims(
                export_data,
                message=message,
            ),
            error=message,
        )
    _warn_legacy_split_export()

    manifest_data = manifest_path.read_bytes()
    export_data = export_path.read_bytes()
    artifact_ref: ArtifactRef | None = None
    try:
        artifact_ref = _artifact_ref_from_export_data(export_data)
    except Exception as exc:
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=[
                _single_subject_claim(
                    "export.integrity.v1",
                    subject_type="artifact_ref",
                    subject_id=export_path.name,
                    verdict="insufficient_evidence",
                    reason_code="ARTIFACT_REF_INVALID",
                    message=f"artifact_ref is invalid: {exc}",
                    evidence=["export.artifact_ref"],
                )
            ],
            error=f"artifact_ref is invalid: {exc}",
        )
    artifact = _export_artifact_dict(
        export_path=export_path,
        manifest_path=manifest_path,
        export_data=export_data,
        manifest_data=manifest_data,
        artifact_ref=artifact_ref,
    )
    try:
        manifest = strict_json.loads(manifest_data, allow_nan=False)
    except Exception as exc:
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=[
                _single_subject_claim(
                    "export.integrity.v1",
                    subject_type="manifest",
                    subject_id=manifest_path.name,
                    verdict="insufficient_evidence",
                    reason_code="MANIFEST_JSON_INVALID",
                    message=f"manifest is not valid JSON: {exc}",
                    evidence=[str(manifest_path)],
                )
            ],
            error=f"manifest is not valid JSON: {exc}",
        )
    if not isinstance(manifest, dict):
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=[
                _single_subject_claim(
                    "export.integrity.v1",
                    subject_type="manifest",
                    subject_id=manifest_path.name,
                    verdict="insufficient_evidence",
                    reason_code="MANIFEST_JSON_INVALID",
                    message="manifest top-level JSON must be an object",
                    evidence=[str(manifest_path)],
                )
            ],
            error="manifest top-level JSON must be an object",
        )

    semantics = resolve_pack_semantics(
        manifest,
        pack_root=manifest_path.parent,
        default_claim_names=("export.integrity.v1",),
        allowlist=PERMANENT_ALLOWLIST,
    )
    if not semantics.ok:
        failure = semantics.failure
        assert failure is not None
        claims = _semantic_failure_claims(
            semantics,
            default_claim_names=("export.integrity.v1",),
            subject_type="semantic_resolution",
            subject_id=manifest_path.name,
            evidence=["manifest.claim_set", "manifest.semantics_pins"],
        )
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=failure.top_level_error or failure.message,
            diagnostics=[failure.diagnostic] if failure.diagnostic else None,
        )
    semantics_dispatch = semantics.dispatch()

    claims: list[ClaimVerdict] = []
    diagnostics: list[str] = []
    expected = manifest.get("content_hash")
    actual = _content_hash(export_data)
    if expected != actual:
        message = f"content hash mismatch: expected={expected} actual={actual}"
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=[
                _export_integrity_claim(
                    export_path=export_path,
                    manifest_path=manifest_path,
                    content_verdict="disproved",
                    signature_verdict="insufficient_evidence",
                    reason_code="CONTENT_HASH_MISMATCH",
                    message=message,
                    signature_message="signature was not evaluated after content hash mismatch",
                ),
                *_co_signature_pack_integrity_claims(
                    export_data,
                    message=message,
                ),
            ],
            semantics=semantics,
            error=message,
        )

    other_type = _export_signed_as_other_type(export_data)
    if other_type is not None:
        message = f"these bytes are {other_type}, not an export; verify that file itself"
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=[
                _export_integrity_claim(
                    export_path=export_path,
                    manifest_path=manifest_path,
                    content_verdict="supported",
                    signature_verdict="disproved",
                    reason_code="EXPORT_SIGNED_AS_OTHER_TYPE",
                    message=message,
                )
            ],
            semantics=semantics,
            error=message,
        )

    sig = manifest.get("signature")
    embedded_pub = manifest.get("public_key")
    artifact_key_id = manifest.get("key_id") if isinstance(manifest.get("key_id"), str) else None

    if not sig:
        artifact["manifest_details"] = SignedDetails(
            "unauthenticated", EXPORT_UNAUTHENTICATED, reason_code="MANIFEST_ENVELOPE_SIGNATURE_MISSING"
        ).to_dict()
        message = "Export manifest is unsigned (no signature in manifest)."
        signature_verdict = "insufficient_evidence"
        claims.append(
            _export_integrity_claim(
                export_path=export_path,
                manifest_path=manifest_path,
                content_verdict="supported",
                signature_verdict=signature_verdict,
                reason_code="MANIFEST_SIGNATURE_MISSING",
                message=message,
                signature_message=(
                    "--allow-unsigned compatibility: manifest has no signature; "
                    "content hash verified but signature evidence is missing"
                    if getattr(args, "allow_unsigned", False)
                    else message
                ),
            )
        )
        claims.extend(
            _co_signature_pack_integrity_claims(
                export_data,
                message=message,
            )
        )
        if getattr(args, "allow_unsigned", False):
            artifact["manifest_signature"] = "missing"
            diagnostics.append(
                "--allow-unsigned compatibility mode: content hash verified, "
                "but export.integrity.v1 remains insufficient_evidence because "
                "the manifest signature is missing"
            )
            requested_names: set[str] = set()
            check_error = None
            if _chain_checks_requested(args):
                chain = _run_requested_chain_checks(_json_or_none(export_data), args, artifact)
                claims.extend(chain.claims)
                requested_names, check_error = chain.requested, chain.error
            check_error = check_error or _requested_check_not_run(args)
            commitment_problem = _manifest_commitment_problem(
                export_data, manifest, unsigned=True
            )
            if commitment_problem is not None:
                check_error = f"{commitment_problem.reason_code}: {commitment_problem.message}"
            if check_error is None and _ledger_requested(args):
                check_error = (
                    "BUDGET_PARTITION_LEDGER_V2_HEAD_MISSING: "
                    "ledger checks require an evidence bundle"
                )
            return _export_report(
                ok=check_error is None,
                exit_code=0 if check_error is None else 1,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=check_error,
                diagnostics=diagnostics,
                requested_claims=requested_names,
            )
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=message,
            diagnostics=diagnostics,
        )

    signing_time = _parse_iso_or_none(manifest.get("signed_at"))
    trusted_pub, trust_source, err = _resolve_trust_key(
        artifact_pub=embedded_pub if isinstance(embedded_pub, str) else None,
        artifact_key_id=artifact_key_id,
        purpose="export_signing",
        expected_public_key=args.expected_public_key,
        public_key_url=None,
        key_manifest_source=_key_manifest_source_for_args(args),
        signing_time=signing_time,
    )
    if trust_source:
        artifact["trust_source"] = trust_source
    if err is not None or trusted_pub is None:
        message = str(err or "could not resolve trust root")
        claims.append(
            _export_integrity_claim(
                export_path=export_path,
                manifest_path=manifest_path,
                content_verdict="supported",
                signature_verdict="insufficient_evidence",
                reason_code="TRUST_ROOT_UNRESOLVABLE",
                message=message,
            )
        )
        claims.extend(
            _co_signature_pack_integrity_claims(
                export_data,
                message=message,
            )
        )
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=message,
        )

    if isinstance(embedded_pub, str) and embedded_pub != trusted_pub:
        message = "Manifest public_key does not match trusted key."
        claims.append(
            _export_integrity_claim(
                export_path=export_path,
                manifest_path=manifest_path,
                content_verdict="supported",
                signature_verdict="disproved",
                reason_code="MANIFEST_PUBLIC_KEY_MISMATCH",
                message=message,
            )
        )
        claims.extend(
            _co_signature_pack_integrity_claims(
                export_data,
                message=message,
            )
        )
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=message,
        )

    problem = _digest_signature_problem(
        manifest,
        name=_signature_message.COMPLIANCE_EXPORT,
        digest=expected,
        public_key=trusted_pub,
        signature=sig,
        signed_at=_export_signed_date(export_data, manifest),
    )
    if problem is not None:
        message = problem.text("Signature verification failed.")
        claims.append(
            _export_integrity_claim(
                export_path=export_path,
                manifest_path=manifest_path,
                content_verdict="supported",
                signature_verdict=problem.verdict,
                reason_code=problem.code("SIGNATURE_VERIFICATION_FAILED"),
                message=message,
            )
        )
        claims.extend(
            _co_signature_pack_integrity_claims(
                export_data,
                message=message,
            )
        )
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=message,
        )

    details = _export_signed_details(export_data, manifest, trusted_pub=trusted_pub)
    artifact["manifest_details"] = details.to_dict()
    metadata_signed = details.status == "authenticated"
    if metadata_signed:
        manifest = signed_manifest_view(manifest)
    else:
        diagnostics.append(f"{details.reason_code}: {details.message}")
    if details.failed or (
        not metadata_signed and getattr(args, "require_signed_details", False)
    ):
        claims.append(
            _export_integrity_claim(
                export_path=export_path,
                manifest_path=manifest_path,
                content_verdict="supported",
                signature_verdict=details.verdict,
                reason_code=details.reason_code,
                message=details.message,
            )
        )
        claims.extend(_co_signature_pack_integrity_claims(export_data, message=details.message))
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=f"{details.reason_code}: {details.message}",
            diagnostics=diagnostics,
        )
    claims.append(
        _export_integrity_claim(
            export_path=export_path,
            manifest_path=manifest_path,
            content_verdict="supported",
            signature_verdict="supported",
            reason_code="EXPORT_INTEGRITY_SUPPORTED",
            message="export content hash and manifest signature verified",
        )
    )
    scope_claim = _evaluate_export_scope_identity(
        manifest=manifest,
        export_data=export_data,
        metadata_signed=metadata_signed,
    )
    if scope_claim is not None:
        claims.append(scope_claim)

    requested = semantics.requested_names()
    permit_co_signature_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_CO_SIGNATURE_CLAIM_NAME,
    )
    permit_co_signature_v2_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
    )
    permit_co_signature_quorum_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME,
    )
    permit_decision_requested = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_DECISION_CLAIM_NAME,
    )
    permit_revoked_requested = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_REVOKED_CLAIM_NAME,
    )
    permit_absence_requested = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_DISPATCH_ABSENCE_CLAIM_NAME,
    )
    permit_authority_chain_requested = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_AUTHORITY_CHAIN_CLAIM_NAME,
    )
    authority_revocation_temporal_requested = _pinned_claim_requested(
        semantics,
        requested,
        AUTHORITY_REVOCATION_TEMPORAL_CLAIM_NAME,
    )
    authority_root_status_temporal_requested = _pinned_claim_requested(
        semantics,
        requested,
        AUTHORITY_ROOT_STATUS_TEMPORAL_CLAIM_NAME,
    )
    authority_root_status_temporal_v2_requested = _pinned_claim_requested(
        semantics,
        requested,
        AUTHORITY_ROOT_STATUS_TEMPORAL_V2_CLAIM_NAME,
    )
    authority_edge_revocation_requested = _pinned_claim_requested(
        semantics,
        requested,
        AUTHORITY_EDGE_REVOCATION_CLAIM_NAME,
    )
    rail_settlement_reconciled_requested = _pinned_claim_requested(
        semantics,
        requested,
        RAIL_SETTLEMENT_RECONCILED_CLAIM_NAME,
    )
    operator_approval_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_OPERATOR_APPROVAL_CLAIM_NAME,
    )
    counter_signature_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_COUNTER_SIGNATURE_CLAIM_NAME,
    )
    audit_attestation_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_AUDIT_ATTESTATION_CLAIM_NAME,
    )
    operator_approval_v2_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_OPERATOR_APPROVAL_V2_CLAIM_NAME,
    )
    counter_signature_v2_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_COUNTER_SIGNATURE_V2_CLAIM_NAME,
    )
    audit_attestation_v2_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_AUDIT_ATTESTATION_V2_CLAIM_NAME,
    )
    legacy_operator_approved_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_OPERATOR_APPROVED_CLAIM_NAME,
    )
    legacy_counter_signed_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_COUNTER_SIGNED_CLAIM_NAME,
    )
    legacy_audit_attested_pinned = _pinned_claim_requested(
        semantics,
        requested,
        PERMIT_AUDIT_ATTESTED_CLAIM_NAME,
    )
    permit_revocation_dependency_requested = permit_revoked_requested or permit_absence_requested
    export_document_for_claims: dict[str, Any] | None = None
    permit_v2_pinned_requested = (
        operator_approval_pinned
        or counter_signature_pinned
        or audit_attestation_pinned
        or operator_approval_v2_pinned
        or counter_signature_v2_pinned
        or audit_attestation_v2_pinned
        or legacy_operator_approved_pinned
        or legacy_counter_signed_pinned
        or legacy_audit_attested_pinned
    )
    should_try_auto_permit_v2 = export_data.lstrip().startswith(b"{")
    if (
        permit_decision_requested
        or permit_co_signature_v2_pinned
        or permit_co_signature_quorum_pinned
        or permit_revoked_requested
        or permit_absence_requested
        or permit_authority_chain_requested
        or authority_revocation_temporal_requested
        or authority_root_status_temporal_requested
        or authority_root_status_temporal_v2_requested
        or permit_v2_pinned_requested
        or should_try_auto_permit_v2
    ):
        try:
            loaded_export_document = _load_export_json_document(export_data)
        except Exception as exc:
            loaded_export_document = None
            if (
                permit_decision_requested
                or permit_co_signature_v2_pinned
                or permit_co_signature_quorum_pinned
                or permit_revoked_requested
                or permit_absence_requested
                or permit_authority_chain_requested
                or authority_revocation_temporal_requested
                or authority_root_status_temporal_requested
                or authority_root_status_temporal_v2_requested
                or permit_v2_pinned_requested
            ):
                diagnostics.append(f"permit claim evidence is not JSON: {exc}")
        if isinstance(loaded_export_document, dict):
            export_document_for_claims = loaded_export_document
    permit_v2_auto_required = _permit_v2_auto_required_claims(export_document_for_claims)
    co_signature_entries = _co_signature_evidence_entries(export_document_for_claims)
    co_signature_payload_types = {
        str(entry.get("claim", {}).get("payload_type"))
        for entry in co_signature_entries
        if isinstance(entry.get("claim"), Mapping)
    }
    permit_co_signature_auto_required = (
        PERMIT_CO_SIGNATURE_CLAIM_NAME in co_signature_payload_types
    )
    permit_co_signature_v2_auto_required = (
        PERMIT_CO_SIGNATURE_V2_CLAIM_NAME in co_signature_payload_types
    )
    permit_co_signature_quorum_auto_required = bool(
        isinstance(export_document_for_claims, Mapping)
        and isinstance(
            export_document_for_claims.get("co_signature_quorum_evidence"),
            Mapping,
        )
    )
    permit_co_signature_quorum_requested = (
        permit_co_signature_quorum_pinned
        or permit_co_signature_quorum_auto_required
    )
    permit_co_signature_requested = permit_co_signature_pinned or permit_co_signature_auto_required
    permit_co_signature_v2_requested = (
        permit_co_signature_v2_pinned
        or permit_co_signature_v2_auto_required
        or permit_co_signature_quorum_requested
    )
    operator_approval_requested = (
        operator_approval_pinned or PERMIT_OPERATOR_APPROVAL_CLAIM_NAME in permit_v2_auto_required
    )
    counter_signature_requested = (
        counter_signature_pinned or PERMIT_COUNTER_SIGNATURE_CLAIM_NAME in permit_v2_auto_required
    )
    audit_attestation_requested = (
        audit_attestation_pinned or PERMIT_AUDIT_ATTESTATION_CLAIM_NAME in permit_v2_auto_required
    )
    operator_approval_v2_requested = (
        operator_approval_v2_pinned
        or PERMIT_OPERATOR_APPROVAL_V2_CLAIM_NAME in permit_v2_auto_required
    )
    counter_signature_v2_requested = (
        counter_signature_v2_pinned
        or PERMIT_COUNTER_SIGNATURE_V2_CLAIM_NAME in permit_v2_auto_required
    )
    audit_attestation_v2_requested = (
        audit_attestation_v2_pinned
        or PERMIT_AUDIT_ATTESTATION_V2_CLAIM_NAME in permit_v2_auto_required
    )
    key_status_completeness_auto_required = (
        KEY_STATUS_COMPLETENESS_CLAIM_NAME in permit_v2_auto_required
    )

    should_verify_scope_faithfulness = _scope_export_declaration_present(export_data) or (
        semantics.mode == "pinned"
        and bool(
            requested
            & {
                "checkpoint.scope_state.v1",
                "export.scope_faithfulness.v1",
            }
        )
    ) or permit_absence_requested
    scope_claims: list[ClaimVerdict] = []
    if should_verify_scope_faithfulness:
        scope_claims = _adjudicate_export_scope_faithfulness_v1(
            export_data=export_data,
            manifest=manifest,
            manifest_path=manifest_path,
            key_manifest_source=_key_manifest_source_for_args(args),
            semantics_dispatch=semantics_dispatch,
            explicit_sidecar=getattr(args, "sidecar", None),
            explicit_checkpoint=getattr(args, "checkpoint", None),
        )
        claims.extend(scope_claims)
        unsupported_scope = [
            claim for claim in scope_claims if claim.aggregate_verdict != verdict_value("supported")
        ]
        if unsupported_scope and not permit_absence_requested:
            first = unsupported_scope[0]
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=first.message or first.reason_code,
                diagnostics=diagnostics,
            )

    permit_claims: list[ClaimVerdict] = []
    revocation_claim: ClaimVerdict | None = None
    co_signature_v2_decision_claim: ClaimVerdict | None = None
    co_signature_v2_member_claim: ClaimVerdict | None = None
    if permit_co_signature_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_claim(
                    PERMIT_CO_SIGNATURE_CLAIM_NAME,
                    subject_type="permit_co_signature",
                    subject_id=None,
                    verdict="insufficient_evidence",
                    reason_code=CO_SIGNATURE_EVIDENCE_MISSING,
                    message="permit co-signature claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _co_signature_claim_from_document(
                    export_document=export_document_for_claims,
                    pack_integrity_verified=True,
                    pinned_key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if permit_co_signature_v2_requested:
        if export_document_for_claims is None:
            co_signature_v2_decision_claim = _permit_claim(
                PERMIT_DECISION_CLAIM_NAME,
                subject_type="permit_decision",
                subject_id=None,
                verdict="insufficient_evidence",
                reason_code="PERMIT_DECISION_EVIDENCE_MISSING",
                message="target-bound co-signature requires a JSON Permit decision",
                evidence=["export"],
            )
            co_signature_v2_member_claim = _permit_claim(
                PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
                subject_type="permit_co_signature",
                subject_id=None,
                verdict="insufficient_evidence",
                reason_code="CO_SIGNATURE_TARGET_DECISION_UNSUPPORTED",
                message=(
                    "target-bound co-signature requires a separately "
                    "supported signed Permit decision"
                ),
                evidence=["export", "claim.permit.decision.v1"],
            )
            permit_claims.extend(
                [
                    co_signature_v2_decision_claim,
                    co_signature_v2_member_claim,
                ]
            )
        else:
            co_signature_v2_decision_claim = _adjudicate_permit_decision_v1(
                export_document=export_document_for_claims,
                key_manifest_source=_key_manifest_source_for_args(args),
            )
            co_signature_v2_member_claim = _co_signature_claim_from_document(
                export_document=export_document_for_claims,
                pack_integrity_verified=True,
                pinned_key_manifest_source=_key_manifest_source_for_args(args),
                claim_name=PERMIT_CO_SIGNATURE_V2_CLAIM_NAME,
                decision_claim=co_signature_v2_decision_claim,
            )
            permit_claims.extend(
                [
                    co_signature_v2_decision_claim,
                    co_signature_v2_member_claim,
                ]
            )
    if permit_co_signature_quorum_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_claim(
                    PERMIT_CO_SIGNATURE_QUORUM_CLAIM_NAME,
                    subject_type="permit_co_signature_quorum",
                    subject_id=None,
                    verdict="insufficient_evidence",
                    reason_code="CO_SIGNATURE_QUORUM_EVIDENCE_MISSING",
                    message="co-signature quorum requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_co_signature_quorum_v1(
                    export_document=export_document_for_claims,
                    decision_claim=co_signature_v2_decision_claim,
                    member_claim=co_signature_v2_member_claim,
                )
            )
    if permit_decision_requested and not permit_co_signature_v2_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_claim(
                    PERMIT_DECISION_CLAIM_NAME,
                    subject_type="permit_decision",
                    subject_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_DECISION_EVIDENCE_MISSING",
                    message="permit decision claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_decision_v1(
                    export_document=export_document_for_claims,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if permit_revocation_dependency_requested:
        if export_document_for_claims is None:
            revocation_claim = _permit_claim(
                PERMIT_REVOKED_CLAIM_NAME,
                subject_type="permit_revocation",
                subject_id=None,
                verdict="insufficient_evidence",
                reason_code="PERMIT_REVOKED_EVIDENCE_MISSING",
                message="permit revocation claim requires a JSON export payload",
                evidence=["export"],
            )
        else:
            revocation_claim = _adjudicate_permit_revoked_v1(
                export_document=export_document_for_claims,
                manifest=manifest,
                key_manifest_source=_key_manifest_source_for_args(args),
            )
        permit_claims.append(revocation_claim)
    if permit_absence_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _absence_claim(
                    segment_id=None,
                    verdict="insufficient_evidence",
                    reason_code="EXPORT_SCOPE_DECLARATION_MISSING",
                    message="absence claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_dispatch_absence_after_revocation_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    manifest_path=manifest_path,
                    key_manifest_source=_key_manifest_source_for_args(args),
                    semantics_dispatch=semantics_dispatch,
                    explicit_sidecar=getattr(args, "sidecar", None),
                    explicit_checkpoint=getattr(args, "checkpoint", None),
                    scope_claims=scope_claims,
                    revocation_claim=revocation_claim,
                )
            )
    if (
        not metadata_signed
        and not permit_absence_requested
        and export_document_for_claims is not None
        and _find_revocation_evidence(export_document_for_claims)[0] is not None
    ):
        # The list of claims to check is not signed, so its silence proves
        # nothing. The signed export carries a revocation: check it, and what
        # was dispatched after it, and keep any contradiction found.
        found_revocation = revocation_claim or _adjudicate_permit_revoked_v1(
            export_document=export_document_for_claims,
            manifest=manifest,
            key_manifest_source=_key_manifest_source_for_args(args),
        )
        found_absence = _adjudicate_permit_dispatch_absence_after_revocation_v1(
            export_document=export_document_for_claims,
            manifest=manifest,
            manifest_path=manifest_path,
            key_manifest_source=_key_manifest_source_for_args(args),
            semantics_dispatch=semantics_dispatch,
            explicit_sidecar=getattr(args, "sidecar", None),
            explicit_checkpoint=getattr(args, "checkpoint", None),
            scope_claims=scope_claims or None,
            revocation_claim=found_revocation,
        )
        for found in (found_revocation, found_absence):
            if found is revocation_claim:
                continue
            if found.aggregate_verdict == verdict_value("disproved"):
                permit_claims.append(found)
            else:
                if found.aggregate_verdict != verdict_value("supported"):
                    artifact.setdefault("unlisted_claims", []).append(found.name)
                diagnostics.append(
                    f"UNLISTED_CLAIM: the signed export carries evidence for {found.name}, "
                    "which the unsigned manifest does not list; "
                    f"result: {found.aggregate_verdict} ({found.reason_code})"
                )
    if permit_authority_chain_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _authority_chain_claim(
                    input_doc={},
                    verdict="insufficient_evidence",
                    reason_code="authority_chain.evidence_incomplete",
                    message="authority-chain claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_authority_chain_v1(
                    export_document=export_document_for_claims,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if authority_revocation_temporal_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _authority_revocation_temporal_claim(
                    input_doc={},
                    verdict="insufficient_evidence",
                    reason_code="authority_chain.evidence_incomplete",
                    message="authority revocation-temporal claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_authority_revocation_temporal_v1(
                    export_document=export_document_for_claims,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if authority_root_status_temporal_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _authority_root_status_temporal_claim(
                    input_doc={},
                    verdict="insufficient_evidence",
                    reason_code="authority_root_status.status_evidence_missing",
                    message="authority root-status temporal claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_authority_root_status_temporal_v1(
                    export_document=export_document_for_claims,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if authority_root_status_temporal_v2_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _authority_root_status_temporal_v2_claim(
                    input_doc={},
                    verdict="insufficient_evidence",
                    reason_code="authority_root_status.status_evidence_missing",
                    message="authority root-status temporal v2 claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_authority_root_status_temporal_v2(
                    export_document=export_document_for_claims,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if authority_edge_revocation_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _authority_edge_revocation_claim(
                    input_doc={},
                    verdict="insufficient_evidence",
                    reason_code="authority_edge_revocation.status_evidence_missing",
                    message="authority edge-revocation claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_authority_edge_revocation_v1(
                    export_document=export_document_for_claims,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if rail_settlement_reconciled_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _rail_settlement_reconciled_claim(
                    input_doc={},
                    verdict="insufficient_evidence",
                    reason_code="rail_settlement_reconciled.settlement_evidence_missing",
                    message="rail settlement-reconciled claim requires a JSON export payload",
                    evidence=["export"],
                )
            )
        else:
            permit_claims.append(
                _adjudicate_rail_settlement_reconciled_v1(
                    export_document=export_document_for_claims,
                )
            )
    if operator_approval_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_OPERATOR_APPROVAL_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_OPERATOR_APPROVAL_INVALID",
                    message="operator_approval claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_operator_approval_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if key_status_completeness_auto_required:
        if export_document_for_claims is None:
            permit_claims.append(
                _missing_required_claim(
                    KEY_STATUS_COMPLETENESS_CLAIM_NAME,
                    semantics=semantics,
                    subject_type="permit_v2_auto_required_claim",
                    subject_id=manifest_path.name,
                    evidence=["permit_v2.slot_presence"],
                )
            )
        else:
            permit_claims.extend(
                _adjudicate_permit_v2_auto_key_status_completeness_claims(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                )
            )
    if operator_approval_v2_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_OPERATOR_APPROVAL_V2_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_OPERATOR_APPROVAL_INVALID",
                    message="operator_approval v2 claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_operator_approval_v2(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if legacy_operator_approved_pinned:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_LEGACY_OPERATOR_APPROVED_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_OPERATOR_APPROVAL_INVALID",
                    message="operator_approved claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_operator_approved_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if counter_signature_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_COUNTER_SIGNATURE_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_COUNTER_SIGNATURE_INVALID",
                    message="counter_signature claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_counter_signature_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if counter_signature_v2_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_COUNTER_SIGNATURE_V2_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_COUNTER_SIGNATURE_INVALID",
                    message="counter_signature v2 claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_counter_signature_v2(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if legacy_counter_signed_pinned:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_LEGACY_COUNTER_SIGNED_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_COUNTER_SIGNATURE_INVALID",
                    message="counter_signed claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_pre_dispatch_counter_signed_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if audit_attestation_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_AUDIT_ATTESTATION_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_AUDIT_ATTESTATION_INVALID",
                    message="audit_attestation claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_audit_attestation_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if audit_attestation_v2_requested:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_AUDIT_ATTESTATION_V2_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_AUDIT_ATTESTATION_INVALID",
                    message="audit_attestation v2 claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_permit_audit_attestation_v2(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    if legacy_audit_attested_pinned:
        if export_document_for_claims is None:
            permit_claims.append(
                _permit_v2_slot_claim(
                    PERMIT_V2_LEGACY_AUDIT_ATTESTED_SPEC,
                    permit_id=None,
                    verdict="insufficient_evidence",
                    reason_code="PERMIT_AUDIT_ATTESTATION_INVALID",
                    message="audit_attested claim requires a JSON export payload",
                    evidence=["export"],
                    epistemic_state="unverifiable",
                )
            )
        else:
            permit_claims.append(
                _adjudicate_audit_attested_v1(
                    export_document=export_document_for_claims,
                    manifest=manifest,
                    key_manifest_source=_key_manifest_source_for_args(args),
                )
            )
    claims.extend(permit_claims)
    _attach_permit_view(artifact, claims, export_document_for_claims)
    required_permit_claim_names = requested | permit_v2_auto_required
    if permit_co_signature_auto_required:
        required_permit_claim_names.add(PERMIT_CO_SIGNATURE_CLAIM_NAME)
    emitted_permit_claim_names = {claim.name for claim in permit_claims}
    claims = _synthesize_missing_bundled_required_claims(
        claims=claims,
        required_names=permit_v2_auto_required,
        semantics=semantics,
        subject_id=manifest_path.name,
    )
    unsupported_permit_claims = [
        claim
        for _priority, _index, claim in sorted(
            (
                (_permit_v2_required_claim_priority(claim.name), index, claim)
                for index, claim in enumerate(claims)
                if claim.name in required_permit_claim_names
                and (
                    claim.name in emitted_permit_claim_names
                    or claim.name in permit_v2_auto_required
                )
                and claim.aggregate_verdict != verdict_value("supported")
            ),
            key=lambda item: (item[0], item[1]),
        )
    ]
    if unsupported_permit_claims:
        first = unsupported_permit_claims[0]
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=first.message or first.reason_code,
            diagnostics=diagnostics,
        )

    if permit_absence_requested:
        unsupported_scope = [
            claim
            for claim in scope_claims
            if claim.name in requested and claim.aggregate_verdict != verdict_value("supported")
        ]
        if unsupported_scope:
            first = unsupported_scope[0]
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=first.message or first.reason_code,
                diagnostics=diagnostics,
            )

    if not permit_absence_requested and isinstance(export_document_for_claims, dict):
        # The claim list may be unsigned, shortened, or simply not name this check.
        recorded, violation = _recorded_dispatch_violation(
            document=export_document_for_claims,
            manifest=manifest,
            key_manifest_source=_key_manifest_source_for_args(args),
            claims=claims,
            diagnostics=diagnostics,
        )
        claims.extend(recorded)
        if violation is not None:
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=violation,
                diagnostics=diagnostics,
            )

    workflow_result, workflow_stdout, workflow_stderr = _captured_check(
        _verify_export_workflow_extensions,
        export_data=export_data,
        export_path=export_path,
        manifest_path=manifest_path,
        manifest=manifest,
        args=args,
    )
    claims.extend(
        _workflow_claims_from_output(
            manifest=manifest,
            stdout=workflow_stdout,
            stderr=workflow_stderr,
            result=workflow_result,
        )
    )
    if workflow_result is not None:
        return _export_report(
            ok=False,
            exit_code=workflow_result,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=_failure_from_output(workflow_stdout, workflow_stderr)[1],
        )

    should_walk_events = args.walk_events or (
        semantics.mode == "pinned" and "governance_chain.local_continuity.v1" in requested
    )
    should_verify_closure = args.verify_closure or (
        semantics.mode == "pinned"
        and bool(
            requested
            & {
                "closure.signature.v1",
                "closure.digest_consistency.v1",
                "closure.dispatch_binding.v1",
            }
        )
    )

    if should_walk_events:
        walk_result, walk_stdout, walk_stderr = _captured_check(
            _walk_requested_events,
            export_data,
            args,
            semantics_dispatch,
        )
        assert walk_result is not None
        claims.append(
            _walk_claim_from_output(
                stdout=walk_stdout,
                stderr=walk_stderr,
                result=walk_result,
            )
        )
        if walk_result != 0:
            return _export_report(
                ok=False,
                exit_code=walk_result,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=_failure_from_output(walk_stdout, walk_stderr)[1],
            )
    if should_verify_closure:
        closure_dispatch: SemanticsDispatch | None = semantics_dispatch
        if not semantics_dispatch.closure_verifiers and not any(
            name.startswith("closure.") for name in requested
        ):
            # The pack claims nothing about closures, so it pins no closure format.
            # The check was asked for by option: read each closure by the format it
            # states. A pack that claims closures must pin the format itself.
            closure_dispatch = None
        closure_result, closure_stdout, closure_stderr = _captured_check(
            _verify_export_closures,
            export_data,
            args,
            closure_dispatch,
        )
        assert closure_result is not None
        claims.extend(
            _closure_claims_from_output(
                stdout=closure_stdout,
                stderr=closure_stderr,
                result=closure_result,
            )
        )
        if closure_result != 0:
            return _export_report(
                ok=False,
                exit_code=closure_result,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=_failure_from_output(closure_stdout, closure_stderr)[1],
            )
        outcomes = _execution_outcomes(export_document_for_claims)
        if outcomes is not None:
            artifact["execution_outcomes"] = outcomes

    explicitly_requested_claims: set[str] = set()
    assurance_applied = False
    if _ledger_requested(args):
        return _export_report(
            ok=False, exit_code=1, artifact=artifact, claims=claims,
            error="BUDGET_PARTITION_LEDGER_V2_HEAD_MISSING: ledger checks require an evidence bundle",
        )
    if should_walk_events:
        explicitly_requested_claims.add("governance_chain.local_continuity.v1")
    if should_verify_closure:
        explicitly_requested_claims.update(
            {
                "closure.signature.v1",
                "closure.digest_consistency.v1",
                "closure.dispatch_binding.v1",
            }
        )
    native_failure = _adjudicate_native_action_pack_export(
        export_document=export_document_for_claims,
        artifact=artifact,
        claims=claims,
        diagnostics=diagnostics,
        args=args,
    )
    if native_failure is not None:
        return _export_report(
            ok=False,
            exit_code=1,
            artifact=artifact,
            claims=claims,
            semantics=semantics,
            error=native_failure,
            diagnostics=diagnostics,
            requested_claims=explicitly_requested_claims,
        )
    if (
        isinstance(export_document_for_claims, dict)
        and sig
        and (
            export_document_for_claims.get("artifact_type") == PERMIT_DECISION_ARTIFACT_TYPE
            or isinstance(export_document_for_claims.get("permit_decision"), dict)
        )
        and any(
            c.name == PERMIT_DECISION_CLAIM_NAME and c.aggregate_verdict == "supported"
            for c in claims
        )
    ):
        decision, _ = _find_permit_decision_evidence(export_document_for_claims)
        permit_body = dict(export_document_for_claims, permit_decision=decision)
        artifact["evidence_trust"] = _evidence_trust_label(args)
        issue = _apply_approval_evidence(permit_body, args, artifact, claims)
        assurance_applied = True
        if issue:
            return _export_report(
                ok=False,
                exit_code=1,
                artifact=artifact,
                claims=claims,
                semantics=semantics,
                error=issue,
                diagnostics=diagnostics,
                requested_claims=explicitly_requested_claims,
            )
    not_run = None if assurance_applied else _requested_check_not_run(args)
    return _export_report(
        ok=not_run is None,
        exit_code=0 if not_run is None else 1,
        artifact=artifact,
        claims=claims,
        semantics=semantics,
        error=not_run,
        diagnostics=diagnostics,
        requested_claims=explicitly_requested_claims,
    )


def _adjudicate_native_action_pack_export(
    *,
    export_document: dict[str, Any] | None,
    artifact: dict[str, Any],
    claims: list[ClaimVerdict],
    diagnostics: list[str],
    args: argparse.Namespace,
) -> str | None:
    """NAE M1 native action pack checks (``nae-m1-interface`` §7.2).

    Runs only when the integrity-verified ``export.json`` declares
    ``keel.native_action_pack.v1``; every other export is left untouched.
    Adds ``permit.decision.v1`` for the wrapped Permit decision and records
    the native verdict under ``artifact["native_action"]``. Returns the
    failure message, or ``None`` when the pack is supported.
    """

    if not is_native_action_pack_document(export_document):
        return None
    assert export_document is not None
    bundle = export_document.get("permit_audit_bundle")
    decision_claim = _adjudicate_permit_decision_v1(
        export_document=bundle if isinstance(bundle, dict) else {},
        key_manifest_source=_key_manifest_source_for_args(args),
    )
    claims.append(decision_claim)
    result = check_native_action_pack(
        export_document,
        requested_levels=getattr(args, "native_requested_levels", None) or (),
    )
    artifact["kind"] = "native_action_pack"
    artifact["native_action"] = result.to_dict()
    if not result.supported:
        message = (
            f"NATIVE_ACTION_PACK_{result.verdict.upper()}: {result.reason_code}: "
            f"{result.message}"
        )
        diagnostics.append(message)
        return message
    if decision_claim.aggregate_verdict != verdict_value("supported"):
        message = (
            "NATIVE_ACTION_PACK_DECISION_UNVERIFIED: the wrapped Permit decision "
            "is not supported: "
            f"{decision_claim.reason_code or decision_claim.aggregate_verdict}"
        )
        diagnostics.append(message)
        return message
    return None


def verify_scope_faithfulness_claim(
    *,
    export_file: str,
    manifest: str,
    sidecar: str | None = None,
    checkpoint: str | None = None,
    key_manifest: str | None = None,
    trust_root: str | None = None,
) -> dict[str, Any]:
    args = argparse.Namespace(
        trust_root=trust_root,
        export_file=export_file,
        manifest=manifest,
        sidecar=sidecar,
        checkpoint=checkpoint,
        key_manifest=key_manifest,
        key_manifest_url=None,
        expected_public_key=None,
        public_key=None,
        self_attested=False,
        offline=False,
        allow_unsigned=False,
        walk_events=False,
        verify_closure=False,
        as_json=True,
    )
    report = verify_export_structured(args)
    scope_claims = [
        claim.to_dict()
        for claim in report.claims
        if claim.name
        in {
            "checkpoint.scope_state.v1",
            "export.scope_faithfulness.v1",
        }
    ]
    export_claim = next(
        (claim for claim in report.claims if claim.name == "export.scope_faithfulness.v1"),
        None,
    )
    status = (
        export_claim.aggregate_verdict
        if export_claim is not None
        else ("supported" if report.ok else "insufficient_evidence")
    )
    return {
        "claim_type": "scope_faithfulness",
        "status": status,
        "ok": report.ok and status == "supported",
        "reason_code": export_claim.reason_code if export_claim is not None else None,
        "message": export_claim.message if export_claim is not None else report.error,
        "claims": scope_claims,
        "report": report.to_dict(),
    }


def verify_permit_v2_signature_claim(
    *,
    claim_type: str,
    export_file: str,
    manifest: str | None = None,
    key_manifest: str | None = None,
    key_status_manifest: str | None = None,
    key_status_sidecar: str | None = None,
    key_status_checkpoint: str | None = None,
    trust_root: str | None = None,
) -> dict[str, Any]:
    spec_by_claim_type = {
        "operator_approval": PERMIT_V2_OPERATOR_APPROVAL_SPEC,
        PERMIT_OPERATOR_APPROVAL_CLAIM_NAME: PERMIT_V2_OPERATOR_APPROVAL_SPEC,
        "counter_signature": PERMIT_V2_COUNTER_SIGNATURE_SPEC,
        PERMIT_COUNTER_SIGNATURE_CLAIM_NAME: PERMIT_V2_COUNTER_SIGNATURE_SPEC,
        "audit_attestation": PERMIT_V2_AUDIT_ATTESTATION_SPEC,
        PERMIT_AUDIT_ATTESTATION_CLAIM_NAME: PERMIT_V2_AUDIT_ATTESTATION_SPEC,
        PERMIT_OPERATOR_APPROVAL_V2_CLAIM_NAME: PERMIT_V2_OPERATOR_APPROVAL_V2_SPEC,
        PERMIT_COUNTER_SIGNATURE_V2_CLAIM_NAME: PERMIT_V2_COUNTER_SIGNATURE_V2_SPEC,
        PERMIT_AUDIT_ATTESTATION_V2_CLAIM_NAME: PERMIT_V2_AUDIT_ATTESTATION_V2_SPEC,
        "operator_approved": PERMIT_V2_OPERATOR_APPROVAL_SPEC,
        PERMIT_OPERATOR_APPROVED_CLAIM_NAME: PERMIT_V2_LEGACY_OPERATOR_APPROVED_SPEC,
        "counter_signed": PERMIT_V2_COUNTER_SIGNATURE_SPEC,
        PERMIT_COUNTER_SIGNED_CLAIM_NAME: PERMIT_V2_LEGACY_COUNTER_SIGNED_SPEC,
        "audit_attested": PERMIT_V2_AUDIT_ATTESTATION_SPEC,
        PERMIT_AUDIT_ATTESTED_CLAIM_NAME: PERMIT_V2_LEGACY_AUDIT_ATTESTED_SPEC,
    }
    spec = spec_by_claim_type[claim_type]
    export_document = _load_json_evidence(export_file)
    if not isinstance(export_document, dict):
        raise ValueError("permit v2 claim evidence must be a JSON object")
    manifest_body: dict[str, Any] = {}
    if manifest is not None:
        loaded_manifest = _load_json_evidence(manifest)
        if not isinstance(loaded_manifest, dict):
            raise ValueError("manifest must be a JSON object")
        manifest_body = loaded_manifest
    key_status_manifest_body: dict[str, Any] | None = None
    key_status_sidecar_body: dict[str, Any] | None = None
    key_status_checkpoint_body: dict[str, Any] | None = None
    if key_status_manifest is not None:
        loaded_key_status_manifest = _load_json_evidence(key_status_manifest)
        if not isinstance(loaded_key_status_manifest, dict):
            raise ValueError("key-status manifest must be a JSON object")
        key_status_manifest_body = loaded_key_status_manifest
    if key_status_sidecar is not None:
        loaded_key_status_sidecar = _load_json_evidence(key_status_sidecar)
        if not isinstance(loaded_key_status_sidecar, dict):
            raise ValueError("key-status sidecar must be a JSON object")
        key_status_sidecar_body = loaded_key_status_sidecar
    if key_status_checkpoint is not None:
        loaded_key_status_checkpoint = _load_json_evidence(key_status_checkpoint)
        if not isinstance(loaded_key_status_checkpoint, dict):
            raise ValueError("key-status checkpoint must be a JSON object")
        key_status_checkpoint_body = loaded_key_status_checkpoint

    with _signed_key_manifest_trust_root(trust_root):
        claim = _adjudicate_permit_v2_signature_slot(
            export_document=export_document,
            manifest=manifest_body,
            key_manifest_source=key_manifest or _pinned_key_manifest_source(),
            spec=spec,
            key_status_manifest=key_status_manifest_body,
            key_status_sidecar=key_status_sidecar_body,
            key_status_checkpoint=key_status_checkpoint_body,
        )

    return {
        "claim_type": claim_type,
        "status": claim.aggregate_verdict,
        "ok": claim.aggregate_verdict == verdict_value("supported"),
        "reason_code": claim.reason_code,
        "message": claim.message,
        "claim": claim.to_dict(),
        "key_list": (
            key_manifest or _cached_key_manifest_source() or _bundled_key_manifest_source()
        ),
    }


def cmd_refresh_keys(args: argparse.Namespace) -> int:
    """Pull a fresh Keel public-key manifest into ``~/.keel-verifier/trust-root.json``.

    Tries the configured channels in order (Keel API, then GitHub) and writes
    the first valid response to the cache. Subsequent verifications prefer the
    cache over the wheel-bundled trust root.

    The list must be signed by a key this release already pins, so a refresh
    cannot cross a rotation of the export key: that takes a new release. A list
    older than the one already held is refused.
    """
    requested_source = (getattr(args, "source", "auto") or "auto").lower()
    candidates: list[tuple[str, str, str]] = []
    for slug, name, url in REFRESH_KEYS_SOURCES:
        if requested_source in {"auto", slug}:
            candidates.append((slug, name, url))
        if requested_source != "auto" and slug == requested_source:
            break
    if not candidates:
        valid = ", ".join(slug for slug, _, _ in REFRESH_KEYS_SOURCES)
        print(
            f"FAILED: unknown --source value {requested_source!r}; valid choices: auto, {valid}",
            file=sys.stderr,
        )
        return 2

    last_error: str | None = None
    unknown_signer: str | None = None
    held_lists = _held_key_lists()
    for _slug, name, url in candidates:
        print(f"trying {name} ({url})...", file=sys.stderr)
        try:
            raw = _fetch_manifest_bytes(url)
        except Exception as exc:  # network or HTTP failure
            last_error = f"{name}: fetch failed: {exc}"
            print(f"  fetch failed: {exc}", file=sys.stderr)
            continue
        try:
            payload = strict_json.loads(raw.decode("utf-8"))
        except Exception as exc:
            last_error = f"{name}: invalid JSON: {exc}"
            print(f"  invalid JSON: {exc}", file=sys.stderr)
            continue
        try:
            key_count = _validate_manifest_payload(payload)
            signers = _verify_public_key_manifest_signature(payload, source=url)
        except ValueError as exc:
            last_error = f"{name}: invalid manifest: {exc}"
            unknown_signer = _unknown_key_list_signer(payload) or unknown_signer
            print(f"  invalid manifest: {exc}", file=sys.stderr)
            continue
        refused = _refused_key_list_reason(held_lists, payload, signers)
        if refused is not None:
            last_error = f"{name}: refused, {refused}"
            print(f"  refused, {refused}", file=sys.stderr)
            continue

        try:
            CACHED_TRUST_ROOT_PATH.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = CACHED_TRUST_ROOT_PATH.with_suffix(".json.tmp")
            tmp_path.write_text(
                json.dumps(payload, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            tmp_path.replace(CACHED_TRUST_ROOT_PATH)
        except OSError as exc:
            print(f"FAILED: could not write cache: {exc}", file=sys.stderr)
            return 1

        print(f"refreshed from {name}")
        print(f"  cache:     {CACHED_TRUST_ROOT_PATH}")
        print(f"  key count: {key_count}")
        generated_at = payload.get("generated_at") if isinstance(payload, dict) else None
        if isinstance(generated_at, str):
            print(f"  generated: {generated_at}")
        return 0

    print(
        "FAILED: no channel returned a valid manifest"
        + (f" (last error: {last_error})" if last_error else "")
        + ". The key list you had is unchanged.",
        file=sys.stderr,
    )
    if unknown_signer is not None:
        print(
            f"The list is signed by key {unknown_signer}, which keel-verifier "
            f"{verifier_version()} does not know. That happens after Keel rotates its "
            "signing key, and refresh-keys cannot check a new key by itself. Install the new "
            "release, which carries it: pip install --upgrade keel-verifier. If the newest "
            "release does not know the key either, do not trust the list.",
            file=sys.stderr,
        )
    return 1


def _human_report_session(
    input_path: str | None,
    *,
    trust_root_source: str | None = None,
) -> dict[str, Any]:
    """Session values for the human report, computed at the call site.

    Deliberately kept out of the pure renderer: wall-clock time and the input
    digest are environment reads, not properties of the verification model.
    """
    session: dict[str, Any] = {
        "verifier_version": verifier_version(),
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }
    if trust_root_source:
        session["trust_root_source"] = trust_root_source
        session["trust_root_source_kind"] = (
            "cached"
            if trust_root_source == str(CACHED_TRUST_ROOT_PATH)
            else "explicit_or_bundled"
        )
    if input_path:
        try:
            digest = hashlib.sha256(Path(input_path).read_bytes()).hexdigest()
            session["input_digest"] = f"sha256:{digest}"
        except OSError:
            pass
    return session


def cmd_export(args: argparse.Namespace) -> int:
    with _key_source_options(args):
        return _cmd_export(args)


def _cmd_export(args: argparse.Namespace) -> int:
    if getattr(args, "as_json", False):
        report = verify_export_structured(args)
        if (
            report.ok
            and "artifact_ref" not in report.artifact
            and not getattr(args, "core_only", False)
        ):
            _emit_legacy_artifact_ref_warning_once()
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
        return report.exit_code

    if _ledger_requested(args) or not getattr(args, "as_raw", False):
        report = verify_export_structured(args)
        if _ledger_requested(args) and report.error:
            print(report.error, file=sys.stderr)
        if (
            report.ok
            and "artifact_ref" not in report.artifact
            and not getattr(args, "core_only", False)
        ):
            _emit_legacy_artifact_ref_warning_once()
        print(
            render_human(
                report.to_dict(),
                session=_human_report_session(
                    args.export_file,
                    trust_root_source=_key_manifest_source_for_args(args),
                ),
                details=bool(getattr(args, "details", False)),
            )
        )
        return report.exit_code

    # --raw changes the layout, not what must hold: the verdict is the one the
    # other two modes give, and nothing is printed as verified before it is known.
    raw_result, raw_stdout, raw_stderr = _captured_check(_cmd_export_raw, args)
    checked = verify_export_structured(args)
    if checked.ok and raw_result == 0:
        sys.stdout.write(raw_stdout)
        sys.stderr.write(raw_stderr)
        for diagnostic in checked.diagnostics or []:
            if diagnostic.startswith(_RAW_NOTICES):
                print(f"WARNING: {diagnostic}", file=sys.stderr)
        return 0
    details = [
        re.sub(r"\bVERIFIED\b", "passed", line)
        for line in raw_stdout.splitlines()
        if line != "VERIFIED"
    ]
    verdict = "INCOMPLETE" if checked.exit_code == EXIT_NOT_PROVEN and not raw_result else "FAILED"
    if details:
        print("\n".join([verdict, *details]))
    sys.stderr.write(raw_stderr)
    if "FAILED:" not in raw_stderr:
        failed = next(
            (
                claim
                for claim in checked.claims
                if claim.aggregate_verdict == verdict_value("disproved")
            ),
            None,
        ) or next(
            (
                claim
                for claim in checked.claims
                if claim.required and claim.aggregate_verdict != verdict_value("supported")
            ),
            None,
        )
        reason = (failed.reason_code if failed is not None else None) or "VERIFICATION_FAILED"
        message = checked.error or "not verified"
        print(
            f"{verdict}: {message}" if message.startswith(reason) else f"{verdict}: {reason}: {message}",
            file=sys.stderr,
        )
    return raw_result or checked.exit_code or 1


_RAW_NOTICES = (
    "UNLISTED_CLAIM",
    "EVIDENCE_BUNDLE_PROFILE_NOT_ADJUDICATED",
)


def _raw_requested_checks(args: argparse.Namespace, document: Any) -> int:
    """Print and judge ``--walk-events`` and ``--verify-closure`` in ``--raw`` layout."""
    if not _chain_checks_requested(args):
        return 0
    chain = _run_requested_chain_checks(document, args)
    sys.stdout.write(chain.output)
    if chain.error is not None:
        print(f"FAILED: {chain.error}", file=sys.stderr)
        return 1
    return 0


def _cmd_export_raw(args: argparse.Namespace) -> int:
    """The ``--raw`` layout. ``_cmd_export`` decides whether any of it is shown as verified."""
    export_path = Path(args.export_file)
    manifest_arg = getattr(args, "manifest", None)
    manifest_path = Path(manifest_arg) if manifest_arg else None

    if not export_path.exists():
        print(f"FAILED: Export file not found: {export_path}", file=sys.stderr)
        return 1
    if export_path.is_dir() or (manifest_path is not None and manifest_path.is_dir()):
        print("FAILED: input could not be read: it is a directory", file=sys.stderr)
        return 1
    if manifest_path is None:
        try:
            bundle = strict_json.loads(export_path.read_bytes(), allow_nan=False)
        except Exception as exc:
            print(
                "FAILED: manifest is required for legacy split-file export input; "
                f"single-file bundle JSON parse failed: {exc}",
                file=sys.stderr,
            )
            return 1
        if (
            (
                isinstance(bundle, dict)
                and isinstance(bundle.get("body"), dict)
                and str(bundle["body"].get("profile", "")).startswith("keel.permit_exact/")
            )
            or getattr(args, "core_only", False)
            or getattr(args, "openings", None)
            or getattr(args, "customer_profile", None) is not None
            or getattr(args, "okta_records", None) is not None
        ):
            checked = verify_export_structured(args)
            if not checked.ok or getattr(args, "core_only", False):
                if checked.ok:
                    print("VERIFIED")
                    print(
                        "  Checks:       "
                        + ", ".join(claim.reason_code for claim in checked.claims)
                    )
                else:
                    reason = checked.artifact.get("reason_code") or "VERIFICATION_FAILED"
                    print(f"FAILED: {reason}: {checked.error}", file=sys.stderr)
                return checked.exit_code
        if not _is_self_attesting_bundle(bundle):
            print(
                "FAILED: manifest is required for legacy split-file export input; "
                "input is not keel.evidence_bundle/v1",
                file=sys.stderr,
            )
            return 1
        (
            ok,
            error,
            body,
            claims,
            diagnostics,
            bundle_context,
        ) = _verify_self_attesting_bundle_payload(
            bundle,
            signer_trust=_bundle_signer_trust_for_args(args),
            artifact_id=export_path.name,
            check_tsa=True,
        )
        for diagnostic in diagnostics:
            print(diagnostic, file=sys.stderr)
        if not ok:
            print(f"FAILED: {error}", file=sys.stderr)
            return 1
        envelope = bundle["signature_envelope"]
        artifact_ref = body.get("artifact_ref") if isinstance(body, dict) else {}
        print("VERIFIED")
        print(f"  Bundle:       {export_path.name}")
        print(f"  Schema:       {bundle.get('schema_version')}")
        print(f"  Body schema:  {body.get('schema') if isinstance(body, dict) else None}")
        print(
            f"  Artifact ref: {artifact_ref.get('urn') if isinstance(artifact_ref, dict) else None}"
        )
        print(f"  Content hash: {envelope.get('content_hash')}")
        print(f"  Public key:   {envelope.get('public_key')}")
        print(f"  Key id:       {envelope.get('public_key_id')}")
        if bundle_context is not None:
            print(f"  Trust source: {bundle_context.signer_trust_source}")
        print(f"  Checks:       {', '.join(claim.reason_code for claim in claims)}")
        return _raw_requested_checks(args, body)
    if not manifest_path.exists():
        print(f"FAILED: Manifest file not found: {manifest_path}", file=sys.stderr)
        return 1
    _warn_legacy_split_export()

    try:
        manifest = strict_json.loads(manifest_path.read_bytes(), allow_nan=False)
    except ValueError as exc:
        print(f"FAILED: manifest is not valid JSON: {exc}", file=sys.stderr)
        return 1
    if not isinstance(manifest, dict):
        print("FAILED: manifest top-level JSON must be an object", file=sys.stderr)
        return 1
    export_data = export_path.read_bytes()
    try:
        artifact_ref = _artifact_ref_from_export_data(export_data)
    except Exception as exc:
        print(f"FAILED: artifact_ref is invalid: {exc}", file=sys.stderr)
        return 1

    expected = manifest.get("content_hash")
    actual = _content_hash(export_data)
    if expected != actual:
        print(
            f"FAILED: Content hash mismatch.\n  Expected: {expected}\n  Actual:   {actual}",
            file=sys.stderr,
        )
        return 1

    sig = manifest.get("signature")
    embedded_pub = manifest.get("public_key")
    artifact_key_id = manifest.get("key_id") if isinstance(manifest.get("key_id"), str) else None

    if not sig:
        if not getattr(args, "allow_unsigned", False):
            print(
                "FAILED: Export manifest is unsigned (no signature in manifest).",
                file=sys.stderr,
            )
            return 1
        print(
            "WARNING: Export manifest is unsigned (no signature in manifest).",
            file=sys.stderr,
        )
        print(f"Content hash verified: {actual}")
        return _raw_requested_checks(args, _json_or_none(export_data))

    signing_time = _parse_iso_or_none(manifest.get("signed_at"))

    trusted_pub, trust_source, err = _resolve_trust_key(
        artifact_pub=embedded_pub if isinstance(embedded_pub, str) else None,
        artifact_key_id=artifact_key_id,
        purpose="export_signing",
        expected_public_key=args.expected_public_key,
        public_key_url=None,  # export mode does not support single-key URL
        key_manifest_source=_key_manifest_source_for_args(args),
        signing_time=signing_time,
    )
    if err is not None or trusted_pub is None:
        print(f"FAILED: {err}", file=sys.stderr)
        return 1

    if isinstance(embedded_pub, str) and embedded_pub != trusted_pub:
        print(
            "FAILED: Manifest public_key does not match trusted key.\n"
            f"  Trusted:  {trusted_pub}\n"
            f"  In file:  {embedded_pub}",
            file=sys.stderr,
        )
        return 1

    problem = _digest_signature_problem(
        manifest,
        name=_signature_message.COMPLIANCE_EXPORT,
        digest=expected,
        public_key=trusted_pub,
        signature=sig,
        signed_at=_export_signed_date(export_data, manifest),
    )
    if problem is not None:
        print(f"FAILED: {problem.text('Signature verification failed.')}", file=sys.stderr)
        return 1

    details = _export_signed_details(export_data, manifest, trusted_pub=trusted_pub)
    if details.failed or (
        details.status == "unauthenticated" and getattr(args, "require_signed_details", False)
    ):
        print(f"FAILED: {details.reason_code}: {details.message}", file=sys.stderr)
        return 1
    if details.status == "authenticated":
        manifest = signed_manifest_view(manifest)

    if artifact_ref is None:
        _emit_legacy_artifact_ref_warning_once()

    if details.status == "authenticated":
        print("VERIFIED")
    else:
        print("VERIFIED (contents only; manifest details not authenticated)")
        print(f"  Manifest:     {details.message}")
    print(f"  Export:       {export_path.name}")
    print(f"  Content hash: {expected}")
    print(f"  Signature:    {sig[:40]}...")
    print(f"  Public key:   {trusted_pub}")
    print(f"  Key id:       {artifact_key_id or _public_key_fingerprint(trusted_pub)}")
    print(f"  Trust source: {trust_source}")
    if artifact_ref is not None:
        print(f"  Artifact URN: {artifact_ref.urn}")
        print(f"  Artifact type:{artifact_ref.type:>23}")
    if _scope_export_declaration_present(export_data):
        scope_claims = _adjudicate_export_scope_faithfulness_v1(
            export_data=export_data,
            manifest=manifest,
            manifest_path=manifest_path,
            key_manifest_source=_key_manifest_source_for_args(args),
            semantics_dispatch=_legacy_dispatch(),
            explicit_sidecar=getattr(args, "sidecar", None),
            explicit_checkpoint=getattr(args, "checkpoint", None),
        )
        unsupported_scope = [
            claim for claim in scope_claims if claim.aggregate_verdict != verdict_value("supported")
        ]
        if unsupported_scope:
            first = unsupported_scope[0]
            print(
                f"FAILED: {first.reason_code}: {first.message}",
                file=sys.stderr,
            )
            return 1
        print("  Scope:        scope-faithful slice verified")
    workflow_result = _verify_export_workflow_extensions(
        export_data=export_data,
        export_path=export_path,
        manifest_path=manifest_path,
        manifest=manifest,
        args=args,
    )
    if workflow_result:
        return workflow_result
    requested_result = _raw_requested_checks(args, _json_or_none(export_data))
    if requested_result != 0:
        return requested_result
    if export_data.lstrip().startswith(b"{"):
        try:
            native_document = _load_export_json_document(export_data)
        except Exception:
            native_document = None
        if is_native_action_pack_document(native_document):
            native_artifact: dict[str, Any] = {}
            native_failure = _adjudicate_native_action_pack_export(
                export_document=native_document,
                artifact=native_artifact,
                claims=[],
                diagnostics=[],
                args=args,
            )
            if native_failure is not None:
                print(f"FAILED: {native_failure}", file=sys.stderr)
                return 1
            native = native_artifact["native_action"]
            print(
                "  Native action: supported (level ceiling "
                f"{native['level_ceiling']}; action_binding_hash "
                f"{native['action_binding_hash']})"
            )
    return 0


# ─── Mode 2/3: checkpoint (+ optional TSA) ─────────────────────────


class _DerNode:
    def __init__(self, tag_class: int, constructed: bool, tag_number: int, value: bytes):
        self.tag_class = tag_class
        self.constructed = constructed
        self.tag_number = tag_number
        self.value = value

    @property
    def universal_sequence(self) -> bool:
        return self.tag_class == 0 and self.constructed and self.tag_number == 16

    @property
    def universal_octet_string(self) -> bool:
        return self.tag_class == 0 and not self.constructed and self.tag_number == 4

    def children(self) -> list["_DerNode"]:
        if not self.constructed:
            return []
        out: list[_DerNode] = []
        offset = 0
        while offset < len(self.value):
            child, offset = _read_der_node(self.value, offset)
            out.append(child)
        if offset != len(self.value):
            raise ValueError("DER child parse did not consume value")
        return out


def _read_der_length(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    count = first & 0x7F
    if count == 0:
        raise ValueError("indefinite DER length is not allowed")
    if count > 4 or offset + count > len(data):
        raise ValueError("invalid DER length")
    length = int.from_bytes(data[offset : offset + count], "big")
    if length < 0x80:
        raise ValueError("non-minimal DER length")
    return length, offset + count


def _read_der_node(data: bytes, offset: int = 0) -> tuple[_DerNode, int]:
    if offset >= len(data):
        raise ValueError("truncated DER tag")
    tag = data[offset]
    offset += 1
    tag_class = tag >> 6
    constructed = bool(tag & 0x20)
    tag_number = tag & 0x1F
    if tag_number == 0x1F:
        raise ValueError("high-tag-number DER is not supported")
    length, offset = _read_der_length(data, offset)
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER value")
    return _DerNode(tag_class, constructed, tag_number, data[offset:end]), end


def _unwrap_explicit_context(node: _DerNode) -> _DerNode:
    if node.tag_class != 2 or not node.constructed:
        raise ValueError("expected explicit context-specific node")
    children = node.children()
    if len(children) != 1:
        raise ValueError("explicit context node must contain one child")
    return children[0]


def _extract_rfc3161_message_imprint(receipt_der: bytes) -> bytes:
    content_info, end = _read_der_node(receipt_der)
    if end != len(receipt_der) or not content_info.universal_sequence:
        raise ValueError("receipt is not a DER ContentInfo sequence")
    ci_children = content_info.children()
    if len(ci_children) < 2:
        raise ValueError("ContentInfo missing signedData content")

    signed_data = _unwrap_explicit_context(ci_children[1])
    if not signed_data.universal_sequence:
        raise ValueError("signedData content is not a sequence")
    sd_children = signed_data.children()
    if len(sd_children) < 3:
        raise ValueError("SignedData missing encapContentInfo")

    encap = sd_children[2]
    if not encap.universal_sequence:
        raise ValueError("encapContentInfo is not a sequence")
    encap_children = encap.children()
    content_node = next(
        (
            child
            for child in encap_children[1:]
            if child.tag_class == 2 and child.constructed and child.tag_number == 0
        ),
        None,
    )
    if content_node is None:
        raise ValueError("encapContentInfo missing TSTInfo content")
    octets = _unwrap_explicit_context(content_node)
    if not octets.universal_octet_string:
        raise ValueError("TSTInfo content is not an octet string")

    tst_info, tst_end = _read_der_node(octets.value)
    if tst_end != len(octets.value) or not tst_info.universal_sequence:
        raise ValueError("TSTInfo is not a DER sequence")
    tst_children = tst_info.children()
    if len(tst_children) < 3 or not tst_children[2].universal_sequence:
        raise ValueError("TSTInfo missing messageImprint")
    imprint_children = tst_children[2].children()
    if len(imprint_children) < 2 or not imprint_children[1].universal_octet_string:
        raise ValueError("messageImprint missing hashedMessage")
    return imprint_children[1].value


def _verify_tsa_receipt(receipt_b64: str, content_hash_hex: str) -> tuple[bool, str]:
    """Verify the embedded TSA receipt against the checkpoint composite_hash.

    This intentionally performs the verifier's historical offline check only:
    it parses the RFC 3161 TimeStampToken and confirms the MessageImprint
    equals the checkpoint composite hash. Full TSA certificate-chain validation
    is reported by the additive ``checkpoint.tsa_chain.v1`` verdict.
    """
    try:
        raw_der = base64.b64decode(receipt_b64)
        imprint = _extract_rfc3161_message_imprint(raw_der)
        expected = bytes.fromhex(content_hash_hex)
        if imprint != expected:
            return False, "TSA message imprint does not match composite_hash"
        return True, "TSA message imprint matches composite_hash"
    except Exception as exc:
        return False, f"TSA parse/verify failed: {exc}"


TSA_TRUST_SCOPE = (
    "CMS signature, certificate chain, and timestamping purpose are verified "
    "against the release-pinned or supplied CA material."
)
TSA_TRUST_REVOCATION_NOTE = (
    "Release-pinned DigiCert and GlobalSign CRL snapshots are checked at the "
    "RFC 3161 genTime when the bundled TSA trust store validates the chain."
)
TSA_CHAIN_VALIDATION_VALUES = {
    TSA_CHAIN_VALIDATED,
    TSA_CHAIN_NOT_VALIDATED,
    TSA_CHAIN_INVALID,
}
TSA_TRUST_BUNDLE_ID = "keel.tsa_trust_bundle.v1"
TSA_TRUST_BUNDLE_V1_PATH = (
    Path(__file__).resolve().parent
    / "data"
    / "tsa_trust"
    / "tsa_trust_bundle_v1.json"
)
TSA_TRUST_BUNDLE_V1_HASH = (
    "sha256:aeacb370cb478557cd93c4cc8056e56af7cf6acf4add5b563d16679b173c25d8"
)


def _tsa_trust_report_skeleton(
    *,
    ca_bundle_path: str | None,
    openssl_version: str | None,
    trust_bundle: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "openssl_version": openssl_version,
        "ca_bundle": (str(Path(ca_bundle_path).expanduser()) if ca_bundle_path else None),
        "trust_bundle": dict(trust_bundle) if isinstance(trust_bundle, dict) else None,
        "revocation_checked": False,
        "verification_scope": TSA_TRUST_SCOPE,
        "revocation_note": TSA_TRUST_REVOCATION_NOTE,
        "tsa_chain_validation": TSA_CHAIN_NOT_VALIDATED,
        "receipts": [],
    }


def _default_tsa_trust() -> dict[str, Any]:
    return _tsa_trust_report_skeleton(ca_bundle_path=None, openssl_version=None)


def _copy_tsa_trust(tsa_trust: dict[str, Any] | None) -> dict[str, Any]:
    source = tsa_trust if isinstance(tsa_trust, dict) else _default_tsa_trust()
    copied = dict(source)
    trust_bundle = source.get("trust_bundle")
    copied["trust_bundle"] = dict(trust_bundle) if isinstance(trust_bundle, dict) else None
    receipts = source.get("receipts")
    copied["receipts"] = (
        [dict(receipt) for receipt in receipts if isinstance(receipt, dict)]
        if isinstance(receipts, list)
        else []
    )
    return copied


def _tsa_trust_receipt_result(
    *,
    provider: str,
    tsa_trust_status: str,
    imprint_match: bool | None,
    cms_signature_valid: bool | None,
    certificate_chain_valid: bool | None,
    eku_checked: bool,
    eku_valid: bool | None,
    revocation_checked: bool = False,
    revocation_valid: bool | None = None,
    gen_time: str | None = None,
    tsa_chain_validation: str = TSA_CHAIN_NOT_VALIDATED,
    reason_code: str | None = None,
    verification_error: str | None = None,
) -> dict[str, Any]:
    if tsa_chain_validation not in TSA_CHAIN_VALIDATION_VALUES:
        raise ValueError(f"invalid TSA chain validation status: {tsa_chain_validation}")
    return {
        "provider": provider,
        "tsa_trust_status": tsa_trust_status,
        "tsa_chain_validation": tsa_chain_validation,
        "imprint_match": imprint_match,
        "cms_signature_valid": cms_signature_valid,
        "certificate_chain_valid": certificate_chain_valid,
        "eku_checked": eku_checked,
        "eku_valid": eku_valid,
        "revocation_checked": revocation_checked,
        "revocation_valid": revocation_valid,
        "gen_time": gen_time,
        "reason_code": reason_code,
        "verification_error": verification_error,
    }


def _parse_openssl_version_for_tsa(version_output: str) -> tuple[bool, str | None]:
    """Return whether an ``openssl version`` string supports TSA trust checks."""
    raw = version_output.strip()
    if not raw:
        return (
            False,
            "OpenSSL version output was empty; OpenSSL 3.x or newer is required "
            "for TSA trust validation.",
        )
    if raw.startswith("LibreSSL"):
        return (
            False,
            "LibreSSL is not supported for TSA trust validation; OpenSSL 3.x or newer is required.",
        )
    match = re.match(r"^OpenSSL\s+([0-9]+(?:\.[0-9]+){0,2}[a-z]*)\b", raw)
    if match is None:
        return (
            False,
            f"Unsupported openssl version output {raw!r}; OpenSSL 3.x or newer "
            "is required for TSA trust validation.",
        )
    version_token = match.group(1)
    major = int(version_token.split(".", 1)[0])
    if major < 3:
        return (
            False,
            f"OpenSSL {version_token} is too old for TSA trust validation; "
            "OpenSSL 3.x or newer is required.",
        )
    return True, None


def _openssl_tsa_bin() -> str:
    return os.getenv("KEEL_OPENSSL_BIN") or "openssl"


def _openssl_tsa_env() -> dict[str, str]:
    return {key: value for key, value in os.environ.items() if not key.startswith("SSL_CERT_")}


def _openssl_tsa_runtime_status(openssl_bin: str | None = None) -> dict[str, Any]:
    executable = openssl_bin or _openssl_tsa_bin()
    try:
        completed = subprocess.run(
            [executable, "version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            env=_openssl_tsa_env(),
        )
    except FileNotFoundError:
        return {
            "openssl_version": None,
            "supported": False,
            "openssl_bin": executable,
            "verification_error": (
                f"OpenSSL executable not found: {executable}; OpenSSL 3.x or newer is required "
                "for TSA trust validation."
                ),
            }
    except subprocess.TimeoutExpired:
        return {
            "openssl_version": None,
            "supported": False,
            "openssl_bin": executable,
            "verification_error": (
                "OpenSSL version check timed out; OpenSSL 3.x or newer is "
                "required for TSA trust validation."
            ),
        }

    version_text = (completed.stdout or completed.stderr or "").strip()
    if completed.returncode != 0:
        detail = version_text or f"exit code {completed.returncode}"
        return {
            "openssl_version": version_text or None,
            "supported": False,
            "openssl_bin": executable,
            "verification_error": (
                f"OpenSSL version check failed: {detail}; OpenSSL 3.x or newer "
                "is required for TSA trust validation."
            ),
        }
    supported, error = _parse_openssl_version_for_tsa(version_text)
    return {
        "openssl_version": version_text or None,
        "supported": supported,
        "verification_error": error,
        "openssl_bin": executable,
    }


def _sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _load_pem_certificate(data: bytes) -> Any:
    from cryptography import x509 as crypto_x509

    return crypto_x509.load_pem_x509_certificate(data)


def _load_pem_crl(data: bytes) -> Any:
    from cryptography import x509 as crypto_x509

    return crypto_x509.load_pem_x509_crl(data)


def _datetime_to_epoch_seconds(value: datetime) -> int:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return int(value.timestamp())


def _datetime_to_z(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _tsa_trust_bundle_error(message: str) -> dict[str, Any]:
    return {
        "ok": False,
        "manifest_path": str(TSA_TRUST_BUNDLE_V1_PATH),
        "verification_error": message,
    }


def _load_tsa_trust_bundle() -> dict[str, Any]:
    manifest_path = TSA_TRUST_BUNDLE_V1_PATH
    try:
        manifest_bytes = manifest_path.read_bytes()
    except OSError as exc:
        return _tsa_trust_bundle_error(f"TSA trust bundle manifest is not readable: {exc}")
    manifest_hash = _sha256_prefixed(manifest_bytes)
    if manifest_hash != TSA_TRUST_BUNDLE_V1_HASH:
        return _tsa_trust_bundle_error(
            "TSA trust bundle manifest hash mismatch: "
            f"expected {TSA_TRUST_BUNDLE_V1_HASH}, got {manifest_hash}"
        )
    try:
        manifest = strict_json.loads(manifest_bytes.decode("utf-8"))
    except Exception as exc:
        return _tsa_trust_bundle_error(f"TSA trust bundle manifest is invalid JSON: {exc}")
    if manifest.get("id") != TSA_TRUST_BUNDLE_ID or manifest.get("version") != "v1":
        return _tsa_trust_bundle_error("TSA trust bundle manifest id/version mismatch")
    raw_files = manifest.get("files")
    if not isinstance(raw_files, list):
        return _tsa_trust_bundle_error("TSA trust bundle manifest files must be a list")

    root_bytes: list[bytes] = []
    intermediate_bytes: list[bytes] = []
    crl_bytes: list[bytes] = []
    certificates: list[Any] = []
    crls: list[Any] = []
    files: list[dict[str, Any]] = []
    base_dir = manifest_path.parent
    for entry in raw_files:
        if not isinstance(entry, dict):
            return _tsa_trust_bundle_error("TSA trust bundle file entry is not an object")
        relative_path = entry.get("path")
        expected_hash = entry.get("sha256")
        kind = entry.get("kind")
        if not isinstance(relative_path, str) or not isinstance(expected_hash, str):
            return _tsa_trust_bundle_error("TSA trust bundle file entry missing path/hash")
        if kind not in {"root", "intermediate", "crl"}:
            return _tsa_trust_bundle_error(
                f"TSA trust bundle file {relative_path} has invalid kind {kind!r}"
            )
        path = base_dir / relative_path
        try:
            data = path.read_bytes()
        except OSError as exc:
            return _tsa_trust_bundle_error(
                f"TSA trust bundle file {relative_path} is not readable: {exc}"
            )
        actual_hash = _sha256_prefixed(data)
        if actual_hash != expected_hash:
            return _tsa_trust_bundle_error(
                f"TSA trust bundle file {relative_path} hash mismatch: "
                f"expected {expected_hash}, got {actual_hash}"
            )
        file_record = dict(entry)
        file_record["absolute_path"] = str(path)
        files.append(file_record)
        if kind == "root":
            root_bytes.append(data)
            certificates.append(_load_pem_certificate(data))
        elif kind == "intermediate":
            intermediate_bytes.append(data)
            certificates.append(_load_pem_certificate(data))
        else:
            crl_bytes.append(data)
            crls.append(_load_pem_crl(data))

    # The bundle keeps every CRL snapshot it has ever shipped. Each one must
    # still be signed by a vendored issuer certificate: the hash pins prove the
    # bytes are the ones released, this proves the release only ever admitted
    # CA-signed revocation data.
    for crl in crls:
        issuers = [cert for cert in certificates if _cert_name_equal(cert.subject, crl.issuer)]
        if not any(_crl_signed_by(crl, issuer) for issuer in issuers):
            return _tsa_trust_bundle_error(
                "TSA trust bundle CRL snapshot is not signed by a vendored issuer: "
                f"{crl.issuer.rfc4514_string()} lastUpdate "
                f"{_datetime_to_z(crl.last_update_utc)}"
            )

    return {
        "ok": True,
        "id": TSA_TRUST_BUNDLE_ID,
        "hash": manifest_hash,
        "manifest_path": str(manifest_path),
        "manifest": manifest,
        "files": files,
        "root_bytes": root_bytes,
        "intermediate_bytes": intermediate_bytes,
        "crl_bytes": crl_bytes,
        "certificates": certificates,
        "crls": crls,
    }


def _tsa_bundle_report_ref(bundle: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(bundle, dict) or not bundle.get("ok"):
        return None
    manifest = bundle.get("manifest")
    files = bundle.get("files")
    providers = sorted(
        {
            str(item.get("provider"))
            for item in files
            if isinstance(item, dict) and item.get("provider")
        }
    ) if isinstance(files, list) else []
    return {
        "id": TSA_TRUST_BUNDLE_ID,
        "hash": bundle.get("hash"),
        "manifest_path": bundle.get("manifest_path"),
        "generated_at": manifest.get("generated_at") if isinstance(manifest, dict) else None,
        "providers": providers,
    }


def _tsa_receipt_known_public_provider(receipt: dict[str, Any]) -> bool:
    parts = [
        str(receipt.get("provider") or ""),
        str(receipt.get("url") or ""),
        str(receipt.get("tsa_url") or ""),
    ]
    joined = " ".join(parts).lower()
    return "digicert" in joined or "globalsign" in joined


def _extract_rfc3161_token_details(receipt_b64: str) -> dict[str, Any]:
    try:
        from asn1crypto import cms, tsp  # type: ignore[import-untyped]
    except Exception as exc:
        raise ValueError(f"asn1crypto is required for TSA chain validation: {exc}") from exc

    token_der = base64.b64decode(receipt_b64, validate=True)
    content_info = cms.ContentInfo.load(token_der)
    if content_info["content_type"].native != "signed_data":
        raise ValueError("TSA token ContentInfo is not signed_data")
    signed_data = content_info["content"]
    encap = signed_data["encap_content_info"]
    tst_info = tsp.TSTInfo.load(encap["content"].parsed.dump())
    gen_time = tst_info["gen_time"].native
    if not isinstance(gen_time, datetime):
        raise ValueError("TSTInfo genTime is missing or invalid")
    if gen_time.tzinfo is None:
        gen_time = gen_time.replace(tzinfo=timezone.utc)
    # With no fractional digits, genTime represents a whole-second bucket.
    fraction = tst_info["gen_time"].contents.rstrip(b"Z").partition(b".")[2]
    resolution = timedelta(microseconds=10 ** (6 - min(6, len(fraction))))
    accuracy = tst_info["accuracy"].native or {}
    uncertainty = timedelta(
        seconds=accuracy.get("seconds") or 0,
        milliseconds=accuracy.get("millis") or 0,
        microseconds=accuracy.get("micros") or 0,
    )
    if uncertainty < timedelta(0):
        raise ValueError("Negative RFC 3161 time accuracy")

    asn1_certs = [
        cert.chosen
        for cert in (signed_data["certificates"] or [])
        if getattr(cert, "name", None) == "certificate"
    ]
    from cryptography import x509 as crypto_x509

    crypto_certs = [crypto_x509.load_der_x509_certificate(cert.dump()) for cert in asn1_certs]
    signer_cert = None
    signer_infos = signed_data["signer_infos"]
    if len(signer_infos) != 1:
        raise ValueError("TSA token must contain exactly one SignerInfo")
    sid = signer_infos[0]["sid"]
    if sid.name == "issuer_and_serial_number":
        issuer_and_serial = sid.chosen
        serial = int(issuer_and_serial["serial_number"].native)
        issuer_der = issuer_and_serial["issuer"].dump()
        for asn1_cert, crypto_cert in zip(asn1_certs, crypto_certs):
            if int(asn1_cert.serial_number) == serial and asn1_cert.issuer.dump() == issuer_der:
                signer_cert = crypto_cert
                break
    elif sid.name == "subject_key_identifier":
        from cryptography.x509.oid import ExtensionOID

        key_id = bytes(sid.chosen.native)
        for crypto_cert in crypto_certs:
            try:
                ski = crypto_cert.extensions.get_extension_for_oid(
                    ExtensionOID.SUBJECT_KEY_IDENTIFIER
                ).value.digest
            except Exception:
                continue
            if ski == key_id:
                signer_cert = crypto_cert
                break
    if signer_cert is None:
        raise ValueError("TSA signer certificate is not embedded in the token")
    return {
        "token_der": token_der,
        "gen_time": gen_time,
        "gen_time_iso": _datetime_to_z(gen_time),
        "time_lower": gen_time - uncertainty,
        "time_upper": gen_time + resolution + uncertainty,
        "certificates": crypto_certs,
        "signer_cert": signer_cert,
    }


def _cert_name_equal(left: Any, right: Any) -> bool:
    return left.public_bytes() == right.public_bytes()


TSA_REVOCATION_CHAIN_MAX_DEPTH = 8


def _cert_der(cert: Any) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding

    return cert.public_bytes(Encoding.DER)


def _cert_directly_issued_by(cert: Any, issuer: Any) -> bool:
    """True only when ``issuer``'s name matches AND its key verifies ``cert``."""
    try:
        cert.verify_directly_issued_by(issuer)
    except Exception:
        return False
    return True


def _tsa_bundle_trust_roots(bundle: dict[str, Any], certificates: list[Any]) -> set[bytes]:
    """DER of the bundle's self-issued trust roots (the OpenSSL CAfile set).

    A root is trusted because the release pins its bytes, not because of its
    own self-signature (DigiCert Assured ID Root CA still self-signs with
    SHA-1), so only the self-issued name is required of it here.
    """
    root_ders: set[bytes] | None = None
    root_bytes = bundle.get("root_bytes")
    if root_bytes:
        root_ders = set()
        for pem in root_bytes:
            try:
                root_ders.add(_cert_der(_load_pem_certificate(pem)))
            except Exception:
                continue
    roots = set()
    for cert in certificates:
        der = _cert_der(cert)
        if root_ders is not None and der not in root_ders:
            continue
        if _cert_name_equal(cert.subject, cert.issuer):
            roots.add(der)
    return roots


def _build_certificate_chain(
    signer_cert: Any,
    candidates: list[Any],
    trust_roots: set[bytes],
) -> list[Any] | None:
    """Resolve signer -> ... -> bundled self-signed root for revocation checks.

    Only trusted, release-pinned certificates may be passed as ``candidates``:
    the certificate set inside an RFC 3161 token is unsigned, so anything taken
    from it could be substituted. Each issuer is selected by verifying the
    child's signature with the candidate's key, not by name alone; when several
    same-name candidates verify, each is tried in order. Returns ``None`` unless
    the path ends at a certificate in ``trust_roots``.
    """

    def extend(chain: list[Any], seen: set[bytes]) -> list[Any] | None:
        current = chain[-1]
        if len(chain) > 1 and _cert_der(current) in trust_roots:
            return chain
        if len(chain) > TSA_REVOCATION_CHAIN_MAX_DEPTH:
            return None
        for candidate in candidates:
            der = _cert_der(candidate)
            if der in seen:
                continue
            if not _cert_directly_issued_by(current, candidate):
                continue
            resolved = extend(chain + [candidate], seen | {der})
            if resolved is not None:
                return resolved
        return None

    return extend([signer_cert], {_cert_der(signer_cert)})


def _issuer_crls_for_cert(cert: Any, issuer_cert: Any, crls: list[Any]) -> list[Any]:
    """Return every bundled CRL snapshot published by ``cert``'s resolved issuer.

    A snapshot counts only when its issuer name matches AND its signature
    verifies with the key of the issuer certificate in the resolved chain, so a
    same-name CRL from a different key never supplies coverage or revocations.
    """
    return [
        crl
        for crl in crls
        if _cert_name_equal(crl.issuer, cert.issuer) and _crl_signed_by(crl, issuer_cert)
    ]


def _crl_signed_by(crl: Any, issuer_cert: Any) -> bool:
    try:
        return bool(crl.is_signature_valid(issuer_cert.public_key()))
    except Exception:
        return False


def _crl_covers(crl: Any, gen_time: datetime) -> bool:
    last_update = crl.last_update_utc
    next_update = crl.next_update_utc
    return (
        last_update is not None
        and next_update is not None
        and last_update <= gen_time < next_update
    )


def _crl_invalidity_date(revoked_cert: Any) -> datetime | None:
    from cryptography.x509.oid import CRLEntryExtensionOID

    try:
        invalidity = revoked_cert.extensions.get_extension_for_oid(
            CRLEntryExtensionOID.INVALIDITY_DATE
        ).value.invalidity_date_utc
    except Exception:
        return None
    return invalidity


def _check_release_pinned_revocation(
    *,
    details: dict[str, Any],
    bundle: dict[str, Any],
) -> tuple[bool, str | None, str | None]:
    gen_time = details["gen_time"]
    signer_cert = details["signer_cert"]
    # The issuer path is built from release-pinned bundle certificates only;
    # certificates embedded in the token are unsigned and never trusted here.
    candidates = list(bundle.get("certificates") or [])
    crls = list(bundle.get("crls") or [])
    chain = _build_certificate_chain(
        signer_cert, candidates, _tsa_bundle_trust_roots(bundle, candidates)
    )
    if chain is None:
        return (
            False,
            "not_validated_release_pinned_chain_unresolved",
            "release-pinned TSA certificate chain could not be resolved",
        )

    # Snapshot selection (keel.tsa_trust_bundle.v1 crl_selection_rule): the
    # bundle keeps every CRL snapshot ever shipped, so a receipt is judged
    # against the issuer's snapshot history rather than only the newest one.
    #   1. Revocation: EVERY snapshot from the issuer is consulted, whatever
    #      its window. Any entry for the certificate with revocationDate or
    #      invalidityDate at or before genTime invalidates the chain. Later
    #      snapshots carry later knowledge (e.g. a backdated keyCompromise
    #      invalidityDate), and a later snapshot cannot hide an entry an older
    #      one carried (a certificateHold lifted later still rejects).
    #      Only snapshots signed by the resolved issuer certificate count.
    #   2. Coverage: at least one snapshot must satisfy
    #      thisUpdate <= genTime < nextUpdate. Without one the revocation status
    #      at genTime is unknown and the check fails closed as stale.
    for cert, issuer_cert in zip(chain, chain[1:]):
        issuer_crls = _issuer_crls_for_cert(cert, issuer_cert, crls)
        if not issuer_crls:
            return (
                False,
                "not_validated_revocation_snapshot_missing",
                "release-pinned CRL snapshot is missing for a TSA chain issuer",
            )
        for crl in issuer_crls:
            revoked_cert = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
            if revoked_cert is None:
                continue
            effective_dates = [revoked_cert.revocation_date_utc]
            invalidity_date = _crl_invalidity_date(revoked_cert)
            if invalidity_date is not None:
                effective_dates.append(invalidity_date)
            if any(date <= gen_time for date in effective_dates):
                return (
                    False,
                    "tsa_certificate_revoked_at_gentime",
                    "TSA certificate was revoked or invalid at TSA genTime",
                )
        if not any(_crl_covers(crl, gen_time) for crl in issuer_crls):
            return (
                False,
                "not_validated_revocation_snapshot_stale",
                "no release-pinned CRL snapshot covers TSA genTime",
            )
    return True, None, None


def _write_tsa_trust_files(
    tmpdir: Path,
    *,
    bundle: dict[str, Any] | None,
    ca_bundle_path: str | None,
) -> tuple[Path | None, Path | None, bool, str | None]:
    if bundle is not None and bundle.get("ok"):
        roots_path = tmpdir / "release-roots.pem"
        roots_path.write_bytes(b"".join(bundle.get("root_bytes") or []))
        intermediates = b"".join(bundle.get("intermediate_bytes") or [])
        intermediates_path = None
        if intermediates:
            intermediates_path = tmpdir / "release-intermediates.pem"
            intermediates_path.write_bytes(intermediates)
        return roots_path, intermediates_path, True, None

    if ca_bundle_path:
        ca_bundle = Path(ca_bundle_path).expanduser()
        if not ca_bundle.is_file():
            return None, None, False, "TSA CA bundle is not readable"
        try:
            with ca_bundle.open("rb"):
                pass
        except OSError:
            return None, None, False, "TSA CA bundle is not readable"
        return ca_bundle, None, False, None

    return None, None, False, "release-pinned TSA trust bundle is unavailable"


def _verify_tsa_receipt_authenticity_openssl(
    receipt: dict[str, Any],
    content_hash_hex: str,
    *,
    ca_bundle_path: str | None,
    trust_bundle: dict[str, Any] | None = None,
    openssl_runtime: dict[str, Any] | None = None,
) -> dict[str, Any]:
    provider = str(receipt.get("provider") or "unknown")
    if provider == "unknown" and _tsa_receipt_known_public_provider(receipt):
        provider = str(receipt.get("url") or receipt.get("tsa_url"))
    receipt_b64 = receipt.get("receipt_b64")
    if not isinstance(receipt_b64, str):
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="invalid",
            imprint_match=False,
            cms_signature_valid=False,
            certificate_chain_valid=False,
            eku_checked=False,
            eku_valid=None,
            tsa_chain_validation=TSA_CHAIN_INVALID,
            reason_code="tsa_receipt_missing",
            verification_error="receipt_b64 missing",
        )

    imprint_ok, imprint_reason = _verify_tsa_receipt(receipt_b64, content_hash_hex)
    if not imprint_ok:
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="invalid",
            imprint_match=False,
            cms_signature_valid=False,
            certificate_chain_valid=False,
            eku_checked=False,
            eku_valid=None,
            tsa_chain_validation=TSA_CHAIN_INVALID,
            reason_code="tsa_imprint_mismatch",
            verification_error=imprint_reason,
        )

    try:
        details = _extract_rfc3161_token_details(receipt_b64)
    except Exception as exc:
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="invalid",
            imprint_match=True,
            cms_signature_valid=False,
            certificate_chain_valid=False,
            eku_checked=False,
            eku_valid=None,
            tsa_chain_validation=TSA_CHAIN_INVALID,
            reason_code="tsa_token_chain_parse_failed",
            verification_error=f"TSA token chain parse failed: {exc}",
        )
    gen_time_iso = details.get("gen_time_iso") if isinstance(details, dict) else None

    runtime = openssl_runtime or _openssl_tsa_runtime_status()
    if not runtime.get("supported"):
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="unsupported_runtime",
            imprint_match=True,
            cms_signature_valid=False,
            certificate_chain_valid=False,
            eku_checked=False,
            eku_valid=None,
            gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
            tsa_chain_validation=TSA_CHAIN_NOT_VALIDATED,
            reason_code="not_validated_unsupported_openssl_runtime",
            verification_error=str(
                runtime.get("verification_error")
                or "OpenSSL 3.x or newer is required for TSA trust validation."
            ),
        )

    with tempfile.TemporaryDirectory(prefix="keel-tsa-verify-") as tmpdir:
        tmp_path = Path(tmpdir)
        ca_file, untrusted_file, release_pinned, material_error = _write_tsa_trust_files(
            tmp_path,
            bundle=trust_bundle,
            ca_bundle_path=ca_bundle_path,
        )
        if material_error is not None or ca_file is None:
            trust_status = (
                "invalid"
                if trust_bundle is not None and not trust_bundle.get("ok")
                else "not_validated"
            )
            return _tsa_trust_receipt_result(
                provider=provider,
                tsa_trust_status=trust_status,
                imprint_match=True,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=False,
                eku_valid=None,
                gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
                tsa_chain_validation=(
                    TSA_CHAIN_INVALID if trust_status == "invalid" else TSA_CHAIN_NOT_VALIDATED
                ),
                reason_code=(
                    "tsa_trust_bundle_invalid"
                    if trust_status == "invalid"
                    else "not_validated_release_pinned_trust_unavailable"
                ),
                verification_error=material_error,
            )
        token_path = Path(tmpdir) / "receipt-token.der"
        token_path.write_bytes(details["token_der"])
        cmd = [
            str(runtime.get("openssl_bin") or _openssl_tsa_bin()),
            "ts",
            "-verify",
            "-token_in",
            "-digest",
            content_hash_hex,
            "-sha256",
            "-in",
            str(token_path),
            "-CAfile",
            str(ca_file),
            "-purpose",
            "timestampsign",
            "-attime",
            str(_datetime_to_epoch_seconds(details["gen_time"])),
        ]
        if untrusted_file is not None:
            cmd.extend(["-untrusted", str(untrusted_file)])
        # OpenSSL treats any CRL entry as revoked even when revocationDate is
        # after -attime for RFC 3161 verification. Keep OpenSSL on signature,
        # path, EKU, and certificate-time validation; enforce CRL temporal
        # semantics below with the release-pinned snapshots.
        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                env=_openssl_tsa_env(),
            )
        except FileNotFoundError:
            return _tsa_trust_receipt_result(
                provider=provider,
                tsa_trust_status="unsupported_runtime",
                imprint_match=True,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=False,
                eku_valid=None,
                gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
                tsa_chain_validation=TSA_CHAIN_NOT_VALIDATED,
                reason_code="not_validated_unsupported_openssl_runtime",
                verification_error="OpenSSL executable not found during TSA verification",
            )
        except subprocess.TimeoutExpired:
            return _tsa_trust_receipt_result(
                provider=provider,
                tsa_trust_status="invalid",
                imprint_match=True,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=True,
                eku_valid=False,
                gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
                tsa_chain_validation=TSA_CHAIN_INVALID,
                reason_code="tsa_chain_validation_timeout",
                verification_error="OpenSSL TSA verification timed out",
            )

    if completed.returncode != 0:
        error_text = (completed.stderr or completed.stdout or "").strip()
        normalized_error = error_text.lower()
        unknown_chain = (
            "unable to get local issuer certificate" in normalized_error
            or "self-signed certificate" in normalized_error
            or "self signed certificate" in normalized_error
            or "unable to get issuer certificate" in normalized_error
        )
        if release_pinned and unknown_chain and not _tsa_receipt_known_public_provider(receipt):
            return _tsa_trust_receipt_result(
                provider=provider,
                tsa_trust_status="not_validated",
                imprint_match=True,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=True,
                eku_valid=False,
                gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
                tsa_chain_validation=TSA_CHAIN_NOT_VALIDATED,
                reason_code="not_validated_release_pinned_trust_unavailable",
                verification_error=error_text
                or "TSA chain is outside the release-pinned trust bundle",
            )
        reason_code = "tsa_chain_validation_failed"
        if "certificate revoked" in normalized_error:
            reason_code = "tsa_certificate_revoked_at_gentime"
        elif "crl has expired" in normalized_error:
            reason_code = "not_validated_revocation_snapshot_stale"
        elif "unsuitable certificate purpose" in normalized_error:
            reason_code = "tsa_timestamping_eku_invalid"
        elif "certificate has expired" in normalized_error or "not yet valid" in normalized_error:
            reason_code = "tsa_certificate_time_invalid_at_gentime"
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="invalid",
            imprint_match=True,
            cms_signature_valid=False,
            certificate_chain_valid=False,
            eku_checked=True,
            eku_valid=False,
            gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
            tsa_chain_validation=TSA_CHAIN_INVALID,
            reason_code=reason_code,
            verification_error=error_text or "OpenSSL TSA verification failed",
        )

    if not release_pinned:
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="not_validated",
            imprint_match=True,
            cms_signature_valid=True,
            certificate_chain_valid=True,
            eku_checked=True,
            eku_valid=True,
            revocation_checked=False,
            revocation_valid=None,
            gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
            tsa_chain_validation=TSA_CHAIN_NOT_VALIDATED,
            reason_code="not_validated_release_pinned_revocation_unavailable",
            verification_error=(
                "TSA chain matched the supplied CA bundle, but no release-pinned "
                "revocation snapshot is available for that bundle"
            ),
        )

    revocation_ok, revocation_reason, revocation_error = _check_release_pinned_revocation(
        details=details,
        bundle=trust_bundle or {},
    )
    if not revocation_ok:
        return _tsa_trust_receipt_result(
            provider=provider,
            tsa_trust_status="invalid",
            imprint_match=True,
            cms_signature_valid=True,
            certificate_chain_valid=True,
            eku_checked=True,
            eku_valid=True,
            revocation_checked=True,
            revocation_valid=False,
            gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
            tsa_chain_validation=TSA_CHAIN_INVALID,
            reason_code=revocation_reason,
            verification_error=revocation_error,
        )

    return _tsa_trust_receipt_result(
        provider=provider,
        tsa_trust_status="valid",
        imprint_match=True,
        cms_signature_valid=True,
        certificate_chain_valid=True,
        eku_checked=True,
        eku_valid=True,
        revocation_checked=True,
        revocation_valid=True,
        gen_time=gen_time_iso if isinstance(gen_time_iso, str) else None,
        tsa_chain_validation=TSA_CHAIN_VALIDATED,
        reason_code="tsa_chain_validated",
        verification_error=None,
    )


def _checkpoint_tsa_receipts(cp: dict[str, Any]) -> list[dict[str, Any]]:
    """Return TSA receipt payloads, preferring multi-receipt checkpoints."""
    raw_receipts = cp.get("tsa_receipts")
    if isinstance(raw_receipts, list):
        receipts: list[dict[str, Any]] = []
        for index, receipt in enumerate(raw_receipts, start=1):
            if isinstance(receipt, dict):
                receipts.append(receipt)
            else:
                receipts.append(
                    {
                        "_invalid": f"tsa_receipts[{index}] is not an object",
                    }
                )
        if receipts:
            return receipts

    tsa = cp.get("tsa")
    if isinstance(tsa, dict) and isinstance(tsa.get("receipt_b64"), str):
        return [tsa]
    return []


def _build_tsa_trust_report(
    raw_receipts: list[dict[str, Any]],
    content_hash_hex: str | None,
    *,
    ca_bundle_path: str | None,
) -> dict[str, Any]:
    trust_bundle = None if ca_bundle_path else _load_tsa_trust_bundle()
    if not ca_bundle_path and not raw_receipts:
        return _tsa_trust_report_skeleton(
            ca_bundle_path=None,
            openssl_version=None,
            trust_bundle=_tsa_bundle_report_ref(trust_bundle),
        )
    if not ca_bundle_path and isinstance(trust_bundle, dict) and not trust_bundle.get("ok"):
        report = _tsa_trust_report_skeleton(
            ca_bundle_path=None,
            openssl_version=None,
        )
        report["trust_bundle"] = {
            "id": TSA_TRUST_BUNDLE_ID,
            "manifest_path": trust_bundle.get("manifest_path"),
            "verification_error": trust_bundle.get("verification_error"),
        }
        report["tsa_chain_validation"] = TSA_CHAIN_INVALID
        report["receipts"] = [
            _tsa_trust_receipt_result(
                provider=str(receipt.get("provider") or "unknown"),
                tsa_trust_status="invalid",
                imprint_match=None,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=False,
                eku_valid=None,
                tsa_chain_validation=TSA_CHAIN_INVALID,
                reason_code="tsa_trust_bundle_invalid",
                verification_error=str(trust_bundle.get("verification_error")),
            )
            for receipt in raw_receipts
        ]
        return report

    runtime = _openssl_tsa_runtime_status()
    report = _tsa_trust_report_skeleton(
        ca_bundle_path=ca_bundle_path,
        openssl_version=runtime.get("openssl_version"),
        trust_bundle=_tsa_bundle_report_ref(trust_bundle),
    )
    if not content_hash_hex:
        report["receipts"] = [
            _tsa_trust_receipt_result(
                provider=str(receipt.get("provider") or "unknown"),
                tsa_trust_status="invalid",
                imprint_match=False,
                cms_signature_valid=False,
                certificate_chain_valid=False,
                eku_checked=False,
                eku_valid=None,
                tsa_chain_validation=TSA_CHAIN_INVALID,
                reason_code="tsa_composite_hash_unavailable",
                verification_error=(
                    "checkpoint composite_hash unavailable; TSA trust validation cannot run"
                ),
            )
            for receipt in raw_receipts
        ]
        return report

    report["receipts"] = [
        _verify_tsa_receipt_authenticity_openssl(
            receipt,
            content_hash_hex,
            ca_bundle_path=ca_bundle_path,
            trust_bundle=trust_bundle if isinstance(trust_bundle, dict) else None,
            openssl_runtime=runtime,
        )
        for receipt in raw_receipts
    ]
    report["revocation_checked"] = any(
        isinstance(receipt, dict) and receipt.get("revocation_checked") is True
        for receipt in report["receipts"]
    )
    report["tsa_chain_validation"] = _tsa_chain_validation_aggregate(report["receipts"])
    return report


def _tsa_chain_validation_aggregate(receipts: list[dict[str, Any]] | None) -> str:
    if not receipts:
        return TSA_CHAIN_NOT_VALIDATED
    statuses = [
        receipt.get("tsa_chain_validation") for receipt in receipts if isinstance(receipt, dict)
    ]
    if any(status == TSA_CHAIN_INVALID for status in statuses):
        return TSA_CHAIN_INVALID
    if statuses and all(status == TSA_CHAIN_VALIDATED for status in statuses):
        return TSA_CHAIN_VALIDATED
    return TSA_CHAIN_NOT_VALIDATED


def _tsa_trust_has_failure(tsa_trust: dict[str, Any] | None) -> bool:
    if not isinstance(tsa_trust, dict):
        return False
    receipts = tsa_trust.get("receipts")
    if not isinstance(receipts, list):
        return False
    return any(
        isinstance(receipt, dict) and receipt.get("tsa_chain_validation") == TSA_CHAIN_INVALID
        for receipt in receipts
    )


def _tsa_chain_is_validated(tsa_trust: dict[str, Any] | None) -> bool:
    if not isinstance(tsa_trust, dict):
        return False
    return tsa_trust.get("tsa_chain_validation") == TSA_CHAIN_VALIDATED


def _load_checkpoint_body_for_tsa_trust(path: str | Path) -> dict[str, Any] | None:
    try:
        body = strict_json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None
    if _is_self_attesting_bundle(body):
        body = body.get("body")
    return body if isinstance(body, dict) else None


def _single_line_error(value: Any) -> str:
    text = str(value or "OpenSSL TSA verification failed").strip()
    return " ".join(text.split())


def _print_tsa_trust_human(tsa_trust: dict[str, Any]) -> None:
    receipts = tsa_trust.get("receipts")
    if not isinstance(receipts, list) or not receipts:
        return
    ca_bundle = tsa_trust.get("ca_bundle")
    if ca_bundle:
        print(
            "  TSA TRUST:    chain, signature, and timestamping purpose checked "
            f"against supplied CA bundle: {ca_bundle}"
        )
        print(
            "    Revocation: release-pinned revocation snapshot not available for supplied CA bundle."
        )
    elif tsa_trust.get("trust_bundle"):
        bundle = tsa_trust["trust_bundle"]
        print(
            "  TSA TRUST:    release-pinned chain, signature, timestamping purpose, "
            f"and CRL snapshot checked: {bundle.get('id')} {bundle.get('hash')}"
        )
    for index, receipt in enumerate(receipts, start=1):
        if not isinstance(receipt, dict):
            continue
        status = receipt.get("tsa_chain_validation")
        if status == "skipped":
            continue
        label = receipt.get("provider") or f"receipt {index}"
        if status == TSA_CHAIN_VALIDATED:
            print(
                f"  TSA[{index}] TRUST: VALIDATED ({label}: chain/signature/purpose "
                "and release-pinned revocation verified at genTime)"
            )
        elif status == TSA_CHAIN_NOT_VALIDATED:
            print(
                f"  TSA[{index}] TRUST: NOT VALIDATED ({label}: "
                f"{_single_line_error(receipt.get('verification_error'))})",
                file=sys.stderr,
            )
        else:
            print(
                f"  TSA[{index}] TRUST: FAILED ({label}: "
                f"{_single_line_error(receipt.get('verification_error'))})",
                file=sys.stderr,
            )


def _checkpoint_headline_note(result: VerifyResult) -> str:
    """What a verified checkpoint does not prove, for the first line of the output."""

    if not result.details_authenticated:
        return " (chain heads only; id and times not authenticated)"
    if result.tsa_present and result.tsa_checked and not result.tsa_time_verified:
        return " (time not verified)"
    return ""


def cmd_checkpoint(args: argparse.Namespace) -> int:
    with _key_source_options(args):
        return _cmd_checkpoint(args)


def _cmd_checkpoint(args: argparse.Namespace) -> int:
    result = _resolve_and_verify_checkpoint(
        args.checkpoint_file,
        expected_public_key=args.expected_public_key,
        public_key_url=args.public_key_url,
        key_manifest=_key_manifest_source_for_args(args),
        self_attested=getattr(args, "self_attested", False),
        check_tsa=True,
        require_signed_details=getattr(args, "require_signed_details", False),
    )
    if getattr(args, "tsa_ca_bundle", None):
        body = _load_checkpoint_body_for_tsa_trust(args.checkpoint_file)
        raw_receipts = _checkpoint_tsa_receipts(body) if body is not None else []
        content_hash_hex = (
            result.composite_hash.removeprefix("sha256:")
            if isinstance(result.composite_hash, str)
            and result.composite_hash.startswith("sha256:")
            else None
        )
        result.tsa_trust = _build_tsa_trust_report(
            raw_receipts,
            content_hash_hex,
            ca_bundle_path=args.tsa_ca_bundle,
        )
        if isinstance(result.tsa_trust.get("receipts"), list) and result.tsa_trust["receipts"]:
            existing_tsa_chain_claim = next(
                (claim for claim in result.claims if claim.name == "checkpoint.tsa_chain.v1"),
                None,
            )
            replacement_tsa_chain_claim = _checkpoint_tsa_chain_claim(
                result.tsa_trust,
                required=(
                    existing_tsa_chain_claim.required
                    if existing_tsa_chain_claim is not None
                    else False
                ),
            )
            result.claims = [
                claim for claim in result.claims if claim.name != "checkpoint.tsa_chain.v1"
            ]
            result.claims.append(replacement_tsa_chain_claim)
            if str(result.error or "").startswith(CHECKPOINT_TSA_CHAIN_FAILED):
                # That was the result against the pinned authorities; the
                # caller asked for this CA bundle instead.
                result.ok, result.error, result.exit_code = True, None, 0
            _fail_on_disproved_tsa_chain(result)
            if (
                replacement_tsa_chain_claim.required
                and replacement_tsa_chain_claim.aggregate_verdict != verdict_value("supported")
            ):
                result.ok = False
                result.error = "required claims not supported: checkpoint.tsa_chain.v1"
                result.exit_code = 1
    _apply_tsa_time_status(result)
    if result.tsa_trust:
        result.tsa_chain_validation = str(
            result.tsa_trust.get("tsa_chain_validation") or TSA_CHAIN_NOT_VALIDATED
        )
    if getattr(args, "require_tsa_chain", False) and not _tsa_chain_is_validated(result.tsa_trust):
        result.ok = False
        result.error = "checkpoint TSA chain validation is required but not validated"
        result.exit_code = 1
    else:
        result.exit_code = 1 if not result.ok else 0
        result = _settle_checkpoint_result(result)
    if getattr(args, "as_report", False) and not getattr(args, "as_json", False):
        payload = result.to_dict()
        payload.setdefault("artifact", {}).setdefault("kind", "checkpoint")
        print(
            render_human(
                payload,
                session=_human_report_session(args.checkpoint_file),
            )
        )
        return result.exit_code
    if getattr(args, "as_json", False):
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
        return result.exit_code
    if result.exit_code == 1:
        print(f"FAILED: {result.error}", file=sys.stderr)
        return result.exit_code

    unsigned = "" if result.details_authenticated else " (not signed)"
    if not result.ok:
        print(f"INCOMPLETE\n  Not proven:   {result.error}")
    else:
        print("VERIFIED" + _checkpoint_headline_note(result))
    print(f"  Checkpoint:   {result.checkpoint_id}{unsigned}")
    print(f"  Computed at:  {result.computed_at}{unsigned}")
    print(f"  Composite:    {result.composite_hash}")
    print(f"  Public key:   {result.public_key}")
    print(f"  Key id:       {result.key_id}")
    print(f"  Trust source: {result.trust_source}")
    print(f"  Chain heads:  {result.chain_heads_count} scope(s)")

    if result.tsa_receipts:
        chains = result.tsa_trust.get("receipts") or []
        for index, receipt in enumerate(result.tsa_receipts, start=1):
            chain = chains[index - 1] if index <= len(chains) else {}
            label = receipt.get("provider") or receipt.get("url") or f"receipt {index}"
            if receipt.get("imprint_verified") is True:
                validated = receipt.get("time_verified") is True
                print(
                    f"  TSA[{index}]:      {'OK' if validated else 'HASH MATCHES'} "
                    f"({label}: {receipt.get('reason')})"
                )
                print(
                    "    Authority:  "
                    + (
                        "validated"
                        if validated
                        else f"NOT VALIDATED ({chain.get('reason_code') or 'not checked'})"
                    )
                )
                print(
                    f"    Token time: {chain.get('gen_time')}"
                    + ("" if validated else " (authority not validated)")
                )
                print(f"    URL:        {receipt.get('url')} (not signed)")
                # No checkpoint signature covers these two.
                print(f"    Requested:  {receipt.get('requested_at')} (not signed)")
            elif receipt.get("checked") is False:
                print(f"  TSA[{index}]:      present (skipped)")
            else:
                print(
                    f"  TSA[{index}]:      FAILED ({label}: {receipt.get('reason')})",
                    file=sys.stderr,
                )
                return 1
    elif result.tsa_present:
        print("  TSA:          present but receipt_b64 missing - skipped")

    if getattr(args, "tsa_ca_bundle", None):
        _print_tsa_trust_human(result.tsa_trust)

    return result.exit_code


# ─── Programmatic and legacy checkpoint API ─────────────────────────


def _voice_attestation_check(
    name: str,
    ok: bool,
    reason: str,
    **detail: Any,
) -> dict[str, Any]:
    if ok:
        return {"name": name, "result": "pass", **detail}
    return {"name": name, "result": "fail", "reason": reason, **detail}


def _voice_attestation_canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _voice_attestation_sha256_prefixed(value: bytes) -> str:
    return f"sha256:{hashlib.sha256(value).hexdigest()}"


def _voice_attestation_signature_payload(
    artifact: Mapping[str, Any],
) -> dict[str, Any]:
    payload = dict(artifact)
    payload.pop("signatures", None)
    return payload


def _voice_attestation_chain_entry_hash(entry: Mapping[str, Any]) -> str:
    material = dict(entry)
    material.pop("content_hash", None)
    return _voice_attestation_sha256_prefixed(_voice_attestation_canonical_json_bytes(material))


def _is_voice_attestation_artifact(value: Any) -> bool:
    return isinstance(value, dict) and isinstance(
        value.get("verifier_compatibility"),
        dict,
    )


def _voice_attestation_v4_identity_error(artifact: Mapping[str, Any]) -> str | None:
    """Schema v4 (artifact 1.3.0) keeps erasable identity out of the artifact.

    The session names its subject only through ``evidence_subject_ref`` and each
    permit carries ``custom_metadata_hash`` in place of the v3 ``custom_metadata``.
    """
    metadata = artifact.get("session_metadata")
    if not isinstance(metadata, Mapping) or "evidence_subject_ref" not in metadata:
        return "schema v4 session_metadata must carry evidence_subject_ref"
    subject_ref = metadata.get("evidence_subject_ref")
    if subject_ref is not None and (not isinstance(subject_ref, str) or not subject_ref):
        return "schema v4 session_metadata.evidence_subject_ref is invalid"
    permits = artifact.get("permits")
    if not isinstance(permits, Mapping):
        return "schema v4 permits must be an object"
    parent = permits.get("parent_session_permit")
    children = permits.get("child_tool_call_permits")
    if not isinstance(children, list):
        return "schema v4 permits.child_tool_call_permits must be an array"
    entries = ([] if parent is None else [parent]) + children
    for permit in entries:
        if not isinstance(permit, Mapping):
            return "schema v4 permit entry is invalid"
        if "custom_metadata" in permit:
            return "schema v4 permit embeds custom_metadata"
        if "custom_metadata_hash" not in permit:
            return "schema v4 permit must carry custom_metadata_hash"
        metadata_hash = permit.get("custom_metadata_hash")
        if metadata_hash is not None and (
            not isinstance(metadata_hash, str)
            or not _VOICE_ATTESTATION_SHA256_RE.fullmatch(metadata_hash)
        ):
            return "schema v4 permit custom_metadata_hash is invalid"
    return None


def _verify_voice_attestation_schema(artifact: Mapping[str, Any]) -> dict[str, Any]:
    schema_version = artifact.get("schema_version")
    expected_artifact_version = VOICE_ATTESTATION_ARTIFACT_VERSION_BY_SCHEMA.get(schema_version)
    supported = (
        # v1 is the original voice-session artifact with embedded canonical payloads;
        # v3 is the hash-only materialization; v4 is v3 with erasable identity
        # (evidence_subject_ref, permit custom_metadata_hash). All use the same
        # signature and chain hash primitives, but their artifact versions differ.
        expected_artifact_version is not None
        and artifact.get("artifact_version") == expected_artifact_version
        and artifact.get("schema") == VOICE_ATTESTATION_ARTIFACT_SCHEMA
        and schema_version in SUPPORTED_VOICE_ATTESTATION_SCHEMA_VERSIONS
        and artifact.get("canonicalization_profile") == VOICE_ATTESTATION_CANONICALIZATION_PROFILE
    )
    if supported and schema_version == 4:
        identity_error = _voice_attestation_v4_identity_error(artifact)
        if identity_error is not None:
            return _voice_attestation_check("artifact_schema", False, identity_error)
    return _voice_attestation_check(
        "artifact_schema",
        supported,
        "unsupported voice-session attestation schema/version",
    )


def _verify_voice_attestation_signature(
    artifact: Mapping[str, Any],
    *,
    public_key: str | None,
    public_key_url: str | None,
    key_manifest: str | None,
    self_attested: bool,
) -> dict[str, Any]:
    signatures = artifact.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return _voice_attestation_check("issuer_signature", False, "missing signatures")

    canonical = _voice_attestation_canonical_json_bytes(
        _voice_attestation_signature_payload(artifact)
    )
    content_hash = _voice_attestation_sha256_prefixed(canonical)
    for entry in signatures:
        if not isinstance(entry, Mapping):
            continue
        if str(entry.get("algorithm") or "").lower() != "ed25519":
            continue
        if entry.get("content_hash") not in (None, content_hash):
            continue
        embedded_key = entry.get("public_key")
        signature = entry.get("signature")
        key_id = entry.get("key_id")
        if not isinstance(signature, str):
            continue
        if key_manifest is not None and public_key is None and public_key_url is None:
            # issued_at is covered by the signature; signatures[].signed_at is not.
            signing_time = _parse_iso_or_none(artifact.get("issued_at"))
            if not isinstance(key_id, str) or signing_time is None:
                continue
            try:
                trusted_key, error = _select_pinned_trust_key(
                    _load_key_manifest(key_manifest),
                    key_id=key_id,
                    purpose="export_signing",
                    signing_time=signing_time,
                )
            except Exception:
                continue
            trust_source = f"key manifest ({key_manifest})"
        else:
            trusted_key, trust_source, error = _resolve_trust_key(
                artifact_pub=embedded_key if self_attested and isinstance(embedded_key, str) else None,
                artifact_key_id=key_id if isinstance(key_id, str) else None,
                purpose="export_signing",
                expected_public_key=public_key,
                public_key_url=public_key_url,
                key_manifest_source=None,
            )
        if error is not None or trusted_key is None:
            continue
        if embedded_key is not None and (
            not isinstance(embedded_key, str)
            or embedded_key.removeprefix("ed25519:") != trusted_key.removeprefix("ed25519:")
        ):
            continue
        if _verify_ed25519(trusted_key, canonical, signature):
            return {
                "name": "issuer_signature",
                "result": "pass",
                "key_id": entry.get("key_id"),
                "key_purpose": "export_signing",
                "public_key": trusted_key,
                "trust_source": trust_source,
                "self_attested": trust_source.startswith("self-attested"),
                "content_hash": content_hash,
            }

    return _voice_attestation_check(
        "issuer_signature",
        False,
        "no trusted valid Ed25519 signature over canonical artifact bytes",
    )


def _verify_voice_attestation_chain_v1(artifact: Mapping[str, Any]) -> dict[str, Any]:
    chain = artifact.get("chain")
    if not isinstance(chain, list):
        return _voice_attestation_check("chain_integrity", False, "chain must be an array")

    previous = VOICE_ATTESTATION_CHAIN_GENESIS_HASH
    last_hash = VOICE_ATTESTATION_CHAIN_GENESIS_HASH
    last_artifact_sequence = 0
    for index, item in enumerate(chain, start=1):
        if not isinstance(item, Mapping):
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} invalid",
            )
        if item.get("previous_content_hash") != previous:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} previous_content_hash mismatch",
            )
        artifact_sequence = item.get("artifact_sequence")
        if not isinstance(artifact_sequence, int) or artifact_sequence <= last_artifact_sequence:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} artifact_sequence is not strictly increasing",
            )
        recomputed = _voice_attestation_chain_entry_hash(item)
        if item.get("content_hash") != recomputed:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} content_hash mismatch",
            )
        previous = recomputed
        last_hash = recomputed
        last_artifact_sequence = artifact_sequence

    head = artifact.get("chain_head")
    if not isinstance(head, Mapping):
        return _voice_attestation_check("chain_integrity", False, "chain_head missing")
    if head.get("content_hash") != last_hash:
        return _voice_attestation_check(
            "chain_integrity",
            False,
            "chain_head hash mismatch",
        )
    if int(head.get("event_count") or 0) != len(chain):
        return _voice_attestation_check(
            "chain_integrity",
            False,
            "chain_head event_count mismatch",
        )
    return {
        "name": "chain_integrity",
        "result": "pass",
        "events_verified": len(chain),
    }


def _voice_attestation_v4_wire_binding_error(item: Mapping[str, Any]) -> str | None:
    """Optional v4 binding of a verified voice atom to its accepted wire form."""
    has_hash = "voice_wire_event_hash" in item
    has_key = "voice_verified_key_id" in item
    if not has_hash and not has_key:
        return None
    if not (has_hash and has_key):
        return "voice_wire_event_hash and voice_verified_key_id must appear together"
    wire_hash = item.get("voice_wire_event_hash")
    if not isinstance(wire_hash, str) or not _VOICE_ATTESTATION_SHA256_RE.fullmatch(wire_hash):
        return "voice_wire_event_hash is invalid"
    key_id = item.get("voice_verified_key_id")
    if not isinstance(key_id, str) or not key_id:
        return "voice_verified_key_id is invalid"
    return None


def _verify_voice_attestation_chain_v3(artifact: Mapping[str, Any]) -> dict[str, Any]:
    return _verify_voice_attestation_chain_hash_only(artifact, schema_version=3)


def _verify_voice_attestation_chain_v4(artifact: Mapping[str, Any]) -> dict[str, Any]:
    return _verify_voice_attestation_chain_hash_only(artifact, schema_version=4)


def _verify_voice_attestation_chain_hash_only(
    artifact: Mapping[str, Any],
    *,
    schema_version: int,
) -> dict[str, Any]:
    chain = artifact.get("chain")
    if not isinstance(chain, list):
        return _voice_attestation_check("chain_integrity", False, "chain must be an array")

    previous = VOICE_ATTESTATION_CHAIN_GENESIS_HASH
    last_hash = VOICE_ATTESTATION_CHAIN_GENESIS_HASH
    last_artifact_sequence = 0
    for index, item in enumerate(chain, start=1):
        if not isinstance(item, Mapping):
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} invalid",
            )
        if "canonicalized_payload" in item:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} embeds payload material in schema v{schema_version}",
            )
        if schema_version >= 4:
            wire_error = _voice_attestation_v4_wire_binding_error(item)
            if wire_error is not None:
                return _voice_attestation_check(
                    "chain_integrity",
                    False,
                    f"chain entry {index} {wire_error}",
                )
        if item.get("payload_materialization") != "hash_only":
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} payload_materialization must be hash_only",
            )
        payload_hash = item.get("canonicalized_payload_hash")
        if not isinstance(payload_hash, str) or not payload_hash.startswith("sha256:"):
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} canonicalized_payload_hash is invalid",
            )
        if item.get("previous_content_hash") != previous:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} previous_content_hash mismatch",
            )
        artifact_sequence = item.get("artifact_sequence")
        if not isinstance(artifact_sequence, int) or artifact_sequence <= last_artifact_sequence:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} artifact_sequence is not strictly increasing",
            )
        recomputed = _voice_attestation_chain_entry_hash(item)
        if item.get("content_hash") != recomputed:
            return _voice_attestation_check(
                "chain_integrity",
                False,
                f"chain entry {index} content_hash mismatch",
            )
        previous = recomputed
        last_hash = recomputed
        last_artifact_sequence = artifact_sequence

    head = artifact.get("chain_head")
    if not isinstance(head, Mapping):
        return _voice_attestation_check("chain_integrity", False, "chain_head missing")
    if head.get("content_hash") != last_hash:
        return _voice_attestation_check(
            "chain_integrity",
            False,
            "chain_head hash mismatch",
        )
    if int(head.get("event_count") or 0) != len(chain):
        return _voice_attestation_check(
            "chain_integrity",
            False,
            "chain_head event_count mismatch",
        )
    return {
        "name": "chain_integrity",
        "result": "pass",
        "events_verified": len(chain),
    }


def _verify_voice_attestation_chain(artifact: Mapping[str, Any]) -> dict[str, Any]:
    schema_version = artifact.get("schema_version")
    if schema_version == 1:
        return _verify_voice_attestation_chain_v1(artifact)
    if schema_version == 3:
        return _verify_voice_attestation_chain_v3(artifact)
    if schema_version == 4:
        return _verify_voice_attestation_chain_v4(artifact)
    return _voice_attestation_check(
        "chain_integrity",
        False,
        "unsupported voice-session attestation schema/version",
    )


def _verify_voice_attestation_policy_snapshot_hash(
    artifact: Mapping[str, Any],
) -> dict[str, Any]:
    metadata = artifact.get("session_metadata")
    snapshot = artifact.get("policy_snapshot")
    if not isinstance(metadata, Mapping) or not isinstance(snapshot, Mapping):
        return _voice_attestation_check(
            "policy_snapshot_hash",
            False,
            "policy snapshot missing",
        )

    embedded = dict(snapshot)
    embedded.pop("snapshot_id", None)
    embedded.pop("snapshot_hash", None)
    computed = hashlib.sha256(_voice_attestation_canonical_json_bytes(embedded)).hexdigest()
    expected = str(metadata.get("policy_snapshot_hash") or "").strip().lower()
    if computed != expected:
        return _voice_attestation_check(
            "policy_snapshot_hash",
            False,
            "embedded policy_snapshot hash does not match session metadata",
            computed=f"sha256:{computed}",
            expected=f"sha256:{expected}" if expected else None,
        )
    return {
        "name": "policy_snapshot_hash",
        "result": "pass",
        "policy_snapshot_hash": f"sha256:{expected}",
    }


def _voice_attestation_receipts(artifact: Mapping[str, Any]) -> list[dict[str, Any]]:
    receipts: list[dict[str, Any]] = []
    raw_receipts = artifact.get("timestamp_receipts")
    if isinstance(raw_receipts, list):
        receipts.extend(receipt for receipt in raw_receipts if isinstance(receipt, dict))
    single = artifact.get("rfc3161_timestamp_receipt")
    if isinstance(single, dict) and single not in receipts:
        receipts.insert(0, single)
    return receipts


def _verify_voice_attestation_timestamp_receipt(
    artifact: Mapping[str, Any],
    *,
    check_tsa: bool,
) -> dict[str, Any]:
    receipts = _voice_attestation_receipts(artifact)
    if not receipts:
        return _voice_attestation_check(
            "rfc3161_timestamp_receipt",
            False,
            "missing RFC 3161 timestamp receipt",
        )
    if not check_tsa:
        return {
            "name": "rfc3161_timestamp_receipt",
            "result": "pass",
            "checked": False,
            "receipts_verified": 0,
        }

    project_head = artifact.get("project_chain_head")
    project_head_hash = (
        project_head.get("content_hash") if isinstance(project_head, Mapping) else None
    )
    if not isinstance(project_head_hash, str) or not project_head_hash.startswith("sha256:"):
        return _voice_attestation_check(
            "rfc3161_timestamp_receipt", False, "project_chain_head content_hash missing",
        )
    verified = 0
    trust_reports = []
    for index, receipt in enumerate(receipts, start=1):
        request_hash = str(receipt.get("request_hash") or "").strip()
        response_b64 = receipt.get("tsa_response_base64")
        covers_hash = receipt.get("covers_chain_head_hash")
        if not request_hash.startswith("sha256:") or not isinstance(response_b64, str):
            return _voice_attestation_check(
                "rfc3161_timestamp_receipt",
                False,
                f"receipt {index} is incomplete",
            )
        if project_head_hash is not None and request_hash != project_head_hash:
            return _voice_attestation_check(
                "rfc3161_timestamp_receipt",
                False,
                f"receipt {index} request_hash does not match project_chain_head",
            )
        if covers_hash is not None and covers_hash != request_hash:
            return _voice_attestation_check(
                "rfc3161_timestamp_receipt",
                False,
                f"receipt {index} covers_chain_head_hash does not match request_hash",
            )
        trust = _build_tsa_trust_report(
            [{"receipt_b64": response_b64, "provider": receipt.get("provider")}],
            request_hash.removeprefix("sha256:"),
            ca_bundle_path=None,
        )
        if not _tsa_chain_is_validated(trust):
            reasons = "; ".join(
                str(item.get("verification_error") or item.get("reason_code"))
                for item in trust["receipts"]
            )
            return _voice_attestation_check(
                "rfc3161_timestamp_receipt",
                False,
                f"receipt {index}: TSA authenticity not validated: {reasons}",
                tsa_trust=trust,
            )
        trust_reports.append(trust)
        verified += 1

    return {
        "name": "rfc3161_timestamp_receipt",
        "result": "pass",
        "checked": True,
        "receipts_verified": verified,
        "tsa_trust": {
            **trust_reports[0],
            "receipts": [item for report in trust_reports for item in report["receipts"]],
        },
    }


def verify_attestation_artifact(
    artifact: Mapping[str, Any],
    *,
    public_key: str | None = None,
    public_key_url: str | None = None,
    key_manifest: str | None = None,
    self_attested: bool = False,
    check_tsa: bool = True,
    trust_root: str | None = None,
) -> dict[str, Any]:
    """Verify a voice artifact against independent issuer and TSA trust.

    Explicit self-attestation proves internal consistency only. Disabling TSA
    checks does not authenticate the artifact's timestamp.
    """
    with _signed_key_manifest_trust_root(trust_root):
        if not (key_manifest or self_attested or public_key or public_key_url):
            key_manifest = _pinned_key_manifest_source()
        signature_check = _verify_voice_attestation_signature(
            artifact, public_key=public_key, public_key_url=public_key_url,
            key_manifest=key_manifest, self_attested=self_attested,
        )
    timestamp_check = _verify_voice_attestation_timestamp_receipt(artifact, check_tsa=check_tsa)
    checks = [
        _verify_voice_attestation_schema(artifact),
        signature_check,
        _verify_voice_attestation_chain(artifact),
        _verify_voice_attestation_policy_snapshot_hash(artifact),
        timestamp_check,
    ]
    failed = [check for check in checks if check.get("result") != "pass"]
    metadata = artifact.get("session_metadata")
    chain_head = artifact.get("chain_head")
    return {
        "verdict": "fail" if failed else "pass",
        "self_attested": signature_check.get("self_attested", False),
        "trust_source": signature_check.get("trust_source"),
        "public_key": signature_check.get("public_key"),
        "key_id": signature_check.get("key_id"),
        "tsa_trust": timestamp_check.get("tsa_trust", _default_tsa_trust()),
        "schema": artifact.get("schema"),
        "session_id": (
            metadata.get("session_id")
            if isinstance(metadata, Mapping) and isinstance(metadata.get("session_id"), str)
            else None
        ),
        "checks": checks,
        "failed_checks": failed,
        "head_hash": (
            chain_head.get("content_hash")
            if isinstance(chain_head, Mapping) and isinstance(chain_head.get("content_hash"), str)
            else None
        ),
        "head_sequence": (
            chain_head.get("sequence")
            if isinstance(chain_head, Mapping) and isinstance(chain_head.get("sequence"), int)
            else None
        ),
    }


@dataclass
class VerifyResult:
    ok: bool
    error: str | None = None
    exit_code: int | None = None
    artifact: dict[str, Any] = dataclass_field(default_factory=lambda: {"kind": "checkpoint"})

    checkpoint_id: str | None = None
    computed_at: str | None = None
    composite_hash: str | None = None
    chain_heads_count: int = 0

    public_key: str | None = None
    key_id: str | None = None
    trust_source: str | None = None
    self_attested: bool = False

    tsa_present: bool = False
    tsa_checked: bool = False
    tsa_verified: bool | None = None
    # The token names this hash, and separately: its signature, certificate
    # chain and revocation status validated, so its time can be relied on.
    tsa_imprint_verified: bool | None = None
    tsa_time_verified: bool | None = None
    tsa_reason: str | None = None
    tsa_url: str | None = None
    tsa_requested_at: str | None = None
    tsa_receipts: list[dict[str, Any]] = dataclass_field(default_factory=list)
    tsa_trust: dict[str, Any] = dataclass_field(default_factory=_default_tsa_trust)
    tsa_chain_validation: str = TSA_CHAIN_NOT_VALIDATED

    diagnostics: list[str] = dataclass_field(default_factory=list)
    semantics: dict[str, Any] = dataclass_field(default_factory=legacy_semantics)
    claims: list[ClaimVerdict] = dataclass_field(default_factory=list)

    @property
    def details_authenticated(self) -> bool:
        """False when a checkpoint's id and times are not covered by any verified signature."""

        details = self.artifact.get("checkpoint_details")
        return not isinstance(details, dict) or details.get("status") == "authenticated"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": VERDICT_SCHEMA_ID,
            "ok": self.ok,
            "exit_code": (self.exit_code if self.exit_code is not None else 0 if self.ok else 1),
            "error": self.error,
            "artifact": dict(self.artifact),
            "semantics": dict(self.semantics),
            "claims": [claim.to_dict() for claim in self.claims],
            "checkpoint_id": self.checkpoint_id,
            "computed_at": self.computed_at,
            "composite_hash": self.composite_hash,
            "chain_heads_count": self.chain_heads_count,
            "public_key": self.public_key,
            "key_id": self.key_id,
            "trust_source": self.trust_source,
            "self_attested": self.self_attested,
            "tsa": {
                "present": self.tsa_present,
                "checked": self.tsa_checked,
                "verified": self.tsa_verified,
                "imprint_verified": self.tsa_imprint_verified,
                "time_verified": self.tsa_time_verified,
                "reason": self.tsa_reason,
                "url": self.tsa_url,
                "requested_at": self.tsa_requested_at,
            },
            "tsa_receipts": list(self.tsa_receipts),
            "tsa_chain_validation": self.tsa_chain_validation,
            "tsa_trust": _copy_tsa_trust(self.tsa_trust),
            "diagnostics": list(self.diagnostics),
        }


def _fetch_single_public_key(url: str) -> tuple[str | None, str | None]:
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            body = strict_json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return None, f"could not fetch trust root from {url}: {exc}"
    pub = body.get("public_key") if isinstance(body, dict) else None
    if not isinstance(pub, str) or not pub.startswith("ed25519:"):
        return None, f"unexpected response shape from {url} (missing ed25519 public_key)"
    return pub, None


def _checkpoint_artifact_dict(path: Path, data: bytes | None = None) -> dict[str, Any]:
    artifact: dict[str, Any] = {
        "kind": "checkpoint",
        "checkpoint_path": str(path),
    }
    if data is not None:
        artifact["checkpoint_hash"] = _content_hash(data)
    return artifact


def _attach_artifact_ref(
    artifact: dict[str, Any],
    bundle: Mapping[str, Any],
) -> tuple[dict[str, Any], str | None]:
    try:
        artifact_ref = _artifact_ref_from_bundle(bundle)
    except Exception as exc:
        return artifact, f"artifact_ref is invalid: {exc}"
    if artifact_ref is not None:
        artifact = dict(artifact)
        artifact["artifact_ref"] = _artifact_ref_to_dict(artifact_ref)
    return artifact, None


def _checkpoint_composite_claim(
    *,
    verdict: str,
    reason_code: str,
    message: str,
    checkpoint_id: str | None = None,
) -> ClaimVerdict:
    return _single_subject_claim(
        "checkpoint.composite_hash.v1",
        subject_type="checkpoint",
        subject_id=checkpoint_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=["checkpoint.chain_heads", "checkpoint.composite_hash"],
    )


def _checkpoint_signature_claim(
    *,
    verdict: str,
    reason_code: str,
    message: str,
    key_id: str | None = None,
) -> ClaimVerdict:
    return _single_subject_claim(
        "checkpoint.signature.v1",
        subject_type="checkpoint_signature",
        subject_id=key_id,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=["checkpoint.signature", "checkpoint.public_key", "checkpoint.key_id"],
    )


def _checkpoint_tsa_claim(receipts: list[dict[str, Any]]) -> ClaimVerdict:
    subjects: list[VerdictSubject] = []
    for index, receipt in enumerate(receipts, start=1):
        label = receipt.get("provider") or receipt.get("url") or f"receipt {index}"
        ok = receipt.get("verified") is True
        reason = str(receipt.get("reason") or "")
        subjects.append(
            _subject(
                subject_type="tsa_receipt",
                subject_id=str(label),
                verdict="supported" if ok else "disproved",
                reason_code=(
                    "CHECKPOINT_TSA_IMPRINT_SUPPORTED" if ok else "CHECKPOINT_TSA_IMPRINT_MISMATCH"
                ),
                message=reason
                or (
                    "TSA receipt message imprint matches composite_hash"
                    if ok
                    else "TSA receipt message imprint does not match composite_hash"
                ),
                evidence=["checkpoint.tsa", "checkpoint.tsa_receipts"],
            )
        )
    if not subjects:
        return ClaimVerdict(
            name="checkpoint.tsa_imprint.v1",
            subjects=subjects,
            verdict="insufficient_evidence",
            reason_code="CHECKPOINT_TSA_IMPRINT_MISSING",
            message="checkpoint TSA imprint claim requires at least one TSA receipt",
            evidence=["checkpoint.tsa", "checkpoint.tsa_receipts"],
        )
    verdict = (
        "supported"
        if all(subject.verdict == verdict_value("supported") for subject in subjects)
        else None
    )
    return ClaimVerdict(
        name="checkpoint.tsa_imprint.v1",
        subjects=subjects,
        verdict=verdict,
        reason_code=(
            "CHECKPOINT_TSA_IMPRINT_SUPPORTED"
            if verdict == "supported"
            else "CHECKPOINT_TSA_IMPRINT_MISMATCH"
        ),
        message=(
            "TSA receipt message imprint matches composite_hash"
            if verdict == "supported"
            else "one or more TSA receipt message imprints do not match composite_hash"
        ),
        evidence=["checkpoint.tsa", "checkpoint.tsa_receipts"],
    )


def _tsa_chain_undecided(receipt: Mapping[str, Any]) -> bool:
    """True when the check could not finish, which says nothing against the token.

    A genuine timestamp newer than the revocation lists in this release is the
    usual case. A token without a readable signer names no authority to check,
    unless its receipt says it came from one that signs every token.
    """
    reason = str(receipt.get("reason_code") or "")
    if reason == "tsa_token_chain_parse_failed":
        return not _tsa_receipt_known_public_provider(dict(receipt))
    return reason.startswith("not_validated_") or reason == "tsa_chain_validation_timeout"


def _fail_on_disproved_tsa_chain(result: VerifyResult) -> None:
    """A timestamp from an authority that does not check out fails the checkpoint."""
    if not result.ok:
        return
    for claim in result.claims:
        if (
            claim.name == "checkpoint.tsa_chain.v1"
            and claim.aggregate_verdict == verdict_value("disproved")
        ):
            detail = claim.subjects[0].message if claim.subjects else claim.message
            result.ok = False
            result.exit_code = 1
            result.error = f"{CHECKPOINT_TSA_CHAIN_FAILED}: {detail}"


def _checkpoint_tsa_chain_claim(
    tsa_trust: dict[str, Any],
    *,
    required: bool = False,
) -> ClaimVerdict:
    receipts = tsa_trust.get("receipts")
    subjects: list[VerdictSubject] = []
    if isinstance(receipts, list):
        for index, receipt in enumerate(receipts, start=1):
            if not isinstance(receipt, dict):
                continue
            label = receipt.get("provider") or f"receipt {index}"
            status = receipt.get("tsa_chain_validation")
            reason_code = str(receipt.get("reason_code") or "")
            message = str(receipt.get("verification_error") or "")
            if status == TSA_CHAIN_VALIDATED:
                verdict = "supported"
                code = "CHECKPOINT_TSA_CHAIN_VALIDATED"
                default_message = "TSA chain, timestamping purpose, and release-pinned revocation snapshot validate at genTime"
            elif status == TSA_CHAIN_INVALID and not _tsa_chain_undecided(receipt):
                verdict = "disproved"
                code = reason_code.upper() if reason_code else "CHECKPOINT_TSA_CHAIN_INVALID"
                default_message = "TSA chain validation failed"
            else:
                verdict = "insufficient_evidence"
                code = reason_code.upper() if reason_code else "CHECKPOINT_TSA_CHAIN_NOT_VALIDATED"
                default_message = "TSA chain was not validated by the release-pinned trust bundle"
            subjects.append(
                _subject(
                    subject_type="tsa_receipt",
                    subject_id=str(label),
                    verdict=verdict,
                    reason_code=code,
                    message=message or default_message,
                    evidence=[
                        "checkpoint.tsa",
                        "checkpoint.tsa_receipts",
                        "keel_verifier.data.tsa_trust",
                    ],
                )
            )
    aggregate = _tsa_chain_validation_aggregate(
        [receipt for receipt in receipts if isinstance(receipt, dict)]
        if isinstance(receipts, list)
        else []
    )
    if aggregate == TSA_CHAIN_VALIDATED:
        claim_verdict = "supported"
        reason_code = "CHECKPOINT_TSA_CHAIN_VALIDATED"
        message = "all TSA chains validate against release-pinned trust and CRLs at genTime"
    elif any(subject.verdict == verdict_value("disproved") for subject in subjects):
        claim_verdict = "disproved"
        reason_code = "CHECKPOINT_TSA_CHAIN_INVALID"
        message = "one or more TSA chains failed validation"
    else:
        claim_verdict = "insufficient_evidence"
        reason_code = "CHECKPOINT_TSA_CHAIN_NOT_VALIDATED"
        message = "one or more TSA chains were not validated"
    return ClaimVerdict(
        name="checkpoint.tsa_chain.v1",
        subjects=subjects,
        required=required,
        verdict=claim_verdict,
        reason_code=reason_code,
        message=message,
        evidence=[
            "checkpoint.tsa",
            "checkpoint.tsa_receipts",
            "keel_verifier.data.tsa_trust",
        ],
        epistemic_state={"tsa_chain_validation": aggregate},
    )


def _checkpoint_base_result(
    body: dict[str, Any] | None,
    *,
    ok: bool,
    error: str | None = None,
    artifact: dict[str, Any] | None = None,
    claims: list[ClaimVerdict] | None = None,
    semantics: ResolvedSemantics | None = None,
    diagnostics: list[str] | None = None,
    composite_hash: str | None = None,
    chain_heads_count: int = 0,
    public_key: str | None = None,
    key_id: str | None = None,
    trust_source: str | None = None,
    self_attested: bool = False,
    tsa_present: bool = False,
    tsa_checked: bool = False,
    tsa_verified: bool | None = None,
    tsa_reason: str | None = None,
    tsa_url: str | None = None,
    tsa_requested_at: str | None = None,
    tsa_receipts: list[dict[str, Any]] | None = None,
    tsa_trust: dict[str, Any] | None = None,
) -> VerifyResult:
    claim_list = list(claims or [])
    content_hash_hex = (
        composite_hash.removeprefix("sha256:")
        if isinstance(composite_hash, str) and composite_hash.startswith("sha256:")
        else None
    )
    default_tsa_trust = _build_tsa_trust_report(
        _checkpoint_tsa_receipts(body) if isinstance(body, dict) else [],
        content_hash_hex,
        ca_bundle_path=None,
    )
    if isinstance(default_tsa_trust.get("receipts"), list) and default_tsa_trust["receipts"]:
        emitted = {claim.name for claim in claim_list}
        if "checkpoint.tsa_chain.v1" not in emitted:
            claim_list.append(_checkpoint_tsa_chain_claim(default_tsa_trust))
    claim_list, ok, exit_code, error = _enforce_required_claims(
        claims=claim_list,
        semantics=semantics,
        ok=ok,
        exit_code=0 if ok else 1,
        error=error,
        subject_type="claim_set_requirement",
        subject_id=artifact.get("checkpoint_path") if artifact else None,
        evidence=["checkpoint.claim_set"],
    )
    result = VerifyResult(
        ok=ok,
        error=error,
        exit_code=exit_code if exit_code is not None else 0 if ok else 1,
        artifact=artifact or {"kind": "checkpoint"},
        checkpoint_id=(
            str(body.get("checkpoint_id") or "") or None if isinstance(body, dict) else None
        ),
        computed_at=(
            str(body.get("computed_at") or "") or None if isinstance(body, dict) else None
        ),
        composite_hash=composite_hash,
        chain_heads_count=chain_heads_count,
        public_key=public_key,
        key_id=key_id,
        trust_source=trust_source,
        self_attested=self_attested,
        tsa_present=tsa_present,
        tsa_checked=tsa_checked,
        tsa_verified=tsa_verified,
        tsa_reason=tsa_reason,
        tsa_url=tsa_url,
        tsa_requested_at=tsa_requested_at,
        tsa_receipts=list(tsa_receipts or []),
        tsa_trust=tsa_trust if tsa_trust is not None else default_tsa_trust,
        tsa_chain_validation=str(
            (tsa_trust if tsa_trust is not None else default_tsa_trust).get(
                "tsa_chain_validation",
                TSA_CHAIN_NOT_VALIDATED,
            )
        ),
        diagnostics=_report_diagnostics(diagnostics, semantics),
        semantics=semantics.report_semantics() if semantics is not None else legacy_semantics(),
        claims=claim_list,
    )
    _apply_tsa_time_status(result)
    _fail_on_disproved_tsa_chain(result)
    return result


def _apply_tsa_time_status(result: VerifyResult) -> VerifyResult:
    """Record per receipt, and for the checkpoint, whether the stamped time is verified."""

    if not result.tsa_checked:
        return result
    trust = result.tsa_trust.get("receipts") if isinstance(result.tsa_trust, dict) else None
    trust = trust if isinstance(trust, list) else []
    for index, receipt in enumerate(result.tsa_receipts):
        entry = trust[index] if index < len(trust) and isinstance(trust[index], dict) else {}
        imprint = receipt.setdefault("imprint_verified", receipt.get("verified"))
        receipt["time_verified"] = (
            imprint is True and entry.get("tsa_chain_validation") == TSA_CHAIN_VALIDATED
        )
        receipt["gen_time"] = entry.get("gen_time")
        receipt["verified"] = receipt["time_verified"]
    if result.tsa_imprint_verified is None:
        result.tsa_imprint_verified = result.tsa_verified
    result.tsa_time_verified = bool(result.tsa_receipts) and all(
        receipt["time_verified"] for receipt in result.tsa_receipts
    )
    result.tsa_verified = result.tsa_time_verified
    return result


def _checkpoint_receipt_label(receipt: dict[str, Any], index: int) -> str:
    value = receipt.get("provider") or receipt.get("url")
    return value if isinstance(value, str) and value else f"receipt {index}"


def _verify_checkpoint_core(
    checkpoint_path: str | Path,
    *,
    expected_public_key: str | None = None,
    public_key_url: str | None = None,
    key_manifest_source: str | None = None,
    self_attested: bool = False,
    check_tsa: bool = True,
    require_signed_details: bool = False,
) -> VerifyResult:
    path = Path(checkpoint_path)
    artifact = _checkpoint_artifact_dict(path)

    try:
        raw = path.read_bytes()
        artifact = _checkpoint_artifact_dict(path, raw)
        body = strict_json.loads(raw, allow_nan=False)
    except FileNotFoundError:
        return VerifyResult(ok=False, error=f"file not found: {path}", artifact=artifact)
    except (json.JSONDecodeError, strict_json.AmbiguousJSONError) as exc:
        return VerifyResult(ok=False, error=f"invalid JSON: {exc}", artifact=artifact)
    except Exception as exc:
        return VerifyResult(ok=False, error=f"could not read {path}: {exc}", artifact=artifact)

    if not isinstance(body, dict):
        return VerifyResult(
            ok=False,
            error="top-level JSON must be an object",
            artifact=artifact,
        )
    bundle_claims: list[ClaimVerdict] = []
    bundle_diagnostics: list[str] = []
    if _is_self_attesting_bundle(body):
        artifact["kind"] = "checkpoint_bundle"
        (
            ok,
            error,
            bundle_body,
            claims,
            diagnostics,
            _bundle_context,
        ) = _verify_self_attesting_bundle_payload(
            body,
            # expected_public_key / public_key_url pin the inner
            # integrity_checkpoint signer; the wrapper is signed by
            # export_signing, so it resolves from the key manifest.
            signer_trust=BundleSignerTrust(
                key_manifest_source=(
                    key_manifest_source
                    or (None if self_attested else _pinned_key_manifest_source())
                ),
                self_attested=self_attested,
            ),
            artifact_id=path.name,
            check_tsa=check_tsa,
        )
        bundle_claims = claims
        bundle_diagnostics = diagnostics
        if _bundle_signer_untrusted(claims):
            artifact["trust_source"] = UNTRUSTED_BUNDLE_SIGNER_TRUST_SOURCE
        if not ok or bundle_body is None:
            return VerifyResult(
                ok=False,
                error=error,
                artifact=artifact,
                diagnostics=bundle_diagnostics,
                claims=bundle_claims,
            )
        body = bundle_body
    artifact, artifact_ref_error = _attach_artifact_ref(artifact, body)
    if artifact_ref_error is not None:
        return VerifyResult(
            ok=False,
            error=artifact_ref_error,
            artifact=artifact,
            diagnostics=bundle_diagnostics,
            claims=bundle_claims,
        )

    default_claims = ("checkpoint.composite_hash.v1", "checkpoint.signature.v1")
    semantics = resolve_pack_semantics(
        body,
        pack_root=path.parent,
        default_claim_names=default_claims,
        allowlist=PERMANENT_ALLOWLIST,
    )
    if not semantics.ok:
        failure = semantics.failure
        assert failure is not None
        return _checkpoint_base_result(
            body,
            ok=False,
            error=failure.top_level_error or failure.message,
            artifact=artifact,
            claims=[
                *bundle_claims,
                *_semantic_failure_claims(
                    semantics,
                    default_claim_names=default_claims,
                    subject_type="semantic_resolution",
                    subject_id=path.name,
                    evidence=["checkpoint.claim_set", "checkpoint.semantics_pins"],
                ),
            ],
            semantics=semantics,
            diagnostics=[
                *bundle_diagnostics,
                *([failure.diagnostic] if failure.diagnostic else []),
            ],
        )
    semantics_dispatch = semantics.dispatch()

    composite = body.get("composite_hash")
    signature = body.get("signature")
    embedded_pub = body.get("public_key")
    chain_heads_raw = body.get("chain_heads") or {}
    artifact_key_id = body.get("key_id") if isinstance(body.get("key_id"), str) else None
    checkpoint_id = str(body.get("checkpoint_id") or "") or None

    if not isinstance(composite, str) or not composite.startswith("sha256:"):
        return _checkpoint_base_result(
            body,
            ok=False,
            error="missing or malformed composite_hash",
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="insufficient_evidence",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_MISSING",
                    message="missing or malformed composite_hash",
                    checkpoint_id=checkpoint_id,
                ),
            ],
            semantics=semantics,
            diagnostics=bundle_diagnostics,
        )
    if not isinstance(chain_heads_raw, dict):
        return _checkpoint_base_result(
            body,
            ok=False,
            error="chain_heads must be an object",
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="insufficient_evidence",
                    reason_code="CHECKPOINT_CHAIN_HEADS_INVALID",
                    message="chain_heads must be an object",
                    checkpoint_id=checkpoint_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            diagnostics=bundle_diagnostics,
        )

    for scope_key, head in chain_heads_raw.items():
        if not isinstance(head, dict):
            return _checkpoint_base_result(
                body,
                ok=False,
                error=f"chain_heads[{scope_key}] must be an object",
                artifact=artifact,
                claims=[
                    *bundle_claims,
                    _checkpoint_composite_claim(
                        verdict="insufficient_evidence",
                        reason_code="CHECKPOINT_CHAIN_HEADS_INVALID",
                        message=f"chain_heads[{scope_key}] must be an object",
                        checkpoint_id=checkpoint_id,
                    ),
                ],
                semantics=semantics,
                composite_hash=composite,
                chain_heads_count=len(chain_heads_raw),
                diagnostics=bundle_diagnostics,
            )
        if not isinstance(head.get("sequence_number"), int):
            return _checkpoint_base_result(
                body,
                ok=False,
                error=f"chain_heads[{scope_key}].sequence_number must be an int",
                artifact=artifact,
                claims=[
                    *bundle_claims,
                    _checkpoint_composite_claim(
                        verdict="insufficient_evidence",
                        reason_code="CHECKPOINT_CHAIN_HEADS_INVALID",
                        message=f"chain_heads[{scope_key}].sequence_number must be an int",
                        checkpoint_id=checkpoint_id,
                    ),
                ],
                semantics=semantics,
                composite_hash=composite,
                chain_heads_count=len(chain_heads_raw),
                diagnostics=bundle_diagnostics,
            )
        if not isinstance(head.get("last_record_hash"), str):
            return _checkpoint_base_result(
                body,
                ok=False,
                error=f"chain_heads[{scope_key}].last_record_hash must be a string",
                artifact=artifact,
                claims=[
                    *bundle_claims,
                    _checkpoint_composite_claim(
                        verdict="insufficient_evidence",
                        reason_code="CHECKPOINT_CHAIN_HEADS_INVALID",
                        message=f"chain_heads[{scope_key}].last_record_hash must be a string",
                        checkpoint_id=checkpoint_id,
                    ),
                ],
                semantics=semantics,
                composite_hash=composite,
                chain_heads_count=len(chain_heads_raw),
                diagnostics=bundle_diagnostics,
            )

    try:
        if semantics_dispatch.composite_hash is None:
            raise ValueError("checkpoint composite-hash implementation was not resolved")
        recomputed = semantics_dispatch.composite_hash(chain_heads_raw)
    except AmbiguousChainHeadsError as exc:
        return _checkpoint_base_result(
            body,
            ok=False,
            error=str(exc),
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="disproved",
                    reason_code="CHECKPOINT_CHAIN_HEADS_AMBIGUOUS",
                    message=str(exc),
                    checkpoint_id=checkpoint_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )
    except Exception as exc:
        return _checkpoint_base_result(
            body,
            ok=False,
            error=f"could not recompute composite_hash: {exc}",
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="insufficient_evidence",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_RECOMPUTE_FAILED",
                    message=f"could not recompute composite_hash: {exc}",
                    checkpoint_id=checkpoint_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )
    if recomputed != composite:
        return _checkpoint_base_result(
            body,
            ok=False,
            error=(
                "composite_hash mismatch - chain_heads have been altered\n"
                f"  stored:     {composite}\n"
                f"  recomputed: {recomputed}"
            ),
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="disproved",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_MISMATCH",
                    message="composite_hash mismatch - chain_heads have been altered",
                    checkpoint_id=checkpoint_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )

    if not isinstance(signature, str):
        return _checkpoint_base_result(
            body,
            ok=False,
            error="export is unsigned (no signature field)",
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="supported",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                    message="checkpoint composite_hash matches chain_heads",
                    checkpoint_id=checkpoint_id,
                ),
                _checkpoint_signature_claim(
                    verdict="insufficient_evidence",
                    reason_code="CHECKPOINT_SIGNATURE_MISSING",
                    message="checkpoint is unsigned (no signature field)",
                    key_id=artifact_key_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )

    if expected_public_key is not None and not expected_public_key.startswith("ed25519:"):
        return _checkpoint_base_result(
            body,
            ok=False,
            error="--public-key must start with 'ed25519:'",
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="supported",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                    message="checkpoint composite_hash matches chain_heads",
                    checkpoint_id=checkpoint_id,
                ),
                _checkpoint_signature_claim(
                    verdict="insufficient_evidence",
                    reason_code="CHECKPOINT_PUBLIC_KEY_INVALID",
                    message="--public-key must start with 'ed25519:'",
                    key_id=artifact_key_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )

    signing_time = _parse_iso_or_none(body.get("computed_at"))
    trusted_pub, trust_source, err = _resolve_trust_key(
        artifact_pub=embedded_pub if self_attested and isinstance(embedded_pub, str) else None,
        artifact_key_id=artifact_key_id,
        purpose="integrity_checkpoint",
        expected_public_key=expected_public_key,
        public_key_url=public_key_url,
        key_manifest_source=key_manifest_source,
        signing_time=signing_time,
    )
    if self_attested and trust_source == "embedded":
        trust_source = "self-attested (embedded public_key)"
    if err is not None or trusted_pub is None:
        return _checkpoint_base_result(
            body,
            ok=False,
            error=err or "could not resolve trust root",
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="supported",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                    message="checkpoint composite_hash matches chain_heads",
                    checkpoint_id=checkpoint_id,
                ),
                _checkpoint_signature_claim(
                    verdict="insufficient_evidence",
                    reason_code="TRUST_ROOT_UNRESOLVABLE",
                    message=err or "could not resolve trust root",
                    key_id=artifact_key_id,
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )

    if isinstance(embedded_pub, str) and embedded_pub != trusted_pub:
        return _checkpoint_base_result(
            body,
            ok=False,
            error=(
                "embedded public_key does not match resolved trust root\n"
                f"  trust root: {trusted_pub}\n"
                f"  embedded:   {embedded_pub}"
            ),
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="supported",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                    message="checkpoint composite_hash matches chain_heads",
                    checkpoint_id=checkpoint_id,
                ),
                _checkpoint_signature_claim(
                    verdict="disproved",
                    reason_code="CHECKPOINT_PUBLIC_KEY_MISMATCH",
                    message="embedded public_key does not match resolved trust root",
                    key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            diagnostics=bundle_diagnostics,
        )

    problem = _digest_signature_problem(
        body,
        name=_signature_message.INTEGRITY_CHECKPOINT,
        digest=composite,
        public_key=trusted_pub,
        signature=signature,
        signed_at=signing_time,
    )
    if problem is not None:
        return _checkpoint_base_result(
            body,
            ok=False,
            error=problem.message,
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="supported",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                    message="checkpoint composite_hash matches chain_heads",
                    checkpoint_id=checkpoint_id,
                ),
                _checkpoint_signature_claim(
                    verdict=problem.verdict,
                    reason_code=problem.reason_code,
                    message=problem.message,
                    key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            public_key=trusted_pub,
            key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
            trust_source=trust_source,
            self_attested=trust_source.startswith("self-attested"),
            diagnostics=bundle_diagnostics,
        )

    details = check_checkpoint_identity(body, public_key=trusted_pub, verify=_verify_ed25519)
    if details.status == "unauthenticated" and artifact["kind"] == "checkpoint_bundle":
        details = SignedDetails(
            "authenticated", "the bundle signature covers the checkpoint's id and times", "bundle_signature"
        )
    artifact["checkpoint_details"] = details.to_dict()
    if details.failed or (details.status == "unauthenticated" and require_signed_details):
        return _checkpoint_base_result(
            body,
            ok=False,
            error=details.message,
            artifact=artifact,
            claims=[
                *bundle_claims,
                _checkpoint_composite_claim(
                    verdict="supported",
                    reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                    message="checkpoint composite_hash matches chain_heads",
                    checkpoint_id=checkpoint_id,
                ),
                _checkpoint_signature_claim(
                    verdict=details.verdict,
                    reason_code=details.reason_code,
                    message=details.message,
                    key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                ),
            ],
            semantics=semantics,
            composite_hash=composite,
            chain_heads_count=len(chain_heads_raw),
            public_key=trusted_pub,
            key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
            trust_source=trust_source,
            self_attested=trust_source.startswith("self-attested"),
            diagnostics=bundle_diagnostics,
        )
    if details.status == "unauthenticated":
        bundle_diagnostics = [*bundle_diagnostics, details.message]

    tsa_inputs = _checkpoint_tsa_receipts(body)
    tsa_receipts: list[dict[str, Any]] = []
    hex_hash = composite.removeprefix("sha256:")
    for index, receipt in enumerate(tsa_inputs, start=1):
        label = _checkpoint_receipt_label(receipt, index)
        receipt_result = {
            "provider": receipt.get("provider")
            if isinstance(receipt.get("provider"), str)
            else None,
            "url": receipt.get("url") if isinstance(receipt.get("url"), str) else None,
            "requested_at": receipt.get("requested_at")
            if isinstance(receipt.get("requested_at"), str)
            else None,
            "checked": check_tsa,
            "verified": None,
            "reason": None,
        }
        if not check_tsa:
            receipt_result["reason"] = "skipped"
            tsa_receipts.append(receipt_result)
            continue
        if not isinstance(receipt.get("receipt_b64"), str):
            reason = receipt.get("_invalid") or "receipt_b64 missing"
            receipt_result["verified"] = False
            receipt_result["reason"] = f"{label}: {reason}"
            tsa_receipts.append(receipt_result)
            return _checkpoint_base_result(
                body,
                ok=False,
                error=f"TSA: {receipt_result['reason']}",
                artifact=artifact,
                claims=[
                    *bundle_claims,
                    _checkpoint_composite_claim(
                        verdict="supported",
                        reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                        message="checkpoint composite_hash matches chain_heads",
                        checkpoint_id=checkpoint_id,
                    ),
                    _checkpoint_signature_claim(
                        verdict="supported",
                        reason_code="CHECKPOINT_SIGNATURE_SUPPORTED",
                        message="checkpoint signature verified",
                        key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                    ),
                    _checkpoint_tsa_claim(tsa_receipts),
                ],
                semantics=semantics,
                composite_hash=composite,
                chain_heads_count=len(chain_heads_raw),
                public_key=trusted_pub,
                key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                trust_source=trust_source,
                self_attested=trust_source.startswith("self-attested"),
                tsa_present=True,
                tsa_checked=True,
                tsa_verified=False,
                tsa_reason=receipt_result["reason"],
                tsa_url=receipt_result["url"],
                tsa_requested_at=receipt_result["requested_at"],
                tsa_receipts=tsa_receipts,
                diagnostics=bundle_diagnostics,
            )
        ok, reason = _verify_tsa_receipt(receipt["receipt_b64"], hex_hash)
        receipt_result["verified"] = ok
        receipt_result["reason"] = reason
        tsa_receipts.append(receipt_result)
        if not ok:
            return _checkpoint_base_result(
                body,
                ok=False,
                error=f"TSA: {label}: {reason}",
                artifact=artifact,
                claims=[
                    *bundle_claims,
                    _checkpoint_composite_claim(
                        verdict="supported",
                        reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
                        message="checkpoint composite_hash matches chain_heads",
                        checkpoint_id=checkpoint_id,
                    ),
                    _checkpoint_signature_claim(
                        verdict="supported",
                        reason_code="CHECKPOINT_SIGNATURE_SUPPORTED",
                        message="checkpoint signature verified",
                        key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                    ),
                    _checkpoint_tsa_claim(tsa_receipts),
                ],
                semantics=semantics,
                composite_hash=composite,
                chain_heads_count=len(chain_heads_raw),
                public_key=trusted_pub,
                key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
                trust_source=trust_source,
                self_attested=trust_source.startswith("self-attested"),
                tsa_present=True,
                tsa_checked=True,
                tsa_verified=False,
                tsa_reason=reason,
                tsa_url=receipt_result["url"],
                tsa_requested_at=receipt_result["requested_at"],
                tsa_receipts=tsa_receipts,
                diagnostics=bundle_diagnostics,
            )

    first_receipt = tsa_receipts[0] if tsa_receipts else None
    tsa_present = bool(tsa_receipts)
    tsa_checked = tsa_present and check_tsa
    tsa_verified = (
        all(receipt.get("verified") is True for receipt in tsa_receipts) if tsa_checked else None
    )
    tsa_reason = None
    if tsa_checked:
        tsa_reason = (
            f"{len(tsa_receipts)} TSA receipt(s) match composite_hash"
            if len(tsa_receipts) != 1
            else str(first_receipt.get("reason"))
        )

    success_claims = [
        *bundle_claims,
        _checkpoint_composite_claim(
            verdict="supported",
            reason_code="CHECKPOINT_COMPOSITE_HASH_SUPPORTED",
            message="checkpoint composite_hash matches chain_heads",
            checkpoint_id=checkpoint_id,
        ),
        _checkpoint_signature_claim(
            verdict="supported",
            reason_code="CHECKPOINT_SIGNATURE_SUPPORTED",
            message="checkpoint signature verified",
            key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
        ),
    ]
    if tsa_checked:
        success_claims.append(_checkpoint_tsa_claim(tsa_receipts))

    return _checkpoint_base_result(
        body,
        ok=True,
        artifact=artifact,
        claims=success_claims,
        semantics=semantics,
        composite_hash=composite,
        chain_heads_count=len(chain_heads_raw),
        public_key=trusted_pub,
        key_id=artifact_key_id or _public_key_fingerprint(trusted_pub),
        trust_source=trust_source,
        self_attested=trust_source.startswith("self-attested"),
        tsa_present=tsa_present,
        tsa_checked=tsa_checked,
        tsa_verified=tsa_verified,
        tsa_reason=tsa_reason,
        tsa_url=(
            first_receipt.get("url")
            if isinstance(first_receipt, dict) and isinstance(first_receipt.get("url"), str)
            else None
        ),
        tsa_requested_at=(
            first_receipt.get("requested_at")
            if isinstance(first_receipt, dict)
            and isinstance(first_receipt.get("requested_at"), str)
            else None
        ),
        tsa_receipts=tsa_receipts,
        diagnostics=bundle_diagnostics,
    )


def verify_checkpoint(
    checkpoint_path: str | Path,
    *,
    expected_public_key: str | None = None,
    public_key_url: str | None = None,
    key_manifest: str | None = None,
    self_attested: bool = False,
    check_tsa: bool = True,
    require_signed_details: bool = False,
    trust_root: str | Path | None = None,
) -> VerifyResult:
    """Verify a checkpoint file.

    ``trust_root`` replaces the bundled trust root, like ``--trust-root``.
    """
    with _signed_key_manifest_trust_root(trust_root):
        return _settle_checkpoint_result(
            _resolve_and_verify_checkpoint(
                checkpoint_path,
                expected_public_key=expected_public_key,
                public_key_url=public_key_url,
                key_manifest=key_manifest,
                self_attested=self_attested,
                check_tsa=check_tsa,
                require_signed_details=require_signed_details,
            )
        )


def _settle_checkpoint_result(result: VerifyResult) -> VerifyResult:
    """A result that rests on a key list nobody vouches for is never a success."""

    if result.ok and str(result.trust_source or "").startswith(UNAUTHENTICATED_KEY_LIST_TRUST_SOURCE):
        result.ok, result.exit_code = False, EXIT_NOT_PROVEN
        result.error = f"KEY_LIST_UNAUTHENTICATED: {UNAUTHENTICATED_KEY_LIST_WARNING}"
        result.diagnostics = [*result.diagnostics, result.error]
    return result


def _resolve_and_verify_checkpoint(
    checkpoint_path: str | Path,
    *,
    expected_public_key: str | None,
    public_key_url: str | None,
    key_manifest: str | None,
    self_attested: bool,
    check_tsa: bool,
    require_signed_details: bool,
) -> VerifyResult:
    key_manifest_source = key_manifest
    if (
        key_manifest_source is None
        and not self_attested
        and expected_public_key is None
        and public_key_url is None
    ):
        key_manifest_source = _pinned_key_manifest_source()
    result = _verify_checkpoint_core(
        checkpoint_path,
        expected_public_key=expected_public_key,
        public_key_url=public_key_url,
        key_manifest_source=key_manifest_source,
        self_attested=self_attested,
        check_tsa=check_tsa,
        require_signed_details=require_signed_details,
    )
    if not check_tsa and str(result.error or "").startswith(CHECKPOINT_TSA_CHAIN_FAILED):
        # The caller asked for the timestamp not to be judged (``--no-tsa``).
        # Only a result that was otherwise good gets this error, so the rest
        # of the checkpoint stands.
        result.ok, result.error, result.exit_code = True, None, 0
    return result


def verify_decision_handoff(
    parent: dict[str, Any],
    child: dict[str, Any],
    *,
    public_key: str,
) -> VerifyResult:
    """Verify signed decision linkage and the claimed leaf grant of a handoff."""
    artifact = {"kind": "decision_handoff"}
    claims = [
        _adjudicate_permit_decision_v1(
            export_document={"permit_decision": decision},
            key_manifest_source=None,
            expected_public_key=public_key,
        )
        for decision in (parent, child)
    ]
    if any(claim.aggregate_verdict != "supported" for claim in claims):
        return VerifyResult(ok=False, error="Unverified chain decision.", artifact=artifact, claims=claims)
    parent_payload = parent["canonical_payload"]
    child_payload = child["canonical_payload"]
    parent_attrs = parent.get("resource_attributes_json") or {}
    child_attrs = child.get("resource_attributes_json") or {}
    handoff = child_attrs.get("decision_handoff_v1")
    chain = child_attrs.get("decision_authority_v1")
    if not isinstance(handoff, dict) or not isinstance(chain, dict):
        return VerifyResult(ok=False, error="Signed handoff or grant is missing.", artifact=artifact)
    authority = chain.get("chain")
    if not isinstance(authority, dict):
        return VerifyResult(ok=False, error="Authority chain is missing.", artifact=artifact)
    edge_digests = authority.get("edge_digests")
    parent_depth = parent_attrs.get("decision_delegation_depth")
    if parent_depth is None and parent_payload.get("parent_permit_id") is None:
        parent_depth = 0
    depth = handoff.get("depth")
    if (
        parent_payload["decision"] != "allow"
        or parent_payload.get("is_dry_run")
        or child_payload.get("is_dry_run")
        or parent_payload["project_id"] != child_payload["project_id"]
        or child_payload.get("parent_permit_id") != parent_payload["permit_id"]
        or handoff.get("parent_decision_digest") != f"sha256:{parent['binding_canonical_hash']}"
        or type(depth) is not int
        or type(parent_depth) is not int
        or depth != parent_depth + 1
        or child_attrs.get("decision_delegation_depth") != depth
        or authority.get("leaf_principal_id") != child_payload.get("subject_id")
        or authority.get("project_id") != child_payload["project_id"]
        or not isinstance(edge_digests, list)
        or not edge_digests
        or edge_digests[-1] != handoff.get("grant_digest")
        or hashlib.sha256(rfc8785.dumps(authority)).hexdigest()
        != child_payload.get("authority_chain_digest")
    ):
        return VerifyResult(ok=False, error="Handoff linkage or grant does not match.", artifact=artifact)
    artifact.update(parent_record_id=parent_payload["permit_id"], depth=depth, grant_digest=edge_digests[-1])
    return VerifyResult(
        ok=True, artifact=artifact, claims=claims, trust_source="pinned_public_key",
        diagnostics=["Linkage is signed by Keel. Independent grant validation requires the authority-edge evidence."],
    )


def verify_dispatch_attempt(
    envelope: Mapping[str, Any],
    *,
    decision: dict[str, Any],
    public_key: str,
    approval: Mapping[str, Any] | None = None,
) -> VerifyResult:
    """Check a sealed attempt against the signed decision named by its digest."""
    artifact = {"kind": "dispatch_attempt"}
    claim = _adjudicate_permit_decision_v1(
        export_document={"permit_decision": decision},
        key_manifest_source=None,
        expected_public_key=public_key,
    )
    if claim.aggregate_verdict != "supported":
        return VerifyResult(ok=False, artifact=artifact, claims=[claim], error="Unverified decision.")
    payload = decision["canonical_payload"]
    record = envelope.get("record")
    if (
        payload.get("is_dry_run") is not False
        or not isinstance(record, dict)
        or record.get("kind") != "keel.dispatch_attempt.v1"
        or set(envelope) != {"record", "digest", "signature"}
        or record.get("permit_id") != payload.get("permit_id")
        or record.get("project_id") != payload.get("project_id")
        or record.get("decision_digest") != f"sha256:{decision['binding_canonical_hash']}"
        or not _is_uuid_text(record.get("attempt_id"))
        or type(record.get("sequence")) is not int
        or record["sequence"] < 1
        or not _is_nonempty_str(record.get("destination"))
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(record.get("request_digest") or ""))
        or record.get("consumed_before_send") is not True
        or (
            "phase" in record
            and (record["phase"] != "payment_probe" or payload.get("action_name") != "payment.execute")
        )
    ):
        return VerifyResult(ok=False, artifact=artifact, error="Attempt does not match its decision.")
    issued_at = _parse_iso_or_none(payload.get("issued_at"))
    attempted_at = _parse_iso_or_none(record.get("signed_at"))
    expires_value = payload.get("expires_at")
    expires_at = _parse_iso_or_none(expires_value)
    if (
        not issued_at or not attempted_at or attempted_at < issued_at
        or (expires_value is not None and (expires_at is None or attempted_at >= expires_at))
    ):
        return VerifyResult(ok=False, artifact=artifact, error="Attempt falls outside decision validity.")
    if payload.get("decision") == "challenge":
        approved = approval and approval.get("signed_event")
        approved_at = _parse_iso_or_none(approved.get("decision_at")) if isinstance(approved, Mapping) else None
        if not isinstance(approved, Mapping) or not approved_at or not issued_at <= approved_at <= attempted_at:
            return VerifyResult(ok=False, artifact=artifact, error="The attempt has no prior signed approval.")
        material = {name: value for name, value in approved.items() if name != "signature"}
        approval_digest = hashlib.sha256(_canonical_json_bytes(material)).hexdigest()
        if (
            approved.get("event_type") != "permit.challenge_approved"
            or approved.get("permit_id") != payload["permit_id"]
            or approved.get("project_id") != payload["project_id"]
            or approved.get("from_decision") != "challenge"
            or approved.get("to_decision") != "allow"
            or record.get("approval_digest") != "sha256:" + approval_digest
            or not _verify_ed25519(public_key, approval_digest.encode("ascii"), approved.get("signature") or "")
        ):
            return VerifyResult(ok=False, artifact=artifact, error="Attempt approval does not verify.")
    elif payload.get("decision") != "allow" or "approval_digest" in record:
        return VerifyResult(ok=False, artifact=artifact, error="The decision does not authorize an attempt.")
    signature = envelope["signature"]
    try:
        digest = "sha256:" + hashlib.sha256(rfc8785.dumps(record)).hexdigest()
        key_id = _binding_key_id_from_public_key(public_key)
    except (ValueError, TypeError):
        return VerifyResult(ok=False, artifact=artifact, error="Invalid attempt or public key.")
    if (
        digest != envelope["digest"]
        or key_id != record.get("key_id")
        or not isinstance(signature, str)
        or not signature.startswith("ed25519:")
        or not _verify_ed25519(public_key, digest.encode("ascii"), signature)
    ):
        return VerifyResult(ok=False, artifact=artifact, error="Attempt signature did not verify.")
    artifact.update(attempt_id=record["attempt_id"], sequence=record["sequence"])
    return VerifyResult(
        ok=True, artifact=artifact, claims=[claim], key_id=key_id,
        trust_source="pinned_public_key",
        diagnostics=["Keel attests to pre-send consumption. Provider receipt and effect require separate evidence."],
    )


def verify_decision_refusal(
    envelope: Mapping[str, Any],
    *,
    public_key: str | None,
) -> VerifyResult:
    """Verify a Keel precondition refusal with a pinned, offline trust key."""
    record = envelope.get("record")
    if (
        set(envelope) != {"record", "digest", "signature"}
        or not isinstance(record, dict)
        or record.get("kind") != "keel.decision_refusal.v1"
        or record.get("outcome_kind") != "precondition"
        or record.get("grants_authority") is not False
        or not all(
            isinstance(record.get(field), str) and record[field]
            for field in (
                "record_id", "project_id", "request_fingerprint", "reason_code",
                "reason", "outcome_kind_classifier_version", "signed_at", "key_id",
            )
        )
    ):
        return VerifyResult(ok=False, error="Malformed decision refusal.")
    artifact = {
        "kind": "decision_refusal",
        "record_id": record["record_id"],
        "project_id": record["project_id"],
        "reason_code": record["reason_code"],
        "grants_authority": False,
    }
    if public_key is None:
        return VerifyResult(
            ok=False, error="Decision refusal requires a pinned runtime public key.",
            artifact=artifact,
        )
    signature = envelope["signature"]
    try:
        digest = "sha256:" + hashlib.sha256(rfc8785.dumps(record)).hexdigest()
        key_id = _binding_key_id_from_public_key(public_key)
    except (TypeError, ValueError):
        return VerifyResult(ok=False, error="Invalid refusal or public key.", artifact=artifact)
    if (
        digest != envelope["digest"]
        or key_id != record["key_id"]
        or not isinstance(signature, str)
        or not signature.startswith("ed25519:")
        or not _verify_ed25519(public_key, digest.encode("ascii"), signature)
    ):
        return VerifyResult(
            ok=False, error="Decision refusal signature did not verify.", artifact=artifact
        )
    return VerifyResult(
        ok=True, artifact=artifact, key_id=key_id, trust_source="pinned_public_key"
    )


def verify(
    export_path: str | Path,
    *,
    public_key: str | None = None,
    authority_keys: dict[str, Any] | None = None,
    public_key_url: str | None = None,
    self_attested: bool = False,
    check_tsa: bool = True,
) -> VerifyResult:
    """Verify a standalone artifact path.

    This preserves the historical ``python -m keel_verifier <artifact>`` and
    programmatic ``verify(path)`` surface. New signed compliance exports should
    use ``keel-verify export`` so ``--walk-events`` and ``--verify-closure`` can
    validate bundled lifecycle evidence. Voice-session attestation
    artifacts are auto-detected by their top-level ``verifier_compatibility``
    block and verified locally.
    """
    path = Path(export_path)
    try:
        raw = path.read_bytes()
        body = strict_json.loads(raw.decode("utf-8"))
    except strict_json.AmbiguousJSONError as exc:
        return VerifyResult(ok=False, error=f"invalid JSON: {exc}", artifact={"kind": "unreadable"})
    except Exception:
        body = None
    if (
        isinstance(body, dict)
        and isinstance(body.get("record"), dict)
        and body["record"].get("kind") == "keel.decision_record_pack.v1"
    ):
        from keel_verifier.decision_records import verify_decision_record_pack

        return verify_decision_record_pack(body, public_key=public_key, authority_keys=authority_keys)
    if (
        isinstance(body, dict)
        and isinstance(body.get("record"), dict)
        and body["record"].get("kind") == "keel.decision_refusal.v1"
    ):
        return verify_decision_refusal(body, public_key=public_key)
    if (
        isinstance(body, dict)
        and (body.get("version"), body.get("profile"))
        in {
            ("keel.work_chain_pack.v1", "work-chain.v1"),
            ("keel.work_chain_pack.v2", "work-chain.v2"),
        }
    ):
        from keel_verifier.work_chain import verify_work_chain_pack

        report = verify_work_chain_pack(path)
        return VerifyResult(
            ok=report.ok,
            error=report.error,
            exit_code=report.exit_code,
            artifact=report.artifact,
            checkpoint_id=(
                str(body.get("declared_cutoff", {}).get("checkpoint_id"))
                if isinstance(body.get("declared_cutoff"), dict)
                else None
            ),
            computed_at=(
                str(body.get("declared_cutoff", {}).get("recorded_through"))
                if isinstance(body.get("declared_cutoff"), dict)
                else None
            ),
            composite_hash=(
                str(body.get("declared_cutoff", {}).get("checkpoint_digest"))
                if isinstance(body.get("declared_cutoff"), dict)
                else None
            ),
            trust_source=str(report.artifact.get("trust_source") or "") or None,
            diagnostics=report.diagnostics,
            semantics=report.semantics,
            claims=report.claims,
        )
    if _is_voice_attestation_artifact(body):
        artifact = _checkpoint_artifact_dict(path, raw if "raw" in locals() else None)
        artifact["kind"] = "voice_session_attestation"
        artifact, artifact_ref_error = _attach_artifact_ref(artifact, body)
        if artifact_ref_error is not None:
            return VerifyResult(ok=False, error=artifact_ref_error, artifact=artifact)
        result = verify_attestation_artifact(
            body, public_key=public_key, public_key_url=public_key_url,
            self_attested=self_attested, check_tsa=check_tsa,
        )
        checks = result["checks"]
        failed = result["failed_checks"]
        artifact.update(
            {
                "schema": result.get("schema"),
                "session_id": result.get("session_id"),
                "checks": checks,
                "head_hash": result.get("head_hash"),
                "head_sequence": result.get("head_sequence"),
            }
        )
        return VerifyResult(
            ok=result["verdict"] == "pass",
            error=(
                "; ".join(f"{check.get('name')}: {check.get('reason')}" for check in failed)
                if failed
                else None
            ),
            exit_code=0 if result["verdict"] == "pass" else 1,
            artifact=artifact,
            checkpoint_id=result.get("session_id"),
            composite_hash=result.get("head_hash"),
            chain_heads_count=int(result.get("head_sequence") or 0),
            public_key=result["public_key"],
            key_id=result["key_id"],
            trust_source=result["trust_source"],
            self_attested=result["self_attested"],
            tsa_trust=result["tsa_trust"],
            tsa_chain_validation=result["tsa_trust"]["tsa_chain_validation"],
            tsa_present=any(check.get("name") == "rfc3161_timestamp_receipt" for check in checks),
            tsa_checked=check_tsa,
            tsa_verified=(
                _tsa_chain_is_validated(result["tsa_trust"]) if check_tsa else None
            ),
            tsa_receipts=[
                {
                    "checked": check_tsa,
                    "verified": check.get("result") == "pass" if check_tsa else None,
                    "reason": check.get("reason"),
                }
                for check in checks
                if check.get("name") == "rfc3161_timestamp_receipt"
            ],
        )
    return verify_checkpoint(
        export_path,
        expected_public_key=public_key,
        public_key_url=public_key_url,
        self_attested=self_attested,
        check_tsa=check_tsa,
    )


def verify_export_walk_events(export_data: bytes | str | Path) -> int:
    if isinstance(export_data, bytes):
        data = export_data
    elif isinstance(export_data, Path) or (
        isinstance(export_data, str) and Path(export_data).exists()
    ):
        data = Path(export_data).read_bytes()
    else:
        data = str(export_data).encode("utf-8")
    return _walk_export_events(data)


def verify_closure_record(
    export_data: bytes | str | Path,
    *,
    key_manifest: str | None = None,
    trust_root: str | None = None,
) -> int:
    if isinstance(export_data, bytes):
        data = export_data
    elif isinstance(export_data, Path) or (
        isinstance(export_data, str) and Path(export_data).exists()
    ):
        data = Path(export_data).read_bytes()
    else:
        data = str(export_data).encode("utf-8")
    args = argparse.Namespace(
        key_manifest=key_manifest,
        key_manifest_url=None,
        self_attested=False,
        trust_root=trust_root,
    )
    with _key_source_options(args):
        return _verify_export_closures(data, args)


# ─── CLI plumbing ──────────────────────────────────────────────────


def _add_key_manifest_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--key-manifest",
        help=(
            "Local path to a signed Keel public key manifest JSON file. Its signer "
            "must be pinned by the bundled trust root or by --trust-root; an unsigned "
            "list is refused. Defaults to the bundled production trust root."
        ),
    )
    p.add_argument(
        "--key-manifest-url",
        help=f"URL to fetch the key manifest from (canonical: {KEELAPI_COMPLIANCE_KEYS_URL}).",
    )
    p.add_argument(
        "--trust-root",
        metavar="FILE",
        help=(
            "Key list that replaces the bundled Keel trust root for this run. It is "
            "used as given, so obtain it from Keel yourself and never from the "
            "evidence. With --key-manifest it pins that list's signer; alone it is "
            "the key source. For a non-production Keel instance."
        ),
    )


def _add_unauthenticated_key_list_arg(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--unauthenticated-key-list",
        metavar="FILE",
        help=(
            "DEBUGGING ONLY. Check the signatures against a key list that nothing "
            "vouches for, such as an unsigned one from inside the pack. Anyone can "
            "make such a list, so the result is never VERIFIED and the exit code is "
            "never 0."
        ),
    )


def _check_key_source_flags(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Refuse a key option that another option would silently switch off."""

    unauthenticated = getattr(args, "unauthenticated_key_list", None)
    others = {
        "--expected-public-key/--public-key": getattr(args, "expected_public_key", None)
        or getattr(args, "public_key", None),
        "--public-key-url": getattr(args, "public_key_url", None),
        "--self-attested": getattr(args, "self_attested", False),
    }
    if getattr(args, "trust_root", None):
        clash = [flag for flag, value in others.items() if value]
        if clash:
            parser.error(f"--trust-root has no effect with {', '.join(clash)}; pass only one")
    if unauthenticated:
        others["--key-manifest"] = getattr(args, "key_manifest", None)
        others["--key-manifest-url"] = getattr(args, "key_manifest_url", None)
        others["--trust-root"] = getattr(args, "trust_root", None)
        clash = [flag for flag, value in others.items() if value]
        if clash:
            parser.error(
                f"--unauthenticated-key-list cannot be combined with {', '.join(clash)}"
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Standalone verifier for Keel trust artifacts.",
        epilog=(
            "Export mode can also walk bundled governance chain entries with "
            "--walk-events and verify permit closure records with --verify-closure."
        ),
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_export = sub.add_parser("export", help="Verify a signed compliance export.")
    p_export.add_argument("--export-file", required=True)
    p_export.add_argument("--manifest", required=True)
    p_export.add_argument("--json", action="store_true", dest="as_json")
    p_export.add_argument(
        "--raw",
        action="store_true",
        dest="as_raw",
        help="Render the legacy technical verifier output instead of the AI Permit report.",
    )
    p_export.add_argument(
        "--walk-events",
        action="store_true",
        help=(
            "After export content hash and signature verification, parse an "
            "audit export bundle and walk bundled chain_entries."
        ),
    )
    p_export.add_argument(
        "--verify-closure",
        action="store_true",
        help=(
            "After export content hash and signature verification, verify "
            "permit.closed closure signatures and dispatch/provider/client digest "
            "consistency from bundled chain_entries."
        ),
    )
    p_export.add_argument(
        "--allow-unsigned",
        action="store_true",
        help=(
            "Check a legacy unsigned manifest's content hash instead of refusing it. "
            "Nothing shows who made it, so the result is INCOMPLETE and exits 2."
        ),
    )
    p_export.add_argument(
        "--expected-public-key",
        help="ed25519:<base64> public key the export must be signed with.",
    )
    p_export.add_argument(
        "--ledger-freshness-challenge",
        help=(
            "Fresh value sent with the export request; require the signed allocation "
            "ledger head to carry this exact value."
        ),
    )
    p_export.add_argument(
        "--ledger-minimum-last-sequence",
        type=int,
        help=(
            "Reject a signed allocation ledger head whose last sequence is below "
            "this trusted floor."
        ),
    )
    _add_key_manifest_args(p_export)
    _add_unauthenticated_key_list_arg(p_export)
    p_export.set_defaults(func=cmd_export)

    p_cp = sub.add_parser("checkpoint", help="Verify an integrity checkpoint JSON file.")
    p_cp.add_argument("--checkpoint-file", required=True)
    p_cp.add_argument("--json", action="store_true", dest="as_json")
    p_cp.add_argument(
        "--expected-public-key",
        help="ed25519:<base64> public key the checkpoint must be signed with.",
    )
    p_cp.add_argument(
        "--public-key-url",
        help=(
            "URL to fetch the trust-root public key (e.g. .../v1/integrity/checkpoint-public-key)."
        ),
    )
    _add_key_manifest_args(p_cp)
    _add_unauthenticated_key_list_arg(p_cp)
    p_cp.add_argument(
        "--tsa-ca-bundle",
        help=(
            "Optional custom CA bundle for RFC 3161 TSA trust validation. "
            "Verifies chain, signature, and timestamping purpose against this "
            "bundle only. Release-pinned CRL validation is available for the "
            "bundled DigiCert/GlobalSign TSA trust store."
        ),
    )
    p_cp.add_argument(
        "--require-tsa-chain",
        action="store_true",
        help=(
            "Fail unless checkpoint TSA chain validation is validated by the "
            "release-pinned trust bundle."
        ),
    )
    p_cp.set_defaults(func=cmd_checkpoint)

    args = parser.parse_args(argv)
    _check_key_source_flags(parser, args)
    return args.func(args)

# Flags that the code in ``checks/`` changes while it runs. An imported copy would go
# stale, so these are read from the file that owns them.
_LIVE_FLAGS = {
    "_LEGACY_SPLIT_EXPORT_WARNING_EMITTED": "artifact_ref",
    "_legacy_artifact_ref_warning_printed": "artifact_ref",
    "_legacy_vanta_schema_warning_printed": "artifact_ref",
}
_front_door.install(__name__, _LIVE_FLAGS)


if __name__ == "__main__":
    sys.exit(main())
