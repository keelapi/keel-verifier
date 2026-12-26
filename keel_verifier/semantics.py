"""Pack-pinned semantic resolution for released verifier claim registries."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Callable


CLAIM_REGISTRY_ID = "keel.verifier_claim_registry.v0"
CLAIM_REGISTRY_VERSION = "verifier-claims.v0"
CLAIM_REGISTRY_V1_ID = "keel.verifier_claim_registry.v1"
CLAIM_REGISTRY_V1_VERSION = "verifier-claims.v1"
CLAIM_REGISTRY_V2_ID = "keel.verifier_claim_registry.v2"
CLAIM_REGISTRY_V2_VERSION = "verifier-claims.v2"
CLAIM_REGISTRY_VERSIONS = {
    CLAIM_REGISTRY_ID: CLAIM_REGISTRY_VERSION,
    CLAIM_REGISTRY_V1_ID: CLAIM_REGISTRY_V1_VERSION,
    CLAIM_REGISTRY_V2_ID: CLAIM_REGISTRY_V2_VERSION,
}
SEMANTICS_PINS_VERSION = "keel-semantics-pins.v0"
LEGACY_PROFILE_ID = "keel.pre_pinning_default.v0"
LEGACY_PROFILE_WARNING = (
    "pack has no semantics_pins; evaluated under the permanent pre-pinning v0 profile"
)

EXPORT_MANIFEST_INTEGRITY_ID = "keel.export_manifest.integrity.v1"
EVIDENCE_BUNDLE_SELF_ATTESTING_ID = "keel.evidence_bundle.self_attesting.v1"
QUOTA_RESERVATION_LINKAGE_ID = "keel.quota.reservation_linkage.v1"
BUDGET_PARTITION_LEDGER_ID = "keel.budget.partition_ledger.v1"
GOVERNANCE_RECORD_HASH_ID = "keel.governance_chain.record_hash.v1"
CLOSURE_FORMAT_V1_ID = "keel.closure.format.v1"
CLOSURE_FORMAT_V2_ID = "keel.closure.format.v2"
CLOSURE_DIGEST_RULES_ID = "keel.closure.digest_rules.v1"
PERMIT_BINDING_CANONICAL_REQUEST_ID = "keel.permit_binding.canonical_request.v1"
WORKFLOW_CANONICALIZATION_ID = "keel.workflow.canonicalization.v1"
WORKFLOW_EVIDENCE_SIBLING_INTEGRITY_ID = "keel.workflow_evidence.sibling_integrity.v1"
INCIDENT_BUNDLE_MANIFEST_ID = "keel.incident.bundle_manifest.v2"
CHECKPOINT_COMPOSITE_HASH_ID = "keel.checkpoint.composite_hash.v1"
CHECKPOINT_SIGNATURE_ID = "keel.checkpoint.signature.v1"
CHECKPOINT_TSA_IMPRINT_ID = "keel.checkpoint.tsa_imprint.v1"
CHECKPOINT_TSA_CHAIN_ID = "keel.checkpoint.tsa_chain.v1"
SCOPE_STATE_MERKLE_ID = "keel.scope_state.merkle.v1"
SCOPE_STATE_SIDECAR_FORMAT_ID = "keel.scope_state.sidecar_format.v1"
EXPORT_SCOPE_FAITHFULNESS_ID = "keel.export.scope_faithfulness.v1"
PERMIT_DECISION_ID = "keel.permit.decision.v1"
PERMIT_REVIEW_TRANSITION_ID = "keel.permit.review_transition.v1"
PERMIT_REVOKED_EVENT_ID = "keel.permit.revoked_event.v1"
PERMIT_DISPATCH_ABSENCE_AFTER_REVOCATION_ID = "keel.permit.dispatch_absence_after_revocation.v1"
PERMIT_AUTHORITY_CHAIN_ID = "keel.permit.authority_chain.v1"
AUTHORITY_REVOCATION_TEMPORAL_ID = "keel.authority.revocation_temporal.v1"
AUTHORITY_ROOT_STATUS_TEMPORAL_ID = "keel.authority.root_status_temporal.v1"
AUTHORITY_ROOT_STATUS_TEMPORAL_V2_ID = "keel.authority.root_status_temporal.v2"
AUTHORITY_EDGE_REVOCATION_ID = "keel.authority.edge_revocation.v1"
RAIL_SETTLEMENT_RECONCILED_ID = "keel.rail.settlement_reconciled.v1"
PERMIT_OPERATOR_APPROVAL_ID = "keel.permit.operator_approval.v1"
PERMIT_COUNTER_SIGNATURE_ID = "keel.permit.counter_signature.v1"
PERMIT_CO_SIGNATURE_ID = "keel.permit.co_signature.v1"
PERMIT_CO_SIGNATURE_V2_ID = "keel.permit.co_signature.v2"
PERMIT_CO_SIGNATURE_QUORUM_ID = "keel.permit.co_signature.quorum.v1"
PERMIT_EXACT_ACTION_ID = "keel.permit.exact_action.v1"
PERMIT_UNIVERSAL_VERIFICATION_ID = "keel.permit.universal_verification.v1"
PROVIDER_RECEIPT_STATE_ID = "keel.provider.receipt_state.v1"
PERMIT_AUDIT_ATTESTATION_ID = "keel.permit.audit_attestation.v1"
PERMIT_OPERATOR_APPROVAL_V2_ID = "keel.permit.operator_approval.v2"
PERMIT_COUNTER_SIGNATURE_V2_ID = "keel.permit.counter_signature.v2"
PERMIT_AUDIT_ATTESTATION_V2_ID = "keel.permit.audit_attestation.v2"
AUTHORITY_ENVELOPE_V0_ID = "authority-envelope.v0"
GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID = "keel.governance_event.integrity_digest.v1"
GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID = "keel.governance_event.integrity_digest.v2"
WORK_AUTHORITY_MANIFEST_ID = "keel.permit.work_authority_manifest.v1"
WORK_CHILD_CONTAINMENT_ID = "keel.permit.work_child_containment.v1"
WORK_EXECUTION_BOUNDARY_ID = "keel.permit_chain.execution_authorized_at_boundary.v1"
WORK_VALUE_CONSERVATION_ID = "keel.permit.work_value_conservation.v1"
WORK_PAYMENT_AUTHORITY_COMPARATOR_ID = "keel.work_payment_authority.v1"

CLAIM_REGISTRY_HASH = "sha256:1ce5c3d46e81c989a7a32e1deb1f9c4c216891302699b4050e2f7edff50d7c15"
CLAIM_REGISTRY_V1_HASH = (
    "sha256:ff3fee0993fefb4456e97380f44e23ccf43fc175c8f12c78645cb6b39b2250b2"
)
CLAIM_REGISTRY_V2_HASH = (
    "sha256:b21b06402a55ee38ffeafadee8fe491aef786e2a7b29650c762efc7cbe2f1344"
)
CLAIM_REGISTRY_PREVIOUS_HASH = (
    "sha256:506cbccd90859dc8d43e6b11fe9bc3fdcb64f7d5dde1c1e2c4ffc61333fb7ea9"
)
CLAIM_REGISTRY_HISTORICAL_HASHES = (
    CLAIM_REGISTRY_PREVIOUS_HASH,
    # R10 and R9 were emitted by deployed keel-api additive packs before the
    # consolidated exact-consequence registry. Keep both verifier-readable.
    "sha256:7539c1e9432860e756aebf1056cc50046a94f4f1e105385310eba4aff24734fd",
    "sha256:5bf2ce6c3007f1171348f20db269962167b4ec111b278acc427857c8f57ead42",
    "sha256:0b27a8346fac861a8c7298055fc763c0bad0dfcd068af38dd2c620b6a7d610c4",
    "sha256:731d8afeb8770cc7a09a0ce1761580c98eb3c01a75e271f727d4992843c197f1",
    "sha256:3c9327949bf077c4c447112f78af6f7edb1c2611048da150cf8ad890eed7dbfa",
    "sha256:02b6fa04d9471905bee9d7e45698c96bd16124bf167ee19ae859213935b264e5",
    "sha256:bfdc09a7eb33bb9c902335342ebe122270f0f2fe8e9a82078f0496e724b261e7",
    "sha256:a142fcecf68ffd1ad9ebb03ab8a28accfe727d3f62989272088ce559a7aba1ba",
    "sha256:4be808c13849d2737bd0f40da0f522d8a6c4b672c29e3ac2c0b43cdc8e6be5c7",
    "sha256:bd452075279dafcd348e3739117488f4791e706745900f1a8d73ac38041c5ca7",
    "sha256:20178d693c18d09bed08c3044e4d74115f49f5993e5718d802513fcb1ed70843",
    "sha256:3a50f2a6175ac6417caab3c732b32fbe09bce77bb6a4de8daef097f6862ee8d1",
    "sha256:193003abced927dd7be5acb9d41d5bde6cab72cdb04a022496c1f59139d75eb6",
    "sha256:d2d0f7033bdbbfcee21e690c2f24903a5bfa98135c0c0b39df81738999c2bb08",
    "sha256:c766e8d11c5e15925884a35727af90eaa28cac8b00caed7f409328041696453c",
    "sha256:8da29094827fda581ee8fb3a1466934182e572a91b7940d2ef1cb3c28c1ec215",
    "sha256:ee953bbdb67208d7e660eca9764d14bef4cbd4d28105614ec14c4e58cf502235",
    "sha256:d4ff07076f823d3f6a9bd7ce17f6096b035ca466b8ec71996d5417e4957ec7c8",
    "sha256:b315ef722a8e4fafe3d3807bc7c8ccaafd601cab0e7d7985230da8248124337b",
)
EXPORT_MANIFEST_INTEGRITY_HASH = (
    "sha256:d1d67dca7eb9a662d26463c3dec841f47f8791df2fafb21e911dd26a83dabb76"
)
EVIDENCE_BUNDLE_SELF_ATTESTING_HASH = (
    "sha256:67895a0df3d227eaec27c567637d3fef04241b3ed0b3e0033512cf7172913f6f"
)
QUOTA_RESERVATION_LINKAGE_HASH = (
    "sha256:42c505642283286bef5067d54b4b6e81e9d43bf31e4e7d5d5dedbfb8403a521c"
)
BUDGET_PARTITION_LEDGER_HASH = (
    "sha256:ab76d2cbb6000283fbf91d6196a33ff60d74508cbea4aedbb0a6258c60aac0c8"
)
GOVERNANCE_RECORD_HASH_HASH = (
    "sha256:a3213706c9e9531a74cd2355f2f05e537c7a70604cb869b7b76c65cba4a2b707"
)
CLOSURE_FORMAT_V1_HASH = "sha256:b208b82fbf8187ecdc85410630fbfa30f86f34c4da28d4b418c5788a8ec893ba"
CLOSURE_FORMAT_V2_HASH = "sha256:476b9aaf8f1b3e0fd46b9cfae522062e803ecbb1c24fdbb6ec60775b979d59f1"
CLOSURE_DIGEST_RULES_HASH = (
    "sha256:eca06d960a9e16468a622938a17b77244d487b58459be4dce3e55ef006f29454"
)
PERMIT_BINDING_CANONICAL_REQUEST_HASH = (
    "sha256:59633003ed97b2a65e756007fddd6f525a8c056de57a1cd40971034fa044f0ac"
)
WORKFLOW_CANONICALIZATION_HASH = (
    "sha256:b7359ae11dc1d8cfad51bf3e6fec32a0209bf38097a01fa4f878e3a068184501"
)
WORKFLOW_EVIDENCE_SIBLING_INTEGRITY_HASH = (
    "sha256:c4e99745893e6c66afa89ad46602b0cf1931530f78875e18387381fca8c2a5aa"
)
INCIDENT_BUNDLE_MANIFEST_HASH = (
    "sha256:ed112e365985d79192a4cb7c3248625d8294d2d2c5210ce31960eb7d55f4b9eb"
)
CHECKPOINT_COMPOSITE_HASH_HASH = (
    "sha256:68aafa26d6f1c8cf5ba83c7596209888d8e529d81f1a2c58f31e2fc41fc136de"
)
CHECKPOINT_SIGNATURE_HASH = (
    "sha256:af16c66e8a0b295cd2e5e436169bf0e3d628c1fc4901b6eba6596e86e3ad256b"
)
CHECKPOINT_TSA_IMPRINT_HASH = (
    "sha256:a4e02133537a190c3795737beb4bb2ddf823cd09d5b6dcba43c682fb9e37d79e"
)
CHECKPOINT_TSA_CHAIN_HASH = (
    "sha256:f89f756fbb7f27f14267d2279075875d2bf094b57f5002d0c058c1229b64c2e1"
)
SCOPE_STATE_MERKLE_HASH = "sha256:0c79a9ae2e7f4b6e4f8cb6b2d619748731fdee7d5e36a895aff08fecba2ae5b8"
SCOPE_STATE_MERKLE_SOURCE_HASH = (
    "sha256:7fc40790b6d8552b8bff63bbfa69cdd53f744a98be97c217e832ea3299e7b528"
)
SCOPE_STATE_SIDECAR_FORMAT_HASH = (
    "sha256:64c3329255bd0e1c4df5c902362d04b3b0fb5f767254e03e08708f8fd94b6c36"
)
SCOPE_STATE_SIDECAR_FORMAT_SOURCE_HASH = (
    "sha256:f54ac8a8a0c9fb26ee5870e9aded865376af9dde4899026542e97df5d9f454fd"
)
EXPORT_SCOPE_FAITHFULNESS_HASH = (
    "sha256:75dfd47a61addb6d8b7f8d49499aa0525aa9696b85c9a92c5ac6c273bff969e1"
)
EXPORT_SCOPE_FAITHFULNESS_SOURCE_HASH = (
    "sha256:478150048a5135ebba4550806a814b27ced491a1198c41ad5a40390045a1435b"
)
PERMIT_DECISION_HASH = "sha256:8a2b6795606defc1c3f2798bc27ae79d9fd619a529893cde24de4a92bdb8a5a6"
# Released through 3.32.1 (v1-v7, before standing-approval coverage and v8).
PERMIT_DECISION_V3321_HASH = (
    "sha256:6c990d806ce3a72837464b5d20a3eb20caa9ad74e3ac147ee98ec37bdd10cbbb"
)
PERMIT_REVIEW_TRANSITION_HASH = (
    "sha256:bcd8dbb43d65a6f3b172403919f7176772d83245ce50f52818e347c0324fdd33"
)
PERMIT_DECISION_V33_HASH = "sha256:3679abd51ca831c30d0fae3825418b71fc9c8f2763b20e7ec8c1dcebea224d0d"
PERMIT_DECISION_PREVIOUS_HASH = (
    "sha256:f5cb80b8849f4d5e88a796cf76e2edf261a2bc47ca19cec68c6b3189242f44dd"
)
PERMIT_DECISION_V31_HASH = "sha256:7e5a8fcef4a51687ebf2de34cf2c47f37710b08063fc65941fe697a97dacda54"
PERMIT_DECISION_LEGACY_HASH = (
    "sha256:4fad85a1ab652b6ebc5dd15fd3264025eee400914478dcd4f726c480c34ce70c"
)
PERMIT_REVOKED_EVENT_HASH = (
    "sha256:5b7416b11a4a94a2f9f876b2337e118267ab5eb928165cc15f01abaff8639229"
)
PERMIT_DISPATCH_ABSENCE_AFTER_REVOCATION_HASH = (
    "sha256:529f17bf4de5ab0ae4a85b89dd66894ddc65923825defae41d5e8af57d0cc0c4"
)
PERMIT_AUTHORITY_CHAIN_HASH = (
    "sha256:04727b6fe312e01b3bcc37cbccf208f99b01df039b2a7219ced3c6d82cb4fe61"
)
AUTHORITY_REVOCATION_TEMPORAL_HASH = (
    "sha256:879072a50e2e00f11c81151f5271a3207d791a042a39787e73ee462079fb300b"
)
AUTHORITY_ROOT_STATUS_TEMPORAL_HASH = (
    "sha256:212f5d14d8604518c88de8bec32f7ccf6f8b130d7f1d6ebf762deb830984a3c0"
)
AUTHORITY_ROOT_STATUS_TEMPORAL_V2_HASH = (
    "sha256:b3910d837d2ac5e11bb931657afaec7b37fc84e0b427a77cee8f403ea8c8b0bd"
)
AUTHORITY_EDGE_REVOCATION_HASH = (
    "sha256:226c7261d98458aa40a14b89b9386ab310774afbcb6486cd3332253db670c289"
)
RAIL_SETTLEMENT_RECONCILED_HASH = (
    "sha256:0cbbd2760072cf267e9decc1b884c2c089a37ccbedf8e0d981d18d510c12d42c"
)
PERMIT_OPERATOR_APPROVAL_HASH = (
    "sha256:66c6f811aee132c1e93d16708f5a8bbb1b9ca36efa07eaab63aae59894351a63"
)
PERMIT_COUNTER_SIGNATURE_HASH = (
    "sha256:04537c19524dca4098442becbeca7b0377759e323b035dadd7f0cd0c79bc2143"
)
PERMIT_CO_SIGNATURE_HASH = "sha256:cc85eea21fe98a0944bee69e85e1af1d7884d1dc2a1f9460c8d148a9b7a9a059"
PERMIT_CO_SIGNATURE_V2_HASH = (
    "sha256:8ea4807e1b4d4afc41e8bdd132015557e2f16ff33c1ca0d76268ad773c00550a"
)
PERMIT_CO_SIGNATURE_QUORUM_HASH = (
    "sha256:2fa6355456889aeab2feb4c1d80a73e2555a9cb0d6d3f06c2bf8d7ace15986aa"
)
PERMIT_EXACT_ACTION_HASH = (
    "sha256:4c4afcb48f29b77144eedaae4a63f9187303d35a7f7aa5def02d4bbf26fac174"
)
PERMIT_UNIVERSAL_VERIFICATION_HASH = (
    "sha256:13f86e51433620e5a3d53ccc343f097663a8455c39e58c2cfa8a35e556fe5262"
)
PROVIDER_RECEIPT_STATE_HASH = (
    "sha256:9fb425c075b853295be0af0fefd80508a2cf2f78901872b76f5aba14bebdaa26"
)
PERMIT_AUDIT_ATTESTATION_HASH = (
    "sha256:29d9d2e430cd9c538807d26e1407de5233e3de07066f5d20946d0323865b295f"
)
PERMIT_OPERATOR_APPROVAL_V2_HASH = (
    "sha256:e23087de01ed8837d3f3a339a7eea2df1b651a33ebfaa666a5b04f7cf744da83"
)
PERMIT_COUNTER_SIGNATURE_V2_HASH = (
    "sha256:e9d83d01a5e15bd607702c53293185fa3f2d7cab84374e1d6256a67d6027a951"
)
PERMIT_AUDIT_ATTESTATION_V2_HASH = (
    "sha256:a877ab8e744f685bc891e878fb251bd8f916db87b3e04f5cb007fafb9d8adea2"
)
LEGACY_PROFILE_HASH = "sha256:9cd7320deba97ecfcccd44ae25ad31290dc904883d19945c5a02f0054357b34d"
AUTHORITY_ENVELOPE_V0_HASH = (
    "sha256:a2505ac94f27c1d0096fa977f25be699fa00a9ff507a0c4cbe0d1edf2e44cee2"
)
GOVERNANCE_EVENT_INTEGRITY_DIGEST_HASH = (
    "sha256:7d3f447e215ca53dd5add04b4a62b4223d28ad22210b5a3df8fcbc85f5dbe440"
)
GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_HASH = (
    "sha256:9a90cbea7cbedae38485c91d10bff57030c2c35252b63d4a49cdebd394b49513"
)
WORK_AUTHORITY_MANIFEST_HASH = (
    "sha256:16e0f76ecef3021897aba7836fc9c336a528a0f6f2ed3902e5e8db503232f5cc"
)
WORK_CHILD_CONTAINMENT_HASH = (
    "sha256:67a300d0968002c9fd9373b6742e8290601803cf8d2573c79b79ace296fc4576"
)
WORK_EXECUTION_BOUNDARY_HASH = (
    "sha256:c0c2f008fbe733f7c571fda909ba52ac818b2feebe3e2b3bc136773fad087f63"
)
WORK_VALUE_CONSERVATION_HASH = (
    "sha256:6ce4403efe186f78b78070d198b9080cac77eaee9f32922904b8b2b2377163aa"
)
WORK_PAYMENT_AUTHORITY_COMPARATOR_HASH = (
    "sha256:1c4dfb67f2277224a3cbdc88fba7280a91a9b405fcfeb99baa7888d93c5daf79"
)

SemanticsKey = tuple[str, str]
RecordHashV1 = Callable[..., str]
ClosureVerifier = Callable[..., int | None]
CompositeHash = Callable[[dict[str, dict[str, Any]]], str]
GovernanceEventIntegrityHash = Callable[[dict[str, Any]], str]
IntegrityBatchHash = Callable[[list[dict[str, str]]], str]
AuthorityEnvelopeComparator = Callable[..., Any]


# Directly adjudicated by signed ledger replay without a recipe or legacy pin.
BUILTIN_CLAIMS = frozenset({
    "budget.partition_ledger.v2",
    "offline.lease.v1",
    "offline.journal.v1",
    "offline.accounting.v1",
    "offline.execution.v1",
    "offline.observation.v1",
    "authority.budget_attenuation.v1",
    "authority.conservation.v1",
    "budget.grant_ledger_link.v1",
})

# Claims whose semantics are resolved from the exact evidence pack's
# digest-pinned universal recipe rather than the permanent legacy allowlist.
# Keep these separate from CLAIM_SEMANTICS: adding them there would silently
# turn pack-scoped contracts into verifier-global semantics.
PROFILE_DRIVEN_CLAIMS = frozenset(
    {
        "mcp.review_journey.v1",
        "permit.idp_approval.v1",
        "permit.delegate_child_linkage.v1",
        "permit.generate_text_exact_request.v1",
        "permit.refund_original_payment_bound.v1",
        "permit.enforcement_regime_at_issuance.v1",
        "permit.enforcement_regime_at_dispatch.v1",
        "permit.work_authority_manifest.v2",
        "permit.work_child_containment.v2",
        "permit_chain.execution_authorized_at_boundary.v2",
        "permit.work_value_conservation.v2",
        "permit.work_exact_review.v1",
        "permit.mcp_action_mapping_binding.v1",
        "permit.mcp_governance_interpretation.v1",
        "permit.mcp_structural_hold_evidence.v1",
        "permit.mcp_dispatch_eligibility.v1",

    }
)


# Later versions of an artifact that a pack may pin in place of the one below.
SEMANTIC_SUCCESSORS: dict[str, tuple[str, ...]] = {
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID: (GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID,),
}

CLAIM_SEMANTICS: dict[str, tuple[str, ...]] = {
    "export.integrity.v1": (EXPORT_MANIFEST_INTEGRITY_ID,),
    "evidence_bundle.self_attesting.v1": (EVIDENCE_BUNDLE_SELF_ATTESTING_ID,),
    "quota.reservation_linkage.v1": (
        QUOTA_RESERVATION_LINKAGE_ID,
        EVIDENCE_BUNDLE_SELF_ATTESTING_ID,
    ),
    "budget.partition_ledger.v1": (
        BUDGET_PARTITION_LEDGER_ID,
        EVIDENCE_BUNDLE_SELF_ATTESTING_ID,
    ),
    "export.scope_identity.v1": (EXPORT_MANIFEST_INTEGRITY_ID,),
    "governance_chain.local_continuity.v1": (GOVERNANCE_RECORD_HASH_ID,),
    "permit_chain.delegation_denied_correctly.v1": (
        GOVERNANCE_RECORD_HASH_ID,
        GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID,
        AUTHORITY_ENVELOPE_V0_ID,
    ),
    "closure.signature.v1": (
        CLOSURE_FORMAT_V1_ID,
        CLOSURE_FORMAT_V2_ID,
        PERMIT_BINDING_CANONICAL_REQUEST_ID,
    ),
    "closure.digest_consistency.v1": (
        CLOSURE_FORMAT_V1_ID,
        CLOSURE_FORMAT_V2_ID,
        CLOSURE_DIGEST_RULES_ID,
    ),
    "closure.dispatch_binding.v1": (
        CLOSURE_FORMAT_V2_ID,
        CLOSURE_DIGEST_RULES_ID,
        PERMIT_BINDING_CANONICAL_REQUEST_ID,
    ),
    "workflow.declaration_signature.v1": (
        WORKFLOW_CANONICALIZATION_ID,
        PERMIT_BINDING_CANONICAL_REQUEST_ID,
    ),
    "workflow.amendment_signature.v1": (
        WORKFLOW_CANONICALIZATION_ID,
        PERMIT_BINDING_CANONICAL_REQUEST_ID,
    ),
    "workflow.effective_intent_hash.v1": (WORKFLOW_CANONICALIZATION_ID,),
    "workflow.permit_snapshot.v1": (WORKFLOW_CANONICALIZATION_ID,),
    "incident.bundle_manifest.v1": (INCIDENT_BUNDLE_MANIFEST_ID,),
    "checkpoint.composite_hash.v1": (CHECKPOINT_COMPOSITE_HASH_ID,),
    "checkpoint.signature.v1": (CHECKPOINT_SIGNATURE_ID,),
    "checkpoint.tsa_imprint.v1": (CHECKPOINT_TSA_IMPRINT_ID,),
    "checkpoint.tsa_chain.v1": (CHECKPOINT_TSA_CHAIN_ID,),
    "checkpoint.scope_state.v1": (
        SCOPE_STATE_SIDECAR_FORMAT_ID,
        SCOPE_STATE_MERKLE_ID,
        CHECKPOINT_COMPOSITE_HASH_ID,
        CHECKPOINT_SIGNATURE_ID,
    ),
    "key.status.completeness.v1": (
        SCOPE_STATE_SIDECAR_FORMAT_ID,
        SCOPE_STATE_MERKLE_ID,
        CHECKPOINT_COMPOSITE_HASH_ID,
        CHECKPOINT_SIGNATURE_ID,
    ),
    "export.scope_faithfulness.v1": (
        EXPORT_MANIFEST_INTEGRITY_ID,
        EXPORT_SCOPE_FAITHFULNESS_ID,
        SCOPE_STATE_MERKLE_ID,
        GOVERNANCE_RECORD_HASH_ID,
        CHECKPOINT_COMPOSITE_HASH_ID,
        CHECKPOINT_SIGNATURE_ID,
    ),
    "permit.decision.v1": (PERMIT_DECISION_ID,),
    "permit.review_transition.v1": (PERMIT_REVIEW_TRANSITION_ID,),
    "permit.revoked.v1": (PERMIT_REVOKED_EVENT_ID,),
    "permit.dispatch_absence_after_revocation.v1": (PERMIT_DISPATCH_ABSENCE_AFTER_REVOCATION_ID,),
    "permit.authority_chain.v1": (PERMIT_AUTHORITY_CHAIN_ID,),
    "authority.revocation_temporal.v1": (AUTHORITY_REVOCATION_TEMPORAL_ID,),
    "authority.root_status_temporal.v1": (AUTHORITY_ROOT_STATUS_TEMPORAL_ID,),
    "authority.root_status_temporal.v2": (AUTHORITY_ROOT_STATUS_TEMPORAL_V2_ID,),
    "authority.edge_revocation.v1": (AUTHORITY_EDGE_REVOCATION_ID,),
    "rail.settlement_reconciled.v1": (RAIL_SETTLEMENT_RECONCILED_ID,),
    "permit.operator_approval.v1": (PERMIT_OPERATOR_APPROVAL_ID,),
    "permit.counter_signature.v1": (PERMIT_COUNTER_SIGNATURE_ID,),
    "permit.co_signature.v1": (PERMIT_CO_SIGNATURE_ID,),
    "permit.co_signature.v2": (
        PERMIT_DECISION_ID,
        PERMIT_CO_SIGNATURE_V2_ID,
    ),
    "permit.co_signature.quorum.v1": (
        PERMIT_DECISION_ID,
        PERMIT_CO_SIGNATURE_V2_ID,
        PERMIT_CO_SIGNATURE_QUORUM_ID,
    ),
    "permit.exact_action.v1": (
        PERMIT_DECISION_ID,
        PERMIT_EXACT_ACTION_ID,
    ),
    "permit.type.v1": (
        PERMIT_DECISION_ID,
        PERMIT_UNIVERSAL_VERIFICATION_ID,
    ),
    "permit.exact_target.v1": (
        PERMIT_DECISION_ID,
        PERMIT_UNIVERSAL_VERIFICATION_ID,
    ),
    "permit.material_request.v1": (
        PERMIT_DECISION_ID,
        PERMIT_UNIVERSAL_VERIFICATION_ID,
    ),
    "permit.valid_at_dispatch.v1": (
        PERMIT_DECISION_ID,
        PERMIT_UNIVERSAL_VERIFICATION_ID,
    ),
    "permit.revocation_at_dispatch.v1": (
        PERMIT_DECISION_ID,
        PERMIT_UNIVERSAL_VERIFICATION_ID,
    ),
    "permit.enforced_at_certified_boundary.v1": (
        PERMIT_DECISION_ID,
        PERMIT_UNIVERSAL_VERIFICATION_ID,
    ),
    "permit.bounded_use.v1": (
        PERMIT_DECISION_ID,
        PERMIT_UNIVERSAL_VERIFICATION_ID,
    ),
    "permit.single_use.v1": (
        PERMIT_DECISION_ID,
        PERMIT_UNIVERSAL_VERIFICATION_ID,
    ),
    "permit.replay_prevented.v1": (
        PERMIT_DECISION_ID,
        PERMIT_UNIVERSAL_VERIFICATION_ID,
    ),
    "permit.idempotency_bound.v1": (
        PERMIT_DECISION_ID,
        PERMIT_UNIVERSAL_VERIFICATION_ID,
    ),
    "provider.receipt_state.v1": (
        PERMIT_UNIVERSAL_VERIFICATION_ID,
        PROVIDER_RECEIPT_STATE_ID,
    ),
    "provider.rejected.v1": (
        PERMIT_UNIVERSAL_VERIFICATION_ID,
        PROVIDER_RECEIPT_STATE_ID,
    ),
    "provider.accepted.v1": (
        PERMIT_UNIVERSAL_VERIFICATION_ID,
        PROVIDER_RECEIPT_STATE_ID,
    ),
    "provider.completed.v1": (
        PERMIT_UNIVERSAL_VERIFICATION_ID,
        PROVIDER_RECEIPT_STATE_ID,
    ),
    "permit.audit_attestation.v1": (PERMIT_AUDIT_ATTESTATION_ID,),
    "permit.operator_approval.v2": (
        PERMIT_OPERATOR_APPROVAL_V2_ID,
        SCOPE_STATE_SIDECAR_FORMAT_ID,
        SCOPE_STATE_MERKLE_ID,
        CHECKPOINT_COMPOSITE_HASH_ID,
        CHECKPOINT_SIGNATURE_ID,
    ),
    "permit.counter_signature.v2": (
        PERMIT_COUNTER_SIGNATURE_V2_ID,
        SCOPE_STATE_SIDECAR_FORMAT_ID,
        SCOPE_STATE_MERKLE_ID,
        CHECKPOINT_COMPOSITE_HASH_ID,
        CHECKPOINT_SIGNATURE_ID,
    ),
    "permit.audit_attestation.v2": (
        PERMIT_AUDIT_ATTESTATION_V2_ID,
        SCOPE_STATE_SIDECAR_FORMAT_ID,
        SCOPE_STATE_MERKLE_ID,
        CHECKPOINT_COMPOSITE_HASH_ID,
        CHECKPOINT_SIGNATURE_ID,
    ),
    "permit.operator_approved.v1": (PERMIT_OPERATOR_APPROVAL_ID,),
    "permit.counter_signed.v1": (PERMIT_COUNTER_SIGNATURE_ID,),
    "permit.audit_attested.v1": (PERMIT_AUDIT_ATTESTATION_ID,),
    "workflow_evidence.sibling_integrity.v1": (WORKFLOW_EVIDENCE_SIBLING_INTEGRITY_ID,),
    "permit.work_authority_manifest.v1": (WORK_AUTHORITY_MANIFEST_ID,),
    "permit.work_child_containment.v1": (
        WORK_CHILD_CONTAINMENT_ID,
        WORK_PAYMENT_AUTHORITY_COMPARATOR_ID,
    ),
    "permit_chain.execution_authorized_at_boundary.v1": (
        WORK_EXECUTION_BOUNDARY_ID,
    ),
    "permit.work_value_conservation.v1": (WORK_VALUE_CONSERVATION_ID,),
}

RELEASED_ARTIFACT_PATHS: dict[str, str] = {
    CLAIM_REGISTRY_ID: "claim_registry/v0.json",
    CLAIM_REGISTRY_V1_ID: "claim_registry/v1.json",
    CLAIM_REGISTRY_V2_ID: "claim_registry/v2.json",
    EXPORT_MANIFEST_INTEGRITY_ID: "semantics/export_manifest/integrity_v1.json",
    EVIDENCE_BUNDLE_SELF_ATTESTING_ID: ("semantics/evidence_bundle/self_attesting_v1.json"),
    QUOTA_RESERVATION_LINKAGE_ID: ("semantics/quota/reservation_linkage_v1.json"),
    BUDGET_PARTITION_LEDGER_ID: "semantics/budget/partition_ledger_v1.json",
    GOVERNANCE_RECORD_HASH_ID: "semantics/governance_chain/record_hash_v1.json",
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID: ("semantics/governance_event/integrity_digest_v1.json"),
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID: (
        "semantics/governance_event/integrity_digest_v2.json"
    ),
    CLOSURE_FORMAT_V1_ID: "semantics/closure/format_v1.json",
    CLOSURE_FORMAT_V2_ID: "semantics/closure/format_v2.json",
    CLOSURE_DIGEST_RULES_ID: "semantics/closure/digest_rules_v1.json",
    PERMIT_BINDING_CANONICAL_REQUEST_ID: ("semantics/permit_binding/canonical_request_v1.json"),
    WORKFLOW_CANONICALIZATION_ID: "semantics/workflow/canonicalization_v1.json",
    WORKFLOW_EVIDENCE_SIBLING_INTEGRITY_ID: (
        "semantics/workflow_evidence/sibling_integrity_v1.json"
    ),
    INCIDENT_BUNDLE_MANIFEST_ID: "semantics/incident/bundle_manifest_v2.json",
    CHECKPOINT_COMPOSITE_HASH_ID: "semantics/checkpoint/composite_hash_v1.json",
    CHECKPOINT_SIGNATURE_ID: "semantics/checkpoint/signature_v1.json",
    CHECKPOINT_TSA_IMPRINT_ID: "semantics/checkpoint/tsa_imprint_v1.json",
    CHECKPOINT_TSA_CHAIN_ID: "semantics/checkpoint/tsa_chain_v1.json",
    SCOPE_STATE_MERKLE_ID: "semantics/scope_state/merkle_v1.json",
    SCOPE_STATE_SIDECAR_FORMAT_ID: "semantics/scope_state/sidecar_format_v1.json",
    EXPORT_SCOPE_FAITHFULNESS_ID: "semantics/export/scope_faithfulness_v1.json",
    PERMIT_DECISION_ID: "semantics/permit/decision_v1.json",
    PERMIT_REVIEW_TRANSITION_ID: "semantics/permit/review_transition_v1.json",
    PERMIT_REVOKED_EVENT_ID: "semantics/permit/revoked_event_v1.json",
    PERMIT_DISPATCH_ABSENCE_AFTER_REVOCATION_ID: (
        "semantics/permit/dispatch_absence_after_revocation_v1.json"
    ),
    PERMIT_AUTHORITY_CHAIN_ID: "semantics/permit/authority_chain_v1.json",
    AUTHORITY_REVOCATION_TEMPORAL_ID: ("semantics/permit/authority_revocation_temporal_v1.json"),
    AUTHORITY_ROOT_STATUS_TEMPORAL_ID: ("semantics/permit/authority_root_status_temporal_v1.json"),
    AUTHORITY_ROOT_STATUS_TEMPORAL_V2_ID: (
        "semantics/permit/authority_root_status_temporal_v2.json"
    ),
    AUTHORITY_EDGE_REVOCATION_ID: ("semantics/permit/authority_edge_revocation_v1.json"),
    RAIL_SETTLEMENT_RECONCILED_ID: ("semantics/rail/settlement_reconciled_v1.json"),
    PERMIT_OPERATOR_APPROVAL_ID: ("semantics/permit/permit.operator_approval.v1.json"),
    PERMIT_COUNTER_SIGNATURE_ID: ("semantics/permit/permit.counter_signature.v1.json"),
    PERMIT_CO_SIGNATURE_ID: ("semantics/permit/permit.co_signature.v1.json"),
    PERMIT_CO_SIGNATURE_V2_ID: "semantics/permit/co_signature_v2.json",
    PERMIT_CO_SIGNATURE_QUORUM_ID: (
        "semantics/permit/co_signature_quorum_v1.json"
    ),
    PERMIT_EXACT_ACTION_ID: "semantics/permit/exact_action_v1.json",
    PERMIT_UNIVERSAL_VERIFICATION_ID: (
        "semantics/permit/universal_verification_v1.json"
    ),
    PROVIDER_RECEIPT_STATE_ID: "semantics/permit/provider_receipt_state_v1.json",
    PERMIT_AUDIT_ATTESTATION_ID: ("semantics/permit/permit.audit_attestation.v1.json"),
    PERMIT_OPERATOR_APPROVAL_V2_ID: ("semantics/permit/permit.operator_approval.v2.json"),
    PERMIT_COUNTER_SIGNATURE_V2_ID: ("semantics/permit/permit.counter_signature.v2.json"),
    PERMIT_AUDIT_ATTESTATION_V2_ID: ("semantics/permit/permit.audit_attestation.v2.json"),
    LEGACY_PROFILE_ID: "semantics/profiles/pre_pinning_default_v0.json",
    AUTHORITY_ENVELOPE_V0_ID: "comparator_registry/v0.json",
    WORK_AUTHORITY_MANIFEST_ID: "semantics/work/authority_manifest_v1.json",
    WORK_CHILD_CONTAINMENT_ID: "semantics/work/child_containment_v1.json",
    WORK_EXECUTION_BOUNDARY_ID: (
        "semantics/work/execution_authorized_at_boundary_v1.json"
    ),
    WORK_VALUE_CONSERVATION_ID: "semantics/work/value_conservation_v1.json",
    WORK_PAYMENT_AUTHORITY_COMPARATOR_ID: (
        "comparator_registry/work-payment-authority-v1.json"
    ),
}

RELEASED_ARTIFACT_HASHES: dict[str, str] = {
    CLAIM_REGISTRY_ID: CLAIM_REGISTRY_HASH,
    CLAIM_REGISTRY_V1_ID: CLAIM_REGISTRY_V1_HASH,
    CLAIM_REGISTRY_V2_ID: CLAIM_REGISTRY_V2_HASH,
    EXPORT_MANIFEST_INTEGRITY_ID: EXPORT_MANIFEST_INTEGRITY_HASH,
    EVIDENCE_BUNDLE_SELF_ATTESTING_ID: EVIDENCE_BUNDLE_SELF_ATTESTING_HASH,
    QUOTA_RESERVATION_LINKAGE_ID: QUOTA_RESERVATION_LINKAGE_HASH,
    BUDGET_PARTITION_LEDGER_ID: BUDGET_PARTITION_LEDGER_HASH,
    GOVERNANCE_RECORD_HASH_ID: GOVERNANCE_RECORD_HASH_HASH,
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID: GOVERNANCE_EVENT_INTEGRITY_DIGEST_HASH,
    GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID: GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_HASH,
    CLOSURE_FORMAT_V1_ID: CLOSURE_FORMAT_V1_HASH,
    CLOSURE_FORMAT_V2_ID: CLOSURE_FORMAT_V2_HASH,
    CLOSURE_DIGEST_RULES_ID: CLOSURE_DIGEST_RULES_HASH,
    PERMIT_BINDING_CANONICAL_REQUEST_ID: PERMIT_BINDING_CANONICAL_REQUEST_HASH,
    WORKFLOW_CANONICALIZATION_ID: WORKFLOW_CANONICALIZATION_HASH,
    WORKFLOW_EVIDENCE_SIBLING_INTEGRITY_ID: WORKFLOW_EVIDENCE_SIBLING_INTEGRITY_HASH,
    INCIDENT_BUNDLE_MANIFEST_ID: INCIDENT_BUNDLE_MANIFEST_HASH,
    CHECKPOINT_COMPOSITE_HASH_ID: CHECKPOINT_COMPOSITE_HASH_HASH,
    CHECKPOINT_SIGNATURE_ID: CHECKPOINT_SIGNATURE_HASH,
    CHECKPOINT_TSA_IMPRINT_ID: CHECKPOINT_TSA_IMPRINT_HASH,
    CHECKPOINT_TSA_CHAIN_ID: CHECKPOINT_TSA_CHAIN_HASH,
    SCOPE_STATE_MERKLE_ID: SCOPE_STATE_MERKLE_HASH,
    SCOPE_STATE_SIDECAR_FORMAT_ID: SCOPE_STATE_SIDECAR_FORMAT_HASH,
    EXPORT_SCOPE_FAITHFULNESS_ID: EXPORT_SCOPE_FAITHFULNESS_HASH,
    PERMIT_DECISION_ID: PERMIT_DECISION_HASH,
    PERMIT_REVIEW_TRANSITION_ID: PERMIT_REVIEW_TRANSITION_HASH,
    PERMIT_REVOKED_EVENT_ID: PERMIT_REVOKED_EVENT_HASH,
    PERMIT_DISPATCH_ABSENCE_AFTER_REVOCATION_ID: (PERMIT_DISPATCH_ABSENCE_AFTER_REVOCATION_HASH),
    PERMIT_AUTHORITY_CHAIN_ID: PERMIT_AUTHORITY_CHAIN_HASH,
    AUTHORITY_REVOCATION_TEMPORAL_ID: AUTHORITY_REVOCATION_TEMPORAL_HASH,
    AUTHORITY_ROOT_STATUS_TEMPORAL_ID: AUTHORITY_ROOT_STATUS_TEMPORAL_HASH,
    AUTHORITY_ROOT_STATUS_TEMPORAL_V2_ID: AUTHORITY_ROOT_STATUS_TEMPORAL_V2_HASH,
    AUTHORITY_EDGE_REVOCATION_ID: AUTHORITY_EDGE_REVOCATION_HASH,
    RAIL_SETTLEMENT_RECONCILED_ID: RAIL_SETTLEMENT_RECONCILED_HASH,
    PERMIT_OPERATOR_APPROVAL_ID: PERMIT_OPERATOR_APPROVAL_HASH,
    PERMIT_COUNTER_SIGNATURE_ID: PERMIT_COUNTER_SIGNATURE_HASH,
    PERMIT_CO_SIGNATURE_ID: PERMIT_CO_SIGNATURE_HASH,
    PERMIT_CO_SIGNATURE_V2_ID: PERMIT_CO_SIGNATURE_V2_HASH,
    PERMIT_CO_SIGNATURE_QUORUM_ID: PERMIT_CO_SIGNATURE_QUORUM_HASH,
    PERMIT_EXACT_ACTION_ID: PERMIT_EXACT_ACTION_HASH,
    PERMIT_UNIVERSAL_VERIFICATION_ID: PERMIT_UNIVERSAL_VERIFICATION_HASH,
    PROVIDER_RECEIPT_STATE_ID: PROVIDER_RECEIPT_STATE_HASH,
    PERMIT_AUDIT_ATTESTATION_ID: PERMIT_AUDIT_ATTESTATION_HASH,
    PERMIT_OPERATOR_APPROVAL_V2_ID: PERMIT_OPERATOR_APPROVAL_V2_HASH,
    PERMIT_COUNTER_SIGNATURE_V2_ID: PERMIT_COUNTER_SIGNATURE_V2_HASH,
    PERMIT_AUDIT_ATTESTATION_V2_ID: PERMIT_AUDIT_ATTESTATION_V2_HASH,
    LEGACY_PROFILE_ID: LEGACY_PROFILE_HASH,
    AUTHORITY_ENVELOPE_V0_ID: AUTHORITY_ENVELOPE_V0_HASH,
    WORK_AUTHORITY_MANIFEST_ID: WORK_AUTHORITY_MANIFEST_HASH,
    WORK_CHILD_CONTAINMENT_ID: WORK_CHILD_CONTAINMENT_HASH,
    WORK_EXECUTION_BOUNDARY_ID: WORK_EXECUTION_BOUNDARY_HASH,
    WORK_VALUE_CONSERVATION_ID: WORK_VALUE_CONSERVATION_HASH,
    WORK_PAYMENT_AUTHORITY_COMPARATOR_ID: WORK_PAYMENT_AUTHORITY_COMPARATOR_HASH,
}


@dataclass(frozen=True)
class SemanticImplementation:
    id: str
    hash: str
    kind: str
    record_hashers: dict[str, RecordHashV1] = field(default_factory=dict)
    closure_verifiers: dict[str, ClosureVerifier] = field(default_factory=dict)
    composite_hash: CompositeHash | None = None
    governance_event_integrity_hash: GovernanceEventIntegrityHash | None = None
    integrity_batch_hash: IntegrityBatchHash | None = None
    authority_envelope_comparators: dict[str, AuthorityEnvelopeComparator] = field(
        default_factory=dict
    )

    @property
    def key(self) -> SemanticsKey:
        return (self.id, self.hash)


@dataclass(frozen=True)
class ResolvedArtifact:
    id: str
    hash: str
    source: str
    status: str = "allowlisted"

    @property
    def key(self) -> SemanticsKey:
        return (self.id, self.hash)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "hash": self.hash,
            "source": self.source,
            "status": self.status,
        }


@dataclass(frozen=True)
class ClaimRequest:
    name: str
    required: bool = True
    minimum_trust_grade: str | None = None


@dataclass(frozen=True)
class SemanticsFailure:
    verdict: str
    reason_code: str
    message: str
    claim_names: tuple[str, ...]
    top_level_error: str | None = None
    diagnostic: str | None = None
    integrity_error: bool = False


@dataclass(frozen=True)
class SemanticsDispatch:
    record_hashers: dict[str, RecordHashV1]
    closure_verifiers: dict[str, ClosureVerifier]
    composite_hash: CompositeHash | None
    # One per integrity-digest recipe the evidence names, by recipe id.
    event_integrity_hashers: dict[str, GovernanceEventIntegrityHash]
    integrity_batch_hash: IntegrityBatchHash | None
    authority_envelope_comparators: dict[str, AuthorityEnvelopeComparator]


@dataclass(frozen=True)
class ResolvedSemantics:
    mode: str
    profile_id: str | None
    profile_hash: str | None
    requested_claims: tuple[ClaimRequest, ...]
    artifacts: dict[str, ResolvedArtifact]
    implementations: dict[SemanticsKey, SemanticImplementation]
    failure: SemanticsFailure | None = None
    diagnostics: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.failure is None

    def required_for(self, name: str) -> bool:
        for request in self.requested_claims:
            if request.name == name:
                return request.required
        return True

    def minimum_trust_grade_for(self, name: str) -> str | None:
        for request in self.requested_claims:
            if request.name == name:
                return request.minimum_trust_grade
        return None

    def requested_names(self) -> set[str]:
        return {request.name for request in self.requested_claims}

    def semantics_for_claim(self, name: str) -> list[dict[str, str | None]]:
        ids = CLAIM_SEMANTICS.get(name, ())
        return [
            {
                "id": semantic_id,
                "hash": (
                    self.artifacts[semantic_id].hash if semantic_id in self.artifacts else None
                ),
            }
            for semantic_id in ids
        ]

    def report_semantics(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "mode": self.mode,
            "profile_id": self.profile_id,
            "profile_hash": self.profile_hash,
        }
        if self.mode == "legacy_unpinned":
            payload["warning"] = LEGACY_PROFILE_WARNING
        pins = [artifact.to_dict() for artifact in self.artifacts.values()]
        if pins:
            payload["pins"] = pins
        return payload

    def dispatch(self) -> SemanticsDispatch:
        record_hashers: dict[str, RecordHashV1] = {}
        closure_verifiers: dict[str, ClosureVerifier] = {}
        composite_hash: CompositeHash | None = None
        event_integrity_hashers: dict[str, GovernanceEventIntegrityHash] = {}
        integrity_batch_hash: IntegrityBatchHash | None = None
        authority_envelope_comparators: dict[str, AuthorityEnvelopeComparator] = {}
        for artifact in self.artifacts.values():
            impl = self.implementations.get(artifact.key)
            if impl is None:
                continue
            record_hashers.update(impl.record_hashers)
            closure_verifiers.update(impl.closure_verifiers)
            if impl.composite_hash is not None:
                composite_hash = impl.composite_hash
            if impl.governance_event_integrity_hash is not None:
                event_integrity_hashers[impl.id] = impl.governance_event_integrity_hash
            if impl.integrity_batch_hash is not None:
                integrity_batch_hash = impl.integrity_batch_hash
            authority_envelope_comparators.update(impl.authority_envelope_comparators)
        return SemanticsDispatch(
            record_hashers=record_hashers,
            closure_verifiers=closure_verifiers,
            composite_hash=composite_hash,
            event_integrity_hashers=event_integrity_hashers,
            integrity_batch_hash=integrity_batch_hash,
            authority_envelope_comparators=authority_envelope_comparators,
        )


def _content_hash(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _product_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _keel_permit_root() -> Path:
    return _product_root() / "keel-permit"


def candidate_registry_paths() -> list[Path]:
    paths: list[Path] = []
    env_path = os.getenv("KEEL_CLAIM_REGISTRY")
    if env_path:
        paths.append(Path(env_path).expanduser())

    package_root = Path(__file__).resolve().parents[1]
    product_root = Path(__file__).resolve().parents[2]
    paths.extend(
        [
            product_root / "keel-permit" / "claim_registry" / "v0.json",
            package_root / ".." / "keel-permit" / "claim_registry" / "v0.json",
        ]
    )
    return paths


def _candidate_local_paths(relative_path: str, *, pack_root: Path | None) -> list[Path]:
    rel = Path(relative_path)
    paths: list[Path] = []
    if pack_root is not None and not rel.is_absolute():
        paths.append(pack_root / rel)
    elif rel.is_absolute():
        paths.append(rel)
    paths.append(_keel_permit_root() / rel)
    return paths


def _read_bundled_claim_registry(
    artifact_id: str,
    declared_hash: str | None = None,
) -> bytes | None:
    candidates: list[str] = []
    if (
        artifact_id == CLAIM_REGISTRY_ID
        and isinstance(declared_hash, str)
        and declared_hash.startswith("sha256:")
    ):
        digest = declared_hash.removeprefix("sha256:")
        candidates.append(f"data/claim_registry/historical/v0-sha256-{digest}.json")
    if artifact_id == CLAIM_REGISTRY_ID:
        candidates.extend(
            [
                "data/claim_registry_v0.json",
                "data/claim_registry/v0.json",
            ]
        )
    elif artifact_id == CLAIM_REGISTRY_V1_ID:
        candidates.append("data/claim_registry/v1.json")
    elif artifact_id == CLAIM_REGISTRY_V2_ID:
        candidates.append("data/claim_registry/v2.json")
    else:
        return None
    for relative_path in candidates:
        try:
            bundled = resources.files("keel_verifier").joinpath(relative_path)
            raw = bundled.read_bytes()
        except Exception:
            continue
        if declared_hash is None or _content_hash(raw) == declared_hash:
            return raw
    return None


def _read_bundled_legacy_profile() -> bytes | None:
    try:
        bundled = resources.files("keel_verifier").joinpath(
            "data/semantics/profiles/pre_pinning_default_v0.json"
        )
        return bundled.read_bytes()
    except Exception:
        return None


def _read_bundled_permit_decision_semantics(
    declared_hash: str | None = None,
) -> bytes | None:
    candidates = ["data/semantics/permit/decision_v1.json"]
    if isinstance(declared_hash, str) and declared_hash.startswith("sha256:"):
        digest = declared_hash.removeprefix("sha256:")
        candidates.append(f"data/semantics/permit/historical/decision_v1-sha256-{digest}.json")
    for relative_path in candidates:
        try:
            bundled = resources.files("keel_verifier").joinpath(relative_path)
            raw = bundled.read_bytes()
        except Exception:
            continue
        if declared_hash is None or _content_hash(raw) == declared_hash:
            return raw
    return None


def _read_bundled_artifact(relative_path: str) -> bytes | None:
    try:
        rel = Path(relative_path)
        if rel.is_absolute() or ".." in rel.parts:
            return None
        bundled = resources.files("keel_verifier").joinpath("data", *rel.parts)
        return bundled.read_bytes()
    except Exception:
        return None


def _resolve_artifact_bytes(
    ref: dict[str, Any],
    *,
    pack_root: Path | None,
) -> tuple[bytes | None, str | None, str | None]:
    content_b64 = ref.get("content_b64")
    path_value = ref.get("path")
    if isinstance(content_b64, str):
        try:
            return base64.b64decode(content_b64, validate=True), "inline content_b64", None
        except Exception as exc:
            return None, None, f"invalid content_b64 for {ref.get('id')!r}: {exc}"

    declared_hash = _reference_hash(ref)
    if isinstance(path_value, str) and path_value:
        errors: list[str] = []
        registry_mismatch: bytes | None = None
        registry_mismatch_source: str | None = None
        sibling_fallback: bytes | None = None
        sibling_fallback_source: str | None = None
        sibling_root = _keel_permit_root()
        for path in _candidate_local_paths(path_value, pack_root=pack_root):
            try:
                if path.exists():
                    raw = path.read_bytes()
                    if ref.get("id") in CLAIM_REGISTRY_VERSIONS:
                        if declared_hash is None or _content_hash(raw) == declared_hash:
                            return raw, str(path), None
                        if registry_mismatch is None:
                            registry_mismatch = raw
                            registry_mismatch_source = str(path)
                        continue
                    if path.is_relative_to(sibling_root):
                        sibling_fallback = raw
                        sibling_fallback_source = str(path)
                        continue
                    return raw, str(path), None
            except OSError as exc:
                errors.append(f"{path}: {exc}")
        if ref.get("id") not in CLAIM_REGISTRY_VERSIONS:
            if ref.get("id") == PERMIT_DECISION_ID:
                bundled = _read_bundled_permit_decision_semantics(declared_hash)
                if bundled is not None:
                    return (
                        bundled,
                        "bundled keel_verifier/data/semantics/permit/decision_v1.json",
                        None,
                    )
            bundled = _read_bundled_artifact(path_value)
            if bundled is not None and (
                declared_hash is None or _content_hash(bundled) == declared_hash
            ):
                return bundled, f"bundled keel_verifier/data/{path_value}", None
            if sibling_fallback is not None and sibling_fallback_source is not None:
                return sibling_fallback, sibling_fallback_source, None
        if ref.get("id") in CLAIM_REGISTRY_VERSIONS:
            bundled = _read_bundled_claim_registry(
                str(ref.get("id")),
                declared_hash,
            )
            if bundled is not None:
                return bundled, "bundled keel_verifier/data/claim_registry", None
            if registry_mismatch is not None and registry_mismatch_source is not None:
                return registry_mismatch, registry_mismatch_source, None
        if ref.get("id") == LEGACY_PROFILE_ID:
            bundled = _read_bundled_legacy_profile()
            if bundled is not None:
                return (
                    bundled,
                    "bundled keel_verifier/data/semantics/profiles/pre_pinning_default_v0.json",
                    None,
                )
        bundled = _read_bundled_artifact(path_value)
        if bundled is not None:
            return bundled, f"bundled keel_verifier/data/{path_value}", None
        details = "; ".join(errors)
        suffix = f" ({details})" if details else ""
        return None, None, f"could not resolve path {path_value!r}{suffix}"

    return None, None, "artifact reference must include content_b64 or path"


def _parse_json_bytes(data: bytes, *, source: str) -> dict[str, Any] | None:
    payload = json.loads(data.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{source} top-level JSON must be an object")
    return payload


def _reference_id(ref: dict[str, Any]) -> str | None:
    value = ref.get("id")
    return value if isinstance(value, str) and value else None


def _reference_hash(ref: dict[str, Any]) -> str | None:
    value = ref.get("hash")
    return value if isinstance(value, str) and value else None


def _validate_artifact_identity(
    *,
    artifact_id: str,
    payload: dict[str, Any],
) -> None:
    parsed_id = payload.get("id")
    if isinstance(parsed_id, str) and parsed_id != artifact_id:
        raise ValueError(
            f"artifact id mismatch: reference id {artifact_id!r}, JSON id {parsed_id!r}"
        )
    expected_registry_version = CLAIM_REGISTRY_VERSIONS.get(artifact_id)
    if (
        expected_registry_version is not None
        and payload.get("version") != expected_registry_version
    ):
        raise ValueError(
            f"claim registry version {payload.get('version')!r}, expected "
            f"{expected_registry_version!r}"
        )
    if artifact_id == AUTHORITY_ENVELOPE_V0_ID and payload.get("version") != artifact_id:
        raise ValueError(
            f"comparator registry version {payload.get('version')!r}, expected {artifact_id!r}"
        )


def _resolve_reference(
    ref: dict[str, Any],
    *,
    pack_root: Path | None,
    source_label: str,
) -> tuple[ResolvedArtifact | None, dict[str, Any] | None, SemanticsFailure | None]:
    artifact_id = _reference_id(ref)
    declared_hash = _reference_hash(ref)
    if artifact_id is None or declared_hash is None:
        return (
            None,
            None,
            SemanticsFailure(
                verdict="insufficient_evidence",
                reason_code="SEMANTIC_PIN_UNRESOLVED",
                message=f"{source_label} must include id and hash",
                claim_names=(),
            ),
        )

    raw, raw_source, error = _resolve_artifact_bytes(ref, pack_root=pack_root)
    if raw is None or raw_source is None:
        return (
            None,
            None,
            SemanticsFailure(
                verdict="insufficient_evidence",
                reason_code="SEMANTIC_PIN_UNRESOLVED",
                message=f"{artifact_id} unresolved: {error}",
                claim_names=(),
            ),
        )

    actual_hash = _content_hash(raw)
    if actual_hash != declared_hash:
        message = f"{artifact_id} hash mismatch: declared={declared_hash} actual={actual_hash}"
        return (
            ResolvedArtifact(
                id=artifact_id,
                hash=declared_hash,
                source=source_label,
                status="hash_mismatch",
            ),
            None,
            SemanticsFailure(
                verdict="insufficient_evidence",
                reason_code="SEMANTIC_PIN_HASH_MISMATCH",
                message=message,
                claim_names=(),
                top_level_error=message,
                diagnostic=message,
                integrity_error=True,
            ),
        )

    try:
        payload = _parse_json_bytes(raw, source=raw_source)
        assert payload is not None
        _validate_artifact_identity(artifact_id=artifact_id, payload=payload)
    except Exception as exc:
        return (
            ResolvedArtifact(
                id=artifact_id,
                hash=declared_hash,
                source=source_label,
                status="unresolved",
            ),
            None,
            SemanticsFailure(
                verdict="insufficient_evidence",
                reason_code="SEMANTIC_PIN_UNRESOLVED",
                message=f"{artifact_id} could not be parsed: {exc}",
                claim_names=(),
            ),
        )

    return (
        ResolvedArtifact(id=artifact_id, hash=declared_hash, source=source_label),
        payload,
        None,
    )


def _allowlist_lookup(
    artifact: ResolvedArtifact,
    *,
    allowlist: dict[SemanticsKey, SemanticImplementation],
) -> SemanticsFailure | None:
    if artifact.key not in allowlist:
        return SemanticsFailure(
            verdict="unverifiable_scope",
            reason_code="SEMANTIC_PIN_NOT_ALLOWLISTED",
            message=f"{artifact.id} with hash {artifact.hash} is not allowlisted",
            claim_names=(),
        )
    return None


def _registry_claim_names(
    *,
    registry_id: str,
    registry_payload: dict[str, Any],
) -> set[str]:
    names = {
        item.get("name")
        for item in registry_payload.get("claims", [])
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }
    if registry_id != CLAIM_REGISTRY_V2_ID:
        return names
    extension = registry_payload.get("extends")
    if not isinstance(extension, dict):
        raise ValueError("verifier-claims.v2 is missing its pinned base")
    expected_base_hash = CLAIM_REGISTRY_V1_HASH.removeprefix("sha256:")
    if (
        extension.get("artifact_id") != CLAIM_REGISTRY_V1_ID
        or extension.get("version") != CLAIM_REGISTRY_V1_VERSION
        or extension.get("sha256") != expected_base_hash
    ):
        raise ValueError("verifier-claims.v2 has an unsupported pinned base")
    base_raw = _read_bundled_claim_registry(
        CLAIM_REGISTRY_V1_ID,
        CLAIM_REGISTRY_V1_HASH,
    )
    if base_raw is None:
        raise ValueError("verifier-claims.v2 pinned base is unavailable")
    base_payload = _parse_json_bytes(base_raw, source="bundled claim registry v1")
    assert base_payload is not None
    base_names = {
        item.get("name")
        for item in base_payload.get("claims", [])
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }
    duplicates = sorted(base_names.intersection(names))
    if duplicates:
        raise ValueError(f"verifier-claims.v2 duplicates base claims: {duplicates}")
    return base_names | names


def _claim_requests_from_claim_set(
    claim_set: dict[str, Any],
    *,
    registry_payload: dict[str, Any],
) -> tuple[ClaimRequest, ...]:
    registry_id = (
        claim_set.get("registry", {}).get("id")
        if isinstance(claim_set.get("registry"), dict)
        else None
    )
    expected_version = CLAIM_REGISTRY_VERSIONS.get(str(registry_id or ""))
    if expected_version is None:
        raise ValueError(f"unsupported claim registry id {registry_id!r}")
    if claim_set.get("version") != expected_version:
        raise ValueError(f"claim_set.version must be {expected_version!r}")
    if registry_payload.get("version") != expected_version:
        raise ValueError(
            f"resolved claim registry version must be {expected_version!r}"
        )
    claims_raw = claim_set.get("claims")
    if not isinstance(claims_raw, list) or not claims_raw:
        raise ValueError("claim_set.claims must be a non-empty array")

    registry_claims = _registry_claim_names(
        registry_id=str(registry_id),
        registry_payload=registry_payload,
    )
    requests: list[ClaimRequest] = []
    for index, item in enumerate(claims_raw):
        if not isinstance(item, dict):
            raise ValueError(f"claim_set.claims[{index}] must be an object")
        name = item.get("name")
        required = item.get("required")
        minimum_trust_grade = item.get("minimum_trust_grade")
        if not isinstance(name, str) or not name:
            raise ValueError(f"claim_set.claims[{index}].name must be a string")
        if not isinstance(required, bool):
            raise ValueError(f"claim_set.claims[{index}].required must be a boolean")
        if minimum_trust_grade is not None and not isinstance(
            minimum_trust_grade,
            str,
        ):
            raise ValueError(f"claim_set.claims[{index}].minimum_trust_grade must be a string")
        if name not in registry_claims:
            raise ValueError(f"claim {name!r} is not in the resolved registry")
        requests.append(
            ClaimRequest(
                name=name,
                required=required,
                minimum_trust_grade=minimum_trust_grade,
            )
        )
    return tuple(requests)


def _legacy_profile_ref() -> dict[str, str]:
    return {
        "id": LEGACY_PROFILE_ID,
        "hash": LEGACY_PROFILE_HASH,
        "path": RELEASED_ARTIFACT_PATHS[LEGACY_PROFILE_ID],
    }


def _all_known_claim_requests() -> tuple[ClaimRequest, ...]:
    return tuple(ClaimRequest(name=name, required=True) for name in CLAIM_SEMANTICS)


def _with_failure_claims(
    failure: SemanticsFailure,
    *,
    claim_names: tuple[str, ...],
) -> SemanticsFailure:
    return SemanticsFailure(
        verdict=failure.verdict,
        reason_code=failure.reason_code,
        message=failure.message,
        claim_names=claim_names,
        top_level_error=failure.top_level_error,
        diagnostic=failure.diagnostic,
        integrity_error=failure.integrity_error,
    )


def resolve_legacy_semantics(
    *,
    allowlist: dict[SemanticsKey, SemanticImplementation],
) -> ResolvedSemantics:
    profile_artifact, profile_payload, failure = _resolve_reference(
        _legacy_profile_ref(),
        pack_root=None,
        source_label="legacy profile keel.pre_pinning_default.v0",
    )
    artifacts: dict[str, ResolvedArtifact] = {}
    if profile_artifact is not None:
        artifacts[profile_artifact.id] = profile_artifact
    if failure is not None or profile_payload is None:
        failure = failure or SemanticsFailure(
            verdict="insufficient_evidence",
            reason_code="SEMANTIC_PROFILE_UNRESOLVED",
            message="legacy semantic profile could not be resolved",
            claim_names=tuple(CLAIM_SEMANTICS),
        )
        return ResolvedSemantics(
            mode="legacy_unpinned",
            profile_id=LEGACY_PROFILE_ID,
            profile_hash=LEGACY_PROFILE_HASH,
            requested_claims=_all_known_claim_requests(),
            artifacts=artifacts,
            implementations=allowlist,
            failure=_with_failure_claims(failure, claim_names=tuple(CLAIM_SEMANTICS)),
        )
    failure = _allowlist_lookup(profile_artifact, allowlist=allowlist)
    if failure is not None:
        return ResolvedSemantics(
            mode="legacy_unpinned",
            profile_id=LEGACY_PROFILE_ID,
            profile_hash=LEGACY_PROFILE_HASH,
            requested_claims=_all_known_claim_requests(),
            artifacts=artifacts,
            implementations=allowlist,
            failure=_with_failure_claims(failure, claim_names=tuple(CLAIM_SEMANTICS)),
        )

    body = profile_payload.get("body")
    components = body.get("components") if isinstance(body, dict) else None
    if not isinstance(components, list):
        failure = SemanticsFailure(
            verdict="insufficient_evidence",
            reason_code="SEMANTIC_PROFILE_UNRESOLVED",
            message="legacy semantic profile has no component list",
            claim_names=tuple(CLAIM_SEMANTICS),
        )
        return ResolvedSemantics(
            mode="legacy_unpinned",
            profile_id=LEGACY_PROFILE_ID,
            profile_hash=LEGACY_PROFILE_HASH,
            requested_claims=_all_known_claim_requests(),
            artifacts=artifacts,
            implementations=allowlist,
            failure=failure,
        )

    for index, component in enumerate(components):
        if not isinstance(component, dict):
            continue
        component_id = _reference_id(component)
        component_hash = _reference_hash(component)
        if component_id is None or component_hash is None:
            failure = SemanticsFailure(
                verdict="insufficient_evidence",
                reason_code="SEMANTIC_PROFILE_UNRESOLVED",
                message=f"legacy profile component {index} has no id/hash",
                claim_names=tuple(CLAIM_SEMANTICS),
            )
            return ResolvedSemantics(
                mode="legacy_unpinned",
                profile_id=LEGACY_PROFILE_ID,
                profile_hash=LEGACY_PROFILE_HASH,
                requested_claims=_all_known_claim_requests(),
                artifacts=artifacts,
                implementations=allowlist,
                failure=failure,
            )
        artifact = ResolvedArtifact(
            id=component_id,
            hash=component_hash,
            source=f"legacy profile components[{index}]",
        )
        failure = _allowlist_lookup(artifact, allowlist=allowlist)
        if failure is not None:
            return ResolvedSemantics(
                mode="legacy_unpinned",
                profile_id=LEGACY_PROFILE_ID,
                profile_hash=LEGACY_PROFILE_HASH,
                requested_claims=_all_known_claim_requests(),
                artifacts=artifacts,
                implementations=allowlist,
                failure=_with_failure_claims(
                    failure,
                    claim_names=tuple(CLAIM_SEMANTICS),
                ),
            )
        artifacts[component_id] = artifact

    return ResolvedSemantics(
        mode="legacy_unpinned",
        profile_id=LEGACY_PROFILE_ID,
        profile_hash=LEGACY_PROFILE_HASH,
        requested_claims=_all_known_claim_requests(),
        artifacts=artifacts,
        implementations=allowlist,
    )


def _pinned_semantic_ids(claim_name: str, declared: Mapping[str, Any]) -> list[str]:
    """The artifacts to resolve for a claim: each one it needs, or its published successor.

    A pack that pins both versions of one gets both. A pack that pins neither is
    told that the first is missing.
    """
    ids: list[str] = []
    for semantic_id in CLAIM_SEMANTICS[claim_name]:
        versions = (semantic_id, *SEMANTIC_SUCCESSORS.get(semantic_id, ()))
        ids += [item for item in versions if item in declared] or [semantic_id]
    return ids


def resolve_pack_semantics(
    pack: dict[str, Any],
    *,
    pack_root: Path | None,
    default_claim_names: tuple[str, ...],
    allowlist: dict[SemanticsKey, SemanticImplementation],
) -> ResolvedSemantics:
    claim_set = pack.get("claim_set")
    semantics_pins = pack.get("semantics_pins")
    if claim_set is None and semantics_pins is None:
        return resolve_legacy_semantics(allowlist=allowlist)

    fallback_claims = default_claim_names or tuple(CLAIM_SEMANTICS)
    artifacts: dict[str, ResolvedArtifact] = {}
    requests: tuple[ClaimRequest, ...] = tuple(
        ClaimRequest(name=name, required=True) for name in fallback_claims
    )

    if not isinstance(claim_set, dict):
        failure = SemanticsFailure(
            verdict="insufficient_evidence",
            reason_code="CLAIM_REGISTRY_UNRESOLVED",
            message="pinned pack is missing claim_set",
            claim_names=fallback_claims,
        )
        return ResolvedSemantics(
            mode="pinned",
            profile_id=None,
            profile_hash=None,
            requested_claims=requests,
            artifacts=artifacts,
            implementations=allowlist,
            failure=failure,
        )
    if not isinstance(semantics_pins, dict):
        claim_names = (
            tuple(
                item.get("name")
                for item in claim_set.get("claims", [])
                if isinstance(item, dict) and isinstance(item.get("name"), str)
            )
            or fallback_claims
        )
        requests = tuple(ClaimRequest(name=name, required=True) for name in claim_names)
        failure = SemanticsFailure(
            verdict="insufficient_evidence",
            reason_code="SEMANTIC_PIN_MISSING",
            message="pinned pack is missing semantics_pins",
            claim_names=claim_names,
        )
        return ResolvedSemantics(
            mode="pinned",
            profile_id=None,
            profile_hash=None,
            requested_claims=requests,
            artifacts=artifacts,
            implementations=allowlist,
            failure=failure,
        )

    registry_ref = claim_set.get("registry")
    if not isinstance(registry_ref, dict):
        failure = SemanticsFailure(
            verdict="insufficient_evidence",
            reason_code="CLAIM_REGISTRY_UNRESOLVED",
            message="claim_set.registry is missing",
            claim_names=fallback_claims,
        )
        return ResolvedSemantics(
            mode="pinned",
            profile_id=None,
            profile_hash=None,
            requested_claims=requests,
            artifacts=artifacts,
            implementations=allowlist,
            failure=failure,
        )

    registry_artifact, registry_payload, failure = _resolve_reference(
        registry_ref,
        pack_root=pack_root,
        source_label="claim_set.registry",
    )
    if registry_artifact is not None:
        artifacts[registry_artifact.id] = registry_artifact
    if failure is not None or registry_payload is None:
        failure = failure or SemanticsFailure(
            verdict="insufficient_evidence",
            reason_code="CLAIM_REGISTRY_UNRESOLVED",
            message="claim registry could not be resolved",
            claim_names=fallback_claims,
        )
        return ResolvedSemantics(
            mode="pinned",
            profile_id=None,
            profile_hash=None,
            requested_claims=requests,
            artifacts=artifacts,
            implementations=allowlist,
            failure=_with_failure_claims(failure, claim_names=fallback_claims),
            diagnostics=tuple([failure.diagnostic] if failure.diagnostic else []),
        )
    failure = _allowlist_lookup(registry_artifact, allowlist=allowlist)
    if failure is not None:
        return ResolvedSemantics(
            mode="pinned",
            profile_id=None,
            profile_hash=None,
            requested_claims=requests,
            artifacts=artifacts,
            implementations=allowlist,
            failure=_with_failure_claims(failure, claim_names=fallback_claims),
        )

    try:
        requests = _claim_requests_from_claim_set(
            claim_set,
            registry_payload=registry_payload,
        )
    except ValueError as exc:
        failure = SemanticsFailure(
            verdict="insufficient_evidence",
            reason_code="CLAIM_REGISTRY_UNRESOLVED",
            message=str(exc),
            claim_names=fallback_claims,
        )
        return ResolvedSemantics(
            mode="pinned",
            profile_id=None,
            profile_hash=None,
            requested_claims=requests,
            artifacts=artifacts,
            implementations=allowlist,
            failure=failure,
        )

    requested_claim_names = tuple(request.name for request in requests)
    if semantics_pins.get("version") != SEMANTICS_PINS_VERSION:
        failure = SemanticsFailure(
            verdict="insufficient_evidence",
            reason_code="SEMANTIC_PIN_UNRESOLVED",
            message=f"semantics_pins.version must be {SEMANTICS_PINS_VERSION!r}",
            claim_names=requested_claim_names,
        )
        return ResolvedSemantics(
            mode="pinned",
            profile_id=None,
            profile_hash=None,
            requested_claims=requests,
            artifacts=artifacts,
            implementations=allowlist,
            failure=failure,
        )
    if semantics_pins.get("mode") != "pinned":
        failure = SemanticsFailure(
            verdict="insufficient_evidence",
            reason_code="SEMANTIC_PIN_UNRESOLVED",
            message="semantics_pins.mode must be 'pinned'",
            claim_names=requested_claim_names,
        )
        return ResolvedSemantics(
            mode="pinned",
            profile_id=None,
            profile_hash=None,
            requested_claims=requests,
            artifacts=artifacts,
            implementations=allowlist,
            failure=failure,
        )

    declared_refs: dict[str, dict[str, Any]] = {}
    profile_id: str | None = None
    profile_hash: str | None = None
    profile_ref = semantics_pins.get("profile")
    if isinstance(profile_ref, dict):
        profile_artifact, profile_payload, failure = _resolve_reference(
            profile_ref,
            pack_root=pack_root,
            source_label="semantics_pins.profile",
        )
        if profile_artifact is not None:
            artifacts[profile_artifact.id] = profile_artifact
            profile_id = profile_artifact.id
            profile_hash = profile_artifact.hash
        if failure is not None or profile_payload is None:
            failure = failure or SemanticsFailure(
                verdict="insufficient_evidence",
                reason_code="SEMANTIC_PROFILE_UNRESOLVED",
                message="semantic profile could not be resolved",
                claim_names=requested_claim_names,
            )
            return ResolvedSemantics(
                mode="pinned",
                profile_id=profile_id,
                profile_hash=profile_hash,
                requested_claims=requests,
                artifacts=artifacts,
                implementations=allowlist,
                failure=_with_failure_claims(
                    failure,
                    claim_names=requested_claim_names,
                ),
                diagnostics=tuple([failure.diagnostic] if failure.diagnostic else []),
            )
        failure = _allowlist_lookup(profile_artifact, allowlist=allowlist)
        if failure is not None:
            return ResolvedSemantics(
                mode="pinned",
                profile_id=profile_id,
                profile_hash=profile_hash,
                requested_claims=requests,
                artifacts=artifacts,
                implementations=allowlist,
                failure=_with_failure_claims(
                    failure,
                    claim_names=requested_claim_names,
                ),
            )
        body = profile_payload.get("body")
        components = body.get("components") if isinstance(body, dict) else None
        if isinstance(components, list):
            for index, component in enumerate(components):
                if isinstance(component, dict) and isinstance(component.get("id"), str):
                    declared_refs.setdefault(
                        component["id"],
                        {**component, "_source_label": f"profile components[{index}]"},
                    )

    artifacts_raw = semantics_pins.get("artifacts")
    if not isinstance(artifacts_raw, list):
        artifacts_raw = []
    for index, ref in enumerate(artifacts_raw):
        if isinstance(ref, dict) and isinstance(ref.get("id"), str):
            declared_refs[ref["id"]] = {
                **ref,
                "_source_label": f"semantics_pins.artifacts[{index}]",
            }

    for claim_name in requested_claim_names:
        if claim_name not in CLAIM_SEMANTICS:
            failure = SemanticsFailure(
                verdict="unverifiable_scope",
                reason_code="SEMANTIC_PIN_NOT_ALLOWLISTED",
                message=f"no verifier semantic mapping for claim {claim_name!r}",
                claim_names=(claim_name,),
            )
            return ResolvedSemantics(
                mode="pinned",
                profile_id=profile_id,
                profile_hash=profile_hash,
                requested_claims=requests,
                artifacts=artifacts,
                implementations=allowlist,
                failure=failure,
            )
        for semantic_id in _pinned_semantic_ids(claim_name, declared_refs):
            if semantic_id in artifacts:
                continue
            ref = declared_refs.get(semantic_id)
            if ref is None:
                failure = SemanticsFailure(
                    verdict="insufficient_evidence",
                    reason_code="SEMANTIC_PIN_MISSING",
                    message=f"required semantic pin missing: {semantic_id}",
                    claim_names=(claim_name,),
                )
                return ResolvedSemantics(
                    mode="pinned",
                    profile_id=profile_id,
                    profile_hash=profile_hash,
                    requested_claims=requests,
                    artifacts=artifacts,
                    implementations=allowlist,
                    failure=failure,
                )
            source_label = str(ref.get("_source_label") or f"semantics[{semantic_id}]")
            artifact, _payload, failure = _resolve_reference(
                ref,
                pack_root=pack_root,
                source_label=source_label,
            )
            if artifact is not None:
                artifacts[artifact.id] = artifact
            if failure is not None or artifact is None:
                failure = failure or SemanticsFailure(
                    verdict="insufficient_evidence",
                    reason_code="SEMANTIC_PIN_UNRESOLVED",
                    message=f"required semantic pin unresolved: {semantic_id}",
                    claim_names=(claim_name,),
                )
                return ResolvedSemantics(
                    mode="pinned",
                    profile_id=profile_id,
                    profile_hash=profile_hash,
                    requested_claims=requests,
                    artifacts=artifacts,
                    implementations=allowlist,
                    failure=_with_failure_claims(failure, claim_names=(claim_name,)),
                    diagnostics=tuple([failure.diagnostic] if failure.diagnostic else []),
                )
            failure = _allowlist_lookup(artifact, allowlist=allowlist)
            if failure is not None:
                return ResolvedSemantics(
                    mode="pinned",
                    profile_id=profile_id,
                    profile_hash=profile_hash,
                    requested_claims=requests,
                    artifacts=artifacts,
                    implementations=allowlist,
                    failure=_with_failure_claims(failure, claim_names=(claim_name,)),
                )

    return ResolvedSemantics(
        mode="pinned",
        profile_id=profile_id,
        profile_hash=profile_hash,
        requested_claims=requests,
        artifacts=artifacts,
        implementations=allowlist,
    )


def make_permanent_allowlist(
    *,
    record_hash_v1: RecordHashV1,
    closure_v1: ClosureVerifier,
    closure_v2: ClosureVerifier,
    composite_hash: CompositeHash,
    governance_event_integrity_hash: GovernanceEventIntegrityHash,
    governance_event_integrity_hash_v2: GovernanceEventIntegrityHash,
    integrity_batch_hash: IntegrityBatchHash,
    authority_envelope_v0: AuthorityEnvelopeComparator,
) -> dict[SemanticsKey, SemanticImplementation]:
    entries = [
        SemanticImplementation(
            CLAIM_REGISTRY_ID,
            CLAIM_REGISTRY_HASH,
            "claim_registry",
        ),
        SemanticImplementation(
            CLAIM_REGISTRY_V1_ID,
            CLAIM_REGISTRY_V1_HASH,
            "claim_registry",
        ),
        SemanticImplementation(
            CLAIM_REGISTRY_V2_ID,
            CLAIM_REGISTRY_V2_HASH,
            "claim_registry",
        ),
        *(
            SemanticImplementation(
                CLAIM_REGISTRY_ID,
                historical_hash,
                "claim_registry",
            )
            for historical_hash in CLAIM_REGISTRY_HISTORICAL_HASHES
        ),
        SemanticImplementation(
            EXPORT_MANIFEST_INTEGRITY_ID,
            EXPORT_MANIFEST_INTEGRITY_HASH,
            "export_manifest_integrity",
        ),
        SemanticImplementation(
            EVIDENCE_BUNDLE_SELF_ATTESTING_ID,
            EVIDENCE_BUNDLE_SELF_ATTESTING_HASH,
            "evidence_bundle_self_attesting",
        ),
        SemanticImplementation(
            QUOTA_RESERVATION_LINKAGE_ID,
            QUOTA_RESERVATION_LINKAGE_HASH,
            "quota_reservation_linkage",
        ),
        SemanticImplementation(
            BUDGET_PARTITION_LEDGER_ID,
            BUDGET_PARTITION_LEDGER_HASH,
            "budget_partition_ledger",
        ),
        SemanticImplementation(
            GOVERNANCE_RECORD_HASH_ID,
            GOVERNANCE_RECORD_HASH_HASH,
            "governance_chain_record_hash",
            record_hashers={"v1": record_hash_v1},
        ),
        SemanticImplementation(
            GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID,
            GOVERNANCE_EVENT_INTEGRITY_DIGEST_HASH,
            "governance_event_integrity_digest",
            governance_event_integrity_hash=governance_event_integrity_hash,
            integrity_batch_hash=integrity_batch_hash,
        ),
        SemanticImplementation(
            GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID,
            GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_HASH,
            "governance_event_integrity_digest",
            governance_event_integrity_hash=governance_event_integrity_hash_v2,
            integrity_batch_hash=integrity_batch_hash,
        ),
        SemanticImplementation(
            CLOSURE_FORMAT_V1_ID,
            CLOSURE_FORMAT_V1_HASH,
            "closure_format",
            closure_verifiers={"closure_v1": closure_v1},
        ),
        SemanticImplementation(
            CLOSURE_FORMAT_V2_ID,
            CLOSURE_FORMAT_V2_HASH,
            "closure_format",
            closure_verifiers={"closure_v2": closure_v2, "closure_v3": closure_v2},
        ),
        SemanticImplementation(
            CLOSURE_DIGEST_RULES_ID,
            CLOSURE_DIGEST_RULES_HASH,
            "closure_digest_rules",
        ),
        SemanticImplementation(
            PERMIT_BINDING_CANONICAL_REQUEST_ID,
            PERMIT_BINDING_CANONICAL_REQUEST_HASH,
            "permit_binding_canonical_request",
        ),
        SemanticImplementation(
            WORKFLOW_CANONICALIZATION_ID,
            WORKFLOW_CANONICALIZATION_HASH,
            "workflow_canonicalization",
        ),
        SemanticImplementation(
            WORKFLOW_EVIDENCE_SIBLING_INTEGRITY_ID,
            WORKFLOW_EVIDENCE_SIBLING_INTEGRITY_HASH,
            "workflow_evidence_sibling_integrity",
        ),
        SemanticImplementation(
            INCIDENT_BUNDLE_MANIFEST_ID,
            INCIDENT_BUNDLE_MANIFEST_HASH,
            "incident_bundle_manifest",
        ),
        SemanticImplementation(
            CHECKPOINT_COMPOSITE_HASH_ID,
            CHECKPOINT_COMPOSITE_HASH_HASH,
            "checkpoint_composite_hash",
            composite_hash=composite_hash,
        ),
        SemanticImplementation(
            CHECKPOINT_SIGNATURE_ID,
            CHECKPOINT_SIGNATURE_HASH,
            "checkpoint_signature",
        ),
        SemanticImplementation(
            CHECKPOINT_TSA_IMPRINT_ID,
            CHECKPOINT_TSA_IMPRINT_HASH,
            "checkpoint_tsa_imprint",
        ),
        SemanticImplementation(
            CHECKPOINT_TSA_CHAIN_ID,
            CHECKPOINT_TSA_CHAIN_HASH,
            "checkpoint_tsa_chain",
        ),
        SemanticImplementation(
            SCOPE_STATE_MERKLE_ID,
            SCOPE_STATE_MERKLE_HASH,
            "scope_state_merkle",
        ),
        SemanticImplementation(
            SCOPE_STATE_MERKLE_ID,
            SCOPE_STATE_MERKLE_SOURCE_HASH,
            "scope_state_merkle",
        ),
        SemanticImplementation(
            SCOPE_STATE_SIDECAR_FORMAT_ID,
            SCOPE_STATE_SIDECAR_FORMAT_HASH,
            "scope_state_sidecar_format",
        ),
        SemanticImplementation(
            SCOPE_STATE_SIDECAR_FORMAT_ID,
            SCOPE_STATE_SIDECAR_FORMAT_SOURCE_HASH,
            "scope_state_sidecar_format",
        ),
        SemanticImplementation(
            EXPORT_SCOPE_FAITHFULNESS_ID,
            EXPORT_SCOPE_FAITHFULNESS_HASH,
            "export_scope_faithfulness",
        ),
        SemanticImplementation(
            EXPORT_SCOPE_FAITHFULNESS_ID,
            EXPORT_SCOPE_FAITHFULNESS_SOURCE_HASH,
            "export_scope_faithfulness",
        ),
        SemanticImplementation(
            PERMIT_DECISION_ID,
            PERMIT_DECISION_HASH,
            "permit_decision",
        ),
        SemanticImplementation(
            PERMIT_DECISION_ID,
            PERMIT_DECISION_V3321_HASH,
            "permit_decision",
        ),
        SemanticImplementation(
            PERMIT_DECISION_ID,
            PERMIT_DECISION_V33_HASH,
            "permit_decision",
        ),
        SemanticImplementation(
            PERMIT_DECISION_ID,
            PERMIT_DECISION_PREVIOUS_HASH,
            "permit_decision",
        ),
        SemanticImplementation(
            PERMIT_DECISION_ID,
            PERMIT_DECISION_V31_HASH,
            "permit_decision",
        ),
        SemanticImplementation(
            PERMIT_DECISION_ID,
            PERMIT_DECISION_LEGACY_HASH,
            "permit_decision",
        ),
        SemanticImplementation(
            PERMIT_REVIEW_TRANSITION_ID,
            PERMIT_REVIEW_TRANSITION_HASH,
            "permit_review_transition",
        ),
        SemanticImplementation(
            PERMIT_REVOKED_EVENT_ID,
            PERMIT_REVOKED_EVENT_HASH,
            "permit_revoked_event",
        ),
        SemanticImplementation(
            PERMIT_DISPATCH_ABSENCE_AFTER_REVOCATION_ID,
            PERMIT_DISPATCH_ABSENCE_AFTER_REVOCATION_HASH,
            "permit_dispatch_absence_after_revocation",
        ),
        SemanticImplementation(
            PERMIT_AUTHORITY_CHAIN_ID,
            PERMIT_AUTHORITY_CHAIN_HASH,
            "permit_authority_chain",
        ),
        SemanticImplementation(
            AUTHORITY_REVOCATION_TEMPORAL_ID,
            AUTHORITY_REVOCATION_TEMPORAL_HASH,
            "authority_revocation_temporal",
        ),
        SemanticImplementation(
            AUTHORITY_ROOT_STATUS_TEMPORAL_ID,
            AUTHORITY_ROOT_STATUS_TEMPORAL_HASH,
            "authority_root_status_temporal",
        ),
        SemanticImplementation(
            AUTHORITY_ROOT_STATUS_TEMPORAL_V2_ID,
            AUTHORITY_ROOT_STATUS_TEMPORAL_V2_HASH,
            "authority_root_status_temporal",
        ),
        SemanticImplementation(
            AUTHORITY_EDGE_REVOCATION_ID,
            AUTHORITY_EDGE_REVOCATION_HASH,
            "authority_edge_revocation",
        ),
        SemanticImplementation(
            RAIL_SETTLEMENT_RECONCILED_ID,
            RAIL_SETTLEMENT_RECONCILED_HASH,
            "rail_settlement_reconciled",
        ),
        SemanticImplementation(
            PERMIT_OPERATOR_APPROVAL_ID,
            PERMIT_OPERATOR_APPROVAL_HASH,
            "permit_operator_approval",
        ),
        SemanticImplementation(
            PERMIT_COUNTER_SIGNATURE_ID,
            PERMIT_COUNTER_SIGNATURE_HASH,
            "permit_counter_signature",
        ),
        SemanticImplementation(
            PERMIT_CO_SIGNATURE_ID,
            PERMIT_CO_SIGNATURE_HASH,
            "permit_co_signature_recipe",
        ),
        SemanticImplementation(
            PERMIT_CO_SIGNATURE_V2_ID,
            PERMIT_CO_SIGNATURE_V2_HASH,
            "permit_co_signature_recipe",
        ),
        SemanticImplementation(
            PERMIT_CO_SIGNATURE_QUORUM_ID,
            PERMIT_CO_SIGNATURE_QUORUM_HASH,
            "permit_co_signature_quorum",
        ),
        SemanticImplementation(
            PERMIT_EXACT_ACTION_ID,
            PERMIT_EXACT_ACTION_HASH,
            "permit_exact_action",
        ),
        SemanticImplementation(
            PERMIT_UNIVERSAL_VERIFICATION_ID,
            PERMIT_UNIVERSAL_VERIFICATION_HASH,
            "permit_universal_verification",
        ),
        SemanticImplementation(
            PROVIDER_RECEIPT_STATE_ID,
            PROVIDER_RECEIPT_STATE_HASH,
            "provider_receipt_state",
        ),
        SemanticImplementation(
            PERMIT_AUDIT_ATTESTATION_ID,
            PERMIT_AUDIT_ATTESTATION_HASH,
            "permit_audit_attestation",
        ),
        SemanticImplementation(
            PERMIT_OPERATOR_APPROVAL_V2_ID,
            PERMIT_OPERATOR_APPROVAL_V2_HASH,
            "permit_operator_approval",
        ),
        SemanticImplementation(
            PERMIT_COUNTER_SIGNATURE_V2_ID,
            PERMIT_COUNTER_SIGNATURE_V2_HASH,
            "permit_counter_signature",
        ),
        SemanticImplementation(
            PERMIT_AUDIT_ATTESTATION_V2_ID,
            PERMIT_AUDIT_ATTESTATION_V2_HASH,
            "permit_audit_attestation",
        ),
        SemanticImplementation(
            WORK_AUTHORITY_MANIFEST_ID,
            WORK_AUTHORITY_MANIFEST_HASH,
            "work_authority_manifest",
        ),
        SemanticImplementation(
            WORK_CHILD_CONTAINMENT_ID,
            WORK_CHILD_CONTAINMENT_HASH,
            "work_child_containment",
        ),
        SemanticImplementation(
            WORK_PAYMENT_AUTHORITY_COMPARATOR_ID,
            WORK_PAYMENT_AUTHORITY_COMPARATOR_HASH,
            "work_payment_authority_comparator",
        ),
        SemanticImplementation(
            WORK_EXECUTION_BOUNDARY_ID,
            WORK_EXECUTION_BOUNDARY_HASH,
            "work_execution_boundary",
        ),
        SemanticImplementation(
            WORK_VALUE_CONSERVATION_ID,
            WORK_VALUE_CONSERVATION_HASH,
            "work_value_conservation",
        ),
        SemanticImplementation(
            LEGACY_PROFILE_ID,
            LEGACY_PROFILE_HASH,
            "semantic_profile",
        ),
        SemanticImplementation(
            AUTHORITY_ENVELOPE_V0_ID,
            AUTHORITY_ENVELOPE_V0_HASH,
            "authority_envelope_comparator",
            authority_envelope_comparators={AUTHORITY_ENVELOPE_V0_ID: authority_envelope_v0},
        ),
    ]
    return {entry.key: entry for entry in entries}
