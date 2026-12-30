"""The checks behind ``keel_verifier.verifier``, one subject per file.

Import public functions from ``keel_verifier`` or ``keel_verifier.verifier``.
A file here may import only from files earlier in ``LOAD_ORDER``.
"""

LOAD_ORDER = (
    "constants",
    "documents",
    "signatures",
    "record_hash",
    "authority_envelope",
    "key_trust",
    "closures",
    "allowlist",
    "artifact_ref",
    "claims",
    "authority_chain",
    "authority_status",
    "tsa",
    "bundle",
    "budget_ledger",
    "scope",
    "checkpoint",
    "chain_walk",
    "key_status",
    "permit_decision",
    "co_signature",
    "export_report",
    "export_closures",
    "revocation",
    "permit_v2_slots",
    "permit_report",
    "exact_and_review",
    "rail_settlement",
    "workflow",
    "export",
    "commands",
    "delegation",
    "voice",
    "public_api",
)
