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
    "tsa",
    "bundle",
    "scope",
    "checkpoint",
    "chain_walk",
    "key_status",
    "export_closures",
)
