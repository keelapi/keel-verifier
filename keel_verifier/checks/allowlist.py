"""The permanent table of approved check versions."""

from __future__ import annotations

from keel_verifier.semantics import (
    CLAIM_SEMANTICS,
    SemanticsDispatch,
    make_permanent_allowlist,
    resolve_pack_semantics,
)
from keel_verifier.checks.record_hash import (
    _compute_record_hash_v1,
    _compute_governance_event_integrity_hash,
    _compute_governance_event_integrity_hash_v2,
    _compute_integrity_batch_hash,
    _composite_hash,
)
from keel_verifier.checks.authority_envelope import compare_authority_envelopes
from keel_verifier.checks.closures import _verify_closure_v1, _verify_closure_v2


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
