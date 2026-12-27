"""Replaying the signed budget ledger."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import rfc8785

from keel_verifier.verdicts import ClaimVerdict
from keel_verifier.checks.constants import (
    QUOTA_RESERVATION_LINKAGE_CLAIM_NAME,
    BUDGET_PARTITION_LEDGER_V2_CLAIM_NAME,
    PERMIT_BINDING_SIGNING_PURPOSE,
)
from keel_verifier.checks.documents import _content_hash, _parse_iso_or_none
from keel_verifier.checks.signatures import _verify_ed25519, _canonical_json_bytes
from keel_verifier.checks.key_trust import _select_pinned_trust_key, _permit_binding_key_candidates
from keel_verifier.checks.claims import _subject, _single_subject_claim
from keel_verifier.checks.bundle import BundleTrustContext


BUDGET_PARTITION_LEDGER_CLAIM_NAME = "budget.partition_ledger.v1"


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
