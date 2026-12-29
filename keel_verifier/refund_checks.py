"""Offline checks of Keel's later refund checks (``keel.refund_outcome_check.v1``).

A refund check is a signed record that says what the provider's record of one
Keel-sent refund looked like at one time, and whether that agrees with what the
Permit approved. It is written after the decision and changes nothing before it.

Two things are reported apart and must never be merged into one verdict:

* **the record is intact**: Keel signed it, it belongs to this Permit and this
  dispatch attempt, no check in the middle is missing, and its answer follows
  from the facts inside it;
* **the answer it recorded**, which may well be "doesn't match".

Not shown by any of this: that the provider really said it, that the connector
which relayed it was honest, that no newer check exists, or that the customer
has the money.
"""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

RECORD_KIND = "keel.refund_outcome_check.v1"
ENTRY_KIND = "refund_outcome_checks"
COMPARISON_VERSION = "keel.refund_comparison.v1"
FACT_PROFILE = "keel.facts.refund_exact.v2"
REFUND_TOOL = "stripe.refund.create"
SOURCE_CLASS = "connector_relayed_read"
COMMITMENT_METHOD = "keel.salted_sha256_jcs.v1"
#: How far the provider's stated read time may lie outside Keel's own request.
READ_TIME_TOLERANCE = timedelta(minutes=5)

MATCHES = "matches"
DOES_NOT_MATCH = "does_not_match"
NOT_CONFIRMED_YET = "not_confirmed_yet"
CANNOT_BE_CHECKED = "cannot_be_checked"
ANSWERS = (MATCHES, DOES_NOT_MATCH, NOT_CONFIRMED_YET, CANNOT_BE_CHECKED)
ANSWER_LABELS = {
    MATCHES: "matches",
    DOES_NOT_MATCH: "doesn't match",
    NOT_CONFIRMED_YET: "not confirmed yet",
    CANNOT_BE_CHECKED: "can't be checked",
}

#: Why a check had no usable way to compare.
BLOCKERS = frozenset({
    "no_signed_attempt",
    "fact_profile_not_supported",
    "approved_facts_missing",
    "live_not_supported",
    "no_refund_id",
    "connector_not_registered",
    "commitment_cannot_be_opened",
})
#: Reads that ended without the refund's facts.
INCOMPLETE_READS = {
    "not_found": "refund_not_found",
    "unavailable": "provider_unavailable",
    "invalid_reply": "invalid_reply",
}
FACTS = ("refund_id", "amount", "currency", "payment", "status", "environment", "refund_count", "recipient")
DOES_NOT_ESTABLISH = (
    "that the connector relayed the provider's record truthfully",
    "that the customer received the money",
    "that the refund will not fail or be canceled later",
    "that no other refund was made on this payment",
)
_STATUSES = frozenset({"pending", "requires_action", "succeeded", "failed", "canceled"})
_FIELDS = frozenset({
    "kind", "key_id", "project_id", "permit_id", "execution_id", "governed_request_id",
    "decision_digest", "attempt_digest", "attempt_sequence", "check_sequence", "previous_check_digest",
    "comparison_version", "fact_profile", "amount_rule", "source_class", "connector",
    "requested_at", "provider_checked_at", "received_at", "recorded_at",
    "blocker", "read_result", "approved", "refund_commitment", "found", "refund_linked_elsewhere",
    "comparison", "answer", "reasons", "does_not_establish",
})
_APPROVED_FIELDS = frozenset({"amount_minor", "currency", "payment_commitment", "provider_environment"})
_FOUND_FIELDS = _APPROVED_FIELDS | {"refund_commitment", "status"}
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_CURRENCY = re.compile(r"[A-Z]{3}")


def _commitment(value: Any) -> bool:
    return (isinstance(value, dict) and set(value) == {"method", "digest"}
            and value["method"] == COMMITMENT_METHOD
            and isinstance(value["digest"], str) and bool(_DIGEST.fullmatch(value["digest"])))


def _facts(value: Any, fields: frozenset[str], *, minimum: int) -> bool:
    return (
        isinstance(value, dict) and set(value) == fields
        and type(value["amount_minor"]) is int and value["amount_minor"] >= minimum
        and isinstance(value["currency"], str) and bool(_CURRENCY.fullmatch(value["currency"]))
        and _commitment(value["payment_commitment"])
        and value["provider_environment"] in ("test", "live")
    )


def compare(record: dict[str, Any]) -> tuple[str, list[str], dict[str, str]]:
    """The answer, its reasons and the result per fact, from the record's own facts.

    Written apart from keel-api's version on purpose: the two must agree.
    """

    result = {fact: "not_checked" for fact in FACTS}
    if record["blocker"] is not None:
        return CANNOT_BE_CHECKED, [record["blocker"]], result
    if record["read_result"] != "found":
        return NOT_CONFIRMED_YET, [INCOMPLETE_READS[record["read_result"]]], result
    approved, found = record["approved"], record["found"]
    result["refund_id"] = "equal"
    if found["provider_environment"] != approved["provider_environment"]:
        # The wrong record was read, so it proves nothing either way.
        result["environment"] = "different"
        return CANNOT_BE_CHECKED, ["environment_differs"], result
    result["environment"] = "equal"
    reasons = []
    for fact, field in (("amount", "amount_minor"), ("currency", "currency"), ("payment", "payment_commitment")):
        same = found[field] == approved[field]
        result[fact] = "equal" if same else "different"
        if not same:
            reasons.append(f"{fact}_differs")
    if record["refund_linked_elsewhere"]:
        reasons.append("refund_already_linked")
    status = found["status"]
    if status in ("failed", "canceled"):
        result["status"] = "different"
        reasons.append(f"refund_{status}")
    elif status == "succeeded":
        result["status"] = "equal"
    if reasons:
        return DOES_NOT_MATCH, reasons, result
    if status != "succeeded":
        return NOT_CONFIRMED_YET, [f"refund_{status}"], result
    return MATCHES, [], result


def _well_formed(record: Any) -> bool:
    if not isinstance(record, dict) or set(record) != _FIELDS:
        return False
    blocker, read, found = record["blocker"], record["read_result"], record["found"]
    return (
        record["kind"] == RECORD_KIND
        and record["comparison_version"] == COMPARISON_VERSION
        and record["source_class"] == SOURCE_CLASS
        and record["does_not_establish"] == list(DOES_NOT_ESTABLISH)
        and record["answer"] in ANSWERS
        and type(record["check_sequence"]) is int
        and (type(record["attempt_sequence"]) is int) == (record["attempt_digest"] is not None)
        and isinstance(record["connector"], dict)
        and set(record["connector"]) == {"mcp_server_id", "tool"}
        and record["connector"]["tool"] == "stripe.refund.retrieve"
        and (blocker is None or blocker in BLOCKERS)
        and (read == "not_attempted" if blocker is not None else read in ("found", *INCOMPLETE_READS))
        and (record["approved"] is None or _facts(record["approved"], _APPROVED_FIELDS, minimum=1))
        and (record["refund_commitment"] is None or _commitment(record["refund_commitment"]))
        and (blocker is not None or (
            record["approved"] is not None and record["refund_commitment"] is not None
            and record["fact_profile"] == FACT_PROFILE and record["amount_rule"] == "exact"
            and record["approved"]["provider_environment"] == "test" and record["attempt_digest"] is not None
        ))
        and (record["received_at"] is None) == (blocker is not None)
        and (record["provider_checked_at"] is None) == (read != "found")
        and (
            _facts(found, _FOUND_FIELDS, minimum=0)
            and found["status"] in _STATUSES
            and _commitment(found["refund_commitment"])
            and found["refund_commitment"] == record["refund_commitment"]
            and type(record["refund_linked_elsewhere"]) is bool
            if read == "found"
            else found is None and record["refund_linked_elsewhere"] is None
        )
    )


def _signed_facts(decision: dict[str, Any]) -> dict[str, Any]:
    facts = (decision.get("resource_attributes_json") or {}).get("permit_authorization_facts_v1")
    return facts if isinstance(facts, dict) else {}


def _approved_by(decision: dict[str, Any]) -> dict[str, Any] | None:
    """What the signed decision approved, in the record's shape."""

    facts = _signed_facts(decision)
    if (
        facts.get("fact_profile_id") != FACT_PROFILE
        or facts.get("action") != "payment.refund"
        or facts.get("payment_reference_kind") != "payment_intent"
        or facts.get("max_uses") != 1
    ):
        return None
    return {
        "amount_minor": facts.get("amount_minor"),
        "currency": facts.get("currency"),
        "payment_commitment": facts.get("original_payment_reference_commitment"),
        "provider_environment": facts.get("provider_environment"),
    }


def verify_checks(
    entry: dict[str, Any], *, project_id: str, key_for: Any, verify_decision: Any, signed: Any, times: Any,
) -> tuple[bool, dict[str, Any]]:
    """Check one ``refund_outcome_checks`` pack entry. Returns (intact, summary)."""

    from keel_verifier.verifier import verify_dispatch_attempt

    summary: dict[str, Any] = {"record_intact": False, "answer_recorded": None, "checks": 0}

    def failed(reason: str) -> tuple[bool, dict[str, Any]]:
        return False, {**summary, "error": reason}

    decision, attempt, checks = entry.get("decision"), entry.get("attempt"), entry.get("checks")
    if not isinstance(decision, dict) or not isinstance(checks, list) or not checks:
        return failed("The entry has no signed decision or no checks.")
    if entry.get("chain_length") != len(checks):
        return failed("The entry's stated number of checks differs from the checks it holds.")
    key = verify_decision(decision)
    payload = decision["canonical_payload"]
    if not key:
        return failed("The decision these checks belong to did not verify.")
    action = payload.get("exact_action") or {}
    if action.get("tool") != REFUND_TOOL:
        return failed("The decision these checks belong to is not a refund.")
    if attempt is not None and not verify_dispatch_attempt(
        attempt, decision=decision, public_key=key, approval=entry.get("approval"),
    ).ok:
        return failed("The dispatch attempt these checks belong to did not verify.")
    approved = _approved_by(decision)
    previous = None
    for position, envelope in enumerate(checks, start=1):
        record = envelope.get("record") if isinstance(envelope, dict) else None
        if not isinstance(record, dict) or not signed(envelope, key_for(record.get("key_id"), record.get("recorded_at"))):
            return failed(f"Check {position} has no valid Keel signature.")
        if not _well_formed(record):
            return failed(f"Check {position} is not a refund check this verifier can read.")
        if record["check_sequence"] != position or record["previous_check_digest"] != previous:
            return failed(f"The chain of checks is broken at check {position}.")
        if (
            record["project_id"] != project_id
            or record["permit_id"] != payload["permit_id"]
            or record["governed_request_id"] != entry.get("id")
            or record["decision_digest"] != "sha256:" + decision["binding_canonical_hash"]
            or record["attempt_digest"] != (attempt["digest"] if attempt else None)
            or (attempt is not None and record["attempt_sequence"] != attempt["record"]["sequence"])
        ):
            return failed(f"Check {position} belongs to another Permit or attempt.")
        if record["connector"]["mcp_server_id"] != action.get("target"):
            return failed(f"Check {position} was read through another connector than the refund was sent through.")
        if (
            record["fact_profile"] != _signed_facts(decision).get("fact_profile_id")
            or (record["approved"] is not None and record["approved"] != approved)
        ):
            return failed(f"Check {position} states other approved facts than the Permit does.")
        received = record["received_at"] or record["recorded_at"]
        moments = [times(value) for value in (record["requested_at"], received, record["recorded_at"])]
        if None in moments or moments != sorted(moments):
            return failed(f"Check {position} has impossible times.")
        if attempt is not None and moments[0] < times(attempt["record"]["signed_at"]):
            return failed(f"Check {position} is dated before the refund was sent.")
        if record["read_result"] == "found":
            read_at = times(record["provider_checked_at"])
            if read_at is None or not (
                moments[0] - READ_TIME_TOLERANCE <= read_at <= moments[1] + READ_TIME_TOLERANCE
            ):
                return failed(f"Check {position} does not say when the provider was read, or states an old read.")
        if (record["answer"], record["reasons"], record["comparison"]) != compare(record):
            return failed(f"The answer of check {position} does not follow from its own facts.")
        previous = envelope["digest"]
    # The newest read, not the last one stored: two checks at once can finish out of order.
    last = max((check["record"] for check in checks),
               key=lambda record: (times(record["received_at"] or record["recorded_at"]), record["check_sequence"]))
    summary.update(
        record_intact=True, checks=len(checks), answer_recorded=last["answer"],
        answer_label=ANSWER_LABELS[last["answer"]], reasons=last["reasons"],
        read_at=last["provider_checked_at"], recorded_at=last["recorded_at"],
        not_checked=[fact for fact in FACTS if last["comparison"][fact] == "not_checked"],
        does_not_establish=list(DOES_NOT_ESTABLISH),
        history=[{"check": check["record"]["check_sequence"], "answer": check["record"]["answer"],
                  "recorded_at": check["record"]["recorded_at"]} for check in checks],
    )
    return True, summary
