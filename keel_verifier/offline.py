"""Offline enforcement evidence: signed leases (v2), site journals and their charges.

An enforcer at a customer site applies an organization's rules for one agent
while Keel cannot be reached, under a lease Keel signed. Every decision is a
signed, hash-chained ``inspection.decision.v1`` entry. On reconnect Keel turns
each allowed entry into one signed ``partition_spend`` entry in its budget
ledger. This module checks all three offline, from Keel's public keys alone.

It reuses the rehearsal primitives in ``inspection.py`` (envelopes, request
digests, holder proofs), the policy replay in ``inspection_offline.py`` under its
``product`` profile, and the signed ledger replay in ``verifier.py``. None of
their released verdicts change.

What these claims do not show: a journal is the site's own signed word. It shows
what the enforcer key signed, not that the site was honest or that a call's
effect happened.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .inspection import (
    DECISION,
    REVOCATION,
    STATUS,
    canonical,
    decode,
    digest,
    signed_payload,
    timestamp,
    verify_holder,
)
from .inspection_offline import MAX_ARGUMENT_BYTES, PRODUCT, outcome, valid_schema

LEASE_V2 = "inspection.lease.v2"
POLICY_VERSION = "keel-offline-policy-v1"
OPERATION = "tool.call"
ISSUER_PURPOSE = "permit_binding_signing"
LEASE_CLAIM = "offline.lease.v1"
JOURNAL_CLAIM = "offline.journal.v1"
ACCOUNTING_CLAIM = "offline.accounting.v1"
CLAIMS = (LEASE_CLAIM, JOURNAL_CLAIM, ACCOUNTING_CLAIM)
LEDGER_CLAIM = "budget.partition_ledger.v2"
MAX_SEQUENCE = 100_000
RESERVATION_PREFIX = "offline-lease:"
SPEND_PREFIX = "inspection:"
UNREPORTED_SUFFIX = ":unreported"
ANCHORS = ("tpm", "file")
DECISIONS = ("allow", "deny", "review", "throttle", "status", "policy")
# Refusal reasons that the lease's policy decides. Each one is replayed.
POLICY_REASONS = {
    "policy_denied": "deny",
    "invalid_tool_arguments": "deny",
    "rate_exceeded": "throttle",
    "pending": "review",
}
LEASE_FIELDS = frozenset({
    "type", "id", "project", "issuer_key_id", "holder", "holder_key", "enforcer", "enforcer_key",
    "service_key", "monitor_key", "site", "anchor", "audience", "operation", "edge_digest",
    "approved_by", "epoch", "uses", "not_before", "expires", "issued_at", "policy",
    "policy_source_version", "records", "sources", "review_required", "audit_required",
    "offline_policy", "allocation", "hold", "prices_usd_micros",
})
OPTIONAL_LEASE_FIELDS = frozenset({"parent_lease_id"})
OFFLINE_POLICY_FIELDS = frozenset({"version", "digest", "model", "provider", "officer", "rules", "schemas"})
ALLOCATION_FIELDS = frozenset({"allocation_id", "parent_allocation_id", "cap_usd_micros", "cap_calls"})
HOLD_FIELDS = frozenset({"usd_micros", "calls"})

_MALFORMED = (ValueError, KeyError, TypeError, AttributeError, IndexError, binascii.Error)


class Finding(Exception):
    """A verdict reached before the end of a check."""

    def __init__(self, verdict: str, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.verdict = verdict
        self.code = code
        self.message = message
        self.details = details


def _disproved(code: str, message: str, **details: Any) -> Finding:
    return Finding("disproved", code, message, **details)


def _insufficient(code: str, message: str, **details: Any) -> Finding:
    return Finding("insufficient_evidence", code, message, **details)


def _check(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise _disproved(code, message)


def _int(value: Any, *, minimum: int = 0) -> bool:
    return type(value) is int and value >= minimum


def _text(value: Any) -> bool:
    return type(value) is str and bool(value)


def _ed25519(value: Any) -> bool:
    try:
        return type(value) is str and len(decode(value)) == 32
    except (ValueError, binascii.Error):
        return False


def _millis(value: int) -> datetime:
    return datetime.fromtimestamp(value / 1000, timezone.utc)


# --- Keel's public keys -------------------------------------------------------


def issuer_keys_from_public_key(public_key: str) -> list[dict[str, Any]]:
    """Trust exactly one Keel signing key, given as ``ed25519:<base64>`` or bare base64."""

    raw = base64.b64decode(public_key.removeprefix("ed25519:"), validate=True)
    if len(raw) != 32:
        raise ValueError("expected a 32-byte Ed25519 public key")
    return [{
        "key_id": hashlib.sha256(raw).hexdigest()[:16],
        "purpose": ISSUER_PURPOSE,
        "public_key": "ed25519:" + base64.b64encode(raw).decode(),
    }]


def issuer_keys_from_manifest(source: str) -> list[dict[str, Any]]:
    """Load Keel's Permit signing keys, with their validity windows, from a key manifest."""

    from .verifier import _load_key_manifest

    return [
        entry for entry in _load_key_manifest(source)
        if entry.get("purpose") == ISSUER_PURPOSE and isinstance(entry.get("public_key"), str)
    ]


def _issuer_key(issuer_keys: Iterable[Mapping[str, Any]], key_id: Any, at: int) -> str | None:
    from .verifier import _select_pinned_trust_key

    if not _text(key_id):
        return None
    key, _error = _select_pinned_trust_key(
        [dict(entry) for entry in issuer_keys], key_id=key_id, purpose=ISSUER_PURPOSE,
        signing_time=_millis(at),
    )
    return key.removeprefix("ed25519:") if key else None


def _keys_active_at(issuer_keys: Iterable[Mapping[str, Any]], at: datetime) -> list[str]:
    from .verifier import _entry_not_terminal_at, _filter_by_active_window

    entries = [dict(entry) for entry in issuer_keys if entry.get("purpose") == ISSUER_PURPOSE]
    return [
        entry["public_key"].removeprefix("ed25519:")
        for entry in _filter_by_active_window(entries, at)
        if _entry_not_terminal_at(entry, at) and isinstance(entry.get("public_key"), str)
    ]


def _signature_verifies(public_key: str, signature: Any, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(decode(public_key)).verify(
            decode(str(signature).removeprefix("ed25519:")), message,
        )
        return True
    except (InvalidSignature, ValueError, TypeError, binascii.Error):
        return False


# --- offline.lease.v1 ---------------------------------------------------------


def verify_lease_v2(bundle: Mapping[str, Any], issuer_keys: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Check one ``inspection.lease.v2`` bundle against Keel's public keys.

    ``bundle`` is ``{"lease", "edge", "status"}`` as handed to the enforcer.
    ``issuer_keys`` are key-manifest entries for Keel's Permit signing key.
    Returns ``verdict`` (``supported``, ``disproved`` or ``insufficient_evidence``),
    ``reason_code``, ``message`` and, once the lease signature has verified,
    ``lease`` (the signed payload) and ``issuer_key`` (base64 public key).
    """

    keys = list(issuer_keys)
    result: dict[str, Any] = {}
    try:
        _verify_lease_v2(bundle, keys, result)
    except Finding as finding:
        result.update(verdict=finding.verdict, reason_code=finding.code, message=finding.message)
        return result
    except _MALFORMED as exc:
        result.update(verdict="disproved", reason_code="OFFLINE_LEASE_MALFORMED",
                      message=str(exc) or type(exc).__name__)
        return result
    result.update(verdict="supported", reason_code="OFFLINE_LEASE_SIGNED",
                  message="lease is signed by a pinned Keel key and bound to its grant and policy")
    return result


def _verify_lease_v2(bundle: Mapping[str, Any], keys: list, result: dict) -> None:
    _check(isinstance(bundle, Mapping) and set(bundle) == {"lease", "edge", "status"},
           "OFFLINE_LEASE_MALFORMED", "lease bundle must hold exactly lease, edge and status")
    envelope = bundle["lease"]
    _check(isinstance(envelope, Mapping) and set(envelope) == {"payload", "signature"}
           and isinstance(envelope["payload"], Mapping),
           "OFFLINE_LEASE_MALFORMED", "lease is not a signed envelope")
    payload = envelope["payload"]
    _check(payload.get("type") == LEASE_V2, "OFFLINE_LEASE_PROFILE", f"lease type is not {LEASE_V2}")
    fields = set(payload)
    _check(LEASE_FIELDS <= fields <= LEASE_FIELDS | OPTIONAL_LEASE_FIELDS, "OFFLINE_LEASE_FIELDS",
           "lease fields differ from inspection.lease.v2: "
           f"missing {sorted(LEASE_FIELDS - fields)}, unknown {sorted(fields - LEASE_FIELDS - OPTIONAL_LEASE_FIELDS)}")
    _check(_int(payload["issued_at"], minimum=1), "OFFLINE_LEASE_INVALID", "issued_at must be a positive integer")
    key = _issuer_key(keys, payload["issuer_key_id"], payload["issued_at"])
    if key is None:
        raise _disproved("OFFLINE_LEASE_ISSUER_KEY_UNKNOWN",
                         f"lease names issuer key {payload['issuer_key_id']!r}, which is not a pinned "
                         "Keel key valid at issued_at")
    try:
        lease = signed_payload(dict(envelope), key, LEASE_V2)
    except (InvalidSignature, ValueError, binascii.Error):
        raise _disproved("OFFLINE_LEASE_SIGNATURE_INVALID",
                         "lease signature does not verify against the named Keel key") from None
    result.update(lease=lease, issuer_key=key)
    _check_lease_shape(lease)
    _verify_status(bundle["status"], lease, key)
    _verify_grant(bundle["edge"], lease, keys)
    if lease["hold"]["usd_micros"] > 0:
        raise _insufficient("OFFLINE_LEASE_PRICED_MODE_UNSUPPORTED",
                            "lease holds money; this verifier checks calls-only leases (D9)")


def _check_lease_shape(lease: Mapping[str, Any]) -> None:
    bad = "OFFLINE_LEASE_INVALID"
    _check(all(_text(lease[name]) for name in (
        "id", "project", "holder", "enforcer", "site", "audience", "approved_by", "policy")),
        bad, "lease identities must be non-empty strings")
    _check(type(lease["edge_digest"]) is str and len(lease["edge_digest"]) == 64
           and all(char in "0123456789abcdef" for char in lease["edge_digest"]), bad, "edge_digest must be 64 hex")
    _check(lease["operation"] == OPERATION, bad, f"lease operation must be {OPERATION}")
    _check(lease["anchor"] in ANCHORS, bad, "lease anchor must be tpm or file")
    _check(all(_ed25519(lease[name]) for name in ("holder_key", "enforcer_key", "service_key", "monitor_key")),
           bad, "lease keys must be 32-byte Ed25519 public keys")
    _check(len({lease["holder_key"], lease["enforcer_key"], lease["service_key"]}) == 3, bad,
           "holder, enforcer and receiver keys must differ")
    _check(_int(lease["epoch"], minimum=1) and _int(lease["uses"], minimum=1)
           and _int(lease["not_before"], minimum=1) and _int(lease["expires"], minimum=1),
           bad, "epoch, uses and times must be positive integers")
    _check(lease["not_before"] < lease["expires"] and lease["issued_at"] < lease["expires"], bad,
           "lease window is empty or was signed after it ended")
    _check(type(lease["review_required"]) is bool and lease["audit_required"] is True, bad,
           "lease must require audit")
    _check(lease["policy_source_version"] is None or _text(lease["policy_source_version"]), bad,
           "policy_source_version must be a string or null")
    records, sources = lease["records"], lease["sources"]
    _check(type(records) is list and bool(records) and all(_text(item) for item in records)
           and records == sorted(set(records)), bad, "records must be sorted, unique tool names")
    _check(type(sources) is list and bool(sources) and all(_text(item) for item in sources)
           and len(set(sources)) == len(sources), bad, "sources must be unique labels")
    offline = lease["offline_policy"]
    _check(isinstance(offline, Mapping) and set(offline) == OFFLINE_POLICY_FIELDS, bad,
           "offline_policy has the wrong fields")
    _check(offline["version"] == POLICY_VERSION, "OFFLINE_LEASE_POLICY_MISMATCH",
           f"offline_policy version must be {POLICY_VERSION}")
    _check(offline["digest"] == lease["policy"], "OFFLINE_LEASE_POLICY_MISMATCH",
           "lease policy digest differs from the policy it carries")
    _check(isinstance(offline["schemas"], Mapping) and set(offline["schemas"]) == set(records),
           "OFFLINE_LEASE_POLICY_MISMATCH", "pinned schemas must name exactly the lease's tools")
    _check(offline["officer"] == "", "OFFLINE_LEASE_POLICY_MISMATCH",
           "a lease v2 carries no on-site approver")
    _check(all(type(offline[name]) is str for name in ("model", "provider")), bad,
           "policy model and provider must be strings")
    _check(type(offline["rules"]) is list and all(
        isinstance(rule, Mapping) and _int(rule.get("index"))
        and rule.get("action") in {"allow", "deny", "review", "throttle"} for rule in offline["rules"]),
        bad, "policy rules are malformed")
    allocation, hold = lease["allocation"], lease["hold"]
    _check(isinstance(allocation, Mapping) and set(allocation) == ALLOCATION_FIELDS
           and _text(allocation["allocation_id"]) and _text(allocation["parent_allocation_id"])
           and allocation["allocation_id"] != allocation["parent_allocation_id"]
           and _int(allocation["cap_usd_micros"]) and _int(allocation["cap_calls"], minimum=1),
           bad, "allocation must name a slice with a parent and a call limit")
    _check(isinstance(hold, Mapping) and set(hold) == HOLD_FIELDS
           and _int(hold["usd_micros"]) and _int(hold["calls"], minimum=1), bad, "hold is malformed")
    _check(hold["calls"] == lease["uses"], bad, "hold calls must equal the lease's uses")
    _check(hold["calls"] <= allocation["cap_calls"] and hold["usd_micros"] <= allocation["cap_usd_micros"],
           "OFFLINE_LEASE_SLICE_EXCEEDED", "hold is larger than the slice it names")
    prices = lease["prices_usd_micros"]
    # A missing price is invalid. It is never read as zero (D9).
    _check(isinstance(prices, Mapping) and set(prices) == set(records)
           and all(_int(price) for price in prices.values()), bad,
           "prices must give a whole, non-negative price for each tool")
    # Calls-only mode (D9): the money hold is an explicit 0 and so is every price.
    if hold["usd_micros"] == 0:
        _check(all(price == 0 for price in prices.values()), "OFFLINE_LEASE_PRICE_NOT_ZERO",
               "a calls-only lease must price every tool at an explicit 0")
    if "parent_lease_id" in lease:
        _check(_text(lease["parent_lease_id"]) and lease["parent_lease_id"] != lease["id"], bad,
               "parent_lease_id must name a different lease")


def _verify_status(envelope: Any, lease: Mapping[str, Any], key: str) -> None:
    try:
        status = signed_payload(dict(envelope), key, STATUS)
    except (InvalidSignature, ValueError, binascii.Error, TypeError):
        raise _disproved("OFFLINE_LEASE_STATUS_INVALID",
                         "status grant is not signed by the lease's Keel key") from None
    expected = {"type": STATUS, "lease_id": lease["id"], "holder": lease["holder"], "project": lease["project"],
                "holder_key": lease["holder_key"], "epoch": lease["epoch"], "operation": "lease.status",
                "not_before": lease["not_before"], "expires": status.get("expires"), "audit_required": True}
    _check(status == expected and _int(status["expires"]) and lease["expires"] <= status["expires"],
           "OFFLINE_LEASE_STATUS_INVALID", "status grant does not match the lease")


def _verify_grant(envelope: Any, lease: Mapping[str, Any], keys: list) -> None:
    mismatch = "OFFLINE_LEASE_GRANT_MISMATCH"
    _check(isinstance(envelope, Mapping) and set(envelope) == {"payload", "signature"}
           and isinstance(envelope["payload"], Mapping), mismatch, "grant is not a signed envelope")
    edge = envelope["payload"]
    _check(digest(edge) == lease["edge_digest"], mismatch, "grant digest differs from the lease's edge_digest")
    _check(edge.get("delegate") == {"principal_id": lease["holder"], "principal_type": "agent"}
           and edge.get("project_id") == lease["project"], mismatch,
           "grant is not for this agent in this project")
    policy = edge.get("creation_policy")
    _check(isinstance(policy, Mapping) and policy.get("may_delegate") is False, mismatch,
           "the holder's grant must not allow it to create helpers")
    _check(isinstance(edge.get("budget_partition"), Mapping), mismatch, "the holder's grant carries no budget slice")
    _check(edge.get("policy_version") == lease["policy_source_version"], mismatch,
           "policy_source_version differs from the grant")
    validity = edge.get("validity")
    _check(isinstance(validity, Mapping), mismatch, "grant has no validity window")
    try:
        earliest, latest = timestamp(validity["not_before"]), timestamp(validity["not_after"])
        signed_at = timestamp(edge["signed_at"])
    except _MALFORMED:
        raise _disproved(mismatch, "grant times are malformed") from None
    _check(earliest <= lease["not_before"] and lease["expires"] <= latest, mismatch,
           "lease outlives the grant it names")
    message = canonical(edge)
    if not any(_signature_verifies(key, envelope["signature"], message)
               for key in _keys_active_at(keys, _millis(signed_at))):
        raise _insufficient("OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED",
                            "grant is not signed by a pinned Keel key; a customer-held signer is not checked here")


# --- offline.journal.v1 -------------------------------------------------------


def _ranges(numbers: list[int]) -> list[dict[str, int]]:
    spans: list[dict[str, int]] = []
    for number in numbers:
        if spans and spans[-1]["to"] + 1 == number:
            spans[-1]["to"] = number
        else:
            spans.append({"from": number, "to": number})
    return spans


def _arguments(request: Mapping[str, Any]) -> Any:
    raw = decode(request["content"])
    if len(raw) > MAX_ARGUMENT_BYTES:
        raise ValueError("tool arguments too large")
    return json.loads(raw)


def _arguments_valid(policy: Mapping[str, Any], request: Mapping[str, Any]) -> bool:
    try:
        args = _arguments(request)
    except (ValueError, binascii.Error):
        return False
    schema = policy["schemas"].get(request["record"])
    return (type(args) is dict and schema is not None and valid_schema(args, schema, profile=PRODUCT)
            and (request["record"] != "ai.generate" or args.get("model") == policy["model"]))


def _replay(lease: Mapping[str, Any], request: Mapping[str, Any], lower: int, allowed_upper: list[int]):
    policy = lease["offline_policy"]
    if not _arguments_valid(policy, request):
        return "deny", None, "invalid_tool_arguments"
    decision, rule = outcome(policy, request, _arguments(request),
                             lambda window: sum(upper >= lower - window for upper in allowed_upper),
                             profile=PRODUCT)
    reason = {"allow": None, "deny": "policy_denied", "throttle": "rate_exceeded", "review": "pending"}[decision]
    return decision, rule, reason


def _holder_proof(request: Mapping[str, Any], lease: Mapping[str, Any]) -> str:
    value = verify_holder(dict(request), dict(lease), operation=OPERATION)
    raw = decode(request["content"])
    if not (request["record"] in lease["records"] and request["source"] in lease["sources"]
            and 0 < len(raw) <= MAX_ARGUMENT_BYTES):
        raise ValueError("request outside lease scope")
    return value


def _revocation(envelope: Any, lease: Mapping[str, Any], issuer_key: str) -> dict[str, Any]:
    revoke = signed_payload(dict(envelope), issuer_key, REVOCATION)
    if not (revoke["project"] == lease["project"] and revoke["lease_id"] == lease["id"]
            and revoke["target"] in {"write", "status"} and _int(revoke["epoch"], minimum=1)
            and _int(revoke["issued"], minimum=1)):
        raise ValueError("revocation is not for this lease")
    return revoke


def _lease_decisions(lease: Mapping[str, Any], reports: list[Mapping[str, Any]]) -> dict[int, Mapping[str, Any]]:
    chain: dict[int, Mapping[str, Any]] = {}
    for envelope in reports:
        try:
            decision = signed_payload(dict(envelope), lease["enforcer_key"], DECISION)
        except (InvalidSignature, ValueError, binascii.Error):
            raise _disproved("OFFLINE_JOURNAL_SIGNATURE_INVALID",
                             "a journal entry is not signed by the lease's enforcer key") from None
        _check(decision["enforcer"] == lease["enforcer"] and decision["holder"] == lease["holder"]
               and decision["epoch"] == lease["epoch"] and decision["lease_policy"] == lease["policy"]
               and decision["edge_digest"] == lease["edge_digest"]
               and decision["provenance"] == "agent_reported",
               "OFFLINE_JOURNAL_IDENTITY", "journal entry names a different enforcer, agent, epoch or policy")
        sequence = decision["sequence"]
        _check(_int(sequence, minimum=1) and sequence <= MAX_SEQUENCE and decision["decision"] in DECISIONS,
               "OFFLINE_JOURNAL_SEQUENCE", "journal entry has an invalid sequence or decision")
        if sequence in chain:
            _check(chain[sequence] == envelope, "OFFLINE_JOURNAL_CONFLICT",
                   f"two different journal entries are signed for sequence {sequence}")
            continue
        chain[sequence] = envelope
    return chain


def check_journal(lease: Mapping[str, Any], issuer_key: str, reports: list[Mapping[str, Any]],
                  revocations: list[Any]) -> dict[str, Any]:
    """Walk one lease's journal. Raises ``Finding`` for a verdict other than supported."""

    chain = _lease_decisions(lease, reports)
    issued = []
    for envelope in revocations:
        try:
            issued.append(_revocation(envelope, lease, issuer_key))
        except (*_MALFORMED, InvalidSignature):
            raise _disproved("OFFLINE_JOURNAL_REVOCATION_INVALID",
                             "a listed revocation is not a Keel revocation for this lease") from None
    revoked_since = min((revoke["issued"] for revoke in issued if revoke["target"] == "write"), default=None)
    prices, hold = lease["prices_usd_micros"], lease["hold"]
    remaining, previous, counter, floor = lease["uses"], "", 0, None
    allowed_upper: list[int] = []
    spent = 0
    closed_at = None
    unchecked: list[int] = []
    after_revocation = 0
    sequence = 0
    while sequence + 1 in chain:
        sequence += 1
        envelope = chain[sequence]
        decision = envelope["payload"]
        kind = decision["decision"]
        charge = int(kind == "allow")
        if closed_at is not None:
            _check(not charge, "OFFLINE_JOURNAL_ALLOW_AFTER_REVOCATION",
                   f"entry {sequence} allows a call after the enforcer installed the revocation")
        _check(decision["predecessor"] == previous and _int(decision["before"]) and _int(decision["after"])
               and decision["before"] == remaining and decision["after"] == remaining - charge >= 0,
               "OFFLINE_JOURNAL_CHAIN_BROKEN", f"entry {sequence} breaks the chain or the call balance")
        if lease["anchor"] == "tpm":
            observed = decision.get("tpm_counter")
            _check(_int(observed) and observed > counter, "OFFLINE_JOURNAL_COUNTER_REGRESSED",
                   f"entry {sequence} does not raise the hardware counter")
            counter = observed
        # A zero bound means the enforcer had no clock reading, as in the rehearsal records.
        lower, upper = (None if bound == 0 and type(bound) is int else bound
                        for bound in (decision.get("lower_time"), decision.get("upper_time")))
        _check(all(bound is None or _int(bound, minimum=1) for bound in (lower, upper))
               and (lower is None or upper is None or lower <= upper),
               "OFFLINE_JOURNAL_TIME_INVALID", f"entry {sequence} has malformed time bounds")
        if lower is not None and decision.get("reason") != "untrusted_time":
            _check(floor is None or lower >= floor, "OFFLINE_JOURNAL_TIME_ORDER",
                   f"entry {sequence} is earlier than the entry before it")
            floor = lower
        request = decision.get("request")
        if request is not None and kind not in {"policy", "status"}:
            try:
                proof = _holder_proof(request, lease)
            except (*_MALFORMED, InvalidSignature):
                _check(decision["proof_valid"] is False and not charge, "OFFLINE_JOURNAL_HOLDER_PROOF",
                       f"entry {sequence} reports an invalid holder proof as valid")
                proof = None
            else:
                _check(decision["proof_valid"] is True and proof == decision["request_digest"],
                       "OFFLINE_JOURNAL_HOLDER_PROOF", f"entry {sequence} misreports the holder proof")
        else:
            proof = None
        if charge:
            _check(proof is not None, "OFFLINE_JOURNAL_HOLDER_PROOF", f"entry {sequence} allows without holder proof")
            _check(lower is not None and upper is not None and lease["not_before"] <= lower
                   and upper < lease["expires"], "OFFLINE_JOURNAL_TIME_OUTSIDE_LEASE",
                   f"entry {sequence} allows a call outside the lease's time")
            expected, rule, _reason = _replay(lease, request, lower, allowed_upper)
            _check(expected == "allow" and rule is not None and rule["index"] == decision.get("rule_index"),
                   "OFFLINE_JOURNAL_DECISION_NOT_GIVEN",
                   f"entry {sequence} allows a call the lease's policy does not allow")
            cost = decision.get("cost_usd_micros")
            _check(_int(cost) and cost == prices[request["record"]], "OFFLINE_JOURNAL_COST_INVALID",
                   f"entry {sequence} charges a cost other than the lease's price")
            spent += cost
            _check(lease["uses"] - remaining + 1 <= hold["calls"] and spent <= hold["usd_micros"],
                   "OFFLINE_JOURNAL_HOLD_EXCEEDED", f"entry {sequence} spends beyond the lease's hold")
            allowed_upper.append(upper)
            if revoked_since is not None and lower >= revoked_since:
                after_revocation += 1
        elif kind in {"deny", "throttle", "review"}:
            reason = decision["reason"]
            if reason in POLICY_REASONS:
                _check(proof is not None and lower is not None, "OFFLINE_JOURNAL_DECISION_NOT_GIVEN",
                       f"entry {sequence} refuses on policy without a checkable request")
                expected, rule, expected_reason = _replay(lease, request, lower, allowed_upper)
                _check(expected == kind and expected_reason == reason
                       and (rule is None or rule["index"] == decision.get("rule_index")),
                       "OFFLINE_JOURNAL_DECISION_NOT_GIVEN",
                       f"entry {sequence} records a refusal the lease's policy does not give")
            if "refused_revocation" in decision:
                _check(kind == "deny" and reason == "invalid_revocation", "OFFLINE_JOURNAL_REVOCATION_HIDDEN",
                       f"entry {sequence} misreports a refused revocation")
                try:
                    _revocation(decision["refused_revocation"], lease, issuer_key)
                except (*_MALFORMED, InvalidSignature):
                    pass
                else:
                    raise _disproved("OFFLINE_JOURNAL_REVOCATION_HIDDEN",
                                     f"entry {sequence} refuses a valid Keel revocation")
            if "observation" in decision:
                unchecked.append(sequence)
        elif kind == "policy" and decision.get("reason") == "revocation_installed" and "revocation" in decision:
            try:
                revoke = _revocation(decision["revocation"], lease, issuer_key)
            except (*_MALFORMED, InvalidSignature):
                raise _disproved("OFFLINE_JOURNAL_REVOCATION_INVALID",
                                 f"entry {sequence} installs a revocation Keel did not sign") from None
            _check(decision["revocation"] in revocations, "OFFLINE_JOURNAL_REVOCATION_INVALID",
                   f"entry {sequence} installs a revocation that is not in the export")
            if revoke["target"] == "write" and revoke["epoch"] >= lease["epoch"]:
                closed_at = sequence
        else:
            # Monitor notices and status disclosures are not checked by this claim.
            unchecked.append(sequence)
        remaining -= charge
        previous = digest(envelope)
    highest = max(chain, default=0)
    missing = sorted(set(range(1, highest + 1)) - set(chain))
    return {
        "chain": chain,
        "contiguous": sequence,
        "highest": highest,
        "missing": _ranges(missing),
        "closed_at": closed_at,
        "unchecked": unchecked,
        "allows": sum(row["payload"]["decision"] == "allow" for row in chain.values()),
        "decided_after_revocation": after_revocation,
    }


def journal_verdict(walk: Mapping[str, Any]) -> tuple[str, str, str]:
    if walk["missing"]:
        spans = ", ".join(f"{span['from']}-{span['to']}" if span["from"] != span["to"] else str(span["from"])
                          for span in walk["missing"])
        return "insufficient_evidence", "OFFLINE_JOURNAL_GAP", f"journal is missing entries {spans}"
    if walk["unchecked"]:
        return ("insufficient_evidence", "OFFLINE_JOURNAL_ENTRY_UNCHECKED",
                f"entries {walk['unchecked']} are monitor or status records this claim does not check")
    if walk["closed_at"] is None:
        return ("insufficient_evidence", "OFFLINE_JOURNAL_TAIL_UNKNOWN",
                f"journal ends at entry {walk['highest']} without an installed revocation; the tail is unknown")
    if walk["closed_at"] != walk["highest"]:
        return ("insufficient_evidence", "OFFLINE_JOURNAL_ENTRIES_AFTER_CLOSE",
                "journal continues after the installed revocation")
    return ("supported", "OFFLINE_JOURNAL_CLOSED",
            f"journal of {walk['highest']} entries is unbroken and ends with the installed revocation")


# --- offline.accounting.v1 ----------------------------------------------------


def _pair(money: int = 0, calls: int = 0) -> dict[str, int]:
    return {"usd_micros": money, "calls": calls}


def _ledger_rows(events: list[Mapping[str, Any]]) -> tuple[dict, dict, dict]:
    spends: dict[str, dict[str, Any]] = {}
    holds: dict[str, dict[str, list]] = {}
    remainders: dict[str, dict[str, int]] = {}
    for event in sorted(events, key=lambda row: row["seq"]):
        part = event.get("conservation")
        if isinstance(part, Mapping) and part.get("version") == "keel.budget_partition_event.v2":
            remainders[part["child_allocation_id"]] = dict(part["child_remainder"])
            move = part["movement"]
            key = event.get("idempotency_key")
            if move["kind"] == "spend" and isinstance(key, str) and key.startswith((SPEND_PREFIX, RESERVATION_PREFIX)):
                _check(key not in spends, "OFFLINE_ACCOUNTING_DUPLICATE_CHARGE", f"ledger charges {key} twice")
                spends[key] = {"seq": event["seq"], "allocation_id": part["child_allocation_id"],
                               "agent": part["child_agent_id"], "amount": (move["usd_micros"], move["calls"])}
            continue
        reservation = event.get("reservation_id")
        if event.get("transition") in {"reserve", "release"} and isinstance(reservation, str) \
                and reservation.startswith(RESERVATION_PREFIX):
            lease_id = reservation.removeprefix(RESERVATION_PREFIX)
            holds.setdefault(lease_id, {"reserve": [], "release": []})[event["transition"]].append(event)
    return spends, holds, remainders


def _hold_amounts(rows: list[Mapping[str, Any]], allocation_id: str) -> tuple[int, int] | None:
    money = calls = 0
    for row in rows:
        if row.get("allocation_id") != allocation_id or not _int(row.get("amount")):
            return None
        if row.get("unit") == "usd_micros":
            money += row["amount"]
        elif row.get("unit") == "calls":
            calls += row["amount"]
        else:
            return None
    return money, calls


def account_lease(lease: Mapping[str, Any], walk: Mapping[str, Any], spends: dict, holds: dict,
                  remainders: dict) -> dict[str, Any]:
    """Join one lease's allowed entries to the signed ledger. Consumes matched ``spends``."""

    allocation = lease["allocation"]["allocation_id"]
    hold = lease["hold"]
    rows = holds.pop(lease["id"], {"reserve": [], "release": []})
    units = {row.get("unit") for row in rows["reserve"]}
    reserved = _hold_amounts(rows["reserve"], allocation)
    _check(len(rows["reserve"]) == 2 and units == {"usd_micros", "calls"}
           and reserved == (hold["usd_micros"], hold["calls"]), "OFFLINE_ACCOUNTING_HOLD_MISMATCH",
           f"ledger hold for lease {lease['id']} does not match the lease")
    settled_money = settled_calls = 0
    uncharged = []
    for sequence, envelope in sorted(walk["chain"].items()):
        row = envelope["payload"]
        if row["decision"] != "allow":
            continue
        charge = spends.pop(SPEND_PREFIX + digest(envelope), None)
        if charge is None:
            uncharged.append(sequence)
            continue
        _check(charge["allocation_id"] == allocation and charge["agent"] == lease["holder"]
               and charge["amount"] == (row.get("cost_usd_micros"), 1), "OFFLINE_ACCOUNTING_CHARGE_MISMATCH",
               f"ledger charge for entry {sequence} is on another slice or for another amount")
        settled_money += charge["amount"][0]
        settled_calls += 1
    left_money, left_calls = hold["usd_micros"] - settled_money, hold["calls"] - settled_calls
    _check(left_money >= 0 and left_calls >= 0, "OFFLINE_ACCOUNTING_HOLD_EXCEEDED",
           f"ledger charges lease {lease['id']} beyond its hold")
    unreported = spends.pop(RESERVATION_PREFIX + lease["id"] + UNREPORTED_SUFFIX, None)
    if unreported is None and uncharged:
        raise _disproved("OFFLINE_ACCOUNTING_MISSING_CHARGE",
                         f"allowed entries {uncharged} of lease {lease['id']} have no ledger charge")
    released = _hold_amounts(rows["release"], allocation)
    _check(released is not None, "OFFLINE_ACCOUNTING_RELEASE_MISMATCH",
           f"ledger release for lease {lease['id']} is on another slice or malformed")
    # D14: only a lease whose signed anchor is tpm may free unused calls. A file-mode close charges them.
    _check(lease["anchor"] == "tpm" or released[1] == 0, "OFFLINE_ACCOUNTING_FILE_MODE_RELEASE",
           f"ledger frees calls of lease {lease['id']}, whose signed anchor is file")
    journal_closed = journal_verdict(walk)[0] == "supported"
    detail: dict[str, Any] = {
        "lease_id": lease["id"], "anchor": lease["anchor"], "hold": _pair(hold["usd_micros"], hold["calls"]),
        "settled": _pair(settled_money, settled_calls), "outstanding": _pair(),
        "charged_without_journal": _pair(), "released": _pair(*released), "history_after_close": 0,
    }
    if unreported is not None:
        # A file-mode lease whose journal closed is charged its remainder the way close-unreported is (D14).
        file_close = lease["anchor"] == "file" and journal_closed and not uncharged
        detail["state"] = "closed_remainder_charged" if file_close else "closed_unreported"
        # Calls-only (D9): every price is 0, so the money bound is 0. The min() is kept for a priced mode.
        bound_money = min(left_money, left_calls * max(lease["prices_usd_micros"].values()))
        _check(unreported["allocation_id"] == allocation and unreported["agent"] == lease["holder"]
               and unreported["amount"] == (bound_money, left_calls), "OFFLINE_ACCOUNTING_UNREPORTED_MISMATCH",
               f"close-unreported charge for lease {lease['id']} is not the lease's remaining bound")
        _check(released == (left_money - bound_money, 0), "OFFLINE_ACCOUNTING_RELEASE_MISMATCH",
               f"lease {lease['id']} frees other than the money beyond its bound")
        detail["charged_without_journal"] = _pair(*unreported["amount"])
        # A journal that arrives after close-unreported is history. The charge above covers it.
        detail["history_after_close"] = len(uncharged)
    elif rows["release"]:
        detail["state"] = "closed"
        _check(journal_closed, "OFFLINE_ACCOUNTING_RELEASED_WITHOUT_CLOSE",
               f"ledger releases lease {lease['id']} without a closed journal")
        _check(released == (left_money, left_calls), "OFFLINE_ACCOUNTING_RELEASE_MISMATCH",
               f"ledger release for lease {lease['id']} is not the unspent hold")
    else:
        detail["state"] = "open"
        detail["outstanding"] = _pair(left_money, left_calls)
    remainder = remainders.get(allocation)
    _check(remainder is not None, "OFFLINE_ACCOUNTING_SLICE_MISSING",
           f"the signed ledger has no slice {allocation}")
    slice_left = (remainder["usd_micros"], remainder["calls"])
    outstanding = (detail["outstanding"]["usd_micros"], detail["outstanding"]["calls"])
    _check(all(left >= held for left, held in zip(slice_left, outstanding)),
           "OFFLINE_ACCOUNTING_OUTSTANDING_EXCEEDS_SLICE",
           f"lease {lease['id']} could still spend more than its slice has left")
    detail["slice_signed_remainder"] = _pair(*slice_left)
    # Outstanding is what the site could have spent and Keel has not seen. It is never available.
    detail["available_outside_lease"] = _pair(*(left - held for left, held in zip(slice_left, outstanding)))
    if hold["usd_micros"] > 0:
        raise _insufficient("OFFLINE_ACCOUNTING_PRICED_MODE_UNSUPPORTED",
                            f"lease {lease['id']} holds money; only calls-only accounting is checked (D9)")
    return detail


# --- Export level -------------------------------------------------------------


def _subject(lease_id: str | None, verdict: str, code: str, message: str, evidence: list[str]):
    from .verdicts import VerdictSubject

    return VerdictSubject(type="offline_lease", id=lease_id, verdict=verdict, reason_code=code,
                          message=message, evidence=evidence)


def _claim(name: str, subjects: list, evidence: list[str], epistemic_state: dict[str, str] | None = None,
           *, verdict: str | None = None, code: str | None = None, message: str | None = None):
    from .verdicts import ClaimVerdict

    return ClaimVerdict(name=name, subjects=subjects, verdict=verdict, semantics=[], evidence=evidence,
                        epistemic_state=epistemic_state, reason_code=code, message=message)


def _body(document: Mapping[str, Any]) -> Mapping[str, Any]:
    body = document.get("body")
    if isinstance(body, Mapping) and "offline_leases" in body:
        return body
    return document


def verify_offline_export(document: Mapping[str, Any], *, issuer_keys: Iterable[Mapping[str, Any]],
                          key_manifest_source: str | None) -> dict[str, Any]:
    """Adjudicate the three offline claims for one export.

    ``issuer_keys`` are Keel's Permit signing keys. ``key_manifest_source`` is
    the same trust root as a path or URL, used by the signed ledger replay.
    Returns ``{"claims": [...], "leases": [...], "totals": {...}}``.
    """

    from .verifier import _adjudicate_budget_partition_ledger_v2

    keys = list(issuer_keys)
    body = _body(document)
    entries = body.get("offline_leases")
    reports = body.get("offline_decisions", [])
    lease_evidence = ["body.offline_leases", "trust_root"]
    journal_evidence = ["body.offline_leases", "body.offline_decisions", "trust_root"]
    accounting_evidence = ["body.offline_decisions", "body.budget_allocation_events",
                           "body.budget_partition_ledger_head", "trust_root"]
    if not isinstance(entries, list) or not entries or not isinstance(reports, list):
        empty = ("insufficient_evidence", "OFFLINE_LEASES_MISSING", "export carries no offline leases")
        return {"claims": [_claim(name, [], evidence, verdict=empty[0], code=empty[1], message=empty[2]).to_dict()
                           for name, evidence in ((LEASE_CLAIM, lease_evidence), (JOURNAL_CLAIM, journal_evidence),
                                                  (ACCOUNTING_CLAIM, accounting_evidence))],
                "leases": [], "totals": {}}

    ledger_claims = _adjudicate_budget_partition_ledger_v2(body, key_manifest_source=key_manifest_source)
    ledger = ledger_claims[0].to_dict() if ledger_claims else {
        "verdict": "insufficient_evidence", "reason_code": "BUDGET_PARTITION_LEDGER_V2_HEAD_MISSING",
        "message": "signed allocation ledger head or event rows are missing"}
    ledger_ok = ledger["verdict"] == "supported"
    raw_events = body.get("budget_allocation_events")
    events = [dict(row) for row in raw_events if isinstance(row, Mapping)] if isinstance(raw_events, list) else []
    project = (body.get("budget_partition_ledger_head") or {}).get("project_id")

    lease_subjects, journal_subjects, accounting_subjects, details = [], [], [], []
    labels = {"tpm": 0, "file": 0, "decided_after_revocation": 0}
    leases: list[tuple[Mapping[str, Any], str, dict]] = []
    seen: set[str] = set()
    disputed: list = []
    by_lease: dict[str, list] = {}
    for envelope in reports:
        payload = envelope.get("payload") if isinstance(envelope, Mapping) else None
        by_lease.setdefault(payload.get("lease_id") if isinstance(payload, Mapping) else None, []).append(envelope)

    for entry in entries:
        bundle = entry.get("bundle") if isinstance(entry, Mapping) else None
        result = verify_lease_v2(bundle, keys) if isinstance(bundle, Mapping) else {
            "verdict": "disproved", "reason_code": "OFFLINE_LEASE_MALFORMED", "message": "lease entry has no bundle"}
        lease = result.get("lease")
        lease_id = lease.get("id") if isinstance(lease, Mapping) else None
        try:
            listed = bundle["lease"]["payload"]["id"]
        except (TypeError, KeyError):
            listed = None
        duplicate = listed in seen
        if isinstance(listed, str):
            seen.add(listed)
        verdict, code, message = result["verdict"], result["reason_code"], result["message"]
        if lease is not None and verdict != "disproved":
            try:
                if duplicate:
                    raise _disproved("OFFLINE_LEASE_DUPLICATE", "export lists the lease twice")
                if project is not None and lease["project"] != project:
                    raise _disproved("OFFLINE_LEASE_PROJECT_MISMATCH", "lease is for another project")
                if ledger_ok:
                    _check_slice(lease, events)
                elif verdict == "supported":
                    verdict, code, message = ("insufficient_evidence", "OFFLINE_LEASE_SLICE_UNVERIFIED",
                                              "the signed ledger is not supported, so the slice cannot be checked")
            except Finding as finding:
                verdict, code, message = finding.verdict, finding.code, finding.message
        lease_subjects.append(_subject(lease_id, verdict, code, message, lease_evidence))
        if lease is None or verdict == "disproved":
            # Entries and charges for a listed lease stay with that lease's verdict.
            disputed.extend(by_lease.pop(listed, []) if isinstance(listed, str) else [])
            journal_subjects.append(_subject(lease_id, "insufficient_evidence", "OFFLINE_JOURNAL_LEASE_UNVERIFIED",
                                             "the lease did not verify, so its journal cannot be checked",
                                             journal_evidence))
            accounting_subjects.append(_subject(lease_id, "insufficient_evidence",
                                                "OFFLINE_ACCOUNTING_LEASE_UNVERIFIED",
                                                "the lease did not verify, so its charges cannot be joined",
                                                accounting_evidence))
            continue
        labels[lease["anchor"]] += 1
        revocations = entry.get("revocations", [])
        own = by_lease.pop(lease_id, [])
        try:
            if not isinstance(revocations, list):
                raise _disproved("OFFLINE_JOURNAL_REVOCATION_INVALID", "revocations must be a list")
            walk = check_journal(lease, result["issuer_key"], own, revocations)
        except Finding as finding:
            disputed.extend(own)
            journal_subjects.append(_subject(lease_id, finding.verdict, finding.code, finding.message,
                                             journal_evidence))
            accounting_subjects.append(_subject(lease_id, "insufficient_evidence",
                                                "OFFLINE_ACCOUNTING_JOURNAL_UNVERIFIED",
                                                "the journal did not verify, so its charges cannot be joined",
                                                accounting_evidence))
            continue
        except (*_MALFORMED, InvalidSignature) as exc:
            disputed.extend(own)
            journal_subjects.append(_subject(lease_id, "disproved", "OFFLINE_JOURNAL_MALFORMED",
                                             str(exc) or type(exc).__name__, journal_evidence))
            accounting_subjects.append(_subject(lease_id, "insufficient_evidence",
                                                "OFFLINE_ACCOUNTING_JOURNAL_UNVERIFIED",
                                                "the journal did not verify, so its charges cannot be joined",
                                                accounting_evidence))
            continue
        labels["decided_after_revocation"] += walk["decided_after_revocation"]
        journal_subjects.append(_subject(lease_id, *journal_verdict(walk), journal_evidence))
        leases.append((lease, lease_id, walk))

    if any(lease_id is not None for lease_id in by_lease):
        journal_subjects.append(_subject(None, "disproved", "OFFLINE_JOURNAL_UNKNOWN_LEASE",
                                         "journal entries name a lease that is not in the export", journal_evidence))

    accounting_state: dict[str, str] = {}
    if not ledger_ok:
        verdict = "disproved" if ledger["verdict"] == "disproved" else "insufficient_evidence"
        for _lease, lease_id, _walk in leases:
            accounting_subjects.append(_subject(lease_id, verdict, "OFFLINE_ACCOUNTING_LEDGER_NOT_SUPPORTED",
                                                f"{LEDGER_CLAIM} is {ledger['verdict']}: {ledger.get('message')}",
                                                accounting_evidence))
    else:
        try:
            spends, holds, remainders = _ledger_rows(events)
        except Finding as finding:
            spends, holds, remainders = None, None, None
            for _lease, lease_id, _walk in leases:
                accounting_subjects.append(_subject(lease_id, finding.verdict, finding.code, finding.message,
                                                    accounting_evidence))
        if spends is not None:
            for lease, lease_id, walk in leases:
                try:
                    detail = account_lease(lease, walk, spends, holds, remainders)
                except Finding as finding:
                    accounting_subjects.append(_subject(lease_id, finding.verdict, finding.code, finding.message,
                                                        accounting_evidence))
                    continue
                details.append(detail)
                accounting_subjects.append(_subject(
                    lease_id, "supported", "OFFLINE_ACCOUNTING_MATCHED",
                    f"lease is {detail['state']}: {detail['settled']['calls']} calls settled, "
                    f"{detail['outstanding']['calls']} outstanding, "
                    f"{detail['charged_without_journal']['calls']} charged without a journal",
                    accounting_evidence))
            in_dispute = {SPEND_PREFIX + digest(envelope) for envelope in disputed}
            extra = sorted(key for key in spends if key.startswith(SPEND_PREFIX) and key not in in_dispute)
            unknown = sorted({*holds, *(key.removeprefix(RESERVATION_PREFIX).removesuffix(UNREPORTED_SUFFIX)
                                        for key in spends if key.startswith(RESERVATION_PREFIX))} - seen)
            if extra:
                accounting_subjects.append(_subject(None, "disproved", "OFFLINE_ACCOUNTING_CHARGE_WITHOUT_ENTRY",
                                                    f"{len(extra)} ledger charges match no journal entry",
                                                    accounting_evidence))
            if unknown:
                accounting_subjects.append(_subject(None, "disproved", "OFFLINE_ACCOUNTING_UNKNOWN_LEASE",
                                                    f"the ledger holds or charges leases not in the export: {unknown}",
                                                    accounting_evidence))
    totals = {name: _pair(sum(row[name]["usd_micros"] for row in details), sum(row[name]["calls"] for row in details))
              for name in ("settled", "outstanding", "charged_without_journal")}
    if details:
        accounting_state = {
            "settled_calls": str(totals["settled"]["calls"]),
            "outstanding_calls": str(totals["outstanding"]["calls"]),
            "charged_without_journal_calls": str(totals["charged_without_journal"]["calls"]),
            "outstanding": "never_counted_as_available",
        }
    journal_state = {"anchor_tpm": str(labels["tpm"]), "anchor_file": str(labels["file"]),
                     "decided_after_revocation": str(labels["decided_after_revocation"]),
                     "no_receipt": "not_checked"}
    claims = [
        _claim(LEASE_CLAIM, lease_subjects, lease_evidence),
        _claim(JOURNAL_CLAIM, journal_subjects, journal_evidence, journal_state),
        _claim(ACCOUNTING_CLAIM, accounting_subjects, accounting_evidence, accounting_state or None),
    ]
    return {"claims": [claim.to_dict() for claim in claims], "ledger": ledger, "leases": details, "totals": totals}


def _check_slice(lease: Mapping[str, Any], events: list[Mapping[str, Any]]) -> None:
    """The lease's slice exists in the signed ledger as named, and the hold fit it when it was taken."""

    allocation = lease["allocation"]
    allocate = None
    remainder = None
    reserve_seq = min((row["seq"] for row in events if row.get("transition") == "reserve"
                       and row.get("reservation_id") == RESERVATION_PREFIX + lease["id"]), default=None)
    for event in sorted(events, key=lambda row: row["seq"]):
        part = event.get("conservation")
        if not (isinstance(part, Mapping) and part.get("version") == "keel.budget_partition_event.v2"
                and part.get("child_allocation_id") == allocation["allocation_id"]):
            continue
        if part["movement"]["kind"] == "allocate":
            allocate = part
        if reserve_seq is None or event["seq"] < reserve_seq:
            remainder = part["child_remainder"]
    _check(allocate is not None and allocate["parent_allocation_id"] == allocation["parent_allocation_id"]
           and allocate["child_agent_id"] == lease["holder"]
           and (allocate["movement"]["usd_micros"], allocate["movement"]["calls"])
           == (allocation["cap_usd_micros"], allocation["cap_calls"]),
           "OFFLINE_LEASE_SLICE_MISMATCH", "the lease's slice differs from the signed ledger")
    _check(remainder is not None and lease["hold"]["calls"] <= remainder["calls"]
           and lease["hold"]["usd_micros"] <= remainder["usd_micros"],
           "OFFLINE_LEASE_SLICE_EXCEEDED", "the hold is larger than what the slice had left when it was taken")
