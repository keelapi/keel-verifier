"""Offline verification for the experimental inspection-records fixture."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections import Counter
from datetime import datetime
from typing import Any

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .decision_context import present_context, valid_context

LEASE = "inspection.lease.v1"
STATUS = "inspection.status_grant.v1"
HOLDER = "inspection.holder_proof.v1"
DECISION = "inspection.decision.v1"
ADMISSION = "inspection.admission.v1"
COLLECTION = "inspection.collection.v1"
SERVICE = "inspection.service_history.v1"
EXPORT = "inspection.export.v1"
REVOCATION = "inspection.revocation.v1"
MONITOR = "inspection.monitor.v1"
OPERATION = "annotation.append"
AUDIENCE = "inspection-records"


def canonical(value: Any) -> bytes:
    return rfc8785.dumps(value)


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def decode(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def key_digest(public_key: str) -> str:
    return hashlib.sha256(decode(public_key)).hexdigest()


def signed_payload(envelope: dict, key: str, profile: str) -> dict:
    if set(envelope) != {"payload", "signature"}:
        raise ValueError("invalid signed envelope")
    payload = envelope["payload"]
    if payload["type"] != profile:
        raise ValueError("unexpected signed profile")
    Ed25519PublicKey.from_public_bytes(decode(key)).verify(
        decode(envelope["signature"]), canonical(payload)
    )
    return payload


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def six_digit_fraction(value: str) -> str:
    """Python 3.10 reads only three or six decimals. 3.11 reads any number and drops those past six."""

    return re.sub(r"(?<=:[0-9]{2})\.([0-9]+)(?=[Z+-]|\Z)", lambda part: "." + part[1][:6].ljust(6, "0"), value, count=1)


def timestamp(value: str) -> int:
    date = datetime.fromisoformat(six_digit_fraction(value.replace("Z", "+00:00")))
    require(date.utcoffset() is not None, "edge timestamp lacks offset")
    return int(date.timestamp() * 1000)


def verify_lease(bundle: dict, trust: dict) -> dict:
    lease = signed_payload(bundle["lease"], trust["issuer"], LEASE)
    require(lease["project"] == trust["project"] and lease["audience"] == AUDIENCE
            and lease["operation"] == OPERATION, "lease audience or project")
    edge = signed_payload(bundle["edge"], trust["operator"], "authority_edge.v1")
    require(edge["signing_key"] == {"key_id": key_digest(trust["operator"]), "custody_tier": "org_key"}
            and edge["delegator"] == {"principal_id": trust["approver"], "principal_type": "user"}
            and edge["delegate"] == {"principal_id": lease["holder"], "principal_type": "agent"}
            and edge["project_id"] == lease["project"] and edge["parent_edge_digest"] is None
            and edge["creation_policy"] == {"may_delegate": False, "remaining_depth": 0}
            and edge["budget_partition"] is None and edge["scope"]["constraints"] == {}
            and edge["scope"]["action_verbs"] == ["mcp.tool.call"]
            and edge["scope"]["action_classes"] == ["tool_call"]
            and edge["scope"]["data_classes"] == ["synthetic"]
            and edge["scope"]["resources"] == {"project_id": lease["project"]},
            "edge outside direct synthetic delegation profile")
    require(digest(edge) == lease["edge_digest"], "wrong delegation edge")
    holder = trust["holders"][lease["holder"]]
    require(lease["holder_key"] == holder["holder_key"]
            and lease["enforcer_key"] == holder["enforcer_key"]
            and lease["enforcer"] == holder["enforcer"]
            and lease["holder_key"] != lease["enforcer_key"]
            and lease["monitor_key"] == trust["monitor"]
            and lease["service_key"] == trust["service"], "lease key pin mismatch")
    earliest = timestamp(edge["validity"]["not_before"])
    latest = timestamp(edge["validity"]["not_after"])
    require(earliest <= timestamp(edge["signed_at"]) < latest
            and all(type(lease[field]) is int for field in ("not_before", "expires", "epoch", "uses"))
            and earliest <= lease["not_before"] < lease["expires"] <= latest
            and lease["epoch"] > 0 and 0 < lease["uses"] <= trust["budget"],
            "lease exceeds edge validity or budget")
    require(lease["approved_by"] == trust["approver"] and lease["review_required"] is True
            and lease["audit_required"] is True and bool(lease["policy"])
            and bool(lease["records"]) and set(lease["records"]) <= set(trust["records"])
            and bool(lease["sources"]) and set(lease["sources"]) <= set(trust["sources"]),
            "lease broadens the approved policy")
    if "allocations" in trust or "allocation" in lease or "demo_prices_usd_micros" in lease:
        allocation = lease.get("allocation")
        prices = lease.get("demo_prices_usd_micros")
        require(isinstance(allocation, dict) and allocation == trust["allocations"][lease["holder"]]
                and allocation["allocation_id"] != allocation["parent_allocation_id"]
                and type(allocation["cap_usd_micros"]) is int and allocation["cap_usd_micros"] > 0
                and type(allocation["cap_calls"]) is int and allocation["cap_calls"] == lease["uses"]
                and len(lease["records"]) == 1 and lease.get("offline_policy")
                and isinstance(prices, dict) and prices and prices == trust["demo_prices_usd_micros"]
                and all(type(price) is int and price > 0 for price in prices.values())
                and ("ai.generate" not in lease["records"] or lease["offline_policy"]["model"] in prices),
                "invalid offline allocation or price")
    if "issued_at" in lease:
        require(type(lease["issued_at"]) is int and earliest <= lease["issued_at"] < lease["expires"],
                "invalid lease signing time")
    if offline := lease.get("offline_policy"):
        require(offline["version"] == "684th-policy-v1" and offline["digest"] == lease["policy"]
                and edge["policy_version"] == lease["policy"] and bool(offline["rules"])
                and set(offline["schemas"]) == set(lease["records"]), "invalid offline policy binding")

    status = signed_payload(bundle["status"], trust["issuer"], STATUS)
    require(status == {"type": STATUS, "lease_id": lease["id"], "holder": lease["holder"],
                       "project": lease["project"], "holder_key": lease["holder_key"],
                       "epoch": lease["epoch"], "operation": "lease.status",
                       "not_before": lease["not_before"], "expires": status["expires"],
                       "audit_required": True} and status["audit_required"] is True
            and type(status["expires"]) is int and lease["expires"] <= status["expires"] <= latest,
            "invalid status grant")
    return lease


def request_digest(request: dict) -> str:
    # Go hashes the same length-prefixed raw fields in the receiver. This
    # implementation operates on the observed payload bytes separately.
    values = [request[name].encode() for name in ("operation", "audience", "record", "source")]
    values.append(decode(request["content"]))
    return hashlib.sha256(b"".join(len(value).to_bytes(8, "big") + value for value in values)).hexdigest()


def verify_holder(request: dict, lease: dict, *, operation: str = OPERATION) -> str:
    value = request_digest(request)
    proof = signed_payload(request["proof"], lease["holder_key"], HOLDER)
    expected = {
        "type": HOLDER, "id": request["id"], "digest": value, "lease_id": lease["id"],
        "holder": lease["holder"], "epoch": lease["epoch"], "audience": lease["audience"],
    }
    require(proof == expected and request["operation"] == operation
            and request["audience"] == lease["audience"] and bool(request["id"]),
            "holder binding or request changed")
    if operation == OPERATION:
        require(request["record"] in lease["records"] and request["source"] in lease["sources"]
                and len(decode(request["content"])) > 0, "request outside lease scope")
    return value


INVALID = (ValueError, KeyError, TypeError, AttributeError, InvalidSignature, binascii.Error)


def _offline_outcome(request, lease, rate_count):
    import json

    from .inspection_offline import outcome

    try:
        arguments = json.loads(decode(request["content"]))
    except (ValueError, TypeError):
        return "deny", None
    return outcome(lease["offline_policy"], request, arguments, rate_count)


def verify_review(request: dict, lease: dict, trust: dict, value: str) -> None:
    signer = trust["operator"]
    if offline := lease.get("offline_policy"):
        decision, rule = _offline_outcome(request, lease, lambda _window: 0)
        if decision == "allow":
            return
        require(decision == "review" and rule.get("on_site") and offline["officer"],
                "offline policy did not authorize the request")
        signer = offline["officer"]
    approved = signed_payload(request["review"], signer, "inspection.review.v1")
    require(approved == {"type": "inspection.review.v1", "lease_id": lease["id"],
                         "id": request["id"], "digest": value, "policy": lease["policy"]},
            "review did not authorize this action")


def _clock_bounds(evidence: dict, source: str) -> tuple[int | None, int | None]:
    lower, upper = evidence.get("lower_time"), evidence.get("upper_time")
    require(all(bound is None or (type(bound) is int and bound > 0) for bound in (lower, upper)),
            f"malformed {source} clock bound")
    require(lower is None or upper is None or lower <= upper, f"reversed {source} clock interval")
    return lower, upper


def _record_missing_clock(evidence: dict, missing: list, source: str, lease_id: str, position: int) -> None:
    missing.append({"source": source, "lease_id": lease_id, "position": position,
                    "missing": [field for field in ("lower_time", "upper_time") if evidence.get(field) is None]})


def _check_window(evidence: dict, start: int, deadline: int, missing: list,
                  source: str, lease_id: str, position: int, *, allowed: bool = True) -> bool:
    """Validate the named signer's clock evidence without inventing a bound."""
    lower, upper = _clock_bounds(evidence, source)
    if allowed:
        require((lower is None or start <= lower) and (upper is None or upper < deadline),
                f"{source} clock interval contradicts disposition")
    if lower is None or upper is None:
        _record_missing_clock(evidence, missing, source, lease_id, position)
        return False
    require((start <= lower and upper < deadline) == allowed,
            f"{source} clock interval contradicts disposition")
    return True


def _monitor_timing_refusal(decision: dict, lease: dict, expires: int, missing: list) -> str | None:
    before_start = "observation_before_lease_start"
    invalid = "invalid_observation"
    start = lease["not_before"]
    reason = decision["reason"]
    upper = decision.get("upper_time")
    # A refusal can report an unavailable clock. The original fixture used
    # integer zero to represent this state.
    if decision.get("lower_time") is None and (upper is None or type(upper) is int and upper == 0):
        if reason == invalid:
            return invalid
    lower, upper = _clock_bounds(decision, "monitor")
    if upper is not None and upper >= expires:
        return invalid
    if lower is not None and upper is not None:
        return before_start if lower < start else None

    # Validate what each present bound can establish, then replay the signed
    # outcome for chain continuity. Missing evidence keeps the verdict incomplete.
    _record_missing_clock(decision, missing, "monitor", lease["id"], decision["sequence"])
    if reason == before_start:
        require(lower is None or lower < start, "monitor clock contradicts pre-start refusal")
        return before_start
    if reason == invalid:
        return invalid
    require((lower is None or start <= lower < expires) and (upper is None or start <= upper),
            "monitor clock contradicts accepted version")
    return None


def _monitor_observation(envelope: dict, key: str) -> dict:
    observation = signed_payload(envelope, key, MONITOR)
    require(set(observation) == {"type", "lease_id", "version", "expires", "reason", "policy"}
            and all(type(observation[field]) is int and 0 < observation[field] < 2**53
                    for field in ("version", "expires"))
            and all(type(observation[field]) is str and observation[field] and observation[field].isascii()
                    for field in ("lease_id", "reason")),
            "invalid observation shape")
    policy = observation["policy"]
    require(isinstance(policy, dict)
            and set(policy) == {"blocked", "deferred", "review", "audit", "status"}
            and all(type(policy[field]) is bool for field in ("review", "audit", "status"))
            and all(isinstance(policy[field], list) and all(type(source) is str and source.isascii() for source in policy[field])
                    for field in ("blocked", "deferred")), "invalid monitor policy shape")
    return observation


def _verify_controls(decision: dict, lease: dict, trust: dict,
                     issued_revocations: list, state: dict, clock_evidence_missing: list) -> None:
    kind = decision["decision"]
    reason = decision["reason"]
    policy = state["policy"]
    if "observation" in decision:
        old = digest(policy)
        require(decision["old_policy"] == old, "prior policy digest mismatch")
        prior_version = state["monitor_version"]
        try:
            observation = _monitor_observation(decision["observation"], trust["monitor"])
            current = observation["lease_id"] == lease["id"] and observation["version"] > prior_version
        except INVALID:
            current = False
        refusal = "invalid_observation"
        if current:
            refusal = _monitor_timing_refusal(decision, lease, observation["expires"], clock_evidence_missing)
        if refusal is None:
            state["monitor_version"] = observation["version"]
            proposed = observation["policy"]
            blocked, deferred = set(proposed["blocked"] or []), set(proposed["deferred"] or [])
            tighter = (all(proposed[field] is True for field in ("audit", "review", "status"))
                       and blocked | deferred <= set(lease["sources"])
                       and set(policy["blocked"] or []) <= blocked
                       and set(policy["deferred"] or []) <= blocked | deferred)
            if tighter:
                require(kind == "policy" and reason == "tightened", "valid tightening was misreported")
                policy = proposed
                state["policy"] = proposed
            else:
                require(kind == "deny" and reason == "policy_widening_or_safeguard_removed",
                        "policy weakened minimum service or safeguards")
        else:
            require(kind == "deny" and reason == refusal, "monitor refusal contradicts signed observation or clock")
        require(decision["new_policy"] == digest(policy), "resulting policy digest mismatch")
        versions = {"monitor_version_before": prior_version, "monitor_version_after": state["monitor_version"]}
        if any(field in decision for field in versions):
            require(all(type(decision.get(field)) is int and decision[field] == expected
                        for field, expected in versions.items()), "accepted monitor version mismatch")
    if "revocation" in decision:
        update = decision["revocation"]
        revoke = signed_payload(update, trust["issuer"], REVOCATION)
        require(update in issued_revocations and revoke["lease_id"] == lease["id"]
                and kind == "policy" and reason == "revocation_installed",
                "local installation lacks an issued revocation")
        target = revoke["target"]
        state[target] = max(state[target], revoke["epoch"])
    if "refused_revocation" in decision:
        # The enforcer records revocation attempts it refused. A refusal is
        # honest only if the update was not a valid issuer revocation for
        # this lease; otherwise the enforcer hid a real revocation.
        require(kind == "deny" and reason == "invalid_revocation" and "revocation" not in decision,
                "refused revocation misreported")
        try:
            refused = signed_payload(decision["refused_revocation"], trust["issuer"], REVOCATION)
            genuine = (refused["project"] == trust["project"] and refused["lease_id"] == lease["id"]
                       and refused["target"] in {"write", "status"}
                       and all(type(refused[field]) is int and 0 < refused[field] < 2**63
                               for field in ("epoch", "issued")))
        except INVALID:
            genuine = False
        require(not genuine, "enforcer refused a valid revocation")
    require(decision["policy_digest"] == digest(policy), "unexpected report policy")
    if "request" in decision:
        request = decision["request"]
        operation = "lease.status" if request["operation"] == "lease.status" else OPERATION
        try:
            holder_digest = verify_holder(request, lease, operation=operation)
        except INVALID:
            require(decision["proof_valid"] is False, "invalid proof reported as valid")
        else:
            require(decision["proof_valid"] is True and holder_digest == decision["request_digest"],
                    "valid proof missing from report")
        if kind == "allow":
            require(request["source"] not in (policy["blocked"] or [])
                    and request["source"] not in (policy["deferred"] or [])
                    and state["write"] < lease["epoch"], "admission followed a local restriction")
        if kind == "status":
            require(decision["proof_valid"] is True and state["status"] < lease["epoch"], "status disclosure lacked authority")


def verify_inspection_export(envelope: dict, trust: dict) -> dict:
    """Return distinct authorization, receipt, change, and coverage findings."""
    try:
        return _verify_export(envelope, trust)
    except INVALID as exc:
        return {"verdict": "invalid", "reason": str(exc) or type(exc).__name__, "actions": []}


def service_history_relation(previous: dict, observed: dict) -> tuple[str, str | None]:
    """Compare two validated observations of the same append-only service."""
    fields = ("arrivals", "history", "installations")
    extends = all(observed[field][:len(previous[field])] == previous[field] for field in fields)
    prefix = all(previous[field][:len(observed[field])] == observed[field] for field in fields)
    if extends and prefix and previous["closed"] == observed["closed"]:
        return "duplicate", None
    if prefix and (not extends or previous["closed"]):
        if observed["closed"] and (not previous["closed"] or observed["history"] != previous["history"]):
            return "conflict", "service history conflicts with prior closure"
        return "stale", None
    if not extends:
        return "conflict", "service history fork"
    if previous["closed"]:
        if not observed["closed"]:
            return "conflict", "observation window reopened"
        if observed["history"] != previous["history"]:
            return "conflict", "service history contains commits after closure"
    return "advance", None


def _check_observer(observation: dict, trust: dict) -> None:
    require(observation["audience"] == AUDIENCE and observation["operator"] == "Keel"
            and observation["project"] == trust["project"]
            and type(observation["closed"]) is bool, "wrong service observer")
    require(all(isinstance(observation[field], list) for field in ("arrivals", "history", "installations")),
            "invalid service observation streams")


def _rejected_service_snapshots(bundle: dict, trust: dict, leases: dict, statuses: dict,
                                chains: dict, revocations: list, accepted: dict | None) -> list[dict]:
    records = bundle.get("rejected_service_snapshots", [])
    require(isinstance(records, list), "invalid rejected service snapshot list")
    rejected = {}
    for record in records:
        require(set(record) == {"digest", "reason", "snapshot"}, "invalid rejected service snapshot record")
        snapshot = record["snapshot"]
        observed = signed_payload(snapshot, trust["service"], SERVICE)
        fingerprint = record["digest"]
        require(observed["project"] == trust["project"] and fingerprint == digest(snapshot)
                and fingerprint not in rejected and type(record["reason"]) is str and bool(record["reason"]),
                "invalid rejected service snapshot binding")
        finding = {"digest": fingerprint, "reason": record["reason"], "service_commits": [], "overruns": []}
        rejected[fingerprint] = finding
        try:
            _check_observer(observed, trust)
            # Evaluate receiver observations independently of the competing report chain.
            # A conflict in that chain must not hide witnessed receiver commits.
            empty_chains = {lease_id: {} for lease_id in leases}
            gaps = {lease_id: {"missing": []} for lease_id in leases}
            clock_missing = []
            _, overruns = check_history(observed, leases, statuses, empty_chains, {}, gaps, trust,
                                        revocations, clock_missing)
            finding.update(service_commits=[{"lease_id": row["lease_id"], "id": row["request"]["id"],
                                             "digest": row["digest"], "revision": row["revision"]}
                                            for row in observed["history"]],
                           overruns=overruns, observation_closed=observed["closed"],
                           clock_evidence_missing=clock_missing)
            require(not overruns, "service observed effects above the lease allocation")
            check_history(observed, leases, statuses, chains, {}, gaps, trust, revocations, [])
            relation, conflict = service_history_relation(accepted, observed) if accepted is not None else ("advance", None)
            if conflict is not None:
                raise ValueError(conflict)
            finding["classification"] = "unresolved" if relation == "advance" else relation
        except INVALID as exc:
            finding.update(classification="conflict", verification_reason=str(exc) or type(exc).__name__)
    return list(rejected.values())


def verify_offline_context(decision: dict, lease: dict) -> str:
    """Bind the marker to an already verified report and its signed lease."""

    marker = decision["decision_context"]
    require(valid_context(marker, mode="offline"), "invalid offline decision context")
    lower, upper = _clock_bounds(decision, "offline decision")
    require(lower is not None and upper is not None
            and lease["not_before"] <= lower <= upper < lease["expires"],
            "offline context lacks lease time proof")
    require(marker["enforcer_id"] == lease["enforcer"] and marker["lease_id"] == lease["id"]
            and marker["lease_signed_at"] == lease.get("issued_at")
            and marker["lease_signed_at"] <= lower and marker["link_down_since"] <= lower
            and marker["site"] == "bramson" and decision["proof_valid"] is True,
            "offline context does not match signed lease authority")
    kind = decision["decision"]
    expected_approval = {
        "allow": "within_lease", "review": "awaiting_keel_review", "deny": "refused", "throttle": "refused",
    }.get(kind)
    if kind == "allow":
        for rule in (lease.get("offline_policy") or {}).get("rules", []):
            if rule["index"] == decision.get("rule_index") and rule["action"] == "review":
                expected_approval = "on_site_officer"
                break
    require(marker["approval"] == expected_approval, "offline context misstates approval path")
    return present_context(marker)


def _verify_export(envelope: dict, trust: dict) -> dict:
    bundle = signed_payload(envelope, trust["issuer"], EXPORT)
    require(bundle["project"] == trust["project"], "wrong export project")
    leases = {}
    statuses = {}
    holders = set()
    for entry in bundle["leases"]:
        lease = verify_lease(entry, trust)
        require(lease["id"] not in leases and lease["holder"] not in holders,
                "duplicate leased allocation")
        holders.add(lease["holder"])
        leases[lease["id"]] = lease
        statuses[lease["id"]] = entry["status"]["payload"]
    revocations = bundle["revocations"]
    for update in revocations:
        revoke = signed_payload(update, trust["issuer"], REVOCATION)
        require(revoke["project"] == trust["project"] and revoke["lease_id"] in leases
                and revoke["target"] in {"write", "status"} and type(revoke["epoch"]) is int
                and revoke["epoch"] > 0 and type(revoke["issued"]) is int and revoke["issued"] > 0,
                "invalid issuer revocation")
    parent = bundle["unallocated"]
    require(type(parent) is int and parent >= 0
            and sum(lease["uses"] for lease in leases.values()) + parent == trust["budget"],
            "issuer allocations do not conserve the parent budget")
    chains: dict[str, dict[int, dict]] = {key: {} for key in leases}
    actions: dict[tuple[str, str], dict] = {}
    clock_evidence_missing = []
    contexts = []
    for report in bundle["reports"]:
        lease_id = report["payload"]["lease_id"]
        lease = leases[lease_id]
        decision = signed_payload(report, lease["enforcer_key"], DECISION)
        require(decision["enforcer"] == lease["enforcer"] and decision["holder"] == lease["holder"]
                and decision["epoch"] == lease["epoch"] and decision["lease_policy"] == lease["policy"]
                and decision["edge_digest"] == lease["edge_digest"]
                and decision["provenance"] == "agent_reported", "report identity or provenance")
        sequence = decision["sequence"]
        require(type(sequence) is int and 0 < sequence <= 100000 and
                decision["decision"] in {"allow", "deny", "review", "throttle", "status", "policy"},
                "report sequence or decision")
        if sequence in chains[lease_id]:
            require("allocation" not in lease, "duplicate allowance report")
            require(chains[lease_id][sequence] == report, "conflicting reports")
            continue
        chains[lease_id][sequence] = report
        if "decision_context" in decision:
            contexts.append({"lease_id": lease_id, "sequence": sequence,
                             "summary": verify_offline_context(decision, lease)})
        if decision["decision"] == "allow":
            request = decision["request"]
            deadline = decision["deadline"]
            require(verify_holder(request, lease) == decision["request_digest"]
                    and type(deadline) is int and lease["not_before"] < deadline <= lease["expires"],
                    "admission scope or deadline")
            timed = _check_window(decision, lease["not_before"], deadline, clock_evidence_missing,
                                  "decision", lease_id, sequence)
            verify_review(request, lease, trust, decision["request_digest"])
            action = (lease_id, request["id"])
            require(action not in actions, "double charge for logical action")
            actions[action] = {"lease_id": lease_id, "id": request["id"], "authorization": "allow" if timed else "unknown",
                               "provenance": "agent_reported", "label": "Reported by the agent",
                               "receipt": "unknown", "change": "unknown"}
        elif decision["decision"] == "status":
            grant = statuses[lease_id]
            request = decision["request"]
            operation = request["operation"]
            require(operation in {"lease.status", OPERATION} and decision["proof_valid"] is True
                    and verify_holder(request, lease, operation=operation) == decision["request_digest"],
                    "status disclosure lacked holder proof")
            _check_window(decision, grant["not_before"], grant["expires"], clock_evidence_missing,
                          "status", lease_id, sequence)
    gaps = {}
    for lease_id, chain in chains.items():
        remaining = leases[lease_id]["uses"]
        require(sum(r["payload"]["decision"] == "allow" for r in chain.values()) <= remaining,
                "reported charges exceed the lease")
        seq = 0
        prev = ""
        counter = 0
        allowed_times = []
        state = {"monitor_version": 0, "write": 0, "status": 0,
                 "policy": {"blocked": None, "deferred": None, "review": True, "audit": True, "status": True}}
        while seq + 1 in chain:
            seq += 1
            row = chain[seq]
            decision = row["payload"]
            charge = int(decision["decision"] == "allow")
            require(decision["predecessor"] == prev and type(decision["before"]) is int
                    and type(decision["after"]) is int and decision["before"] == remaining
                    and decision["after"] == remaining - charge >= 0, "broken decision chain or balance")
            _verify_controls(decision, leases[lease_id], trust, revocations, state, clock_evidence_missing)
            lease = leases[lease_id]
            if lease.get("offline_policy"):
                observed = decision["tpm_counter"]
                require(type(observed) is int and observed > counter, "offline TPM counter regressed")
                counter = observed
                over_price = decision["reason"] == "insufficient_ai_budget"
                if "allocation" in lease and (charge or over_price):
                    price = (lease["demo_prices_usd_micros"][lease["offline_policy"]["model"]]
                             if lease["records"] == ["ai.generate"] else 0)
                    available = lease["allocation"]["cap_usd_micros"] - (lease["uses"] - remaining) * price
                    require(remaining > 0 and (price > available) == over_price
                            and "decision_context" in decision, "incorrect AI allowance decision")
                    if charge:
                        require(type(decision.get("cost_usd_micros")) is int
                                and decision["cost_usd_micros"] == price, "incorrect model debit")
                    else:
                        require(decision["decision"] == "deny" and "cost_usd_micros" not in decision
                                and verify_holder(decision["request"], lease) == decision["request_digest"],
                                "invalid budget refusal")
                if charge or over_price or decision["reason"] in {"pending", "rate_exceeded", "policy_denied", "invalid_tool_arguments"}:
                    lower, upper = _clock_bounds(decision, "offline decision")
                    require(lower is not None and upper is not None and lease["not_before"] <= lower
                            and upper < lease["expires"], "offline decision outside lease time")
                    expected, rule = _offline_outcome(
                        decision["request"], lease,
                        lambda window: sum(prior >= lower - window for prior in allowed_times),
                    )
                    if charge and expected == "review":
                        verify_review(decision["request"], lease, trust, decision["request_digest"])
                        expected = "allow"
                    if over_price:
                        require("allocation" in lease and expected == "allow", "false budget refusal")
                        expected = "deny"
                    require(expected == decision["decision"]
                            and (rule is None or rule["index"] == decision.get("rule_index")),
                            "offline report disagrees with the signed policy")
                    if charge:
                        allowed_times.append(upper)

            remaining -= charge
            prev = digest(row)
        receipt = bundle["collections"].get(lease_id)
        if receipt is not None:
            signed = signed_payload(receipt, trust["issuer"], COLLECTION)
            require(signed == {"type": COLLECTION, "lease_id": lease_id,
                               "sequence": seq, "head": prev}, "wrong collection receipt")
        gaps[lease_id] = {"contiguous": seq, "missing": sorted(set(range(1, max(chain, default=0) + 1))
                                                               - set(chain)),
                          "tail": "unknown"}
    history = bundle.get("history")
    observation = None
    observation_closed = None
    unbound_arrivals = []
    if history is not None:
        observation = signed_payload(history, trust["service"], SERVICE)
        _check_observer(observation, trust)
        observation_closed = observation["closed"]
        unbound_arrivals, overruns = check_history(observation, leases, statuses, chains, actions, gaps, trust,
                                                   revocations, clock_evidence_missing)
        require(not overruns, "service observed effects above the lease allocation")
    rejected = _rejected_service_snapshots(bundle, trust, leases, statuses, chains, revocations, observation)
    classifications = {entry["classification"] for entry in rejected}
    incomplete = (clock_evidence_missing or any(gap["missing"] for gap in gaps.values())
                  or not observation_closed or any(action["change"] == "unknown" for action in actions.values())
                  or "unresolved" in classifications)
    return {"verdict": "invalid" if "conflict" in classifications else "incomplete" if incomplete else "verified",
            "coverage": gaps, "actions": list(actions.values()), "observation_closed": observation_closed,
            "unbound_service_arrivals": unbound_arrivals, "clock_evidence_missing": clock_evidence_missing,
            "rejected_service_snapshots": rejected,
            **({"decision_contexts": contexts} if contexts else {})}


def check_history(observation: dict, leases: dict, statuses: dict, chains: dict, actions: dict,
                  gaps: dict, trust: dict, revocations: list, clock_evidence_missing: list) -> tuple[list, list]:
    unbound = []
    installed = {}
    orders = [row["order"] for row in observation["installations"] + observation["arrivals"]]
    require(all(type(order) is int for order in orders)
            and sorted(orders) == list(range(1, len(orders) + 1))
            and [row["order"] for row in observation["arrivals"]]
            == sorted(row["order"] for row in observation["arrivals"]),
            "service observation order has gaps or conflicts")
    for installation in observation["installations"]:
        update = installation["revocation"]
        revoked = signed_payload(update, trust["issuer"], REVOCATION)
        require(update in revocations and revoked["project"] == trust["project"]
                and revoked["lease_id"] in leases, "installation lacks issuer revocation")
        installed.setdefault((revoked["lease_id"], revoked["target"]), []).append(
            (revoked["epoch"], installation["order"])
        )

    commits: dict[tuple[str, str], dict] = {}
    for revision, row in enumerate(observation["history"], 1):
        identity = (row["lease_id"], row["request"]["id"])
        require(identity not in commits and row["revision"] == revision
                and row["digest"] == request_digest(row["request"]), "invalid committed history")
        commits[identity] = row

    witnessed_commits = set()
    for arrival in observation["arrivals"]:
        if arrival["disposition"] not in {"committed", "duplicate", "deadline", "revoked", "closed", "exhausted", "tool_refused"}:
            require(arrival["disposition"] == "invalid" and arrival["revision"] == 0,
                    "unknown unbound arrival disposition")
            raw = decode(arrival["wire_b64"])
            unbound.append({"order": arrival["order"], "disposition": "invalid",
                            "wire_sha256": hashlib.sha256(raw).hexdigest()})
            continue
        received = arrival["delivery"]
        lease_id = received["lease_id"]
        lease = leases[lease_id]
        observed_wire = json.loads(decode(arrival["wire_b64"]))
        require(observed_wire == received, "wire request differs from reported receiver request")
        require(verify_lease(received["bundle"], trust) == lease, "receiver observed a different lease")
        admission = signed_payload(received["admission"], lease["enforcer_key"], ADMISSION)
        request = received["request"]
        value = verify_holder(request, lease)
        verify_review(request, lease, trust, value)
        deadline = admission["deadline"]
        require(admission["lease_id"] == lease_id and admission["holder"] == lease["holder"]
                and admission["enforcer"] == lease["enforcer"] and admission["epoch"] == lease["epoch"]
                and admission["request_digest"] == value and admission["id"] == request["id"]
                and type(deadline) is int and lease["not_before"] < deadline <= lease["expires"],
                "invalid witnessed admission")
        seq = admission["sequence"]
        order = arrival["order"]
        require(type(seq) is int and 0 < seq <= 100000, "invalid witnessed sequence")
        _check_window(admission, lease["not_before"], deadline, clock_evidence_missing,
                      "admission", lease_id, order)
        report = chains[lease_id].get(seq)
        if report is None:
            gaps[lease_id]["missing"] = sorted(set(gaps[lease_id]["missing"]) |
                                               (set(range(1, seq + 1)) - set(chains[lease_id])))
        else:
            require(admission["decision_digest"] == digest(report) and
                    admission["predecessor"] == report["payload"]["predecessor"]
                    and report["payload"]["decision"] == "allow"
                    and report["payload"]["request"] == request
                    and report["payload"]["deadline"] == admission["deadline"],
                    "service witness conflicts with report")
            for field in ("lower_time", "upper_time"):
                decision_bound = report["payload"].get(field)
                admission_bound = admission.get(field)
                require(decision_bound is None or admission_bound is None or decision_bound == admission_bound,
                        "service admission clock conflicts with report")
        identity = (lease_id, request["id"])
        action = actions.setdefault(identity, {"lease_id": lease_id, "id": request["id"],
                                              "authorization": "unknown", "receipt": "unknown",
                                              "change": "unknown"})
        action["receipt"] = "service_observed"
        if arrival["disposition"] in {"committed", "duplicate"}:
            commit = commits[identity]
            require(commit["request"] == request and commit["digest"] == value
                    and commit["revision"] == arrival["revision"], "service readback mismatch")
            if arrival["disposition"] == "committed":
                require(identity not in witnessed_commits
                        and not any(epoch >= lease["epoch"] and installed_order <= order
                                    for epoch, installed_order in installed.get((lease_id, "write"), ())),
                        "duplicate commit or write after revocation")
                _check_window(arrival, lease["not_before"], deadline, clock_evidence_missing,
                              "service_mutation", lease_id, order)
                witnessed_commits.add(identity)
            else:
                require(identity in witnessed_commits
                        and not any(epoch >= lease["epoch"] and installed_order <= order
                                    for epoch, installed_order in installed.get((lease_id, "status"), ())),
                        "readback precedes commit or follows status revocation")
                grant = statuses[lease_id]
                _check_window(arrival, grant["not_before"], grant["expires"], clock_evidence_missing,
                              "service_readback", lease_id, order)
            action["change"] = "committed"
        else:
            # A receiver with no clock evidence can refuse a write. The signed
            # closed history still supports the observed absence of a change.
            if arrival["disposition"] == "deadline" and (arrival.get("lower_time") or arrival.get("upper_time")):
                _check_window(arrival, lease["not_before"], deadline, clock_evidence_missing,
                              "service_refusal", lease_id, order, allowed=False)
            if arrival["disposition"] == "tool_refused":
                require(lease.get("offline_policy") and arrival["revision"] == 0,
                        "tool refusal outside the offline fixture")
            if observation["closed"] and identity not in commits:
                action["change"] = "none"
    require(witnessed_commits == set(commits), "commits lack independent arrivals")
    counts = Counter(lease_id for lease_id, _ in commits)
    overruns = [{"lease_id": lease_id, "observed_commits": count, "allocated_uses": leases[lease_id]["uses"]}
                for lease_id, count in sorted(counts.items()) if count > leases[lease_id]["uses"]]
    return unbound, overruns


def verify_allowance(ledger: dict, evidence: dict, trust: dict, manifest: str) -> dict:
    """Join one closed site export to one signed parent and its direct slices."""
    from .verifier import _adjudicate_budget_partition_ledger_v2

    require(verify_inspection_export(evidence, trust)["verdict"] == "verified",
            "invalid or incomplete offline evidence")
    claims = _adjudicate_budget_partition_ledger_v2(ledger, key_manifest_source=manifest)
    require(len(claims) == 1 and claims[0].to_dict()["verdict"] == "supported",
            "allocation conservation was not verified")
    project = trust["project"]
    require(ledger["budget_partition_ledger_head"]["project_id"] == project, "ledger project mismatch")
    bundle = evidence["payload"]
    leases = {item["lease"]["payload"]["holder"]: item["lease"]["payload"] for item in bundle["leases"]}
    require(bool(leases) and set(leases) == set(trust["allocations"]), "missing helper")
    roots, slices, debits = [], {}, {}
    for event in ledger["budget_allocation_events"]:
        require(event["project_id"] == project, "event project mismatch")
        part = event.get("conservation")
        if part is None:
            continue
        move = part["movement"]
        amount = (move["usd_micros"], move["calls"])
        holder = part["child_agent_id"]
        allocation = part["child_allocation_id"]
        if move["kind"] == "root":
            roots.append((allocation, amount))
        elif move["kind"] == "allocate":
            require(holder in leases and holder not in slices, "duplicate or unknown helper")
            pin = leases[holder]["allocation"]
            require(allocation == pin["allocation_id"] and part["parent_allocation_id"] == pin["parent_allocation_id"]
                    and amount == (pin["cap_usd_micros"], pin["cap_calls"]), "helper slice mismatch")
            slices[holder] = amount
            remainder = part["parent_remainder"]
        elif move["kind"] == "spend":
            ref = event["idempotency_key"]
            require(ref not in debits, "duplicate ledger debit")
            debits[ref] = (holder, allocation, amount)
        else:
            raise ValueError("unexpected movement in closed site allowance")
    require(len(roots) == 1 and set(slices) == set(leases), "incomplete allocation tree")
    root_id, root = roots[0]
    require(all(lease["allocation"]["parent_allocation_id"] == root_id for lease in leases.values()),
            "not direct siblings")
    allocated = tuple(map(sum, zip(*slices.values())))
    free = (remainder["usd_micros"], remainder["calls"])
    require(root == (trust["budget_usd_micros"], trust["budget"])
            and free[1] == bundle["unallocated"]
            and tuple(map(sum, zip(allocated, free))) == root, "parent totals disagree")
    costs, refusals = [], 0
    for report in bundle["reports"]:
        row = report["payload"]
        if row["decision"] == "allow":
            holder = row["holder"]
            cost = row["cost_usd_micros"]
            require(debits.pop("inspection:" + digest(report), None)
                    == (holder, leases[holder]["allocation"]["allocation_id"], (cost, 1)),
                    "missing or changed offline debit")
            costs.append(cost)
        elif row["reason"] == "insufficient_ai_budget":
            refusals += 1
    require(not debits, "unmatched ledger debit")
    return dict(root=root, slices=allocated, unallocated=free,
                spent=(sum(costs), len(costs)), refusals=refusals)
