"""Direct inspection evidence checks with synthetic signing keys."""

import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keel_verifier import inspection


def signer(byte):
    key = Ed25519PrivateKey.from_private_bytes(bytes([byte]) * 32)
    public = base64.b64encode(key.public_key().public_bytes_raw()).decode()

    def sign(payload):
        return {"payload": payload, "signature": base64.b64encode(key.sign(inspection.canonical(payload))).decode()}

    return public, sign


@pytest.mark.parametrize("closed,verdict", [(True, "verified"), (False, "incomplete"), (None, "incomplete")])
def test_verdict_requires_closed_service_observation(closed, verdict):
    issuer, sign_issuer = signer(1)
    service, sign_service = signer(2)
    trust = {"issuer": issuer, "service": service, "project": "synthetic", "budget": 6}
    observation = {
        "type": inspection.SERVICE, "project": "synthetic", "operator": "Keel",
        "audience": inspection.AUDIENCE, "closed": closed, "arrivals": [], "history": [], "installations": [],
    }
    bundle = sign_issuer({"type": inspection.EXPORT, "project": "synthetic", "unallocated": 6, "leases": [],
                          "revocations": [], "reports": [], "history": sign_service(observation)
                          if closed is not None else None})
    out = inspection.verify_inspection_export(bundle, trust)
    assert out["verdict"] == verdict
    assert out["observation_closed"] is closed


@pytest.mark.parametrize("field,operation", [
    ("extra", "insert"), ("deferred", "remove"), ("blocked", "null"), ("review", "null"), ("audit", "integer"),
])
def test_replay_accepts_truthful_malformed_policy_refusal(field, operation):
    monitor, sign_monitor = signer(3)
    policy = {"blocked": [], "deferred": ["west"], "review": True, "audit": True, "status": True}
    if operation == "remove":
        del policy[field]
    else:
        policy[field] = {"insert": True, "null": None, "integer": 1}[operation]
    observation = sign_monitor({
        "type": inspection.MONITOR, "version": 1, "lease_id": "fixture", "reason": "synthetic",
        "expires": 115, "policy": policy,
    })
    baseline = {"blocked": None, "deferred": None, "review": True, "audit": True, "status": True}
    old = inspection.digest(baseline)
    decision = {"decision": "deny", "reason": "invalid_observation", "policy_digest": old,
                "old_policy": old, "new_policy": old, "observation": observation, "sequence": 1,
                "monitor_version_before": 0, "monitor_version_after": 0, "lower_time": 100, "upper_time": 105}
    state = {"policy": baseline.copy(), "monitor_version": 0}
    args = ({"id": "fixture", "not_before": 100, "sources": ["west"]}, {"monitor": monitor}, [], state, [])
    inspection._verify_controls(decision, *args)
    assert state == {"policy": baseline, "monitor_version": 0}
    with pytest.raises(ValueError, match="monitor refusal contradicts"):
        inspection._verify_controls(dict(decision, decision="policy", reason="tightened"), *args)


@pytest.mark.parametrize("case", ["stale", "unresolved", "digest", "wrong-signer", "wrong-project", "duplicate"])
def test_rejected_snapshots_are_verified_as_separate_evidence(case):
    issuer, sign_issuer = signer(1)
    service, sign_service = signer(2)
    trust = {"issuer": issuer, "service": service, "project": "synthetic", "budget": 6}
    payload = {"type": inspection.SERVICE, "project": "synthetic", "operator": "Keel",
               "audience": inspection.AUDIENCE, "closed": True, "arrivals": [], "history": [], "installations": []}
    accepted = sign_service(payload) if case != "unresolved" else None
    rejected_payload = dict(payload, project="foreign" if case == "wrong-project" else "synthetic", closed=False)
    snapshot = (sign_issuer if case == "wrong-signer" else sign_service)(rejected_payload)
    record = {"snapshot": snapshot, "digest": "0" * 64 if case == "digest" else inspection.digest(snapshot),
              "reason": "observation window reopened"}
    bundle = sign_issuer({"type": inspection.EXPORT, "project": "synthetic", "unallocated": 6, "leases": [],
                           "revocations": [], "reports": [], "history": accepted,
                           "rejected_service_snapshots": [record, record] if case == "duplicate" else [record]})
    out = inspection.verify_inspection_export(bundle, trust)
    assert out["verdict"] == {"stale": "verified", "unresolved": "incomplete"}.get(case, "invalid")
    if case in {"stale", "unresolved"}:
        finding, = out["rejected_service_snapshots"]
        assert finding["classification"] == case
        assert finding["reason"] == record["reason"]
        assert finding["digest"] == record["digest"]
        assert finding["service_commits"] == finding["overruns"] == []
        assert "verification_reason" not in finding
    else:
        assert "rejected_service_snapshots" not in out


@pytest.mark.parametrize("previous,observed,relation,reason", [
    ((False, [], []), (False, [], []), "duplicate", None),
    ((False, [], []), (True, [], []), "advance", None),
    ((True, [], []), (False, [], []), "stale", None),
    ((True, [1], [1]), (False, [], []), "stale", None),
    ((True, [1, 2], [1]), (True, [1], [1]), "stale", None),
    ((True, [1], [1]), (True, [], []), "conflict", "service history conflicts with prior closure"),
    ((True, [], []), (True, [1], [1]), "conflict", "service history contains commits after closure"),
    ((True, [1], [1]), (False, [1, 2], [1]), "conflict", "observation window reopened"),
    ((True, [1], [1]), (True, [2], [2]), "conflict", "service history fork"),
    ((True, [1], [1]), (True, [1, 2], [1]), "advance", None),
])
def test_service_history_relation(previous, observed, relation, reason):
    def snapshot(parts):
        closed, arrivals, history = parts
        return {"closed": closed, "arrivals": arrivals, "history": history, "installations": []}

    assert inspection.service_history_relation(snapshot(previous), snapshot(observed)) == (relation, reason)


@pytest.mark.parametrize("case,ok", [
    ("wrong-signer", True), ("other-lease", True), ("other-project", True), ("bad-target", True),
    ("zero-epoch", True), ("valid", False),
])
def test_recorded_revocation_refusal_must_not_hide_a_valid_revocation(case, ok):
    issuer, sign_issuer = signer(1)
    _, sign_other = signer(9)
    revocation = {"type": inspection.REVOCATION, "project": "synthetic", "lease_id": "fixture",
                  "epoch": 2, "issued": 150, "target": "write"}
    signing = sign_issuer
    if case == "wrong-signer":
        signing = sign_other
    elif case == "other-lease":
        revocation["lease_id"] = "another"
    elif case == "other-project":
        revocation["project"] = "elsewhere"
    elif case == "bad-target":
        revocation["target"] = "everything"
    elif case == "zero-epoch":
        revocation["epoch"] = 0
    baseline = {"blocked": None, "deferred": None, "review": True, "audit": True, "status": True}
    decision = {"decision": "deny", "reason": "invalid_revocation", "policy_digest": inspection.digest(baseline),
                "refused_revocation": signing(revocation), "sequence": 1}
    state = {"policy": baseline.copy(), "monitor_version": 0, "write": 0, "status": 0}
    args = ({"id": "fixture", "not_before": 100, "sources": ["west"]},
            {"issuer": issuer, "project": "synthetic"}, [], state, [])
    if ok:
        inspection._verify_controls(decision, *args)
        assert state["write"] == 0
    else:
        with pytest.raises(ValueError, match="refused a valid revocation"):
            inspection._verify_controls(decision, *args)
    with pytest.raises(ValueError, match="refused revocation misreported"):
        inspection._verify_controls(dict(decision, decision="policy"), *args)
