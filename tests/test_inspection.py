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


@pytest.mark.parametrize("case", ["valid", "digest", "wrong-signer", "wrong-project", "duplicate"])
def test_rejected_snapshots_are_verified_as_separate_evidence(case):
    issuer, sign_issuer = signer(1)
    service, sign_service = signer(2)
    trust = {"issuer": issuer, "service": service, "project": "synthetic", "budget": 6}
    payload = {"type": inspection.SERVICE, "project": "synthetic", "operator": "Keel",
               "audience": inspection.AUDIENCE, "closed": True, "arrivals": [], "history": [], "installations": []}
    accepted = sign_service(payload)
    rejected_payload = dict(payload, project="foreign" if case == "wrong-project" else "synthetic", closed=False)
    snapshot = (sign_issuer if case == "wrong-signer" else sign_service)(rejected_payload)
    record = {"snapshot": snapshot, "digest": "0" * 64 if case == "digest" else inspection.digest(snapshot),
              "reason": "observation window reopened"}
    bundle = sign_issuer({"type": inspection.EXPORT, "project": "synthetic", "unallocated": 6, "leases": [],
                           "revocations": [], "reports": [], "history": accepted,
                           "rejected_service_snapshots": [record, record] if case == "duplicate" else [record]})
    out = inspection.verify_inspection_export(bundle, trust)
    assert out["verdict"] == "invalid"
    if case == "valid":
        assert out["observation_closed"] is True
        assert out["rejected_service_snapshots"] == [{"digest": record["digest"], "reason": record["reason"]}]
    else:
        assert "rejected_service_snapshots" not in out
