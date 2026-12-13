import pytest

from keel_verifier.inspection import verify_offline_context


def test_offline_marker_matches_signed_report_and_lease_bounds():
    lease = {"id": "lease", "enforcer": "site", "issued_at": 120, "not_before": 100, "expires": 300}
    marker = {"mode": "offline", "approval": "within_lease", "site": "bramson",
              "enforcer_id": "site", "lease_id": "lease", "lease_signed_at": 120, "link_down_since": 190}
    decision = {"decision": "allow", "proof_valid": True, "lower_time": 199, "upper_time": 201,
                "decision_context": marker}
    assert verify_offline_context(decision, lease).startswith("Decided offline")
    with pytest.raises(ValueError, match="time proof"):
        verify_offline_context({**decision, "upper_time": 300}, lease)
    with pytest.raises(ValueError, match="lease authority"):
        verify_offline_context({**decision, "decision_context": {**marker, "lease_id": "different"}}, lease)
    with pytest.raises(ValueError, match="approval path"):
        verify_offline_context({**decision, "decision_context": {**marker, "approval": "on_site_officer"}}, lease)
