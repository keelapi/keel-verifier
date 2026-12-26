import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest
import rfc8785

from keel_verifier.decision_records import QUESTIONS, _authority_answer, _initiator_answer, verify_decision_record_pack
from keel_verifier.verifier import _canonical_json_bytes, verify_dispatch_attempt
from standing_approval_vectors import sign_payload, signing_key


def _sign_record(record):
    key, public = signing_key()
    digest = "sha256:" + hashlib.sha256(rfc8785.dumps(record)).hexdigest()
    return {
        "record": record,
        "digest": digest,
        "signature": "ed25519:" + base64.b64encode(key.sign(digest.encode("ascii"))).decode("ascii"),
    }, public


def test_pack_reports_missing_evidence_and_rejects_nested_dispatch_tampering():
    data = json.loads((Path(__file__).parent / "fixtures/decision_binding_v9.json").read_text())
    decision = sign_payload(data["decision"]["canonical_payload"])
    attrs = data["decision"]["resource_attributes_json"]
    decision["resource_attributes_json"] = attrs
    payload = decision["canonical_payload"]
    attempt = data["dispatch_attempt"]["record"]
    attempt["key_id"] = payload["binding_key_id"]
    attempt["decision_digest"] = "sha256:" + decision["binding_canonical_hash"]
    send, _ = _sign_record(attempt)
    window = {
        "kind": "keel.decision_record_pack.v1",
        "key_id": payload["binding_key_id"],
        "project_id": payload["project_id"],
        "from": payload["issued_at"],
        "to": payload["expires_at"],
        "trust_roots": {"keys": []},
        "related_decisions": {},
        "records": [{
            "id": payload["permit_id"],
            "kind": "decision",
            "coverage": "signed",
            "decision": decision,
            "fact_openings": {},
            "opening_coverage": "withheld",
            "approval": None,
            "attempts": [{"send": send}],
        }],
    }
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert result.ok, result.error
    answers = result.artifact["records"][0]["answers"]
    assert set(answers) == set(QUESTIONS)
    assert answers["decided_first"]["verdict"] == "verified"
    assert answers["authority"]["verdict"] == "not_covered"
    assert answers["outcome"]["verdict"] == "not_covered"
    assert not verify_decision_record_pack(pack, public_key=None).ok

    altered = deepcopy(window)
    altered["records"][0]["attempts"][0]["send"]["record"]["destination"] = "changed.example"
    resigned, _ = _sign_record(altered)
    assert not verify_decision_record_pack(resigned, public_key=public).ok


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("valid", None),
        ("forged", "authority_chain.edge_signature_invalid"),
        ("expired", "authority_chain.expired_at_resolution"),
        ("revoked", "authority_edge_revocation.edge_revoked_at_or_before_resolution"),
        ("over_depth", "authority_chain.remaining_depth_not_strict"),
    ],
)
def test_decision_pack_checks_grant_edges_against_independent_keys(case, reason):
    from test_authority_chain_v1 import _signed_edge_status_event, _two_edge_authority_export

    document, authority_keys = _two_edge_authority_export(
        parent_resources={}, child_resources={},
        parent_remaining_depth=0 if case == "over_depth" else 1,
    )
    edges = document["authority_edges"]
    project_id = edges[0]["payload"]["project_id"]
    authority_keys.update(project_id=project_id, action_class_map=document["action_class_map"])
    if case == "forged":
        edges[-1]["signature"] = edges[0]["signature"]
    revocations = []
    signer, public_key = signing_key()
    if case == "revoked":
        revocations.append({"signed_event": _signed_edge_status_event(
            private_key=signer, account_id=project_id, edge_digest=edges[-1]["edge_digest"],
            revoked_at="2026-06-02T12:00:00Z",
        )})
    payload = {
        **document["permit"], "project_id": project_id, "action_name": "execute",
        "issued_at": "2027-01-01T00:00:00Z" if case == "expired" else document["resolution_time"],
    }
    entry = {"authority_proof": {
        "permit_id": payload["permit_id"],
        "authority_chain_proofs": [
            {
                "claim": "permit.authority_chain.v1",
                "authority_chain": document["authority_chain"],
                "authority_edges": edges,
                "required_pack_inputs": {"requested_action": {
                    **document["requested_action"], "permit_action_name": "execute",
                }},
            },
            {"claim": "authority.edge_revocation.v1", "edge_revoke_events": revocations},
        ],
    }}
    authority = {"grant_digest": edges[-1]["edge_digest"], "chain": document["authority_chain"]["payload"]}
    answer, _, integrity = _authority_answer(
        entry, payload, authority, 1, authority_keys=authority_keys, public_key=public_key,
    )
    assert integrity is (reason is None), answer
    assert answer.get("reason") == reason
    unsigned_keys_answer, _, _ = _authority_answer(
        entry, payload, authority, 1, authority_keys=None, public_key=public_key,
    )
    assert unsigned_keys_answer["verdict"] == "not_covered"


def test_no_human_initiator_reports_service():
    answer = _initiator_answer({
        "owner_id": "owner", "owning_team_id": "team", "initiator_id": "child",
        "human_initiator_status": "no_human_initiator", "service_initiator_id": "parent",
    })
    assert answer["verdict"] == "verified"
    assert answer["reason"].startswith("No human initiator.")
    assert answer["evidence"]["service_initiator_id"] == "parent"



def test_reviewed_send_must_bind_a_prior_signed_approval():
    fixture = Path(__file__).parent / "fixtures/decision_binding_v9.json"
    data = json.loads(fixture.read_text())
    payload = data["decision"]["canonical_payload"]
    payload["decision"] = "challenge"
    decision = sign_payload(payload)
    decision["resource_attributes_json"] = data["decision"]["resource_attributes_json"]
    key, public = signing_key()
    approval = {
        "event_type": "permit.challenge_approved",
        "permit_id": payload["permit_id"],
        "project_id": payload["project_id"],
        "decision_at": payload["issued_at"],
        "from_decision": "challenge",
        "to_decision": "allow",
    }
    digest = hashlib.sha256(_canonical_json_bytes(approval)).hexdigest()
    approval["signature"] = base64.b64encode(key.sign(digest.encode("ascii"))).decode("ascii")
    record = data["dispatch_attempt"]["record"]
    record["key_id"] = payload["binding_key_id"]
    record["decision_digest"] = "sha256:" + decision["binding_canonical_hash"]
    record["approval_digest"] = "sha256:" + digest
    attempt, _ = _sign_record(record)
    assert verify_dispatch_attempt(
        attempt, decision=decision, public_key=public, approval={"signed_event": approval},
    ).ok
    assert not verify_dispatch_attempt(attempt, decision=decision, public_key=public).ok
    approval["to_decision"] = "deny"
    assert not verify_dispatch_attempt(
        attempt, decision=decision, public_key=public, approval={"signed_event": approval},
    ).ok


def _mixed_window(*extra):
    data = json.loads((Path(__file__).parent / "fixtures/decision_binding_v9.json").read_text())
    decision = sign_payload(data["decision"]["canonical_payload"])
    decision["resource_attributes_json"] = data["decision"]["resource_attributes_json"]
    payload = decision["canonical_payload"]
    online = {"id": payload["permit_id"], "kind": "decision", "coverage": "signed", "decision": decision,
              "current_state": {"status": "active"}, "fact_openings": {}, "opening_coverage": "withheld",
              "approval": None, "attempts": []}
    return {
        "kind": "keel.decision_record_pack.v1", "key_id": payload["binding_key_id"],
        "project_id": payload["project_id"], "from": payload["issued_at"], "to": payload["expires_at"],
        "trust_roots": {"keys": []}, "related_decisions": {}, "records": [online, *extra],
    }


def _legacy(record_id, status):
    return {"id": record_id, "kind": "decision", "coverage": "unsigned_legacy", "decision": None,
            "current_state": {"status": status}, "fact_openings": {}, "opening_coverage": "withheld",
            "approval": None, "attempts": []}


def test_online_pack_with_an_unsigned_legacy_decision_still_verifies():
    pack, public = _sign_record(_mixed_window(_legacy("legacy-1", "active")))
    result = verify_decision_record_pack(pack, public_key=public)
    assert result.ok, result.error
    assert result.artifact["counts"]["online"] == {
        "records": 2, "verified": 1, "unsigned_legacy": 1, "unavailable": 0, "invalid": 0}
    assert result.artifact["counts"]["offline"]["records"] == 0


def test_offline_observation_is_counted_apart_and_never_green():
    # keel-api writes an offline Permit row (no binding) as an unsigned legacy decision today.
    pack, public = _sign_record(_mixed_window(_legacy("offline-1", "offline_observed")))
    result = verify_decision_record_pack(pack, public_key=public)
    assert not result.ok
    assert "not supported" in result.error
    counts = result.artifact["counts"]
    assert counts["online"]["records"] == 1 and counts["online"]["unsigned_legacy"] == 0
    assert counts["offline"] == {"records": 1, "observations_signed": 0, "unsupported": 1, "invalid": 0,
                                 "positions_without_observation": 0}
    assert counts["unsupported"] == {"records": 1, "kinds": {"decision (offline_observed)": 1}}
    offline = result.artifact["records"][1]
    assert (offline["mode"], offline["coverage"], offline["grants_authority"]) == ("offline", "unsupported", False)
    assert all(answer["verdict"] == "not_covered" for answer in offline["answers"].values())


def test_unknown_record_kind_is_unsupported():
    unknown = {"id": "obs-1", "kind": "site_report", "observation": {"anything": True}}
    pack, public = _sign_record(_mixed_window(unknown))
    result = verify_decision_record_pack(pack, public_key=public)
    assert not result.ok
    assert result.artifact["counts"]["unsupported"] == {"records": 1, "kinds": {"site_report": 1}}
    assert result.artifact["records"][1]["coverage"] == "unsupported"


def test_offline_observation_with_a_decision_signature_fails_integrity():
    window = _mixed_window()
    forged = dict(window["records"][0], id="offline-2", current_state={"status": "offline_observed"})
    window["records"].append(forged)
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert not result.ok
    assert "failed verification" in result.error


def _observation_entry(window, *, coverage="signed", decision="allow", context=False, **changes):
    """keel-api's offline_observation pack record, signed with the pack's Keel key."""

    import offline_fixtures as fx
    import offline_observation_vectors as ov

    bundle = fx.lease_bundle()
    entry = fx.Journal(bundle["lease"]["payload"]).allow(
        "database.rows.read", {"table": "orders", "row_limit": 10}, at=fx.NOT_BEFORE + 10_000)
    payload = ov.record(bundle, entry)["payload"]
    payload.update(project=window["project_id"], issuer_key_id=window["key_id"],
                   accepted_at=_ms(window["from"]) + 1_000)
    payload.update(changes)
    if context:
        payload["decision_context"] = ov.decision_context(payload, bundle["lease"]["payload"])
    key, _public = signing_key()
    envelope = {"payload": payload, "signature": base64.b64encode(key.sign(rfc8785.dumps(payload))).decode()}
    if coverage != "signed":
        return {"id": payload["id"], "kind": "offline_observation", "coverage": coverage, "mode": "offline",
                "authorizes_online": False, "observed_decision": decision, "recorded_at": window["from"]}
    return {"id": payload["id"], "kind": "offline_observation", "coverage": "signed", "mode": "offline",
            "authorizes_online": False, "source": payload["source"], "observation": envelope,
            "record_digest": hashlib.sha256(rfc8785.dumps(payload)).hexdigest()}


def _ms(text):
    from datetime import datetime

    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000)


def _offline_summary(signed, gaps=()):
    return {"accepted_action_positions": signed + len(gaps), "signed_observations": signed,
            "positions_without_observation": list(gaps), "imported_unsigned": 0, "reconciled": not gaps}


def test_signed_offline_observation_verifies_and_authorizes_nothing():
    window = _mixed_window()
    window["records"].append(_observation_entry(window))
    window["offline"] = _offline_summary(1)
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert result.ok, result.error
    counts = result.artifact["counts"]
    assert counts["online"]["records"] == 1
    assert counts["offline"] == {"records": 1, "observations_signed": 1, "unsupported": 0, "invalid": 0,
                                 "positions_without_observation": 0}
    record = result.artifact["records"][1]
    assert (record["mode"], record["coverage"], record["grants_authority"], record["authorizes_online"]) == (
        "offline", "signed", False, False)
    assert record["observation"]["requires_journal_export"] == ["continuity", "rate_history", "accounting"]
    covered = {question for question, answer in record["answers"].items() if answer["verdict"] == "verified"}
    assert covered == {"tamper_evidence", "offline"}


@pytest.mark.parametrize("change", [
    {"status": "allowed"},
    {"execution": "succeeded"},
    {"project": "7a1d0c2e-0000-4000-8000-00000000ffff"},
])
def test_tampered_offline_observation_fails_integrity(change):
    window = _mixed_window()
    entry = _observation_entry(window)
    entry["observation"]["payload"].update(change)
    window["records"].append(entry)
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert not result.ok and not result.artifact["integrity_verified"]
    assert result.artifact["records"][1]["coverage"] == "invalid"


def test_signed_offline_observation_with_decision_context_verifies():
    window = _mixed_window()
    window["records"].append(_observation_entry(window, context=True))
    window["offline"] = _offline_summary(1)
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert result.ok, result.error
    assert result.artifact["counts"]["offline"]["observations_signed"] == 1


def test_offline_observation_context_that_differs_fails_integrity():
    window = _mixed_window()
    entry = _observation_entry(window, context=True)
    entry["observation"]["payload"]["decision_context"]["evaluated_by"]["enforcer_id"] = "another-enforcer"
    window["records"].append(entry)
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert not result.ok and not result.artifact["integrity_verified"]
    assert result.artifact["records"][1]["coverage"] == "invalid"
    for answer in result.artifact["records"][1]["answers"].values():
        assert answer["verdict"] != "verified"
        assert "accepted this site decision. It authorizes" not in answer["reason"]
        assert answer["reason"].startswith("The offline observation did not verify")


def test_unsigned_offline_import_is_unsupported():
    window = _mixed_window()
    window["records"].append(_observation_entry(window, coverage="unsigned_offline_import"))
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert not result.ok and result.artifact["integrity_verified"]
    assert result.artifact["counts"]["unsupported"]["kinds"] == {"offline_observation (unsigned_offline_import)": 1}


def test_offline_position_without_observation_is_not_fully_verified():
    window = _mixed_window()
    window["records"].append(_observation_entry(window))
    window["offline"] = _offline_summary(1, gaps=[{"lease_id": "7a1d0c2e-0000-4000-8000-0000000000f1", "sequence": 2}])
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert not result.ok and result.artifact["integrity_verified"]
    assert result.artifact["counts"]["offline"]["positions_without_observation"] == 1
    assert "no signed observation" in result.error


def test_offline_summary_must_count_the_signed_observations():
    window = _mixed_window()
    window["records"].append(_observation_entry(window))
    window["offline"] = _offline_summary(2)
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert not result.ok and not result.artifact["integrity_verified"]


@pytest.mark.parametrize("offset_ms, inside", [(0, True), (-1, False), ("end", False), ("end-1", True)])
def test_offline_observation_must_be_accepted_inside_the_window(offset_ms, inside):
    """Keel selects offline positions by acceptance time in [from, to); from is floored to the millisecond."""

    window = _mixed_window()
    start, end = _ms(window["from"]), _ms(window["to"])
    accepted = {"end": end, "end-1": end - 1}.get(offset_ms, start + (offset_ms if isinstance(offset_ms, int) else 0))
    window["records"].append(_observation_entry(window, accepted_at=accepted))
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert result.ok is inside and result.artifact["integrity_verified"] is inside


def test_window_start_with_microseconds_is_floored_to_the_millisecond():
    from keel_verifier.decision_records import _accepted_in_window
    from datetime import datetime

    start = datetime.fromisoformat("2026-12-17T14:02:11.482731+00:00")
    end = datetime.fromisoformat("2026-12-17T15:00:00.000001+00:00")
    at = _ms("2026-12-17T14:02:11.482+00:00")
    assert _accepted_in_window(at, start, end)
    assert not _accepted_in_window(at - 1, start, end)
    assert _accepted_in_window(_ms("2026-12-17T15:00:00+00:00"), start, end)


def _window_pack(state=None, **changes):
    data = json.loads((Path(__file__).parent / "fixtures/decision_binding_v9.json").read_text())
    decision = sign_payload(data["decision"]["canonical_payload"])
    decision["resource_attributes_json"] = data["decision"]["resource_attributes_json"]
    payload = decision["canonical_payload"]
    record = {
        "kind": "keel.decision_record_pack.v1", "key_id": payload["binding_key_id"],
        "project_id": payload["project_id"], "from": payload["issued_at"], "to": payload["expires_at"],
        "trust_roots": {"keys": []}, "related_decisions": {},
        "records": [{
            "id": payload["permit_id"], "kind": "decision", "coverage": "signed", "decision": decision,
            "fact_openings": {}, "opening_coverage": "withheld", "approval": None, "attempts": [],
            **({"current_state": state} if state is not None else {}),
        }],
        **changes,
    }
    return _sign_record(record)


NOT_REVOKED = {"status": "evaluated", "decision": "allow", "revoked_at": None, "revocation_reason_code": None,
               "revocation_canonical_hash": None, "revocation_signature": None}


@pytest.mark.parametrize("state,status", [
    (None, "not_recorded"), ({"status": "evaluated"}, "not_recorded"), (NOT_REVOKED, "not_revoked"),
    ({**NOT_REVOKED, "revoked_at": "2026-05-07T12:00:00Z", "revocation_reason_code": "operator"}, "revoked"),
    ({**NOT_REVOKED, "status": "revoked"}, "revoked"),
    ({**NOT_REVOKED, "revocation_canonical_hash": "ab"}, "revoked"),
])
def test_pack_reports_revocation_without_failing_the_historical_decision(state, status):
    pack, public = _window_pack(state)
    result = verify_decision_record_pack(pack, public_key=public)
    assert result.ok, result.error
    assert result.artifact["records"][0]["revocation"]["status"] == status
    assert result.artifact["revocation"][status] == 1
    assert set(result.artifact["records"][0]["answers"]) == set(QUESTIONS)


def test_revocation_is_in_the_human_output(tmp_path, run_cli):
    pack, public = _window_pack({**NOT_REVOKED, "revoked_at": "2026-05-07T12:00:00Z", "revocation_reason_code": "op"})
    path = tmp_path / "pack.json"
    path.write_text(json.dumps(pack))
    done = run_cli(str(path), "--public-key", public)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "REVOKED at 2026-05-07T12:00:00Z (reason: op)" in done.stdout


def test_window_that_had_not_started_is_refused():
    pack, public = _window_pack(**{"from": "2090-01-01T00:00:00Z", "to": "2099-01-01T00:00:00Z"})
    assert not verify_decision_record_pack(pack, public_key=public).ok
    pack, public = _window_pack(**{"from": "2090-01-01T00:00:00Z", "to": "2099-01-01T00:00:00Z", "records": [],
                                   "generated_at": "2026-12-24T00:00:00Z"})
    result = verify_decision_record_pack(pack, public_key=public)
    assert not result.ok and "had not started" in result.error


def test_window_past_generation_is_covered_only_up_to_it():
    pack, public = _window_pack(to="2099-01-01T00:00:00Z", generated_at="2026-12-24T00:00:00Z")
    result = verify_decision_record_pack(pack, public_key=public)
    assert result.ok, result.error
    assert result.artifact["covered_to"] == "2026-12-24T00:00:00Z"
    assert "only" in result.artifact["window_note"]


def test_unreadable_generation_time_is_refused():
    pack, public = _window_pack(generated_at="soon")
    assert not verify_decision_record_pack(pack, public_key=public).ok
