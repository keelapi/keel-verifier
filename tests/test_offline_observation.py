"""offline.observation.v1: one offline observation, with or without its lease and journal entry."""

import json
from pathlib import Path

import pytest

import offline_observation_vectors
from keel_verifier import verifier
from keel_verifier.cli import main
from keel_verifier.offline import issuer_keys_from_manifest
from keel_verifier.offline_observation import verify_offline_observation

VECTORS = Path(__file__).parent / "vectors" / "offline_observation" / "vectors.json"
DATA = json.loads(VECTORS.read_text())


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    path = tmp_path_factory.mktemp("keys") / "keel-keys.json"
    path.write_text(json.dumps(DATA["key_manifest"]))
    with verifier._signed_key_manifest_trust_root(path):
        return issuer_keys_from_manifest(str(path))


def test_vectors_are_reproducible():
    assert VECTORS.read_bytes() == offline_observation_vectors.render()


@pytest.mark.parametrize("case", DATA["cases"], ids=lambda case: case["name"])
def test_observation_vectors(case, keys):
    result = verify_offline_observation(case["input"], issuer_keys=keys)
    [claim] = result["claims"]
    parts = {subject["id"]: subject["reason_code"] for subject in claim["subjects"]}
    assert (claim["verdict"], parts) == (case["expected"]["verdict"], case["expected"]["parts"]), claim["subjects"]
    line = case["expected"]["decision_line"]
    assert (result["view"][0] if line is not None else None) == line
    if line is None:
        assert not result["view"][0].startswith("Decision ")


def test_never_green_for_what_only_the_journal_shows(keys):
    [case] = [case for case in DATA["cases"] if case["name"] == "allow_with_lease_and_entry"]
    result = verify_offline_observation(case["input"], issuer_keys=keys)
    state = result["claims"][0]["epistemic_state"]
    assert {state[name] for name in ("continuity", "rate_history", "accounting")} == {"requires_journal_export"}
    assert state["revocation"] == "current_status_unknown"
    assert state["execution"] == "not_checked" and state["authorizes_online"] == "false"


def test_view_is_offline_and_signed_by_the_site_enforcer(keys):
    [case] = [case for case in DATA["cases"] if case["name"] == "allow_with_lease_and_entry"]
    view = verify_offline_observation(case["input"], issuer_keys=keys)["view"]
    assert view[0] == "Decision   ALLOW · database.rows.read · Signed by site enforcer 7a1d0c2e-0000-4000-8000-0000000000d1"
    assert view[1] == "Mode       Offline"
    assert "  Context  Decision context was not recorded." in view
    assert "Revocation current status unknown" in view
    assert "Requires journal export  continuity, rate history, accounting" in view
    assert any(line.startswith("Boundary ") and "authorizes nothing online" in line for line in view)
    assert not any("Attested by Keel" in line for line in view)


@pytest.mark.parametrize("name, code", [("allow_with_lease_and_entry", 0), ("record_alone", 2),
                                        ("allow_the_policy_does_not_give", 1)])
def test_cli_exit_codes(name, code, tmp_path, capsys):
    [case] = [case for case in DATA["cases"] if case["name"] == name]
    manifest = tmp_path / "keel-keys.json"
    manifest.write_text(json.dumps(DATA["key_manifest"]))
    path = tmp_path / "observation.json"
    path.write_text(json.dumps(case["input"]))
    assert main(["offline-observation", str(path), "--trust-root", str(manifest)]) == code
    assert json.loads(capsys.readouterr().out)["claims"][0]["verdict"] == case["expected"]["verdict"]
    assert main(["offline-observation", str(path), "--trust-root", str(manifest), "--text"]) == code
    assert "Signed by site enforcer" in capsys.readouterr().out


def test_record_alone_does_not_name_the_enforcer(keys):
    [case] = [case for case in DATA["cases"] if case["name"] == "record_alone"]
    view = verify_offline_observation(case["input"], issuer_keys=keys)["view"]
    assert view[0] == "Decision   ALLOW · action not supplied · Signed by site enforcer (ID not verified)"


def test_lease_that_does_not_verify_does_not_name_the_enforcer(keys):
    [case] = [case for case in DATA["cases"] if case["name"] == "lease_grant_signer_unverified"]
    view = verify_offline_observation(case["input"], issuer_keys=keys)["view"]
    assert view[0].endswith("Signed by site enforcer (ID not verified)")


def test_vectors_state_whether_context_was_recorded(keys):
    for case in DATA["cases"]:
        state = verify_offline_observation(case["input"], issuer_keys=keys)["claims"][0]["epistemic_state"]
        expected = case["expected"]["decision_context"]
        assert state["decision_context"] == (expected or "not_recorded"), case["name"]


def test_recorded_context_is_shown_from_the_signed_record(keys):
    [case] = [case for case in DATA["cases"] if case["name"] == "allow_with_context"]
    result = verify_offline_observation(case["input"], issuer_keys=keys)
    assert result["claims"][0]["verdict"] == "supported"
    assert result["observation"]["decision_context"]["status"] == "recorded"
    view = result["view"]
    assert view[0].endswith("Signed by site enforcer 7a1d0c2e-0000-4000-8000-0000000000d1")
    assert view[1] == "Mode       Offline"
    context = [line for line in view if line.startswith("  Context  ")]
    assert context[0].startswith("  Context  Decided by site enforcer 7a1d0c2e-0000-4000-8000-0000000000d1 at site-a")
    assert "  Context  Decision context was not recorded." not in view
    assert "  Context  Accounting at recording, as asserted: counted." in view


def test_context_never_names_the_enforcer_in_the_decision_line(keys):
    """The block is signed by Keel, but the Decision line still names the enforcer only from a verified lease."""

    [case] = [case for case in DATA["cases"] if case["name"] == "context_record_alone"]
    view = verify_offline_observation(case["input"], issuer_keys=keys)["view"]
    assert view[0].endswith("Signed by site enforcer (ID not verified)")


def test_unverified_record_does_not_assert_keel_acceptance(keys):
    [case] = [case for case in DATA["cases"] if case["name"] == "record_signed_by_another_key"]
    view = verify_offline_observation(case["input"], issuer_keys=keys)["view"]
    assert not any("Keel's signed record shows it accepted" in line for line in view)
    assert "Boundary   It authorizes nothing online." in view


def test_verified_record_keeps_the_acceptance_boundary(keys):
    [case] = [case for case in DATA["cases"] if case["name"] == "record_alone"]
    view = verify_offline_observation(case["input"], issuer_keys=keys)["view"]
    assert "Boundary   Keel's signed record shows it accepted this site decision. It authorizes nothing online." in view


def test_unverified_entry_does_not_name_the_enforcer_as_signer(keys):
    [case] = [case for case in DATA["cases"] if case["name"] == "entry_not_signed_by_enforcer"]
    view = verify_offline_observation(case["input"], issuer_keys=keys)["view"]
    assert view[0].endswith("Signed by site enforcer (ID not verified)")
    # The verified lease still names its enforcer in the lease details.
    assert any(line.startswith("Site       ") and "enforcer 7a1d0c2e-0000-4000-8000-0000000000d1" in line
               for line in view)
