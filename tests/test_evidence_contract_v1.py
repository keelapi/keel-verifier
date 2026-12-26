import base64
import json
import os
from pathlib import Path
import runpy
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import jsonschema
import pytest

from conftest import as_trust_root
from keel_verifier.cli import main
from scripts import generate_evidence_contract_v1 as vectors

FIXTURES = Path(__file__).parent / "fixtures" / "evidence_contract_v1"
REGISTRY = Path(__file__).parents[1] / "keel_verifier/data/permit_to_x/presentation_registry"


def invoke(capsys, path, *options, manifest=None):
    trust = manifest or FIXTURES / "key_manifest.json"
    code = main(["export", str(path), "--trust-root", str(trust), "--json", *options])
    report = json.loads(capsys.readouterr().out)
    assert report["exit_code"] == code
    return report


@pytest.mark.parametrize(
    "expected", sorted(FIXTURES.glob("*/expected.json")), ids=lambda p: p.parent.name
)
def test_shared_contract_vectors(expected, capsys):
    case = expected.parent
    flags = ["--core-only"] if case.name == "disclosure_deleted" else []
    local_manifest = case / "key_manifest.json"
    if local_manifest.is_file():
        flags += ["--trust-root", str(local_manifest)]
    report = invoke(
        capsys, case / "permit.json", *flags,
        manifest=local_manifest if local_manifest.is_file() else None,
    )
    oracle = json.loads(expected.read_bytes())
    if "provenance" in oracle:
        manifest = str(local_manifest)
        assert main([
            "export", str(case / "permit.json"), "--key-manifest", manifest,
            "--trust-root", manifest, "--offline",
        ]) == 0
        text = capsys.readouterr().out
        approval = text.split("Approval", 1)[1].split("Execution", 1)[0]
        assert oracle["provenance"] in approval
        if case.name in ("method_hardware", "method_passkey"):
            hardware = case.name == "method_hardware"
            credential_line = next(
                line for line in approval.splitlines() if "Signed by credential (WebAuthn)" in line
            )
            assert ("hardware key (attested)" in credential_line) is hardware
            assert report["artifact"]["permit_evidence"]["verified_assurance"]["hardware_key"] is hardware
    assert report["verdict"] == oracle["verdict"]
    assert report["exit_code"] == oracle["exit_code"]
    if "reason_code" in oracle:
        assert report["artifact"]["reason_code"] == oracle["reason_code"]
        core = invoke(capsys, case / "permit.json", "--core-only")
        assert (core["verdict"], core["exit_code"], core["artifact"]["reason_code"]) == (
            oracle["verdict"], oracle["exit_code"], oracle["reason_code"]
        )


def test_external_opening_changes_disclosed_identity_only(capsys):
    path = FIXTURES / "protected/permit.json"
    protected = invoke(capsys, path)["artifact"]["permit_evidence"]
    named = invoke(capsys, path, "--openings", str(FIXTURES / "named/openings.json"))["artifact"][
        "permit_evidence"
    ]
    assert not protected["opened"]
    assert [r["value"] for r in named["opened"].values()] == ["Fixture Approver"]
    assert protected["verified_assurance"] == named["verified_assurance"]


def test_core_only_does_not_trust_outer_contents(tmp_path, capsys):
    bundle = json.loads((FIXTURES / "protected/permit.json").read_bytes())
    bundle["body"]["decision_state"]["decision"] = "deny"
    bundle["body"]["provider_receipts"] = [{"provider_state": "settled"}]
    path = tmp_path / "edited.json"
    vectors.write(path, bundle)
    assert invoke(capsys, path)["verdict"] == "TAMPERED"
    report = invoke(capsys, path, "--core-only")
    assert report["verdict"] == "VERIFIED"
    evidence = report["artifact"]["permit_evidence"]
    assert evidence["decision"]["decision"] == "allow"
    assert not evidence["execution"]["provider_states"]
    del bundle["body"]["permit_decision"]["resource_attributes_json"]["approval_requirement"]
    vectors.write(path, bundle)
    assert invoke(capsys, path, "--core-only")["verdict"] == "TAMPERED"


@pytest.mark.parametrize(
    "mutation,expected",
    [
        ("requester", "UNSATISFIED"),
        ("stale", "UNSATISFIED"),
        ("no_signature", "INCOMPLETE"),
        ("broken_signature", "TAMPERED"),
        ("wrong_transaction", "TAMPERED"),
        ("no_mfa", "UNSATISFIED"),
        ("false_eligibility", "UNSATISFIED"),
        ("reject", "UNSATISFIED"),
        ("different_issuer", "UNSATISFIED"),
        ("missing_sign_in", "INCOMPLETE"),
        ("below_quorum", "INCOMPLETE"),
    ],
)
def test_signed_native_review_violations(tmp_path, capsys, mutation, expected):
    binding, outer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    tenant_key = os.urandom(32)
    template = runpy.run_path(str(Path(__file__).parent / "test_permit_exact_v2.py"))["_body"]()
    body = vectors.make_decision(
        template, binding, tenant_key, threshold=2 if mutation == "below_quorum" else 1
    )
    vectors.add_approval(
        body,
        binding,
        tenant_key,
        str(UUID(int=7)),
        subject="fixture-requester" if mutation == "requester" else "fixture-approver",
    )
    row = body["scope_evidence"][0]
    if mutation == "stale":
        row["sign_in"]["auth_time"] = "2020-01-01T00:00:00Z"
    elif mutation == "wrong_transaction":
        row["review_transaction_digest"] = "sha256:" + "0" * 64
    elif mutation == "no_mfa":
        row["sign_in"]["amr"] = ["pwd"]
    elif mutation == "false_eligibility":
        row["eligibility"]["eligible"] = False
    elif mutation == "different_issuer":
        row["approver"]["idp_issuer"] = "https://other.example.invalid"
    elif mutation == "reject":
        row["decision"] = "reject"
    elif mutation == "missing_sign_in":
        del row["sign_in"]
    row["canonical_hash"] = vectors.digest(
        {k: v for k, v in row.items() if k not in ("signature", "canonical_hash")}
    )
    signature = binding.sign(row["canonical_hash"].encode())
    row["signature"] = "ed25519:" + base64.b64encode(signature).decode()
    if mutation == "no_signature":
        del row["signature"]
    elif mutation == "broken_signature":
        row["signature"] = "ed25519:" + base64.b64encode(bytes(64)).decode()
    path = tmp_path / "permit.json"
    manifest = tmp_path / "keys.json"
    vectors.write(path, vectors.export(body, outer))
    vectors.write(
        manifest,
        {
            "keys": [
                vectors.key_row(binding, "permit_binding_signing"),
                vectors.key_row(outer, "export_signing"),
            ]
        },
    )
    assert invoke(capsys, path, manifest=manifest)["verdict"] == expected


def test_legacy_layout_and_source(capsys):
    assert (
        main(
            [
                str(FIXTURES / "legacy/permit.json"),
                "--trust-root",
                str(FIXTURES / "key_manifest.json"),
            ]
        )
        == 0
    )
    text = capsys.readouterr().out
    assert text.count("ALLOW") == 1
    labels = [
        "AI-P",
        "Decision ",
        "Change ",
        "Policy ",
        "Approval ",
        "Execution ",
        "Integrity ",
        "Boundary ",
    ]
    assert [text.index(label) for label in labels] == sorted(text.index(label) for label in labels)
    assert "approval requirement: not established for this permit version" in text
    assert "Attested by Keel" not in next(line for line in text.splitlines() if line.startswith("Approval "))
    assert "trust root you supplied: " in text
    assert "built-in trust root" not in text
    assert "not provided" not in text


def test_every_registered_profile_has_an_acronym_and_staged_change_fields():
    registry = json.loads((REGISTRY / "v26.json").read_bytes())
    schema = json.loads((REGISTRY / "v26.schema.json").read_bytes())
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.validate(registry, schema)
    profiles = {p["semantic_id"]: p for p in registry["profiles"]}
    assert (
        profiles["keel.action.payment_refund.v1"]["acronym"]
        == profiles["keel.action.payment_refund.v2"]["acronym"]
    )
    assert profiles["keel.context.sip.v1"]["acronym"] == "AI-P-SIP"
    change = profiles["keel.action.identity_group_access_grant.v1"]["change_fields"]
    assert any(f.get("expected_after") == "projected_group_member_count" for f in change)


def _signed_attributes_case(tmp_path, transform, opening=None):
    binding, outer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    template = runpy.run_path(str(Path(__file__).parent / "test_permit_exact_v2.py"))["_body"]()
    body = vectors.make_decision(template, binding, os.urandom(32), threshold=0)
    decision = body["permit_decision"]
    attrs = decision["resource_attributes_json"]
    transform(attrs)
    body["permit_receipt"]["action"]["resource_attributes_json"] = attrs
    payload = decision["canonical_payload"]
    payload["resource_attributes_canonical_hash"] = vectors.canonical_resource_attributes_payload(
        attrs
    )
    binding_hash = vectors.compute_canonical_binding_hash(payload)
    decision.update(
        binding_canonical_hash=binding_hash,
        binding_signature="ed25519:" + vectors.b64(binding.sign(binding_hash.encode())),
    )
    if opening:
        body["selective_disclosures"] = [opening]
    path, manifest = tmp_path / "permit.json", tmp_path / "keys.json"
    vectors.write(path, vectors.export(body, outer))
    vectors.write(
        manifest,
        {
            "keys": [
                vectors.key_row(binding, "permit_binding_signing"),
                vectors.key_row(outer, "export_signing"),
            ]
        },
    )
    return path, manifest


@pytest.mark.parametrize(
    "field,value",
    [
        ("threshold", True),
        ("threshold", -1),
        ("threshold", "1"),
        ("threshold", None),
        ("timeout", "PT" + "9" * 100 + "S"),
        ("separation_of_duties", [{}]),
        ("eligible", None),
    ],
)
def test_malformed_signed_requirement_returns_failure(tmp_path, capsys, field, value):
    def malformed(attrs):
        attrs["assurance_profile"]["required_assurance"]["quorum"] = 1
        attrs["approval_requirement"].update(threshold=1)
        attrs["approval_requirement"][field] = value

    path, manifest = _signed_attributes_case(tmp_path, malformed)
    result = invoke(capsys, path, manifest=manifest)
    assert result["exit_code"] == 1
    assert result["verdict"] in ("INCOMPLETE", "UNSATISFIED", "UNSUPPORTED")
    assert main(["export", str(path), "--trust-root", str(manifest)]) == 1


def test_opening_of_v2_field_alongside_older_pinned_fact(tmp_path, capsys):
    field = "/recipient_reference_commitment"
    commitment, entry = vectors.commit(vectors.PERMIT, None, field, "fixture-recipient")
    entry["path"] = field
    opening = json.loads((FIXTURES / "named/openings.json").read_bytes())[0]
    opening["fields"] = [entry]
    path, manifest = _signed_attributes_case(
        tmp_path, lambda attrs: attrs.update(recipient_reference_commitment=commitment), opening
    )
    report = invoke(capsys, path, manifest=manifest)
    assert report["ok"], report.get("error")
    assert report["artifact"]["permit_evidence"]["opened"][field]["value"] == "fixture-recipient"


def test_registry_hides_inapplicable_change_but_retains_required_sections(capsys):
    from keel_verifier.permit_presentation import render_evidence_contract
    from test_permit_exact_v2 import _generate_claim_body

    report = invoke(capsys, FIXTURES / "verified/permit.json")
    permit = report["artifact"]["permit"]
    permit["semantic_binding"] = _generate_claim_body()["semantic_binding"]
    rendered = render_evidence_contract(report, {})
    assert rendered.startswith("AI-PTGT")
    assert not any(line.startswith("Change ") for line in rendered.splitlines())
    assert "Approval verified · 1 of 1 · Approved by Principal " in rendered
    assert "Execution  " in rendered


def test_expected_change_without_values_has_one_missing_line(capsys):
    from keel_verifier.permit_presentation import render_evidence_contract

    report = invoke(capsys, FIXTURES / "verified/permit.json")
    report["artifact"]["permit"]["authorization_facts"] = {}
    lines = render_evidence_contract(report, {}).splitlines()
    change = lines.index("Change     ✗ No signed change values recorded.")
    assert lines[change + 1] == ""
    assert lines[change + 2].startswith("Policy ")


def test_signed_payment_projection_and_human_values(capsys):
    path = FIXTURES / "verified/permit.json"
    report = invoke(capsys, path)
    assert report["artifact"]["permit"]["authorization_facts"]["amount_minor"] == 5000
    assert main([str(path), "--trust-root", str(FIXTURES / "key_manifest.json")]) == 0
    text = capsys.readouterr().out
    assert "50.00 USD" in text and "Okta SSO" in text
    assert "okta_sso" not in text


@pytest.mark.parametrize("core", [True, False])
def test_bare_and_export_without_envelope(core, capsys):
    path = FIXTURES / "disclosure_deleted/permit.json"
    opts = [str(path), "--trust-root", str(FIXTURES / "key_manifest.json"), "--json"]
    if core:
        opts.append("--core-only")
    expected = (0, "VERIFIED") if core else (1, "TAMPERED")
    for prefix in [[], ["export"]]:
        code = main([*prefix, *opts])
        report = json.loads(capsys.readouterr().out)
        assert (code, report["verdict"]) == expected
        if not core:
            assert report["artifact"]["reason_code"] == "BUNDLE_SIGNATURE_MISSING"
    opts.remove("--json")
    assert main([*opts, "--raw"]) == expected[0]
    raw = capsys.readouterr()
    if core:
        assert raw.out.startswith("VERIFIED\n  Checks:")
    else:
        assert "FAILED: BUNDLE_SIGNATURE_MISSING" in raw.err
    assert "Approval  " not in raw.out


@pytest.mark.parametrize("missing", ["envelope", "signature", "public_key"])
def test_missing_requirement_and_envelope_is_a_full_mode_failure(tmp_path, capsys, missing):
    bundle = json.loads((FIXTURES / "legacy/permit.json").read_bytes())
    if missing == "envelope":
        del bundle["signature_envelope"]
    else:
        del bundle["signature_envelope"][missing]
    path = tmp_path / "permit.json"
    vectors.write(path, bundle)
    assert invoke(capsys, path)["verdict"] == "TAMPERED"
    assert invoke(capsys, path, "--core-only")["verdict"] == "VERIFIED"


def test_verdict_uses_exact_reason_code():
    from types import SimpleNamespace
    from keel_verifier.verifier import _evidence_failure

    def classify(code):
        claim = SimpleNamespace(required=True, aggregate_verdict="disproved", reason_code=code)
        return _evidence_failure([claim], {})

    assert classify("BUNDLE_SIGNER_UNTRUSTED")[0] == "UNTRUSTED SIGNER"
    assert classify("CUSTOM_UNTRUSTED_FIELD")[0] == "TAMPERED"


def test_semantic_action_and_account_label(capsys):
    from keel_verifier.permit_presentation import render_evidence_contract

    report = invoke(capsys, FIXTURES / "verified/permit.json")
    report["artifact"]["permit"]["authorized_action"] = "identity.group_access.grant"
    decision = report["artifact"]["permit_evidence"]["decision"]
    decision.update(action_name="mcp.tool.call", account_id=str(UUID(int=1)))
    text = render_evidence_contract(report, {})
    assert "Decision   ALLOW · identity.group_access.grant" in text
    assert f"  Account  {decision['account_id']}" in text


def test_bundled_revoked_keys_have_revocation_dates():
    from keel_verifier.verifier import DEFAULT_TRUST_ROOT_PATH

    keys = json.loads(DEFAULT_TRUST_ROOT_PATH.read_bytes())["keys"]
    assert all(key.get("revoked_at") for key in keys if key.get("status") == "revoked")


@pytest.mark.parametrize(
    ("case", "reason"),
    [("method_sso", "APPROVAL_INELIGIBLE"), ("method_hardware", "CREDENTIAL_HARDWARE_ATTESTATION_MISSING")],
)
def test_method_specific_evidence_cannot_be_substituted(case, reason, tmp_path, capsys):
    import runpy
    from scripts import generate_method_vectors as methods

    template = runpy.run_path(str(FIXTURES.parents[1] / "test_permit_exact_v2.py"))["_body"]()
    if case == "method_sso":
        methods.sso(tmp_path, template, wrong_provider=True)
    else:
        methods.credential(tmp_path, template, hardware=True, attested=False)
    manifest = tmp_path / case / "key_manifest.json"
    report = invoke(capsys, tmp_path / case / "permit.json", "--trust-root", str(manifest), manifest=manifest)
    assert report["exit_code"] == 1
    assert report["artifact"]["reason_code"] == reason



@pytest.mark.parametrize(
    "eligible, accepted, prior_quorum",
    [
        ({"group": "fixture-reviewers"}, True, 0),
        ({"principal_id": "fixture-actor"}, True, 0),
        ({"principal_id": "fixture-other", "group": "fixture-reviewers"}, False, 0),
        # A signed IdP approval already met the quorum: the transition is the
        # sheet's, not a Keel review, and is not judged as one.
        ({"principal_id": "fixture-other", "group": "fixture-reviewers"}, None, 1),
    ],
)
def test_keel_review_matches_a_named_principal_and_relies_on_keel_for_groups(
    tmp_path, eligible, accepted, prior_quorum
):
    from argparse import Namespace
    import hashlib

    from keel_verifier.approval_evidence import EvidenceError
    from keel_verifier.verifier import _approval_key_or_transition

    key = Ed25519PrivateKey.generate()
    entry = vectors.key_row(key, "permit_binding_signing")
    manifest = tmp_path / "trust.json"
    vectors.write(manifest, {"keys": [entry]})
    event = {
        "event_type": "permit.challenge_approved",
        "permit_id": vectors.PERMIT,
        "project_id": vectors.PROJECT,
        "decision_at": vectors.REVIEWED,
        "actor_id": "fixture-actor",
        "actor_kind": "user",
        "from_decision": "challenge",
        "from_status": "awaiting_attestation",
        "to_decision": "allow",
        "to_status": "attested",
    }
    digest = hashlib.sha256(
        json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    body = {
        "permit_decision": {"canonical_payload": {
            "permit_id": vectors.PERMIT, "project_id": vectors.PROJECT, "decision": "challenge",
            "binding_key_id": entry["key_id"], "issued_at": vectors.ISSUED,
            "expires_at": "2026-11-28T10:10:00Z",
        }},
        "review_transition": {
            "status": "present", "canonical_hash": digest,
            "signed_event": {**event, "signature": "ed25519:" + vectors.b64(key.sign(digest.encode()))},
        },
    }
    result = {
        "requirement": {
            "threshold": 1, "auth": {"methods": ["keel_review"]},
            "eligible": eligible, "timeout": "PT10M",
        },
        "verified_assurance": {"quorum": prior_quorum},
    }
    args = Namespace(trust_root=as_trust_root(manifest))
    if accepted is None:
        _approval_key_or_transition(body, args, result, [])
        assert "keel_approval" not in result
        assert result["verified_assurance"]["quorum"] == 1
    elif accepted:
        _approval_key_or_transition(body, args, result, [])
        assert result["keel_approval"] == {
            "method": "keel_review", "principal_id": "fixture-actor", "provenance": "Attested by Keel",
        }
        assert result["verified_assurance"]["quorum"] == 1
    else:
        with pytest.raises(EvidenceError) as exc:
            _approval_key_or_transition(body, args, result, [])
        assert exc.value.code == "REVIEW_TRANSITION_INELIGIBLE"
        assert result["verified_assurance"]["quorum"] == 0


def test_mode_line_sits_directly_under_the_decision_line(capsys):
    from keel_verifier.permit_presentation import render_evidence_contract

    report = invoke(capsys, FIXTURES / "verified/permit.json")
    lines = render_evidence_contract(report, {}).splitlines()
    decision = next(index for index, line in enumerate(lines) if line.startswith("Decision "))
    assert lines[decision].endswith(" · Attested by Keel")
    assert lines[decision + 1] == "Mode       Online"
    assert "  Revocation: current status unknown" in lines
    assert not any("Revocation: unknown offline" in line for line in lines)


def test_failed_view_names_the_mode_and_current_revocation_status(capsys):
    from keel_verifier.permit_presentation import render_evidence_contract

    report = invoke(capsys, FIXTURES / "verified/permit.json")
    report["artifact"]["permit_evidence"] = {}
    lines = render_evidence_contract(report, {}).splitlines()
    decision = lines.index("Decision   Signed decision not established.")
    assert lines[decision + 1] == "Mode       Online"
    assert "  Revocation: current status unknown" in lines


def test_legacy_binding_says_its_decision_context_was_not_recorded(capsys):
    from keel_verifier.permit_presentation import render_evidence_contract

    report = invoke(capsys, FIXTURES / "verified/permit.json")
    lines = render_evidence_contract(report, {}).splitlines()
    mode = lines.index("Mode       Online")
    assert lines[mode + 1] == "  Context  Online binding verified. Decision context was not recorded."
