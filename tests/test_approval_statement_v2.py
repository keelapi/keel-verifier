"""Exercise nonce, full-request and material-view checks through the public verifier."""

import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from keel_verifier.cli import main
from scripts import generate_evidence_contract_v1 as fixtures


@pytest.fixture
def keys(tmp_path):
    binding, outer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    manifest = tmp_path / "keys.json"
    fixtures.write(
        manifest,
        {
            "keys": [
                fixtures.key_row(binding, "permit_binding_signing"),
                # The journey fixture was generated in September.
                {**fixtures.key_row(outer, "export_signing"), "valid_from": "2026-01-01T00:00:00Z"},
            ]
        },
    )
    return binding, outer, os.urandom(32), manifest


@pytest.fixture
def template():
    return runpy.run_path(str(Path(__file__).with_name("test_permit_exact_v2.py")))["_body"]()


def refresh_decision(body, binding):
    core = body["permit_decision"]
    attrs = core["resource_attributes_json"]
    payload = core["canonical_payload"]
    payload["resource_attributes_canonical_hash"] = fixtures.canonical_resource_attributes_payload(
        attrs
    )
    h = fixtures.compute_canonical_binding_hash(payload)
    core.update(
        binding_canonical_hash=h,
        binding_signature="ed25519:" + fixtures.b64(binding.sign(h.encode())),
    )
    if isinstance(body.get("permit_receipt", {}).get("action"), dict):
        body["permit_receipt"]["action"]["resource_attributes_json"] = copy.deepcopy(attrs)


def refresh_statement(row, binding):
    h = fixtures.digest({k: v for k, v in row.items() if k not in ("canonical_hash", "signature")})
    row.update(canonical_hash=h, signature="ed25519:" + fixtures.b64(binding.sign(h.encode())))


def check_bundle(tmp_path, capsys, bundle, manifest, expected, *, modes):
    path = tmp_path / "permit.json"
    fixtures.write(path, bundle)
    for mode in modes:
        args = [str(path), "--trust-root", str(manifest), "--offline", *mode]
        status = main([*args, "--json"])
        result = json.loads(capsys.readouterr().out)
        actual = (result["verdict"], result["artifact"].get("reason_code"), status)
        assert actual == expected, result.get("error")
        assert main(args) == status
        yield result["artifact"], capsys.readouterr().out


@pytest.mark.parametrize(
    "case, verdict, reason",
    [
        ("at_max", "VERIFIED", None),
        ("at_issue", "VERIFIED", None),
        ("before_issue", "UNSATISFIED", "APPROVAL_CHALLENGE_WINDOW"),
        ("expired", "UNSATISFIED", "APPROVAL_CHALLENGE_WINDOW"),
        ("no_nonce", "INCOMPLETE", "APPROVAL_NONCE_DIGEST"),
        ("bad_nonce", "INCOMPLETE", "APPROVAL_NONCE_DIGEST"),
        ("missing_issue", "INCOMPLETE", "APPROVAL_CHALLENGE_TIME"),
        ("v1_on_new_review", "TAMPERED", "APPROVAL_BINDING"),
        ("no_signed_requirement", "TAMPERED", "APPROVAL_BINDING"),
        ("v2_on_legacy_review", "TAMPERED", "APPROVAL_BINDING"),
        ("full_hash_changed", "TAMPERED", "REVIEW_TRANSACTION_BINDING"),
        ("final_hash_changed", "TAMPERED", "REVIEW_TRANSACTION_BINDING"),
        ("complete", "VERIFIED", None),
        ("partial", "VERIFIED", None),
        ("partial_required_complete", "UNSATISFIED", "APPROVAL_PARTIAL_VIEW"),
        ("unknown_count", "INCOMPLETE", "REVIEW_MATERIAL_FACTS"),
    ],
)
def test_signed_v2_review(tmp_path, capsys, keys, template, case, verdict, reason):
    binding, outer, tenant_key, manifest = keys
    partial = case in {"partial", "partial_required_complete"}
    body = fixtures.make_decision(
        template,
        binding,
        tenant_key,
        review_v2=case != "v2_on_legacy_review",
        withheld=2 if partial else 0,
        require_complete_view=case in {"complete", "partial_required_complete"},
    )
    attrs = body["permit_decision"]["resource_attributes_json"]
    if case == "no_signed_requirement":
        del attrs["approval_requirement"]
    if case == "full_hash_changed":
        attrs["full_request_hash"] = fixtures.digest({"different": True})
    if case == "final_hash_changed":
        body["permit_decision"]["canonical_payload"]["final_request_hash"] = "c" * 64
    if case == "unknown_count":
        attrs["review_withheld_count"] = True
    refresh_decision(body, binding)
    raw = os.urandom(24)
    fixtures.add_approval(body, binding, tenant_key, str(UUID(int=53)), nonce=raw)
    row = body["scope_evidence"][0]
    if case == "at_issue":
        row["challenge_issued_at"] = row["signed_at"]
    elif case == "before_issue":
        row["challenge_issued_at"] = "2026-11-28T10:02:01+00:00"
    elif case == "expired":
        row["signed_at"] = "2026-11-28T10:02:00.000001+00:00"
    elif case == "no_nonce":
        del row["challenge_nonce_digest"]
    elif case == "bad_nonce":
        row["challenge_nonce_digest"] = "bad"
    elif case == "missing_issue":
        del row["challenge_issued_at"]
    elif case == "v1_on_new_review":
        row["version"] = "permit.idp_approval.v1"
        del row["challenge_nonce_digest"], row["challenge_issued_at"]
    refresh_statement(row, binding)
    expected = (verdict, reason, int(verdict != "VERIFIED"))
    bundle = fixtures.export(body, outer)
    for artifact, text in check_bundle(
        tmp_path, capsys, bundle, manifest, expected, modes=[[], ["--core-only"]]
    ):
        if verdict == "VERIFIED":
            nonce = (
                "sha256:" + hashlib.sha256(b"keel.review_challenge_nonce.v1\x00" + raw).hexdigest()
            )
            assert f"Challenge {nonce}" in text
            assert artifact["permit_evidence"]["approvals"][0]["challenge_nonce_digest"] == nonce
            assert raw.hex() not in text
        assert ("review: partial view (2 withheld)" in text) == partial


@pytest.mark.parametrize(
    "issued, expires, expected",
    [
        pytest.param("10:00:00", "10:15:00Z", "VERIFIED", id="slow-review-150-seconds"),
        pytest.param("10:03:00", "10:10:00+00:00", "VERIFIED", id="30-second-skew"),
        pytest.param("10:03:01", "10:10:00Z", "UNSATISFIED", id="beyond-skew"),
        pytest.param("10:00:00", "10:02:30.000001Z", "VERIFIED", id="just-before-expiry"),
        pytest.param("10:00:00", "10:02:30Z", "UNSATISFIED", id="at-expiry"),
        pytest.param("10:00:00", "10:02:29.999999Z", "UNSATISFIED", id="after-expiry"),
        pytest.param("10:03:00", "10:02:59Z", "UNSATISFIED", id="expiry-before-issue"),
        pytest.param("09:59:59", "10:14:59.000001Z", "UNSATISFIED", id="over-15-minutes"),
        pytest.param("10:01:00", "10:15:00.000001Z", "UNSATISFIED", id="past-permit-deadline"),
        pytest.param("10:02:00", None, "INCOMPLETE", id="null-expiry"),
        pytest.param("10:02:00", 123, "INCOMPLETE", id="non-string-expiry"),
        pytest.param("10:02:00", "10:04:00", "INCOMPLETE", id="missing-offset"),
        pytest.param("10:02:00", "11:04:00+01:00", "INCOMPLETE", id="non-utc-expiry"),
    ],
)
def test_signed_challenge_expiry(tmp_path, capsys, keys, template, issued, expires, expected):
    binding, outer, tenant_key, manifest = keys
    body = fixtures.make_decision(template, binding, tenant_key, review_v2=True)
    day = "2026-11-28T"
    body["permit_decision"]["canonical_payload"]["expires_at"] = day + "10:15:00Z"
    refresh_decision(body, binding)
    fixtures.add_approval(
        body, binding, tenant_key, str(UUID(int=53)), nonce=os.urandom(24),
        challenge_issued_at=day + issued + "Z",
    )
    row = body["scope_evidence"][0]
    row["challenge_expires_at"] = day + expires if isinstance(expires, str) else expires
    row["signed_at"] = day + "10:02:30Z"
    refresh_statement(row, binding)
    reason = {
        "VERIFIED": None, "UNSATISFIED": "APPROVAL_CHALLENGE_WINDOW",
        "INCOMPLETE": "APPROVAL_CHALLENGE_TIME",
    }[expected]
    for artifact, _ in check_bundle(
        tmp_path, capsys, fixtures.export(body, outer), manifest,
        (expected, reason, int(expected != "VERIFIED")), modes=[[], ["--core-only"]],
    ):
        if expected == "VERIFIED":
            assert artifact["permit_evidence"]["approvals"][0]["challenge_expires_at"] == row["challenge_expires_at"]


def test_challenge_expiry_is_covered_by_approval_signature(tmp_path, capsys, keys, template):
    binding, outer, tenant_key, manifest = keys
    body = fixtures.make_decision(template, binding, tenant_key, review_v2=True)
    fixtures.add_approval(body, binding, tenant_key, str(UUID(int=53)), nonce=os.urandom(24))
    row = body["scope_evidence"][0]
    row["challenge_expires_at"] = "2026-11-28T10:10:00Z"
    refresh_statement(row, binding)
    del row["challenge_expires_at"]
    bundle = fixtures.export(body, outer)
    assert len(list(check_bundle(
        tmp_path, capsys, bundle, manifest, ("TAMPERED", "APPROVAL_HASH", 1),
        modes=[[], ["--core-only"]],
    ))) == 2


def test_changed_requester_alone_invalidates_existing_approval(tmp_path, capsys, keys, template):
    binding, outer, tenant_key, manifest = keys
    body = fixtures.make_decision(template, binding, tenant_key, review_v2=True)
    fixtures.add_approval(body, binding, tenant_key, str(UUID(int=54)), nonce=os.urandom(24))
    modes = [[], ["--core-only"]]
    positive = list(
        check_bundle(
            tmp_path,
            capsys,
            fixtures.export(body, outer),
            manifest,
            ("VERIFIED", None, 0),
            modes=modes,
        )
    )
    assert len(positive) == 2

    attrs = body["permit_decision"]["resource_attributes_json"]
    attrs["requester_principal_id"] = fixtures.principal(tenant_key, "other-fixture-requester")
    refresh_decision(body, binding)
    changed = list(
        check_bundle(
            tmp_path,
            capsys,
            fixtures.export(body, outer),
            manifest,
            ("TAMPERED", "APPROVAL_BINDING", 1),
            modes=modes,
        )
    )
    assert len(changed) == 2


@pytest.mark.parametrize("reuse", [False, True])
def test_nonce_across_the_two_signed_permits_in_a_journey(tmp_path, capsys, keys, template, reuse):
    binding, outer, tenant_key, manifest = keys
    requirement = fixtures.make_decision(template, binding, tenant_key, review_v2=True)[
        "permit_decision"
    ]["resource_attributes_json"]
    path = Path(__file__).parent / "fixtures" / "mcp_review_journey_v1.json"
    journey = json.loads(path.read_bytes())
    body = journey["body"]
    # This journey ends at successor issuance. No dispatch or closure is claimed.
    body["execution_closure"] = None
    shared = os.urandom(24)
    for index, name in enumerate(("reviewed_permit_bundle", "execution_permit_bundle")):
        inner = body[name]["body"]
        inner.pop("artifact_ref")
        core = inner["permit_decision"]
        attrs = core["resource_attributes_json"]
        payload = core["canonical_payload"]
        attrs.update(
            {
                k: copy.deepcopy(requirement[k])
                for k in (
                    "approval_requirement",
                    "assurance_profile",
                    "tenant_id",
                    "requester_principal_id",
                    "review_withheld_count",
                )
            }
        )
        attrs["full_request_hash"] = fixtures.digest(attrs["permit_authorization_facts_v1"])
        attrs["reviewed_document_digest"] = fixtures.digest(
            {
                "full_request_hash": attrs["full_request_hash"],
                "final_request_hash": payload.get("final_request_hash"),
                "material_facts": [],
            }
        )
        attrs["review_transaction_digest"] = fixtures.digest(
            {
                "tenant_id": fixtures.TENANT,
                "permit_id": inner["permit_id"],
                "request_fingerprint": payload["request_fingerprint"],
                "reviewed_document_digest": attrs["reviewed_document_digest"],
                "full_request_hash": attrs["full_request_hash"],
                "final_request_hash": payload.get("final_request_hash"),
            }
        )
        kid = fixtures.key_row(binding, "permit_binding_signing")["key_id"]
        payload.update(
            account_id=fixtures.TENANT,
            org_id=fixtures.TENANT,
            binding_key_id=kid,
            issued_at=fixtures.ISSUED,
            expires_at="2026-11-28T11:00:00Z",
        )
        core.update(binding_key_id=kid, binding_issued_at=fixtures.ISSUED)
        refresh_decision(inner, binding)
        inner["scope_evidence"] = []
        inner["authorization_facts"] = copy.deepcopy(attrs["permit_authorization_facts_v1"])
        fixtures.add_approval(
            inner,
            binding,
            tenant_key,
            str(UUID(int=70 + index)),
            subject=f"fixture-voter-{index}",
            nonce=shared if reuse or not index else os.urandom(24),
        )
        if index == 0:
            transition = inner["review_transition"]
            event = transition["signed_event"]
            event["decision_at"] = fixtures.REVIEWED
            unsigned = {k: v for k, v in event.items() if k != "signature"}
            h = fixtures.digest(unsigned).removeprefix("sha256:")
            transition["canonical_hash"] = h
            event["signature"] = "ed25519:" + fixtures.b64(binding.sign(h.encode()))
        else:
            inner["permit_receipt"]["result_digests"] = {}
        body[name] = fixtures.export(inner, outer)
    # The journey is signed again here, by a key that is valid from later on.
    body["generated_at"] = fixtures.REVIEWED
    ref = body.pop("artifact_ref")
    ref["digest"] = fixtures._artifact_ref_digest_for_body(body)
    body["artifact_ref"] = ref
    h = fixtures._content_hash(fixtures._bundle_canonical_json_bytes(body))
    key = fixtures.key_row(outer, "export_signing")
    journey["signature_envelope"].update(
        content_hash=h,
        public_key_id=key["key_id"],
        public_key=key["public_key"].removeprefix("ed25519:"),
        signature=fixtures.b64(outer.sign(h.encode())),
    )
    # The journey fixture was exported before the keys above came into use.
    trust = json.loads(Path(manifest).read_text())
    trust["keys"][1]["valid_from"] = "2026-01-01T00:00:00Z"
    fixtures.write(manifest, trust)
    expected = ("UNSATISFIED", "APPROVAL_NONCE_REUSED", 1) if reuse else ("VERIFIED", None, 0)
    for artifact, text in check_bundle(tmp_path, capsys, journey, manifest, expected, modes=[[]]):
        if not reuse:
            evidence = artifact["permit_evidence"]
            for checked in (evidence["reviewed_approval"], evidence):
                assert checked["approvals"][0]["challenge_nonce_digest"] in text
