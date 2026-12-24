from __future__ import annotations

import json

import pytest

from keel_verifier import verdicts


def test_current_claim_registry_composes_full_pinned_chain() -> None:
    registry = verdicts.load_claim_registry()

    assert registry.version == "verifier-claims.v13"
    assert registry.claim("permit.decision.v1").name == "permit.decision.v1"
    assert registry.claim("permit.type.v1").name == "permit.type.v1"
    assert registry.claim("provider.completed.v1").does_not_establish
    assert registry.claim("permit.delegate_child_linkage.v1").does_not_establish
    assert registry.claim("permit.generate_text_exact_request.v1").does_not_establish
    assert registry.claim("permit.enforcement_regime_at_dispatch.v1").does_not_establish
    assert registry.claim("permit.work_exact_review.v1").does_not_establish
    assert registry.claim("permit.mcp_action_mapping_binding.v1").does_not_establish
    assert registry.claim("permit.mcp_governance_interpretation.v1").does_not_establish
    assert registry.claim("permit.mcp_structural_hold_evidence.v1").does_not_establish
    assert registry.claim("permit.idp_approval.v1").does_not_establish
    assert registry.claim("mcp.review_journey.v1").does_not_establish
    assert registry.claim("budget.partition_ledger.v2").does_not_establish
    for name in ("offline.lease.v1", "offline.journal.v1", "offline.accounting.v1",
                 "offline.execution.v1",
                 "authority.budget_attenuation.v1", "budget.grant_ledger_link.v1",
                 "authority.conservation.v1"):
        assert registry.claim(name).does_not_establish


def test_v2_claim_registry_rejects_wrong_base_digest(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = verdicts.resources.files("keel_verifier").joinpath(
        "data/claim_registry/v2.json"
    )
    payload = json.loads(source.read_text(encoding="utf-8"))
    payload["extends"]["sha256"] = "0" * 64
    path = tmp_path / "claim-registry-v2.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setenv("KEEL_CLAIM_REGISTRY", str(path))
    verdicts.load_claim_registry.cache_clear()

    with pytest.raises(ValueError, match="pins v1 digest"):
        verdicts.load_claim_registry()

    verdicts.load_claim_registry.cache_clear()


def test_v2_claim_registry_rejects_duplicate_base_claim(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = verdicts.resources.files("keel_verifier").joinpath(
        "data/claim_registry/v2.json"
    )
    payload = json.loads(source.read_text(encoding="utf-8"))
    payload["claims"].append(
        {
            "name": "permit.decision.v1",
            "verdict_enum": payload["verdict_enum"],
        }
    )
    path = tmp_path / "claim-registry-v2.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setenv("KEEL_CLAIM_REGISTRY", str(path))
    verdicts.load_claim_registry.cache_clear()

    with pytest.raises(ValueError, match="duplicates base claims"):
        verdicts.load_claim_registry()

    verdicts.load_claim_registry.cache_clear()
