"""A revoked or compromised key with no usable date is refused.

Co-signer slot keys and authority-edge signer keys are judged against the
time the signature claims: a key revoked later still verifies what it signed
before. That rule needs a date. A key entry that says revoked or compromised
and carries no date, or a date that does not parse, gives no point in time
to compare with, so it is refused outright. The Permit spec requires
``revoked_at`` whenever the status is revoked, so such an entry is malformed.

The Permit signing key already follows this rule
(``_permit_historical_key_eligible``); these tests hold the other two
time-based checks to it.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from conftest import as_trust_root
from test_authority_chain_v1 import _supported_authority_export
from test_permit_v2_signature_envelope import _json, _path, _record

from keel_verifier.verifier import (
    _adjudicate_authority_revocation_temporal_v1,
    _adjudicate_permit_counter_signature_v1,
    _adjudicate_permit_operator_approval_v1,
    _authority_revocation_temporal_code,
    _permit_v2_key_entry_active_at,
)

SIGNED_AT = datetime(2026, 5, 23, 12, 0, 0, tzinfo=timezone.utc)
BEFORE = "2026-03-01T00:00:00Z"
AFTER = "2026-09-01T00:00:00Z"

UNDATED = [
    pytest.param({"status": "revoked", "revoked_at": None}, id="revoked-null-date"),
    pytest.param({"status": "revoked"}, id="revoked-no-date-field"),
    pytest.param({"status": "compromised", "compromised_at": None}, id="compromised-null-date"),
    pytest.param({"status": "compromised"}, id="compromised-no-date-field"),
    pytest.param({"status": "revoked", "revoked_at": "not-a-date"}, id="revoked-bad-date"),
    pytest.param(
        {"status": "compromised", "compromised_at": "not-a-date"}, id="compromised-bad-date"
    ),
    pytest.param({"status": "active", "revoked_at": "not-a-date"}, id="active-bad-revoked-date"),
    pytest.param(
        {"status": "active", "compromised_at": 20260301}, id="active-bad-compromised-date"
    ),
    # A revoked key's date does not stand in for a missing compromise date.
    pytest.param(
        {"status": "compromised", "revoked_at": AFTER, "compromised_at": None},
        id="compromised-undated-with-later-revocation",
    ),
]

STILL_TRUSTED = [
    pytest.param({"status": "active"}, id="active"),
    pytest.param({"status": "active", "revoked_at": None, "compromised_at": None}, id="active-nulls"),
    pytest.param({"status": "retired"}, id="retired"),
    pytest.param({}, id="no-status"),
    pytest.param({"status": "revoked", "revoked_at": AFTER}, id="revoked-after-signing"),
    pytest.param(
        {"status": "compromised", "compromised_at": AFTER}, id="compromised-after-signing"
    ),
]

DATED_BEFORE_SIGNING = [
    pytest.param({"status": "revoked", "revoked_at": BEFORE}, id="revoked-before-signing"),
    pytest.param(
        {"status": "compromised", "compromised_at": BEFORE}, id="compromised-before-signing"
    ),
]


# --- co-signer slot keys ---------------------------------------------------


def _slot_entry(overrides: dict[str, Any]) -> dict[str, Any]:
    return {"valid_from": "2026-01-01T00:00:00Z", "valid_until": None, **overrides}


@pytest.mark.parametrize("overrides", UNDATED)
def test_slot_key_with_undated_terminal_status_is_not_active(overrides: dict[str, Any]) -> None:
    assert _permit_v2_key_entry_active_at(_slot_entry(overrides), SIGNED_AT) is False


@pytest.mark.parametrize("overrides", DATED_BEFORE_SIGNING)
def test_slot_key_terminal_before_signing_is_not_active(overrides: dict[str, Any]) -> None:
    assert _permit_v2_key_entry_active_at(_slot_entry(overrides), SIGNED_AT) is False


@pytest.mark.parametrize("overrides", STILL_TRUSTED)
def test_slot_key_stays_active_when_not_terminal_at_signing(overrides: dict[str, Any]) -> None:
    assert _permit_v2_key_entry_active_at(_slot_entry(overrides), SIGNED_AT) is True


def _slot_claim(tmp_path: Path, fixture_id: str, adjudicate, purpose: str, overrides):
    record = _record(fixture_id)
    key_manifest = copy.deepcopy(_json(_path(record, "key_manifest")))
    for entry in key_manifest["keys"]:
        if entry["purpose"] == purpose:
            entry.update(overrides)
    key_manifest_path = tmp_path / "key_manifest.json"
    key_manifest_path.write_text(json.dumps(key_manifest), encoding="utf-8")
    return adjudicate(
        export_document=_json(_path(record, "export_file")),
        manifest=_json(_path(record, "manifest")),
        key_manifest_source=as_trust_root(key_manifest_path),
    )


SLOT_CASES = [
    pytest.param(
        "operator_approval_positive_01",
        _adjudicate_permit_operator_approval_v1,
        "permit_v2_operator",
        "PERMIT_OPERATOR_APPROVAL",
        id="operator-approval",
    ),
    pytest.param(
        "counter_signature_positive_01",
        _adjudicate_permit_counter_signature_v1,
        "permit_v2_buyer_principal",
        "PERMIT_COUNTER_SIGNATURE",
        id="counter-signature",
    ),
]


@pytest.mark.parametrize(("fixture_id", "adjudicate", "purpose", "prefix"), SLOT_CASES)
def test_slot_fixture_is_supported_unchanged(
    tmp_path: Path, fixture_id: str, adjudicate, purpose: str, prefix: str
) -> None:
    claim = _slot_claim(tmp_path, fixture_id, adjudicate, purpose, {})
    assert claim.aggregate_verdict == "supported"
    assert claim.reason_code == f"{prefix}_SUPPORTED"


@pytest.mark.parametrize(("fixture_id", "adjudicate", "purpose", "prefix"), SLOT_CASES)
@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"status": "revoked", "revoked_at": None}, id="revoked-undated"),
        pytest.param({"status": "compromised", "compromised_at": None}, id="compromised-undated"),
    ],
)
def test_slot_signature_under_undated_terminal_key_is_refused(
    tmp_path: Path,
    fixture_id: str,
    adjudicate,
    purpose: str,
    prefix: str,
    overrides: dict[str, Any],
) -> None:
    claim = _slot_claim(tmp_path, fixture_id, adjudicate, purpose, overrides)
    assert claim.aggregate_verdict != "supported"
    assert claim.reason_code == f"{prefix}_KEY_NOT_TRUSTED"


# --- authority-edge signer keys ---------------------------------------------

EDGE_PAYLOAD = {"signed_at": "2026-06-01T00:00:00Z"}
REVOKED_CODE = "authority_revocation.signed_at_at_or_after_revoked_at"
COMPROMISED_CODE = "authority_revocation.compromised_key_retroactive_taint"


def _expected_code(overrides: dict[str, Any]) -> str:
    if overrides.get("status") == "revoked" or (
        "revoked_at" in overrides and overrides.get("status") != "compromised"
    ):
        return REVOKED_CODE
    return COMPROMISED_CODE


@pytest.mark.parametrize("overrides", UNDATED)
def test_authority_signer_key_with_undated_terminal_status_is_refused(
    overrides: dict[str, Any],
) -> None:
    assert _authority_revocation_temporal_code(EDGE_PAYLOAD, overrides) == _expected_code(
        overrides
    )


@pytest.mark.parametrize("overrides", UNDATED)
def test_authority_signer_key_undated_terminal_is_refused_without_signed_at(
    overrides: dict[str, Any],
) -> None:
    # No date to compare means the edge's own time cannot rescue the key.
    assert _authority_revocation_temporal_code({}, overrides) == _expected_code(overrides)


@pytest.mark.parametrize("overrides", DATED_BEFORE_SIGNING)
def test_authority_signer_key_terminal_before_signing_is_refused(
    overrides: dict[str, Any],
) -> None:
    assert _authority_revocation_temporal_code(EDGE_PAYLOAD, overrides) == _expected_code(
        overrides
    )


@pytest.mark.parametrize("overrides", STILL_TRUSTED)
def test_authority_signer_key_passes_when_not_terminal_at_signing(
    overrides: dict[str, Any],
) -> None:
    assert _authority_revocation_temporal_code(EDGE_PAYLOAD, overrides) is None


def test_authority_revocation_claim_is_supported_unchanged() -> None:
    export_document, trust_root = _supported_authority_export()
    claim = _adjudicate_authority_revocation_temporal_v1(
        export_document=export_document, trust_root=trust_root
    )
    assert claim.aggregate_verdict == "supported"


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        pytest.param({"status": "revoked", "revoked_at": None}, REVOKED_CODE, id="revoked-undated"),
        pytest.param(
            {"status": "compromised", "compromised_at": None},
            COMPROMISED_CODE,
            id="compromised-undated",
        ),
    ],
)
def test_authority_revocation_claim_refuses_undated_terminal_signer_key(
    overrides: dict[str, Any], code: str
) -> None:
    export_document, trust_root = _supported_authority_export()
    trust_root["keys"][0].update(overrides)
    claim = _adjudicate_authority_revocation_temporal_v1(
        export_document=export_document, trust_root=trust_root
    )
    assert claim.aggregate_verdict == "disproved"
    assert claim.reason_code == code
