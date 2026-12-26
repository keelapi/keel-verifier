"""Which recipe a stored event hash was made with, and what each answer may say.

Keel has hashed session_id and caller_event_id since 2026-05-23. Recipe v1 leaves
them out and v2 has them. The stored hash does not say which one made it.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from test_permit_chain_verifier import _broadened_payload

from keel_verifier import semantics, verifier

V1 = semantics.GOVERNANCE_EVENT_INTEGRITY_DIGEST_ID
V2 = semantics.GOVERNANCE_EVENT_INTEGRITY_DIGEST_V2_ID
PROJECT = "11111111-1111-1111-1111-111111111111"
SCOPE = f"project:{PROJECT}"
DATA = Path(verifier.__file__).parent / "data"
IDS = {"session_id": "sess_1", "caller_event_id": "caller_1"}


def _sha(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def _fields(recipe: str) -> list[str]:
    """The field list from the published recipe, not from the verifier's code."""
    path = DATA / semantics.RELEASED_ARTIFACT_PATHS[recipe]
    return json.loads(path.read_text())["body"]["event_integrity_hash"]["material_order"]


def _chain(event: dict[str, Any], prev: str, sequence: int, **extra: Any) -> dict[str, Any]:
    event = {
        **event, "chain_scope": SCOPE, "sequence_number": sequence, "prev_hash": prev, **extra
    }
    if "payload_digest" in event:
        selectors = (
            "chain_scope", "event_id", "event_type", "resource_type", "resource_id", "outcome",
            "severity", "occurred_at", "prev_hash", "sequence_number", "payload_digest",
            "metadata_digest",
        )
        material = {"chain_format_version": "v2", **{name: event[name] for name in selectors}}
        material["occurred_at"] = event["occurred_at"].replace("+00:00", "Z")
        event["record_hash"] = _sha(material)
    else:
        event["record_hash"] = verifier._compute_record_hash_v1(
            created_at=event["occurred_at"],
            **{
                name: event[name]
                for name in (
                    "event_id", "event_type", "resource_type", "resource_id", "outcome",
                    "severity", "prev_hash", "sequence_number",
                )
            },
        )
    return event


def _evidence(recipe: str = V2, **ids: Any) -> dict[str, Any]:
    """A denial with every field Keel records, and the digest event that covers it."""
    denied = {name: None for name in _fields(V2)}
    denied.update(
        event_id="gev_denied", project_id=PROJECT, project_name="p", category="permit",
        event_type="permit.delegated_denied", severity="warning", outcome="denied",
        payload_json=_broadened_payload(), occurred_at="2026-06-20T12:00:00.000000+00:00",
        schema_version=1, resource_type="permit_delegation", resource_id="r1", **ids,
    )
    covered = [
        {
            "event_id": denied["event_id"],
            "event_type": denied["event_type"],
            "event_hash": _sha({name: denied[name] for name in _fields(recipe)}),
        }
    ]
    denied = _chain(denied, verifier._GENESIS_HASH, 1)
    digest = {
        "event_id": "gev_digest", "event_type": "audit.integrity_digest", "severity": "info",
        "outcome": "success", "occurred_at": "2026-06-20T12:00:01.000000+00:00",
        "resource_type": "governance_event_batch", "resource_id": _sha(covered)[:32],
        "payload_json": {
            "covered_events": covered, "covered_event_count": 1, "batch_hash": _sha(covered),
        },
    }
    return {"events": [denied, _chain(digest, denied["record_hash"], 2)]}


def _pin(evidence: dict[str, Any], *recipes: str) -> dict[str, Any]:
    def ref(artifact_id: str) -> dict[str, str]:
        return {
            "id": artifact_id,
            "hash": semantics.RELEASED_ARTIFACT_HASHES[artifact_id],
            "path": semantics.RELEASED_ARTIFACT_PATHS[artifact_id],
        }

    ids = (semantics.GOVERNANCE_RECORD_HASH_ID, *recipes, semantics.AUTHORITY_ENVELOPE_V0_ID)
    return {
        **evidence,
        "claim_set": {
            "version": "verifier-claims.v0",
            "registry": ref(semantics.CLAIM_REGISTRY_ID),
            "claims": [{"name": verifier.DELEGATION_DENIED_CLAIM_NAME, "required": True}],
        },
        "semantics_pins": {
            "version": "keel-semantics-pins.v0",
            "mode": "pinned",
            "artifacts": [ref(item) for item in ids],
        },
    }


def _verdict(evidence: dict[str, Any]) -> dict[str, Any]:
    return verifier.verify_delegation_denied_correctly(evidence, evidence_authenticated=True)


def test_the_two_recipes_differ_in_two_fields() -> None:
    assert [name for name in _fields(V2) if name not in IDS] == _fields(V1)


@pytest.mark.parametrize("ids", [{}, IDS], ids=["null", "set"])
@pytest.mark.parametrize("pins", [(), (V2,), (V1, V2)], ids=["unpinned", "v2", "both"])
def test_a_denial_as_keel_records_it_is_supported(ids: dict, pins: tuple) -> None:
    evidence = _evidence(**ids)
    result = _verdict(_pin(evidence, *pins) if pins else evidence)
    assert result["status"] == "supported", result
    assert result["integrity_digest_recipe"] == V2
    assert result["fields_not_covered"] == []


@pytest.mark.parametrize("pins", [(), (V1,)], ids=["unpinned", "v1"])
def test_an_older_hash_is_supported_and_its_limit_stated(pins: tuple) -> None:
    for ids, uncovered in (({}, []), (IDS, list(IDS))):
        evidence = _evidence(V1, **ids)
        result = _verdict(_pin(evidence, *pins) if pins else evidence)
        assert result["status"] == "supported", result
        assert result["integrity_digest_recipe"] == V1
        assert result["fields_not_covered"] == uncovered


@pytest.mark.parametrize(("made", "pinned"), [(V2, V1), (V1, V2)])
def test_a_pin_on_the_wrong_recipe_is_named(made: str, pinned: str) -> None:
    result = _verdict(_pin(_evidence(made, **IDS), pinned))
    assert (result["status"], result["errors"]) == ("insufficient_evidence", [])
    assert result["missing_requirements"] == ["payload_integrity_recipe_mismatch"]
    assert result["integrity_digest_recipe"] == made
    assert made in result["message"]


@pytest.mark.parametrize("pins", [(), (V1,), (V2,), (V1, V2)])
@pytest.mark.parametrize(
    # The other two select the event, and its chain entry covers them.
    "field", [name for name in _fields(V2) if name not in ("event_id", "event_type")]
)
def test_a_changed_field_is_disproved(field: str, pins: tuple) -> None:
    evidence = _evidence(**IDS)
    denied, digest = evidence["events"]
    denied[field] = {
        "payload_json": {**_broadened_payload(), "failed_fields": ["models"]},
        "occurred_at": "2026-06-20T12:00:00.500000+00:00",
    }.get(field, "changed")
    # Even when the forger also makes the chain agree.
    chained = _chain(denied, denied["prev_hash"], 1)
    evidence["events"] = [chained, _chain(digest, chained["record_hash"], 2)]
    result = _verdict(_pin(evidence, *pins) if pins else evidence)
    assert (result["status"], result["errors"]) == ("disproved", ["payload_integrity_mismatch"])


@pytest.mark.parametrize("pins", [(), (V2,)], ids=["unpinned", "v2"])
def test_a_record_without_the_fields_is_not_called_altered(pins: tuple) -> None:
    evidence = _evidence(**IDS)
    for name in IDS:
        del evidence["events"][0][name]
    result = _verdict(_pin(evidence, *pins) if pins else evidence)
    assert (result["status"], result["errors"]) == ("insufficient_evidence", [])
    assert result["missing_requirements"] == ["payload_integrity_fields:session_id,caller_event_id"]
    assert "session_id" in result["message"]


def test_leaving_the_fields_out_does_not_hide_a_change() -> None:
    evidence = _evidence(**IDS)
    for name in IDS:
        del evidence["events"][0][name]
    evidence["events"][0]["payload_json"]["failed_fields"] = ["models"]
    assert _verdict(evidence)["status"] == "insufficient_evidence"
    assert _verdict(_pin(evidence, V1))["status"] == "disproved"


def test_a_record_that_leaves_out_null_fields_still_matches() -> None:
    evidence = _evidence()
    for name in IDS:
        del evidence["events"][0][name]
    result = _verdict(evidence)
    assert (result["status"], result["integrity_digest_recipe"]) == ("supported", V2)


# --- event records in a governance_events export ------------------------------


def _export(**changes: Any) -> dict[str, Any]:
    """Records as keel-api exports them: no chain scope, and created_at is the row's time."""
    denied, digest = _evidence(**IDS)["events"]
    records, prev = [], verifier._GENESIS_HASH
    for sequence, event in enumerate((denied, digest), start=1):
        payload = {
            **event["payload_json"],
            "system_revision": {
                "chain_format": {
                    "version": "v2", "project_id": PROJECT, "org_id": None, "permit_id": None,
                    "nonce": "c" * 64,
                }
            },
        }
        event = _chain(
            {**event, "payload_json": payload}, prev, sequence,
            payload_digest=_sha(payload), metadata_digest="d" * 64, payload_complete=True,
            chain_format_version="v2",
        )
        prev = event["record_hash"]
        del event["chain_scope"]
        records.append({**event, "created_at": "2026-06-20T12:00:09.000000+00:00"})
    records[0].update(changes)
    return {"schema": "keel.governance_events/v1", "project_id": PROJECT, "records": records}


def test_a_genuine_v2_export_is_read_like_the_export_check_reads_it() -> None:
    result = _verdict(_export())
    assert result["status"] == "supported", result
    # The event hash has a value Keel keeps, so no recipe can be named for it.
    assert result["integrity_digest_recipe"] is None
    assert result["fields_not_covered"] == list(IDS)
    assert _verdict(_export(payload_complete=False))["missing_requirements"] == ["complete_payload"]


@pytest.mark.parametrize(
    "change",
    [
        {"chain_scope": "project:other"},
        {"payload_json": {"reason_code": "x"}},
        {"occurred_at": "2026-06-20T12:00:09.000000+00:00"},
        {"outcome": "allowed"},
    ],
    ids=["scope", "payload", "time", "outcome"],
)
def test_a_changed_v2_export_is_disproved(change: dict[str, Any]) -> None:
    result = _verdict(_export(**change))
    assert (result["status"], result["errors"]) == ("disproved", ["record_hash_mismatch"])


def test_a_v2_export_of_another_project_is_disproved() -> None:
    result = _verdict({**_export(), "project_id": "22222222-2222-2222-2222-222222222222"})
    assert (result["status"], result["errors"]) == ("disproved", ["record_hash_mismatch"])
