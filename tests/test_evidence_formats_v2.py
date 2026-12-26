"""Event record hash v2, manifest envelope v2 and the manifest commitment.

``fixtures/event_record_hash_v2`` and ``fixtures/signed_export_manifest`` are the
published samples of the formats. ``fixtures/evidence_formats_v2_packs.json`` holds
three packs written by keel-api and signed with made-up keys.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from conftest import linear_entries, write_json
from test_verdict_honesty import (
    IDENTITY,
    MODES,
    World,
    _canonical,
    _sha,
    accepted,
    refused,
    world,  # noqa: F401  (fixture)
)

from keel_verifier import verifier
from keel_verifier.signed_details import check_export_envelope

FIXTURES = Path(__file__).parent / "fixtures"
PACKS = json.loads((FIXTURES / "evidence_formats_v2_packs.json").read_text(encoding="utf-8"))
SCOPE = "project:00000000-0000-0000-0000-000000000001"
MANIFEST_V2 = "keel.export_manifest.envelope.v2"
EXPORT_V1 = "keel.compliance_export.envelope.v1"


def _read(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


# --- event record hash v2 -------------------------------------------------------


def _hash_v2(entry: dict[str, Any]) -> str:
    """The format note's recipe, written out here and sharing no verifier code."""
    members = {
        name: entry[name]
        for name in (
            "chain_scope", "event_id", "event_type", "severity", "resource_type",
            "resource_id", "outcome", "prev_hash", "sequence_number",
            "payload_digest", "metadata_digest",
        )
    }
    members |= {"chain_format_version": "v2", "occurred_at": entry["created_at"]}
    return hashlib.sha256(_canonical(members)).hexdigest()


def _entry_v2(
    number: int, prev_hash: str, payload: dict[str, Any] | None = None, **changes: Any
) -> dict[str, Any]:
    payload = {
        **(payload or {"amount_minor": 100 * number, "note": "größe", "rate": 1.5}),
        "system_revision": {
            "chain_format": {
                "version": "v2", "project_id": "project-a", "org_id": "org-a",
                "permit_id": None, "nonce": f"{number:064x}",
            }
        },
    }
    entry = {
        "event_id": f"evt_{number}",
        "event_type": "permit.challenge_approved",
        "chain_scope": SCOPE,
        "resource_type": "permit",
        "resource_id": "p1",
        "outcome": None,
        "severity": "info",
        "created_at": f"2026-12-24T12:00:0{number}.123456Z",
        "occurred_at": f"2026-12-24T12:00:0{number}.123456Z",
        "prev_hash": prev_hash,
        "sequence_number": number,
        "project_id": "project-a",
        "permit_id": None,
        "chain_format_version": "v2",
        "payload_digest": hashlib.sha256(_canonical(payload)).hexdigest(),
        "metadata_digest": "a" * 64,
        "payload_complete": True,
        "payload_json": payload,
        **changes,
    }
    entry["record_hash"] = _hash_v2(entry)
    return entry


def _mixed_chain() -> list[dict[str, Any]]:
    entries = linear_entries([("usage.recorded", {}), ("usage.recorded", {})])
    for number in (3, 4):
        entries.append(_entry_v2(number, entries[-1]["record_hash"]))
    return entries


def _walk(world: World, entries: list, mode: str = "json") -> tuple[int, str, str]:  # noqa: F811
    document = {
        "bundle_type": "audit_export_bundle",
        "schema_version": 2,
        "include_chain_entries": True,
        "chain_entries": entries,
        "records": [],
    }
    files = world.split(document, signed_metadata=True)
    return world.run("export", *files, "--walk-events", *MODES[mode])


def _chain_claim(result: tuple[int, str, str]) -> dict[str, Any]:
    claims = {claim["name"]: claim for claim in json.loads(result[1])["claims"]}
    return claims["governance_chain.local_continuity.v1"]


@pytest.mark.parametrize("mode", MODES)
def test_the_published_event_samples(world: World, mode: str) -> None:  # noqa: F811
    accepted(_walk(world, _read("event_record_hash_v2/good.json")["chain_entries"], mode))
    result = _walk(world, _read("event_record_hash_v2/altered.json")["chain_entries"], mode)
    refused(result)
    assert "the payload does not match payload_digest" in result[1] + result[2]


@pytest.mark.parametrize("mode", MODES)
def test_v1_entries_followed_by_v2_verify(world: World, mode: str) -> None:  # noqa: F811
    result = _walk(world, _mixed_chain(), mode)
    accepted(result)
    if mode == "raw":
        assert "entries_walked:      4" in result[1]
        assert "contents_checked:    2 PASS" in result[1]
        assert "contents_not_checked" not in result[1]


def test_an_entry_that_states_no_version_is_v1(world: World) -> None:  # noqa: F811
    entries = _mixed_chain()
    del entries[0]["chain_format_version"]
    accepted(_walk(world, entries))


SELECTORS = {
    "event_type": "permit.denied",
    "severity": "critical",
    "resource_type": "budget",
    "resource_id": "p2",
    "outcome": "success",
    "chain_scope": "project:other",
    "created_at": "2026-12-24T12:00:05.123456Z",
}


@pytest.mark.parametrize(
    "change",
    [
        *({name: value} for name, value in SELECTORS.items()),
        {"payload_digest": "b" * 64},
        {"metadata_digest": "b" * 64},
        {"payload_digest": ...},
        {"metadata_digest": ...},
        {"payload_complete": ...},
        {"payload_complete": "false"},
        {"project_id": "project-b"},
        {"permit_id": "permit-b"},
        {"payload_json": {"amount_minor": 1}},
        {"payload": {"amount_minor": 1}},
        {"chain_format_version": "v1"},
        {"chain_format_version": ...},
    ],
    ids=lambda c: "-".join(f"{k}={'removed' if v is ... else v}" for k, v in c.items())[:60],
)
def test_a_changed_v2_entry_is_disproved(world: World, change: dict) -> None:  # noqa: F811
    entries = _mixed_chain()
    if "created_at" in change:
        change = {**change, "occurred_at": change["created_at"]}
    entries[3].update(change)
    entries[3] = {name: value for name, value in entries[3].items() if value is not ...}
    result = _walk(world, entries)
    refused(result)
    claim = _chain_claim(result)
    assert (claim["verdict"], claim["reason_code"]) == ("disproved", "WALK_RECORD_HASH_MISMATCH")


def test_two_times_for_one_event_are_disproved(world: World) -> None:  # noqa: F811
    entries = _mixed_chain()
    entries[3]["occurred_at"] = "2026-12-24T09:00:00.000000Z"
    assert _chain_claim(_walk(world, entries))["verdict"] == "disproved"


def test_an_entry_rehashed_as_v1_is_disproved(world: World) -> None:  # noqa: F811
    """Its own payload still names v2, whatever the entry says."""
    entries = _mixed_chain()
    last = entries[3]
    last["chain_format_version"] = "v1"
    last["record_hash"] = verifier._compute_record_hash_v1(
        **{
            name: last[name]
            for name in (
                "event_id", "event_type", "resource_type", "resource_id", "outcome",
                "severity", "created_at", "prev_hash", "sequence_number",
            )
        }
    )
    claim = _chain_claim(_walk(world, entries))
    assert claim["verdict"] == "disproved"
    assert "its payload names another version" in claim["message"]


def test_a_payload_that_names_another_version_is_disproved(world: World) -> None:  # noqa: F811
    entries = _mixed_chain()
    payload = copy.deepcopy(entries[3]["payload_json"])
    payload["system_revision"]["chain_format"]["version"] = "v1"
    entries[3]["payload_json"] = payload
    entries[3]["payload_digest"] = hashlib.sha256(_canonical(payload)).hexdigest()
    entries[3]["record_hash"] = _hash_v2(entries[3])
    assert _chain_claim(_walk(world, entries))["verdict"] == "disproved"


def test_v2_entries_must_link(world: World) -> None:  # noqa: F811
    entries = _mixed_chain()
    entries[3] = _entry_v2(4, "0" * 64)
    claim = _chain_claim(_walk(world, entries))
    assert claim["reason_code"] == "WALK_PREV_HASH_DISCONTINUITY"


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("version", ["v3", "", "V1", 1, ["v1"]], ids=repr)
def test_an_unknown_version_is_not_checked_and_never_read_as_v1(
    world: World, mode: str, version: Any  # noqa: F811
) -> None:
    entries = linear_entries([("usage.recorded", {}), ("usage.recorded", {})])
    entries[1]["chain_format_version"] = version
    result = _walk(world, entries, mode)
    refused(result)
    assert "chain_format_version=" in result[1] + result[2]
    if mode == "json":
        claim = _chain_claim(result)
        assert claim["reason_code"] == "WALK_UNKNOWN_CHAIN_FORMAT"
        assert claim["verdict"] == "unverifiable_scope"


@pytest.mark.parametrize("mode", MODES)
def test_the_early_event_sample_is_refused_with_a_reason(world: World, mode: str) -> None:  # noqa: F811
    entries = _read("event_record_hash_v2/early_v2.json")["chain_entries"]
    result = _walk(world, entries, mode)
    refused(result)
    assert "an early form of record hash v2" in result[1] + result[2]
    if mode == "json":
        claim = _chain_claim(result)
        assert claim["reason_code"] == "WALK_UNKNOWN_CHAIN_FORMAT"
        assert claim["verdict"] == "unverifiable_scope"


@pytest.mark.parametrize(
    ("change", "readable"),
    [
        ({"org_id": None}, True),
        ({"org_id": ...}, False),
        ({"org_id": 7}, False),
        ({"nonce": ...}, False),
        ({"nonce": None}, False),
        ({"nonce": "A" * 64}, False),
        ({"nonce": "a" * 63}, False),
    ],
    ids=repr,
)
def test_a_whole_event_has_a_random_value_and_an_organization(
    world: World, change: dict, readable: bool  # noqa: F811
) -> None:
    entries = _mixed_chain()
    marker = entries[3]["payload_json"]["system_revision"]["chain_format"]
    marker.update(change)
    for name in [name for name, value in marker.items() if value is ...]:
        del marker[name]
    entries[3]["payload_digest"] = _hex(_canonical(entries[3]["payload_json"]))
    entries[3]["record_hash"] = _hash_v2(entries[3])
    result = _walk(world, entries)
    if readable:
        accepted(result)
    else:
        refused(result)
        assert _chain_claim(result)["reason_code"] == "WALK_UNKNOWN_CHAIN_FORMAT"


@pytest.mark.parametrize("version", ["v3", ""])
def test_a_governance_export_keeps_an_unknown_version(world: World, version: str) -> None:  # noqa: F811
    entries = linear_entries([("usage.recorded", {})])
    document = {
        "schema": "keel.governance_events/v1",
        "project_id": SCOPE.removeprefix("project:"),
        "records": [{**entries[0], "chain_format_version": version}],
    }
    result = world.run("export", *world.split(document), "--walk-events", "--json")
    refused(result)
    assert _chain_claim(result)["reason_code"] == "WALK_UNKNOWN_CHAIN_FORMAT"


@pytest.mark.parametrize("mode", MODES)
def test_partly_shown_contents_are_reported_as_not_checked(
    world: World, mode: str  # noqa: F811
) -> None:
    entries = _mixed_chain()
    entries[3]["payload_complete"] = False
    entries[3]["payload_json"] = {"erased": True}
    result = _walk(world, entries, mode)
    accepted(result)
    if mode == "raw":
        assert "contents_checked:    1 PASS" in result[1]
        assert "contents_not_checked: 1 " in result[1]
    if mode == "json":
        claim = _chain_claim(result)
        assert "the contents of 1 entry were not checked" in claim["message"]
    # The digests still fix what the event said.
    entries[3]["payload_digest"] = "b" * 64
    refused(_walk(world, entries, mode))


def _delegation(**changes: Any) -> dict[str, Any]:
    """A signed denial in a v2 chain, with the digest event that covers it."""
    from test_permit_chain_verifier import _broadened_payload

    genesis = verifier._GENESIS_HASH
    denied = _entry_v2(1, genesis, _broadened_payload(), event_type="permit.delegated_denied")
    covered = [
        {
            "event_id": denied["event_id"],
            "event_type": denied["event_type"],
            "event_hash": verifier._compute_governance_event_integrity_hash(denied),
        }
    ]
    batch = verifier._compute_integrity_batch_hash(covered)
    denied.update(changes)
    digest = _entry_v2(
        2,
        denied["record_hash"],
        {"covered_events": covered, "covered_event_count": 1, "batch_hash": batch},
        event_type="audit.integrity_digest",
        resource_id=batch[:32],
    )
    return {"events": [denied, digest]}


@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({}, "supported"),
        ({"resource_id": "p2"}, "disproved"),
        ({"chain_format_version": "v1"}, "disproved"),
        ({"payload_complete": False}, "insufficient_evidence"),
        ({"chain_format_version": "v3"}, "insufficient_evidence"),
    ],
    ids=["good", "changed", "restated-as-v1", "partly-shown", "unknown-version"],
)
def test_delegation_evidence_reads_v2_events(
    world: World, changes: dict, status: str  # noqa: F811
) -> None:
    bundle = world.bundle(_delegation(**changes))
    code, out, err = world.run("claim", "delegation_denied_correctly", "--evidence-file", bundle)
    assert json.loads(out)["status"] == status, out + err
    assert code == (0 if status == "supported" else 1)


def _hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_delegation_evidence_in_the_early_form_is_not_judged(world: World) -> None:  # noqa: F811
    evidence = _delegation_with_hidden_values()
    denied, digest = evidence["events"]
    del denied["payload_json"]["system_revision"]["chain_format"]["nonce"]
    denied["payload_digest"] = _hex(_canonical(denied["payload_json"]))
    denied["record_hash"] = digest["prev_hash"] = _hash_v2(denied)
    digest["record_hash"] = _hash_v2(digest)
    bundle = world.bundle(evidence)
    _, out, err = world.run("claim", "delegation_denied_correctly", "--evidence-file", bundle)
    report = json.loads(out)
    assert report["status"] == "insufficient_evidence", out + err
    assert report["missing_requirements"] == ["released_record_hash_v2"]


def _delegation_with_hidden_values(edit: str | None = None) -> dict[str, Any]:
    """The same denial as Keel writes it: two random values, one never exported."""
    from test_permit_chain_verifier import _broadened_payload

    payload = _broadened_payload()
    marker = {
        "version": "v2", "project_id": "project-a", "org_id": "org-a", "permit_id": None,
        "nonce": "c" * 64,
    }
    denied = _entry_v2(1, verifier._GENESIS_HASH, payload, event_type="permit.delegated_denied")
    shown = {**denied["payload_json"], "system_revision": {"chain_format": marker}}
    denied["payload_json"] = shown
    denied["payload_digest"] = _hex(_canonical(shown))
    denied["record_hash"] = _hash_v2(denied)
    # What Keel hashed: the exported event and the value it keeps to itself.
    material = verifier._governance_event_integrity_material(denied)
    material["record_hash_nonce"] = "d" * 64
    covered = [
        {
            "event_id": "evt_other" if edit == "not-covered" else denied["event_id"],
            "event_type": "permit.allowed" if edit == "type" else denied["event_type"],
            "event_hash": _hex(_canonical(material)),
        }
    ]
    batch = _hex(_canonical(covered))
    if edit == "batch":
        covered[0]["event_hash"] = "e" * 64
    digest = _entry_v2(
        2,
        denied["record_hash"],
        {"covered_events": covered, "covered_event_count": 1, "batch_hash": batch},
        event_type="audit.integrity_digest",
        resource_id=batch[:32],
    )
    if edit == "payload":
        denied["payload_json"] = {**shown, "reason_code": "authority_envelope.parent_missing"}
    if edit == "nonce":
        denied["payload_json"] = copy.deepcopy(shown)
        denied["payload_json"]["system_revision"]["chain_format"]["nonce"] = "f" * 64
    return {"events": [denied, digest]}


@pytest.mark.parametrize(
    ("edit", "status"),
    [
        (None, "supported"),
        ("payload", "disproved"),
        ("nonce", "disproved"),
        ("batch", "disproved"),
        ("type", "disproved"),
        ("not-covered", "insufficient_evidence"),
    ],
)
def test_an_event_with_a_value_keel_keeps_is_not_called_altered(
    world: World, edit: str | None, status: str  # noqa: F811
) -> None:
    bundle = world.bundle(_delegation_with_hidden_values(edit))
    _, out, err = world.run("claim", "delegation_denied_correctly", "--evidence-file", bundle)
    assert json.loads(out)["status"] == status, out + err


@pytest.mark.parametrize("mode", MODES)
def test_an_erased_event_keeps_its_place_and_its_contents_are_not_checked(
    world: World, mode: str  # noqa: F811
) -> None:
    entries = _mixed_chain()
    marker = {
        "version": "v2", "project_id": "project-a", "org_id": None, "permit_id": None,
        "original_payload_digest": entries[3]["payload_digest"],
        "original_metadata_digest": entries[3]["metadata_digest"],
        "erasure_nonce": "a" * 64,
    }
    entries[3]["payload_json"] = {"erased": True, "system_revision": {"chain_format": marker}}
    entries[3]["payload_complete"] = False
    accepted(_walk(world, entries, mode))
    # What is left cannot be passed off as the original contents.
    entries[3]["payload_complete"] = True
    refused(_walk(world, entries, mode))


# --- manifest envelope v2 and the commitment -------------------------------------


def _sample_manifest(name: str) -> dict[str, Any]:
    return _read(f"signed_export_manifest/manifest_{name}.json")


def test_the_published_manifest_samples() -> None:
    """Checked at the level of the format: their claim set is only an illustration."""
    export = (FIXTURES / "signed_export_manifest/export.json").read_bytes()
    key = _read("signed_export_manifest/keys.json")["keys"][0]["public_key"]

    def check(name: str) -> tuple[str, str | None]:
        manifest = _sample_manifest(name)
        assert manifest["content_hash"] == _sha(export)
        problem = verifier._manifest_commitment_problem(export, manifest)
        details = check_export_envelope(manifest, public_key=key, verify=verifier._verify_ed25519)
        return details.status, problem and problem.reason_code

    assert check("good") == ("authenticated", None)
    assert check("altered_claims") == ("disproved", None)
    assert check("stripped_envelope") == ("unauthenticated", "MANIFEST_COMMITMENT_MISMATCH")


def _committed(
    world: World,  # noqa: F811
    *,
    version: str = MANIFEST_V2,
    commitment: Any = ...,
    **manifest: Any,
) -> tuple[Path, Path]:
    document = world.audit()
    if commitment is ...:
        commitment = {
            "version": "keel.export_manifest_commitment.v1",
            "envelope_required": True,
            "envelope_version": version,
            "manifest_identity": {"export_type": "audit", "project_id": "project-a"},
        }
    if commitment is not None:
        document["manifest_commitment"] = commitment
    if version == EXPORT_V1:
        return world.split(document, signed_metadata=True, **{**IDENTITY, **manifest})
    export, path = world.split(document, **{**IDENTITY, **manifest})
    value = json.loads(path.read_text())
    digest = _sha(_canonical({"version": version, "manifest": value}))
    value |= {"envelope_version": version, "envelope_signature": world.sign(digest)}
    return export, write_json(path, value)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("version", [MANIFEST_V2, EXPORT_V1])
@pytest.mark.parametrize("committed", [True, False])
def test_a_signed_manifest_verifies_in_either_format(
    world: World, mode: str, version: str, committed: bool  # noqa: F811
) -> None:
    files = _committed(world, version=version, **({} if committed else {"commitment": None}))
    result = world.run("export", *files, "--require-signed-details", *MODES[mode])
    accepted(result)
    assert "not sign" not in result[1] + result[2]


EDITS: dict[str, dict[str, Any]] = {
    "changed": {"record_count": 2},
    "added": {"note": "added after signing"},
    "removed": {"format": ...},
    "signature": {"envelope_signature": "ed25519:" + "A" * 86 + "=="},
    "read-as-v1": {"envelope_version": EXPORT_V1},
}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("edit", EDITS)
def test_any_edit_breaks_a_v2_envelope(world: World, mode: str, edit: str) -> None:  # noqa: F811
    export, path = _committed(world, commitment=None)
    value = {**json.loads(path.read_text()), **EDITS[edit]}
    write_json(path, {name: item for name, item in value.items() if item is not ...})
    result = world.run("export", export, path, *MODES[mode])
    refused(result)
    assert "MANIFEST_ENVELOPE_SIGNATURE_INVALID" in result[1] + result[2]


@pytest.mark.parametrize("flags", [[], ["--allow-unsigned"]], ids=["default", "allow-unsigned"])
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("missing", ["envelope", "all-signatures", "export-signature"])
def test_a_commitment_without_its_envelope_is_refused(
    world: World, mode: str, flags: list, missing: str  # noqa: F811
) -> None:
    names = {
        "envelope": {"envelope_version", "envelope_signature"},
        "all-signatures": {"envelope_version", "envelope_signature", "signature"},
        "export-signature": {"signature"},
    }[missing]
    export, path = _committed(world)
    value = json.loads(path.read_text())
    write_json(path, {name: item for name, item in value.items() if name not in names})
    result = world.run("export", export, path, *flags, *MODES[mode])
    refused(result)
    if missing == "envelope" or flags:
        assert "MANIFEST_COMMITMENT_MISMATCH" in result[1] + result[2]


COMMITMENTS: dict[str, Any] = {
    "null": None,
    "text": "yes",
    "empty": {},
    "not-required": {"envelope_required": False},
    "no-version": {"version": None},
    "no-identity": {"manifest_identity": None},
    "other-project": {"manifest_identity": {"project_id": "project-b"}},
    "unknown-member": {"manifest_identity": {"permit_id": "permit-a"}},
    "other-envelope": {"envelope_version": EXPORT_V1},
}


@pytest.mark.parametrize("case", COMMITMENTS)
def test_a_manifest_that_is_not_the_one_committed_to_is_refused(
    world: World, case: str  # noqa: F811
) -> None:
    document = json.loads(_committed(world)[0].read_text())
    change = COMMITMENTS[case]
    whole = case in ("null", "text", "empty")
    commitment = change if whole else {**document["manifest_commitment"], **change}
    if case == "null":  # present, and null
        document["manifest_commitment"] = None
        export, path = world.split(document, signed_metadata=True, **IDENTITY)
    else:
        export, path = _committed(world, commitment=commitment)
    result = world.run("export", export, path, "--json")
    refused(result)
    assert "MANIFEST_COMMITMENT_MISMATCH" in json.loads(result[1])["error"]


@pytest.mark.parametrize("mode", MODES)
def test_a_newer_commitment_is_not_checked_and_not_called_tampering(
    world: World, mode: str  # noqa: F811
) -> None:
    files = _committed(world, commitment={"version": "keel.export_manifest_commitment.v9"})
    result = world.run("export", *files, *MODES[mode])
    refused(result)
    output = result[1] + result[2]
    assert "MANIFEST_COMMITMENT_VERSION_UNSUPPORTED" in output
    assert "TAMPERED" not in output and "disproved" not in output


def test_a_commitment_removed_from_the_export_breaks_the_export(
    world: World,  # noqa: F811
) -> None:
    export, path = _committed(world)
    document = json.loads(export.read_text())
    del document["manifest_commitment"]
    export.write_text(json.dumps(document))
    result = world.run("export", export, path, "--json")
    refused(result)
    assert "content hash mismatch" in json.loads(result[1])["error"]


# --- packs written by keel-api ----------------------------------------------------


def _pack(world: World, name: str) -> tuple[Path, Path, Path]:  # noqa: F811
    pack = PACKS[name]
    export = world.tmp / "export.json"
    export.write_text(pack["export"], encoding="utf-8")
    if "checkpoint" in pack:
        write_json(world.tmp / "checkpoint.json", pack["checkpoint"])
        write_json(world.tmp / "checkpoint-scope-state-v1.json", pack["sidecar"])
    manifest = write_json(world.tmp / "manifest.json", pack["manifest"])
    return export, manifest, write_json(world.tmp / "pack-keys.json", pack["keys"])


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", PACKS)
def test_packs_from_keel_api_verify(world: World, mode: str, name: str) -> None:  # noqa: F811
    *files, keys = _pack(world, name)
    walk = ["--walk-events"] if name.startswith("governance_events") else []
    result = world.run("export", *files, *walk, *MODES[mode], keys=keys)
    accepted(result)
    if walk and mode == "json":
        versions = {r.get("chain_format_version", "v1") for r in json.loads(PACKS[name]["export"])["records"]}
        assert versions == {"v1", "v2"}
        assert "were not checked" in _chain_claim(result)["message"]


@pytest.mark.parametrize("name", ["permit_proof_pack", "native_action_evidence"])
def test_a_keel_api_pack_without_its_envelope_is_refused(world: World, name: str) -> None:  # noqa: F811
    export, path, keys = _pack(world, name)
    value = json.loads(path.read_text())
    assert value.pop("envelope_version") == MANIFEST_V2
    del value["envelope_signature"]
    write_json(path, value)
    result = world.run("export", export, path, "--json", keys=keys)
    refused(result)
    assert "MANIFEST_COMMITMENT_MISMATCH" in json.loads(result[1])["error"]
