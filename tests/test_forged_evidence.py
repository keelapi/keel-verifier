"""Forged evidence: each forgery is refused and genuine evidence still verifies.

Everything goes through the real command line. The signed bytes are built here,
not with the verifier's own helpers, so a mistake there cannot hide itself.
Exit codes: 0 all proven, 1 refused, 2 nothing false found but not all proven.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import shutil
from pathlib import Path

import pytest
import rfc8785

import grant_budget_vectors
import offline_fixtures
import test_work_chain_v1
from conftest import content_hash, keypair, vouched_copy, write_json
from keel_verifier import signed_details, verifier
from keel_verifier.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
OBSERVATION_VECTORS = FIXTURES.parent / "vectors/offline_observation/vectors.json"
SAMPLE = json.loads((FIXTURES / "signing_purpose/keel_api_sample.json").read_text())
ENVELOPE_FIELDS = (
    "export_id project_id project_region_code export_type format compressed record_count "
    "content_hash filters_hash signed_at key_id public_key chain_integrity artifact_ref "
    "keel_version manifest_version files artifact_class operational_label proof_boundary "
    "sibling_artifacts semantics_pins claim_set"
).split()
SCOPE = "project:11111111-1111-4111-8111-111111111111"


class Signer:
    def __init__(self) -> None:
        self.private, self.public, self.key_id = keypair()

    def sign(self, message: str) -> str:
        return "ed25519:" + base64.b64encode(self.private.sign(message.encode())).decode()

    def entries(self, **fields: object) -> list[dict]:
        return [
            {
                "key_id": self.key_id, "public_key": self.public, "algorithm": "ed25519",
                "purpose": purpose, "status": "active",
                "valid_from": "2026-01-01T00:00:00Z", "valid_to": None, **fields,
            }
            for purpose in ("export_signing", "integrity_checkpoint")
        ]


def run(capsys: pytest.CaptureFixture[str], *args: object) -> tuple[int, str]:
    try:
        code = main([str(arg) for arg in args])
    except SystemExit as exc:
        code = exc.code
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def envelope(manifest: dict, signer: Signer, purpose: str | None = "keel.export_envelope.v1") -> dict:
    document: dict = {
        "version": "keel.compliance_export.envelope.v1",
        "manifest": {name: manifest.get(name) for name in ENVELOPE_FIELDS},
    }
    if purpose:
        document["purpose"] = purpose
        manifest = {**manifest, "purpose": purpose}
    return {
        **manifest,
        "envelope_version": document["version"],
        "envelope_signature": signer.sign(content_hash(rfc8785.dumps(document))),
    }


def export_pack(tmp_path: Path, signer: Signer, **fields: object) -> tuple[Path, Path, dict]:
    export = write_json(tmp_path / "export.json", {"project_id": "p-1", "records": []})
    digest = content_hash(export.read_bytes())
    manifest = {
        "export_id": "e-1", "project_id": "p-1", "export_type": "audit", "format": "json",
        "compressed": False, "record_count": 0, "content_hash": digest, "signature": signer.sign(digest),
        "public_key": signer.public, "key_id": signer.key_id,
        "signed_at": "2026-05-07T12:00:00Z", **fields,
    }
    return export, tmp_path / "manifest.json", manifest


IDENTITY = "keel.integrity_checkpoint.identity.v1"
IDENTITY_FIELDS = (
    "checkpoint_id computed_at published_at composite_hash key_id public_key keel_version "
    "claim_set semantics_pins"
).split()


def checkpoint(signer: Signer, *, identity: str | None = IDENTITY, **fields) -> dict:
    heads = {SCOPE: {"sequence_number": 1, "last_record_hash": "a" * 64}}
    root = content_hash(f"{SCOPE}:1:{'a' * 64}".encode())
    body = {
        "checkpoint_id": "44444444-4444-4444-8444-444444444444",
        "computed_at": "2026-05-07T12:00:00Z", "chain_heads": heads, "composite_hash": root,
        "signature": signer.sign(root), "public_key": signer.public, "key_id": signer.key_id,
        "tsa_receipts": [], "tsa_attempts": [], **fields,
    }
    if identity:
        signed = rfc8785.dumps(
            {"version": identity, "checkpoint": {name: body.get(name) for name in IDENTITY_FIELDS}})
        body["identity_version"] = identity
        body["identity_signature"] = signer.sign(f"{identity}\n{content_hash(signed)}")
    return body


def key_list(path: Path, entries: list[dict], *signers: Signer) -> Path:
    body: dict = {"keys": entries}
    if signers:
        body = {
            "manifest_version": "keel.public_key_manifest.v1",
            "canonicalization_profile": "keel.canonical_json.payload.v1",
            "generated_at": "2026-06-17T12:00:00Z", "keys": entries,
        }
        digest = content_hash(verifier._manifest_signature_payload_bytes(body))
        blocks = [
            {
                "signature_type": "ed25519.content_hash.v1", "purpose": "export_signing",
                "key_id": signer.key_id, "content_hash": digest, "signature": signer.sign(digest),
            }
            for signer in signers
        ]
        body["manifest_signature"] = blocks[0]
        if blocks[1:]:
            body["additional_signatures"] = blocks[1:]
    return write_json(path, body)


# --- a key list that comes with the evidence -------------------------------------


def _entry_points(tmp_path: Path, signer: Signer) -> dict[str, tuple[list, Path]]:
    """Evidence that is good under the attacker's own key list, for each command."""
    export, manifest_path, manifest = export_pack(tmp_path, signer)
    write_json(manifest_path, envelope(manifest, signer))
    keys = key_list(tmp_path / "keys.json", signer.entries())
    point = write_json(tmp_path / "checkpoint.json", checkpoint(signer))

    pack, work_keys = test_work_chain_v1._build_pack(tmp_path)
    work = write_json(tmp_path / "work.json", pack)

    lease, journal, ledger = offline_fixtures.closed_scenario(answered=True)
    offline = write_json(
        tmp_path / "offline.json",
        offline_fixtures.witnessed(offline_fixtures.export([lease], [journal], ledger)),
    )
    offline_keys = offline_fixtures.write_manifest(tmp_path)
    vectors = json.loads(OBSERVATION_VECTORS.read_text())
    observed = next(c for c in vectors["cases"] if c["name"] == "allow_with_lease_and_entry")
    observation = write_json(tmp_path / "observation.json", observed["input"])
    observation_keys = write_json(tmp_path / "observation-keys.json", vectors["key_manifest"])
    link = next(
        c for c in grant_budget_vectors.cases() if c["name"] == "valid_customer_signed_root")
    return {
        "export": (["export", export, manifest_path], keys),
        "export --raw": (["export", export, manifest_path, "--raw"], keys),
        "checkpoint": (["checkpoint", point], keys),
        "work-chain": (["work-chain", work], work_keys),
        "bare work-chain path": ([work], work_keys),
        "offline": (["offline", offline], offline_keys),
        "offline-observation": (["offline-observation", observation], observation_keys),
        "grant-ledger-link": (
            ["grant-ledger-link", write_json(tmp_path / "link.json", link["document"]),
             "--authority-keys", write_json(tmp_path / "authority.json", link["authority_keys"])],
            offline_keys,
        ),
    }


ENTRY_POINTS = [
    "export", "export --raw", "checkpoint", "work-chain", "bare work-chain path", "offline", "offline-observation", "grant-ledger-link",
]


@pytest.mark.parametrize("name", ENTRY_POINTS)
def test_an_unsigned_key_list_never_vouches_for_the_evidence(name, tmp_path, capsys):
    command, keys = _entry_points(tmp_path, Signer())[name]
    body = json.loads(keys.read_text())
    write_json(keys, {"keys": body["keys"]})  # both signature fields removed

    code, text = run(capsys, *command, "--key-manifest", keys)
    assert code == 1, text
    assert "the key list is not signed" in text

    # The same file is accepted when the caller vouches for it: only trust was missing.
    assert run(capsys, *command, "--trust-root", keys)[0] == 0


def test_trust_root_is_not_ignored_beside_an_unsigned_list(tmp_path, capsys):
    attacker, keel = Signer(), Signer()
    root = key_list(tmp_path / "root.json", keel.entries())
    for command, keys in list(_entry_points(tmp_path, attacker).values())[:3]:
        code, text = run(capsys, *command, "--key-manifest", keys, "--trust-root", root)
        assert code == 1, text


def test_a_list_signed_by_a_stranger_is_refused(tmp_path, capsys):
    attacker, keel = Signer(), Signer()
    command, _ = _entry_points(tmp_path, attacker)["export"]
    keys = key_list(tmp_path / "signed.json", attacker.entries(), attacker)
    root = key_list(tmp_path / "root.json", keel.entries())
    assert run(capsys, *command, "--key-manifest", keys, "--trust-root", root)[0] == 1
    # Signed by the pinned key, the same list is accepted.
    key_list(keys, attacker.entries(), keel)
    assert run(capsys, *command, "--key-manifest", keys, "--trust-root", root)[0] == 0


@pytest.mark.parametrize("name", ENTRY_POINTS[:3])
def test_the_unauthenticated_option_is_loud_and_never_verified(name, tmp_path, capsys):
    command, keys = _entry_points(tmp_path, Signer())[name]
    code, text = run(capsys, *command, "--unauthenticated-key-list", keys)
    assert code == 2, text
    assert "UNAUTHENTICATED KEY LIST" in text or "KEY_LIST_UNAUTHENTICATED" in text
    assert not [line for line in text.splitlines() if line.startswith("VERIFIED")]


@pytest.mark.parametrize("command", [["native-action-pack"], []])
def test_a_native_pack_cannot_bring_its_own_trust(command, tmp_path, capsys):
    genuine = FIXTURES / "native_action/candidate/review_run"
    pack = tmp_path / "pack"
    shutil.copytree(genuine / "reviewed_permit", pack)
    attacker = Signer()
    manifest = json.loads((pack / "manifest.json").read_text())
    manifest.update(
        signature=attacker.sign(manifest["content_hash"]),
        public_key=attacker.public, key_id=attacker.key_id,
    )
    write_json(pack / "manifest.json", envelope(manifest, attacker))
    entries = json.loads((pack / "key_manifest.json").read_text())["keys"]
    kept = [entry for entry in entries if entry["purpose"] != "export_signing"]
    write_json(pack / "key_manifest.json", {"keys": [*kept, attacker.entries()[0]]})

    if not command:  # the bare form takes a zip
        pack = Path(shutil.make_archive(str(tmp_path / "zipped"), "zip", pack))
    code, text = run(capsys, *command, pack)
    assert code == 1, text
    root = genuine / "instance-root.json"
    assert run(capsys, *command, pack, "--trust-root", root)[0] == 1


# --- the manifest is covered by a signature --------------------------------------


@pytest.fixture
def signed_pack(tmp_path):
    signer = Signer()
    export, path, manifest = export_pack(tmp_path, signer)
    manifest = envelope(manifest, signer)
    write_json(path, manifest)
    return export, path, manifest, key_list(tmp_path / "root.json", signer.entries()), signer


def test_a_signed_manifest_verifies(signed_pack, capsys):
    export, path, _, root, _ = signed_pack
    code, text = run(capsys, "export", export, path, "--trust-root", root)
    assert code == 0 and "VERIFIED" in text


@pytest.mark.parametrize("raw", [[], ["--raw"]], ids=["normal", "raw"])
@pytest.mark.parametrize("field", ENVELOPE_FIELDS)
def test_editing_or_deleting_any_covered_field_fails(field, raw, signed_pack, capsys):
    export, path, manifest, root, _ = signed_pack
    edits = [{**manifest, field: "edited"}]
    if field in manifest:
        edits.append({key: value for key, value in manifest.items() if key != field})
    for edited in edits:
        write_json(path, edited)
        code, text = run(capsys, "export", export, path, "--trust-root", root, *raw)
        assert code == 1, text


@pytest.mark.parametrize("raw", [[], ["--raw"]], ids=["normal", "raw"])
def test_without_the_envelope_only_the_contents_are_called_verified(raw, signed_pack, capsys):
    export, path, manifest, root, _ = signed_pack
    names = ("envelope_version", "envelope_signature", "purpose")
    write_json(path, {key: value for key, value in manifest.items() if key not in names})
    code, text = run(capsys, "export", export, path, "--trust-root", root, *raw)
    # Exports from before Keel signed manifests look like this, so it is not a failure.
    assert code == 0, text
    assert "The manifest has no envelope signature" in text
    headlines = [line for line in text.splitlines() if line.startswith(("VERIFIED", "Evidence:"))]
    assert headlines and all("contents only" in line for line in headlines), text
    strict = run(capsys, "export", export, path, "--trust-root", root, "--require-signed-details", *raw)
    assert strict[0] == 1, strict[1]
    # Removing only some of the fields is not the legacy form.
    for name in names:
        write_json(path, {key: value for key, value in manifest.items() if key != name})
        assert run(capsys, "export", export, path, "--trust-root", root, *raw)[0] == 1


# --- what a signature is for, and when it was made ---------------------


def test_an_export_signature_is_not_a_checkpoint(tmp_path, capsys):
    signer = Signer()
    root = key_list(tmp_path / "root.json", signer.entries())
    # The holder asked for a CSV export whose bytes read as "scope:sequence:hash".
    text = 'id,note\r\n1,"project:victim:7:' + "b" * 64 + '"'
    scope, _, rest = text.rpartition(":7:")
    forged = checkpoint(signer, identity=None)
    digest = content_hash(text.encode())
    forged.update(
        chain_heads={scope: {"sequence_number": 7, "last_record_hash": rest}},
        composite_hash=digest, signature=signer.sign(digest),
    )
    path = write_json(tmp_path / "checkpoint.json", forged)
    code, output = run(capsys, "checkpoint", path, "--trust-root", root)
    assert code == 1, output


def test_a_wrong_purpose_is_refused_both_ways(tmp_path, capsys):
    signer = Signer()
    root = key_list(tmp_path / "root.json", signer.entries())
    path = write_json(
        tmp_path / "checkpoint.json", checkpoint(signer, identity="keel.export_envelope.v1"))
    assert run(capsys, "checkpoint", path, "--trust-root", root)[0] == 1
    export, manifest_path, manifest = export_pack(tmp_path, signer)
    write_json(manifest_path, envelope(manifest, signer, "keel.integrity_checkpoint.v1"))
    assert run(capsys, "export", export, manifest_path, "--trust-root", root)[0] == 1


def test_the_checkpoint_time_is_signed(tmp_path, capsys):
    signer = Signer()
    root = key_list(tmp_path / "root.json", signer.entries())
    good = checkpoint(signer)
    path = write_json(tmp_path / "checkpoint.json", good)
    assert run(capsys, "checkpoint", path, "--trust-root", root)[0] == 0
    write_json(path, {**good, "computed_at": "2026-05-06T12:00:00Z"})
    assert run(capsys, "checkpoint", path, "--trust-root", root)[0] == 1
    for name in ("identity_version", "identity_signature"):
        write_json(path, {key: value for key, value in good.items() if key != name})
        assert run(capsys, "checkpoint", path, "--trust-root", root)[0] == 1
    # Both removed: the older form. Its chain heads are checked, its time is not.
    write_json(path, checkpoint(signer, identity=None))
    code, text = run(capsys, "checkpoint", path, "--trust-root", root)
    assert code == 0 and "id and times not authenticated" in text and "(not signed)" in text
    assert run(capsys, "checkpoint", path, "--trust-root", root, "--require-signed-details")[0] == 1


@pytest.mark.parametrize("provider", ["DigiCert", "GlobalSign", "digicert ", None])
def test_a_home_made_timestamp_never_prints_ok(provider, tmp_path, capsys):
    sample = json.loads((FIXTURES.parents[1] / "sample/export.json").read_text())
    receipt = copy.deepcopy(sample.get("tsa_receipts") or [sample["tsa"]])[0]
    receipt.update(provider=provider, url="http://timestamp.digicert.com",
                   requested_at="2020-01-01T00:00:00Z")
    sample.update(tsa_receipts=[receipt])
    sample.pop("tsa", None)
    path = write_json(tmp_path / "checkpoint.json", sample)
    code, text = run(capsys, "checkpoint", path, "--expected-public-key", sample["public_key"])
    assert " OK" not in text, text
    # The file's own word for the time is only shown as unsigned.
    assert all("(not signed)" in line for line in text.splitlines() if "2020-01-01" in line), text
    # Without a provider name, the URL still names the authority.
    assert code == 1, text


def test_keel_api_signs_exactly_these_bytes(tmp_path, capsys):
    """A vector made by keel-api's own code, with synthetic keys."""
    manifest = SAMPLE["export_manifest"]
    signed = SAMPLE["export_envelope_signed_bytes_utf8"].encode()
    assert signed_details.export_envelope_message(manifest).decode() == content_hash(signed)
    state = signed_details.check_export_envelope(
        manifest, public_key=manifest["public_key"], verify=verifier._verify_ed25519)
    assert (state.status, state.failed) == ("authenticated", False)
    assert (signed_details.checkpoint_identity_message(SAMPLE["checkpoint"]).decode()
            == SAMPLE["checkpoint_identity_signed_bytes_utf8"])
    path = write_json(tmp_path / "checkpoint.json", SAMPLE["checkpoint"])
    public_key = SAMPLE["checkpoint"]["public_key"]
    assert run(capsys, "checkpoint", path, "--expected-public-key", public_key)[0] == 0


# --- --raw is only another way to print ------------------------------------------


def test_raw_and_normal_exit_alike_on_a_disproved_claim(tmp_path, capsys):
    signer = Signer()
    root = key_list(tmp_path / "root.json", signer.entries())
    # The signed manifest names another project than the signed export does.
    export, path, manifest = export_pack(tmp_path, signer, project_id="p-2")
    write_json(path, envelope(manifest, signer))
    codes = [run(capsys, "export", export, path, "--trust-root", root, *raw)[0]
             for raw in ([], ["--raw"])]
    assert codes == [1, 1]


# --- validity dates and statuses -------------------------------------------------

BEFORE, AFTER = "2026-05-01T00:00:00Z", "2026-06-01T00:00:00Z"  # around 2026-05-07


@pytest.mark.parametrize(
    "fields, expected",
    [
        ({}, 0),
        ({"valid_from": AFTER}, 1),
        ({"valid_to": BEFORE}, 1),
        ({"status": "retired", "valid_to": BEFORE}, 1),
        ({"status": "retired"}, 1),
        ({"status": "retired", "valid_to": AFTER}, 0),
        ({"valid_to": AFTER}, 0),
        ({"status": "suspended"}, 1),
        ({"status": "Active"}, 1),
        ({"status": None}, 1),
        ({"valid_from": "soon"}, 1),
    ],
    ids=str,
)
@pytest.mark.parametrize("kind", ["export", "checkpoint"])
def test_only_a_key_valid_when_it_signed(kind, fields, expected, tmp_path, capsys):
    signer = Signer()
    root = key_list(tmp_path / "root.json", signer.entries(**fields))
    if kind == "export":
        export, path, manifest = export_pack(tmp_path, signer)
        write_json(path, envelope(manifest, signer))
        command = ["export", export, path]
    else:
        command = ["checkpoint", write_json(tmp_path / "checkpoint.json", checkpoint(signer))]
    code, text = run(capsys, *command, "--trust-root", root)
    assert code == expected, text


def test_an_unsigned_time_never_gives_a_retired_key_a_plain_success(tmp_path, capsys):
    signer = Signer()
    root = key_list(
        tmp_path / "root.json", signer.entries(status="retired", valid_to=AFTER))
    # The time is inside the window, but nothing signs it: never a plain success.
    export, path, manifest = export_pack(tmp_path, signer)
    write_json(path, manifest)
    code, text = run(capsys, "export", export, path, "--trust-root", root)
    assert code == 0 and "manifest details not authenticated" in text
    point = write_json(tmp_path / "checkpoint.json", checkpoint(signer, identity=None))
    code, text = run(capsys, "checkpoint", point, "--trust-root", root)
    assert code == 0 and "id and times not authenticated" in text
    for command in (["export", export, path], ["checkpoint", point]):
        assert run(capsys, *command, "--trust-root", root, "--require-signed-details")[0] == 1


# --- the first list after a rotation ---------------------------------------------


@pytest.mark.parametrize(
    "known, signed_by, status, accepted",
    [
        ("old", ("old", "new"), "active", True),
        ("new", ("old", "new"), "active", True),
        ("old", ("new", "old"), "active", True),
        ("old", ("new",), "active", False),
        ("old", ("stranger", "new"), "active", False),
        ("old", ("old", "new"), "revoked", False),
    ],
)
def test_refresh_after_a_rotation(
    known, signed_by, status, accepted, tmp_path, capsys, monkeypatch
):
    keys = {name: Signer() for name in ("old", "new", "stranger")}
    root = key_list(tmp_path / "root.json", keys[known].entries(status=status))
    served = key_list(
        tmp_path / "served.json",
        [*keys["old"].entries(status="retired", valid_to=AFTER),
         *keys["new"].entries(valid_from=AFTER)],
        *(keys[name] for name in signed_by),
    )
    cache = tmp_path / "home/trust-root.json"
    monkeypatch.setattr(verifier, "DEFAULT_TRUST_ROOT_PATH", root)
    monkeypatch.setattr(verifier, "CACHED_TRUST_ROOT_PATH", cache)
    monkeypatch.setattr(verifier, "_fetch_manifest_bytes", lambda url: served.read_bytes())

    code, text = run(capsys, "refresh-keys", "--source", "api")
    assert (code == 0) is accepted, text
    assert cache.exists() is accepted
    if accepted:  # and the refreshed list is what the next check uses
        export, path, manifest = export_pack(
            tmp_path, keys["new"], signed_at="2026-07-01T00:00:00Z")
        write_json(path, envelope(manifest, keys["new"]))
        assert run(capsys, "export", export, path)[0] == 0


# --- the same key twice in one JSON object --------------------------------------------


@pytest.mark.parametrize("target", ["manifest", "export", "keys", "checkpoint"])
def test_duplicate_json_keys_are_refused(target, tmp_path, capsys):
    signer = Signer()
    keys = key_list(tmp_path / "root.json", signer.entries())
    export, path, manifest = export_pack(tmp_path, signer)
    if target == "export":
        export.write_text('{"project_id": "p-2", "project_id": "p-1", "records": []}')
        digest = content_hash(export.read_bytes())
        manifest.update(content_hash=digest, signature=signer.sign(digest))
    write_json(path, envelope(manifest, signer))
    point = write_json(tmp_path / "checkpoint.json", checkpoint(signer))
    for name, file in (("manifest", path), ("keys", keys), ("checkpoint", point)):
        if target == name:
            first = next(iter(json.loads(file.read_text())))
            file.write_text(file.read_text().replace("{", f'{{"{first}": "shadowed",', 1))
    command = ["checkpoint", point] if target == "checkpoint" else ["export", export, path]
    assert run(capsys, *command, "--trust-root", keys)[0] == 1


@pytest.mark.parametrize("raw", [[], ["--raw"]], ids=["normal", "raw"])
def test_allow_unsigned_is_incomplete_and_exits_two(raw, tmp_path, capsys):
    export, path, manifest = export_pack(tmp_path, Signer())
    for name in ("signature", "public_key", "key_id"):
        manifest.pop(name)
    write_json(path, manifest)
    code, text = run(capsys, "export", export, path, "--allow-unsigned", *raw)
    assert code == 2, text
    assert "INCOMPLETE" in text and "MANIFEST_SIGNATURE_MISSING" in text


# --- Every genuine pack in this repository ----------------------------------------------

EVIDENCE = "evidence_contract_v1"
GENUINE = [
    *((f"{EVIDENCE}/{case}/permit.json", f"{EVIDENCE}/key_manifest.json", 0)
      for case in ("deny", "legacy", "named", "protected", "verified")),
    *((f"{EVIDENCE}/method_{how}/permit.json", f"{EVIDENCE}/method_{how}/key_manifest.json", 0)
      for how in ("hardware", "operator_key", "passkey", "sso")),
    ("legacy_passkey/permit.json", "legacy_passkey/key_manifest.json", 0),
    ("mcp_review_journey_v1.json", "mcp_review_journey_keys.json", 0),
    ("p0_scenarios/privileged_grant/permit.json", "p0_scenarios/privileged_grant/key_manifest.json", 0),
    ("p0_scenarios/refund/permit.json", "p0_scenarios/refund/key_manifest.json", 0),
    ("production_bundles/ai-ptrm-a66f7f81.json", None, 0),
    ("production_bundles/homepage-compliance-export.json", None, 0),
    *((f"native_action/candidate/{pack}", f"native_action/candidate/{pack}/../instance-root.json", 0)
      for pack in ("allow_run/allowed_permit", "expired_run/expired_permit",
                   "review_run/execution_permit", "review_run/reviewed_permit")),
]


@pytest.mark.parametrize("pack, root, expected", GENUINE, ids=[case[0] for case in GENUINE])
def test_genuine_packs_still_verify(pack, root, expected, capsys):
    path = FIXTURES / pack
    command = ["native-action-pack", path] if path.is_dir() else ["export", path, "--offline"]
    trust = ["--trust-root", FIXTURES / root] if root else []
    code, text = run(capsys, *command, *trust)
    assert code == expected, text
    if path.is_dir():
        # keel-api signs no envelope for these yet: good, and it says what is not signed.
        assert "manifest details not authenticated" in text


SLOT_PACKS = sorted((FIXTURES / "permit_v2_signature_envelope").glob("*_positive_*"))
SLOTS = {"operator": "operator_approval", "counter": "counter_signature", "audit": "audit_attestation"}


@pytest.mark.parametrize("pack", SLOT_PACKS, ids=lambda pack: pack.name)
def test_genuine_permit_v2_slot_claims_still_verify(pack, tmp_path, capsys):
    claim = f"permit.{SLOTS[pack.name.split('_')[0]]}.v1"
    keys = vouched_copy(pack / "key_manifest.json", tmp_path)
    assert run(capsys, "claim", claim, pack, "--trust-root", keys)[0] == 0
    assert run(capsys, "claim", claim, pack)[0] == 1  # its own list vouches for nothing


def test_the_fixture_key_ids_are_what_the_signer_uses():
    signer = Signer()
    raw = base64.b64decode(signer.public.removeprefix("ed25519:"))
    assert signer.key_id == "sha256:" + hashlib.sha256(raw).hexdigest()[:32]
