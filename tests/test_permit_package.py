from __future__ import annotations

import hashlib
import json
from pathlib import Path
import zipfile

import pytest

from keel_verifier import permit_package
from keel_verifier.permit_package import verify_package_inventory


def _digest(value: bytes) -> str:
    return f"sha256:{hashlib.sha256(value).hexdigest()}"


def _package(
    path: Path,
    *,
    manifest_mutator=None,
    payload_mutator=None,
    extra_members: dict[str, bytes] | None = None,
) -> None:
    payloads = {
        "permit.json": b'{"title":"AI Permit-to-Pay"}',
        "verification-report.json": b'{"ok":true}',
        "evidence/permit-exact.json": b'{"schema_version":"keel.evidence_bundle/v1"}',
    }
    if payload_mutator is not None:
        payload_mutator(payloads)
    manifest = {
        "version": "keel.permit_package_manifest.v1",
        "artifact_id": "package-1",
        "created_at": "2026-08-09T12:00:00Z",
        "primary_view": "permit.json",
        "signed_evidence": "evidence/permit-exact.json",
        "trust_rule": "verify_signed_evidence_and_regenerate_human_view",
        "entries": [
            {
                "path": "permit.json",
                "role": "human_view",
                "media_type": "application/json",
                "sha256": _digest(payloads["permit.json"]),
                "size_bytes": len(payloads["permit.json"]),
            },
            {
                "path": "verification-report.json",
                "role": "verification_report",
                "media_type": "application/json",
                "sha256": _digest(payloads["verification-report.json"]),
                "size_bytes": len(payloads["verification-report.json"]),
            },
            {
                "path": "evidence/permit-exact.json",
                "role": "signed_evidence",
                "media_type": "application/json",
                "sha256": _digest(payloads["evidence/permit-exact.json"]),
                "size_bytes": len(payloads["evidence/permit-exact.json"]),
            },
        ],
    }
    if manifest_mutator is not None:
        manifest_mutator(manifest)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(manifest))
        for name, payload in payloads.items():
            archive.writestr(name, payload)
        for name, payload in (extra_members or {}).items():
            archive.writestr(name, payload)


def test_valid_package_inventory_returns_only_untrusted_views_and_evidence(
    tmp_path: Path,
) -> None:
    path = tmp_path / "valid.keelpermit"
    _package(path)
    verified = verify_package_inventory(path)
    assert verified.manifest["artifact_id"] == "package-1"
    assert verified.primary_view == b'{"title":"AI Permit-to-Pay"}'
    assert verified.signed_evidence.startswith(b'{"schema_version"')


def test_package_digest_mismatch_fails(tmp_path: Path) -> None:
    path = tmp_path / "digest.keelpermit"

    def mutate(manifest: dict) -> None:
        manifest["entries"][0]["sha256"] = "sha256:" + "0" * 64

    _package(path, manifest_mutator=mutate)
    with pytest.raises(ValueError, match="digest mismatch"):
        verify_package_inventory(path)


def test_package_path_traversal_fails_before_any_extraction(tmp_path: Path) -> None:
    path = tmp_path / "traversal.keelpermit"
    _package(path, extra_members={"../escape.json": b"{}"})
    with pytest.raises(ValueError, match="unsafe path"):
        verify_package_inventory(path)


def test_package_inventory_cannot_point_signed_evidence_at_human_view(
    tmp_path: Path,
) -> None:
    path = tmp_path / "pointer.keelpermit"

    def mutate(manifest: dict) -> None:
        manifest["signed_evidence"] = "permit.json"

    _package(path, manifest_mutator=mutate)
    with pytest.raises(ValueError, match="not the signed evidence"):
        verify_package_inventory(path)


def test_package_cannot_hide_an_uninventoried_file(tmp_path: Path) -> None:
    path = tmp_path / "extra.keelpermit"
    _package(path, extra_members={"extra.json": b"{}"})
    with pytest.raises(ValueError, match="inventory diverges"):
        verify_package_inventory(path)


# --- The packaged page against the signed evidence ---------------------------

PRODUCTION_PERMIT = (
    Path(__file__).resolve().parent / "fixtures" / "production_bundles" / "ai-ptrm-a66f7f81.json"
)
TRUST_ROOT = Path(permit_package.__file__).parent / "data" / "trust_root.json"


def _real_package(path: Path, view: bytes, media_type: str = "application/json") -> Path:
    def payloads(members: dict) -> None:
        members["permit.json"] = view
        members["evidence/permit-exact.json"] = PRODUCTION_PERMIT.read_bytes()

    def manifest(value: dict) -> None:
        value["entries"][0]["media_type"] = media_type

    _package(path, payload_mutator=payloads, manifest_mutator=manifest)
    return path


def _open(cli_main, path: Path, *extra):
    return cli_main("export", path, "--key-manifest", TRUST_ROOT, *extra)


@pytest.fixture
def view(tmp_path: Path, cli_main) -> dict:
    """The view this verifier makes from the evidence, as a packager would store it."""

    package = _real_package(tmp_path / "html.keelpermit", b"<p>x</p>", "text/html")
    result = _open(cli_main, package, "--json")
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout)["human_artifact"]


def test_faithful_packaged_view_matches(tmp_path: Path, cli_main, view: dict) -> None:
    # Fields about the run that made the package differ in every run.
    view["verification"]["verified_at"] = view["lifecycle"]["verified_at"] = "2026-08-22T00:00:00Z"
    view["verification"]["input_digest"] = "sha256:" + "0" * 64
    package = _real_package(tmp_path / "p.keelpermit", json.dumps(view).encode())

    payload = json.loads(_open(cli_main, package, "--json").stdout)["package"]

    assert payload["human_view"] == "regenerated_matches_packaged"
    assert payload["packaged_view"]["compared"] is True
    assert "verification.verified_at" in payload["packaged_view"]["not_compared"]


VERIFIER_FIELDS = {"advanced", "evidence_boundary", "verification", "version"}


def test_one_forged_field_anywhere_never_reads_as_a_match(
    tmp_path: Path, cli_main, view: dict
) -> None:
    for key in [*view, "extra"]:
        forged = {**view, key: {"FORGED": True} if isinstance(view.get(key), dict) else "FORGED"}
        package = _real_package(tmp_path / "p.keelpermit", json.dumps(forged).encode())
        result = _open(cli_main, package, "--json")
        if key in VERIFIER_FIELDS:
            assert result.returncode == 0
            payload = json.loads(result.stdout)["package"]
            assert payload["human_view"] == "regenerated", key
            assert any(name.startswith(key) for name in payload["packaged_view"]["differs"])
            human = _open(cli_main, package)
            assert "Packaged page: differs in fields" in human.stdout
        else:
            assert result.returncode == 1, key
            assert "conflicts with the view regenerated from signed evidence" in result.stderr


@pytest.mark.parametrize(
    "field", ["outcome.dispatch_state", "authorization.target", "identity.agent", "lifecycle.status"]
)
def test_one_forged_nested_field_fails(tmp_path: Path, cli_main, view: dict, field: str) -> None:
    group, name = field.split(".")
    view[group][name] = "FORGED"
    result = _open(cli_main, _real_package(tmp_path / "p.keelpermit", json.dumps(view).encode()))
    assert result.returncode == 1
    assert field in result.stderr


@pytest.mark.parametrize("mode", [(), ("--json",), ("--raw",)])
def test_page_that_cannot_be_compared_is_named(tmp_path: Path, cli_main, mode) -> None:
    package = _real_package(
        tmp_path / "p.keelpermit", b"<h1>REFUSED by policy</h1>", "text/html"
    )
    result = _open(cli_main, package, *mode)
    assert result.returncode == 0, result.stderr
    if mode == ("--json",):
        payload = json.loads(result.stdout)["package"]
        assert payload["packaged_view"]["compared"] is False
        assert payload["human_view"] == "regenerated"
    else:
        assert "not compared" in (result.stdout + result.stderr).lower()
