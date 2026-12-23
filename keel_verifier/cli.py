"""Command-line interface for keel_verifier."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Callable

from keel_verifier import __version__
from keel_verifier.doctor import run_doctor
from keel_verifier.monitor import DEFAULT_CONSISTENCY_URL, cmd_monitor
from keel_verifier.self_check import run_self_check
from keel_verifier.verifier_output_render import (
    OUTCOME_RENDER_MAPPINGS,
    load_verifier_output,
    render_output,
)
from keel_verifier.verifier import (
    SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS,
    KEELAPI_CHECKPOINT_PUBLIC_KEY_URL,
    KEELAPI_COMPLIANCE_KEYS_URL,
    REFRESH_KEYS_SOURCES,
    VerifyResult,
    _load_json_evidence,
    _signed_key_manifest_trust_root,
    _emit_legacy_artifact_ref_warning_for_path,
    _human_report_session,
    _key_manifest_source_for_args,
    cmd_checkpoint,
    cmd_export,
    cmd_refresh_keys,
    verify,
    verify_export_structured,
    verify_delegation_denied_correctly,
    verify_permit_v2_signature_claim,
    verify_scope_faithfulness_claim,
)
from keel_verifier.permit_package import verify_package_inventory
from keel_verifier.permit_presentation import render_work_chain_human
from keel_verifier.human_artifact import outcome_class, outcome_labels
from keel_verifier.report_render import build_human_artifact, render_human
from keel_verifier.work_chain import verify_work_chain_pack

LEGACY_COMMANDS = {
    "export",
    "authority-proof",
    "checkpoint",
    "monitor",
    "refresh-keys",
    "claim",
    "self-check",
    "doctor",
    "render",
    "work-chain",
    "native-action-pack",
    "step-up-evidence",
    "inspection",
    "offline",
    "offline-observation",
    "grant-ledger-link",
    "conservation",
}


def _public_key_alias(args: argparse.Namespace) -> None:
    if getattr(args, "public_key", None) and getattr(args, "expected_public_key", None):
        raise argparse.ArgumentTypeError(
            "--public-key and --expected-public-key are aliases; pass only one"
        )
    if getattr(args, "expected_public_key", None) is None:
        args.expected_public_key = getattr(args, "public_key", None)


def _trust_flag_count(args: argparse.Namespace, *, include_public_key_url: bool) -> int:
    values = [
        getattr(args, "expected_public_key", None),
        getattr(args, "key_manifest", None),
        getattr(args, "key_manifest_url", None),
        getattr(args, "self_attested", False),
    ]
    if include_public_key_url:
        values.append(getattr(args, "public_key_url", None))
    return sum(bool(value) for value in values)


def _add_key_manifest_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--key-manifest",
        help=(
            "Local path to a Keel public key manifest JSON file. Defaults to "
            "the bundled production trust root when no trust override is passed."
        ),
    )
    p.add_argument(
        "--key-manifest-url",
        help=f"URL to fetch the key manifest from (canonical: {KEELAPI_COMPLIANCE_KEYS_URL}).",
    )


def _add_common_trust_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--expected-public-key",
        help="ed25519:<base64> public key the artifact must be signed with.",
    )
    p.add_argument(
        "--public-key",
        help="Alias for --expected-public-key, preserved for v0.2.0 users.",
    )
    p.add_argument(
        "--self-attested",
        action="store_true",
        help=(
            "Verify against the artifact's embedded public_key. This only proves "
            "internal consistency; it does not prove Keel signed the artifact."
        ),
    )
    p.add_argument(
        "--offline",
        action="store_true",
        help=(
            "Compatibility flag for the default bundled trust-root mode. "
            "URL trust-root flags still take precedence when supplied."
        ),
    )


def _cmd_export_cli(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    try:
        _public_key_alias(args)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    args.export_file = args.export_file_flag or args.export_file_pos
    args.manifest = args.manifest_flag or args.manifest_pos
    if not args.export_file:
        parser.error("export requires EXPORT_FILE or --export-file")
    from keel_verifier.permit_assurance import load_customer_profile, load_idp_records
    try:
        args.customer_profile = load_customer_profile(args.require_profile) if args.require_profile else None
        args.okta_records = load_idp_records(args.idp_records) if args.idp_records else None
    except (OSError, ValueError, RecursionError) as exc:
        parser.error(f"Invalid local assurance input: {exc}")
    if (args.require_profile or args.idp_records) and args.manifest:
        parser.error("--require-profile and --idp-records require a single-file AI Permit")
    if (args.core_only or args.openings) and args.manifest:
        parser.error("--core-only and --openings require a single-file Permit")
    if args.core_only and (args.self_attested or args.walk_events or args.verify_closure):
        parser.error("--core-only requires independent decision trust and cannot verify outer-only claims")
    if args.ledger_freshness_challenge is not None or args.ledger_minimum_last_sequence is not None:
        if (args.manifest or args.core_only or str(args.export_file).lower().endswith(".keelpermit")
                or _looks_like_work_chain(str(args.export_file))):
            parser.error("ledger checks require a single evidence bundle")
    if not args.manifest and _looks_like_work_chain(str(args.export_file)):
        return _cmd_export_work_chain(parser, args)
    if _trust_flag_count(args, include_public_key_url=False) > 1:
        parser.error(
            "--expected-public-key/--public-key, --key-manifest, "
            "--key-manifest-url, and --self-attested are mutually exclusive"
        )
    if str(args.export_file).lower().endswith(".keelpermit"):
        return _cmd_permit_package(args)
    return cmd_export(args)


# export flags that have no meaning for a Permit-to-Work pack. They are
# refused instead of silently ignored, so ``export`` never reports a pack
# VERIFIED under a check the caller asked for but the pack verifier skipped.
_EXPORT_FLAGS_UNSUPPORTED_FOR_WORK_CHAIN = (
    ("as_raw", "--raw"),
    ("core_only", "--core-only"),
    ("require_profile", "--require-profile"),
    ("idp_records", "--idp-records"),
    ("openings", "--openings"),
    ("tsa_ca_bundle", "--tsa-ca-bundle"),
    ("walk_events", "--walk-events"),
    ("verify_closure", "--verify-closure"),
    ("allow_unsigned", "--allow-unsigned"),
    ("expected_public_key", "--expected-public-key/--public-key"),
    ("self_attested", "--self-attested"),
    ("key_manifest_url", "--key-manifest-url"),
)


def _cmd_export_work_chain(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    """Route ``export <work-chain pack>`` to the work-chain verifier.

    Bare ``keel-verify PACK`` auto-detects a work-chain pack; the explicit
    ``export`` spelling must reach the same verifier instead of reading the
    pack as a compliance export.
    """

    unsupported = [
        flag for attr, flag in _EXPORT_FLAGS_UNSUPPORTED_FOR_WORK_CHAIN if getattr(args, attr, None)
    ]
    if unsupported:
        parser.error(
            "not supported for a work-chain pack: "
            + ", ".join(unsupported)
            + " (use: keel-verify work-chain --help)"
        )
    if args.trust_root and args.key_manifest:
        parser.error(
            "--trust-root and --key-manifest are aliases for a work-chain pack; pass only one"
        )
    nested = argparse.Namespace(
        pack=str(args.export_file),
        trust_root=args.trust_root or args.key_manifest,
        as_json=bool(args.as_json),
    )
    return _cmd_work_chain(nested)


def _cmd_authority_proof(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    """Integrity first, then per-pack authority claims.

    Exit 0 only when the export verifies and no adjudicated claim is
    disproved; a disproved claim or an integrity failure exits 1. With
    --check-budgets, authority.budget_attenuation.v1 must also be supported
    for every pack that used a chain.
    """

    from keel_verifier.authority_proof import adjudicate_authority_chain_proof_document

    try:
        _public_key_alias(args)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    export_file = args.export_file_flag or args.export_file_pos
    manifest = args.manifest_flag or args.manifest_pos
    if not export_file:
        parser.error("authority-proof requires EXPORT_FILE or --export-file")
    nested = _build_parser().parse_args(["export", str(export_file), "--json"])
    for name, value in vars(args).items():
        if name not in {"func", "cmd"} and hasattr(nested, name):
            setattr(nested, name, value)
    nested.export_file = str(export_file)
    nested.manifest = manifest
    with _signed_key_manifest_trust_root(getattr(args, "trust_root", None)):
        report = verify_export_structured(nested)
        integrity = report.to_dict()
        result: dict = {"integrity_ok": bool(report.ok), "authority_proof": None}
        if report.ok:
            try:
                document = json.loads(Path(export_file).read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                print(f"FAILED: export is not a JSON document: {exc}", file=sys.stderr)
                return 1
            if document.get("schema") != "keel.authority_inventory_chain_proof_export/v1":
                print(
                    "FAILED: not a chain_proof_json authority-inventory export",
                    file=sys.stderr,
                )
                return 1
            action_class_map = None
            if args.action_class_map:
                action_class_map = json.loads(
                    Path(args.action_class_map).read_text(encoding="utf-8")
                )
            result["authority_proof"] = adjudicate_authority_chain_proof_document(
                document,
                key_manifest_source=_key_manifest_source_for_args(nested),
                action_class_map=action_class_map,
                authority_trust_root=(
                    json.loads(Path(args.authority_keys).read_text(encoding="utf-8"))
                    if args.authority_keys
                    else None
                ),
                permit_id=args.permit_id,
                check_budgets=args.check_budgets,
            )
    result["integrity"] = {
        key: integrity.get(key) for key in ("ok", "exit_code", "status", "errors") if key in integrity
    }
    disproved = any(
        claim.get("verdict") == "disproved"
        for pack in (result["authority_proof"] or {}).get("packs", [])
        for claim in pack["claims"]
    )
    if args.as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("Export integrity: " + ("VERIFIED" if report.ok else "FAILED"))
        for pack in (result["authority_proof"] or {}).get("packs", []):
            print(f"Permit {pack['permit_id']} [{pack['chain_proof_status']}]")
            for claim in pack["claims"]:
                print(f"  {claim['claim']}: {claim['verdict']}")
    if not report.ok or disproved:
        return 1
    if args.check_budgets:
        # A requested claim is part of the verdict: it must be supported, not merely absent.
        from keel_verifier.grant_budget import ATTENUATION_CLAIM

        asked = [claim["verdict"] for pack in result["authority_proof"]["packs"]
                 for claim in pack["claims"] if claim["claim"] == ATTENUATION_CLAIM]
        if set(asked) != {"supported"}:
            return 1
    return 0


NATIVE_ACTION_PACK_MEMBERS = ("export.json", "manifest.json", "key_manifest.json")
NATIVE_ACTION_PACK_MAX_MEMBER_BYTES = 64 * 1024 * 1024


def _extract_native_action_pack(pack: Path, target: Path) -> Path:
    """Copy the pack's three members into ``target``; returns the pack directory.

    A zip is read by exact member name only (no path from the archive is used
    on disk). A directory is used in place.
    """

    if pack.is_dir():
        return pack
    if not zipfile.is_zipfile(pack):
        raise ValueError(f"{pack} is neither a directory nor a zip archive")
    with zipfile.ZipFile(pack) as archive:
        names = [info.filename for info in archive.infolist()]
        for member in NATIVE_ACTION_PACK_MEMBERS:
            if names.count(member) > 1:
                raise ValueError(f"pack holds more than one {member}")
            if member not in names:
                continue
            info = archive.getinfo(member)
            if info.file_size > NATIVE_ACTION_PACK_MAX_MEMBER_BYTES:
                raise ValueError(f"pack member {member} is too large")
            with archive.open(info) as source:
                data = source.read(NATIVE_ACTION_PACK_MAX_MEMBER_BYTES + 1)
            if len(data) > NATIVE_ACTION_PACK_MAX_MEMBER_BYTES:
                raise ValueError(f"pack member {member} is too large")
            (target / member).write_bytes(data)
    return target


def _step_up_manifest_signature_check(key_manifest: str | None):
    """Resolve the signer from a signed Keel public-key manifest.

    The same strict rule as co-signer key manifests: the public-key manifest
    must be ``keel.public_key_manifest.v1`` and signed by an ``export_signing``
    key that the trust root (bundled, or ``--trust-root``) pins.
    """

    from keel_verifier import step_up as _step_up
    from keel_verifier import verifier as _v

    source = key_manifest or _v._pinned_key_manifest_source()

    def check(manifest):
        if source is None:
            return False, "no pinned Keel trust root is available"
        try:
            entries = _v._load_strict_signed_trust_entries(source)
        except Exception as exc:
            return False, f"could not load signed Keel trust root: {exc}"
        public_key, error = _v._select_pinned_trust_key(
            entries,
            key_id=str(manifest["signer"]["key_id"]),
            purpose=_step_up.PERMIT_BINDING_SIGNING_PURPOSE,
            signing_time=_v._parse_iso_or_none(manifest.get("computed_at")),
        )
        if public_key is None:
            return False, error or "the manifest signer is not pinned"
        if not _v._verify_ed25519(
            public_key,
            _step_up.manifest_hash(manifest).encode("utf-8"),
            str(manifest["signature"]),
        ):
            return False, "the manifest signature does not verify under the pinned key"
        return True, None

    return check


def _cmd_step_up_evidence(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    """Verify a Keel step-up evidence export (``keel.step_up_evidence.v1``)."""

    from keel_verifier import step_up as _step_up

    path = Path(args.evidence)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"FAILED: step-up evidence is unreadable: {exc}", file=sys.stderr)
        return 1
    required = _step_up.DEFAULT_REQUIRED_CLAIMS + (
        (_step_up.CLAIM_ATTESTATION,) if args.require_attestation else ()
    )
    with _signed_key_manifest_trust_root(args.trust_root):
        report = _step_up.verify_step_up_evidence(
            document,
            verify_manifest_signature=_step_up_manifest_signature_check(
                args.key_manifest or args.trust_root
            ),
            required_claims=required,
            pinned_snapshot_hashes=tuple(args.admission_snapshot_hash or ()),
        )
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["ok"] else 1
    stream = sys.stdout if report["ok"] else sys.stderr
    print("VERIFIED" if report["ok"] else "FAILED", file=stream)
    print(f"  Evidence:      {path.name}", file=stream)
    if report.get("error"):
        print(f"  error: {report['error']}", file=stream)
        return 1
    manifest = report["credential_status_manifest"]
    print(
        f"  credential status manifest: {manifest['verdict']} ({manifest['reason_code']})",
        file=stream,
    )
    for item in report["step_ups"]:
        print(f"  step-up {item.get('step_up_assertion_id')} ({item.get('purpose')})", file=stream)
        for claim in item.get("claims", []):
            reason = "" if claim["verdict"] == "supported" else f" ({claim['reason_code']}: {claim['message']})"
            print(f"    {claim['claim']}: {claim['verdict']}{reason}", file=stream)
            if claim.get("sentence"):
                print(f"      {claim['sentence']}", file=stream)
        if item.get("sentence"):
            print(f"    summary: {item['sentence']}", file=stream)
        print("    does not establish:", file=stream)
        for line in item.get("not_established", []):
            print(f"      - {line}", file=stream)
    return 0 if report["ok"] else 1


def _cmd_native_action_pack(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    """Verify a native action pack (NAE M1, ``keel.native_action_pack.v1``).

    The export integrity, the wrapped Permit decision and the native checks
    must all hold. The pack's own signed ``key_manifest.json`` is the default
    key manifest; its signer is pinned by the bundled trust root or by
    ``--trust-root``.
    """

    try:
        _public_key_alias(args)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    if _trust_flag_count(args, include_public_key_url=False) > 1:
        parser.error(
            "--expected-public-key/--public-key, --key-manifest, "
            "--key-manifest-url, and --self-attested are mutually exclusive"
        )
    pack = Path(args.pack)
    if not pack.exists():
        print(f"FAILED: native action pack not found: {pack}", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory(prefix="keel-native-pack-") as temp_dir:
        try:
            root = _extract_native_action_pack(pack, Path(temp_dir))
        except (OSError, ValueError, zipfile.BadZipFile) as exc:
            print(f"FAILED: native action pack is unreadable: {exc}", file=sys.stderr)
            return 1
        nested = _build_parser().parse_args(["export", str(root / "export.json"), "--json"])
        for name, value in vars(args).items():
            if name not in {"func", "cmd", "pack"} and hasattr(nested, name):
                setattr(nested, name, value)
        nested.export_file = str(root / "export.json")
        nested.manifest = str(root / "manifest.json")
        if _trust_flag_count(nested, include_public_key_url=False) == 0 and (
            root / "key_manifest.json"
        ).is_file():
            nested.key_manifest = str(root / "key_manifest.json")
        nested.native_requested_levels = tuple(args.request_level or ())
        with _signed_key_manifest_trust_root(getattr(args, "trust_root", None)):
            report = verify_export_structured(nested)
        payload = report.to_dict()
    native = payload.get("artifact", {}).get("native_action")
    if report.ok and native is None:
        payload["ok"] = False
        payload["exit_code"] = 1
        payload["error"] = "NATIVE_ACTION_PACK_SCHEMA: export.json is not keel.native_action_pack.v1"
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        stream = sys.stdout if payload["ok"] else sys.stderr
        print("VERIFIED" if payload["ok"] else "FAILED", file=stream)
        print(f"  Pack:          {pack.name}", file=stream)
        for claim in payload.get("claims", []):
            print(f"  {claim['name']}: {claim['verdict']}", file=stream)
        if native is not None:
            print(
                f"  native_action: {native['verdict']}"
                + (f" ({native['reason_code']})" if native.get("reason_code") else ""),
                file=stream,
            )
            for key in ("action_id", "action_binding_hash", "state", "upstream_outcome"):
                if native.get(key) is not None:
                    print(f"    {key}: {native[key]}", file=stream)
            print(
                f"    level ceiling: {native['level_ceiling']}; does not establish: "
                + ", ".join(native["does_not_establish"]),
                file=stream,
            )
        if payload.get("error"):
            print(f"  error: {payload['error']}", file=stream)
    return 0 if payload["ok"] else int(payload.get("exit_code") or 1)


def _cmd_permit_package(args: argparse.Namespace) -> int:
    """Verify inventory, then verify signed evidence and regenerate the view."""

    try:
        package = verify_package_inventory(args.export_file)
    except Exception as exc:
        print(f"FAILED: Permit package inventory is invalid: {exc}", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory(prefix="keel-permit-verify-") as temp_dir:
        evidence_path = Path(temp_dir) / "signed-evidence.json"
        evidence_path.write_bytes(package.signed_evidence)
        nested = argparse.Namespace(**vars(args))
        nested.export_file = str(evidence_path)
        nested.manifest = None
        report = verify_export_structured(nested)
        session = _human_report_session(
            args.export_file,
            trust_root_source=_key_manifest_source_for_args(args),
        )
        payload = report.to_dict()
        human = build_human_artifact(payload, session=session)

        human_view_state = "regenerated"
        if report.ok and human is None:
            print(
                "FAILED: signed evidence verified but no human Permit could be "
                "regenerated from verified fields",
                file=sys.stderr,
            )
            return 1
        if report.ok and package.primary_view_media_type in {
            "application/json",
            "application/keel-permit+json",
        }:
            try:
                packaged_human = json.loads(package.primary_view.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                print(
                    f"FAILED: packaged human view is invalid JSON: {exc}",
                    file=sys.stderr,
                )
                return 1
            if not isinstance(packaged_human, dict):
                print(
                    "FAILED: packaged human view must be a JSON object",
                    file=sys.stderr,
                )
                return 1
            comparisons = (
                ("title", packaged_human.get("title"), human.get("title")),
                (
                    "state_label",
                    packaged_human.get("state_label"),
                    human.get("state_label"),
                ),
                (
                    "summary.text",
                    (packaged_human.get("summary") or {}).get("text")
                    if isinstance(packaged_human.get("summary"), dict)
                    else None,
                    human.get("summary", {}).get("text"),
                ),
            )
            mismatches = [
                name for name, packaged, derived in comparisons if packaged != derived
            ]
            if mismatches:
                print(
                    "FAILED: packaged human view conflicts with the view "
                    "regenerated from signed evidence: " + ", ".join(mismatches),
                    file=sys.stderr,
                )
                return 1
            human_view_state = "regenerated_matches_packaged"

        if getattr(args, "as_json", False):
            print(
                json.dumps(
                    {
                        "package": {
                            "artifact_id": package.manifest.get("artifact_id"),
                            "inventory": "verified",
                            "trust_rule": package.manifest.get("trust_rule"),
                            "human_view": human_view_state,
                        },
                        "verification_report": payload,
                        "human_artifact": human,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return report.exit_code
        if getattr(args, "as_raw", False):
            print(
                "PERMIT-PACKAGE: INVENTORY VERIFIED; human view regenerated "
                "from signed evidence",
                file=sys.stderr,
            )
            return cmd_export(nested)
        print(render_human(payload, session=session, details=bool(getattr(args, "details", False))))
        print()
        print("Package")
        print("  Inventory: verified")
        print("  Human view: " + human_view_state.replace("_", " "))
        print("  Trust rule: verify signed evidence and regenerate human view")
        return report.exit_code


def _cmd_checkpoint_cli(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    try:
        _public_key_alias(args)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    args.checkpoint_file = args.checkpoint_file_flag or args.checkpoint_file_pos
    if not args.checkpoint_file:
        parser.error("checkpoint requires CHECKPOINT_FILE or --checkpoint-file")
    if _trust_flag_count(args, include_public_key_url=True) > 1:
        parser.error(
            "--expected-public-key/--public-key, --public-key-url, --key-manifest, "
            "--key-manifest-url, and --self-attested are mutually exclusive"
        )
    return cmd_checkpoint(args)


def _cmd_claim_delegation_denied_correctly(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
) -> int:
    if not args.evidence_file:
        parser.error("delegation_denied_correctly requires --evidence-file")
    evidence_path = Path(args.evidence_file)
    result = verify_delegation_denied_correctly(
        _load_json_evidence(str(evidence_path)),
        event_id=args.event_id,
        pack_root=evidence_path.parent,
        include_semantics=True,
    )
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if result["status"] == "supported" else 1


def _cmd_claim_scope_faithfulness(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
) -> int:
    if not args.export_file:
        parser.error("scope_faithfulness requires --export-file")
    if not args.manifest:
        parser.error("scope_faithfulness requires --manifest")
    result = verify_scope_faithfulness_claim(
        export_file=args.export_file,
        manifest=args.manifest,
        sidecar=args.sidecar,
        checkpoint=args.checkpoint,
        key_manifest=args.key_manifest,
    )
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if result["status"] == "supported" else 1


def _cmd_claim_permit_v2_signature(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
) -> int:
    if getattr(args, "pack", None):
        pack = Path(args.pack)
        if pack.is_dir():
            args.export_file = args.export_file or str(pack / "export.json")
            args.manifest = args.manifest or str(pack / "manifest.json")
            key_manifest = pack / "key_manifest.json"
            if args.key_manifest is None and key_manifest.exists():
                args.key_manifest = str(key_manifest)
            key_status_manifest = pack / "key_status_manifest.json"
            if args.key_status_manifest is None and key_status_manifest.exists():
                args.key_status_manifest = str(key_status_manifest)
            key_status_sidecar_candidates = (
                pack / "checkpoint_scope_state.json",
                pack / "sidecars" / "checkpoint-scope-state-v1.json",
            )
            if args.key_status_sidecar is None:
                for candidate in key_status_sidecar_candidates:
                    if candidate.exists():
                        args.key_status_sidecar = str(candidate)
                        break
            key_status_checkpoint = pack / "checkpoint.json"
            if args.key_status_checkpoint is None and key_status_checkpoint.exists():
                args.key_status_checkpoint = str(key_status_checkpoint)
        elif args.export_file is None:
            args.export_file = str(pack)
    if not args.export_file:
        parser.error(f"{args.claim_cmd} requires PACK or --export-file")
    result = verify_permit_v2_signature_claim(
        claim_type=args.claim_cmd,
        export_file=args.export_file,
        manifest=args.manifest,
        key_manifest=args.key_manifest,
        key_status_manifest=args.key_status_manifest,
        key_status_sidecar=args.key_status_sidecar,
        key_status_checkpoint=args.key_status_checkpoint,
    )
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if result["status"] == "supported" else 1


def _cmd_work_chain(args: argparse.Namespace) -> int:
    report = verify_work_chain_pack(
        args.pack,
        trust_root=args.trust_root,
    )
    payload = report.to_dict()
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        try:
            document = json.loads(Path(args.pack).read_text(encoding="utf-8"))
        except Exception:
            document = {}
        stream = sys.stdout if report.ok else sys.stderr
        print(render_work_chain_human(payload, document), file=stream)
        if report.error:
            print(f"\nVerifier result: {report.error}", file=stream)
    return report.exit_code


def _cmd_self_check(args: argparse.Namespace) -> int:
    result = run_self_check(args)
    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        stream = sys.stdout if result.ok else sys.stderr
        print(result.format_human(), file=stream)
    return 0 if result.ok else 1


def _cmd_doctor(args: argparse.Namespace) -> int:
    result = run_doctor(args)
    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        print(result.format_human())
    if getattr(args, "fail_on_warning", False) and (
        result.any_warnings or result.any_problems
    ):
        return 1
    if getattr(args, "fail_on_problem", False) and result.any_problems:
        return 1
    return 0


def _cmd_render(args: argparse.Namespace) -> int:
    payload = load_verifier_output(args.verifier_output)
    print(render_output(payload, output_format=args.output_format, plain=args.plain))
    return 0


def _inspection_command(args: argparse.Namespace) -> int:
    from keel_verifier.inspection import verify_inspection_export

    try:
        bundle = json.loads(Path(args.bundle).read_bytes())
        trust = json.loads(Path(args.trust).read_bytes())
        result = verify_inspection_export(bundle, trust)
    except (OSError, ValueError) as exc:
        result = {"verdict": "invalid", "reason": str(exc)}
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"verified": 0, "invalid": 1, "incomplete": 2}[result["verdict"]]


def _offline_issuer_keys(args: argparse.Namespace, scratch: str) -> tuple[list, str]:
    from keel_verifier.offline import issuer_keys_from_manifest, issuer_keys_from_public_key

    if args.expected_public_key:
        keys = issuer_keys_from_public_key(args.expected_public_key)
        source = str(Path(scratch) / "expected-public-key.json")
        Path(source).write_text(json.dumps({"keys": keys}), encoding="utf-8")
        return keys, source
    source = _key_manifest_source_for_args(args)
    if source is None:
        raise ValueError("no Keel public key available")
    return issuer_keys_from_manifest(source), source


def _offline_observation_command(args: argparse.Namespace) -> int:
    from keel_verifier.offline_observation import verify_offline_observation

    try:
        _public_key_alias(args)
        if sum(bool(value) for value in (args.expected_public_key, args.key_manifest, args.key_manifest_url)) > 1:
            raise ValueError("pass only one of --expected-public-key, --key-manifest, --key-manifest-url")
        document = json.loads(Path(args.observation).read_bytes())
        with tempfile.TemporaryDirectory() as scratch:
            keys, _source = _offline_issuer_keys(args, scratch)
            result = verify_offline_observation(document, issuer_keys=keys)
    except (OSError, ValueError, argparse.ArgumentTypeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2, sort_keys=True))
        return 1
    if args.text:
        print("\n".join(result["view"]))
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    verdict = result["claims"][0]["verdict"]
    return 1 if verdict == "disproved" else 0 if verdict == "supported" else 2


def _offline_command(args: argparse.Namespace) -> int:
    from keel_verifier.offline import verify_offline_export

    return _offline_export_command(args, verify_offline_export)


def _grant_ledger_link_command(args: argparse.Namespace) -> int:
    from keel_verifier.grant_budget import verify_grant_ledger_link

    def verify(document: dict, **keys: object) -> dict:
        return verify_grant_ledger_link(document, authority_keys=_authority_keys(args), **keys)

    return _offline_export_command(args, verify)


def _authority_keys(args: argparse.Namespace) -> dict | None:
    if not args.authority_keys:
        return None
    authority_keys = json.loads(Path(args.authority_keys).read_bytes())
    if not isinstance(authority_keys, dict) or not isinstance(authority_keys.get("keys"), list):
        raise ValueError("--authority-keys must be a JSON object with a keys list")
    return authority_keys


def _conservation_command(args: argparse.Namespace) -> int:
    from keel_verifier.conservation import read_review, verify_conservation

    def verify(document: dict, *, key_manifest_source: str, **keys: object) -> dict:
        return verify_conservation(
            document,
            reviews=[read_review(path, key_manifest_source) for path in args.review],
            expected_root=args.expected_root,
            expected_project=args.expected_project,
            expected_challenge=args.expected_challenge,
            authority_keys=_authority_keys(args),
            decisions=_decision_records(args.decisions),
            key_manifest_source=key_manifest_source,
            **keys,
        )

    return _offline_export_command(args, verify)


def _decision_records(path: str | None) -> dict | None:
    if path is None:
        return None
    pack = json.loads(Path(path).read_bytes())
    if not isinstance(pack, dict) or not isinstance(pack.get("record"), dict):
        raise ValueError("--decisions must be a signed decision-record pack")
    return pack


def _offline_export_command(args: argparse.Namespace, verify: Callable[..., dict]) -> int:
    from keel_verifier.offline import (
        issuer_keys_from_manifest,
        issuer_keys_from_public_key,
    )

    try:
        _public_key_alias(args)
        if sum(bool(value) for value in (args.expected_public_key, args.key_manifest, args.key_manifest_url)) > 1:
            raise ValueError("pass only one of --expected-public-key, --key-manifest, --key-manifest-url")
        document = json.loads(Path(args.export).read_bytes())
        if not isinstance(document, dict):
            raise ValueError("offline export must be a JSON object")
        with tempfile.TemporaryDirectory() as scratch:
            if args.expected_public_key:
                keys = issuer_keys_from_public_key(args.expected_public_key)
                source = str(Path(scratch) / "expected-public-key.json")
                Path(source).write_text(json.dumps({"keys": keys}), encoding="utf-8")
            else:
                origin = _key_manifest_source_for_args(args)
                if origin is None:
                    raise ValueError("no Keel public key available")
                # Load the trust root once. The lease and ledger checks both read this one authenticated
                # snapshot, so a second fetch can never disagree with the first; a failure to load it is a
                # trust-source error, never a signature verdict.
                from keel_verifier import verifier as _verifier

                entries = _verifier._load_key_manifest(origin)
                source = str(Path(scratch) / "key-manifest-snapshot.json")
                Path(source).write_text(json.dumps({"keys": entries}), encoding="utf-8")
                keys = issuer_keys_from_manifest(source)
            result = verify(document, issuer_keys=keys, key_manifest_source=source)
    except (OSError, ValueError, argparse.ArgumentTypeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2, sort_keys=True))
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    verdicts = {claim["verdict"] for claim in result["claims"]}
    if "disproved" in verdicts:
        return 1
    return 0 if verdicts == {"supported"} else 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keel-verify",
        description="Standalone verifier for Keel trust artifacts.",
        epilog=(
            "New export verification supports --walk-events and --verify-closure. "
            "Backward compatible usage remains: python -m keel_verifier <checkpoint.json>."
        ),
    )
    parser.add_argument("--version", action="version", version=f"keel_verifier {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    p_inspection = sub.add_parser(
        "inspection", help="Verify experimental synthetic inspection records offline."
    )
    p_inspection.add_argument("bundle", help="Signed inspection export JSON")
    p_inspection.add_argument("--trust", required=True, help="Independently pinned fixture keys and scope")
    p_inspection.set_defaults(func=_inspection_command)

    p_offline = sub.add_parser(
        "offline",
        help="Verify offline leases, site journals and their ledger charges (offline.* claims).",
    )
    p_offline.add_argument("export", help="Export JSON with offline_leases, offline_decisions and the signed ledger")
    p_offline.add_argument(
        "--expected-public-key",
        help="ed25519:<base64> Keel Permit signing key the leases and ledger head must be signed with.",
    )
    p_offline.add_argument("--public-key", help="Alias for --expected-public-key.")
    _add_key_manifest_args(p_offline)
    p_offline.set_defaults(func=_offline_command)

    p_link = sub.add_parser(
        "grant-ledger-link",
        help=(
            "Verify that an offline export's signed ledger budgets are the ones its signed grants "
            "approve, up to the root grant (budget.grant_ledger_link.v1)."
        ),
    )
    p_link.add_argument("export", help="Export JSON with offline_leases, offline_parent_grants and the signed ledger")
    p_link.add_argument(
        "--authority-keys",
        help=(
            "Authority-edge signing keys (GET /v1/authority/verifier-keys), needed when a "
            "customer's own key signed a grant. Keys inside the export are never used."
        ),
    )
    p_link.add_argument(
        "--expected-public-key", help="Trust exactly this Keel key (ed25519:<base64>) instead of a key manifest.",
    )
    p_link.add_argument("--public-key", help="Alias for --expected-public-key.")
    _add_key_manifest_args(p_link)
    p_link.set_defaults(func=_grant_ledger_link_command)

    p_conservation = sub.add_parser(
        "conservation",
        help=(
            "Verify one offline work tree from the root approval, through each review, grant and lease, "
            "to the settled ledger (authority.conservation.v1)."
        ),
    )
    p_conservation.add_argument("export", help="Export JSON with the offline sections and the signed ledger")
    p_conservation.add_argument(
        "--review", action="append", default=[], metavar="PACK",
        help="Signed Permit evidence bundle of one approved delegation. Repeat it for each grant below the root.",
    )
    p_conservation.add_argument(
        "--decisions", metavar="PACK",
        help=(
            "Signed decision records of the project (GET /v1/permits/decision-records) for the whole time the "
            "budget was in use. Needed when part of it was used online."
        ),
    )
    p_conservation.add_argument("--expected-root", required=True, help="Digest of the root grant you approved.")
    p_conservation.add_argument("--expected-project", required=True, help="Project id you expect.")
    p_conservation.add_argument(
        "--expected-challenge", required=True, help="The ledger freshness challenge you sent with the export request.",
    )
    p_conservation.add_argument(
        "--authority-keys", help="Authority-edge signing keys (GET /v1/authority/verifier-keys).",
    )
    p_conservation.add_argument(
        "--expected-public-key", help="Trust exactly this Keel key (ed25519:<base64>) instead of a key manifest.",
    )
    p_conservation.add_argument("--public-key", help="Alias for --expected-public-key.")
    _add_key_manifest_args(p_conservation)
    p_conservation.set_defaults(func=_conservation_command)

    p_observation = sub.add_parser(
        "offline-observation",
        help="Verify one offline observation: Keel's signed record of an accepted site decision.",
    )
    p_observation.add_argument(
        "observation",
        help="keel.offline_observation.v1 record or read view, or {observation, lease, entry}",
    )
    p_observation.add_argument(
        "--expected-public-key", help="ed25519:<base64> Keel Permit signing key the record must be signed with."
    )
    p_observation.add_argument("--public-key", help="Alias for --expected-public-key.")
    p_observation.add_argument("--text", action="store_true", help="Print the person-facing statement.")
    _add_key_manifest_args(p_observation)
    p_observation.set_defaults(func=_offline_observation_command)

    p_export = sub.add_parser("export", help="Verify a signed compliance export.")
    p_export.add_argument("export_file_pos", nargs="?", metavar="EXPORT_FILE")
    p_export.add_argument("manifest_pos", nargs="?", metavar="MANIFEST")
    p_export.add_argument("--export-file", dest="export_file_flag")
    p_export.add_argument("--manifest", dest="manifest_flag")
    p_export.add_argument("--require-profile", metavar="FILE", help="Require the verified assurance specified by a local customer policy.")
    p_export.add_argument("--idp-records", metavar="FILE", help="Compare opened Okta correlations against a customer-supplied System Log export.")
    p_export.add_argument("--core-only", action="store_true", help="Verify the signed decision and its bound approvals independently of the export envelope.")
    p_export.add_argument("--tsa-ca-bundle", metavar="PEM", help="Offline CA bundle used to authenticate RFC 3161 tokens on the signed decision.")
    p_export.add_argument("--openings", metavar="FILE", help="Check an external selective-disclosure array against signed commitments.")
    p_export.add_argument("--json", action="store_true", dest="as_json")
    p_export.add_argument(
        "--details",
        action="store_true",
        help=(
            "Add the exact signed rule as indented JSON, every claim with its verdict "
            "and reason code, and full identifiers to the AI Permit report."
        ),
    )
    p_export.add_argument(
        "--report",
        action="store_true",
        dest="as_report",
        help=(
            "Render the human-readable AI Permit verification report. This is "
            "the default for export; preserved for explicit scripts."
        ),
    )
    p_export.add_argument(
        "--raw",
        action="store_true",
        dest="as_raw",
        help="Render the legacy technical verifier output instead of the AI Permit report.",
    )
    p_export.add_argument(
        "--ledger-freshness-challenge",
        help=(
            "Fresh value sent with the export request; require the signed allocation "
            "ledger head to carry this exact value."
        ),
    )
    p_export.add_argument(
        "--ledger-minimum-last-sequence",
        type=int,
        help=(
            "Reject a signed allocation ledger head whose last sequence is below "
            "this trusted floor."
        ),
    )
    p_export.add_argument(
        "--walk-events",
        action="store_true",
        help=(
            "After export content hash and signature verification, parse an "
            "audit export bundle and walk bundled chain_entries."
        ),
    )
    p_export.add_argument(
        "--verify-closure",
        action="store_true",
        help=(
            "After export content hash and signature verification, verify "
            "permit.closed closure signatures and dispatch/provider/client digest "
            "consistency from bundled chain_entries."
        ),
    )
    p_export.add_argument(
        "--allow-unsigned",
        action="store_true",
        help=(
            "Allow legacy unsigned manifests after content-hash verification. "
            "Prints a warning and exits 0."
        ),
    )
    p_export.add_argument(
        "--trust-root",
        help=(
            "Local public-key manifest that pins the signer of a signed "
            "--key-manifest (for example a proof pack's key_manifest.json) "
            "instead of the bundled Keel trust root. Use it for a non-production "
            "Keel instance whose export signing key you obtained out of band."
        ),
    )
    _add_common_trust_args(p_export)
    _add_key_manifest_args(p_export)
    p_export.set_defaults(func=lambda args: _cmd_export_cli(p_export, args))

    p_native = sub.add_parser(
        "native-action-pack",
        help=(
            "Verify a native action pack (keel.native_action_pack.v1): export "
            "integrity, the wrapped Permit decision and the native action checks."
        ),
    )
    p_native.add_argument("pack", metavar="PACK", help="Pack zip or directory.")
    p_native.add_argument("--json", action="store_true", dest="as_json")
    p_native.add_argument(
        "--request-level",
        action="append",
        choices=["A", "B", "C", "D", "E", "F"],
        help=(
            "Evidence level of a claim you rely on (repeatable). A native pack "
            "supports at most D; requesting E or F fails the verification."
        ),
    )
    p_native.add_argument(
        "--trust-root",
        help=(
            "Local public-key manifest that pins the signer of the pack's "
            "key_manifest.json instead of the bundled Keel trust root."
        ),
    )
    _add_common_trust_args(p_native)
    _add_key_manifest_args(p_native)
    p_native.set_defaults(func=lambda args: _cmd_native_action_pack(p_native, args))

    p_step_up = sub.add_parser(
        "step-up-evidence",
        help=(
            "Verify a Keel passkey step-up evidence export (keel.step_up_evidence.v1): "
            "the WebAuthn assertion over the exact terms, Keel's signed credential "
            "status manifest, and optionally the key's registration attestation."
        ),
    )
    p_step_up.add_argument("evidence", metavar="EVIDENCE", help="Step-up evidence JSON.")
    p_step_up.add_argument("--json", action="store_true", dest="as_json")
    p_step_up.add_argument(
        "--trust-root",
        help=(
            "Signed Keel public-key manifest used as the trust root instead of the "
            "bundled one. It pins the export_signing key that signs the key "
            "manifest; used as the key manifest too when --key-manifest is absent."
        ),
    )
    p_step_up.add_argument(
        "--key-manifest",
        help=(
            "Signed Keel public-key manifest (keel.public_key_manifest.v1) that "
            "pins the credential status manifest's permit_binding_signing key."
        ),
    )
    p_step_up.add_argument(
        "--admission-snapshot-hash",
        action="append",
        metavar="sha256:HEX",
        help=(
            "Admission snapshot hash you trust from another source (repeatable). "
            "Without it, only a snapshot named in Keel's signed manifest counts."
        ),
    )
    p_step_up.add_argument(
        "--require-attestation",
        action="store_true",
        help="Also require step_up.credential_attestation.v1 to be supported.",
    )
    p_step_up.set_defaults(func=lambda args: _cmd_step_up_evidence(p_step_up, args))

    p_authority = sub.add_parser(
        "authority-proof",
        help=(
            "Verify a chain_proof_json authority-inventory export, then "
            "adjudicate each Permit's authority-chain pack."
        ),
    )
    p_authority.add_argument("export_file_pos", nargs="?", metavar="EXPORT_FILE")
    p_authority.add_argument("manifest_pos", nargs="?", metavar="MANIFEST")
    p_authority.add_argument("--export-file", dest="export_file_flag")
    p_authority.add_argument("--manifest", dest="manifest_flag")
    p_authority.add_argument("--permit-id", help="Adjudicate only this Permit's pack.")
    p_authority.add_argument(
        "--action-class-map",
        help=(
            "JSON file of Keel's released action-kind to action-class map. "
            "permit.authority_chain.v1 needs it; packs do not embed it."
        ),
    )
    p_authority.add_argument("--trust-root")
    p_authority.add_argument(
        "--authority-keys",
        help=(
            "Authority-edge signing keys (GET /v1/authority/verifier-keys). "
            "Edge signatures are checked against these delegator-bound keys."
        ),
    )
    p_authority.add_argument(
        "--check-budgets",
        action="store_true",
        help=(
            "Also require authority.budget_attenuation.v1: no grant gives more calls or "
            "money than the grant above it. permit.authority_chain.v1 compares money only."
        ),
    )
    p_authority.add_argument("--json", action="store_true", dest="as_json")
    _add_common_trust_args(p_authority)
    _add_key_manifest_args(p_authority)
    p_authority.set_defaults(func=lambda args: _cmd_authority_proof(p_authority, args))

    p_cp = sub.add_parser("checkpoint", help="Verify an integrity checkpoint JSON file.")
    p_cp.add_argument("checkpoint_file_pos", nargs="?", metavar="CHECKPOINT_FILE")
    p_cp.add_argument("--checkpoint-file", dest="checkpoint_file_flag")
    p_cp.add_argument("--json", action="store_true", dest="as_json")
    p_cp.add_argument(
        "--report",
        action="store_true",
        dest="as_report",
        help=(
            "Render a human-readable AI Permit verification report (opt-in; "
            "experimental). --json and the default output are unchanged."
        ),
    )
    _add_common_trust_args(p_cp)
    p_cp.add_argument(
        "--public-key-url",
        help=(
            "URL to fetch the single checkpoint public key "
            f"(canonical: {KEELAPI_CHECKPOINT_PUBLIC_KEY_URL})."
        ),
    )
    _add_key_manifest_args(p_cp)
    p_cp.add_argument(
        "--tsa-ca-bundle",
        help=(
            "Optional custom CA bundle for RFC 3161 TSA trust validation. "
            "Verifies chain, signature, and timestamping purpose against this "
            "bundle only. Release-pinned CRL validation is available for the "
            "bundled DigiCert/GlobalSign TSA trust store."
        ),
    )
    p_cp.add_argument(
        "--require-tsa-chain",
        action="store_true",
        help=(
            "Fail unless checkpoint TSA chain validation is validated by the "
            "release-pinned trust bundle."
        ),
    )
    p_cp.set_defaults(func=lambda args: _cmd_checkpoint_cli(p_cp, args))

    p_work = sub.add_parser(
        "work-chain",
        help="Verify a downloaded AI Permit-to-Work evidence pack.",
    )
    p_work.add_argument("pack", metavar="WORK_CHAIN_PACK")
    p_work.add_argument(
        "--trust-root",
        "--key-manifest",
        dest="trust_root",
        help=(
            "Optional local public-key manifest that pins the embedded Work "
            "key-manifest signer. Production packs default to the bundled Keel trust root."
        ),
    )
    p_work.add_argument("--json", action="store_true", dest="as_json")
    p_work.set_defaults(func=_cmd_work_chain)

    p_monitor = sub.add_parser(
        "monitor",
        help="Monitor the public checkpoint consistency surface for divergence.",
    )
    p_monitor.add_argument(
        "--consistency-url",
        default=DEFAULT_CONSISTENCY_URL,
        help=(
            "Checkpoint consistency endpoint. Defaults to "
            f"{DEFAULT_CONSISTENCY_URL}."
        ),
    )
    p_monitor.add_argument(
        "--state-file",
        help=(
            "Local monitor state file. Defaults to "
            "~/.keel-verifier/checkpoint-monitor-state.json."
        ),
    )
    p_monitor.add_argument(
        "--pin-file",
        help=(
            "Customer-pinned checkpoint root JSON. Expected fields: "
            "checkpoint_log_tree_size and checkpoint_log_root_hash."
        ),
    )
    p_monitor.add_argument(
        "--require-rekor",
        action="store_true",
        help="Alarm unless every returned checkpoint log entry has Rekor inclusion material.",
    )
    p_monitor.add_argument(
        "--cycles",
        type=int,
        default=1,
        help="Number of monitor cycles to run. Defaults to one.",
    )
    p_monitor.add_argument(
        "--interval",
        type=float,
        default=60.0,
        help="Seconds between cycles when --cycles is greater than one.",
    )
    p_monitor.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="HTTP timeout in seconds for each consistency fetch.",
    )
    p_monitor.add_argument("--json", action="store_true", dest="as_json")
    p_monitor.set_defaults(func=cmd_monitor)

    refresh_choices = ["auto"] + [slug for slug, _, _ in REFRESH_KEYS_SOURCES]
    p_refresh = sub.add_parser(
        "refresh-keys",
        help=(
            "Refresh the cached public-key manifest from a live channel "
            "(Keel API or GitHub) into ~/.keel-verifier/trust-root.json. "
            "Subsequent verifications prefer the cached manifest over the "
            "wheel-bundled trust root."
        ),
    )
    p_refresh.add_argument(
        "--source",
        choices=refresh_choices,
        default="auto",
        help=(
            "Which channel to fetch from. 'auto' tries each in order: "
            f"{', '.join(name for _slug, name, _url in REFRESH_KEYS_SOURCES)}."
        ),
    )
    p_refresh.set_defaults(func=cmd_refresh_keys)

    p_self = sub.add_parser(
        "self-check",
        help="Verify this installed keel-verifier wheel against its signed release manifest.",
    )
    p_self.add_argument(
        "--form",
        choices=["auto", "wheel"],
        default="auto",
        help="Installed artifact form to verify. auto currently resolves to wheel only.",
    )
    p_self.add_argument(
        "--offline",
        action="store_true",
        help="Use cached release provenance only; fail closed when required cache entries are absent.",
    )
    p_self.add_argument(
        "--no-cache",
        action="store_true",
        help="Fetch release provenance without reading or writing the 24h cache.",
    )
    p_self.add_argument(
        "--published-wheel",
        nargs="?",
        const="",
        default=None,
        metavar="VERSION",
        help=(
            "Verify the published PyPI wheel instead of the installed copy. "
            "Omit VERSION to verify the latest published version."
        ),
    )
    p_self.add_argument(
        "--cache-dir",
        help="Directory for the 24h release provenance cache. Defaults to ~/.keel-verifier/cache/.",
    )
    p_self.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable self-check results.",
    )
    p_self.set_defaults(func=_cmd_self_check)

    p_doctor = sub.add_parser(
        "doctor",
        help=(
            "Diagnose the keel-verifier installation and environment without "
            "running verification or network calls."
        ),
    )
    p_doctor.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable doctor results.",
    )
    p_doctor.add_argument(
        "--check-network",
        action="store_true",
        help=(
            "Also check reachability of PyPI, Sigstore/Rekor, and default TSA "
            "endpoints with HEAD requests."
        ),
    )
    p_doctor.add_argument(
        "--fail-on-problem",
        action="store_true",
        help="Exit 1 if any doctor check reports a problem.",
    )
    p_doctor.add_argument(
        "--fail-on-warning",
        action="store_true",
        help="Exit 1 if any doctor check reports a warning or problem.",
    )
    p_doctor.set_defaults(func=_cmd_doctor)

    outcome_help = "Verifier output v3.0 outcomes: " + ", ".join(sorted(OUTCOME_RENDER_MAPPINGS))
    p_render = sub.add_parser(
        "render",
        help=(
            "Render a verifier_output.v3.0 JSON document as json, tree, "
            "graph, or html."
        ),
        epilog=outcome_help,
    )
    p_render.add_argument("verifier_output")
    p_render.add_argument(
        "--format",
        choices=["json", "tree", "graph", "html"],
        default="json",
        dest="output_format",
        help="Rendering mode. Defaults to json for machine consumption.",
    )
    p_render.add_argument(
        "--plain",
        action="store_true",
        help="Use plain ASCII tree markers for log ingestion.",
    )
    p_render.set_defaults(func=_cmd_render)

    p_claim = sub.add_parser("claim", help="Verify a registered verifier claim.")
    claim_sub = p_claim.add_subparsers(dest="claim_cmd", required=True)
    p_delegation = claim_sub.add_parser(
        "delegation_denied_correctly",
        help="Verify a permit-chain delegation denial.",
    )
    p_delegation.add_argument("--evidence-file", required=True)
    p_delegation.add_argument("--event-id")
    p_delegation.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Accepted for consistency; claim output is JSON by default.",
    )
    p_delegation.set_defaults(
        func=lambda args: _cmd_claim_delegation_denied_correctly(
            p_delegation,
            args,
        )
    )

    p_scope = claim_sub.add_parser(
        "scope_faithfulness",
        help="Verify a scope-faithfulness export segment against its scope-state sidecar.",
    )
    p_scope.add_argument("--export-file", required=True)
    p_scope.add_argument("--manifest", required=True)
    p_scope.add_argument("--sidecar")
    p_scope.add_argument("--checkpoint")
    p_scope.add_argument("--key-manifest")
    p_scope.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Accepted for consistency; claim output is JSON by default.",
    )
    p_scope.set_defaults(
        func=lambda args: _cmd_claim_scope_faithfulness(
            p_scope,
            args,
        )
    )

    for claim_name, help_text in (
        (
            "permit.operator_approval.v1",
            "Verify a Permit v2 operator_approval signature slot.",
        ),
        (
            "permit.counter_signature.v1",
            "Verify a Permit v2 counter_signature pre-dispatch signature slot.",
        ),
        (
            "permit.audit_attestation.v1",
            "Verify a Permit v2 audit_attestation signature slot.",
        ),
        (
            "permit.operator_approval.v2",
            "Verify a Permit v2 operator_approval signature slot with witnessed key-status completeness.",
        ),
        (
            "permit.counter_signature.v2",
            "Verify a Permit v2 counter_signature signature slot with witnessed key-status completeness.",
        ),
        (
            "permit.audit_attestation.v2",
            "Verify a Permit v2 audit_attestation signature slot with witnessed key-status completeness.",
        ),
        (
            "operator_approval",
            "Verify a Permit v2 operator_approval signature slot.",
        ),
        (
            "counter_signature",
            "Verify a Permit v2 counter_signature pre-dispatch signature slot.",
        ),
        (
            "audit_attestation",
            "Verify a Permit v2 audit_attestation signature slot.",
        ),
        (
            "operator_approved",
            "Compatibility alias for permit.operator_approval.v1.",
        ),
        (
            "counter_signed",
            "Compatibility alias for permit.counter_signature.v1.",
        ),
        (
            "audit_attested",
            "Compatibility alias for permit.audit_attestation.v1.",
        ),
    ):
        p_permit_v2 = claim_sub.add_parser(claim_name, help=help_text)
        p_permit_v2.add_argument("pack", nargs="?")
        p_permit_v2.add_argument("--export-file")
        p_permit_v2.add_argument("--manifest")
        p_permit_v2.add_argument("--key-manifest")
        p_permit_v2.add_argument("--key-status-manifest")
        p_permit_v2.add_argument("--key-status-sidecar")
        p_permit_v2.add_argument("--key-status-checkpoint")
        p_permit_v2.add_argument(
            "--json",
            action="store_true",
            dest="as_json",
            help="Accepted for consistency; claim output is JSON by default.",
        )
        p_permit_v2.set_defaults(
            func=lambda args, parser=p_permit_v2: _cmd_claim_permit_v2_signature(
                parser,
                args,
            )
        )

    return parser


def _build_legacy_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m keel_verifier",
        description=(
            "Backward-compatible v0.2.0 checkpoint verifier. For signed "
            "compliance exports, use: keel-verify export --help."
        ),
    )
    parser.add_argument("export_file", help="Path to a sealed Keel checkpoint/export JSON file.")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--no-tsa", action="store_true", help="Skip RFC 3161 TSA receipt verification.")
    parser.add_argument("--public-key", metavar="ed25519:BASE64")
    parser.add_argument("--authority-keys", type=Path, help="Independently obtained authority edge public keys (JSON).")
    parser.add_argument(
        "--public-key-url",
        metavar="URL",
        help=f"Fetch the trust-root public key from this URL (canonical: {KEELAPI_CHECKPOINT_PUBLIC_KEY_URL}).",
    )
    parser.add_argument(
        "--self-attested",
        action="store_true",
        dest="self_attested",
        help=(
            "Verify against the artifact's own embedded public_key. This only "
            "proves internal consistency; it does not prove Keel signed it."
        ),
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help=(
            "Compatibility flag for the default bundled trust-root mode. "
            "--public-key-url still takes precedence when supplied."
        ),
    )
    parser.add_argument("--version", action="version", version=f"keel_verifier {__version__}")
    return parser


def _signed_outcome_suffix(artifact: dict) -> str:
    """Name a signed refusal on the top line, so a valid signature never reads as authorization."""
    if artifact.get("kind") == "decision_refusal":
        return f" (signed refusal: {artifact.get('reason_code')}; grants no authority)"
    permit = artifact.get("permit")
    outcome = outcome_class(permit) if isinstance(permit, dict) else None
    if outcome in {"deny", "throttle"}:
        return f" (signed refusal: {outcome})"
    if outcome == "keel_incomplete":
        return f" (signed refusal: {outcome_labels()['status_labels']['keel_incomplete']})"
    if outcome == "review":
        return " (signed decision: review, not approved)"
    if outcome == "other":
        return f" (signed decision: {permit.get('decision')}, not an allow)"
    return ""


def _print_human(result: VerifyResult, export_path: str, stream) -> None:
    if result.artifact.get("kind") == "decision_record_pack":
        status = ("verified" if result.ok
                  else "not fully verified" if result.artifact.get("integrity_verified") else "failed")
        print(f"Decision record pack: {status}", file=stream)
        if result.error:
            print(result.error, file=stream)
        counts = result.artifact.get("counts")
        if counts:
            online, offline = counts["online"], counts["offline"]
            print(f"Online: {online['records']} records ({online['verified']} verified, "
                  f"{online['unsigned_legacy']} unsigned legacy, {online['unavailable']} unavailable, "
                  f"{online['invalid']} invalid)", file=stream)
            print(f"Offline: {offline['records']} observations ({offline.get('observations_signed', 0)} signed by "
                  f"Keel on acceptance, authorizing nothing online; {offline['unsupported']} not verified; "
                  f"{offline.get('invalid', 0)} invalid; {offline.get('positions_without_observation', 0)} accepted "
                  "actions without an observation)", file=stream)
            print(f"Unsupported: {counts['unsupported']['records']} records", file=stream)
        for record in result.artifact.get("records", []):
            mode = f", {record['mode']}" if record.get("mode") else ""
            print(f"  {record['id']} ({record['coverage']}{mode})", file=stream)
            for question, answer in record["answers"].items():
                reason = f" — {answer['reason']}" if answer.get("reason") else ""
                print(f"    {question}: {answer['verdict']}{reason}", file=stream)
        return
    def p(s: str = "") -> None:
        print(s, file=stream)

    if result.artifact.get("kind") == "voice_session_attestation":
        if result.ok and result.self_attested:
            p(f"SELF-ATTESTED (UNTRUSTED): {export_path}")
            p("  Internal consistency only; this does not prove that Keel signed this artifact.")
        elif result.ok:
            p(f"VERIFIED: {export_path}")
        else:
            p(f"FAILED: {export_path}")
            if result.error:
                for line in result.error.splitlines():
                    p(f"  {line}")

        session_id = result.artifact.get("session_id")
        if session_id:
            p(f"  Session:      {session_id}")
        artifact_ref = result.artifact.get("artifact_ref")
        if isinstance(artifact_ref, dict):
            p(f"  Artifact URN: {artifact_ref.get('urn')}")
            p(f"  Artifact type:{str(artifact_ref.get('type')):>23}")
        if result.composite_hash:
            p(f"  Chain head:   {result.composite_hash}")
        checks = result.artifact.get("checks")
        if isinstance(checks, list):
            p("  Checks:")
            for check in checks:
                if not isinstance(check, dict):
                    continue
                marker = "PASS" if check.get("result") == "pass" else "FAIL"
                if check.get("checked") is False:
                    marker = "SKIP"
                detail = ""
                if check.get("events_verified") is not None:
                    detail = f" ({check['events_verified']} events)"
                elif check.get("receipts_verified") is not None:
                    detail = f" ({check['receipts_verified']} receipt(s))"
                elif check.get("key_id"):
                    detail = f" ({check['key_id']})"
                p(f"    [{marker}] {check.get('name')}{detail}")
                if marker == "FAIL" and check.get("reason"):
                    p(f"           {check['reason']}")
        return

    if result.ok:
        p(f"VERIFIED{_signed_outcome_suffix(result.artifact)}: {export_path}")
    else:
        p(f"FAILED: {export_path}")
        if result.error:
            for line in result.error.splitlines():
                p(f"  {line}")

    if result.checkpoint_id:
        p(f"  Checkpoint:    {result.checkpoint_id}")
    if result.computed_at:
        p(f"  Computed at:   {result.computed_at}")
    if result.composite_hash:
        p(f"  Composite:     {result.composite_hash}")
    if result.chain_heads_count:
        p(f"  Chain heads:   {result.chain_heads_count} scope(s)")
    artifact_ref = result.artifact.get("artifact_ref")
    if isinstance(artifact_ref, dict):
        p(f"  Artifact URN:  {artifact_ref.get('urn')}")
        p(f"  Artifact type: {artifact_ref.get('type')}")
    if result.public_key:
        p(f"  Public key:    {result.public_key}")
    if result.key_id:
        p(f"  Key id:        {result.key_id}")
    if result.trust_source:
        p(f"  Trust source:  {result.trust_source}")

    if result.tsa_present:
        if not result.tsa_checked:
            p("  TSA:           present (skipped — --no-tsa)")
        elif result.tsa_verified:
            p(f"  TSA:           verified ({result.tsa_reason})")
            if result.tsa_url:
                p(f"    url:         {result.tsa_url}")
            if result.tsa_requested_at:
                p(f"    stamped at:  {result.tsa_requested_at}")
        else:
            p(f"  TSA:           FAILED ({result.tsa_reason})")
    else:
        p("  TSA:           not present")

    if result.ok and result.self_attested:
        p()
        p("WARNING: --self-attested verification only proves internal consistency.")
        p("It does not prove that Keel signed this artifact. Drop --self-attested to")
        p("verify against the bundled trust root, or pin explicitly with:")
        p(f"  --public-key-url {KEELAPI_CHECKPOINT_PUBLIC_KEY_URL}")


def _main_legacy(argv: list[str]) -> int:
    parser = _build_legacy_parser()
    args = parser.parse_args(argv)
    flags = (args.public_key, args.public_key_url, args.self_attested)
    if sum(bool(x) for x in flags) > 1:
        print(
            "ERROR: --public-key, --public-key-url, and --self-attested are mutually exclusive.",
            file=sys.stderr,
        )
        return 2

    try:
        authority_keys = json.loads(args.authority_keys.read_text(encoding="utf-8")) if args.authority_keys else None
    except (OSError, ValueError) as exc:
        parser.error(f"Invalid authority keys file: {exc}")
    result = verify(
        args.export_file,
        public_key=args.public_key,
        authority_keys=authority_keys,
        public_key_url=args.public_key_url,
        self_attested=args.self_attested,
        check_tsa=not args.no_tsa,
    )
    if result.ok:
        _emit_legacy_artifact_ref_warning_for_path(args.export_file)

    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
        if not result.ok and result.error:
            print(result.error, file=sys.stderr)
    else:
        stream = sys.stdout if result.ok else sys.stderr
        _print_human(result, args.export_file, stream)
    return 0 if result.ok else 1


def _looks_like_self_attesting_bundle(path: str) -> bool:
    """Peek at a JSON file to detect the self-attesting bundle shape.

    Returns False on any read/parse failure — caller falls through to the
    legacy verifier, which prints a more accurate error for whatever the
    file actually is.
    """
    try:
        candidate = Path(path)
        if not candidate.is_file():
            return False
        with candidate.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError, json.JSONDecodeError):
        return False
    if not isinstance(data, dict):
        return False
    return (
        data.get("schema_version") in SUPPORTED_SELF_ATTESTING_BUNDLE_SCHEMA_VERSIONS
        and isinstance(data.get("body"), dict)
        and (
            isinstance(data.get("signature_envelope"), dict)
            or str(data["body"].get("profile", "")).startswith("keel.permit_exact/")
        )
    )


def _looks_like_permit_package(path: str) -> bool:
    candidate = Path(path)
    return candidate.suffix.lower() == ".keelpermit" and candidate.is_file()


def _looks_like_work_chain(path: str) -> bool:
    try:
        candidate = Path(path)
        if not candidate.is_file():
            return False
        with candidate.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError, json.JSONDecodeError):
        return False
    return bool(
        isinstance(data, dict)
        and (data.get("version"), data.get("profile"))
        in {
            ("keel.work_chain_pack.v1", "work-chain.v1"),
            ("keel.work_chain_pack.v2", "work-chain.v2"),
        }
    )


def _looks_like_native_action_pack(path: str) -> bool:
    """A zip whose ``manifest.json`` declares ``export_type: native_action``."""

    try:
        candidate = Path(path)
        if not candidate.is_file() or not zipfile.is_zipfile(candidate):
            return False
        with zipfile.ZipFile(candidate) as archive:
            info = archive.getinfo("manifest.json")
            if info.file_size > NATIVE_ACTION_PACK_MAX_MEMBER_BYTES:
                return False
            manifest = json.loads(archive.read(info).decode("utf-8"))
    except (OSError, KeyError, ValueError, zipfile.BadZipFile):
        return False
    return isinstance(manifest, dict) and manifest.get("export_type") == "native_action"


def _looks_like_step_up_evidence(path: str) -> bool:
    """A JSON file whose ``profile`` is ``keel.step_up_evidence.v1``."""

    try:
        candidate = Path(path)
        if (
            not candidate.is_file()
            or candidate.suffix.lower() != ".json"
            or candidate.stat().st_size > 64 * 1024 * 1024
        ):
            return False
        document = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(document, dict) and document.get("profile") == "keel.step_up_evidence.v1"


_TOP_LEVEL_FLAGS = {"-h", "--help", "--version"}


def _option_arities() -> tuple[frozenset[str], frozenset[str]]:
    """Return (value-taking options, valueless options) across every parser.

    Routing has to skip an option's value when it looks for the first
    positional, or ``--trust-root export.json FILE`` would route on the
    trust-root path. Read from the parsers themselves so a new option can't
    drift out of this list.
    """

    takes_value: set[str] = set()
    valueless: set[str] = set()
    parsers = [_build_parser(), _build_legacy_parser()]
    while parsers:
        current = parsers.pop()
        for action in current._actions:
            if isinstance(action, argparse._SubParsersAction):
                parsers.extend(action.choices.values())
                continue
            target = valueless if action.nargs == 0 else takes_value
            target.update(action.option_strings)
    return frozenset(takes_value), frozenset(valueless)


def _option_takes_value(token: str, takes_value: frozenset[str], valueless: frozenset[str]) -> bool:
    if "=" in token:
        return False
    if token in takes_value:
        return True
    if token in valueless or not token.startswith("--"):
        return False
    # argparse accepts unambiguous long-option prefixes (``--trust`` for
    # ``--trust-root``); treat a prefix as value-taking only when every option
    # it could expand to takes a value.
    candidates = [opt for opt in takes_value | valueless if opt.startswith(token)]
    return bool(candidates) and all(opt in takes_value for opt in candidates)


def _first_positional_index(raw: list[str]) -> int | None:
    """Index of the first non-flag argument, skipping option values."""

    takes_value, valueless = _option_arities()
    index = 0
    while index < len(raw):
        token = raw[index]
        if token == "--":
            return index + 1 if index + 1 < len(raw) else None
        if token.startswith("-") and token != "-":
            index += 2 if _option_takes_value(token, takes_value, valueless) else 1
            continue
        return index
    return None


def _route_argv(raw: list[str]) -> list[str] | None:
    """Normalize argv for the subcommand parser, or None for the legacy verifier.

    Routing keys on the first positional argument, not ``raw[0]``, so flags
    may come before or after the file (``--json FILE`` and ``FILE --json``)
    and before an explicit subcommand (``--json export FILE``).
    """

    if not raw or raw[0] in _TOP_LEVEL_FLAGS or raw[0] in LEGACY_COMMANDS:
        return raw
    position = _first_positional_index(raw)
    if position is None:
        return None
    target = raw[position]
    if target in LEGACY_COMMANDS:
        return [target, *raw[:position], *raw[position + 1 :]]
    if _looks_like_native_action_pack(target):
        return ["native-action-pack", *raw]
    if _looks_like_step_up_evidence(target):
        return ["step-up-evidence", *raw]
    if _looks_like_permit_package(target):
        return ["export", *raw]
    if _looks_like_work_chain(target):
        return ["work-chain", *raw]
    if _looks_like_self_attesting_bundle(target) or any(
        token.partition("=")[0] in {"--require-profile", "--idp-records"} for token in raw
    ):
        return ["export", *raw]
    return None


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    routed = _route_argv(raw)
    if routed is None:
        return _main_legacy(raw)
    raw = routed

    parser = _build_parser()
    args = parser.parse_args(raw)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
