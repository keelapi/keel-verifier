"""The command line: options, output and exit codes."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from keel_verifier import strict_json, signature_message as _signature_message
from keel_verifier.signed_details import signed_manifest_view
from keel_verifier.verdicts import verdict_value, verifier_version
from keel_verifier.native_action import is_native_action_pack_document
from keel_verifier.report_render import render_human
from keel_verifier.checks.constants import (
    CACHED_TRUST_ROOT_PATH,
    GITHUB_TRUST_ROOT_URL,
    EXIT_NOT_PROVEN,
    TSA_CHAIN_NOT_VALIDATED,
    CHECKPOINT_TSA_CHAIN_FAILED,
)
from keel_verifier.checks.documents import (
    _content_hash,
    _is_self_attesting_bundle,
    _parse_iso_or_none,
    _load_export_json_document,
    _json_or_none,
)
from keel_verifier.checks.signatures import _digest_signature_problem, _public_key_fingerprint
from keel_verifier.checks.key_trust import (
    _key_source_options,
    _verify_public_key_manifest_signature,
    _resolve_trust_key,
    _held_key_lists,
    _refused_key_list_reason,
    _unknown_key_list_signer,
    _key_manifest_source_for_args,
    _fetch_manifest_bytes,
    _validate_manifest_payload,
)
from keel_verifier.checks.allowlist import _legacy_dispatch
from keel_verifier.checks.artifact_ref import (
    _emit_legacy_artifact_ref_warning_once,
    _artifact_ref_from_export_data,
    _captured_check,
    _warn_legacy_split_export,
)
from keel_verifier.checks.tsa import (
    _checkpoint_tsa_receipts,
    _build_tsa_trust_report,
    _tsa_chain_is_validated,
    _load_checkpoint_body_for_tsa_trust,
    _print_tsa_trust_human,
)
from keel_verifier.checks.bundle import (
    _bundle_signer_trust_for_args,
    _verify_self_attesting_bundle_payload,
)
from keel_verifier.checks.scope import (
    _scope_export_declaration_present,
    _adjudicate_export_scope_faithfulness_v1,
)
from keel_verifier.checks.checkpoint import (
    _checkpoint_headline_note,
    _fail_on_disproved_tsa_chain,
    _checkpoint_tsa_chain_claim,
    _apply_tsa_time_status,
    _settle_checkpoint_result,
    _resolve_and_verify_checkpoint,
)
from keel_verifier.checks.export_report import _export_signed_details, _export_signed_date
from keel_verifier.checks.workflow import _verify_export_workflow_extensions
from keel_verifier.checks.export import (
    _chain_checks_requested,
    _run_requested_chain_checks,
    _ledger_requested,
    verify_export_structured,
    _adjudicate_native_action_pack_export,
)


KEELAPI_COMPLIANCE_KEYS_URL = "https://api.keelapi.com/v1/compliance/keys"
REFRESH_KEYS_SOURCES: tuple[tuple[str, str, str], ...] = (
    # (slug, display_name, url)
    ("api", "Keel API", KEELAPI_COMPLIANCE_KEYS_URL),
    ("github", "GitHub", GITHUB_TRUST_ROOT_URL),
)


def cmd_refresh_keys(args: argparse.Namespace) -> int:
    """Pull a fresh Keel public-key manifest into ``~/.keel-verifier/trust-root.json``.

    Tries the configured channels in order (Keel API, then GitHub) and writes
    the first valid response to the cache. Subsequent verifications prefer the
    cache over the wheel-bundled trust root.

    The list must be signed by a key this release already pins, so a refresh
    cannot cross a rotation of the export key: that takes a new release. A list
    older than the one already held is refused.
    """
    requested_source = (getattr(args, "source", "auto") or "auto").lower()
    candidates: list[tuple[str, str, str]] = []
    for slug, name, url in REFRESH_KEYS_SOURCES:
        if requested_source in {"auto", slug}:
            candidates.append((slug, name, url))
        if requested_source != "auto" and slug == requested_source:
            break
    if not candidates:
        valid = ", ".join(slug for slug, _, _ in REFRESH_KEYS_SOURCES)
        print(
            f"FAILED: unknown --source value {requested_source!r}; valid choices: auto, {valid}",
            file=sys.stderr,
        )
        return 2

    last_error: str | None = None
    unknown_signer: str | None = None
    held_lists = _held_key_lists()
    for _slug, name, url in candidates:
        print(f"trying {name} ({url})...", file=sys.stderr)
        try:
            raw = _fetch_manifest_bytes(url)
        except Exception as exc:  # network or HTTP failure
            last_error = f"{name}: fetch failed: {exc}"
            print(f"  fetch failed: {exc}", file=sys.stderr)
            continue
        try:
            payload = strict_json.loads(raw.decode("utf-8"))
        except Exception as exc:
            last_error = f"{name}: invalid JSON: {exc}"
            print(f"  invalid JSON: {exc}", file=sys.stderr)
            continue
        try:
            key_count = _validate_manifest_payload(payload)
            signers = _verify_public_key_manifest_signature(payload, source=url)
        except ValueError as exc:
            last_error = f"{name}: invalid manifest: {exc}"
            unknown_signer = _unknown_key_list_signer(payload) or unknown_signer
            print(f"  invalid manifest: {exc}", file=sys.stderr)
            continue
        refused = _refused_key_list_reason(held_lists, payload, signers)
        if refused is not None:
            last_error = f"{name}: refused, {refused}"
            print(f"  refused, {refused}", file=sys.stderr)
            continue

        try:
            CACHED_TRUST_ROOT_PATH.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = CACHED_TRUST_ROOT_PATH.with_suffix(".json.tmp")
            tmp_path.write_text(
                json.dumps(payload, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            tmp_path.replace(CACHED_TRUST_ROOT_PATH)
        except OSError as exc:
            print(f"FAILED: could not write cache: {exc}", file=sys.stderr)
            return 1

        print(f"refreshed from {name}")
        print(f"  cache:     {CACHED_TRUST_ROOT_PATH}")
        print(f"  key count: {key_count}")
        generated_at = payload.get("generated_at") if isinstance(payload, dict) else None
        if isinstance(generated_at, str):
            print(f"  generated: {generated_at}")
        return 0

    print(
        "FAILED: no channel returned a valid manifest"
        + (f" (last error: {last_error})" if last_error else "")
        + ". The key list you had is unchanged.",
        file=sys.stderr,
    )
    if unknown_signer is not None:
        print(
            f"The list is signed by key {unknown_signer}, which keel-verifier "
            f"{verifier_version()} does not know. That happens after Keel rotates its "
            "signing key, and refresh-keys cannot check a new key by itself. Install the new "
            "release, which carries it: pip install --upgrade keel-verifier. If the newest "
            "release does not know the key either, do not trust the list.",
            file=sys.stderr,
        )
    return 1


def _human_report_session(
    input_path: str | None,
    *,
    trust_root_source: str | None = None,
) -> dict[str, Any]:
    """Session values for the human report, computed at the call site.

    Deliberately kept out of the pure renderer: wall-clock time and the input
    digest are environment reads, not properties of the verification model.
    """
    session: dict[str, Any] = {
        "verifier_version": verifier_version(),
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }
    if trust_root_source:
        session["trust_root_source"] = trust_root_source
        session["trust_root_source_kind"] = (
            "cached"
            if trust_root_source == str(CACHED_TRUST_ROOT_PATH)
            else "explicit_or_bundled"
        )
    if input_path:
        try:
            digest = hashlib.sha256(Path(input_path).read_bytes()).hexdigest()
            session["input_digest"] = f"sha256:{digest}"
        except OSError:
            pass
    return session


def cmd_export(args: argparse.Namespace) -> int:
    with _key_source_options(args):
        return _cmd_export(args)


def _cmd_export(args: argparse.Namespace) -> int:
    if getattr(args, "as_json", False):
        report = verify_export_structured(args)
        if (
            report.ok
            and "artifact_ref" not in report.artifact
            and not getattr(args, "core_only", False)
        ):
            _emit_legacy_artifact_ref_warning_once()
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
        return report.exit_code

    if _ledger_requested(args) or not getattr(args, "as_raw", False):
        report = verify_export_structured(args)
        if _ledger_requested(args) and report.error:
            print(report.error, file=sys.stderr)
        if (
            report.ok
            and "artifact_ref" not in report.artifact
            and not getattr(args, "core_only", False)
        ):
            _emit_legacy_artifact_ref_warning_once()
        print(
            render_human(
                report.to_dict(),
                session=_human_report_session(
                    args.export_file,
                    trust_root_source=_key_manifest_source_for_args(args),
                ),
                details=bool(getattr(args, "details", False)),
            )
        )
        return report.exit_code

    # --raw changes the layout, not what must hold: the verdict is the one the
    # other two modes give, and nothing is printed as verified before it is known.
    raw_result, raw_stdout, raw_stderr = _captured_check(_cmd_export_raw, args)
    checked = verify_export_structured(args)
    if checked.ok and raw_result == 0:
        sys.stdout.write(raw_stdout)
        sys.stderr.write(raw_stderr)
        for diagnostic in checked.diagnostics or []:
            if diagnostic.startswith(_RAW_NOTICES):
                print(f"WARNING: {diagnostic}", file=sys.stderr)
        return 0
    details = [
        re.sub(r"\bVERIFIED\b", "passed", line)
        for line in raw_stdout.splitlines()
        if line != "VERIFIED"
    ]
    verdict = "INCOMPLETE" if checked.exit_code == EXIT_NOT_PROVEN and not raw_result else "FAILED"
    if details:
        print("\n".join([verdict, *details]))
    sys.stderr.write(raw_stderr)
    if "FAILED:" not in raw_stderr:
        failed = next(
            (
                claim
                for claim in checked.claims
                if claim.aggregate_verdict == verdict_value("disproved")
            ),
            None,
        ) or next(
            (
                claim
                for claim in checked.claims
                if claim.required and claim.aggregate_verdict != verdict_value("supported")
            ),
            None,
        )
        reason = (failed.reason_code if failed is not None else None) or "VERIFICATION_FAILED"
        message = checked.error or "not verified"
        print(
            f"{verdict}: {message}" if message.startswith(reason) else f"{verdict}: {reason}: {message}",
            file=sys.stderr,
        )
    return raw_result or checked.exit_code or 1


_RAW_NOTICES = (
    "UNLISTED_CLAIM",
    "EVIDENCE_BUNDLE_PROFILE_NOT_ADJUDICATED",
)


def _raw_requested_checks(args: argparse.Namespace, document: Any) -> int:
    """Print and judge ``--walk-events`` and ``--verify-closure`` in ``--raw`` layout."""
    if not _chain_checks_requested(args):
        return 0
    chain = _run_requested_chain_checks(document, args)
    sys.stdout.write(chain.output)
    if chain.error is not None:
        print(f"FAILED: {chain.error}", file=sys.stderr)
        return 1
    return 0


def _cmd_export_raw(args: argparse.Namespace) -> int:
    """The ``--raw`` layout. ``_cmd_export`` decides whether any of it is shown as verified."""
    export_path = Path(args.export_file)
    manifest_arg = getattr(args, "manifest", None)
    manifest_path = Path(manifest_arg) if manifest_arg else None

    if not export_path.exists():
        print(f"FAILED: Export file not found: {export_path}", file=sys.stderr)
        return 1
    if export_path.is_dir() or (manifest_path is not None and manifest_path.is_dir()):
        print("FAILED: input could not be read: it is a directory", file=sys.stderr)
        return 1
    if manifest_path is None:
        try:
            bundle = strict_json.loads(export_path.read_bytes(), allow_nan=False)
        except Exception as exc:
            print(
                "FAILED: manifest is required for legacy split-file export input; "
                f"single-file bundle JSON parse failed: {exc}",
                file=sys.stderr,
            )
            return 1
        if (
            (
                isinstance(bundle, dict)
                and isinstance(bundle.get("body"), dict)
                and str(bundle["body"].get("profile", "")).startswith("keel.permit_exact/")
            )
            or getattr(args, "core_only", False)
            or getattr(args, "openings", None)
            or getattr(args, "customer_profile", None) is not None
            or getattr(args, "okta_records", None) is not None
        ):
            checked = verify_export_structured(args)
            if not checked.ok or getattr(args, "core_only", False):
                if checked.ok:
                    print("VERIFIED")
                    print(
                        "  Checks:       "
                        + ", ".join(claim.reason_code for claim in checked.claims)
                    )
                else:
                    reason = checked.artifact.get("reason_code") or "VERIFICATION_FAILED"
                    print(f"FAILED: {reason}: {checked.error}", file=sys.stderr)
                return checked.exit_code
        if not _is_self_attesting_bundle(bundle):
            print(
                "FAILED: manifest is required for legacy split-file export input; "
                "input is not keel.evidence_bundle/v1",
                file=sys.stderr,
            )
            return 1
        (
            ok,
            error,
            body,
            claims,
            diagnostics,
            bundle_context,
        ) = _verify_self_attesting_bundle_payload(
            bundle,
            signer_trust=_bundle_signer_trust_for_args(args),
            artifact_id=export_path.name,
            check_tsa=True,
        )
        for diagnostic in diagnostics:
            print(diagnostic, file=sys.stderr)
        if not ok:
            print(f"FAILED: {error}", file=sys.stderr)
            return 1
        envelope = bundle["signature_envelope"]
        artifact_ref = body.get("artifact_ref") if isinstance(body, dict) else {}
        print("VERIFIED")
        print(f"  Bundle:       {export_path.name}")
        print(f"  Schema:       {bundle.get('schema_version')}")
        print(f"  Body schema:  {body.get('schema') if isinstance(body, dict) else None}")
        print(
            f"  Artifact ref: {artifact_ref.get('urn') if isinstance(artifact_ref, dict) else None}"
        )
        print(f"  Content hash: {envelope.get('content_hash')}")
        print(f"  Public key:   {envelope.get('public_key')}")
        print(f"  Key id:       {envelope.get('public_key_id')}")
        if bundle_context is not None:
            print(f"  Trust source: {bundle_context.signer_trust_source}")
        print(f"  Checks:       {', '.join(claim.reason_code for claim in claims)}")
        return _raw_requested_checks(args, body)
    if not manifest_path.exists():
        print(f"FAILED: Manifest file not found: {manifest_path}", file=sys.stderr)
        return 1
    _warn_legacy_split_export()

    try:
        manifest = strict_json.loads(manifest_path.read_bytes(), allow_nan=False)
    except ValueError as exc:
        print(f"FAILED: manifest is not valid JSON: {exc}", file=sys.stderr)
        return 1
    if not isinstance(manifest, dict):
        print("FAILED: manifest top-level JSON must be an object", file=sys.stderr)
        return 1
    export_data = export_path.read_bytes()
    try:
        artifact_ref = _artifact_ref_from_export_data(export_data)
    except Exception as exc:
        print(f"FAILED: artifact_ref is invalid: {exc}", file=sys.stderr)
        return 1

    expected = manifest.get("content_hash")
    actual = _content_hash(export_data)
    if expected != actual:
        print(
            f"FAILED: Content hash mismatch.\n  Expected: {expected}\n  Actual:   {actual}",
            file=sys.stderr,
        )
        return 1

    sig = manifest.get("signature")
    embedded_pub = manifest.get("public_key")
    artifact_key_id = manifest.get("key_id") if isinstance(manifest.get("key_id"), str) else None

    if not sig:
        if not getattr(args, "allow_unsigned", False):
            print(
                "FAILED: Export manifest is unsigned (no signature in manifest).",
                file=sys.stderr,
            )
            return 1
        print(
            "WARNING: Export manifest is unsigned (no signature in manifest).",
            file=sys.stderr,
        )
        print(f"Content hash verified: {actual}")
        return _raw_requested_checks(args, _json_or_none(export_data))

    signing_time = _parse_iso_or_none(manifest.get("signed_at"))

    trusted_pub, trust_source, err = _resolve_trust_key(
        artifact_pub=embedded_pub if isinstance(embedded_pub, str) else None,
        artifact_key_id=artifact_key_id,
        purpose="export_signing",
        expected_public_key=args.expected_public_key,
        public_key_url=None,  # export mode does not support single-key URL
        key_manifest_source=_key_manifest_source_for_args(args),
        signing_time=signing_time,
    )
    if err is not None or trusted_pub is None:
        print(f"FAILED: {err}", file=sys.stderr)
        return 1

    if isinstance(embedded_pub, str) and embedded_pub != trusted_pub:
        print(
            "FAILED: Manifest public_key does not match trusted key.\n"
            f"  Trusted:  {trusted_pub}\n"
            f"  In file:  {embedded_pub}",
            file=sys.stderr,
        )
        return 1

    problem = _digest_signature_problem(
        manifest,
        name=_signature_message.COMPLIANCE_EXPORT,
        digest=expected,
        public_key=trusted_pub,
        signature=sig,
        signed_at=_export_signed_date(export_data, manifest),
    )
    if problem is not None:
        print(f"FAILED: {problem.text('Signature verification failed.')}", file=sys.stderr)
        return 1

    details = _export_signed_details(export_data, manifest, trusted_pub=trusted_pub)
    if details.failed or (
        details.status == "unauthenticated" and getattr(args, "require_signed_details", False)
    ):
        print(f"FAILED: {details.reason_code}: {details.message}", file=sys.stderr)
        return 1
    if details.status == "authenticated":
        manifest = signed_manifest_view(manifest)

    if artifact_ref is None:
        _emit_legacy_artifact_ref_warning_once()

    if details.status == "authenticated":
        print("VERIFIED")
    else:
        print("VERIFIED (contents only; manifest details not authenticated)")
        print(f"  Manifest:     {details.message}")
    print(f"  Export:       {export_path.name}")
    print(f"  Content hash: {expected}")
    print(f"  Signature:    {sig[:40]}...")
    print(f"  Public key:   {trusted_pub}")
    print(f"  Key id:       {artifact_key_id or _public_key_fingerprint(trusted_pub)}")
    print(f"  Trust source: {trust_source}")
    if artifact_ref is not None:
        print(f"  Artifact URN: {artifact_ref.urn}")
        print(f"  Artifact type:{artifact_ref.type:>23}")
    if _scope_export_declaration_present(export_data):
        scope_claims = _adjudicate_export_scope_faithfulness_v1(
            export_data=export_data,
            manifest=manifest,
            manifest_path=manifest_path,
            key_manifest_source=_key_manifest_source_for_args(args),
            semantics_dispatch=_legacy_dispatch(),
            explicit_sidecar=getattr(args, "sidecar", None),
            explicit_checkpoint=getattr(args, "checkpoint", None),
        )
        unsupported_scope = [
            claim for claim in scope_claims if claim.aggregate_verdict != verdict_value("supported")
        ]
        if unsupported_scope:
            first = unsupported_scope[0]
            print(
                f"FAILED: {first.reason_code}: {first.message}",
                file=sys.stderr,
            )
            return 1
        print("  Scope:        scope-faithful slice verified")
    workflow_result = _verify_export_workflow_extensions(
        export_data=export_data,
        export_path=export_path,
        manifest_path=manifest_path,
        manifest=manifest,
        args=args,
    )
    if workflow_result:
        return workflow_result
    requested_result = _raw_requested_checks(args, _json_or_none(export_data))
    if requested_result != 0:
        return requested_result
    if export_data.lstrip().startswith(b"{"):
        try:
            native_document = _load_export_json_document(export_data)
        except Exception:
            native_document = None
        if is_native_action_pack_document(native_document):
            native_artifact: dict[str, Any] = {}
            native_failure = _adjudicate_native_action_pack_export(
                export_document=native_document,
                artifact=native_artifact,
                claims=[],
                diagnostics=[],
                args=args,
            )
            if native_failure is not None:
                print(f"FAILED: {native_failure}", file=sys.stderr)
                return 1
            native = native_artifact["native_action"]
            print(
                "  Native action: supported (level ceiling "
                f"{native['level_ceiling']}; action_binding_hash "
                f"{native['action_binding_hash']})"
            )
    return 0


def cmd_checkpoint(args: argparse.Namespace) -> int:
    with _key_source_options(args):
        return _cmd_checkpoint(args)


def _cmd_checkpoint(args: argparse.Namespace) -> int:
    result = _resolve_and_verify_checkpoint(
        args.checkpoint_file,
        expected_public_key=args.expected_public_key,
        public_key_url=args.public_key_url,
        key_manifest=_key_manifest_source_for_args(args),
        self_attested=getattr(args, "self_attested", False),
        check_tsa=True,
        require_signed_details=getattr(args, "require_signed_details", False),
    )
    if getattr(args, "tsa_ca_bundle", None):
        body = _load_checkpoint_body_for_tsa_trust(args.checkpoint_file)
        raw_receipts = _checkpoint_tsa_receipts(body) if body is not None else []
        content_hash_hex = (
            result.composite_hash.removeprefix("sha256:")
            if isinstance(result.composite_hash, str)
            and result.composite_hash.startswith("sha256:")
            else None
        )
        result.tsa_trust = _build_tsa_trust_report(
            raw_receipts,
            content_hash_hex,
            ca_bundle_path=args.tsa_ca_bundle,
        )
        if isinstance(result.tsa_trust.get("receipts"), list) and result.tsa_trust["receipts"]:
            existing_tsa_chain_claim = next(
                (claim for claim in result.claims if claim.name == "checkpoint.tsa_chain.v1"),
                None,
            )
            replacement_tsa_chain_claim = _checkpoint_tsa_chain_claim(
                result.tsa_trust,
                required=(
                    existing_tsa_chain_claim.required
                    if existing_tsa_chain_claim is not None
                    else False
                ),
            )
            result.claims = [
                claim for claim in result.claims if claim.name != "checkpoint.tsa_chain.v1"
            ]
            result.claims.append(replacement_tsa_chain_claim)
            if str(result.error or "").startswith(CHECKPOINT_TSA_CHAIN_FAILED):
                # That was the result against the pinned authorities; the
                # caller asked for this CA bundle instead.
                result.ok, result.error, result.exit_code = True, None, 0
            _fail_on_disproved_tsa_chain(result)
            if (
                replacement_tsa_chain_claim.required
                and replacement_tsa_chain_claim.aggregate_verdict != verdict_value("supported")
            ):
                result.ok = False
                result.error = "required claims not supported: checkpoint.tsa_chain.v1"
                result.exit_code = 1
    _apply_tsa_time_status(result)
    if result.tsa_trust:
        result.tsa_chain_validation = str(
            result.tsa_trust.get("tsa_chain_validation") or TSA_CHAIN_NOT_VALIDATED
        )
    if getattr(args, "require_tsa_chain", False) and not _tsa_chain_is_validated(result.tsa_trust):
        result.ok = False
        result.error = "checkpoint TSA chain validation is required but not validated"
        result.exit_code = 1
    else:
        result.exit_code = 1 if not result.ok else 0
        result = _settle_checkpoint_result(result)
    if getattr(args, "as_report", False) and not getattr(args, "as_json", False):
        payload = result.to_dict()
        payload.setdefault("artifact", {}).setdefault("kind", "checkpoint")
        print(
            render_human(
                payload,
                session=_human_report_session(args.checkpoint_file),
            )
        )
        return result.exit_code
    if getattr(args, "as_json", False):
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
        return result.exit_code
    if result.exit_code == 1:
        print(f"FAILED: {result.error}", file=sys.stderr)
        return result.exit_code

    unsigned = "" if result.details_authenticated else " (not signed)"
    if not result.ok:
        print(f"INCOMPLETE\n  Not proven:   {result.error}")
    else:
        print("VERIFIED" + _checkpoint_headline_note(result))
    print(f"  Checkpoint:   {result.checkpoint_id}{unsigned}")
    print(f"  Computed at:  {result.computed_at}{unsigned}")
    print(f"  Composite:    {result.composite_hash}")
    print(f"  Public key:   {result.public_key}")
    print(f"  Key id:       {result.key_id}")
    print(f"  Trust source: {result.trust_source}")
    print(f"  Chain heads:  {result.chain_heads_count} scope(s)")

    if result.tsa_receipts:
        chains = result.tsa_trust.get("receipts") or []
        for index, receipt in enumerate(result.tsa_receipts, start=1):
            chain = chains[index - 1] if index <= len(chains) else {}
            label = receipt.get("provider") or receipt.get("url") or f"receipt {index}"
            if receipt.get("imprint_verified") is True:
                validated = receipt.get("time_verified") is True
                print(
                    f"  TSA[{index}]:      {'OK' if validated else 'HASH MATCHES'} "
                    f"({label}: {receipt.get('reason')})"
                )
                print(
                    "    Authority:  "
                    + (
                        "validated"
                        if validated
                        else f"NOT VALIDATED ({chain.get('reason_code') or 'not checked'})"
                    )
                )
                print(
                    f"    Token time: {chain.get('gen_time')}"
                    + ("" if validated else " (authority not validated)")
                )
                print(f"    URL:        {receipt.get('url')} (not signed)")
                # No checkpoint signature covers these two.
                print(f"    Requested:  {receipt.get('requested_at')} (not signed)")
            elif receipt.get("checked") is False:
                print(f"  TSA[{index}]:      present (skipped)")
            else:
                print(
                    f"  TSA[{index}]:      FAILED ({label}: {receipt.get('reason')})",
                    file=sys.stderr,
                )
                return 1
    elif result.tsa_present:
        print("  TSA:          present but receipt_b64 missing - skipped")

    if getattr(args, "tsa_ca_bundle", None):
        _print_tsa_trust_human(result.tsa_trust)

    return result.exit_code


# ─── CLI plumbing ──────────────────────────────────────────────────


def _add_key_manifest_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--key-manifest",
        help=(
            "Local path to a signed Keel public key manifest JSON file. Its signer "
            "must be pinned by the bundled trust root or by --trust-root; an unsigned "
            "list is refused. Defaults to the bundled production trust root."
        ),
    )
    p.add_argument(
        "--key-manifest-url",
        help=f"URL to fetch the key manifest from (canonical: {KEELAPI_COMPLIANCE_KEYS_URL}).",
    )
    p.add_argument(
        "--trust-root",
        metavar="FILE",
        help=(
            "Key list that replaces the bundled Keel trust root for this run. It is "
            "used as given, so obtain it from Keel yourself and never from the "
            "evidence. With --key-manifest it pins that list's signer; alone it is "
            "the key source. For a non-production Keel instance."
        ),
    )


def _add_unauthenticated_key_list_arg(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--unauthenticated-key-list",
        metavar="FILE",
        help=(
            "DEBUGGING ONLY. Check the signatures against a key list that nothing "
            "vouches for, such as an unsigned one from inside the pack. Anyone can "
            "make such a list, so the result is never VERIFIED and the exit code is "
            "never 0."
        ),
    )


def _check_key_source_flags(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Refuse a key option that another option would silently switch off."""

    unauthenticated = getattr(args, "unauthenticated_key_list", None)
    others = {
        "--expected-public-key/--public-key": getattr(args, "expected_public_key", None)
        or getattr(args, "public_key", None),
        "--public-key-url": getattr(args, "public_key_url", None),
        "--self-attested": getattr(args, "self_attested", False),
    }
    if getattr(args, "trust_root", None):
        clash = [flag for flag, value in others.items() if value]
        if clash:
            parser.error(f"--trust-root has no effect with {', '.join(clash)}; pass only one")
    if unauthenticated:
        others["--key-manifest"] = getattr(args, "key_manifest", None)
        others["--key-manifest-url"] = getattr(args, "key_manifest_url", None)
        others["--trust-root"] = getattr(args, "trust_root", None)
        clash = [flag for flag, value in others.items() if value]
        if clash:
            parser.error(
                f"--unauthenticated-key-list cannot be combined with {', '.join(clash)}"
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Standalone verifier for Keel trust artifacts.",
        epilog=(
            "Export mode can also walk bundled governance chain entries with "
            "--walk-events and verify permit closure records with --verify-closure."
        ),
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_export = sub.add_parser("export", help="Verify a signed compliance export.")
    p_export.add_argument("--export-file", required=True)
    p_export.add_argument("--manifest", required=True)
    p_export.add_argument("--json", action="store_true", dest="as_json")
    p_export.add_argument(
        "--raw",
        action="store_true",
        dest="as_raw",
        help="Render the legacy technical verifier output instead of the AI Permit report.",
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
            "Check a legacy unsigned manifest's content hash instead of refusing it. "
            "Nothing shows who made it, so the result is INCOMPLETE and exits 2."
        ),
    )
    p_export.add_argument(
        "--expected-public-key",
        help="ed25519:<base64> public key the export must be signed with.",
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
    _add_key_manifest_args(p_export)
    _add_unauthenticated_key_list_arg(p_export)
    p_export.set_defaults(func=cmd_export)

    p_cp = sub.add_parser("checkpoint", help="Verify an integrity checkpoint JSON file.")
    p_cp.add_argument("--checkpoint-file", required=True)
    p_cp.add_argument("--json", action="store_true", dest="as_json")
    p_cp.add_argument(
        "--expected-public-key",
        help="ed25519:<base64> public key the checkpoint must be signed with.",
    )
    p_cp.add_argument(
        "--public-key-url",
        help=(
            "URL to fetch the trust-root public key (e.g. .../v1/integrity/checkpoint-public-key)."
        ),
    )
    _add_key_manifest_args(p_cp)
    _add_unauthenticated_key_list_arg(p_cp)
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
    p_cp.set_defaults(func=cmd_checkpoint)

    args = parser.parse_args(argv)
    _check_key_source_flags(parser, args)
    return args.func(args)
