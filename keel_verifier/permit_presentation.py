"""Non-authorizing Permit-to-X title and evidence presentation.

Nothing in this module is imported by adjudication code.  It consumes a
completed report plus already-verified signed semantic facts and may only
change labels, ordering, and explanatory text.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
from importlib import resources
from typing import Any

import rfc8785


def _load(name: str) -> tuple[dict[str, Any], bytes]:
    resource = resources.files("keel_verifier").joinpath(f"data/permit_to_x/{name}")
    raw = resource.read_bytes()
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"Permit presentation artifact {name} is not an object")
    return value, raw


# Every semantic binding embeds the selector registry version it was matched
# against, so a permit must always be resolved against that exact registry — not
# whichever one happens to be current. Loading a single hardcoded file meant
# publishing a new registry silently retitled the entire back catalogue to
# "specific title unavailable".
#
# Vendored versions are byte-identical copies of keel-permit, so a version that
# was valid at issuance stays resolvable for the life of the record. Unknown
# versions are not guessed at: they fall through to the historical fallback,
# which is the honest answer for a permit issued under a registry this build has
# never seen.
_SEMANTIC_REGISTRY_BY_VERSION = {
    "keel.semantic_selector_registry.v1": "semantic_registry/v1.json",
    "keel.semantic_selector_registry.v2": "semantic_registry/v2.json",
    "keel.semantic_selector_registry.v3": "semantic_registry/v3.json",
    "keel.semantic_selector_registry.v4": "semantic_registry/v4.json",
    "keel.semantic_selector_registry.v5": "semantic_registry/v5.json",
    "keel.semantic_selector_registry.v6": "semantic_registry/v6.json",
    "keel.semantic_selector_registry.v7": "semantic_registry/v7.json",
    "keel.semantic_selector_registry.v8": "semantic_registry/v8.json",
    "keel.semantic_selector_registry.v9": "semantic_registry/v9.json",
    "keel.semantic_selector_registry.v10": "semantic_registry/v10.json",
    "keel.semantic_selector_registry.v11": "semantic_registry/v11.json",
    "keel.semantic_selector_registry.v12": "semantic_registry/v12.json",
    "keel.semantic_selector_registry.v13": "semantic_registry/v13.json",
    "keel.semantic_selector_registry.v14": "semantic_registry/v14.json",
    "keel.semantic_selector_registry.v15": "semantic_registry/v15.json",
    "keel.semantic_selector_registry.v16": "semantic_registry/v16.json",
    "keel.semantic_selector_registry.v17": "semantic_registry/v17.json",
    "keel.semantic_selector_registry.v18": "semantic_registry/v18.json",
    "keel.semantic_selector_registry.v19": "semantic_registry/v19.json",
    "keel.semantic_selector_registry.v20": "semantic_registry/v20.json",
    "keel.semantic_selector_registry.v21": "semantic_registry/v21.json",
    "keel.semantic_selector_registry.v22": "semantic_registry/v22.json",
    "keel.semantic_selector_registry.v23": "semantic_registry/v23.json",
    "keel.semantic_selector_registry.v24": "semantic_registry/v24.json",
    "keel.semantic_selector_registry.v25": "semantic_registry/v25.json",
    "keel.semantic_selector_registry.v26": "semantic_registry/v26.json",
    "keel.semantic_selector_registry.v27": "semantic_registry/v27.json",
}

# Registry used for permits carrying no version at all (pre-versioning records).
_DEFAULT_SEMANTIC_REGISTRY = "semantic_registry/v1.json"

_PRESENTATION_REGISTRIES = (
    "presentation_registry/v28.json",
    "presentation_registry/v27.json",
    "presentation_registry/v25.json",
    "presentation_registry/v24.json",
    "presentation_registry/v23.json",
    "presentation_registry/v22.json",
    "presentation_registry/v21.json",
    "presentation_registry/v20.json",
    "presentation_registry/v19.json",
    "presentation_registry/v18.json",
    "presentation_registry/v17.json",
    "presentation_registry/v16.json",
    "presentation_registry/v15.json",
    "presentation_registry/v14.json",
    "presentation_registry/v13.json",
    "presentation_registry/v12.json",
    "presentation_registry/v11.json",
    "presentation_registry/v10.json",
    "presentation_registry/v9.json",
    "presentation_registry/v8.json",
    "presentation_registry/v7.json",
    "presentation_registry/v6.json",
    "presentation_registry/v5.json",
    "presentation_registry/v4.json",
    "presentation_registry/v3.json",
    "presentation_registry/v2.json",
    "presentation_registry/v1.json",
)

# Current canonical identity registry.  Titles, definitions and evidence
# sections in v24 equal the v22 values; only the acronyms differ (an explicit
# AI-PT acronym for every canonical Permit-to title, keeping v22's three).
# v24 supersedes v23, which used an AI-P2 prefix: both name selector registry
# v22, so the newest-first scan below reaches v24 first and v23 stays vendored
# only so its published bytes remain reproducible.
_CANONICAL_IDENTITY_REGISTRY = "presentation_registry/v24.json"

# v22 published three profiles as public identity aliases that apply across the
# back catalogue.  That set is fixed: v24 adds acronyms for current Permits but
# does not move other historical Permits off the registry they resolved under.
_IDENTITY_ALIAS_REGISTRY = "presentation_registry/v22.json"

# Additive registries, mapped to the registry they extend.  v25 keeps every
# v24 profile unchanged and adds profiles for the three synthetic Aidbox
# semantics of selector registry v23, which v24 does not title.  Permit
# bindings carry no presentation registry version, only the presentation
# profile id the issuer pinned, so the profile id decides: an additive
# registry reaches a Permit only when that Permit was issued under the
# additive registry's own selector registry AND names a (semantic, profile)
# pair the base registry does not.  Every pair v24 names therefore keeps
# resolving exactly as before (same registry version, digest and title), and
# a v24-era Aidbox Permit, which carries no profile id, stays generic.  Only a
# Permit whose issuer pinned one of v25's new profile ids reaches v25.
_ADDITIVE_PRESENTATION_REGISTRIES = {
    "presentation_registry/v25.json": "presentation_registry/v24.json",
}

# Selector-exclusive registries, mapped to the only selector registry whose
# Permits they may reach.  v27 keeps every v26 profile byte-for-byte and adds
# one profile per live-capable v2 exact action (keel-permit
# spec/live-environment-exact-contracts-v2.md).  keel-permit scopes it to
# selector registry v25, which selects the v2 semantics in place of their v1
# predecessors, so a Permit issued under any other selector registry never
# reaches it and resolves exactly as before (same registry version, digest and
# title).  A selector-v25 Permit resolves through v27 for every pair v27
# names, unless the pair is a v22 cross-history alias (those keep resolving
# through the canonical identity registry, as for every other selector).
# v26 is not in the scan: it names selector v23 like v25 and is used only by
# the evidence-contract renderer below.
#
# v28 keeps every v27 profile byte-for-byte and adds Generate Text v2
# (``permit_to_generate_text.r3``), scoped to selector registry v26, which is
# v25 with the Generate Text v1 selector replaced by v2.  Same title and
# acronym (AI-PTGT); v2 needs no certified adapter.
_SELECTOR_EXCLUSIVE_PRESENTATION_REGISTRIES = {
    "presentation_registry/v28.json": "keel.semantic_selector_registry.v26",
    "presentation_registry/v27.json": "keel.semantic_selector_registry.v25",
}
_LIVE_CAPABLE_SELECTOR_REGISTRY = "keel.semantic_selector_registry.v25"
_GENERATE_TEXT_V2_SELECTOR_REGISTRY = "keel.semantic_selector_registry.v26"


def _load_semantic_registry_for(
    binding: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], bytes] | None:
    """Load the registry this binding was issued under, or None if unknown."""

    version = None
    if isinstance(binding, Mapping):
        version = binding.get("selector_registry_version")
    if version is None:
        return _load(_DEFAULT_SEMANTIC_REGISTRY)
    name = _SEMANTIC_REGISTRY_BY_VERSION.get(str(version))
    if name is None:
        return None
    return _load(name)


def _digest(value: Any) -> str:
    return f"sha256:{hashlib.sha256(rfc8785.dumps(value)).hexdigest()}"


def _raw_digest(raw: bytes) -> str:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def load_permit_presentation_registry() -> dict[str, Any]:
    """Return a defensive copy of the non-trust-input presentation registry."""

    registry, _raw = _load(_CANONICAL_IDENTITY_REGISTRY)
    return json.loads(json.dumps(registry))


def _names_profile(
    registry: Mapping[str, Any],
    semantic_id: Any,
    profile_id: Any,
) -> bool:
    profiles = registry.get("profiles")
    return isinstance(profiles, list) and any(
        isinstance(profile, Mapping)
        and profile.get("semantic_id") == semantic_id
        and profile.get("presentation_profile_id") == profile_id
        for profile in profiles
    )


def _presentation_registry_for(
    semantic_binding: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], bytes]:
    """Select the newest bundled registry that exactly names the signed profile.

    Presentation registry v3 intentionally renamed the refund profile.  The
    The signed non-authorizing profile identifier remains the historical
    discriminator.  v22 adds a narrow exception: profiles carrying an explicit
    canonical acronym are public identity aliases, so their registry-defined
    acronym/title are used after the original selector bytes verify.  This does
    not change authorization or permit claim adjudication.  v24 is the current
    canonical identity registry: it carries an explicit AI-PT acronym for every
    canonical Permit-to title, with titles and definitions unchanged from v22
    (it supersedes v23, which used an AI-P2 prefix).
    The cross-history alias set stays the three profiles v22 published; other
    historical Permits keep resolving through the registry they were issued
    under.  v25 is additive (see ``_ADDITIVE_PRESENTATION_REGISTRIES``): it is
    reached only by a selector-v23 Permit naming one of the Aidbox profiles
    v24 does not have.  v27 is selector-exclusive (see
    ``_SELECTOR_EXCLUSIVE_PRESENTATION_REGISTRIES``): only a selector-v25
    Permit reaches it.
    """

    semantic_id = (
        semantic_binding.get("semantic_id")
        if isinstance(semantic_binding, Mapping)
        else None
    )
    profile_id = (
        semantic_binding.get("non_authorizing_presentation_profile_id")
        if isinstance(semantic_binding, Mapping)
        else None
    )
    selector_version = (
        semantic_binding.get("selector_registry_version")
        if isinstance(semantic_binding, Mapping)
        else None
    )
    alias_registry, _alias_raw = _load(_IDENTITY_ALIAS_REGISTRY)
    alias_profiles = alias_registry.get("profiles")
    if isinstance(alias_profiles, list) and any(
        isinstance(profile, Mapping)
        and profile.get("semantic_id") == semantic_id
        and profile.get("presentation_profile_id") == profile_id
        and isinstance(profile.get("acronym"), str)
        and bool(str(profile.get("acronym")).strip())
        for profile in alias_profiles
    ):
        return _load(_CANONICAL_IDENTITY_REGISTRY)

    for name in _PRESENTATION_REGISTRIES:
        registry, raw = _load(name)
        base_name = _ADDITIVE_PRESENTATION_REGISTRIES.get(name)
        if base_name is not None and (
            registry.get("semantic_registry_version") != selector_version
            or _names_profile(_load(base_name)[0], semantic_id, profile_id)
        ):
            continue
        exclusive_selector = _SELECTOR_EXCLUSIVE_PRESENTATION_REGISTRIES.get(name)
        if exclusive_selector is not None and (
            selector_version != exclusive_selector
            or registry.get("semantic_registry_version") != exclusive_selector
        ):
            continue
        if selector_version in {
            "keel.semantic_selector_registry.v4",
            "keel.semantic_selector_registry.v5",
            "keel.semantic_selector_registry.v6",
            "keel.semantic_selector_registry.v7",
            "keel.semantic_selector_registry.v8",
            "keel.semantic_selector_registry.v9",
            "keel.semantic_selector_registry.v10",
            "keel.semantic_selector_registry.v11",
            "keel.semantic_selector_registry.v12",
            "keel.semantic_selector_registry.v13",
            "keel.semantic_selector_registry.v14",
            "keel.semantic_selector_registry.v15",
            "keel.semantic_selector_registry.v16",
            "keel.semantic_selector_registry.v17",
            "keel.semantic_selector_registry.v18",
            "keel.semantic_selector_registry.v19",
            "keel.semantic_selector_registry.v20",
            "keel.semantic_selector_registry.v21",
            "keel.semantic_selector_registry.v22",
            "keel.semantic_selector_registry.v23",
            "keel.semantic_selector_registry.v24",
            "keel.semantic_selector_registry.v25",
            "keel.semantic_selector_registry.v26",
        }:
            if registry.get("semantic_registry_version") != selector_version:
                continue
        if _names_profile(registry, semantic_id, profile_id):
            return registry, raw
    # Selector v23 preserves every v22 entry byte-for-byte and adds the
    # synthetic Aidbox actions.  Its preserved entries keep their v24 titles.
    # An Aidbox Permit issued under v24 carries no presentation profile id and
    # falls back to the generic title; one whose issuer pinned a v25 profile id
    # was returned from v25 by the scan above.  Selector v24 preserves every
    # v23 entry and adds only the Stripe payout-account change, which has no
    # presentation profile and falls back to the generic title.  Selector v25
    # (live-capable v2 exact actions) resolves only through v27; a pair v27
    # does not name (the v2 payout-account change, or an unpinned profile id)
    # takes v27's generic fallback.
    # Selector v26 resolves only through v28 the same way.
    legacy_name = (
        "presentation_registry/v28.json"
        if selector_version == _GENERATE_TEXT_V2_SELECTOR_REGISTRY
        else "presentation_registry/v27.json"
        if selector_version == _LIVE_CAPABLE_SELECTOR_REGISTRY
        else "presentation_registry/v24.json"
        if selector_version
        in {
            "keel.semantic_selector_registry.v22",
            "keel.semantic_selector_registry.v23",
            "keel.semantic_selector_registry.v24",
        }
        else "presentation_registry/v20.json"
        if selector_version == "keel.semantic_selector_registry.v21"
        else "presentation_registry/v19.json"
        if selector_version == "keel.semantic_selector_registry.v20"
        else "presentation_registry/v18.json"
        if selector_version == "keel.semantic_selector_registry.v19"
        else "presentation_registry/v17.json"
        if selector_version == "keel.semantic_selector_registry.v18"
        else "presentation_registry/v16.json"
        if selector_version == "keel.semantic_selector_registry.v17"
        else "presentation_registry/v15.json"
        if selector_version == "keel.semantic_selector_registry.v16"
        else "presentation_registry/v13.json"
        if selector_version == "keel.semantic_selector_registry.v15"
        else "presentation_registry/v12.json"
        if selector_version == "keel.semantic_selector_registry.v14"
        else "presentation_registry/v11.json"
        if selector_version == "keel.semantic_selector_registry.v13"
        else "presentation_registry/v10.json"
        if selector_version == "keel.semantic_selector_registry.v12"
        else "presentation_registry/v9.json"
        if selector_version == "keel.semantic_selector_registry.v11"
        else "presentation_registry/v8.json"
        if selector_version == "keel.semantic_selector_registry.v10"
        else "presentation_registry/v7.json"
        if selector_version == "keel.semantic_selector_registry.v9"
        else "presentation_registry/v6.json"
        if selector_version == "keel.semantic_selector_registry.v8"
        else "presentation_registry/v5.json"
        if selector_version == "keel.semantic_selector_registry.v7"
        else "presentation_registry/v4.json"
        if selector_version == "keel.semantic_selector_registry.v6"
        else "presentation_registry/v3.json"
        if selector_version == "keel.semantic_selector_registry.v5"
        else "presentation_registry/v2.json"
        if selector_version == "keel.semantic_selector_registry.v4"
        else "presentation_registry/v1.json"
    )
    return _load(legacy_name)


def resolve_permit_presentation(
    semantic_binding: Mapping[str, Any] | None,
    *,
    permit_product: str = "permit",
    semantic_registry: Mapping[str, Any] | None = None,
    presentation_registry: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve a title from trusted signed semantic facts or fail generic.

    The optional registries exist for renderer tests.  They never flow into
    verifier verdicts, claim adjudication, cryptographic checks, or exit codes.
    """

    # Resolve the registry this binding was issued under. An unrecognised
    # version deliberately falls back to the default: the version and digest
    # checks below then fail to match, and the permit lands on the historical
    # fallback rather than borrowing a title from a registry it never saw.
    semantics, semantics_raw = _load_semantic_registry_for(semantic_binding) or _load(
        _DEFAULT_SEMANTIC_REGISTRY
    )
    presentations, presentation_raw = _presentation_registry_for(semantic_binding)
    if semantic_registry is not None:
        semantics = dict(semantic_registry)
    if presentation_registry is not None:
        presentations = dict(presentation_registry)
        presentation_raw = rfc8785.dumps(presentations)
    fallbacks = {
        str(item.get("presentation_profile_id")): dict(item)
        for item in presentations.get("fallback_profiles", [])
        if isinstance(item, Mapping)
    }
    generic = fallbacks.get(
        "generic_ai_permit",
        {
            "presentation_profile_id": "generic_ai_permit",
            "customer_title": "AI Permit",
            "type_definition": "Governed authorization record",
            "evidence_sections": ["record_identity", "authorization"],
        },
    )
    if permit_product == "cost_permit":
        return {
            **generic,
            "presentation_registry_version": presentations.get("version"),
            "presentation_registry_digest": _raw_digest(presentation_raw),
            "resolution": "cost_permit_unchanged",
        }
    if not isinstance(semantic_binding, Mapping):
        return {
            **generic,
            "presentation_registry_version": presentations.get("version"),
            "presentation_registry_digest": _raw_digest(presentation_raw),
            "resolution": "generic_no_signed_semantic",
        }
    if semantic_binding.get("version") not in {
        "keel.permit_semantic_binding.v1",
        "keel.permit_semantic_binding.v2",
    }:
        return {
            **generic,
            "presentation_registry_version": presentations.get("version"),
            "presentation_registry_digest": _raw_digest(presentation_raw),
            "resolution": "generic_unsupported_binding",
        }
    semantic_id = semantic_binding.get("semantic_id")
    entries = [
        dict(entry)
        for entry in semantics.get("entries", [])
        if isinstance(entry, Mapping) and entry.get("semantic_id") == semantic_id
    ]
    if (
        len(entries) != 1
        or semantic_binding.get("selector_registry_version") != semantics.get("version")
        or semantic_binding.get("selector_registry_digest") != _raw_digest(semantics_raw)
        or semantic_binding.get("selector_entry_digest") != _digest(entries[0])
    ):
        historical = fallbacks.get("historical_specific_title_unavailable", generic)
        return {
            **historical,
            "presentation_registry_version": presentations.get("version"),
            "presentation_registry_digest": _raw_digest(presentation_raw),
            "resolution": "historical_or_unavailable_registry",
        }
    entry = entries[0]
    match = entry.get("match") if isinstance(entry.get("match"), Mapping) else {}
    if (
        semantic_binding.get("trusted_source_kind") not in entry.get("trusted_source_kinds", [])
        or semantic_binding.get("chain_role") not in match.get("allowed_chain_roles", [])
        # Surface is an identity constraint only where the registry declares one.
        # v1 pins each semantic to a single governed_surface; v2 drops that,
        # because the surface is derived from (source_kind, action, operation) at
        # issuance and so re-checks what the action and operation checks below
        # already establish. Reading a missing key as an empty allow-list would
        # reject every v2 permit, so the check is skipped rather than defaulted.
        or (
            "required_surfaces" in match
            and semantic_binding.get("governed_surface")
            not in match.get("required_surfaces", [])
        )
        or (
            match.get("action_names")
            and semantic_binding.get("action_name") not in match.get("action_names", [])
        )
        or (
            match.get("operations")
            and semantic_binding.get("operation") not in match.get("operations", [])
        )
    ):
        return {
            **generic,
            "presentation_registry_version": presentations.get("version"),
            "presentation_registry_digest": _raw_digest(presentation_raw),
            "resolution": "generic_semantic_fact_mismatch",
        }
    profiles = [
        dict(profile)
        for profile in presentations.get("profiles", [])
        if isinstance(profile, Mapping)
        and profile.get("semantic_id") == semantic_id
        and profile.get("presentation_profile_id")
        == semantic_binding.get("non_authorizing_presentation_profile_id")
    ]
    if len(profiles) != 1:
        return {
            **generic,
            "presentation_registry_version": presentations.get("version"),
            "presentation_registry_digest": _raw_digest(presentation_raw),
            "resolution": "generic_profile_missing",
        }
    profile = profiles[0]
    if profile.get("release_state") not in {"eligible", "generic_qualified"}:
        return {
            **generic,
            "presentation_registry_version": presentations.get("version"),
            "presentation_registry_digest": _raw_digest(presentation_raw),
            "resolution": "generic_profile_not_released",
        }
    return {
        **profile,
        "presentation_registry_version": presentations.get("version"),
        "presentation_registry_digest": _raw_digest(presentation_raw),
        "resolution": "trusted_signed_semantic",
    }


def render_work_chain_human(
    report: Mapping[str, Any],
    document: Mapping[str, Any],
) -> str:
    """Render the customer-readable Work evidence summary."""

    root = document.get("root") if isinstance(document.get("root"), Mapping) else {}
    profile = resolve_permit_presentation(
        root.get("semantic_binding") if isinstance(root.get("semantic_binding"), Mapping) else None
    )
    package = root.get("work_package") if isinstance(root.get("work_package"), Mapping) else {}
    claims = report.get("claims") if isinstance(report.get("claims"), list) else []
    lines = [
        str(profile.get("customer_title") or "AI Permit"),
        str(profile.get("type_definition") or "Governed authorization record"),
        "",
        f"Declared purpose: {package.get('declared_purpose') or 'Not recorded'}",
        f"Job reference: {package.get('job_reference') or 'Not recorded'}",
        f"Root Permit: {document.get('root_permit_id')}",
        f"Recorded through: {(document.get('declared_cutoff') or {}).get('recorded_through') if isinstance(document.get('declared_cutoff'), Mapping) else None}",
        "",
        "Verification",
    ]
    for claim in claims:
        if not isinstance(claim, Mapping):
            continue
        marker = str(claim.get("verdict") or "unknown").upper()
        lines.append(f"  [{marker}] {claim.get('name')}")
        if claim.get("message"):
            lines.append(f"      {claim['message']}")
    lines.extend(
        [
            "",
            "Evidence scope",
            "  Scope-faithful to Keel-recorded Work populations through the cutoff.",
            "  Comprehensive runtime recording is not asserted.",
            "",
            "Does not establish",
            "  Business job completion, provider success, or financial settlement unless separately evidenced.",
        ]
    )
    return "\n".join(lines)


__all__ = [
    "load_permit_presentation_registry",
    "render_work_chain_human",
    "resolve_permit_presentation",
]


# Decision provenance and mode, shared by the online and offline views (pilot decisions, 17 Dec).
# The verdict wording is the same in both modes; the Mode line and the Decision line's provenance
# say who made the decision.
# Decision-mode wording comes from keel-permit's presentation registry v29 (pinned by digest).
from . import decision_mode as _decision_mode  # noqa: E402

MODE_LABELS = dict(_decision_mode.presentation()["mode_labels"])
DECISION_PROVENANCE = dict(_decision_mode.presentation()["decision_provenance"])
REVOCATION_UNKNOWN = _decision_mode.revocation_unknown()


def render_evidence_contract(
    report: Mapping[str, Any], session: Mapping[str, Any], *, details: bool = False
) -> str:
    """Render authenticated decision fields and checked approvals in the eight-section layout.

    Sections are separated by one blank line. ``details`` adds the exact signed rule as
    indented JSON, every claim with its verdict and reason code, and untruncated
    principal identifiers. The checks and verdicts are the same either way.
    """
    artifact = report["artifact"]
    result = artifact.get("permit_evidence") or {}
    summary = artifact.get("permit") or {}
    binding = summary.get("semantic_binding")
    # v27 = v26 + the live-capable v2 profiles, scoped to selector v25; v28 =
    # v27 + Generate Text v2, scoped to selector v26.  Every other Permit keeps
    # rendering from v26 exactly as before.
    selector_version = (
        binding.get("selector_registry_version") if isinstance(binding, Mapping) else None
    )
    registry, _ = _load(
        "presentation_registry/v28.json"
        if selector_version == _GENERATE_TEXT_V2_SELECTOR_REGISTRY
        else "presentation_registry/v27.json"
        if selector_version == _LIVE_CAPABLE_SELECTOR_REGISTRY
        else "presentation_registry/v26.json"
    )
    presentation = resolve_permit_presentation(binding, presentation_registry=registry)
    sections = set(presentation.get("evidence_sections", []))
    change_fields = presentation.get("change_fields", [])
    verdict = artifact["evidence_verdict"]
    lines = [
        f"{presentation.get('acronym', 'AI-P')} · {presentation['customer_title']}",
        f"{verdict} · {artifact.get('evidence_trust') or 'trust not established'}",
    ]
    decision = result.get("decision") or {}
    facts = summary.get("authorization_facts") or {}
    if not result:
        lines.append("Decision   Signed decision not established.")
        lines.append(f"Mode       {MODE_LABELS['online']}")
        if change_fields:
            lines.append("Change     ✗ Signed change facts not established.")
        if "authorization" in sections:
            lines.append("Policy     ✗ Signed requirements not established.")
        lines.append(f"Finding    {report.get('error') or artifact.get('reason_code')}")
        lines.append("Approval   Verification did not complete.")
        lines.append("Execution  Verification did not complete.")
        lines.append("Integrity  " + str(artifact.get("reason_code") or verdict))
        lines.extend(
            [
                "  Key valid at issuance  unknown",
                "  Key trusted today  unknown",
                f"  Revocation: {REVOCATION_UNKNOWN}",
            ]
        )
    else:
        choice = decision["decision"]
        action = summary.get("authorized_action") or decision.get("action_name")
        lines.append(f"Decision   {choice.upper()} · {action} · {DECISION_PROVENANCE['online']}")
        lines.append(f"Mode       {MODE_LABELS['online']}")
        context = summary.get("decision_context")
        if isinstance(context, Mapping):
            lines.extend(f"  Context  {line}" for line in context.get("statement", []))
        for label, key in (
            ("Permit", "permit_id"),
            ("Account", "account_id"),
            ("Subject", "subject_id"),
            ("Project", "project_id"),
            ("Linked", "parent_permit_id"),
            ("Reviewed Permit", "reviewed_permit_id"),
        ):
            if label in {"Linked", "Reviewed Permit"} and "relationship" not in sections:
                continue
            if decision.get(key):
                lines.append(f"  {label}  {decision[key]}")
        lines.append(f"  Valid  {decision.get('issued_at')} → {decision.get('expires_at')}")
        if "limits" in sections and result.get("max_uses"):
            lines.append(f"  Use limit  {result['max_uses']}")
        if decision.get("is_dry_run"):
            lines.append("  Sandbox / dry run")
        change_lines = []
        for field in change_fields:
            before = facts.get(field.get("observed_before"))
            after = facts.get(field.get("expected_after"))
            transition = type(before) is bool and type(after) is bool
            if transition:
                change_lines.append(
                    f"  {field['label']} · observed before → expected after  "
                    f"{_display_value(before)} → {_display_value(after)}"
                )
            for stage in ("observed_before", "authorized", "expected_after", "observed_after"):
                if transition and stage in {"observed_before", "expected_after"}:
                    continue
                key = field.get(stage)
                if key and key in facts and facts[key] is not None:
                    value = facts[key]
                    if isinstance(value, dict):
                        value = value.get("digest")
                    if value is None:
                        continue
                    if "/" + key in result["opened"]:
                        value = result["opened"]["/" + key]["value"]
                    label = field["label"]
                    display = _display_value(value)
                    if key.endswith("amount_minor") and type(value) is int and facts.get("currency"):
                        display = _display_money(value, facts["currency"])
                        label = label.removesuffix(" (minor units)")
                    change_lines.append(f"  {label} · {stage.replace('_', ' ')}  {display}")
            if field.get("provider_attested_after"):
                # The baseline records Keel's observations. It has no independent
                # asymmetric provider receipt that authenticates an after-value.
                change_lines.append(
                    f"  {field['label']} · provider attested after  not established"
                )
        if change_lines:
            lines.extend(["Change     Attested by Keel", *change_lines])
        elif change_fields:
            lines.append("Change     ✗ No signed change values recorded.")
        if "authorization" in sections:
            lines.append("Policy     Attested by Keel")
            for label, key in (
                ("Name", "policy_name"),
                ("Policy", "policy_id"),
                ("Version", "policy_version"),
                ("Snapshot", "policy_snapshot_hash"),
                ("Rule", "reason"),
            ):
                if decision.get(key) is not None:
                    lines.append(f"  {label}  {_display_value(decision[key])}")
            if decision.get("rule_text") is not None:
                lines.extend(_rule_lines(decision["rule_text"], details=details))
        basis = summary.get("classification_basis")
        if isinstance(basis, Mapping) and basis.get("statements"):
            # keel.mcp_classification_basis.v1: who classified the managed MCP
            # tool, and on whose word. Never "verified" for the tool's effect.
            lines.append("Tool       Attested by Keel")
            lines.extend(f"  {statement}" for statement in basis["statements"])
            for item in basis.get("does_not_establish") or []:
                lines.append(f"  — does not establish: {item}")
        approval = result.get("reviewed_approval") or result
        req = approval.get("requirement")
        standing = summary.get("standing_approval")
        if standing:
            statement = "covered by standing approval · no per-action human review"
            if req is None:
                statement += " · approval requirement: not established for this permit version"
        elif req is None:
            statement = "approval requirement: not established for this permit version"
        elif not isinstance(req, dict) or type(req.get("threshold")) is not int:
            statement = "invalid signed approval requirement"
        elif req["threshold"] == 0:
            statement = "not required by policy"
        else:
            group = req.get("eligible") if isinstance(req.get("eligible"), dict) else {}
            signer = group.get("group") or group.get("principal_id")
            statement = f"{approval['quorum']} of {req['threshold']}"
            if signer:
                statement += " · " + _display_value(signer)
            if group.get("group_name"):
                statement += f" ({_display_value(group['group_name'])})"
        customer = result.get("customer_policy_signature")
        if customer:
            lines.append(
                "  Customer policy signature · "
                + (
                    "Attested by customer · " + customer["key_id"]
                    if customer["status"] == "verified"
                    else customer["status"]
                )
            )
        credential = approval.get("credential_approval")
        approvals = approval.get("approvals", [])
        keel_approval = approval.get("keel_approval")
        if report.get("ok") and keel_approval:
            method = (
                "Keel's operator key" if keel_approval["method"] == "keel_operator_key"
                else "Keel review transition"
            )
            lines.append(f"Approval verified · {method} · Attested by Keel")
        elif report.get("ok") and isinstance(req, dict) and req.get("threshold") and approvals:
            identities = []
            for review in approvals:
                path = "/approvals/" + review["approval_id"] + "/approver/display_commitment"
                name = approval["opened"].get(path, {}).get("value")
                identities.append(
                    _display_value(name)
                    if name is not None
                    else "Principal " + _principal(review["principal_id"], details)
                )
            status = "verified" if approval["quorum"] >= req["threshold"] else "pending"
            statement = f"{status} · {approval['quorum']} of {req['threshold']} · Approved by {', '.join(identities)}"
            lines.append(f"Approval {statement} · Attested by Keel")
        elif report.get("ok") and credential and credential.get("quorum"):
            lines.append(
                f"Approval verified · {credential['quorum']} of {credential['required_quorum']} registered credential approvers"
            )
        else:
            source = " · Attested by Keel" if req is not None else ""
            lines.append(f"Approval   {statement}{source}")
        if approval.get("review_withheld_count"):
            lines.append(f"  review: partial view ({approval['review_withheld_count']} withheld)")
        if credential:
            review_key = approval.get("review_key")
            key_votes = review_key.get("approvers", 0) if isinstance(review_key, dict) else 0
            if key_votes:
                # A security-key vote on the review (permit.review_key_vote.v1) carries its
                # own result sentence; it is not a transaction-bound review-sheet signature.
                lines.append(
                    f"  {review_key['status']} · {review_key['provenance']} · {key_votes} approver(s)"
                )
                lines.extend(
                    f"  {sentence} · Attested by Keel"
                    for sentence in review_key.get("registration", [])
                )
            other_signatures = credential.get("signatures", 0) - key_votes
            if not key_votes or other_signatures > 0:
                hardware = (
                    " · hardware key (attested)"
                    if not key_votes
                    and (approval.get("verified_assurance") or {}).get("hardware_key") is True
                    else ""
                )
                lines.append(
                    "  Transaction-bound signature independently verified · "
                    f"Signed by credential (WebAuthn){hardware} · "
                    f"{other_signatures if key_votes else credential['signatures']} signature(s)"
                )
            if credential.get("quorum"):
                lines.append(
                    f"  Credential quorum · {credential['quorum']} distinct eligible approver(s) · registration and eligibility attested by Keel"
                )
            elif credential.get("pending_votes"):
                lines.append(
                    f"  Credential quorum pending · {credential['pending_votes']} of {credential['required_quorum']} verified votes · eligibility attested by Keel"
                )
            elif credential.get("role") == "witness":
                lines.append("  Post-execution witness credential")
            elif credential.get("quorum_status"):
                lines.append(f"  Credential quorum: {credential['quorum_status']}")
        dispatch_check = result.get("review_key_dispatch")
        if isinstance(dispatch_check, dict) and dispatch_check.get("status"):
            lines.append(
                f"  {dispatch_check['status']} · checked {dispatch_check.get('checked_at')} · "
                f"{dispatch_check.get('provenance', 'Attested by Keel')}"
            )
        if approval.get("idp_corroboration"):
            lines.append(
                "  Sign-in corroborated by customer-supplied Okta records · approval recorded by Keel"
            )
        if report.get("error"):
            lines.append(f"  {report['error']}")
        historical = result.get("reviewed_approval")
        if historical:
            lines.append(
                f"  Reviewed Permit {historical['decision']['permit_id']} · {historical['quorum']} checked approval(s)"
            )
        review_sources = [approval]
        if historical and result.get("approvals"):
            review_sources.append(result)
        for source in review_sources:
            if source is result and historical:
                lines.append("  Execution permit approvals")
                if source.get("review_withheld_count"):
                    lines.append(
                        f"  review: partial view ({source['review_withheld_count']} withheld)"
                    )
            for review in source.get("approvals", []):
                path = "/approvals/" + review["approval_id"] + "/approver/display_commitment"
                name = source["opened"].get(path, {}).get("value")
                identity = (
                    _display_value(name)
                    if name is not None
                    else "Principal " + _principal(review["principal_id"], details)
                )
                lines.append(
                    f"  {identity} · {review['group']} · {_display_code(review['method'])} · {review['decision']} {review['signed_at']}"
                )
                lines.append(
                    f"  Sign-in {review['auth_time']} · {', '.join(_display_code(code) for code in review['amr'])} · group checked {review['checked_at']}"
                )
                lines.append(f"  Reviewed document {review['reviewed_document_digest']}")
                if "challenge_nonce_digest" in review:
                    lines.append(
                        f"  Challenge {review['challenge_nonce_digest']} · issued {review['challenge_issued_at']}"
                    )
        if any(
            opening.get("method") == "keel.salted_sha256_jcs.v1"
            for opening in result["opened"].values()
        ):
            lines.append(
                "  Legacy v1 opening verifies the value and salt. Its digest excludes permit and field identity."
            )
        execution = result["execution"]
        if result["mode"] == "core-only":
            lines.append("Execution  Outside the signed decision · core-only verification")
        elif execution["recorded_dispatch"]:
            lines.append("Execution  Dispatch recorded · Attested by Keel")
            if execution.get("first_dispatch_at"):
                timing = {True: "within validity", False: "outside validity"}.get(
                    execution.get("within_validity")
                )
                lines.append(
                    f"  First dispatch  {_display_value(execution['first_dispatch_at'])}"
                    + (f" · {timing}" if timing else "")
                )
            if execution["use_count"] is not None:
                lines.append(f"  Uses  {execution['use_count']}")
            if execution["response_digest"]:
                lines.append(f"  Provider response digest  {execution['response_digest']}")
            if execution["closure_status"]:
                lines.append(f"  Recorded closure  {_display_value(execution['closure_status'])}")
            for state in execution["provider_states"]:
                lines.append(f"  Provider state reported by Keel  {_display_value(state)}")
        else:
            lines.append("Execution  No dispatch recorded · Attested by Keel")
        lines.append(
            "Integrity  "
            + (
                "Signed decision only"
                if result["mode"] == "core-only"
                else "File signature verified"
            )
            + " · decision signature verified"
        )
        if artifact.get("export_key_id"):
            lines.append(f"  File key  {artifact['export_key_id']}")
        lines.append(f"  Decision key  {decision['binding_key_id']}")
        integrity = result.get("integrity", {})
        key = integrity.get("decision_key", {})
        lines.append(f"  Key valid at issuance  {key.get('valid_at_issuance', 'unknown')}")
        lines.append(
            f"  Key trusted today  {key.get('trusted_today', 'unknown')} · selected trust input"
        )
        revocation = integrity.get("revocation", {})
        revoked_at = revocation.get("effective_at")
        lines.append(
            f"  Revocation: {('signed · effective ' + revoked_at) if revoked_at else REVOCATION_UNKNOWN}"
        )
        timestamp = integrity.get("timestamp")
        if timestamp and timestamp.get("signer"):
            timing = (
                "no later than first recorded dispatch"
                if timestamp.get("no_later_than_recorded_dispatch")
                else "pre-dispatch order not established"
            )
            if timestamp.get("ordering_source") == "Attested by Keel at dispatch":
                timing += " · ordering attested by Keel at dispatch"
            lines.append(
                f"  Independently timestamped · {_display_value(timestamp['signer'])} · {timestamp['gen_time']} · {timing}"
            )
            lines.append(f"  TSA trust  {_display_value(timestamp['trust_source'])}")
            if not timestamp["revocation_checked"]:
                lines.append("  TSA certificate revocation: unknown offline")
        else:
            lines.append("  Pre-dispatch timestamp not established")
        executed = {True: "within signed validity", False: "outside signed validity"}.get(
            execution.get("within_validity"), "not established"
        )
        if artifact.get("reason_code") == "DISPATCH_AFTER_REVOCATION":
            executed = "revoked at recorded dispatch"
        lines.append(f"  Permit valid when executed  {executed}")
        lines.append(f"  Permit usable now  {integrity.get('usable_now', 'unknown offline')}")
    if details:
        lines.append("Claims")
        for claim in report.get("claims") or []:
            if not isinstance(claim, Mapping):
                continue
            mark = "✓" if claim.get("verdict") == "supported" else "✗"
            required = "required" if claim.get("required") else "optional"
            lines.append(
                f"  {mark} {claim.get('name')} · {claim.get('verdict')} · "
                f"{claim.get('reason_code')} · {required}"
            )
    limits = [str(v).replace("_", " ") for v in presentation.get("does_not_establish", [])]
    lines.append(
        "Boundary   "
        + (
            "Signed evidence verifies within the checks above."
            if report.get("ok")
            else "The requested evidence checks did not pass."
        )
    )
    lines.append(
        "  Does not prove  "
        + ", ".join([*limits, "absence of manipulation by Keel at signing time"])
        + "."
    )
    footer = [f"Verifier {session.get('verifier_version', 'unknown')}", registry["version"]]
    if artifact.get("payload_hash"):
        footer.append(artifact["payload_hash"])
    if session.get("verified_at"):
        footer.append(session["verified_at"])
    return "\n".join(_spaced([*lines, " · ".join(footer)]))


_HEADER_LINES = 2


def _spaced(lines: list[str]) -> list[str]:
    """One blank line before every section heading (a line that is not indented).

    The Mode line belongs to the Decision section and sits directly under the Decision line.
    """

    out: list[str] = []
    for index, line in enumerate(lines):
        if index >= _HEADER_LINES and line and not line.startswith((" ", "Mode ")):
            out.append("")
        out.append(line)
    return out


def _principal(principal_id: str, details: bool) -> str:
    tail = principal_id.split(":")[-1]
    return tail if details else tail[:12]


def _rule_lines(rule_text: Any, *, details: bool) -> list[str]:
    """The signed rule in plain words, or as indented JSON when any part of it cannot
    be translated exactly. ``details`` always appends the exact signed JSON."""

    rule = rule_text
    if isinstance(rule_text, str):
        try:
            rule = json.loads(rule_text)
        except ValueError:
            return [f"  Rule text  {_display_value(rule_text)}"]
    plain = _plain_rule(rule) if isinstance(rule, Mapping) else None
    exact = json.dumps(rule, indent=2, ensure_ascii=False).splitlines()
    if plain is None:
        return ["  Rule text", *("    " + line for line in exact)]
    if details:
        return [*plain, "  Rule (exact signed JSON)", *("    " + line for line in exact)]
    return plain


class _Untranslatable(Exception):
    pass


_RULE_ACTIONS = {
    "allow": "Allow",
    "deny": "Deny",
    "require_human_review": "Hold for human review",
}
_RULE_KEYS = {"action", "if", "approval_requirement", "require_attestation", "id", "name", "description"}
_OPS = {
    "eq": "is",
    "neq": "is not",
    "in": "is one of",
    "not_in": "is not one of",
    "gt": ">",
    "gte": "≥",
    "lt": "<",
    "lte": "≤",
}


def _plain_rule(rule: Mapping[str, Any]) -> list[str] | None:
    try:
        if set(rule) - _RULE_KEYS or rule.get("action") not in _RULE_ACTIONS:
            raise _Untranslatable
        lines = []
        if "if" in rule:
            when = _plain_condition(rule["if"])
            lines.append(f"  When  {when[0]}")
            lines.extend("    " + line.strip() for line in when[1:])
        else:
            lines.append("  When  every request this policy covers")
        approval = rule.get("approval_requirement")
        owner = rule.get("require_attestation")
        if approval is not None and owner is not None:
            raise _Untranslatable
        then = _RULE_ACTIONS[rule["action"]]
        requires: list[str] = []
        approver = None
        if approval is not None:
            approver, requires = _plain_approval(approval)
        elif owner is not None:
            approver, requires = _plain_owner(owner)
        if approver and rule["action"] == "allow":
            then += " after approval"
        lines.append(f"  Then  {then}")
        if approver:
            lines.append(f"  Approver  {approver}")
        if requires:
            lines.append("  Requires  " + " · ".join(requires))
        return lines
    except _Untranslatable:
        return None


def _plain_condition(condition: Any, depth: int = 0) -> list[str]:
    if not isinstance(condition, Mapping) or depth > 1:
        raise _Untranslatable
    if set(condition) == {"all"} or set(condition) == {"any"}:
        joiner = "all" if "all" in condition else "any"
        parts = condition[joiner]
        if depth or not isinstance(parts, list) or not parts:
            raise _Untranslatable
        leaves = [_plain_leaf(part) for part in parts]
        return [f"{joiner} of:", *("  " + leaf for leaf in leaves)] if len(leaves) > 1 else leaves
    return [_plain_leaf(condition)]


def _plain_leaf(condition: Any) -> str:
    if not isinstance(condition, Mapping) or set(condition) != {"field", "op", "value"}:
        raise _Untranslatable
    op = _OPS.get(condition["op"])
    field = condition["field"]
    value = condition["value"]
    if op is None or not isinstance(field, str):
        raise _Untranslatable
    if condition["op"] in {"in", "not_in"}:
        if not isinstance(value, list) or not value:
            raise _Untranslatable
        shown = ", ".join(_plain_scalar(item) for item in value)
    else:
        shown = _plain_scalar(value)
    return f"{field} {op} {shown}"


def _plain_scalar(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        return json.dumps(value)
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    raise _Untranslatable


_APPROVER_FIELDS = {
    "user": ("user_id", "user"),
    "org_role": ("role", "organization role"),
    "team": (("team_slug", "team_id"), "team"),
    "approver_group": (("group_slug", "group_id"), "approver group"),
    "email": ("email", "email"),
    "service_principal": ("service_principal_id", "service principal"),
}
_APPROVAL_KEYS = {
    "type", "user_id", "role", "team_id", "team_slug", "group_id", "group_slug", "email",
    "service_principal_id", "min_approvals", "separation_of_duties", "timeout_seconds",
    "verification",
}


def _plain_approval(requirement: Any) -> tuple[str, list[str]]:
    if not isinstance(requirement, Mapping) or set(requirement) - _APPROVAL_KEYS:
        raise _Untranslatable
    spec = _APPROVER_FIELDS.get(requirement.get("type"))
    if spec is None:
        raise _Untranslatable
    keys, noun = spec
    keys = keys if isinstance(keys, tuple) else (keys,)
    present = [key for key in keys if requirement.get(key) is not None]
    if len(present) != 1:
        raise _Untranslatable
    approver = f"{noun} {_plain_text(requirement[present[0]])}"
    count = requirement.get("min_approvals", 1)
    if type(count) is not int or count < 1:
        raise _Untranslatable
    if count > 1:
        approver = f"{count} approvals from {approver}"
    requires = _plain_verification(requirement.get("verification"))
    if requirement.get("separation_of_duties") is True:
        requires.append("approver is not the requester")
    elif requirement.get("separation_of_duties") not in (None, False):
        raise _Untranslatable
    requires.extend(_plain_timeout(requirement.get("timeout_seconds")))
    return approver, requires


def _plain_owner(attestation: Any) -> tuple[str, list[str]]:
    if (
        not isinstance(attestation, Mapping)
        or set(attestation) - {"attestor", "timeout_seconds", "verification"}
        or attestation.get("attestor") != "project_owner"
    ):
        raise _Untranslatable
    requires = _plain_verification(attestation.get("verification"))
    requires.extend(_plain_timeout(attestation.get("timeout_seconds")))
    return "project owner", requires


def _plain_verification(verification: Any) -> list[str]:
    if verification is None:
        return []
    if not isinstance(verification, Mapping) or set(verification) - {
        "require", "security_key", "idp_level", "version"
    }:
        raise _Untranslatable
    checks = verification.get("require")
    if not isinstance(checks, list) or not checks or set(checks) - {"security_key", "idp_level"}:
        raise _Untranslatable
    out = []
    if "security_key" in checks:
        key = verification.get("security_key")
        if not isinstance(key, Mapping) or set(key) - {"authenticator_class", "registration"} or key.get(
            "authenticator_class", "hardware_attested"
        ) != "hardware_attested":
            raise _Untranslatable
        if "registration" not in key:
            out.append("hardware security key")
        elif key["registration"] == "account":
            out.append("hardware security key registered to the Keel account or through the company's sign-in")
        else:
            raise _Untranslatable
    if "idp_level" in checks:
        level = verification.get("idp_level")
        acr = level.get("accepted_acr") if isinstance(level, Mapping) else None
        if not isinstance(acr, list) or not acr or not all(isinstance(a, str) for a in acr):
            raise _Untranslatable
        out.append("identity-provider sign-in level " + " or ".join(acr))
    return out


def _plain_timeout(seconds: Any) -> list[str]:
    if seconds is None:
        return []
    if type(seconds) is not int or seconds <= 0:
        raise _Untranslatable
    if seconds % 3600 == 0:
        amount, unit = seconds // 3600, "hour"
    elif seconds % 60 == 0:
        amount, unit = seconds // 60, "minute"
    else:
        amount, unit = seconds, "second"
    return [f"decision within {amount} {unit}{'' if amount == 1 else 's'}"]


def _plain_text(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise _Untranslatable
    return value


def _display_money(amount: int, currency: str) -> str:
    # Exact exponents for currencies recognized here. Keep the signed minor units
    # explicit for other currency codes instead of assuming a decimal scale.
    if currency in {"USD", "EUR", "GBP", "CAD", "AUD", "CHF", "CNY", "INR", "NZD"}:
        places = 2
    elif currency in {"JPY", "KRW", "CLP", "VND"}:
        places = 0
    elif currency in {"BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"}:
        places = 3
    elif currency in {"CLF", "UYW"}:
        places = 4
    else:
        return f"{amount} minor units {_display_value(currency)}"
    whole, fraction = divmod(abs(amount), 10**places)
    decimals = f".{fraction:0{places}d}" if places else ""
    sign = "-" if amount < 0 else ""
    return f"{sign}{whole}{decimals} {currency}"


def _display_code(code: str) -> str:
    return {"okta_sso": "Okta SSO", "webauthn": "WebAuthn", "mfa": "MFA", "pwd": "password"}.get(
        code, _display_value(code)
    )


def _display_value(value: Any) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if not isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in value)
