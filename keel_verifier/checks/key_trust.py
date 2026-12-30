"""Which keys are trusted: trust roots, signed key lists and validity windows."""

from __future__ import annotations

import argparse
import contextlib
import contextvars
import json
import sys
import urllib.request
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from keel_verifier import strict_json, signature_message as _signature_message
from keel_verifier.checks.constants import (
    PACKAGE_ROOT,
    CACHED_TRUST_ROOT_PATH,
    _SIGNED_KEY_MANIFEST_TRUST_ROOT,
    _UNAUTHENTICATED_KEY_LIST,
    UNAUTHENTICATED_KEY_LIST_TRUST_SOURCE,
    PERMIT_BINDING_SIGNING_PURPOSE,
)
from keel_verifier.checks.documents import _content_hash, _parse_iso_or_none
from keel_verifier.checks.signatures import _digest_signature_problem, _canonical_json_bytes


DEFAULT_TRUST_ROOT_PATH = PACKAGE_ROOT / "data" / "trust_root.json"
# Key material this process already authenticated and wrote to a temporary file.
_AUTHENTICATED_KEY_SNAPSHOT: contextvars.ContextVar[str | None] = (
    contextvars.ContextVar("authenticated_key_snapshot", default=None)
)
USER_TRUST_ROOT_TRUST_SOURCE = "trust root you supplied"


@contextlib.contextmanager
def _key_source_context(var: contextvars.ContextVar[str | None], source: str | Path | None):
    if not source:
        yield
        return
    token = var.set(str(source))
    try:
        yield
    finally:
        var.reset(token)


def _signed_key_manifest_trust_root(source: str | Path | None):
    return _key_source_context(_SIGNED_KEY_MANIFEST_TRUST_ROOT, source)


def _authenticated_key_snapshot(source: str | Path | None):
    return _key_source_context(_AUTHENTICATED_KEY_SNAPSHOT, source)


def _unauthenticated_key_list(source: str | Path | None):
    return _key_source_context(_UNAUTHENTICATED_KEY_LIST, source)


@contextlib.contextmanager
def _key_source_options(args: argparse.Namespace):
    """Apply ``--trust-root`` and ``--unauthenticated-key-list`` to one run."""

    with (
        _signed_key_manifest_trust_root(getattr(args, "trust_root", None)),
        _unauthenticated_key_list(getattr(args, "unauthenticated_key_list", None)),
    ):
        yield


# Keel signed exports and checkpoints with this key from 2026-04-13, and began
# to record when a key was activated on 2026-04-27. The recorded start is the
# later date, so evidence from those two weeks is genuine and older than it.
_KEY_IN_USE_BEFORE_RECORDED_START = {
    "sha256:341fe2190d167abc491db6d041da0677": datetime(2026, 4, 13, tzinfo=timezone.utc),
}


def _filter_by_active_window(
    entries: list[dict[str, Any]],
    signing_time: datetime,
) -> list[dict[str, Any]]:
    """Keep entries whose [valid_from, valid_to] window covers signing_time.

    An absent bound or explicit JSON null means "open-ended" on that
    side. A present non-null bound that fails to parse makes the entry
    malformed, so the entry is excluded conservatively. So is an entry whose
    status is unknown, and a retired one that does not say when it ended.
    """
    matches: list[dict[str, Any]] = []
    for entry in entries:
        if not _entry_status_known(entry) or (
            entry.get("status") == "retired" and entry.get("valid_to") is None
        ):
            continue
        valid_from = None
        valid_to = None
        malformed_window = False

        for field in ("valid_from", "valid_to"):
            if field not in entry or entry[field] is None:
                continue
            parsed = _parse_iso_or_none(entry[field])
            if parsed is None:
                malformed_window = True
                break
            if field == "valid_from":
                in_use = _KEY_IN_USE_BEFORE_RECORDED_START.get(str(entry.get("key_id")))
                valid_from = min(parsed, in_use) if in_use is not None else parsed
            else:
                valid_to = parsed

        if malformed_window:
            continue
        if valid_from is not None and signing_time < valid_from:
            continue
        if valid_to is not None and signing_time > valid_to:
            continue
        matches.append(entry)
    return matches


def _entry_status_known(entry: Mapping[str, Any]) -> bool:
    # A list from before statuses existed has no such field, which means active.
    # A null one was put there, and says nothing this verifier can rely on.
    return "status" not in entry or (
        isinstance(entry["status"], str) and entry["status"] in KEY_STATUSES
    )


def _entry_needs_signing_time(entry: Mapping[str, Any]) -> bool:
    """Whether the entry's key may only verify what it signed in the past.

    Such a key can be used only with a signing time inside its window.
    """
    return entry.get("status") == "retired" or entry.get("valid_to") is not None


def _entry_covers(entry: Mapping[str, Any], signing_time: datetime | None) -> bool:
    """Whether the entry's validity window allows a signature at ``signing_time``.

    A retired key with no end date gives nothing to compare a time with, and a
    signature without a time cannot be placed inside a window that has ended.
    """
    if not _entry_status_known(entry):
        return False
    if signing_time is None:
        return not _entry_needs_signing_time(entry)
    return bool(_filter_by_active_window([dict(entry)], signing_time))


# Every status a key list may state. Any other value, in any other spelling,
# may be a refusal this verifier does not know, so the key is not used.
KEY_STATUSES = frozenset({"active", "retired", "revoked", "compromised"})

# How far ahead of this machine's clock a signing time may be.
_SIGNING_TIME_SKEW = timedelta(days=1)


def _entry_compromise_label(entry: Mapping[str, Any]) -> str | None:
    """Name the mark that says a key was stolen, or None.

    Whoever holds a stolen key also chooses the time written in the artifact,
    so no claimed time makes such a key usable.
    """
    if (
        entry.get("status") == "compromised"
        or entry.get("compromised_at") is not None
        or entry.get("compromise_reason") is not None
    ):
        return "compromised"
    reason = entry.get("revocation_reason")
    if isinstance(reason, str) and "compromise" in reason.lower():
        return "revoked for compromise"
    return None


def _entry_withdrawn_label(entry: Mapping[str, Any]) -> str | None:
    """Name why a trust root withdrew a key, or None.

    The dates are not compared with anything: a date that is in the future
    or does not parse is still a mark. ``retired`` is ordinary rotation and
    is not a withdrawal.
    """
    compromise = _entry_compromise_label(entry)
    if compromise is not None:
        return compromise
    status = entry.get("status")
    if status == "revoked" or entry.get("revoked_at") is not None:
        return "revoked"
    if not _entry_status_known(entry):
        return f"in an unknown state ({status!r})"
    return None


def _entry_not_terminal_at(entry: Mapping[str, Any], signing_time: datetime | None) -> bool:
    if signing_time is None:
        # Nothing to compare a date with, so any mark refuses the key.
        return _entry_withdrawn_label(entry) is None
    revoked_at = _parse_iso_or_none(entry.get("revoked_at"))
    compromised_at = _parse_iso_or_none(entry.get("compromised_at"))
    if revoked_at is not None and revoked_at <= signing_time:
        return False
    if compromised_at is not None and compromised_at <= signing_time:
        return False
    return entry.get("status") not in {"revoked", "compromised"}


def _terminal_status_at(entry: Mapping[str, Any], signing_time: datetime | None) -> str | None:
    """Name the terminal status that bars a time-judged key, or None.

    For keys that keep verifying what they signed before they were revoked
    or compromised. Returns ``"revoked"`` or ``"compromised"`` when that
    event is at or before ``signing_time``, and also when the entry gives no
    usable date for it: a status of revoked or compromised with no date, or
    a date that does not parse, leaves nothing to compare with, so the key
    is refused. ``_permit_historical_key_eligible`` applies the same rule to
    the Permit signing key.
    """
    for status, field in (("revoked", "revoked_at"), ("compromised", "compromised_at")):
        raw = entry.get(field)
        effective = _parse_iso_or_none(raw)
        if effective is None:
            if raw is not None or entry.get("status") == status:
                return status
            continue
        if signing_time is not None and signing_time >= effective:
            return status
    return None


def _key_withdrawn(entries: Iterable[Mapping[str, Any]], purpose: str) -> str | None:
    """Name the mark by which any entry for one key withdraws it for every signing time.

    One marked entry is enough, even beside an unmarked entry for the same key.
    A Permit signing key that was only revoked is judged by time instead.
    """
    labels = [label for entry in entries if (label := _entry_withdrawn_label(entry)) is not None]
    if purpose == PERMIT_BINDING_SIGNING_PURPOSE:
        labels = [label for label in labels if label != "revoked"]
    return labels[0] if labels else None


def _signing_time_in_future(signing_time: datetime) -> bool:
    return signing_time > datetime.now(timezone.utc) + _SIGNING_TIME_SKEW


def _select_pinned_trust_key(
    entries: list[dict[str, Any]],
    *,
    key_id: str,
    purpose: str,
    signing_time: datetime | None,
) -> tuple[str | None, str | None]:
    matches = [
        entry
        for entry in entries
        if entry.get("key_id") == key_id and entry.get("purpose") == purpose
    ]
    if _key_withdrawn(matches, purpose):
        return None, f"pinned trust key {key_id!r} is marked revoked or compromised"
    if signing_time is not None:
        if _signing_time_in_future(signing_time):
            return None, "the claimed signing time is in the future"
        matches = _filter_by_active_window(matches, signing_time)
    matches = [
        entry
        for entry in matches
        if _key_entry_trusted_at(entry, purpose, signing_time)
        and _entry_not_terminal_at(entry, signing_time)
    ]
    if len(matches) != 1:
        return None, "no unique active pinned trust key resolved"
    public_key = matches[0].get("public_key")
    if not isinstance(public_key, str) or not public_key.startswith("ed25519:"):
        return None, "pinned trust key has no Ed25519 public_key"
    return public_key, None


def _manifest_signature_payload_bytes(manifest: Mapping[str, Any]) -> bytes:
    return _canonical_json_bytes(
        {
            "manifest_version": manifest["manifest_version"],
            "canonicalization_profile": manifest["canonicalization_profile"],
            "keys": manifest["keys"],
        }
    )


class UnsignedKeyListError(ValueError):
    """The list carries no signature at all."""


class RetiredKeyListSignerError(ValueError):
    """The list's signature is genuine, but its signer has since been retired."""


def _is_same_key_source(source: str, other: str | Path | None) -> bool:
    if other is None:
        return False
    if source.startswith(("http://", "https://")) or str(other).startswith(("http://", "https://")):
        return source == str(other)
    return Path(source).resolve() == Path(other).resolve()


def _check_key_list_signature(
    signature: Any,
    *,
    payload_hash: str,
    trust_entries: list[dict[str, Any]],
) -> None:
    """Raise unless ``signature`` is one a current pinned export key made."""

    if not isinstance(signature, Mapping):
        raise ValueError("public key manifest is missing manifest_signature")
    if signature.get("signature_type") != "ed25519.content_hash.v1":
        raise ValueError("public key manifest signature_type is unsupported")
    if signature.get("purpose") != "export_signing":
        raise ValueError("public key manifest must be signed by export_signing")
    signer_key_id = signature.get("key_id")
    content_hash_value = signature.get("content_hash")
    signature_value = signature.get("signature")
    if not (
        isinstance(signer_key_id, str)
        and isinstance(content_hash_value, str)
        and isinstance(signature_value, str)
    ):
        raise ValueError("public key manifest signature fields are incomplete")
    if payload_hash != content_hash_value:
        raise ValueError("public key manifest content_hash does not match signed fields")

    # The list does not sign when it was made, so ``generated_at`` proves
    # nothing: the signer must be trusted now, not at a time the file claims.
    pinned = [
        entry
        for entry in trust_entries
        if entry.get("key_id") == signer_key_id and entry.get("purpose") == "export_signing"
    ]
    withdrawn = _key_withdrawn(pinned, "export_signing")
    if withdrawn is not None:
        raise ValueError(
            f"public key manifest signer {signer_key_id!r} is {withdrawn} in the trust root"
        )
    if len(pinned) != 1:
        raise ValueError(
            "public key manifest signer is not a key the trust root pins "
            "(no unique active pinned trust key resolved)"
        )
    public_key = pinned[0].get("public_key")
    if not isinstance(public_key, str):
        raise ValueError("public key manifest signature does not verify")
    problem = _digest_signature_problem(
        signature,
        name=_signature_message.PUBLIC_KEY_MANIFEST,
        digest=payload_hash,
        public_key=public_key,
        signature=signature_value,
    )
    if problem is not None:
        raise ValueError(
            "public key manifest " + problem.text("signature does not verify")
        )
    if pinned[0].get("status") == "retired" or not _entry_covers(
        {**pinned[0], "status": "active"}, datetime.now(timezone.utc)
    ):
        raise RetiredKeyListSignerError(
            "public key manifest signer is retired in the trust root, and the list "
            "carries no signed time that shows it was made before that"
        )


def _verify_public_key_manifest_signature(
    body: Mapping[str, Any],
    *,
    source: str,
) -> list[str]:
    """Return the ids of the pinned export keys that signed the list, or raise.

    After a rotation a list carries one signature by the previous key and one
    by the current key (``additional_signatures``), so that a verifier which
    knows only one of the two can still accept it. One good signature is enough.
    """
    if "manifest_signature" not in body and "additional_signatures" not in body:
        raise UnsignedKeyListError(
            "the key list is not signed, so nothing shows that Keel issued it. "
            "Omit it to use the built-in trust root, or pass --trust-root with a "
            "list you obtained from Keel yourself, not from the evidence"
        )
    if body.get("manifest_version") != "keel.public_key_manifest.v1":
        raise ValueError("public key manifests must use keel.public_key_manifest.v1")
    if body.get("canonicalization_profile") != "keel.canonical_json.payload.v1":
        raise ValueError("public key manifest canonicalization_profile is unsupported")
    additional = body.get("additional_signatures", [])
    if not isinstance(additional, list):
        raise ValueError("public key manifest additional_signatures must be a list")
    payload_hash = _content_hash(_manifest_signature_payload_bytes(body))

    trust_root_source = _bundled_or_pinned_trust_root()
    if _is_same_key_source(source, trust_root_source):
        trust_entries = _normalize_key_manifest_entries(body)
    else:
        trust_entries = _read_key_manifest(trust_root_source)
    trust_entries = _with_withdrawals(trust_entries, _bundled_root_entries())
    signers: list[str] = []
    errors: list[ValueError] = []
    for signature in (body.get("manifest_signature"), *additional):
        try:
            _check_key_list_signature(
                signature, payload_hash=payload_hash, trust_entries=trust_entries
            )
            signers.append(str(signature["key_id"]))
        except ValueError as exc:
            errors.append(exc)
    if signers:
        return signers
    raise next((e for e in errors if isinstance(e, RetiredKeyListSignerError)), errors[0])


def _normalize_key_manifest_entries(body: Mapping[str, Any]) -> list[dict[str, Any]]:
    default_purpose = body.get("purpose") if isinstance(body.get("purpose"), str) else None
    keys = body.get("keys")
    entries: list[dict[str, Any]] = []
    if not isinstance(keys, list):
        return entries
    for entry in keys:
        if not isinstance(entry, dict):
            continue
        normalized = dict(entry)
        if default_purpose is not None and not isinstance(normalized.get("purpose"), str):
            normalized["purpose"] = default_purpose
        public_key_b64 = normalized.get("public_key_b64")
        if not isinstance(normalized.get("public_key"), str) and isinstance(public_key_b64, str):
            public_key_material = public_key_b64.removeprefix("ed25519:")
            normalized["public_key"] = f"ed25519:{public_key_material}"
        if "valid_from" not in normalized and "active_from" in normalized:
            normalized["valid_from"] = normalized.get("active_from")
        if "valid_to" not in normalized and "active_to" in normalized:
            normalized["valid_to"] = normalized.get("active_to")
        if "status" not in normalized and ("active_to" in normalized or "valid_to" in normalized):
            normalized["status"] = "active" if normalized.get("valid_to") is None else "retired"
        entries.append(normalized)
    return entries


def _read_key_list(source: str) -> dict[str, Any]:
    if source.startswith(("http://", "https://")):
        with urllib.request.urlopen(source, timeout=10) as resp:
            body = strict_json.loads(resp.read().decode("utf-8"))
    else:
        body = strict_json.loads(Path(source).read_text(encoding="utf-8"))
    if not isinstance(body, dict) or not isinstance(body.get("keys"), list):
        raise ValueError(f"Key manifest at {source!r} must be a JSON object with a 'keys' list")
    return body


def _read_key_manifest(source: str) -> list[dict[str, Any]]:
    """Read a key list from a file or URL, only if something vouches for it.

    A list is accepted when it is the trust root itself (bundled, or the one the
    caller pinned with ``--trust-root``), or when an export key the trust root
    pins signed it. Whether it needs a signature is never read from the list: a
    list that arrives with the evidence could just leave the field out.
    """
    source = str(source)
    body = _read_key_list(source)
    if _is_same_key_source(source, _UNAUTHENTICATED_KEY_LIST.get()) or _is_same_key_source(
        source, _AUTHENTICATED_KEY_SNAPSHOT.get()
    ):
        return _normalize_key_manifest_entries(body)
    if _is_same_key_source(source, _bundled_or_pinned_trust_root()):
        # The caller vouches for this file. If it states a signature, that must hold.
        if "manifest_signature" in body or "additional_signatures" in body:
            _verify_public_key_manifest_signature(body, source=source)
        elif body.get("manifest_version") == "keel.public_key_manifest.v1":
            raise ValueError("public key manifest is missing manifest_signature")
        return _normalize_key_manifest_entries(body)
    _verify_public_key_manifest_signature(body, source=source)
    return _normalize_key_manifest_entries(body)


def _load_key_manifest(source: str) -> list[dict[str, Any]]:
    """Load a key list that something vouches for (``_read_key_manifest``).

    A key that this release's trust root or the refreshed trust root withdrew
    stays withdrawn in every other manifest: an older copy, saved before a key
    was stolen, cannot bring the key back.
    """
    return _with_withdrawals(_read_key_manifest(source), _known_withdrawals())


def _bundled_root_entries() -> list[dict[str, Any]]:
    """The trust root in this installation. It is the anchor, so nothing signs it here."""
    try:
        body = json.loads(DEFAULT_TRUST_ROOT_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return _normalize_key_manifest_entries(body) if isinstance(body, dict) else []


def _known_withdrawals() -> list[dict[str, Any]]:
    """Every entry the bundled or the refreshed trust root marks as withdrawn."""
    entries = _bundled_root_entries()
    if CACHED_TRUST_ROOT_PATH.exists():
        # The refreshed root is signed by a key the bundled root pins, not by
        # one an explicit --trust-root names.
        token = _SIGNED_KEY_MANIFEST_TRUST_ROOT.set(None)
        try:
            entries = entries + _read_key_manifest(str(CACHED_TRUST_ROOT_PATH))
        except (OSError, ValueError, KeyError):
            pass  # An unreadable cache withdraws nothing; using it as the root still fails.
        finally:
            _SIGNED_KEY_MANIFEST_TRUST_ROOT.reset(token)
    return [entry for entry in entries if _entry_withdrawn_label(entry) is not None]


def _raw_public_key(entry: Mapping[str, Any]) -> str | None:
    value = entry.get("public_key")
    return value.removeprefix("ed25519:") if isinstance(value, str) else None


def _withdrawal_for(
    public_key: str | None,
    purpose: Any,
    withdrawals: Iterable[Mapping[str, Any]],
) -> Mapping[str, Any] | None:
    """The mark that applies to a key: a theft for any purpose, a revocation for its own."""
    revoked = None
    for mark in withdrawals:
        if public_key is None or _raw_public_key(mark) != public_key:
            continue
        if _entry_compromise_label(mark) is not None:
            return mark
        if mark.get("purpose") == purpose and revoked is None:
            revoked = mark
    return revoked


def _with_withdrawals(
    entries: list[dict[str, Any]],
    withdrawals: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Copy withdrawal marks onto the same keys in another manifest."""
    marks = [mark for mark in withdrawals if _entry_withdrawn_label(mark) is not None]
    if not marks:
        return entries
    result = []
    for entry in entries:
        mark = _withdrawal_for(_raw_public_key(entry), entry.get("purpose"), marks)
        if mark is not None and _entry_compromise_label(entry) is None:
            earlier = _parse_iso_or_none(entry.get("revoked_at"))
            stated = _parse_iso_or_none(mark.get("revoked_at"))
            entry = dict(entry)
            for field in ("status", "compromised_at", "compromise_reason", "revocation_reason"):
                if mark.get(field) is not None:
                    entry[field] = mark[field]
            if earlier is None or stated is None or stated < earlier:
                entry["revoked_at"] = mark.get("revoked_at")
        result.append(entry)
    return result


def _evidence_key_list_source(path: str | Path) -> tuple[str | None, str | None]:
    """Decide whether a key list carried inside the evidence may be used.

    Whoever made the evidence also chose this list, so it names trusted keys
    only when its own signature verifies under the trust root. Returns
    ``(source, None)`` when it does and ``(None, reason)`` when it does not.
    """
    source = str(path)
    try:
        _load_key_manifest(source)
    except UnsignedKeyListError:
        return None, "it is not signed"
    except Exception as exc:
        return None, str(exc)
    return source, None


def _resolve_from_manifest(
    manifest_entries: list[dict[str, Any]],
    *,
    key_id: str | None,
    purpose: str,
    signing_time: datetime | None = None,
) -> tuple[str | None, dict[str, Any] | None, str | None]:
    """Pick the right entry from the manifest.

    Returns ``(public_key, entry, error)``.  Error is a human-readable string
    if no resolution is possible; ``public_key`` and ``entry`` are None in
    that case.

    When the artifact has no ``key_id`` and the manifest has multiple
    candidates for the purpose, ``signing_time`` (parsed from the artifact's
    ``signed_at`` or ``computed_at`` field) filters candidates to those
    whose ``[valid_from, valid_to]`` window covers it. If signing_time is
    None, the verifier falls back to the legacy "single candidate" rule
    so older artifacts without a signing timestamp remain verifiable.
    """
    purpose_entries = [e for e in manifest_entries if e.get("purpose") == purpose]
    if not purpose_entries:
        return (
            None,
            None,
            f"key manifest contains no entry with purpose={purpose!r}",
        )

    if key_id is not None:
        matches = [e for e in purpose_entries if e.get("key_id") == key_id]
        if not matches:
            return (
                None,
                None,
                f"key_id {key_id!r} not found in key manifest for purpose={purpose!r}",
            )
        # A key may be listed once per validity window. Naming a key does not
        # extend its window: ``_key_entry_refusal`` refuses an entry that does
        # not cover the signing time.
        covering = [e for e in matches if _entry_covers(e, signing_time)]
        entry = covering[0] if covering else matches[0]
        pub = entry.get("public_key")
        if not isinstance(pub, str):
            return None, None, "matched manifest entry has no public_key"
        return pub, entry, None

    # Legacy artifact (no key_id). When the artifact carries no parseable
    # signing timestamp, retain the single-candidate rule for back-compat
    # with older artifacts.
    if signing_time is None:
        if len(purpose_entries) != 1:
            return (
                None,
                None,
                (
                    "artifact has no key_id and the key manifest does not contain a "
                    "single legacy fallback for purpose="
                    + repr(purpose)
                    + f" ({len(purpose_entries)} candidates)"
                ),
            )
        entry = purpose_entries[0]
        pub = entry.get("public_key")
        if not isinstance(pub, str):
            return None, None, "legacy fallback manifest entry has no public_key"
        return pub, entry, None

    # Filter manifest candidates by their active window vs. signing_time.
    active = _filter_by_active_window(purpose_entries, signing_time)
    if len(active) == 1:
        entry = active[0]
        pub = entry.get("public_key")
        if not isinstance(pub, str):
            return None, None, "matching manifest entry has no public_key"
        return pub, entry, None

    if len(active) == 0:
        return (
            None,
            None,
            (
                f"no manifest entries for purpose={purpose!r} were active at "
                f"signing time {signing_time.isoformat()} "
                f"({len(purpose_entries)} candidates evaluated); manifest may "
                "be missing key history"
            ),
        )

    return (
        None,
        None,
        (
            f"multiple manifest entries for purpose={purpose!r} were active at "
            f"signing time {signing_time.isoformat()} "
            f"({len(active)} candidates); manifest is ambiguous within active window"
        ),
    )


def _key_entry_refusal(
    entry: Mapping[str, Any],
    purpose: str,
    signing_time: datetime | None,
) -> str | None:
    """Why a manifest entry may not verify an artifact signed at ``signing_time``.

    One rule for every place that picks a key from a manifest; None means the
    key may be used.

    - A key marked compromised is refused for every purpose, whatever time the
      artifact claims.
    - A Permit signing key that was only revoked keeps verifying what it signed
      inside its validity window before that time. Any other key is refused
      once it is marked revoked, whatever time the artifact claims.
    - A key in a state this verifier does not know is refused.
    - A signing time outside the key's validity window, or in the future, is
      refused. So is a retired key that gives no end date, and a key whose
      window has an end when the artifact names no signing time.
    """
    label = _entry_withdrawn_label(entry)
    if label is not None and not (
        label == "revoked"
        and purpose == PERMIT_BINDING_SIGNING_PURPOSE
        and _permit_historical_key_eligible(entry, signing_time)
    ):
        return label
    if signing_time is None:
        if _entry_needs_signing_time(entry):
            return f"{entry.get('status') or 'time-limited'}, and the artifact names no signing time,"
        return None
    if _signing_time_in_future(signing_time):
        return f"named for a signing time in the future ({signing_time.isoformat()})"
    if not _filter_by_active_window([dict(entry)], signing_time):
        return (
            f"{entry.get('status') or 'listed'} and was not valid at {signing_time.isoformat()} "
            f"(valid_from={entry.get('valid_from')} valid_to={entry.get('valid_to')})"
        )
    return None


def _key_entry_trusted_at(
    entry: Mapping[str, Any],
    purpose: str,
    signing_time: datetime | None,
) -> bool:
    return _key_entry_refusal(entry, purpose, signing_time) is None


def _pinned_key_refusal(public_key: str, purpose: str) -> str | None:
    """Refuse a key given directly when a Keel trust root says it was withdrawn.

    A key given with a flag, or embedded in the artifact, has no manifest entry
    of its own, so its status comes from the bundled and refreshed trust roots.
    """
    mark = _withdrawal_for(public_key.removeprefix("ed25519:"), purpose, _known_withdrawals())
    if mark is None:
        return None
    label = _entry_withdrawn_label(mark)
    if label == "revoked" and purpose == PERMIT_BINDING_SIGNING_PURPOSE:
        return None  # It may still verify what it signed before; no time is known here.
    return f"the given key is {label} in the Keel trust root (key_id {mark.get('key_id')!r})"


def _resolve_trust_key(
    *,
    artifact_pub: str | None,
    artifact_key_id: str | None,
    purpose: str,
    expected_public_key: str | None,
    public_key_url: str | None,
    key_manifest_source: str | None,
    signing_time: datetime | None = None,
) -> tuple[str | None, str, str | None]:
    """Resolve which public key to trust for verifying an artifact.

    Returns ``(trusted_public_key, trust_source, error)``.  When ``error`` is
    not None, the trusted key is None and verification must abort.

    ``signing_time`` (parsed from the artifact) lets the manifest path
    filter retired candidates by their active window. None falls back to
    the legacy single-candidate rule.

    ``_key_entry_refusal`` holds the rule for a manifest entry, and it applies
    to every caller, with or without a ``key_id``. There is no switch to skip
    this: the check was once opt-in per caller, and most callers never opted in.
    """
    if expected_public_key is not None:
        refusal = _pinned_key_refusal(expected_public_key, purpose)
        if refusal is not None:
            return None, "", refusal
        return expected_public_key, "user-supplied", None

    if public_key_url is not None:
        try:
            with urllib.request.urlopen(public_key_url, timeout=10) as resp:
                body = strict_json.loads(resp.read().decode("utf-8"))
            pub = body.get("public_key")
            if not isinstance(pub, str) or not pub.startswith("ed25519:"):
                return None, "", f"unexpected response shape from {public_key_url}"
            refusal = _pinned_key_refusal(pub, purpose)
            if refusal is not None:
                return None, "", refusal
            return pub, f"fetched from {public_key_url}", None
        except Exception as exc:
            return None, "", f"could not fetch public key: {exc}"

    if key_manifest_source is not None:
        try:
            entries = _load_key_manifest(key_manifest_source)
        except Exception as exc:
            return None, "", f"could not load key manifest: {exc}"
        pub, entry, err = _resolve_from_manifest(
            entries,
            key_id=artifact_key_id,
            purpose=purpose,
            signing_time=signing_time,
        )
        if err is not None:
            return None, "", err
        assert pub is not None and entry is not None
        same_key = [e for e in entries if e.get("purpose") == purpose and (
            e.get("public_key") == pub or e.get("key_id") == entry.get("key_id")
        )]
        refusal = _key_withdrawn(same_key, purpose) or _key_entry_refusal(
            entry, purpose, signing_time
        )
        if refusal is not None:
            return None, "", (
                f"key_id {entry.get('key_id')!r} is {refusal} in the key "
                f"manifest for purpose={purpose!r}"
            )
        # Only the wheel's known bundled root establishes production-root
        # provenance here. An explicit or refreshed manifest can authenticate
        # a signature without establishing that its anchor is Keel production.
        manifest_label = "key manifest"
        if not key_manifest_source.startswith(("http://", "https://")) and (
            Path(key_manifest_source).resolve() == DEFAULT_TRUST_ROOT_PATH.resolve()
        ):
            manifest_label = "bundled Keel production trust root"
        elif _is_same_key_source(key_manifest_source, _UNAUTHENTICATED_KEY_LIST.get()):
            manifest_label = UNAUTHENTICATED_KEY_LIST_TRUST_SOURCE
        elif _SIGNED_KEY_MANIFEST_TRUST_ROOT.get():
            manifest_label = USER_TRUST_ROOT_TRUST_SOURCE
        return pub, (
            f"{manifest_label} ({key_manifest_source}) "
            f"key_id={entry.get('key_id')} status={entry.get('status')}"
        ), None

    if artifact_pub is not None:
        refusal = _pinned_key_refusal(artifact_pub, purpose)
        if refusal is not None:
            return None, "", refusal
        return artifact_pub, "self-attested (embedded public_key)", None

    return None, "", "no trust key available (artifact is unsigned)"


def _bundled_key_manifest_source() -> str | None:
    return str(DEFAULT_TRUST_ROOT_PATH) if DEFAULT_TRUST_ROOT_PATH.exists() else None


def _key_list_index(entries: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    return {
        (str(entry.get("purpose")), str(entry.get("key_id"))): entry
        for entry in entries
        if entry.get("key_id") is not None
    }


def _key_list_state(entry: Mapping[str, Any]) -> tuple[Any, ...]:
    """The parts of a key entry that decide what the key may verify."""
    return (
        entry.get("public_key"),
        entry.get("status"),
        *(
            _parse_iso_or_none(entry.get(field)) or entry.get(field)
            for field in ("valid_from", "valid_to", "revoked_at", "compromised_at")
        ),
    )


def _older_key_list_reason(held: Mapping[str, Any], offered: Mapping[str, Any]) -> str | None:
    """Why ``offered`` is an older key list than ``held``, or None if it is not.

    A key list carries no version number, and its ``generated_at`` is optional
    and outside the signature. So the signed entries are compared: a later list
    keeps every key and never takes back a retirement, a revocation or a
    compromise. The date only settles lists that lose nothing.
    """
    held_keys = _key_list_index(_normalize_key_manifest_entries(held))
    offered_keys = _key_list_index(_normalize_key_manifest_entries(offered))
    for identity, before in held_keys.items():
        purpose, key_id = identity
        name = f"{purpose} key {key_id}"
        after = offered_keys.get(identity)
        if after is None:
            return f"it does not list {name}"
        if after.get("public_key") != before.get("public_key"):
            return f"it gives another public key for {name}"
        for status, field in (("compromised", "compromised_at"), ("revoked", "revoked_at")):
            if before.get("status") != status and before.get(field) is None:
                continue
            if after.get("status") != status and after.get(field) is None:
                return f"it does not say that {name} is {status}"
            was, now = _parse_iso_or_none(before.get(field)), _parse_iso_or_none(after.get(field))
            if was is not None and (now is None or now > was):
                return f"it gives no date, or a later one, for when {name} was {status}"
        was, now = _parse_iso_or_none(before.get("valid_to")), _parse_iso_or_none(after.get("valid_to"))
        if (was is not None and (now is None or now > was)) or (
            before.get("status") == "retired" and after.get("status") == "active"
        ):
            return f"it does not say that {name} is retired, or gives a later date"
    held_at = _parse_iso_or_none(held.get("generated_at"))
    offered_at = _parse_iso_or_none(offered.get("generated_at"))
    if held_at is not None and offered_at is not None and offered_at < held_at:
        held_state = {key: _key_list_state(entry) for key, entry in held_keys.items()}
        offered_state = {key: _key_list_state(entry) for key, entry in offered_keys.items()}
        if held_state != offered_state:
            return f"it is dated {offered.get('generated_at')}, before {held.get('generated_at')}"
    return None


def _key_list_from_file(path: Path) -> dict[str, Any] | None:
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return body if isinstance(body, dict) and isinstance(body.get("keys"), list) else None


def _held_key_lists() -> list[tuple[str, dict[str, Any]]]:
    """The key lists a refresh must not go back from: this release's and the cached one.

    A cached file that is unsigned, or not signed by a key this release pins,
    is not held against a new list, so a refresh can still repair it.
    """
    held: list[tuple[str, dict[str, Any]]] = []
    bundled = _key_list_from_file(DEFAULT_TRUST_ROOT_PATH)
    if bundled is not None:
        held.append(("the list in this release", bundled))
    cached = _key_list_from_file(CACHED_TRUST_ROOT_PATH)
    if cached is not None and cached.get("manifest_version") == "keel.public_key_manifest.v1":
        try:
            _verify_public_key_manifest_signature(cached, source=str(CACHED_TRUST_ROOT_PATH))
        except (OSError, ValueError):
            pass
        else:
            held.append(("the cached list", cached))
    return held


def _refused_key_list_reason(
    held_lists: list[tuple[str, dict[str, Any]]],
    offered: Mapping[str, Any],
    signers: Iterable[str],
) -> str | None:
    """Why a correctly signed key list must not replace the ones already held.

    ``signers`` are the keys whose signature on the list verified. A list made
    during a rotation has two; one that no held list withdrew is enough.
    """
    marks: dict[str, str] = {}
    for label, held in held_lists:
        for entry in _normalize_key_manifest_entries(held):
            if entry.get("purpose") == "export_signing" and (
                mark := _entry_withdrawn_label(entry)
            ):
                marks.setdefault(str(entry.get("key_id")), f"which {label} marks {mark}")
    signers = list(signers)
    if all(signer in marks for signer in signers):
        named = "; ".join(f"key {signer}, {marks[signer]}" for signer in signers)
        return f"it is signed by {named or 'no key this release pins'}"
    for label, held in held_lists:
        older = _older_key_list_reason(held, offered)
        if older is not None:
            return f"it is older than {label}: {older}"
    return None


def _unknown_key_list_signer(payload: Any) -> str | None:
    """The key id that signed ``payload``, if this release lists none of its signers."""
    if not isinstance(payload, Mapping):
        return None
    additional = payload.get("additional_signatures")
    blocks = [payload.get("manifest_signature"), *(additional if isinstance(additional, list) else [])]
    named = [b["key_id"] for b in blocks if isinstance(b, Mapping) and isinstance(b.get("key_id"), str)]
    bundled = _key_list_from_file(DEFAULT_TRUST_ROOT_PATH)
    if not named or bundled is None:
        return None
    known = _key_list_index(_normalize_key_manifest_entries(bundled))
    return None if any(("export_signing", key_id) in known for key_id in named) else named[0]


_STALE_CACHE_WARNING_EMITTED = False


def _cached_key_manifest_source() -> str | None:
    """Path to the user-refreshed manifest at ``~/.keel-verifier/trust-root.json`` if usable.

    A cache left over from before this release was installed is not used: it
    would hide a rotation or a compromise the release already knows about. A
    cached list that shares no key with the release belongs to another Keel
    instance and is used as it is.
    """
    global _STALE_CACHE_WARNING_EMITTED
    if not CACHED_TRUST_ROOT_PATH.exists():
        return None
    cached, bundled = _key_list_from_file(CACHED_TRUST_ROOT_PATH), _key_list_from_file(DEFAULT_TRUST_ROOT_PATH)
    if cached is not None and bundled is not None:
        shared = _key_list_index(_normalize_key_manifest_entries(cached)).keys() & (
            _key_list_index(_normalize_key_manifest_entries(bundled)).keys()
        )
        reason = _older_key_list_reason(bundled, cached) if shared else None
        if reason is not None:
            if not _STALE_CACHE_WARNING_EMITTED:
                _STALE_CACHE_WARNING_EMITTED = True
                print(
                    f"WARNING: not using the cached key list {CACHED_TRUST_ROOT_PATH}: {reason}. "
                    "Using the newer list in this release.",
                    file=sys.stderr,
                )
            return None
    return str(CACHED_TRUST_ROOT_PATH)


def _bundled_or_pinned_trust_root() -> str:
    """The list that vouches for other lists. The refreshed cache never does."""
    return _SIGNED_KEY_MANIFEST_TRUST_ROOT.get() or str(DEFAULT_TRUST_ROOT_PATH)


def _pinned_key_manifest_source() -> str | None:
    return (
        _UNAUTHENTICATED_KEY_LIST.get()
        or _SIGNED_KEY_MANIFEST_TRUST_ROOT.get()
        or _cached_key_manifest_source()
        or _bundled_key_manifest_source()
    )


def _key_manifest_source_for_args(args: argparse.Namespace) -> str | None:
    """Resolve which trust-root source to use for a verification run.

    Resolution order:
      1. ``--unauthenticated-key-list``, then ``--key-manifest`` / ``--key-manifest-url``.
      2. Self-attested mode short-circuits to no manifest.
      3. ``--trust-root``.
      4. Cached manifest at ``~/.keel-verifier/trust-root.json`` (populated by
         ``keel-verify refresh-keys``), unless the bundled one is newer.
      5. Bundled trust root shipped with the wheel.
    """
    explicit = (
        getattr(args, "unauthenticated_key_list", None)
        or getattr(args, "key_manifest", None)
        or getattr(args, "key_manifest_url", None)
    )
    if explicit:
        return str(explicit)
    if getattr(args, "self_attested", False):
        return None
    return getattr(args, "trust_root", None) or _pinned_key_manifest_source()


def _permit_binding_key_candidates(
    *,
    key_manifest_source: str | None,
    signing_time: datetime | None,
) -> tuple[list[dict[str, Any]], str | None]:
    source = key_manifest_source or _pinned_key_manifest_source()
    if source is None:
        return [], "no permit-binding trust root available"
    try:
        entries = _load_key_manifest(source)
    except Exception as exc:
        return [], f"could not load key manifest: {exc}"
    candidates = [
        entry
        for entry in entries
        if entry.get("purpose") == PERMIT_BINDING_SIGNING_PURPOSE
        and isinstance(entry.get("public_key"), str)
    ]
    if signing_time is not None:
        candidates = _filter_by_active_window(candidates, signing_time)
    # A revoked or compromised key is not a candidate from that time on.
    candidates = [
        entry
        for entry in candidates
        if _key_entry_trusted_at(entry, PERMIT_BINDING_SIGNING_PURPOSE, signing_time)
    ]
    if not candidates:
        return [], "no active permit-binding key found in trust root"
    return candidates, None


def _fetch_manifest_bytes(url: str) -> bytes:
    """Fetch raw manifest bytes from a URL with a short timeout."""
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.read()


def _validate_manifest_payload(payload: dict[str, Any]) -> int:
    """Validate that ``payload`` looks like a Keel public-key manifest.

    Returns the number of keys when valid; raises ``ValueError`` otherwise. A
    valid manifest is a JSON object with a non-empty ``keys`` list, where each
    entry has at minimum a ``public_key`` (or ``public_key_b64``) string.
    """
    if not isinstance(payload, dict):
        raise ValueError("manifest is not a JSON object")
    keys = payload.get("keys")
    if not isinstance(keys, list) or not keys:
        raise ValueError("manifest has no 'keys' list or it is empty")
    for entry in keys:
        if not isinstance(entry, dict):
            raise ValueError("manifest 'keys' entries must be JSON objects")
        pub = entry.get("public_key")
        pub_b64 = entry.get("public_key_b64")
        if not (isinstance(pub, str) and pub.strip()) and not (
            isinstance(pub_b64, str) and pub_b64.strip()
        ):
            raise ValueError("manifest 'keys' entries must include 'public_key'")
    return len(keys)


def _permit_historical_key_eligible(entry, when):
    """Apply the permit binding key's validity window and dated revocation.

    A key marked compromised is never eligible: its holder can choose the time.
    """
    if _entry_compromise_label(entry) is not None:
        return False
    if when is None:
        return _entry_covers(entry, None) and _entry_not_terminal_at(entry, None)
    if not _entry_covers(entry, when):
        return False
    revoked_at = _parse_iso_or_none(entry.get("revoked_at"))
    if revoked_at is None:
        return entry.get("revoked_at") is None and entry.get("status") != "revoked"
    return revoked_at > when
