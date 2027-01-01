"""Offline enforcement evidence: signed leases (v2 and v3), site journals and their charges.

An enforcer at a customer site applies an organization's rules for one agent
while Keel cannot be reached, under a lease Keel signed. Every decision is a
signed, hash-chained ``inspection.decision.v1`` entry. On reconnect Keel turns
each allowed entry into one signed ``partition_spend`` entry in its budget
ledger. This module checks all three offline, from Keel's public keys alone.

Whoever holds the enforcer key can write any journal, so the export is also held to
two other signers: Keel, whose collection receipts show which entries it had received,
and the receiver, whose records in the journal say what became of the calls.

It reuses the rehearsal primitives in ``inspection.py`` (envelopes, request
digests, holder proofs), the policy replay in ``inspection_offline.py`` under its
``product`` profile, and the signed ledger replay in ``verifier.py``. None of
their released verdicts change.

What these claims do not show: a journal is the site's own signed word. It shows
what the enforcer key signed, not that the site was honest or that a call's
effect happened. A key holder can still leave a call out before the first upload, and
leave out the receiver's records. In file mode a restored backup can do the same without
anyone meaning to; the verdicts for such a site say so.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import heapq
import json
import re
import unicodedata
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .inspection import (
    DECISION,
    REVOCATION,
    STATUS,
    canonical,
    decode,
    digest,
    signed_payload,
    timestamp,
    verify_holder,
)
from .grant_tools import (
    ToolLimits,
    read_tool_limits,
    tool_call_allowed,
    tool_contract,
    tool_contract_allowed,
)
from .inspection_offline import MAX_ARGUMENT_BYTES, PRODUCT, outcome, valid_schema
from .offline_schema import schema_refusal

LEASE_V2 = "inspection.lease.v2"  # does not establish that its tools were within the grant's scope
LEASE_V3 = "inspection.lease.v3"  # v2's fields; the grant's signed scope must permit every tool
LEASE_VERSIONS = (LEASE_V2, LEASE_V3)
POLICY_VERSION = "keel-offline-policy-v1"  # no tool pins (before D18)
PINNED_POLICY_VERSION = "keel-offline-policy-v2"  # pins each tool's connector, schema and destination (D18)
POLICY_VERSIONS = (POLICY_VERSION, PINNED_POLICY_VERSION)
OPERATION = "tool.call"
ISSUER_PURPOSE = "permit_binding_signing"
LEASE_CLAIM = "offline.lease.v1"
JOURNAL_CLAIM = "offline.journal.v1"
ACCOUNTING_CLAIM = "offline.accounting.v1"
EXECUTION_CLAIM = "offline.execution.v1"
CLAIMS = (LEASE_CLAIM, JOURNAL_CLAIM, ACCOUNTING_CLAIM, EXECUTION_CLAIM)
COLLECTION = "inspection.collection.v1"  # Keel's receipt for a journal upload
SERVICE_RECEIPT = "inspection.service_receipt.v1"  # the receiver's answer to one delivery
RESOLUTION = "inspection.receiver_resolution.v1"  # an operator's word on a call whose outcome was unknown
RECEIVER_STATE = "inspection.receiver_state.v1"  # what the receiver holds for the lease
LEDGER_CLAIM = "budget.partition_ledger.v2"
MAX_SEQUENCE = 100_000
MAX_LEASE_MILLIS = 24 * 3_600_000  # D4: the hard ceiling on a lease's life
MAX_CONDITION_DEPTH = 32
CONDITION_OPS = ("eq", "in", "gt", "gte", "lte")
GRANT_PARTITION_FIELDS = frozenset({"budget_envelope_id", "parent_budget_envelope_id", "allocated_usd_micros",
                                    "allocated_calls"})
MAX_SAFE_INTEGER = 2**53 - 1
# Lease v3 grant scope. Every tool in a lease is an MCP tool call, so the grant must name this verb and class.
GRANT_SCOPE_FIELDS = frozenset({"action_verbs", "action_classes", "resources", "data_classes", "constraints"})
MCP_TOOL_VERB = "mcp.tool.call"
MCP_TOOL_CLASS = "tool_call"
# The constraints a v3 lease may stand on. ``purpose`` describes the grant and limits no call. ``tools`` lists
# the tools and argument values the grant allows, and the site applies it to every call. Any other
# constraint is a limit nothing at the site applies, so the lease is disproved.
DESCRIPTIVE_CONSTRAINTS = frozenset({"purpose"})
TOOLS_CONSTRAINT = "tools"
_LEASE_FAMILY = re.compile(r"inspection\.lease\.v[1-9][0-9]*")
_REHEARSAL_LEASE = "inspection.lease.v1"
RESERVATION_PREFIX = "offline-lease:"
SPEND_PREFIX = "inspection:"
UNREPORTED_SUFFIX = ":unreported"
CLOSED_MARKER = ":closed"  # reservation_id suffix of a journal-home close charge
ANCHORS = ("tpm", "file")
DECISIONS = ("allow", "deny", "review", "throttle", "status", "policy")
# Refusal reasons that the lease's policy decides. Each one is replayed.
POLICY_REASONS = {
    "policy_denied": "deny",
    "invalid_tool_arguments": "deny",
    "repeated_argument": "deny",  # the call's arguments repeat a name
    "outside_grant": "deny",  # the call is not one the grant's ``tools`` limit allows
    "rate_exceeded": "throttle",
    "pending": "review",
}
LEASE_FIELDS = frozenset({
    "type", "id", "project", "issuer_key_id", "holder", "holder_key", "enforcer", "enforcer_key",
    "service_key", "monitor_key", "site", "anchor", "audience", "operation", "edge_digest",
    "approved_by", "epoch", "uses", "not_before", "expires", "issued_at", "policy",
    "policy_source_version", "records", "sources", "review_required", "audit_required",
    "offline_policy", "allocation", "hold", "prices_usd_micros",
})
OPTIONAL_LEASE_FIELDS = frozenset({"parent_lease_id"})
OFFLINE_POLICY_FIELDS = frozenset({"version", "digest", "model", "provider", "officer", "rules", "schemas"})
PIN_FIELDS = frozenset({"connector", "schema_digest", "destination"})
ALLOCATION_FIELDS = frozenset({"allocation_id", "parent_allocation_id", "cap_usd_micros", "cap_calls"})
HOLD_FIELDS = frozenset({"usd_micros", "calls"})

_MALFORMED = (ValueError, KeyError, TypeError, AttributeError, IndexError, binascii.Error, RecursionError)


class Finding(Exception):
    """A verdict reached before the end of a check."""

    def __init__(self, verdict: str, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.verdict = verdict
        self.code = code
        self.message = message
        self.details = details


def _disproved(code: str, message: str, **details: Any) -> Finding:
    return Finding("disproved", code, message, **details)


def _insufficient(code: str, message: str, **details: Any) -> Finding:
    return Finding("insufficient_evidence", code, message, **details)


def _check(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise _disproved(code, message)


def _int(value: Any, *, minimum: int = 0) -> bool:
    return type(value) is int and value >= minimum


def _text(value: Any) -> bool:
    return type(value) is str and bool(value)


def _ed25519(value: Any) -> bool:
    try:
        return type(value) is str and len(decode(value)) == 32
    except (ValueError, binascii.Error):
        return False


def _millis(value: int) -> datetime:
    return datetime.fromtimestamp(value / 1000, timezone.utc)


# --- Keel's public keys -------------------------------------------------------


def issuer_keys_from_public_key(public_key: str) -> list[dict[str, Any]]:
    """Trust exactly one Keel signing key, given as ``ed25519:<base64>`` or bare base64."""

    raw = base64.b64decode(public_key.removeprefix("ed25519:"), validate=True)
    if len(raw) != 32:
        raise ValueError("expected a 32-byte Ed25519 public key")
    return [{
        "key_id": hashlib.sha256(raw).hexdigest()[:16],
        "purpose": ISSUER_PURPOSE,
        "public_key": "ed25519:" + base64.b64encode(raw).decode(),
    }]


def issuer_keys_from_manifest(source: str) -> list[dict[str, Any]]:
    """Load Keel's Permit signing keys, with their validity windows, from a key manifest."""

    from .verifier import _load_key_manifest

    return [
        entry for entry in _load_key_manifest(source)
        if entry.get("purpose") == ISSUER_PURPOSE and isinstance(entry.get("public_key"), str)
    ]


def _issuer_key(issuer_keys: Iterable[Mapping[str, Any]], key_id: Any, at: int | None) -> str | None:
    """The one pinned Keel Permit key named ``key_id`` that was active at ``at``, or None.

    The key is resolved by its id only: a record that names a key no trusted entry has never
    falls back to another key. The entry must be for Keel's Permit signing purpose, Ed25519
    (an entry that states another algorithm is not used), active and not revoked or
    compromised at ``at``, and unique. ``at`` is None for a record that carries no time: the validity
    window is then not checked, and a key marked revoked or compromised is refused.
    """

    from .verifier import _select_pinned_trust_key

    if not _text(key_id):
        return None
    entries = [dict(entry) for entry in issuer_keys
               if entry.get("key_id") == key_id and entry.get("algorithm", "ed25519") == "ed25519"]
    if at is None:
        entries = [{**entry, "valid_from": None, "valid_to": None,
                    "status": "active" if entry.get("status") == "retired" else entry.get("status", "active")}
                   for entry in entries]
    key, _error = _select_pinned_trust_key(
        entries, key_id=key_id, purpose=ISSUER_PURPOSE, signing_time=None if at is None else _millis(at),
    )
    if not key:
        return None
    try:
        raw = decode(key.removeprefix("ed25519:"))
    except (ValueError, binascii.Error):
        return None
    return key.removeprefix("ed25519:") if len(raw) == 32 else None


def _signature_verifies(public_key: str, signature: Any, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(decode(public_key)).verify(
            decode(str(signature).removeprefix("ed25519:")), message,
        )
        return True
    except (InvalidSignature, ValueError, TypeError, binascii.Error):
        return False


# keel-api names the record of its server key for one delegator in a project by this id
# (app/services/authority_grants.py keel_custodied_authority_key_id), not by the manifest's key id.
CUSTODIED_KEY_ID_DERIVATION = "keel.authority_edge.keel_custodied_key_id.v1"


def custodied_key_id(public_key: str, project_id: str, delegator: Mapping[str, Any]) -> str:
    """The 64-hex id keel-api gives its server key's record for ``delegator`` in ``project_id``."""

    return hashlib.sha256(canonical({
        "derivation": CUSTODIED_KEY_ID_DERIVATION,
        "public_key_sha256": hashlib.sha256(decode(public_key)).hexdigest(),
        "project_id": str(project_id),
        "delegator": {"principal_id": str(delegator["principal_id"]),
                      "principal_type": str(delegator["principal_type"]).strip().lower()},
    })).hexdigest()


def _custodied_key(keys: list, named_id: Any, edge: Mapping[str, Any], at: int) -> str | None:
    """The pinned Keel key, active at ``at``, whose per-delegator id for this grant is ``named_id``.

    Each pinned key is re-derived for the grant's own project and delegator; only an exact match is
    used, and two different keys matching is refused. A grant that names a manifest key id directly is
    resolved by ``_issuer_key`` instead.
    """

    delegator = edge.get("delegator")
    if not (_text(named_id) and _text(edge.get("project_id")) and isinstance(delegator, Mapping)
            and _text(delegator.get("principal_id")) and _text(delegator.get("principal_type"))):
        return None
    matches = set()
    for key_id in {entry.get("key_id") for entry in keys}:
        key = _issuer_key(keys, key_id, at)
        if key is not None and custodied_key_id(key, edge["project_id"], delegator) == named_id:
            matches.add(key)
    return matches.pop() if len(matches) == 1 else None


# --- offline.lease.v1 ---------------------------------------------------------


def verify_lease_v2(bundle: Mapping[str, Any], issuer_keys: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Check one ``inspection.lease.v2`` bundle against Keel's public keys.

    ``bundle`` is ``{"lease", "edge", "status"}`` as handed to the enforcer.
    ``issuer_keys`` are key-manifest entries for Keel's Permit signing key.
    Returns ``verdict`` (``supported``, ``disproved`` or ``insufficient_evidence``),
    ``reason_code``, ``message`` and, once the lease signature has verified,
    ``lease`` (the signed payload) and ``issuer_key`` (base64 public key).

    Only v2 is read here; ``verify_lease`` reads every supported version. A
    supported v2 lease does not establish that its tools were within the
    grant's scope: v2 never compared them.
    """

    return _verify_lease_as(LEASE_V2, bundle, issuer_keys)


def verify_lease_v3(bundle: Mapping[str, Any], issuer_keys: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Check one ``inspection.lease.v3`` bundle. Answers as ``verify_lease_v2`` does.

    v3 has v2's fields and checks, and two differences. The grant's signed
    scope must permit every tool in the lease, and hold no restriction the
    site cannot apply (``_check_grant_scope``). The grant's
    ``allocated_usd_micros`` may be an explicit integer 0 (a calls-only grant).
    """

    return _verify_lease_as(LEASE_V3, bundle, issuer_keys)


def verify_lease(bundle: Mapping[str, Any], issuer_keys: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Check one lease bundle under the version its payload names.

    A later ``inspection.lease.vN`` is ``insufficient_evidence``
    (``OFFLINE_LEASE_VERSION_UNSUPPORTED``): this verifier does not know its
    rules and never reads it as an earlier version. Any other type, the
    rehearsal's v1 included, is disproved (``OFFLINE_LEASE_PROFILE``).
    """

    try:
        named = bundle["lease"]["payload"].get("type")
    except _MALFORMED:
        named = None
    if type(named) is str and named not in LEASE_VERSIONS and named != _REHEARSAL_LEASE \
            and _LEASE_FAMILY.fullmatch(named):
        return {"verdict": "insufficient_evidence", "reason_code": "OFFLINE_LEASE_VERSION_UNSUPPORTED",
                "message": f"lease version {named} is not supported by this verifier"}
    return _verify_lease_as(LEASE_V3 if named == LEASE_V3 else LEASE_V2, bundle, issuer_keys)


def _verify_lease_as(version: str, bundle: Mapping[str, Any],
                     issuer_keys: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    keys = list(issuer_keys)
    result: dict[str, Any] = {}
    try:
        _verify_lease_bundle(version, bundle, keys, result)
    except Finding as finding:
        result.update(verdict=finding.verdict, reason_code=finding.code, message=finding.message)
        return result
    except _MALFORMED as exc:
        result.update(verdict="disproved", reason_code="OFFLINE_LEASE_MALFORMED",
                      message=str(exc) or type(exc).__name__)
        return result
    result.update(verdict="supported", reason_code="OFFLINE_LEASE_SIGNED",
                  message="lease is signed by a pinned Keel key and bound to its grant and policy"
                  if version == LEASE_V2 else
                  "lease is signed by a pinned Keel key and bound to its grant and policy, and the grant's "
                  "scope permits every tool it names")
    return result


def _verify_lease_bundle(version: str, bundle: Mapping[str, Any], keys: list, result: dict) -> None:
    _check(isinstance(bundle, Mapping) and set(bundle) == {"lease", "edge", "status"},
           "OFFLINE_LEASE_MALFORMED", "lease bundle must hold exactly lease, edge and status")
    envelope = bundle["lease"]
    _check(isinstance(envelope, Mapping) and set(envelope) == {"payload", "signature"}
           and isinstance(envelope["payload"], Mapping),
           "OFFLINE_LEASE_MALFORMED", "lease is not a signed envelope")
    payload = envelope["payload"]
    _check(payload.get("type") == version, "OFFLINE_LEASE_PROFILE", f"lease type is not {version}")
    fields = set(payload)
    _check(LEASE_FIELDS <= fields <= LEASE_FIELDS | OPTIONAL_LEASE_FIELDS, "OFFLINE_LEASE_FIELDS",
           f"lease fields differ from {version}: "
           f"missing {sorted(LEASE_FIELDS - fields)}, unknown {sorted(fields - LEASE_FIELDS - OPTIONAL_LEASE_FIELDS)}")
    _check(_int(payload["issued_at"], minimum=1), "OFFLINE_LEASE_INVALID", "issued_at must be a positive integer")
    key = _issuer_key(keys, payload["issuer_key_id"], payload["issued_at"])
    if key is None:
        raise _disproved("OFFLINE_LEASE_ISSUER_KEY_UNKNOWN",
                         f"lease names issuer key {payload['issuer_key_id']!r}, which is not a pinned "
                         "Keel key valid at issued_at")
    try:
        lease = signed_payload(dict(envelope), key, version)
    except (InvalidSignature, ValueError, binascii.Error):
        raise _disproved("OFFLINE_LEASE_SIGNATURE_INVALID",
                         "lease signature does not verify against the named Keel key") from None
    result.update(lease=lease, issuer_key=key)
    _check_lease_shape(lease)
    result["tools_pinned"] = lease["offline_policy"]["version"] == PINNED_POLICY_VERSION
    _verify_status(bundle["status"], lease, key)
    _verify_grant(bundle["edge"], lease, keys, key)
    if lease["hold"]["usd_micros"] > 0:
        raise _insufficient("OFFLINE_LEASE_PRICED_MODE_UNSUPPORTED",
                            "lease holds money; this verifier checks calls-only leases (D9)")
    if not result["tools_pinned"]:
        raise _insufficient("OFFLINE_LEASE_TOOLS_NOT_PINNED",
                            f"lease policy is {POLICY_VERSION}: its tools are not pinned to a connector, schema "
                            "and destination (D18)")


def _condition_valid(node: Any, depth: int = 0) -> bool:
    """A rule condition in the shape the enforcer reads. Anything else is refused, never read as "always"."""

    if not isinstance(node, Mapping) or depth > MAX_CONDITION_DEPTH:
        return False
    keys = set(node)
    if keys in ({"all"}, {"any"}):
        children = node["all" if "all" in keys else "any"]
        return type(children) is list and bool(children) and all(
            _condition_valid(child, depth + 1) for child in children)
    if keys == {"not"}:
        return _condition_valid(node["not"], depth + 1)
    if keys != {"field", "op", "value"} or not _text(node["field"]) or node["op"] not in CONDITION_OPS:
        return False
    path = node["field"].split(".")
    if not all(path):
        return False
    value = node["value"]
    if node["op"] == "in":
        return type(value) is list and bool(value)
    if node["op"] in {"gt", "gte", "lte"}:
        return type(value) is int
    return value is not None


def _rule_valid(rule: Any) -> bool:
    if not isinstance(rule, Mapping) or not _int(rule.get("index")):
        return False
    action = rule.get("action")
    extra = {"window_ms", "limit"} if action == "throttle" else set()
    return (action in {"allow", "deny", "review", "throttle"}
            and {"index", "action", "condition"} <= set(rule) <= {"index", "action", "condition"} | extra
            and _condition_valid(rule["condition"])
            and all(_int(rule[name]) for name in extra & set(rule)))


def _check_lease_shape(lease: Mapping[str, Any]) -> None:
    bad = "OFFLINE_LEASE_INVALID"
    _check(all(_text(lease[name]) for name in (
        "id", "project", "holder", "enforcer", "site", "audience", "approved_by", "policy")),
        bad, "lease identities must be non-empty strings")
    _check(type(lease["edge_digest"]) is str and len(lease["edge_digest"]) == 64
           and all(char in "0123456789abcdef" for char in lease["edge_digest"]), bad, "edge_digest must be 64 hex")
    _check(lease["operation"] == OPERATION, bad, f"lease operation must be {OPERATION}")
    _check(lease["anchor"] in ANCHORS, bad, "lease anchor must be tpm or file")
    _check(all(_ed25519(lease[name]) for name in ("holder_key", "enforcer_key", "service_key", "monitor_key")),
           bad, "lease keys must be 32-byte Ed25519 public keys")
    _check(len({lease["holder_key"], lease["enforcer_key"], lease["service_key"]}) == 3, bad,
           "holder, enforcer and receiver keys must differ")
    _check(_int(lease["epoch"], minimum=1) and _int(lease["uses"], minimum=1)
           and _int(lease["not_before"], minimum=1) and _int(lease["expires"], minimum=1),
           bad, "epoch, uses and times must be positive integers")
    _check(lease["not_before"] < lease["expires"] and lease["issued_at"] < lease["expires"], bad,
           "lease window is empty or was signed after it ended")
    _check(lease["expires"] - lease["not_before"] <= MAX_LEASE_MILLIS, "OFFLINE_LEASE_LIFETIME_EXCEEDED",
           "lease lives longer than 24 hours (D4)")
    _check(type(lease["review_required"]) is bool and lease["audit_required"] is True, bad,
           "lease must require audit")
    _check(lease["policy_source_version"] is None or _text(lease["policy_source_version"]), bad,
           "policy_source_version must be a string or null")
    records, sources = lease["records"], lease["sources"]
    _check(type(records) is list and bool(records) and all(_text(item) for item in records)
           and records == sorted(set(records)), bad, "records must be sorted, unique tool names")
    _check(type(sources) is list and bool(sources) and all(_text(item) for item in sources)
           and len(set(sources)) == len(sources), bad, "sources must be unique labels")
    offline = lease["offline_policy"]
    _check(isinstance(offline, Mapping) and offline.get("version") in POLICY_VERSIONS,
           "OFFLINE_LEASE_POLICY_MISMATCH", f"offline_policy version must be one of {list(POLICY_VERSIONS)}")
    pinned = offline["version"] == PINNED_POLICY_VERSION
    # A v1 policy carries no pins; a v2 policy without them is reported by _check_pins.
    _check(set(offline) - ({"pins"} if pinned else set()) == OFFLINE_POLICY_FIELDS, bad,
           "offline_policy has the wrong fields")
    _check(offline["digest"] == lease["policy"], "OFFLINE_LEASE_POLICY_MISMATCH",
           "lease policy digest differs from the policy it carries")
    _check(isinstance(offline["schemas"], Mapping) and set(offline["schemas"]) == set(records),
           "OFFLINE_LEASE_POLICY_MISMATCH", "pinned schemas must name exactly the lease's tools")
    if pinned:
        _check_pins(offline, records)
    _check(offline["officer"] == "", "OFFLINE_LEASE_POLICY_MISMATCH",
           "a lease v2 carries no on-site approver")
    _check(all(type(offline[name]) is str for name in ("model", "provider")), bad,
           "policy model and provider must be strings")
    _check(type(offline["rules"]) is list and all(_rule_valid(rule) for rule in offline["rules"]),
           bad, "policy rules are malformed")
    allocation, hold = lease["allocation"], lease["hold"]
    _check(isinstance(allocation, Mapping) and set(allocation) == ALLOCATION_FIELDS
           and _text(allocation["allocation_id"]) and _text(allocation["parent_allocation_id"])
           and allocation["allocation_id"] != allocation["parent_allocation_id"]
           and _int(allocation["cap_usd_micros"]) and _int(allocation["cap_calls"], minimum=1),
           bad, "allocation must name a slice with a parent and a call limit")
    _check(isinstance(hold, Mapping) and set(hold) == HOLD_FIELDS
           and _int(hold["usd_micros"]) and _int(hold["calls"], minimum=1), bad, "hold is malformed")
    _check(hold["calls"] == lease["uses"], bad, "hold calls must equal the lease's uses")
    _check(hold["calls"] <= allocation["cap_calls"] and hold["usd_micros"] <= allocation["cap_usd_micros"],
           "OFFLINE_LEASE_SLICE_EXCEEDED", "hold is larger than the slice it names")
    prices = lease["prices_usd_micros"]
    # A missing price is invalid. It is never read as zero (D9).
    _check(isinstance(prices, Mapping) and set(prices) == set(records)
           and all(_int(price) for price in prices.values()), bad,
           "prices must give a whole, non-negative price for each tool")
    # Calls-only mode (D9): the money hold is an explicit 0 and so is every price.
    if hold["usd_micros"] == 0:
        _check(all(price == 0 for price in prices.values()), "OFFLINE_LEASE_PRICE_NOT_ZERO",
               "a calls-only lease must price every tool at an explicit 0")
    if "parent_lease_id" in lease:
        _check(_text(lease["parent_lease_id"]) and lease["parent_lease_id"] != lease["id"], bad,
               "parent_lease_id must name a different lease")


def _normalized_destination(raw: str) -> str | None:
    """The normal form keel-sidecar's NormalizeDestination gives: scheme://host:port/path.

    Lower-case http or https scheme and host, an explicit port (80 or 443 by default), the path
    as given or "/" when empty. User info, a query or a fragment is refused (None).
    """

    if any(char in raw for char in "?#@") or any(char.isspace() for char in raw):
        return None
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    scheme, host = parts.scheme.lower(), (parts.hostname or "").lower()
    if scheme not in {"http", "https"} or not host:
        return None
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}:{port or {'http': 80, 'https': 443}[scheme]}{parts.path or '/'}"


def _destination_valid(value: Any) -> bool:
    """D18, read strictly: the pin is already in normal form, so allow entries can copy it verbatim."""

    return _text(value) and _normalized_destination(value) == value


def _check_pins(offline: Mapping[str, Any], records: list) -> None:
    """D18: each tool the lease names is pinned to a connector, its schema's digest and a destination.

    Read strictly, as the enforcer (keel-sidecar 07f14ea) does: the pins name exactly the lease's
    tools, each pin has exactly these three fields, every value is a non-empty string, the
    destination is a normalised http or https URL, and schema_digest is the lowercase sha256 hex
    of the RFC 8785 bytes of the schema the lease carries for that tool.
    """

    pins = offline.get("pins")
    bad = "OFFLINE_LEASE_PIN_INVALID"
    _check(isinstance(pins, Mapping) and set(pins) == set(records), bad, "pins must name exactly the lease's tools")
    for name in records:
        pin = pins[name]
        _check(isinstance(pin, Mapping) and set(pin) == PIN_FIELDS and all(_text(pin[field]) for field in PIN_FIELDS),
               bad, f"the pin for {name} must hold a connector, schema_digest and destination")
        _check(_destination_valid(pin["destination"]), bad,
               f"the pin for {name} names a destination that is not a normalised http or https URL "
               "(scheme://host:port/path, lower case, explicit port)")
        _check(pin["schema_digest"] == digest(offline["schemas"][name]), bad,
               f"the pin for {name} names another schema than the lease carries")


def _verify_status(envelope: Any, lease: Mapping[str, Any], key: str) -> None:
    try:
        status = signed_payload(dict(envelope), key, STATUS)
    except (InvalidSignature, ValueError, binascii.Error, TypeError):
        raise _disproved("OFFLINE_LEASE_STATUS_INVALID",
                         "status grant is not signed by the lease's Keel key") from None
    expected = {"type": STATUS, "lease_id": lease["id"], "holder": lease["holder"], "project": lease["project"],
                "holder_key": lease["holder_key"], "epoch": lease["epoch"], "operation": "lease.status",
                "not_before": lease["not_before"], "expires": status.get("expires"), "audit_required": True}
    _check(status == expected and _int(status["expires"]) and lease["expires"] <= status["expires"],
           "OFFLINE_LEASE_STATUS_INVALID", "status grant does not match the lease")


def _verify_grant(envelope: Any, lease: Mapping[str, Any], keys: list, lease_key: str) -> None:
    mismatch = "OFFLINE_LEASE_GRANT_MISMATCH"
    _check(isinstance(envelope, Mapping) and set(envelope) == {"payload", "signature"}
           and isinstance(envelope["payload"], Mapping), mismatch, "grant is not a signed envelope")
    edge = envelope["payload"]
    _check(digest(edge) == lease["edge_digest"], mismatch, "grant digest differs from the lease's edge_digest")
    _check(edge.get("delegate") == {"principal_id": lease["holder"], "principal_type": "agent"}
           and edge.get("project_id") == lease["project"], mismatch,
           "grant is not for this agent in this project")
    policy = edge.get("creation_policy")
    _check(isinstance(policy, Mapping) and policy.get("may_delegate") is False, mismatch,
           "the holder's grant must not allow it to create helpers")
    partition = edge.get("budget_partition")
    # v3 also reads an explicit integer 0 as a calls-only grant. Missing, null and boolean stay refused.
    least_money = 0 if lease["type"] == LEASE_V3 else 1
    # keel-api's shape. A helper may share its parent's envelope (one allocation per agent per envelope),
    # and nothing here joins envelope ids to the ledger, so they are only checked to be present.
    _check(isinstance(partition, Mapping) and set(partition) == GRANT_PARTITION_FIELDS
           and _text(partition["budget_envelope_id"]) and _text(partition["parent_budget_envelope_id"])
           and all(_int(partition[name], minimum=minimum) and partition[name] <= MAX_SAFE_INTEGER
                   for name, minimum in (("allocated_usd_micros", least_money), ("allocated_calls", 1))), mismatch,
           "the holder's grant carries no well-formed budget slice with a call limit")
    _check(lease["allocation"]["cap_usd_micros"] <= partition["allocated_usd_micros"]
           and lease["allocation"]["cap_calls"] <= partition["allocated_calls"], mismatch,
           "the lease's slice is larger than the budget share the grant gives")
    _check(edge.get("policy_version") == lease["policy_source_version"], mismatch,
           "policy_source_version differs from the grant")
    validity = edge.get("validity")
    _check(isinstance(validity, Mapping), mismatch, "grant has no validity window")
    try:
        earliest, latest = timestamp(validity["not_before"]), timestamp(validity["not_after"])
        signed_at = timestamp(edge["signed_at"])
    except _MALFORMED:
        raise _disproved(mismatch, "grant times are malformed") from None
    _check(earliest <= lease["not_before"] and lease["expires"] <= latest, mismatch,
           "lease outlives the grant it names")
    if lease["type"] == LEASE_V3:
        # Before the signer: a scope that does not permit the lease is a defect whoever signed the grant.
        _check_grant_scope(edge.get("scope"), lease)
    message = canonical(edge)
    # The grant names its signer. Only that key is tried: a named signer that is not a pinned Keel key
    # (an organisation's own key, say) is not checked here and never falls back to Keel's keys. A
    # keel_custodied grant may name Keel's key by its per-delegator id, which is re-derived from each
    # pinned key, the grant's project and its delegator. A grant that names no signer is checked against
    # the lease's own issuer key only.
    named = edge.get("signing_key")
    named_id = named.get("key_id") if isinstance(named, Mapping) else None
    if named is None:
        key = lease_key
    else:
        _check(isinstance(named, Mapping) and _text(named_id), mismatch, "grant names its signer malformed")
        key = _issuer_key(keys, named_id, signed_at)
        if key is None and named.get("custody_tier") == "keel_custodied":
            key = _custodied_key(keys, named_id, edge, signed_at)
    if key is None:
        raise _insufficient("OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED",
                            f"grant names signer {named_id!r}, which is not a pinned Keel key active when the "
                            "grant was signed; a customer-held signer is not checked here")
    _check(_signature_verifies(key, envelope["signature"], message), "OFFLINE_LEASE_GRANT_SIGNATURE_INVALID",
           "grant signature does not verify against the key it names")


def _check_grant_scope(scope: Any, lease: Mapping[str, Any]) -> None:
    """Lease v3: the grant's signed scope permits every tool, and holds no limit the site cannot apply.

    keel-api, keel-sidecar and this verifier read the scope the same way. Text is compared exactly:
    no case folding, trimming or aliases. A restriction nothing at the site applies is refused, never
    ignored. ``purpose`` is allowed as a description; it is not compared with any call.
    """

    exceeded, unenforceable = "OFFLINE_LEASE_GRANT_SCOPE_EXCEEDED", "OFFLINE_LEASE_GRANT_SCOPE_UNENFORCEABLE"
    _check(isinstance(scope, Mapping) and GRANT_SCOPE_FIELDS <= set(scope), exceeded,
           "the grant's scope is missing or incomplete")
    _check(set(scope) == GRANT_SCOPE_FIELDS, unenforceable, "the grant's scope has a field this version does not know")
    verbs, classes, data = scope["action_verbs"], scope["action_classes"], scope["data_classes"]
    resources, constraints = scope["resources"], scope["constraints"]
    _check(all(type(names) is list and all(_text(name) for name in names) for names in (verbs, classes, data))
           and isinstance(resources, Mapping) and isinstance(constraints, Mapping), exceeded,
           "the grant's scope is malformed")
    _check(MCP_TOOL_VERB in verbs, exceeded, f"the lease names MCP tools and the grant does not allow {MCP_TOOL_VERB}")
    _check(MCP_TOOL_CLASS in classes, exceeded,
           f"the lease names MCP tools and the grant does not allow action class {MCP_TOOL_CLASS}")
    _check(set(resources) <= {"project_id"}, unenforceable,
           "the grant restricts a resource the site cannot establish for a call")
    if "project_id" in resources:
        pattern = resources["project_id"]
        _check(_text(pattern) and (lease["project"].startswith(pattern[:-1]) if pattern.endswith("*")
                                   else pattern == lease["project"]), exceeded,
               "the grant's project restriction does not cover the lease's project")
    _check(not data, unenforceable, "the grant restricts data classes, which the site cannot establish for a call")
    _check(set(constraints) <= DESCRIPTIVE_CONSTRAINTS | {TOOLS_CONSTRAINT}, unenforceable,
           "the grant carries a constraint the site cannot apply")
    _check(all(_text(value) for name, value in constraints.items() if name in DESCRIPTIVE_CONSTRAINTS), unenforceable,
           "the grant carries a constraint that is not readable text")
    if TOOLS_CONSTRAINT in constraints:
        limits = read_tool_limits(constraints[TOOLS_CONSTRAINT])
        _check(limits is not None, unenforceable, "the grant's tools limit is empty or malformed")
        pins = lease["offline_policy"].get("pins")
        _check(pins is not None, unenforceable,
               "the grant limits tools and the lease does not say which connector each tool is on")
        _check(all((pins[name]["connector"], name) in limits for name in lease["records"]), exceeded,
               "the lease names a tool the grant does not list")
        _check(all(tool_contract_allowed(limits[pins[name]["connector"], name], _pinned_contract(lease, name))
                   for name in lease["records"]), exceeded,
               "the lease pins a tool to another server or schema than the grant names, or gives it a price")


def _pinned_contract(lease: Mapping[str, Any], record: str) -> dict[str, str] | None:
    """The contract the lease pins a tool to. None when the lease gives the tool a price."""

    price = lease["prices_usd_micros"].get(record)
    if type(price) is not int or price != 0:
        return None
    pin = lease["offline_policy"]["pins"][record]
    return tool_contract(destination=pin["destination"], schema_sha256=pin["schema_digest"])


def _grant_tools(lease: Mapping[str, Any], edge: Any) -> ToolLimits | None:
    """The grant's ``tools`` limit for replaying a v3 lease's calls. None means the grant does not limit tools.

    ``edge`` is the grant's signed payload. It must be the one the lease names: a journal is never replayed
    as if a grant that was not supplied set no limit.
    """

    if lease["type"] != LEASE_V3:
        return None
    if not isinstance(edge, Mapping) or digest(dict(edge)) != lease["edge_digest"]:
        raise _insufficient("OFFLINE_JOURNAL_GRANT_REQUIRED",
                            "a v3 lease's journal is checked against the grant the lease names, which was not supplied")
    constraints = edge["scope"]["constraints"]
    if TOOLS_CONSTRAINT not in constraints:
        return None
    limits = read_tool_limits(constraints[TOOLS_CONSTRAINT])
    _check(limits is not None, "OFFLINE_LEASE_GRANT_SCOPE_UNENFORCEABLE", "the grant's tools limit is empty or malformed")
    return limits


def _outside_grant(lease: Mapping[str, Any], request: Mapping[str, Any], tools: ToolLimits | None) -> bool:
    if tools is None:
        return False
    record = request["record"]
    return not tool_call_allowed(
        tools, lease["offline_policy"]["pins"][record]["connector"], record, _arguments(request),
        _pinned_contract(lease, record))


def repeats_an_argument(request: Mapping[str, Any]) -> bool:
    """Do the call's readable arguments repeat a name, at any depth?

    The rules read one of the two values and the tool receives the signed bytes, so it may act on the other.
    """

    repeated = False

    def fields(pairs: list[tuple[str, Any]]) -> None:
        nonlocal repeated
        repeated = repeated or len({_go_text(key) for key, _ in pairs}) != len(pairs)

    json.loads(_content(request).decode("utf-8"), object_pairs_hook=fields)
    return repeated


# --- offline.journal.v1 -------------------------------------------------------


def _ranges(numbers: list[int]) -> list[dict[str, int]]:
    spans: list[dict[str, int]] = []
    for number in numbers:
        if spans and spans[-1]["to"] + 1 == number:
            spans[-1]["to"] = number
        else:
            spans.append({"from": number, "to": number})
    return spans


def _as_go_reads_base64(value: Any) -> Any:
    """keel-enforcer 0.2.0 and earlier skipped line breaks inside base64. Later ones refuse them."""

    return value.replace("\r", "").replace("\n", "") if type(value) is str else value


def _content(request: Mapping[str, Any]) -> bytes:
    return decode(_as_go_reads_base64(request["content"]))


def _go_text(value: str) -> str:
    """Go reads half of a surrogate pair, which JSON can escape on its own, as U+FFFD."""

    return "".join("\ufffd" if "\ud800" <= char <= "\udfff" else char for char in value)


def _go_value(value: Any) -> Any:
    if type(value) is str:
        return _go_text(value)
    if type(value) is list:
        return [_go_value(item) for item in value]
    if type(value) is dict:
        return {_go_text(name): _go_value(item) for name, item in value.items()}
    return value


def _not_json(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _arguments(request: Mapping[str, Any]) -> Any:
    raw = _content(request)
    if len(raw) > MAX_ARGUMENT_BYTES:
        raise ValueError("tool arguments too large")
    # UTF-8 without a byte-order mark, as the enforcer reads it. Given bytes, json.loads would also guess UTF-16.
    text = raw.decode("utf-8")
    try:
        value = json.loads(text, parse_constant=_not_json)
        return _go_value(value) if "\\u" in text else value
    except RecursionError:
        # Far deeper than any schema a lease can pin, so the call conforms to none.
        raise ValueError("tool arguments nested too deep") from None


# The enforcer is written in Go and signs its own JSON form, which equals RFC 8785 only for plain text and
# integers a double holds. Releases up to 0.2.0 journal whatever the caller sent. A value outside that common
# ground can make an honest entry look wrong here, so it leads to insufficient evidence: never to a finding
# against the site, and never to support.
_SAFE_INTEGER = (1 << 53) - 1
UNREADABLE = "OFFLINE_JOURNAL_ENTRY_UNREADABLE"


def _plain_text(value: Any) -> bool:
    return isinstance(value, str) and not any(
        unicodedata.category(char) in {"Cc", "Cs"} or char in "\u2028\u2029" for char in value)


def same_bytes(value: Any) -> bool:
    """Whether Go and RFC 8785 write this signed value as the same bytes."""

    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, Mapping):
            if not all(_plain_text(name) for name in item):
                return False
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)
        elif isinstance(item, str):
            if not _plain_text(item):
                return False
        elif isinstance(item, float) or type(item) is int and abs(item) > _SAFE_INTEGER:
            return False
    return True


def _flat(envelope: Any) -> bool:
    payload = envelope.get("payload") if isinstance(envelope, Mapping) else None
    return (isinstance(payload, Mapping) and _plain_text(envelope.get("signature"))
            and all(type(item) in {str, int} for item in payload.values()) and same_bytes(payload))


def interoperable(request: Any) -> bool:
    """Whether Go and Python judge this request's holder proof alike."""

    if not isinstance(request, Mapping):
        return True
    try:
        content = request["content"]
        exact = base64.b64encode(base64.b64decode(content)).decode() == content
    except (KeyError, TypeError, ValueError):
        exact = not isinstance(request.get("content"), str)
    return (exact and all(_plain_text(request[name]) for name in ("id", "operation", "audience", "record", "source")
                          if isinstance(request.get(name), str))
            and all(_flat(request[name]) for name in ("proof", "review")
                    if isinstance(request.get(name), Mapping) and isinstance(request[name].get("payload"), Mapping)))


def signed_entry(envelope: Any, key: str) -> dict[str, Any] | None:
    """The payload of a journal entry, or None when this verifier cannot reproduce the bytes that were signed."""

    try:
        return signed_payload(dict(envelope), key, DECISION)
    except (InvalidSignature, ValueError, binascii.Error, RecursionError):
        if isinstance(envelope, Mapping) and not same_bytes(envelope.get("payload")):
            return None
        raise


def _arguments_valid(policy: Mapping[str, Any], request: Mapping[str, Any]) -> bool:
    try:
        args = _arguments(request)
    except (ValueError, binascii.Error):
        return False
    schema = policy["schemas"].get(request["record"])
    return (type(args) is dict and schema is not None and valid_schema(args, schema, profile=PRODUCT)
            and (request["record"] != "ai.generate" or args.get("model") == policy["model"]))


class RateHistory:
    """The upper time bounds of prior allows, counted by cutoff: how many are ``>= lower - window``.

    Each window keeps a min-heap of the bounds still at or above its last cutoff. The journal's replay
    times never decrease, so a bound that falls below a cutoff never counts again for that window and
    each bound is pushed and popped at most once per window. Bounds may arrive in any order. A cutoff
    lower than the window's last one falls back to a full count, so the answer is always exact.
    """

    def __init__(self, uppers: Iterable[int] = ()) -> None:
        self.uppers: list[int] = []
        self._windows: dict[int, list] = {}  # window -> [cutoff, heap]
        for upper in uppers:
            self.add(upper)

    def add(self, upper: int) -> None:
        self.uppers.append(upper)
        for cutoff, heap in self._windows.values():
            if upper >= cutoff:
                heapq.heappush(heap, upper)

    def count(self, lower: int, window: int) -> int:
        cutoff = lower - window
        state = self._windows.get(window)
        if state is None:
            heap = [upper for upper in self.uppers if upper >= cutoff]
            heapq.heapify(heap)
            self._windows[window] = [cutoff, heap]
            return len(heap)
        if cutoff < state[0]:
            return sum(upper >= cutoff for upper in self.uppers)
        state[0] = cutoff
        heap = state[1]
        while heap and heap[0] < cutoff:
            heapq.heappop(heap)
        return len(heap)


def _replay(lease: Mapping[str, Any], request: Mapping[str, Any], lower: int,
            allowed_upper: "RateHistory | Iterable[int]", tools: ToolLimits | None = None, *,
            recorded: str | None = None):
    """The answer the signed rules give. ``recorded`` is the reason the entry gives for a refusal.

    A v2 journal may come from keel-enforcer 0.1.0, which read the last of two equal names and went on. That
    answer stays valid for a v2 lease unless the entry says it refused the repeat.
    """

    policy = lease["offline_policy"]
    if not _arguments_valid(policy, request):
        return "deny", None, "invalid_tool_arguments"
    if (lease.get("type") != LEASE_V2 or recorded == "repeated_argument") and repeats_an_argument(request):
        return "deny", None, "repeated_argument"
    if _outside_grant(lease, request, tools):
        return "deny", None, "outside_grant"
    history = allowed_upper if isinstance(allowed_upper, RateHistory) else RateHistory(allowed_upper)
    decision, rule = outcome(policy, request, _arguments(request),
                             lambda window: history.count(lower, window), profile=PRODUCT)
    reason = {"allow": None, "deny": "policy_denied", "throttle": "rate_exceeded", "review": "pending"}[decision]
    return decision, rule, reason


def _check_schema_readable(lease: Mapping[str, Any], request: Mapping[str, Any], what: str) -> None:
    """An older lease may pin a schema this verifier cannot read as the site did. Its allow is then not judged."""

    refusal = schema_refusal(lease["offline_policy"]["schemas"].get(request["record"]))
    if refusal is not None:
        raise _insufficient("OFFLINE_JOURNAL_SCHEMA_UNSUPPORTED",
                            f"{what} allows a call to {request['record']}, whose pinned schema Go and Python may read "
                            f"differently ({refusal}); the call can be neither confirmed nor refuted")


def _holder_proof(request: Mapping[str, Any], lease: Mapping[str, Any]) -> str:
    request = {**request, "content": _as_go_reads_base64(request["content"]), "proof": {
        **request["proof"], "signature": _as_go_reads_base64(request["proof"]["signature"])}}
    value = verify_holder(request, dict(lease), operation=OPERATION)
    raw = decode(request["content"])
    if not (request["record"] in lease["records"] and request["source"] in lease["sources"]
            and 0 < len(raw) <= MAX_ARGUMENT_BYTES):
        raise ValueError("request outside lease scope")
    return value


def _revocation(envelope: Any, lease: Mapping[str, Any], issuer_key: str,
                issuer_keys: Iterable[Mapping[str, Any]] = ()) -> dict[str, Any]:
    # After a key rotation Keel signs a revocation for an older lease with its current key. Such a
    # revocation names that key in its signed issuer_key_id: the key must be a pinned Keel key that was
    # active when the revocation was issued. A revocation that names no key is checked against the
    # lease's own issuer key, as before.
    payload = envelope.get("payload") if isinstance(envelope, Mapping) else None
    if isinstance(payload, Mapping) and "issuer_key_id" in payload:
        issued = payload.get("issued")
        key = _issuer_key(issuer_keys, payload["issuer_key_id"], issued) if _int(issued, minimum=1) else None
        if key is None:
            raise ValueError("revocation names no pinned Keel key active when it was issued")
    else:
        key = issuer_key
    revoke = signed_payload(dict(envelope), key, REVOCATION)
    if not (revoke["project"] == lease["project"] and revoke["lease_id"] == lease["id"]
            and revoke["target"] in {"write", "status"} and _int(revoke["epoch"], minimum=1)
            and _int(revoke["issued"], minimum=1)):
        raise ValueError("revocation is not for this lease")
    return revoke


def _lease_decisions(lease: Mapping[str, Any], reports: list[Mapping[str, Any]]) -> dict[int, Mapping[str, Any]]:
    chain: dict[int, Mapping[str, Any]] = {}
    for envelope in reports:
        try:
            decision = signed_entry(envelope, lease["enforcer_key"])
        except (InvalidSignature, ValueError, binascii.Error, RecursionError):
            raise _disproved("OFFLINE_JOURNAL_SIGNATURE_INVALID",
                             "a journal entry is not signed by the lease's enforcer key") from None
        if decision is None:
            raise Finding("insufficient_evidence", UNREADABLE,
                          "a journal entry holds a value (a control or line-separator character, a number that is "
                          "not a plain integer, or a very large integer) whose signed bytes this verifier cannot "
                          "reproduce, so its signature was not checked; this is not a sign of tampering")
        _check(decision["enforcer"] == lease["enforcer"] and decision["holder"] == lease["holder"]
               and decision["epoch"] == lease["epoch"] and decision["lease_policy"] == lease["policy"]
               and decision["edge_digest"] == lease["edge_digest"]
               and decision.get("site") == lease["site"] and decision.get("anchor") == lease["anchor"]
               and decision["provenance"] == "agent_reported",
               "OFFLINE_JOURNAL_IDENTITY",
               "journal entry names a different enforcer, agent, epoch, policy, site or anchor")
        sequence = decision["sequence"]
        _check(_int(sequence, minimum=1) and sequence <= MAX_SEQUENCE and decision["decision"] in DECISIONS,
               "OFFLINE_JOURNAL_SEQUENCE", "journal entry has an invalid sequence or decision")
        if sequence in chain:
            _check(chain[sequence] == envelope, "OFFLINE_JOURNAL_CONFLICT",
                   f"two different journal entries are signed for sequence {sequence}")
            continue
        chain[sequence] = envelope
    return chain


def check_journal(lease: Mapping[str, Any], issuer_key: str, reports: list[Mapping[str, Any]],
                  revocations: list[Any], issuer_keys: Iterable[Mapping[str, Any]] = (),
                  edge: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Walk one lease's journal. Raises ``Finding`` for a verdict other than supported.

    ``issuer_keys`` are Keel's pinned Permit keys, for revocations signed after a key rotation. ``edge`` is
    the signed payload of the grant the lease names. A v3 lease needs it.
    """

    issuer_keys = list(issuer_keys)
    tools = _grant_tools(lease, edge)

    chain = _lease_decisions(lease, reports)
    issued = []
    for envelope in revocations:
        try:
            issued.append(_revocation(envelope, lease, issuer_key, issuer_keys))
        except (*_MALFORMED, InvalidSignature):
            raise _disproved("OFFLINE_JOURNAL_REVOCATION_INVALID",
                             "a listed revocation is not a Keel revocation for this lease") from None
    revoked_since = min((revoke["issued"] for revoke in issued if revoke["target"] == "write"), default=None)
    prices, hold = lease["prices_usd_micros"], lease["hold"]
    remaining, previous, counter, floor = lease["uses"], "", 0, None
    allowed_upper = RateHistory()
    allowed_requests: set[str] = set()
    spent = 0
    closed_at = None
    unchecked: list[int] = []
    repeated: list[int] = []
    unreproduced: list[int] = []  # refusals the lease's rules, as read here, do not give
    timing = dict.fromkeys(REVOCATION_TIMING, 0)
    sequence = 0
    while sequence + 1 in chain:
        sequence += 1
        envelope = chain[sequence]
        decision = envelope["payload"]
        kind = decision["decision"]
        charge = int(kind == "allow")
        if closed_at is not None:
            _check(not charge, "OFFLINE_JOURNAL_ALLOW_AFTER_REVOCATION",
                   f"entry {sequence} allows a call after the enforcer installed the revocation")
        _check(decision["predecessor"] == previous and _int(decision["before"]) and _int(decision["after"])
               and decision["before"] == remaining and decision["after"] == remaining - charge >= 0,
               "OFFLINE_JOURNAL_CHAIN_BROKEN", f"entry {sequence} breaks the chain or the call balance")
        if lease["anchor"] == "tpm":
            observed = decision.get("tpm_counter")
            _check(_int(observed) and observed > counter, "OFFLINE_JOURNAL_COUNTER_REGRESSED",
                   f"entry {sequence} does not raise the hardware counter")
            counter = observed
        # A zero bound means the enforcer had no clock reading, as in the rehearsal records.
        lower, upper = (None if bound == 0 and type(bound) is int else bound
                        for bound in (decision.get("lower_time"), decision.get("upper_time")))
        _check(all(bound is None or _int(bound, minimum=1) for bound in (lower, upper))
               and (lower is None or upper is None or lower <= upper),
               "OFFLINE_JOURNAL_TIME_INVALID", f"entry {sequence} has malformed time bounds")
        if lower is not None and decision.get("reason") != "untrusted_time":
            _check(floor is None or lower >= floor, "OFFLINE_JOURNAL_TIME_ORDER",
                   f"entry {sequence} is earlier than the entry before it")
            floor = lower
        request = decision.get("request")
        undecided = False
        if request is not None and kind not in {"policy", "status"}:
            alike = interoperable(request)
            try:
                proof = _holder_proof(request, lease)
            except (*_MALFORMED, InvalidSignature):
                undecided = not alike and decision["proof_valid"] is True
                _check(undecided or decision["proof_valid"] is False and not charge, "OFFLINE_JOURNAL_HOLDER_PROOF",
                       f"entry {sequence} reports an invalid holder proof as valid")
                proof = None
            else:
                undecided = not alike and decision["proof_valid"] is False
                if not undecided and decision["proof_valid"] is False and kind == "deny":
                    unreproduced.append(sequence)
                    proof = None
                else:
                    _check(undecided or decision["proof_valid"] is True and proof == decision["request_digest"],
                           "OFFLINE_JOURNAL_HOLDER_PROOF", f"entry {sequence} misreports the holder proof")
            if undecided:
                unchecked.append(sequence)
        else:
            proof = None
        if charge:
            _check(undecided or proof is not None, "OFFLINE_JOURNAL_HOLDER_PROOF", f"entry {sequence} allows without holder proof")
            _check(lower is not None and upper is not None and lease["not_before"] <= lower
                   and upper < lease["expires"], "OFFLINE_JOURNAL_TIME_OUTSIDE_LEASE",
                   f"entry {sequence} allows a call outside the lease's time")
            _check(request["record"] in lease["records"], "OFFLINE_JOURNAL_DECISION_NOT_GIVEN",
                   f"entry {sequence} allows a tool the lease does not name")
            expected, rule, _reason = _replay(lease, request, lower, allowed_upper, tools)
            given = expected == "allow" and rule is not None and rule["index"] == decision.get("rule_index")
            if not given and not undecided:
                _check_schema_readable(lease, request, f"entry {sequence}")
            _check(given or undecided, "OFFLINE_JOURNAL_DECISION_NOT_GIVEN",
                   f"entry {sequence} allows a call the lease's policy does not allow")
            pins = lease["offline_policy"].get("pins")
            if pins is not None:
                # D18: the enforcer writes the pin it forwarded under into every allow.
                pin = pins[request["record"]]
                _check(decision.get("destination") == pin["destination"]
                       and decision.get("schema_digest") == pin["schema_digest"], "OFFLINE_JOURNAL_PIN_MISMATCH",
                       f"entry {sequence} allows {request['record']} without its pinned destination and schema")
            cost = decision.get("cost_usd_micros")
            _check(_int(cost) and cost == prices[request["record"]], "OFFLINE_JOURNAL_COST_INVALID",
                   f"entry {sequence} charges a cost other than the lease's price")
            spent += cost
            _check(lease["uses"] - remaining + 1 <= hold["calls"] and spent <= hold["usd_micros"],
                   "OFFLINE_JOURNAL_HOLD_EXCEEDED", f"entry {sequence} spends beyond the lease's hold")
            # The enforcer answers a retry of an admitted request with the first admission. A second
            # allow for the same request id would charge it twice.
            _check(type(request.get("id")) is str and request["id"] not in allowed_requests,
                   "OFFLINE_JOURNAL_REQUEST_REPEATED", f"entry {sequence} admits request {request.get('id')!r} again")
            allowed_requests.add(request["id"])
            if repeats_an_argument(request):
                repeated.append(sequence)
            allowed_upper.add(upper)
            if revoked_since is not None:
                timing[_revocation_timing(lower, upper, revoked_since)] += 1
        elif kind in {"deny", "throttle", "review"}:
            reason = decision["reason"]
            if kind != "deny" and reason not in POLICY_REASONS:
                # A review or throttle this claim cannot replay is listed, never passed over.
                unchecked.append(sequence)
            elif reason in POLICY_REASONS and not undecided:
                # A refusal gives nobody anything and no call ran on it. One this verifier does not reach is
                # listed, and the entries after it are still checked: only an allow the rules do not give
                # disproves the journal.
                reproduced = proof is not None and lower is not None
                if reproduced:
                    expected, rule, expected_reason = _replay(lease, request, lower, allowed_upper, tools,
                                                              recorded=reason)
                    reproduced = (expected == kind and expected_reason == reason
                                  and (rule is None or rule["index"] == decision.get("rule_index")))
                if not reproduced and sequence not in unreproduced[-1:]:
                    unreproduced.append(sequence)
            if "refused_revocation" in decision:
                _check(kind == "deny" and reason == "invalid_revocation", "OFFLINE_JOURNAL_REVOCATION_HIDDEN",
                       f"entry {sequence} misreports a refused revocation")
                try:
                    _revocation(decision["refused_revocation"], lease, issuer_key, issuer_keys)
                except (*_MALFORMED, InvalidSignature):
                    pass
                else:
                    raise _disproved("OFFLINE_JOURNAL_REVOCATION_HIDDEN",
                                     f"entry {sequence} refuses a valid Keel revocation")
            if "observation" in decision:
                unchecked.append(sequence)
        elif kind == "policy" and decision.get("reason") == "revocation_installed" and "revocation" in decision:
            try:
                revoke = _revocation(decision["revocation"], lease, issuer_key, issuer_keys)
            except (*_MALFORMED, InvalidSignature):
                raise _disproved("OFFLINE_JOURNAL_REVOCATION_INVALID",
                                 f"entry {sequence} installs a revocation Keel did not sign") from None
            _check(decision["revocation"] in revocations, "OFFLINE_JOURNAL_REVOCATION_INVALID",
                   f"entry {sequence} installs a revocation that is not in the export")
            if revoke["target"] == "write" and revoke["epoch"] >= lease["epoch"]:
                closed_at = sequence
        else:
            # Monitor notices and status disclosures are not checked by this claim.
            unchecked.append(sequence)
        remaining -= charge
        previous = digest(envelope)
    highest = max(chain, default=0)
    missing = sorted(set(range(1, highest + 1)) - set(chain))
    return {
        "chain": chain,
        "contiguous": sequence,
        "highest": highest,
        "missing": _ranges(missing),
        "closed_at": closed_at,
        "unchecked": unchecked,
        # Calls a v2 site allowed although their arguments repeat a name.
        "repeated_arguments": repeated,
        "unreproduced_refusals": unreproduced,
        "allows": sum(row["payload"]["decision"] == "allow" for row in chain.values()),
        "revocation_issued": revoked_since,
        "revocation_timing": timing,
        # Deprecated alias of at_or_after_revocation, kept for readers of the first output.
        "decided_after_revocation": timing["at_or_after_revocation"],
    }


REVOCATION_TIMING = ("before_revocation", "at_or_after_revocation", "overlaps_revocation", "time_unavailable")


def _revocation_timing(lower: Any, upper: Any, revoked: int) -> str:
    """Where an allow's signed time interval falls against the revocation's issue time.

    The enforcer signs an interval, not an instant: an allow whose interval contains the
    issue time may have been decided before or after it, and is counted as overlapping.
    """

    if not (_int(lower) and _int(upper)):
        return "time_unavailable"
    if upper < revoked:
        return "before_revocation"
    if lower >= revoked:
        return "at_or_after_revocation"
    return "overlaps_revocation"


def journal_verdict(walk: Mapping[str, Any]) -> tuple[str, str, str]:
    if walk["missing"]:
        spans = ", ".join(f"{span['from']}-{span['to']}" if span["from"] != span["to"] else str(span["from"])
                          for span in walk["missing"])
        return "insufficient_evidence", "OFFLINE_JOURNAL_GAP", f"journal is missing entries {spans}"
    if walk["unchecked"]:
        return ("insufficient_evidence", "OFFLINE_JOURNAL_ENTRY_UNCHECKED",
                f"entries {walk['unchecked']} are records this claim does not replay (monitor, status, a "
                "review or throttle with a reason it does not know, or a call that the site and this verifier "
                "may read differently)")
    if walk["unreproduced_refusals"]:
        return ("insufficient_evidence", "OFFLINE_JOURNAL_REFUSAL_NOT_REPRODUCED",
                f"entries {walk['unreproduced_refusals']} are refusals the lease's rules do not give as this verifier "
                "reads them; no call ran on them, and every allowed call agrees with the rules")
    if walk["closed_at"] is None:
        return ("insufficient_evidence", "OFFLINE_JOURNAL_TAIL_UNKNOWN",
                f"journal ends at entry {walk['highest']} without an installed revocation; the tail is unknown")
    if walk["closed_at"] != walk["highest"]:
        return ("insufficient_evidence", "OFFLINE_JOURNAL_ENTRIES_AFTER_CLOSE",
                "journal continues after the installed revocation")
    return ("supported", "OFFLINE_JOURNAL_CLOSED",
            f"journal of {walk['highest']} entries is unbroken and ends with the installed revocation")


def _withdrawn(entry: Mapping[str, Any]) -> bool:
    """The manifest says this key was revoked or compromised, at whatever time."""

    return (entry.get("status") in {"revoked", "compromised"}
            or any(entry.get(name) is not None for name in ("revoked_at", "compromised_at")))


def check_collection_receipts(receipts: Any, lease: Mapping[str, Any], issuer_key: str,
                              issuer_keys: Iterable[Mapping[str, Any]], walk: Mapping[str, Any]) -> int:
    """The highest journal entry Keel acknowledged, or 0. Raises ``Finding`` for a receipt the journal contradicts.

    ``receipts`` are the ``inspection.collection.v1`` envelopes of one lease. Each names the last entry Keel
    held (``sequence``) and that entry's digest (``head``), which through the chain fixes every entry before it.

    A receipt carries no time. When its key was later revoked or compromised, nothing says which came first:
    the receipt must still verify, and is then left out. It neither supports the journal nor contradicts it.
    """

    invalid = "OFFLINE_JOURNAL_RECEIPT_INVALID"
    _check(isinstance(receipts, list), invalid, "receipts must be a list")
    issuer_keys = list(issuer_keys)
    withdrawn = {entry.get("key_id") for entry in issuer_keys if _withdrawn(entry)}
    lease_key_withdrawn = any(_withdrawn(entry) and entry.get("public_key") == "ed25519:" + issuer_key
                              for entry in issuer_keys)
    unmarked = [{**entry, "status": "active", "revoked_at": None, "compromised_at": None} if _withdrawn(entry)
                else entry for entry in issuer_keys]
    witnessed = 0
    for number, envelope in enumerate(receipts, 1):
        try:
            # As for a revocation: a receipt that names a key is checked against that pinned key, one that
            # names none against the lease's own issuer key.
            named = "issuer_key_id" in envelope["payload"]
            key = _issuer_key(unmarked, envelope["payload"]["issuer_key_id"], None) if named else issuer_key
            if key is None:
                raise ValueError("it names no pinned Keel key")
            receipt = signed_payload(dict(envelope), key, COLLECTION)
        except (*_MALFORMED, InvalidSignature) as exc:
            raise _disproved(invalid, f"collection receipt {number} is not signed by Keel: "
                             f"{str(exc) or type(exc).__name__}") from None
        sequence, head = receipt.get("sequence"), receipt.get("head")
        _check(receipt.get("lease_id") == lease["id"], invalid, f"collection receipt {number} is for another lease")
        _check(_int(sequence, minimum=1) and _text(head), invalid,
               f"collection receipt {number} names no entry and head")
        if envelope["payload"]["issuer_key_id"] in withdrawn if named else lease_key_withdrawn:
            continue
        _check(sequence <= walk["highest"], "OFFLINE_JOURNAL_RECEIPT_CONFLICT",
               f"Keel received entry {sequence}, and the journal ends at entry {walk['highest']}")
        if sequence not in walk["chain"]:
            continue  # a gap, which is its own verdict
        _check(digest(walk["chain"][sequence]) == head, "OFFLINE_JOURNAL_RECEIPT_CONFLICT",
               f"entry {sequence} is not the entry Keel received")
        witnessed = max(witnessed, sequence)
    return witnessed


def witnessed_verdict(walk: Mapping[str, Any], witnessed: int) -> tuple[str, str, str]:
    """``journal_verdict``, supported only when Keel acknowledged the journal up to its last entry."""

    verdict, code, message = journal_verdict(walk)
    if verdict != "supported":
        return verdict, code, message
    if witnessed < walk["highest"]:
        first, last = witnessed + 1, walk["highest"]
        return ("insufficient_evidence", "OFFLINE_JOURNAL_UNWITNESSED",
                "the journal is unbroken, but Keel has not acknowledged "
                f"{f'entry {last}' if first == last else f'entries {first} to {last}'}; "
                "whoever holds the enforcer key could have written them (a receipt signed by a key since revoked or "
                "compromised does not count)")
    return verdict, code, (f"{message}, and Keel signed a receipt for its last entry (the receipt carries no time, so "
                           "the validity window of the key that signed it was not checked)")


# --- offline.execution.v1 -----------------------------------------------------


# A receipt says how far a call got, and what the tool answered if it was sent. What the tool answered is
# the tool's word: a tool can act and then report an error, so its error never shows that nothing happened.
#
# What the receiver answers when it refused the call before taking it up, now or before: nothing was sent
# and it does not count the call. Its other refusals (blocked, duplicate, conflict, invalid, superseded,
# state_missing) can follow a delivery that ran.
NOT_FORWARDED = frozenset({"deadline", "destination_mismatch", "exhausted", "money_moving_offline",
                           "policy_refused", "revoked", "stale_sequence"})
# The receiver took the call up and never sent tools/call. It counts the call, and the tool did not get it.
NOT_CALLED = "tool_not_called"
# tools/call was sent and the tool answered with a failure. It may have acted first.
TOOL_FAILED = "tool_failed"
# Receivers before keel-enforcer 0.3.0 wrote this for a tool's failure, for a call never sent and for their
# own refusal of a money-moving tool alike. The receipt does not say which.
LEGACY_TOOL_REFUSED = "tool_refused"
# Dispositions of a call the receiver took up and counts, whatever became of it. One for a call the
# journal does not allow is a contradiction.
TAKEN_UP = frozenset({"committed", TOOL_FAILED, NOT_CALLED, LEGACY_TOOL_REFUSED})


def check_execution(lease: Mapping[str, Any], walk: Mapping[str, Any]) -> dict[str, Any]:
    """Hold the receiver's records in a checked journal to its allow entries. Raises ``Finding`` for a contradiction.

    Only the unbroken start of the journal is read: past a gap, the entry a record answers may be a missing one.
    Returns the allow entries by what the receiver said of them, as sequences:

    - ``confirmed_run``: the tool was sent the call and reported success.
    - ``confirmed_not_run``: the receiver did not send the call to the tool.
    - ``tool_reported_failure``: the tool was sent the call and reported a failure. It may have acted first.
    - ``tool_refused_stage_unknown``: an older receiver's ``tool_refused``, which does not say whether the
      tool was sent the call.
    - ``resolved_by_operator``: the outcome was unknown and a person stated one.
    - ``without_receipt``: nothing that settles the call.

    Only the first two settle a call. A later record never makes a call more settled than an earlier one
    left it: once the receiver has shown that it took a call up, a refusal of that call does not show that
    the call did not run.
    """

    invalid, unjournaled = "OFFLINE_EXECUTION_RECORD_INVALID", "OFFLINE_EXECUTION_CALL_NOT_JOURNALED"
    allows: dict[str, dict[str, Any]] = {}  # request id -> its allow entry; check_journal admits an id once
    said: dict[int, str] = {}
    refused: set[int] = set()  # allow entries the receiver says it did not forward
    order = unknown = 0

    def answered(record: Mapping[str, Any]) -> dict[str, Any] | None:
        entry = allows.get(record["id"])
        if entry is None or record["digest"] != entry["request_digest"]:
            return None
        # Receivers before these fields leave them out.
        return entry if all(record[name] == entry[name] for name in ("sequence", "decision_digest")
                            if name in record) else None

    for sequence in range(1, walk["contiguous"] + 1):
        envelope = walk["chain"][sequence]
        decision = envelope["payload"]
        records = decision.get("receiver_records", [])
        _check(isinstance(records, list), invalid, f"receiver_records of entry {sequence} is not a list")
        for signed in records:
            payload = signed.get("payload") if isinstance(signed, Mapping) else None
            kind = payload.get("type") if isinstance(payload, Mapping) else None
            _check(_text(kind), invalid, f"entry {sequence} carries a receiver record without a type")
            if kind not in {SERVICE_RECEIPT, RESOLUTION, RECEIVER_STATE}:
                unknown += 1
                continue
            try:
                record = signed_payload(dict(signed), lease["service_key"], kind)
            except (*_MALFORMED, InvalidSignature):
                raise _disproved(invalid, f"entry {sequence} carries a {kind} the lease's receiver key did not "
                                 "sign") from None
            _check(record.get("lease_id") == lease["id"], invalid, f"entry {sequence} carries a {kind} for another lease")
            if kind == RECEIVER_STATE:
                used, highest = record.get("used"), record.get("highest_sequence", 0)
                _check(_int(used) and _int(highest) and type(record.get("pending")) is str, invalid,
                       f"entry {sequence} carries a malformed {kind}")
                taken, possible = used + bool(record["pending"]), len(allows) - len(refused)
                _check(taken <= possible, unjournaled,
                       f"at entry {sequence} the receiver had taken {taken} calls and the journal allows {possible}"
                       + (f", without the {len(refused)} it says it did not forward" if refused else ""))
                forwarded = {entry["sequence"] for entry in allows.values()} - refused
                _check(highest == 0 or highest in forwarded, unjournaled,
                       f"at entry {sequence} the receiver had taken a call for entry {highest}, which the journal does "
                       "not show as one")
                continue
            _check(type(record.get("id")) is str and type(record.get("digest")) is str and _int(record.get("order")),
                   invalid, f"entry {sequence} carries a malformed {kind}")
            entry = answered(record)
            if kind == RESOLUTION:
                # The receiver had this call pending, so it had taken it.
                _check(entry is not None, unjournaled,
                       f"at entry {sequence} an operator resolved call {record['id']!r}, which no earlier entry allows")
                refused.discard(entry["sequence"])
                if said.get(entry["sequence"]) != "run":
                    said[entry["sequence"]] = "operator"
                continue
            disposition = record.get("disposition")
            _check(_text(disposition), invalid, f"entry {sequence} carries a malformed {kind}")
            if disposition != "invalid":  # refused before the receiver's state was read: order is 0
                # A receiver whose state was lost says state_missing and counts from the start again.
                _check(record["order"] > order or disposition == "state_missing", "OFFLINE_EXECUTION_ORDER",
                       f"entry {sequence} carries receiver receipt {record['order']} after receipt {order}")
                order = record["order"]
            if disposition in TAKEN_UP:
                _check(entry is not None, unjournaled,
                       f"at entry {sequence} the receiver reports call {record['id']!r} as {disposition}, and no "
                       "earlier entry allows that call")
            if entry is None:
                continue
            number, before = entry["sequence"], said.get(entry["sequence"])
            if disposition in TAKEN_UP:
                refused.discard(number)
            if disposition == "committed":
                said[number] = "run"
            elif disposition == TOOL_FAILED:
                if before != "run":
                    said[number] = "failed"
            elif disposition == LEGACY_TOOL_REFUSED:
                # Never "not_run": the receipt does not say that the tool was not sent the call.
                if before in (None, "not_run"):
                    said[number] = "stage_unknown"
            elif disposition == NOT_CALLED or disposition in NOT_FORWARDED:
                # Only for a call nothing was known of. After a tool failure, an operator's resolution or an
                # older tool_refused, the receiver has shown that it took the call up.
                if before is None:
                    said[number] = "not_run"
                    if disposition in NOT_FORWARDED:
                        refused.add(number)
            elif disposition == "duplicate" and before == "not_run" and number in refused:
                # It refused the call, and now says it has a record of taking it up.
                del said[number]
                refused.discard(number)
        if decision["decision"] == "allow":
            allows[decision["request"]["id"]] = {"sequence": sequence, "decision_digest": digest(envelope),
                                                 "request_digest": decision["request_digest"]}
    sequences = [entry["sequence"] for entry in allows.values()]
    return {
        "allows": len(sequences),
        "confirmed_run": [number for number in sequences if said.get(number) == "run"],
        "confirmed_not_run": [number for number in sequences if said.get(number) == "not_run"],
        "tool_reported_failure": [number for number in sequences if said.get(number) == "failed"],
        "tool_refused_stage_unknown": [number for number in sequences if said.get(number) == "stage_unknown"],
        "resolved_by_operator": [number for number in sequences if said.get(number) == "operator"],
        "without_receipt": [number for number in sequences if number not in said],
        "unknown_records": unknown,
    }


FILE_MODE_LIMIT = ("the site kept its counter in a file, not in a TPM, so a restored backup cannot be ruled out: calls made "
                   "before a restore and not yet uploaded would be missing from this export, and nothing in it would "
                   "show that")


def _with_limit(lease: Mapping[str, Any], message: str) -> str:
    return f"{message}; {FILE_MODE_LIMIT}" if lease["anchor"] == "file" else message


def execution_verdict(walk: Mapping[str, Any], calls: Mapping[str, Any], *, complete: bool,
                      anchor: str) -> tuple[str, str, str]:
    """``complete``: offline.journal.v1 is supported. It decides only a journal that shows no calls at all.

    ``anchor`` is where the lease says the site keeps its counter. In file mode a full backup of the site can be
    restored and its calls made again, and the export then shows one run of them. The records agree with the
    journal; they do not confirm how often the tool ran.
    """

    counts = (f"of {calls['allows']} allowed calls the receiver confirms {len(calls['confirmed_run'])} run and "
              f"{len(calls['confirmed_not_run'])} not run")
    if walk["missing"]:
        return ("insufficient_evidence", "OFFLINE_EXECUTION_JOURNAL_INCOMPLETE",
                f"the journal has a gap after entry {walk['contiguous']}; before it, {counts}")
    open_calls = []
    if calls["tool_reported_failure"]:
        open_calls.append(f"entries {calls['tool_reported_failure']} were sent to the tool, which reported a failure, "
                          "which does not show that it did nothing")
    if calls["tool_refused_stage_unknown"]:
        open_calls.append(f"entries {calls['tool_refused_stage_unknown']} have a tool_refused receipt from an older "
                          "receiver, which does not say whether the tool was sent the call")
    if calls["resolved_by_operator"]:
        open_calls.append(f"entries {calls['resolved_by_operator']} rest on an operator's word")
    if calls["without_receipt"]:
        open_calls.append(f"entries {calls['without_receipt']} have no receipt that settles them, which does not "
                          "show that nothing ran")
    if open_calls:
        return "insufficient_evidence", "OFFLINE_EXECUTION_UNCONFIRMED", f"{counts}; {'; '.join(open_calls)}"
    if not calls["allows"] and not complete:
        return ("insufficient_evidence", "OFFLINE_EXECUTION_NO_CALLS_SHOWN",
                "the journal allows no call, and it is not established that the journal is complete")
    if anchor == "file":
        return "supported", "OFFLINE_EXECUTION_RECORDS_MATCH", f"{counts}; {FILE_MODE_LIMIT}"
    return "supported", "OFFLINE_EXECUTION_CONFIRMED", counts


# --- offline.accounting.v1 ----------------------------------------------------


def _pair(money: int = 0, calls: int = 0) -> dict[str, int]:
    return {"usd_micros": money, "calls": calls}


def _ledger_rows(events: list[Mapping[str, Any]]) -> tuple[dict, dict, dict]:
    spends: dict[str, dict[str, Any]] = {}
    holds: dict[str, dict[str, list]] = {}
    remainders: dict[str, dict[str, int]] = {}
    for event in sorted(events, key=lambda row: row["seq"]):
        part = event.get("conservation")
        if isinstance(part, Mapping) and part.get("version") == "keel.budget_partition_event.v2":
            # Each signed event states both running balances. A carve from a slice moves the slice's
            # balance in parent_remainder, so the latest of either is the slice's remainder.
            remainders[part["child_allocation_id"]] = dict(part["child_remainder"])
            if part.get("parent_allocation_id") is not None and isinstance(part.get("parent_remainder"), Mapping):
                remainders[part["parent_allocation_id"]] = dict(part["parent_remainder"])
            move = part["movement"]
            key = event.get("idempotency_key")
            if move["kind"] == "spend" and isinstance(key, str) and key.startswith((SPEND_PREFIX, RESERVATION_PREFIX)):
                _check(key not in spends, "OFFLINE_ACCOUNTING_DUPLICATE_CHARGE", f"ledger charges {key} twice")
                spends[key] = {"seq": event["seq"], "allocation_id": part["child_allocation_id"],
                               "agent": part["child_agent_id"], "amount": (move["usd_micros"], move["calls"]),
                               "marker": event.get("reservation_id")}
            continue
        reservation = event.get("reservation_id")
        if event.get("transition") in {"reserve", "release"} and isinstance(reservation, str) \
                and reservation.startswith(RESERVATION_PREFIX):
            lease_id = reservation.removeprefix(RESERVATION_PREFIX)
            holds.setdefault(lease_id, {"reserve": [], "release": []})[event["transition"]].append(event)
    return spends, holds, remainders


def _hold_amounts(rows: list[Mapping[str, Any]], allocation_id: str) -> tuple[int, int] | None:
    money = calls = 0
    for row in rows:
        if row.get("allocation_id") != allocation_id or not _int(row.get("amount")):
            return None
        if row.get("unit") == "usd_micros":
            money += row["amount"]
        elif row.get("unit") == "calls":
            calls += row["amount"]
        else:
            return None
    return money, calls


def account_lease(lease: Mapping[str, Any], walk: Mapping[str, Any], spends: dict, holds: dict,
                  remainders: dict) -> tuple[dict[str, Any], Finding | None]:
    """Join one lease's allowed entries to the signed ledger. Consumes matched ``spends``.

    Raises ``Finding`` when the ledger contradicts the lease. Returns the detail and, when the
    join is consistent but does not establish the claim, the finding to report instead of supported.
    The slice-wide check, across every lease on the slice, is made by the caller.
    """

    allocation = lease["allocation"]["allocation_id"]
    hold = lease["hold"]
    rows = holds.pop(lease["id"], {"reserve": [], "release": []})
    units = {row.get("unit") for row in rows["reserve"]}
    reserved = _hold_amounts(rows["reserve"], allocation)
    _check(len(rows["reserve"]) == 2 and units == {"usd_micros", "calls"}
           and reserved == (hold["usd_micros"], hold["calls"]), "OFFLINE_ACCOUNTING_HOLD_MISMATCH",
           f"ledger hold for lease {lease['id']} does not match the lease")
    settled_money = settled_calls = 0
    uncharged = []
    charged_at: dict[int, int] = {}  # entry sequence -> ledger seq of its charge
    for sequence, envelope in sorted(walk["chain"].items()):
        if sequence > walk["contiguous"]:
            break  # entries past a gap were not replayed, so they are not joined
        row = envelope["payload"]
        if row["decision"] != "allow":
            continue
        charge = spends.pop(SPEND_PREFIX + digest(envelope), None)
        if charge is None:
            uncharged.append(sequence)
            continue
        _check(charge["allocation_id"] == allocation and charge["agent"] == lease["holder"]
               and charge["amount"] == (row.get("cost_usd_micros"), 1), "OFFLINE_ACCOUNTING_CHARGE_MISMATCH",
               f"ledger charge for entry {sequence} is on another slice or for another amount")
        settled_money += charge["amount"][0]
        settled_calls += 1
        charged_at[sequence] = charge["seq"]
    left_money, left_calls = hold["usd_micros"] - settled_money, hold["calls"] - settled_calls
    _check(left_money >= 0 and left_calls >= 0, "OFFLINE_ACCOUNTING_HOLD_EXCEEDED",
           f"ledger charges lease {lease['id']} beyond its hold")
    unreported = spends.pop(RESERVATION_PREFIX + lease["id"] + UNREPORTED_SUFFIX, None)
    if unreported is None and uncharged:
        raise _disproved("OFFLINE_ACCOUNTING_MISSING_CHARGE",
                         f"allowed entries {uncharged} of lease {lease['id']} have no ledger charge")
    released = _hold_amounts(rows["release"], allocation)
    _check(released is not None, "OFFLINE_ACCOUNTING_RELEASE_MISMATCH",
           f"ledger release for lease {lease['id']} is on another slice or malformed")
    # D14: only a lease whose signed anchor is tpm may free unused calls. A file-mode close charges them.
    _check(lease["anchor"] == "tpm" or released[1] == 0, "OFFLINE_ACCOUNTING_FILE_MODE_RELEASE",
           f"ledger frees calls of lease {lease['id']}, whose signed anchor is file")
    journal_closed = journal_verdict(walk)[0] == "supported"
    detail: dict[str, Any] = {
        "lease_id": lease["id"], "anchor": lease["anchor"], "hold": _pair(hold["usd_micros"], hold["calls"]),
        "settled": _pair(settled_money, settled_calls), "outstanding": _pair(),
        "charged_without_journal": _pair(), "released": _pair(*released), "history_after_close": 0,
    }
    close_late = None
    if unreported is not None:
        # Two closes write this charge (D8, D14). keel-api names which in the row's signed reservation_id:
        # offline-lease:<id>:closed after the journal ended with the revocation (file mode, or TPM with the
        # release setting off), offline-lease:<id>:unreported for an admin's close-unreported. A ledger
        # from before the marker has none; then the kind is inferred from the journal, as before.
        marker = unreported["marker"]
        prefix = RESERVATION_PREFIX + lease["id"]
        if marker is None:
            kind = "closed" if journal_closed and not uncharged else "unreported"
            detail["close_kind_source"] = "inferred_from_journal"
        elif marker in (prefix + CLOSED_MARKER, prefix + UNREPORTED_SUFFIX):
            kind = marker.removeprefix(prefix + ":")
            detail["close_kind_source"] = "signed_ledger_marker"
        else:
            raise _disproved("OFFLINE_ACCOUNTING_CLOSE_KIND_UNKNOWN",
                             f"the close charge for lease {lease['id']} is marked {marker!r}, not a close of it")
        detail["close_kind"] = kind
        detail["state"] = "closed_remainder_charged" if kind == "closed" else "closed_unreported"
        if kind == "closed" and detail["close_kind_source"] == "signed_ledger_marker":
            # Keel closed the lease as journal-home, so every allowed entry was charged before the close.
            _check(not uncharged, "OFFLINE_ACCOUNTING_MISSING_CHARGE",
                   f"lease {lease['id']} was closed after its journal ended, but allowed entries {uncharged} "
                   "have no ledger charge")
            late_charges = sorted(sequence for sequence, seq in charged_at.items() if seq >= unreported["seq"])
            _check(not late_charges, "OFFLINE_ACCOUNTING_CHARGE_AFTER_CLOSE",
                   f"lease {lease['id']} was closed after its journal ended, but allowed entries {late_charges} "
                   "were charged after the close")
            if not journal_closed:
                close_late = _insufficient("OFFLINE_ACCOUNTING_CLOSE_KIND_UNSUPPORTED",
                                           f"the ledger closed lease {lease['id']} after its journal ended with the "
                                           "revocation, but the exported journal does not show that end")
        # Calls-only (D9): every price is 0, so the money bound is 0. The min() is kept for a priced mode.
        bound_money = min(left_money, left_calls * max(lease["prices_usd_micros"].values()))
        _check(unreported["allocation_id"] == allocation and unreported["agent"] == lease["holder"]
               and unreported["amount"] == (bound_money, left_calls), "OFFLINE_ACCOUNTING_UNREPORTED_MISMATCH",
               f"close-unreported charge for lease {lease['id']} is not the lease's remaining bound")
        _check(released == (left_money - bound_money, 0), "OFFLINE_ACCOUNTING_RELEASE_MISMATCH",
               f"lease {lease['id']} frees other than the money beyond its bound")
        detail["charged_without_journal"] = _pair(*unreported["amount"])
        # A journal that arrives after close-unreported is history. The charge above covers it.
        detail["history_after_close"] = len(uncharged)
    elif rows["release"]:
        detail["state"] = "closed"
        _check(journal_closed, "OFFLINE_ACCOUNTING_RELEASED_WITHOUT_CLOSE",
               f"ledger releases lease {lease['id']} without a closed journal")
        _check(released == (left_money, left_calls), "OFFLINE_ACCOUNTING_RELEASE_MISMATCH",
               f"ledger release for lease {lease['id']} is not the unspent hold")
    else:
        detail["state"] = "journal_closed_hold_open" if journal_closed else "open"
        detail["outstanding"] = _pair(left_money, left_calls)
    _check(allocation in remainders, "OFFLINE_ACCOUNTING_SLICE_MISSING",
           f"the signed ledger has no slice {allocation}")
    late = None
    if walk["missing"]:
        late = _insufficient("OFFLINE_ACCOUNTING_JOURNAL_INCOMPLETE",
                             f"lease {lease['id']}'s journal has a gap; entries after it are not joined")
    elif close_late is not None:
        late = close_late
    elif detail["state"] == "journal_closed_hold_open":
        # The journal closed, so Keel should have closed the lease: freed (tpm) or charged (file) the
        # remainder. Neither is in the signed ledger, so what the remainder became is not established.
        late = _insufficient("OFFLINE_ACCOUNTING_CLOSE_NOT_RECORDED",
                             f"lease {lease['id']}'s journal is closed but the ledger neither frees nor "
                             "charges its remainder")
    elif hold["usd_micros"] > 0:
        late = _insufficient("OFFLINE_ACCOUNTING_PRICED_MODE_UNSUPPORTED",
                             f"lease {lease['id']} holds money; only calls-only accounting is checked (D9)")
    return detail, late


def _close_charge_lease(event: Mapping[str, Any], allocation: str) -> str | None:
    """The lease a signed close charge on ``allocation`` ends, or None.

    Only a signed partition spend on the slice, keyed as a close, settles a hold: the row account_lease
    joins. Another row that merely carries the key settles nothing and ends nothing.
    """

    part = event.get("conservation")
    key = event.get("idempotency_key")
    if not (isinstance(part, Mapping) and part.get("version") == "keel.budget_partition_event.v2"
            and isinstance(part.get("movement"), Mapping) and part["movement"].get("kind") == "spend"
            and part.get("child_allocation_id") == allocation
            and isinstance(key, str) and key.startswith(RESERVATION_PREFIX) and key.endswith(UNREPORTED_SUFFIX)):
        return None
    return key.removeprefix(RESERVATION_PREFIX).removesuffix(UNREPORTED_SUFFIX)


def _online(reservation: Any) -> bool:
    return isinstance(reservation, str) and not reservation.startswith(RESERVATION_PREFIX)


def check_online_spend(lease: Mapping[str, Any], events: list[Mapping[str, Any]]) -> None:
    """No online reservation, spend or helper carve lands on the slice while the lease is open (D15).

    The lease is open from its first reserve row to its last close row (a release or the
    ``:unreported`` charge); with no close row it is still open at the ledger's end. A lease may
    hold only part of a slice, so the slice-wide sum cannot see online spend of the rest.
    Settling a reservation made before the lease is allowed: a money-only spend paired with a
    ``commit`` row, inside the window, for a reservation whose ``reserve`` row precedes the lease.
    """

    allocation = lease["allocation"]["allocation_id"]
    reservation = RESERVATION_PREFIX + lease["id"]
    rows = sorted(events, key=lambda row: row["seq"])
    start = min((row["seq"] for row in rows if row.get("transition") == "reserve"
                 and row.get("reservation_id") == reservation), default=None)
    if start is None:
        return  # no hold in the ledger; account_lease reports it
    closes = [row["seq"] for row in rows
              if (row.get("transition") == "release" and row.get("reservation_id") == reservation)
              or _close_charge_lease(row, allocation) == lease["id"]]
    end = max(closes, default=None)
    reserved_before = {row.get("reservation_id") for row in rows
                       if row["seq"] < start and row.get("transition") == "reserve"
                       and row.get("allocation_id") == allocation and _online(row.get("reservation_id"))}
    # Reservations made before the lease and committed while it was open, with each commit's amount.
    settled: list[tuple[Any, int]] = []
    online: list[tuple[int, str, tuple[Any, Any]]] = []
    for row in rows:
        if row["seq"] <= start or (end is not None and row["seq"] >= end):
            continue
        part = row.get("conservation")
        if isinstance(part, Mapping) and part.get("version") == "keel.budget_partition_event.v2":
            move = part.get("movement") or {}
            key = row.get("idempotency_key")
            if move.get("kind") == "spend" and part.get("child_allocation_id") == allocation \
                    and not (isinstance(key, str) and key.startswith((SPEND_PREFIX, RESERVATION_PREFIX))):
                online.append((row["seq"], "spend", (move.get("usd_micros"), move.get("calls"))))
            elif move.get("kind") == "allocate" and part.get("parent_allocation_id") == allocation:
                online.append((row["seq"], "carve", (move.get("usd_micros"), move.get("calls"))))
            continue
        if row.get("allocation_id") != allocation or not _online(row.get("reservation_id")):
            continue
        if row.get("transition") == "reserve":
            online.append((row["seq"], "reserve", (row.get("amount"), None)))
        elif row.get("transition") == "commit" and row.get("reservation_id") in reserved_before \
                and row.get("reservation_id") not in {committed for committed, _amount in settled} \
                and row.get("unit") == "usd_micros" and _int(row.get("amount"), minimum=1):
            settled.append((row.get("reservation_id"), row["amount"]))
    unexplained = []
    for seq, kind, (money, calls) in online:
        # One settlement of a pre-lease reservation pays for one money spend of exactly its commit amount.
        match = next((position for position, (_committed, amount) in enumerate(settled) if amount == money), None)
        if kind == "spend" and calls == 0 and match is not None:
            settled.pop(match)
            continue
        unexplained.append(f"{kind} at seq {seq}")
    _check(not unexplained, "OFFLINE_ACCOUNTING_ONLINE_SPEND_WHILE_LEASED",
           f"slice {allocation} was spent online while lease {lease['id']} was open: {', '.join(unexplained)}")


def _reserved_by_lease(holds: dict, spends: dict) -> dict[str, tuple[str | None, tuple[int, int], bool]]:
    """Every lease the ledger holds: (slice, held amounts, whether a close row ended the hold)."""

    out = {}
    for lease_id, rows in holds.items():
        slices = {row.get("allocation_id") for row in rows["reserve"]}
        allocation = next(iter(slices)) if len(slices) == 1 else None
        amounts = _hold_amounts(rows["reserve"], allocation) if allocation else None
        ended = bool(rows["release"]) or RESERVATION_PREFIX + lease_id + UNREPORTED_SUFFIX in spends
        out[lease_id] = (allocation, amounts or (0, 0), ended)
    return out


def _check_slices(results: list, reserved: dict, remainders: dict) -> None:
    """Sum what every lease on a slice may still spend and compare it with the slice's signed remainder.

    A lease joined to the ledger counts its outstanding amounts. A lease that could not be joined
    (not in the export, unverified, or contradicted) counts its whole hold unless a close row ended
    it; an excess that rests on such an estimate is insufficient evidence, not a disproof.
    """

    joined = {detail["lease_id"]: (lease["allocation"]["allocation_id"], detail)
              for lease, _lease_id, detail, _finding in results if detail is not None}
    slices = {allocation for allocation, _detail in joined.values()}
    for allocation in slices:
        remainder = remainders[allocation]
        slice_left = (remainder["usd_micros"], remainder["calls"])
        exact = [detail for owner, detail in joined.values() if owner == allocation]
        estimated = [(amounts, lease_id) for lease_id, (owner, amounts, ended) in reserved.items()
                     if owner == allocation and lease_id not in joined and not ended]
        held = [sum(detail["outstanding"][unit] for detail in exact)
                + sum(amounts[index] for amounts, _lease_id in estimated)
                for index, unit in enumerate(("usd_micros", "calls"))]
        over = any(total > left for total, left in zip(held, slice_left))
        # A lease joined only in part (a gap, or a priced hold) leaves its outstanding uncertain.
        uncertain = bool(estimated) or any(
            finding is not None for lease, _id, detail, finding in results
            if detail is not None and lease["allocation"]["allocation_id"] == allocation)
        for position, (lease, lease_id, detail, finding) in enumerate(results):
            if detail is None or lease["allocation"]["allocation_id"] != allocation:
                continue
            detail["slice_signed_remainder"] = _pair(*slice_left)
            # Outstanding is what a site could still spend and Keel has not seen. Every lease on the
            # slice counts, so a closed lease never reports a newer lease's calls as available.
            detail["available_outside_lease"] = _pair(*(left - total for left, total in zip(slice_left, held)))
            if not over or (finding is not None and finding.verdict == "disproved"):
                continue
            if uncertain:
                if finding is None:
                    finding = _insufficient("OFFLINE_ACCOUNTING_SLICE_UNRESOLVED",
                                            f"leases on slice {allocation} may hold more than it has left, and "
                                            "not every lease on it could be joined to the ledger")
            else:
                finding = _disproved("OFFLINE_ACCOUNTING_OUTSTANDING_EXCEEDS_SLICE",
                                     f"leases on slice {allocation} could still spend {held[1]} calls and "
                                     f"{held[0]} usd_micros; it has {slice_left[1]} and {slice_left[0]} left")
            results[position] = (lease, lease_id, detail, finding)


# --- Export level -------------------------------------------------------------


def _subject(lease_id: str | None, verdict: str, code: str, message: str, evidence: list[str]):
    from .verdicts import VerdictSubject

    return VerdictSubject(type="offline_lease", id=lease_id, verdict=verdict, reason_code=code,
                          message=message, evidence=evidence)


def _claim(name: str, subjects: list, evidence: list[str], epistemic_state: dict[str, str] | None = None,
           *, verdict: str | None = None, code: str | None = None, message: str | None = None):
    from .verdicts import ClaimVerdict

    return ClaimVerdict(name=name, subjects=subjects, verdict=verdict, semantics=[], evidence=evidence,
                        epistemic_state=epistemic_state, reason_code=code, message=message)


def _body(document: Mapping[str, Any]) -> Mapping[str, Any]:
    body = document.get("body")
    if isinstance(body, Mapping) and "offline_leases" in body:
        return body
    return document


def verify_offline_export(document: Mapping[str, Any], *, issuer_keys: Iterable[Mapping[str, Any]],
                          key_manifest_source: str | None) -> dict[str, Any]:
    """Adjudicate the four offline claims for one export.

    ``issuer_keys`` are Keel's Permit signing keys. ``key_manifest_source`` is
    the same trust root as a path or URL, used by the signed ledger replay.
    Returns ``{"claims": [...], "leases": [...], "totals": {...}, "execution": [...]}``.
    """

    from .verifier import _adjudicate_budget_partition_ledger_v2

    keys = list(issuer_keys)
    body = _body(document)
    entries = body.get("offline_leases")
    reports = body.get("offline_decisions", [])
    lease_evidence = ["body.offline_leases", "trust_root"]
    journal_evidence = ["body.offline_leases", "body.offline_decisions", "trust_root"]
    accounting_evidence = ["body.offline_decisions", "body.budget_allocation_events",
                           "body.budget_partition_ledger_head", "trust_root"]
    if not isinstance(entries, list) or not entries or not isinstance(reports, list):
        empty = ("insufficient_evidence", "OFFLINE_LEASES_MISSING", "export carries no offline leases")
        return {"claims": [_claim(name, [], evidence, verdict=empty[0], code=empty[1], message=empty[2]).to_dict()
                           for name, evidence in ((LEASE_CLAIM, lease_evidence), (JOURNAL_CLAIM, journal_evidence),
                                                  (ACCOUNTING_CLAIM, accounting_evidence),
                                                  (EXECUTION_CLAIM, journal_evidence))],
                "leases": [], "totals": {}, "execution": [],
                "revocation_timing": {"leases": [], "totals": dict.fromkeys(REVOCATION_TIMING, 0)}}

    ledger_claims = _adjudicate_budget_partition_ledger_v2(body, key_manifest_source=key_manifest_source)
    ledger = ledger_claims[0].to_dict() if ledger_claims else {
        "verdict": "insufficient_evidence", "reason_code": "BUDGET_PARTITION_LEDGER_V2_HEAD_MISSING",
        "message": "signed allocation ledger head or event rows are missing"}
    ledger_ok = ledger["verdict"] == "supported"
    raw_events = body.get("budget_allocation_events")
    events = [dict(row) for row in raw_events if isinstance(row, Mapping)] if isinstance(raw_events, list) else []
    project = (body.get("budget_partition_ledger_head") or {}).get("project_id")

    lease_subjects, journal_subjects, accounting_subjects, details = [], [], [], []
    execution_subjects, execution = [], []
    labels = {"tpm": 0, "file": 0}
    timing_totals = dict.fromkeys(REVOCATION_TIMING, 0)
    timing_leases: list[dict[str, Any]] = []
    leases: list[tuple[Mapping[str, Any], str, dict]] = []
    seen: set[str] = set()
    disputed: list = []
    by_lease: dict[str, list] = {}
    unattributed = 0
    for envelope in reports:
        payload = envelope.get("payload") if isinstance(envelope, Mapping) else None
        lease_ref = payload.get("lease_id") if isinstance(payload, Mapping) else None
        if not _text(lease_ref):
            unattributed += 1  # fails closed below; never grouped or skipped
            continue
        by_lease.setdefault(lease_ref, []).append(envelope)
    if unattributed:
        journal_subjects.append(_subject(None, "disproved", "OFFLINE_JOURNAL_MALFORMED",
                                         f"{unattributed} journal reports name no lease", journal_evidence))

    journal_unverified = ("insufficient_evidence", "OFFLINE_EXECUTION_JOURNAL_UNVERIFIED",
                          "the journal did not verify, so its receiver's records cannot be checked")
    for entry in entries:
        bundle = entry.get("bundle") if isinstance(entry, Mapping) else None
        result = verify_lease(bundle, keys) if isinstance(bundle, Mapping) else {
            "verdict": "disproved", "reason_code": "OFFLINE_LEASE_MALFORMED", "message": "lease entry has no bundle"}
        lease = result.get("lease")
        lease_id = lease.get("id") if isinstance(lease, Mapping) else None
        try:
            listed = bundle["lease"]["payload"]["id"]
        except (TypeError, KeyError):
            listed = None
        duplicate = listed in seen
        if isinstance(listed, str):
            seen.add(listed)
        verdict, code, message = result["verdict"], result["reason_code"], result["message"]
        if lease is not None and verdict != "disproved":
            try:
                if duplicate:
                    raise _disproved("OFFLINE_LEASE_DUPLICATE", "export lists the lease twice")
                if project is not None and lease["project"] != project:
                    raise _disproved("OFFLINE_LEASE_PROJECT_MISMATCH", "lease is for another project")
                if ledger_ok:
                    _check_slice(lease, events)
                elif verdict == "supported":
                    verdict, code, message = ("insufficient_evidence", "OFFLINE_LEASE_SLICE_UNVERIFIED",
                                              "the signed ledger is not supported, so the slice cannot be checked")
            except Finding as finding:
                verdict, code, message = finding.verdict, finding.code, finding.message
        lease_subjects.append(_subject(lease_id, verdict, code, message, lease_evidence))
        if lease is None or verdict == "disproved":
            # Entries and charges for a listed lease stay with that lease's verdict.
            disputed.extend(by_lease.pop(listed, []) if isinstance(listed, str) else [])
            journal_subjects.append(_subject(lease_id, "insufficient_evidence", "OFFLINE_JOURNAL_LEASE_UNVERIFIED",
                                             "the lease did not verify, so its journal cannot be checked",
                                             journal_evidence))
            accounting_subjects.append(_subject(lease_id, "insufficient_evidence",
                                                "OFFLINE_ACCOUNTING_LEASE_UNVERIFIED",
                                                "the lease did not verify, so its charges cannot be joined",
                                                accounting_evidence))
            execution_subjects.append(_subject(lease_id, "insufficient_evidence", "OFFLINE_EXECUTION_LEASE_UNVERIFIED",
                                               "the lease did not verify, so its receiver's records cannot be checked",
                                               journal_evidence))
            continue
        labels[lease["anchor"]] += 1
        revocations = entry.get("revocations", [])
        own = by_lease.pop(lease_id, [])
        try:
            if not isinstance(revocations, list):
                raise _disproved("OFFLINE_JOURNAL_REVOCATION_INVALID", "revocations must be a list")
            walk = check_journal(lease, result["issuer_key"], own, revocations, keys,
                                 bundle["edge"]["payload"])
            witnessed = check_collection_receipts(entry.get("receipts", []), lease, result["issuer_key"], keys, walk)
        except Finding as finding:
            disputed.extend(own)
            journal_subjects.append(_subject(lease_id, finding.verdict, finding.code, finding.message,
                                             journal_evidence))
            accounting_subjects.append(_subject(lease_id, "insufficient_evidence",
                                                "OFFLINE_ACCOUNTING_JOURNAL_UNVERIFIED",
                                                "the journal did not verify, so its charges cannot be joined",
                                                accounting_evidence))
            execution_subjects.append(_subject(lease_id, *journal_unverified, journal_evidence))
            continue
        except (*_MALFORMED, InvalidSignature) as exc:
            disputed.extend(own)
            journal_subjects.append(_subject(lease_id, "disproved", "OFFLINE_JOURNAL_MALFORMED",
                                             str(exc) or type(exc).__name__, journal_evidence))
            accounting_subjects.append(_subject(lease_id, "insufficient_evidence",
                                                "OFFLINE_ACCOUNTING_JOURNAL_UNVERIFIED",
                                                "the journal did not verify, so its charges cannot be joined",
                                                accounting_evidence))
            execution_subjects.append(_subject(lease_id, *journal_unverified, journal_evidence))
            continue
        for name, count in walk["revocation_timing"].items():
            timing_totals[name] += count
        timing_leases.append({"lease_id": lease_id, "revocation_issued": walk["revocation_issued"],
                              "allows": walk["allows"], **walk["revocation_timing"]})
        verdict, code, message = witnessed_verdict(walk, witnessed)
        if walk["repeated_arguments"]:
            message += (f"; entries {walk['repeated_arguments']} allow calls whose arguments repeat a name: the rules "
                        "read the last value, and the tool may have read another")
        if verdict == "supported":
            message = _with_limit(lease, message)
        journal_subjects.append(_subject(lease_id, verdict, code, message, journal_evidence))
        leases.append((lease, lease_id, walk))
        try:
            calls = check_execution(lease, walk)
            verdict, code, message = execution_verdict(walk, calls, complete=verdict == "supported",
                                                       anchor=lease["anchor"])
            execution.append({"lease_id": lease_id, **calls})
        except Finding as finding:
            verdict, code, message = finding.verdict, finding.code, finding.message
        execution_subjects.append(_subject(lease_id, verdict, code, message, journal_evidence))

    if by_lease:
        journal_subjects.append(_subject(None, "disproved", "OFFLINE_JOURNAL_UNKNOWN_LEASE",
                                         "journal entries name a lease that is not in the export", journal_evidence))

    accounting_state: dict[str, str] = {}
    if not ledger_ok:
        verdict = "disproved" if ledger["verdict"] == "disproved" else "insufficient_evidence"
        for _lease, lease_id, _walk in leases:
            accounting_subjects.append(_subject(lease_id, verdict, "OFFLINE_ACCOUNTING_LEDGER_NOT_SUPPORTED",
                                                f"{LEDGER_CLAIM} is {ledger['verdict']}: {ledger.get('message')}",
                                                accounting_evidence))
    else:
        try:
            spends, holds, remainders = _ledger_rows(events)
        except Finding as finding:
            spends, holds, remainders = None, None, None
            for _lease, lease_id, _walk in leases:
                accounting_subjects.append(_subject(lease_id, finding.verdict, finding.code, finding.message,
                                                    accounting_evidence))
        if spends is not None:
            reserved = _reserved_by_lease(holds, spends)
            results = []
            for lease, lease_id, walk in leases:
                # Entries past a gap were not replayed. Their charges stay with the lease, not "extra".
                disputed.extend(envelope for sequence, envelope in walk["chain"].items()
                                if sequence > walk["contiguous"])
                try:
                    detail, late = account_lease(lease, walk, spends, holds, remainders)
                except Finding as finding:
                    results.append((lease, lease_id, None, finding))
                    continue
                try:
                    check_online_spend(lease, events)
                except Finding as finding:
                    late = finding  # D15: the slice was spent online while the lease was open
                results.append((lease, lease_id, detail, late))
            _check_slices(results, reserved, remainders)
            for lease, lease_id, detail, finding in results:
                if detail is not None:
                    details.append(detail)
                if finding is not None:
                    accounting_subjects.append(_subject(lease_id, finding.verdict, finding.code, finding.message,
                                                        accounting_evidence))
                    continue
                accounting_subjects.append(_subject(
                    lease_id, "supported", "OFFLINE_ACCOUNTING_MATCHED",
                    _with_limit(lease, f"lease is {detail['state']}: {detail['settled']['calls']} calls settled, "
                                       f"{detail['outstanding']['calls']} outstanding, "
                                       f"{detail['charged_without_journal']['calls']} charged without a journal"),
                    accounting_evidence))
            in_dispute = {SPEND_PREFIX + digest(envelope) for envelope in disputed}
            extra = sorted(key for key in spends if key.startswith(SPEND_PREFIX) and key not in in_dispute)
            unknown = sorted({*holds, *(key.removeprefix(RESERVATION_PREFIX).removesuffix(UNREPORTED_SUFFIX)
                                        for key in spends if key.startswith(RESERVATION_PREFIX))} - seen)
            if extra:
                accounting_subjects.append(_subject(None, "disproved", "OFFLINE_ACCOUNTING_CHARGE_WITHOUT_ENTRY",
                                                    f"{len(extra)} ledger charges match no journal entry",
                                                    accounting_evidence))
            if unknown:
                accounting_subjects.append(_subject(None, "disproved", "OFFLINE_ACCOUNTING_UNKNOWN_LEASE",
                                                    f"the ledger holds or charges leases not in the export: {unknown}",
                                                    accounting_evidence))
    totals = {name: _pair(sum(row[name]["usd_micros"] for row in details), sum(row[name]["calls"] for row in details))
              for name in ("settled", "outstanding", "charged_without_journal")}
    if details:
        accounting_state = {
            "settled_calls": str(totals["settled"]["calls"]),
            "outstanding_calls": str(totals["outstanding"]["calls"]),
            "charged_without_journal_calls": str(totals["charged_without_journal"]["calls"]),
            "outstanding": "never_counted_as_available",
        }
    journal_state = {"anchor_tpm": str(labels["tpm"]), "anchor_file": str(labels["file"]),
                     **{name: str(count) for name, count in timing_totals.items()},
                     # Deprecated alias of at_or_after_revocation.
                     "decided_after_revocation": str(timing_totals["at_or_after_revocation"]),
                     "refusals_not_reproduced": str(sum(len(walk["unreproduced_refusals"]) for _, _, walk in leases)),
                     "no_receipt": "not_checked"}
    execution_state = {
        **{name: str(sum(len(row[name]) for row in execution))
           for name in ("confirmed_run", "confirmed_not_run", "tool_reported_failure", "tool_refused_stage_unknown",
                        "resolved_by_operator", "without_receipt")},
        "unknown_records": str(sum(row["unknown_records"] for row in execution))}
    if labels["file"]:
        for state in (journal_state, execution_state):
            state["restored_backup"] = "not_ruled_out"
    claims = [
        _claim(LEASE_CLAIM, lease_subjects, lease_evidence),
        _claim(JOURNAL_CLAIM, journal_subjects, journal_evidence, journal_state),
        _claim(ACCOUNTING_CLAIM, accounting_subjects, accounting_evidence, accounting_state or None),
        _claim(EXECUTION_CLAIM, execution_subjects, journal_evidence, execution_state),
    ]
    return {"claims": [claim.to_dict() for claim in claims], "ledger": ledger, "leases": details, "totals": totals,
            "execution": execution, "revocation_timing": {"leases": timing_leases, "totals": timing_totals}}


def _check_slice(lease: Mapping[str, Any], events: list[Mapping[str, Any]]) -> None:
    """The lease's slice exists in the signed ledger as named, and the hold fit it when it was taken."""

    allocation = lease["allocation"]
    allocate = None
    remainder = None
    reserve_seq = min((row["seq"] for row in events if row.get("transition") == "reserve"
                       and row.get("reservation_id") == RESERVATION_PREFIX + lease["id"]), default=None)
    for event in sorted(events, key=lambda row: row["seq"]):
        part = event.get("conservation")
        if not (isinstance(part, Mapping) and part.get("version") == "keel.budget_partition_event.v2"):
            continue
        before = reserve_seq is None or event["seq"] < reserve_seq
        if part.get("child_allocation_id") == allocation["allocation_id"]:
            if part["movement"]["kind"] == "allocate":
                allocate = part
            if before:
                remainder = part["child_remainder"]
        elif part.get("parent_allocation_id") == allocation["allocation_id"] and before:
            # A helper carved from the slice: the signed parent_remainder is what the slice has left.
            remainder = part.get("parent_remainder")
    _check(remainder is None or (isinstance(remainder, Mapping) and _int(remainder.get("calls"))
                                 and _int(remainder.get("usd_micros"))),
           "OFFLINE_LEASE_SLICE_MISMATCH", "the slice's signed remainder is malformed")
    _check(allocate is not None and allocate["parent_allocation_id"] == allocation["parent_allocation_id"]
           and allocate["child_agent_id"] == lease["holder"]
           and (allocate["movement"]["usd_micros"], allocate["movement"]["calls"])
           == (allocation["cap_usd_micros"], allocation["cap_calls"]),
           "OFFLINE_LEASE_SLICE_MISMATCH", "the lease's slice differs from the signed ledger")
    _check(remainder is not None and lease["hold"]["calls"] <= remainder["calls"]
           and lease["hold"]["usd_micros"] <= remainder["usd_micros"],
           "OFFLINE_LEASE_SLICE_EXCEEDED", "the hold is larger than what the slice had left when it was taken")
    # One open lease per slice (design 1.6 step 4). Reserves do not change the signed remainder, so a
    # lease that was still holding the slice when this one was taken would claim the same calls.
    # With no hold in the ledger there is nothing to overlap; offline.accounting.v1 reports the missing hold.
    if reserve_seq is None:
        return
    ends: dict[str, int] = {}
    starts: dict[str, int] = {}
    for event in events:
        reservation = event.get("reservation_id")
        if event.get("transition") in {"reserve", "release"} and isinstance(reservation, str) \
                and reservation.startswith(RESERVATION_PREFIX) and event.get("allocation_id") == allocation["allocation_id"]:
            other = reservation.removeprefix(RESERVATION_PREFIX)
            table = starts if event["transition"] == "reserve" else ends
            table[other] = min(table.get(other, event["seq"]), event["seq"])
        elif (other := _close_charge_lease(event, allocation["allocation_id"])) is not None:
            ends[other] = min(ends.get(other, event["seq"]), event["seq"])
    held = sorted(other for other, start in starts.items()
                  if other != lease["id"] and start < reserve_seq and ends.get(other, reserve_seq + 1) > reserve_seq)
    _check(not held, "OFFLINE_LEASE_SLICE_ALREADY_HELD",
           f"the slice was still held by lease {held} when this lease was taken")
