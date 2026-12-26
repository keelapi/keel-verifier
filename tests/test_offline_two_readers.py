"""Records that an honest site signs must not read as tampering.

The enforcer is written in Go and this verifier in Python. Where the two read a
request differently the journal is either judged as Go judges it, or reported as
not checked. It is never disproved for the difference, and never supported.
"""

from __future__ import annotations

import base64
import copy
import json
from typing import Any

import offline_fixtures as fx
import pytest

from keel_verifier import inspection, offline, offline_observation
from keel_verifier.inspection_offline import PRODUCT, REHEARSAL, valid_schema
from keel_verifier.offline_schema import schema_refusal

T = fx.NOT_BEFORE


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _lease(**title: Any) -> dict[str, Any]:
    payload = fx.lease_payload()
    schemas = payload["offline_policy"]["schemas"]
    if title:
        schemas["ticket.create"]["properties"]["title"] = title
        payload["offline_policy"]["pins"]["ticket.create"]["schema_digest"] = inspection.digest(
            schemas["ticket.create"]
        )
    return payload


def _go(value: Any) -> bytes:
    """What the enforcer signs: Go's own JSON form."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029").encode()


def _walk(lease: dict[str, Any], entries: list) -> dict[str, Any]:
    return offline.check_journal(lease, fx.public("issuer"), entries, [], fx.manifest()["keys"])


def _resign(entry: dict[str, Any], **changes: Any) -> dict[str, Any]:
    payload = {**copy.deepcopy(entry["payload"]), **changes}
    return {"payload": payload, "signature": _b64(fx.private("enforcer").sign(_go(payload)))}


PATTERNS = [
    (r"^\w+$", "caf\u00e9"),
    (r"^\d+$", "\u0663"),
    (r"^a\sb$", "a\u00a0b"),
    (r"^a\sb$", "a\x0bb"),
    (r"^[a-z]+$", "abc\n"),
]


@pytest.mark.parametrize("pattern,title", PATTERNS)
def test_a_pattern_refusal_go_gives_is_accepted(pattern: str, title: str) -> None:
    lease = _lease(type="string", pattern=pattern)
    journal = fx.Journal(lease)
    journal.refuse("deny", "invalid_tool_arguments", "ticket.create", {"title": title}, at=T + 10_000)
    walk = _walk(lease, journal.entries)
    assert (walk["highest"], walk["unchecked"]) == (1, [])


def test_an_integer_past_64_bits_is_refused_as_go_refuses_it() -> None:
    lease = _lease()
    schema = lease["offline_policy"]["schemas"]["database.rows.read"]
    del schema["properties"]["row_limit"]["maximum"]
    lease["offline_policy"]["pins"]["database.rows.read"]["schema_digest"] = inspection.digest(schema)
    journal = fx.Journal(lease)
    journal.refuse("deny", "invalid_tool_arguments", "database.rows.read",
                   {"table": "orders", "row_limit": 1 << 63}, at=T + 10_000)
    assert _walk(lease, journal.entries)["highest"] == 1


def test_arguments_nested_past_this_reader_are_invalid_not_a_crash() -> None:
    lease = _lease()
    journal = fx.Journal(lease)
    deep = _b64(b'{"title":' + b"[" * 60_000 + b"]" * 60_000 + b"}")
    journal.refuse("deny", "invalid_tool_arguments", "ticket.create", None, at=T + 10_000, content=deep)
    assert _walk(lease, journal.entries)["highest"] == 1


@pytest.mark.parametrize("reason", ["argument_unclear", "rate_window_unproven"])
def test_a_refusal_the_enforcer_does_not_base_on_policy_is_accepted(reason: str) -> None:
    lease = _lease()
    journal = fx.Journal(lease)
    journal.refuse("deny", reason, "ticket.create", {"title": "a"}, at=T + 10_000)
    walk = _walk(lease, journal.entries)
    assert (walk["highest"], walk["unchecked"]) == (1, [])


def test_a_decision_the_two_readers_may_not_share_is_not_checked() -> None:
    """RE2 reads (?i) and [[:alpha:]] its own way; so the call is neither confirmed nor refuted."""
    lease = _lease(type="string", pattern="^[[:alpha:]]+$")
    journal = fx.Journal(lease)
    journal.allow("ticket.create", {"title": "abc"}, at=T + 10_000, rule_index=0)
    with pytest.raises(offline.Finding) as caught:
        _walk(lease, journal.entries)
    assert (caught.value.verdict, caught.value.code) == (
        "insufficient_evidence", "OFFLINE_JOURNAL_SCHEMA_UNSUPPORTED")


def test_a_decision_both_readers_share_is_still_disproved() -> None:
    lease = _lease(type="string", pattern="^[a-z]+$")
    journal = fx.Journal(lease)
    journal.allow("ticket.create", {"title": "ABC"}, at=T + 10_000, rule_index=0)
    with pytest.raises(offline.Finding) as caught:
        _walk(lease, journal.entries)
    assert caught.value.verdict == "disproved"


@pytest.mark.parametrize(
    "value",
    ["line\u2028separator", 1 << 60, 1.5, {"deep": ["\u2029"]}],
    ids=["separator", "large-integer", "fraction", "nested"],
)
def test_an_entry_whose_signed_bytes_cannot_be_rebuilt_is_not_called_forged(value: Any) -> None:
    lease = _lease()
    journal = fx.Journal(lease)
    entry = journal.refuse("deny", "holder_proof_invalid", "ticket.create", {"title": "a"},
                           at=T + 10_000, proof_valid=False)
    request = copy.deepcopy(entry["payload"]["request"])
    request["proof"]["payload"]["id"] = value
    entry = _resign(entry, request=request)
    entry["signature"] = _b64(fx.private("enforcer").sign(b"bytes only Go writes"))
    with pytest.raises(offline.Finding) as caught:
        _walk(lease, [entry])
    assert caught.value.verdict == "insufficient_evidence"
    assert caught.value.code == "OFFLINE_JOURNAL_ENTRY_UNREADABLE"
    assert "not a sign of tampering" in str(caught.value)


def test_a_plain_entry_with_a_wrong_signature_is_still_forged() -> None:
    lease = _lease()
    journal = fx.Journal(lease)
    entry = journal.refuse("deny", "argument_unclear", "ticket.create", {"title": "a"}, at=T + 10_000)
    entry["payload"]["reason"] = "edited"
    with pytest.raises(offline.Finding) as caught:
        _walk(lease, [entry])
    assert (caught.value.verdict, caught.value.code) == (
        "disproved", "OFFLINE_JOURNAL_SIGNATURE_INVALID")


def test_a_proof_go_refuses_and_python_would_take_is_not_checked() -> None:
    """Python holds ``True == 1``. Go does not, and refuses the proof."""
    lease = _lease()
    journal = fx.Journal(lease)
    entry = journal.refuse("deny", "holder_proof_invalid", "ticket.create", {"title": "a"},
                           at=T + 10_000, proof_valid=False)
    request = copy.deepcopy(entry["payload"]["request"])
    request["proof"] = fx.sign("holder", {**request["proof"]["payload"], "epoch": True})
    walk = _walk(lease, [_resign(entry, request=request)])
    assert walk["unchecked"] == [1]


def test_one_observed_record_follows_the_same_rules() -> None:
    lease = _lease(type="string", pattern="^[[:alpha:]]+$")
    journal = fx.Journal(lease)
    entry = journal.allow("ticket.create", {"title": "abc"}, at=T + 10_000, rule_index=0)
    with pytest.raises(offline.Finding) as caught:
        offline_observation._check_rules(
            {"site_time": {"lower": T + 10_000, "upper": T + 10_500}}, lease,
            fx.lease_bundle(lease)["edge"]["payload"], entry["payload"])
    assert caught.value.verdict == "insufficient_evidence"


@pytest.mark.parametrize("pattern,value", PATTERNS)
def test_the_released_rehearsal_replay_is_unchanged(pattern: str, value: str) -> None:
    schema = {"type": "string", "pattern": pattern}
    assert valid_schema(value, schema, profile=REHEARSAL) is True
    assert valid_schema(value, schema, profile=PRODUCT) is False


@pytest.mark.parametrize("pattern,value,matches", [
    (r"a\$$", "a$", True), (r"^[$]$", "$", True), (r"^[^\s]+$", "a b", False), (r"^[^\s]+$", "ab", True),
    (r"^\S+$", "ab", True), (r"^\S+$", "a b", False), (r"^(?:a|b){2}$", "ab", True),
    (r"^[a&&b]$", "&", True), (r"^[\w.-]+$", "a-b.c", True), (r"^a\.b$", "axb", False),
])
def test_ordinary_patterns_keep_their_meaning(pattern: str, value: str, matches: bool) -> None:
    assert valid_schema(value, {"type": "string", "pattern": pattern}, profile=PRODUCT) is matches


def test_an_unescaped_bracket_in_a_class_is_outside_what_both_readers_share() -> None:
    schema = {"type": "string", "pattern": r"^[]a]+$"}
    assert schema_refusal(schema) is not None
    assert valid_schema("]a", schema, profile=PRODUCT) is False
    assert valid_schema("]a", {"type": "string", "pattern": r"^[\]a]+$"}, profile=PRODUCT) is True
