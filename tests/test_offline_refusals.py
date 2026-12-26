"""A refusal Keel cannot reproduce neither disproves a site's journal nor hides the entries after it."""

from __future__ import annotations

import base64

import offline_fixtures as fx
import pytest

from keel_verifier import inspection, offline

T = fx.NOT_BEFORE
TICKET = "ticket.create"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _bundle(schema=None):
    lease = fx.lease_payload()
    if schema is not None:
        policy = lease["offline_policy"]
        policy["schemas"][TICKET] = schema
        policy["pins"][TICKET]["schema_digest"] = inspection.digest(schema)
    return fx.lease_bundle(lease)


def _title(**rules):
    return {"type": "object", "properties": {"title": {"type": "string", **rules}}, "required": ["title"],
            "additionalProperties": False}


def _walk(bundle, journal):
    return offline.check_journal(bundle["lease"]["payload"], fx.public("issuer"), journal.entries, journal.revocations,
                                 fx.manifest()["keys"], bundle["edge"]["payload"])


@pytest.mark.parametrize("content", [b'{"title":"order-1\\n"}', b'{"title":"order-1\\u2028"}',
                                     b'{"title":' + b"[" * 60_000 + b"]" * 60_000 + b"}", b'{"title":NaN}'],
                         ids=["trailing_line_break", "line_separator", "deep_nesting", "not_json"])
def test_an_honest_refusal_and_the_calls_after_it_are_supported(content):
    bundle = _bundle(_title(pattern="^[a-z]+-[0-9]+$"))
    journal = fx.Journal(bundle["lease"]["payload"])
    journal.allow(TICKET, {"title": "order-1"}, at=T + 10_000)
    journal.refuse("deny", "invalid_tool_arguments", TICKET, None, content=_b64(content), at=T + 11_000)
    for minutes in (5, 10, 15):  # outside the policy's rate window
        journal.allow(TICKET, {"title": f"order-{minutes}"}, at=T + minutes * 60_000)
    journal.install_revocation(at=T + 20 * 60_000)
    walk = _walk(bundle, journal)
    assert (walk["contiguous"], walk["allows"], walk["unreproduced_refusals"]) == (6, 4, [])
    assert offline.journal_verdict(walk)[0] == "supported"


def test_a_false_allow_is_still_disproved_after_refusals_that_are_not_reproduced():
    bundle = _bundle(_title(pattern="^[a-z]+$"))
    journal = fx.Journal(bundle["lease"]["payload"])
    journal.refuse("deny", "policy_denied", TICKET, {"title": "fine"}, at=T + 10_000)
    journal.refuse("throttle", "rate_exceeded", TICKET, {"title": "fine"}, at=T + 11_000)
    journal.refuse("deny", "holder_or_scope_invalid", TICKET, {"title": "fine"}, at=T + 12_000, proof_valid=False)
    journal.allow(TICKET, {"title": "fine"}, at=T + 13_000)
    walk = _walk(bundle, journal)
    assert (walk["unreproduced_refusals"], walk["contiguous"]) == ([1, 2, 3], 4)
    assert offline.journal_verdict(walk)[:2] == ("insufficient_evidence", "OFFLINE_JOURNAL_REFUSAL_NOT_REPRODUCED")

    journal.allow(TICKET, {"title": "fine\n"}, at=T + 14_000)
    with pytest.raises(offline.Finding) as caught:
        _walk(bundle, journal)
    assert (caught.value.verdict, caught.value.code) == ("disproved", "OFFLINE_JOURNAL_DECISION_NOT_GIVEN")


def test_an_allow_under_a_schema_go_and_python_read_differently_is_not_judged():
    bundle = _bundle(_title(pattern="^[[:alpha:]]+$"))  # an older lease: keel-api no longer pins this
    journal = fx.Journal(bundle["lease"]["payload"])
    journal.refuse("deny", "invalid_tool_arguments", TICKET, {"title": "1"}, at=T + 10_000)
    assert _walk(bundle, journal)["unreproduced_refusals"] == []
    journal.allow(TICKET, {"title": "abc"}, at=T + 11_000)
    with pytest.raises(offline.Finding) as caught:
        _walk(bundle, journal)
    assert (caught.value.verdict, caught.value.code) == ("insufficient_evidence", "OFFLINE_JOURNAL_SCHEMA_UNSUPPORTED")


def test_a_released_journal_with_line_breaks_inside_base64_is_read():
    """keel-enforcer 0.2.0 admitted these: Go skips a line break inside base64."""

    bundle = _bundle()
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    content = _b64(b'{"title":"restock"}')
    fields = journal._request_fields(TICKET, None, "call-1", content=content)
    pin = lease["offline_policy"]["pins"][TICKET]
    request = fields["request"]
    request["content"] = content[:4] + "\n" + content[4:]
    request["proof"]["signature"] = request["proof"]["signature"][:4] + "\r\n" + request["proof"]["signature"][4:]
    journal._append({**fields, "decision": "allow", "reason": "admitted", "rule_index": 0, "cost_usd_micros": 0,
                     "destination": pin["destination"], "schema_digest": pin["schema_digest"],
                     "lower_time": T + 10_000, "upper_time": T + 10_500, "deadline": T + 60_000}, charge=1)
    assert _walk(bundle, journal)["allows"] == 1
