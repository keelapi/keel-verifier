"""Build the shared offline vectors in ``tests/vectors/offline/``.

keel-sidecar's Go tests read a copy pinned by the digests in ``digests.json``.
The expected decisions and facts below are written by hand from the replay rules
the Go enforcer follows; they are not computed by the Python code under test.

Regenerate with: ``python tests/offline_vectors.py`` from the repository root.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

import offline_fixtures as fx  # noqa: E402
from keel_verifier import inspection  # noqa: E402
from keel_verifier.grant_tools import tool_contract  # noqa: E402

VECTOR_DIR = ROOT / "tests" / "vectors" / "offline"
T = fx.NOT_BEFORE


def _facts(tool: str, **values) -> dict:
    return {"tool_name": tool, **values}


def _case(name, record, arguments, expected_decision, rule_index, reason, facts, *, policy="standard",
          lower=T + 10_000, prior=(), content=None, note=None):
    case = {"name": name, "policy": policy, "record": record, "lower_time": lower,
            "prior_allowed_upper_times": list(prior),
            "expected": {"decision": expected_decision, "rule_index": rule_index, "reason": reason,
                         "facts": facts}}
    if content is not None:
        case["content_b64"] = content
    else:
        case["arguments"] = arguments
    if note:
        case["note"] = note
    return case


def decisions() -> dict:
    read, ticket = "database.rows.read", "ticket.create"
    return {
        "profile": "product",
        "policy_version": fx.PINNED_POLICY_VERSION,
        "rate_rule": "a throttle rule counts earlier allowed entries whose upper_time >= lower_time - window_ms; "
                     "a rule with window_ms <= 0 or limit <= 0 always throttles",
        "policies": {
            "standard": fx.offline_policy(),
            "empty_all": fx.offline_policy([{"index": 0, "action": "allow", "condition": {"all": []}}]),
            "null_fact": fx.offline_policy([
                {"index": 0, "action": "allow", "condition": {"field": "action.name", "op": "eq", "value": ticket}},
                {"index": 1, "action": "deny",
                 "condition": {"field": "action.attributes.trusted_facts.table", "op": "eq", "value": None}},
            ]),
            "zero_window": fx.offline_policy([
                {"index": 0, "action": "allow", "condition": {"field": "action.name", "op": "eq", "value": ticket}},
                {"index": 1, "action": "throttle", "window_ms": 0, "limit": 5, "condition": None},
            ]),
        },
        "cases": [
            _case("read_within_limit_allowed", read, {"table": "orders", "row_limit": 10}, "allow", 0, None,
                  _facts(read, table="orders", row_limit=10)),
            _case("read_over_row_limit_denied", read, {"table": "orders", "row_limit": 80}, "deny", 1,
                  "policy_denied", _facts(read, table="orders", row_limit=80)),
            _case("read_payroll_waits_for_review", read, {"table": "payroll", "row_limit": 5}, "review", 3,
                  "pending", _facts(read, table="payroll", row_limit=5)),
            _case("unknown_argument_refused", read, {"table": "orders", "row_limit": 5, "extra": 1}, "deny", None,
                  "invalid_tool_arguments", None),
            _case("required_argument_null_refused", read, {"table": None, "row_limit": 5}, "deny", None,
                  "invalid_tool_arguments", None, note="Go treats a null required field as missing"),
            _case("row_limit_below_schema_refused", read, {"table": "orders", "row_limit": 0}, "deny", None,
                  "invalid_tool_arguments", None),
            _case("arguments_not_json_refused", read, None, "deny", None, "invalid_tool_arguments", None,
                  content=base64.b64encode(b"{not json").decode()),
            _case("arguments_not_object_refused", read, None, "deny", None, "invalid_tool_arguments", None,
                  content=base64.b64encode(b"[1,2]").decode()),
            _case("tool_without_schema_refused", "shell.exec", {"command": "ls"}, "deny", None,
                  "invalid_tool_arguments", None),
            _case("ticket_first_call_allowed", ticket, {"title": "restock"}, "allow", 0, None,
                  _facts(ticket, table=None)),
            _case("ticket_third_call_in_window_throttled", ticket, {"title": "restock"}, "throttle", 2,
                  "rate_exceeded", _facts(ticket, table=None), prior=(T + 1_000, T + 5_000)),
            _case("ticket_after_window_allowed", ticket, {"title": "restock"}, "allow", 0, None,
                  _facts(ticket, table=None), lower=T + 200_000, prior=(T + 1_000, T + 5_000)),
            _case("empty_all_matches_nothing", ticket, {"title": "x"}, "deny", None, "policy_denied",
                  _facts(ticket, table=None), policy="empty_all",
                  note="an empty 'all' list matches nothing, as in Go"),
            _case("null_fact_is_absent", ticket, {"title": "x"}, "allow", 0, None, _facts(ticket, table=None),
                  policy="null_fact", note="a fact whose value is null is treated as absent, as in Go"),
            _case("zero_window_always_throttles", ticket, {"title": "x"}, "throttle", 1, "rate_exceeded",
                  _facts(ticket, table=None), policy="zero_window"),
        ],
    }


def leases() -> dict:
    valid = fx.lease_bundle()
    wrong_key = fx.lease_bundle(signer="other")
    unknown = fx.lease_payload()
    unknown["issuer_key_id"] = fx.key_id("other")
    rehearsal = fx.lease_payload()
    rehearsal["type"] = inspection.LEASE
    widened = fx.lease_payload()
    widened["hold"] = {"usd_micros": 0, "calls": 6}
    widened["uses"] = 6
    customer_edge = fx.grant(signer="other")
    # D9: calls only. A missing price is invalid; it is never read as 0.
    missing_price = fx.lease_payload()
    del missing_price["prices_usd_micros"]["ticket.create"]
    null_price = fx.lease_payload()
    null_price["prices_usd_micros"]["ticket.create"] = None
    nonzero_price = fx.lease_payload()
    nonzero_price["prices_usd_micros"]["ticket.create"] = 100
    priced = fx.lease_payload(hold_money=1_000)
    priced["prices_usd_micros"]["ticket.create"] = 100
    # D4: 24 h is the longest lease. The fixture lease uses the 8 h default.
    longest = fx.lease_payload()
    longest["expires"] = fx.NOT_BEFORE + 86_400_000
    too_long = fx.lease_payload()
    too_long["expires"] = fx.NOT_BEFORE + 86_400_000 + 1
    unconditional = fx.lease_payload(rules=[{"index": 0, "action": "allow"}])
    small_share = fx.grant()
    small_share = fx.sign("issuer", dict(small_share["payload"], budget_partition=dict(
        small_share["payload"]["budget_partition"], allocated_usd_micros=10_000)))
    small_share["signature"] = "ed25519:" + small_share["signature"]
    # D18: keel-offline-policy-v2 pins each tool. Each variant breaks the pins one way.
    def repin(change):
        payload = fx.lease_payload()
        change(payload["offline_policy"])
        return fx.lease_bundle(payload)

    def pin_field(name, field, value):
        def change(policy):
            if value is None:
                del policy["pins"][name][field]
            else:
                policy["pins"][name][field] = value
        return change

    pin_cases = [
        ("pins_missing", lambda policy: policy.pop("pins"), "OFFLINE_LEASE_PIN_INVALID"),
        ("pins_on_a_v1_policy", lambda policy: policy.update(version=fx.POLICY_VERSION), "OFFLINE_LEASE_INVALID"),
        ("pins_name_a_tool_not_in_records",
         lambda policy: policy["pins"].update({"mail.send": dict(policy["pins"]["ticket.create"])}),
         "OFFLINE_LEASE_PIN_INVALID"),
        ("pins_miss_a_record", lambda policy: policy["pins"].pop("ticket.create"), "OFFLINE_LEASE_PIN_INVALID"),
        ("pin_schema_digest_differs",
         pin_field("ticket.create", "schema_digest", fx.pins()["database.rows.read"]["schema_digest"]),
         "OFFLINE_LEASE_PIN_INVALID"),
        ("pin_schema_digest_prefixed",
         pin_field("ticket.create", "schema_digest", "sha256:" + fx.pins()["ticket.create"]["schema_digest"]),
         "OFFLINE_LEASE_PIN_INVALID"),
        ("pin_connector_empty", pin_field("ticket.create", "connector", ""), "OFFLINE_LEASE_PIN_INVALID"),
        ("pin_destination_missing", pin_field("ticket.create", "destination", None), "OFFLINE_LEASE_PIN_INVALID"),
        ("pin_has_an_extra_field", pin_field("ticket.create", "classification", "non_financial"),
         "OFFLINE_LEASE_PIN_INVALID"),
        ("pin_destination_not_text", pin_field("ticket.create", "destination", 443), "OFFLINE_LEASE_PIN_INVALID"),
        # A pin's destination must already be in the normal form keel-sidecar's NormalizeDestination
        # gives (scheme://host:port/path: lower-case http(s) scheme and host, explicit port, "/" for an
        # empty path; no user info, query or fragment). Go accepts any spelling it can normalise; the
        # verifier reads the spec strictly, so allow entries can copy the pin verbatim.
        *((f"pin_destination_{label}", pin_field("ticket.create", "destination", value), "OFFLINE_LEASE_PIN_INVALID")
          for label, value in (("upper_case_host", "https://Tickets.site-a.test:443/mcp"),
                               ("upper_case_scheme", "HTTPS://tickets.site-a.test:443/mcp"),
                               ("without_port", "https://tickets.site-a.test/mcp"),
                               ("without_path", "https://tickets.site-a.test:443"),
                               ("port_with_leading_zero", "https://tickets.site-a.test:0443/mcp"),
                               ("with_user_info", "https://desk@tickets.site-a.test:443/mcp"),
                               ("with_query", "https://tickets.site-a.test:443/mcp?team=a"),
                               ("with_fragment", "https://tickets.site-a.test:443/mcp#a"),
                               ("not_http", "ftp://tickets.site-a.test:21/mcp"),
                               ("not_a_url", "tickets.site-a.test"))),
    ]
    return {
        "issuer_keys": fx.manifest()["keys"],
        "cases": [
            *({"name": name, "bundle": repin(change), "expected": {"verdict": "disproved", "reason_code": code}}
              for name, change, code in pin_cases),
            {"name": "pin_destination_plain_http_port_80",
             "bundle": repin(pin_field("ticket.create", "destination", "http://tickets.site-a.test:80/mcp")),
             "expected": {"verdict": "supported", "reason_code": "OFFLINE_LEASE_SIGNED"}},
            {"name": "policy_v1_tools_not_pinned", "bundle": fx.lease_bundle(fx.lease_payload(pinned=False)),
             "expected": {"verdict": "insufficient_evidence", "reason_code": "OFFLINE_LEASE_TOOLS_NOT_PINNED"}},
            {"name": "signed_by_keel_key", "bundle": valid,
             "expected": {"verdict": "supported", "reason_code": "OFFLINE_LEASE_SIGNED"}},
            {"name": "signed_by_another_key", "bundle": wrong_key,
             "expected": {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_SIGNATURE_INVALID"}},
            {"name": "names_an_unpinned_key", "bundle": fx.lease_bundle(unknown, signer="other"),
             "expected": {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_ISSUER_KEY_UNKNOWN"}},
            {"name": "rehearsal_type_refused", "bundle": fx.lease_bundle(rehearsal),
             "expected": {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_PROFILE"}},
            {"name": "hold_larger_than_slice", "bundle": fx.lease_bundle(widened),
             "expected": {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_SLICE_EXCEEDED"}},
            {"name": "grant_signed_by_customer_key",
             "bundle": fx.lease_bundle(fx.lease_payload(edge=customer_edge), edge=customer_edge),
             "expected": {"verdict": "insufficient_evidence",
                          "reason_code": "OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED"}},
            # Key trust: the grant's named signer is the only key tried; it never falls back to Keel's keys.
            *({"name": name, "bundle": fx.lease_bundle(fx.lease_payload(edge=edge), edge=edge), "expected": expected}
              for name, edge, expected in (
                  ("grant_names_an_org_key_signed_by_keel_key", fx.grant(named="other", custody="org_key"),
                   {"verdict": "insufficient_evidence", "reason_code": "OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED"}),
                  ("grant_names_keel_key_signed_by_another", fx.grant(signer="other", named="issuer"),
                   {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_GRANT_SIGNATURE_INVALID"}),
                  ("grant_names_no_signer_signed_by_lease_key", fx.grant(unnamed=True),
                   {"verdict": "supported", "reason_code": "OFFLINE_LEASE_SIGNED"}),
                  ("grant_names_no_signer_signed_by_another", fx.grant(signer="other", unnamed=True),
                   {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_GRANT_SIGNATURE_INVALID"}),
                  # keel-api's server-signed grants name Keel's key by its per-delegator record id, re-derived
                  # from each pinned key, the grant's project and its delegator.
                  ("grant_names_keel_custodied_record", fx.grant(named_id=fx.custodied_id()),
                   {"verdict": "supported", "reason_code": "OFFLINE_LEASE_SIGNED"}),
                  ("grant_custodied_record_delegator_type_case",
                   fx.grant(named_id=fx.custodied_id(), delegator_type="User"),
                   {"verdict": "supported", "reason_code": "OFFLINE_LEASE_SIGNED"}),
                  ("grant_custodied_record_of_another_delegator",
                   fx.grant(named_id=fx.custodied_id(principal_id="7a1d0c2e-0000-4000-8000-0000000000ee")),
                   {"verdict": "insufficient_evidence", "reason_code": "OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED"}),
                  ("grant_custodied_record_of_another_project",
                   fx.grant(named_id=fx.custodied_id(project="7a1d0c2e-0000-4000-8000-0000000000ef")),
                   {"verdict": "insufficient_evidence", "reason_code": "OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED"}),
                  ("grant_custodied_record_signed_by_another",
                   fx.grant(signer="other", named_id=fx.custodied_id()),
                   {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_GRANT_SIGNATURE_INVALID"}),
                  ("grant_custodied_record_of_an_unpinned_key",
                   fx.grant(signer="other", named_id=fx.custodied_id("other")),
                   {"verdict": "insufficient_evidence", "reason_code": "OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED"}),
                  ("grant_derived_id_under_another_custody_tier",
                   fx.grant(named_id=fx.custodied_id(), custody="org_key"),
                   {"verdict": "insufficient_evidence", "reason_code": "OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED"}),
              )),
            {"name": "calls_only_price_missing", "bundle": fx.lease_bundle(missing_price),
             "expected": {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_INVALID"}},
            {"name": "calls_only_price_null", "bundle": fx.lease_bundle(null_price),
             "expected": {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_INVALID"}},
            {"name": "calls_only_price_not_zero", "bundle": fx.lease_bundle(nonzero_price),
             "expected": {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_PRICE_NOT_ZERO"}},
            {"name": "priced_mode_not_checked", "bundle": fx.lease_bundle(priced),
             "expected": {"verdict": "insufficient_evidence",
                          "reason_code": "OFFLINE_LEASE_PRICED_MODE_UNSUPPORTED"}},
            {"name": "longest_lifetime_24h", "bundle": fx.lease_bundle(longest),
             "expected": {"verdict": "supported", "reason_code": "OFFLINE_LEASE_SIGNED"}},
            {"name": "lifetime_over_24h", "bundle": fx.lease_bundle(too_long),
             "expected": {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_LIFETIME_EXCEEDED"}},
            {"name": "rule_without_condition", "bundle": fx.lease_bundle(unconditional),
             "expected": {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_INVALID"}},
            {"name": "grant_share_smaller_than_slice",
             "bundle": fx.lease_bundle(fx.lease_payload(edge=small_share), edge=small_share),
             "expected": {"verdict": "disproved", "reason_code": "OFFLINE_LEASE_GRANT_MISMATCH"}},
        ],
    }


TOOLS = [{"connector": fx.CONNECTORS[name], "tool": name} for name in ("database.rows.read", "ticket.create")]
PINNED = [{**tool, "contract": tool_contract(destination=fx.DESTINATIONS[tool["tool"]],
                                              schema_sha256=fx.pins()[tool["tool"]]["schema_digest"])} for tool in TOOLS]
ELSEWHERE = {**PINNED[0], "contract": {**PINNED[0]["contract"], "destination_sha256": "0" * 64}}
RANGED_TOOLS = [{**PINNED[0], "limits": [{"argument": "row_limit", "minimum": 1, "maximum": 80}]}, PINNED[1]]
LIMITED_TOOLS = [{**TOOLS[0], "limits": [{"argument": "table", "values": ["orders"]},
                                         {"argument": "row_limit", "values": [10, 80]}]}, TOOLS[1]]


def ranged_decisions() -> dict:
    """Calls under a v3 lease whose grant carries RANGED_TOOLS: each tool's contract, and a range of rows."""

    read = "database.rows.read"

    def orders(rows) -> dict:
        return {"table": "orders", "row_limit": rows}

    return {"policy": fx.offline_policy(), "tools": RANGED_TOOLS, "cases": [
        _case("start_of_the_range", read, orders(1), "allow", 0, None, _facts(read, **orders(1))),
        _case("above_the_range", read, orders(81), "deny", None, "outside_grant", None),
        _case("limited_argument_left_out", read, {"table": "orders"}, "deny", None, "invalid_tool_arguments", None),
        _case("tool_with_only_a_contract", "ticket.create", {"title": "restock"}, "allow", 0, None,
              _facts("ticket.create", table=None)),
    ]}


def grant_decisions() -> dict:
    """Calls under a v3 lease whose grant carries LIMITED_TOOLS. The grant is read after the tool's schema
    and before the policy, so a call outside it never reaches a rule and never counts toward a rate."""

    read, ticket, outside = "database.rows.read", "ticket.create", "outside_grant"
    repeated, invalid = "repeated_argument", "invalid_tool_arguments"

    def orders(**changed) -> dict:
        return {"table": "orders", "row_limit": 10, **changed}

    def raw(text: str) -> str:
        return base64.b64encode(text.encode()).decode()

    return {"policy": fx.offline_policy(), "tools": LIMITED_TOOLS, "cases": [
        _case("allowed_values", read, orders(), "allow", 0, None, _facts(read, **orders())),
        _case("another_table_never_reaches_the_review_rule", read, orders(table="payroll"), "deny", None, outside, None),
        _case("another_row_limit", read, orders(row_limit=11), "deny", None, outside, None),
        _case("policy_still_denies", read, orders(row_limit=80), "deny", 1, "policy_denied",
              _facts(read, **orders(row_limit=80))),
        _case("limited_argument_twice", read, None, "deny", None, repeated, None,
              content=raw('{"table":"payroll","table":"orders","row_limit":10}')),
        _case("limited_argument_twice_with_an_escape", read, None, "deny", None, repeated, None,
              content=raw('{"table":"payroll","t\\u0061ble":"orders","row_limit":10}')),
        _case("unlimited_argument_twice", ticket, None, "deny", None, repeated, None,
              content=raw('{"title":"a","title":"b"}')),
        _case("not_utf8", ticket, None, "deny", None, invalid, None,
              content=base64.b64encode(b'{"title":"a\xff"}').decode()),
        _case("byte_order_mark", ticket, None, "deny", None, invalid, None, content=raw('\ufeff{"title":"a"}')),
        _case("utf16", ticket, None, "deny", None, invalid, None,
              content=base64.b64encode('{"title":"a"}'.encode("utf-16")).decode()),
        _case("arguments_with_spaces", read, None, "allow", 0, None, _facts(read, **orders()),
              content=raw(' { "table" : "orders" , "row_limit" : 10 } ')),
        _case("schema_is_checked_first", read, {"table": "customers"}, "deny", None, "invalid_tool_arguments", None),
        _case("tool_without_argument_limits", ticket, {"title": "restock"}, "allow", 0, None,
              _facts(ticket, table=None)),
        _case("tool_without_argument_limits_throttled", ticket, {"title": "restock"}, "throttle", 2, "rate_exceeded",
              _facts(ticket, table=None), prior=(T + 9_000, T + 9_500)),
    ]}


def priced(tools: list) -> dict:
    """A signed v3 lease that gives a tool a price, under a grant that limits tools."""

    edge = fx.scoped_grant(scope={"constraints": {"tools": tools}})
    payload = {**fx.lease_payload(edge=edge), "type": fx.LEASE_V3}
    payload["prices_usd_micros"] = {**payload["prices_usd_micros"], TOOLS[0]["tool"]: 5}
    payload["hold"] = {**payload["hold"], "usd_micros": 5 * payload["uses"]}
    return fx.lease_bundle(payload, edge=edge)


def leases_v3() -> dict:
    """Lease v3: the grant's signed scope must permit every tool, and money may be an explicit 0.

    ``v3`` is the answer under the version the payload names. ``v2_reader`` is the answer of a
    component that only knows v2 (keel-verifier 3.50.0, keel-enforcer 0.1.0).
    """

    signed = ("supported", "OFFLINE_LEASE_SIGNED")
    exceeded = ("disproved", "OFFLINE_LEASE_GRANT_SCOPE_EXCEEDED")
    unenforceable = ("disproved", "OFFLINE_LEASE_GRANT_SCOPE_UNENFORCEABLE")
    mismatch = ("disproved", "OFFLINE_LEASE_GRANT_MISMATCH")
    invalid = ("disproved", "OFFLINE_LEASE_INVALID")
    unverified = ("insufficient_evidence", "OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED")
    profile = ("disproved", "OFFLINE_LEASE_PROFILE")
    prefix = fx.PROJECT[:8]
    scopes = [
        ("scope_permits_mcp_tools", None, signed),
        ("scope_with_other_verbs_and_classes",
         {"action_verbs": ["ai_generate", "mcp.tool.call"], "action_classes": ["data_read", "tool_call"]}, signed),
        ("scope_names_this_project", {"resources": {"project_id": fx.PROJECT}}, signed),
        ("scope_names_this_project_by_prefix", {"resources": {"project_id": prefix + "*"}}, signed),
        ("scope_names_every_project", {"resources": {"project_id": "*"}}, signed),
        ("purpose_is_descriptive", {"constraints": {"purpose": "scan-sha256-" + "ab" * 32}}, signed),
        ("tools_outside_the_verbs", {"action_verbs": ["ai_generate"], "action_classes": []}, exceeded),
        ("verbs_empty", {"action_verbs": []}, exceeded),
        ("verb_tool_call_is_not_an_mcp_verb", {"action_verbs": ["tool.call"]}, exceeded),
        ("verb_payment_execute_is_not_an_mcp_verb", {"action_verbs": ["payment_execute"]}, exceeded),
        ("verb_in_another_case", {"action_verbs": ["MCP.tool.call"]}, exceeded),
        ("verb_with_a_space", {"action_verbs": ["mcp.tool.call "]}, exceeded),
        ("verb_wildcard", {"action_verbs": ["*"]}, exceeded),
        ("verbs_null", {"action_verbs": None}, exceeded),
        ("verbs_as_text", {"action_verbs": "mcp.tool.call"}, exceeded),
        ("verbs_with_a_non_text_entry", {"action_verbs": ["mcp.tool.call", 1]}, exceeded),
        ("verbs_missing", {"action_verbs": KeyError}, exceeded),
        ("class_missing_from_list", {"action_classes": ["data_read"]}, exceeded),
        ("classes_empty", {"action_classes": []}, exceeded),
        ("classes_missing", {"action_classes": KeyError}, exceeded),
        ("resources_missing", {"resources": KeyError}, exceeded),
        ("data_classes_missing", {"data_classes": KeyError}, exceeded),
        ("constraints_missing", {"constraints": KeyError}, exceeded),
        ("constraints_null", {"constraints": None}, exceeded),
        ("resources_as_list", {"resources": []}, exceeded),
        ("scope_as_list", [], exceeded),
        ("scope_empty", {name: KeyError for name in fx.SCOPE}, exceeded),
        ("scope_has_an_unknown_field", {"max_payload_bytes": 10}, unenforceable),
        ("another_project", {"resources": {"project_id": "7a1d0c2e-0000-4000-8000-0000000000ff"}}, exceeded),
        ("another_project_by_prefix", {"resources": {"project_id": "8b*"}}, exceeded),
        ("project_empty", {"resources": {"project_id": ""}}, exceeded),
        ("project_null", {"resources": {"project_id": None}}, exceeded),
        ("a_resource_the_site_cannot_establish", {"resources": {"table": "orders"}}, unenforceable),
        ("this_project_and_another_resource",
         {"resources": {"project_id": fx.PROJECT, "table": "orders"}}, unenforceable),
        ("data_classes_restricted", {"data_classes": ["public"]}, unenforceable),
        *((f"constraint_{name}", {"constraints": {name: value}}, unenforceable) for name, value in (
            ("requires_human_approval", True), ("max_recipients", 1), ("max_item_amount_usd_micros", 1_000),
            ("allow_domains", ["example.test"]), ("deny_external_domains", ["example.test"]),
            ("allowed_hours", {"tz": "UTC", "start": 8, "end": 17}), ("max_table_rows", 10))),
        # Presence is what is read. A constraint that is there but empty is still not one the site knows.
        ("constraint_requires_human_approval_false", {"constraints": {"requires_human_approval": False}},
         unenforceable),
        ("constraint_max_recipients_null", {"constraints": {"max_recipients": None}}, unenforceable),
        ("purpose_and_a_limit", {"constraints": {"purpose": "p", "max_recipients": 1}}, unenforceable),
        ("purpose_null", {"constraints": {"purpose": None}}, unenforceable),
        ("purpose_not_text", {"constraints": {"purpose": {"sha256": "ab"}}}, unenforceable),
        # A tools limit is applied to every call at the site. It must list every tool the lease names.
        *((name, {"constraints": {"tools": tools}}, verdict) for name, tools, verdict in (
            ("tools_list_every_tool", TOOLS, signed),
            ("tools_with_argument_values", LIMITED_TOOLS, signed),
            ("tools_list_more_than_the_lease", [*TOOLS, {"connector": "mcp:other", "tool": "other.read"}], signed),
            ("tools_pinned_to_their_servers", PINNED, signed),
            ("tools_with_a_range", RANGED_TOOLS, signed),
            ("tools_on_another_server", [ELSEWHERE, PINNED[1]], exceeded),
            ("tools_with_another_schema",
             [{**PINNED[0], "contract": {**PINNED[0]["contract"], "schema_sha256": "0" * 64}}, PINNED[1]], exceeded),
            ("tools_with_a_malformed_contract", [{**PINNED[0], "contract": {}}, PINNED[1]], unenforceable),
            ("tools_with_an_unknown_cost",
             [{**PINNED[0], "contract": {**PINNED[0]["contract"], "financial": "unknown"}}, PINNED[1]], unenforceable),
            ("tools_leave_one_out", TOOLS[:1], exceeded),
            ("tools_on_another_connector", [TOOLS[0], {**TOOLS[1], "connector": "mcp:other"}], exceeded),
            ("tools_in_another_case", [TOOLS[0], {**TOOLS[1], "tool": "Ticket.create"}], exceeded),
            ("tools_empty", [], unenforceable),
            ("tools_null", None, unenforceable),
            ("tools_as_names", ["database.rows.read", "ticket.create"], unenforceable),
            ("tools_with_an_unknown_field", [TOOLS[0], {**TOOLS[1], "max_calls": 1}], unenforceable),
            ("tools_with_no_allowed_value", [TOOLS[0], {**TOOLS[1], "limits": [{"argument": "title", "values": []}]}], unenforceable))),
        ("tools_and_purpose", {"constraints": {"purpose": "p", "tools": TOOLS}}, signed),
        ("tools_and_a_limit", {"constraints": {"max_recipients": 1, "tools": TOOLS}}, unenforceable),
    ]
    partitions = [
        ("money_zero", {"allocated_usd_micros": 0}, {"cap_money": 0}, signed),
        ("money_zero_one_call", {"allocated_usd_micros": 0, "allocated_calls": 1}, {"cap_money": 0, "uses": 1}, signed),
        ("money_zero_slice_with_money", {"allocated_usd_micros": 0}, {}, mismatch),
        ("money_missing", {"allocated_usd_micros": KeyError}, {"cap_money": 0}, mismatch),
        ("money_null", {"allocated_usd_micros": None}, {"cap_money": 0}, mismatch),
        ("money_false", {"allocated_usd_micros": False}, {"cap_money": 0}, mismatch),
        ("money_text", {"allocated_usd_micros": "0"}, {"cap_money": 0}, mismatch),
        ("money_negative", {"allocated_usd_micros": -1}, {"cap_money": 0}, mismatch),
        ("calls_zero", {"allocated_usd_micros": 0, "allocated_calls": 0}, {"cap_money": 0}, mismatch),
        ("calls_null", {"allocated_usd_micros": 0, "allocated_calls": None}, {"cap_money": 0}, mismatch),
        ("calls_missing", {"allocated_usd_micros": 0, "allocated_calls": KeyError}, {"cap_money": 0}, mismatch),
        ("calls_true", {"allocated_usd_micros": 0, "allocated_calls": True}, {"cap_money": 0, "uses": 1}, mismatch),
        ("calls_fewer_than_the_slice", {"allocated_usd_micros": 0, "allocated_calls": 4}, {"cap_money": 0}, mismatch),
        ("budget_mode_added", {"allocated_usd_micros": 0, "budget_mode": "calls_only"}, {"cap_money": 0}, mismatch),
    ]
    cases = [(name, fx.lease_v3(fx.scoped_grant(scope=scope)), expected, profile) for name, scope, expected in scopes]
    cases += [(name, fx.lease_v3(fx.scoped_grant(partition=partition), **options), expected, profile)
              for name, partition, options, expected in partitions]
    customer = {"signer": "other", "named": "other", "custody": "org_key"}
    old_scope = fx.scoped_grant(scope={"action_verbs": ["ai_generate"], "action_classes": []})
    no_calls = fx.lease_payload(edge=fx.scoped_grant())
    no_calls.update(type="inspection.lease.v3", uses=0, hold={"usd_micros": 0, "calls": 0})
    extra = {**fx.lease_payload(edge=fx.scoped_grant()), "type": "inspection.lease.v3", "grant_scope": "checked"}
    v3 = fx.lease_v3()
    relabelled = {**v3, "lease": {**v3["lease"], "payload": {**v3["lease"]["payload"], "type": "inspection.lease.v2"}}}
    unsupported = ("insufficient_evidence", "OFFLINE_LEASE_VERSION_UNSUPPORTED")
    zero = fx.scoped_grant(partition={"allocated_usd_micros": 0})
    cases += [
        # A customer-held grant signer does not hide a scope defect: an enforcer may pin that signer.
        ("customer_grant_in_scope", fx.lease_v3(fx.scoped_grant(**customer)), unverified, profile),
        ("customer_grant_out_of_scope", fx.lease_v3(fx.scoped_grant(scope={"action_verbs": ["ai_generate"]}, **customer)),
         exceeded, profile),
        ("lease_holds_no_calls", fx.lease_bundle(no_calls, edge=fx.scoped_grant()), invalid, profile),
        ("lease_has_a_field_v3_does_not", fx.lease_bundle(extra, edge=fx.scoped_grant()),
         ("disproved", "OFFLINE_LEASE_FIELDS"), profile),
        ("tool_with_a_contract_has_a_price", priced(PINNED), exceeded, profile),
        ("tool_without_a_contract_has_a_price", priced(TOOLS),
         ("insufficient_evidence", "OFFLINE_LEASE_PRICED_MODE_UNSUPPORTED"), profile),
        ("tools_not_pinned", fx.lease_v3(pinned=False),
         ("insufficient_evidence", "OFFLINE_LEASE_TOOLS_NOT_PINNED"), profile),
        ("tools_limited_and_not_pinned", fx.lease_v3(fx.scoped_grant(scope={"constraints": {"tools": TOOLS}}),
                                                     pinned=False), unenforceable, profile),
        ("signed_v3_relabelled_v2", relabelled, ("disproved", "OFFLINE_LEASE_SIGNATURE_INVALID"),
         ("disproved", "OFFLINE_LEASE_SIGNATURE_INVALID")),
        # Versions. v2 keeps its verdicts: it never compared scope, and keeps its minimum of 1 micro-dollar.
        ("v2_grant_out_of_scope_still_supported", fx.lease_v3(old_scope, version="inspection.lease.v2"), signed, signed),
        ("v2_money_zero_refused", fx.lease_v3(zero, version="inspection.lease.v2", cap_money=0), mismatch, mismatch),
        ("version_4", fx.lease_v3(version="inspection.lease.v4"), unsupported, profile),
        ("version_10", fx.lease_v3(version="inspection.lease.v10"), unsupported, profile),
        ("version_1_rehearsal", fx.lease_v3(version="inspection.lease.v1"), profile, profile),
        ("version_with_a_leading_zero", fx.lease_v3(version="inspection.lease.v03"), profile, profile),
        ("version_in_another_case", fx.lease_v3(version="inspection.lease.V3"), profile, profile),
        ("version_with_a_newline", fx.lease_v3(version="inspection.lease.v4\n"), profile, profile),
        ("version_null", fx.lease_v3(version=None), profile, profile),
    ]
    assert len({case[0] for case in cases}) == len(cases)

    def answer(verdict):
        return {"verdict": verdict[0], "reason_code": verdict[1]}

    return {"issuer_keys": fx.manifest()["keys"],
            "scope_rule": {"tool_verb": "mcp.tool.call", "tool_class": "tool_call", "resources": ["project_id"],
                           "data_classes": "must be empty", "descriptive_constraints": ["purpose"],
                           "tools_constraint": "lists each tool as its pinned connector and name"},
            "decisions": grant_decisions(),
            "ranged_decisions": ranged_decisions(),
            "cases": [{"name": name, "bundle": bundle, "expected": answer(expected), "expected_v2_reader": answer(old)}
                      for name, bundle, expected, old in cases]}


def requests() -> dict:
    lease = fx.lease_payload()
    good = fx.request(lease, "database.rows.read", {"table": "orders", "row_limit": 10}, request_id="req-1")
    changed = dict(good, content=base64.b64encode(b'{"table":"orders","row_limit":99}').decode())
    other_holder = dict(good, proof=fx.sign("other", good["proof"]["payload"]))
    return {
        "lease": lease,
        "digest_rule": "sha256 over operation, audience, record, source and the decoded content, "
                       "each prefixed by its 8-byte big-endian length",
        "cases": [
            {"name": "holder_signed", "request": good,
             "expected": {"request_digest": inspection.request_digest(good), "holder_proof_valid": True}},
            {"name": "content_changed_after_signing", "request": changed,
             "expected": {"request_digest": inspection.request_digest(changed), "holder_proof_valid": False}},
            {"name": "signed_by_another_key", "request": other_holder,
             "expected": {"request_digest": inspection.request_digest(good), "holder_proof_valid": False}},
        ],
    }


def _d15_export(name: str, note: str, expected: tuple[str, str], *, before=None, during=None,
                after=None, close: bool = True) -> dict:
    """A 2-call file-mode lease on a 5-call slice (D15), with online ledger rows around it."""

    bundle = fx.lease_bundle(fx.lease_payload(uses=2, cap_calls=5, anchor="file"))
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    ledger = fx.Ledger()
    if before:
        before(ledger)
    ledger.hold("reserve", lease["id"], 0, 2)
    if during:
        during(ledger)
    ledger.settle(journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=T + 10_000))
    if close:
        journal.install_revocation(at=T + 40_000)
        ledger.spend(f"offline-lease:{lease['id']}:unreported", 0, 1)
    if after:
        after(ledger)
    return {"name": name, "note": note, "export": fx.export([bundle], [journal], ledger),
            "expected": {"verdict": expected[0], "reason_code": expected[1]}}


def _rehash_last(ledger) -> None:
    """Re-hash the ledger's last row after a case edits it, as Keel's signer would have written it."""

    row = ledger.rows[-1]
    row.pop("event_hash")
    row["previous_event_hash"] = ledger.rows[-2]["event_hash"]
    row["event_hash"] = fx._digest(row)


def _close_case(name: str, note: str, expected: tuple[str, str], state: str | None, *, anchor: str = "tpm",
                kind: str | None = "closed", end_journal: bool = True, charge_all: bool = True,
                marker: str | None = None, charge_after_close: bool = False) -> dict:
    """A lease that allowed two calls and whose close charged the other three (D8, D14)."""

    bundle = fx.lease_bundle(fx.lease_payload(anchor=anchor))
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    ledger = fx.Ledger()
    ledger.hold("reserve", lease["id"], 0, 5)
    first = journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=T + 10_000)
    second = journal.allow("ticket.create", {"title": "restock"}, at=T + 20_000)
    if end_journal:
        journal.install_revocation(at=T + 40_000)
    ledger.settle(first)
    if charge_all and not charge_after_close:
        ledger.settle(second)
    if marker is not None:
        ledger.spend(f"offline-lease:{lease['id']}:unreported", 0, 3 if charge_all else 4, marker=marker)
    else:
        ledger.close_charge(lease["id"], 3 if charge_all else 4, kind)
    if charge_after_close:
        ledger.settle(second)
    expected_out = {"verdict": expected[0], "reason_code": expected[1]}
    if state is not None:
        expected_out["state"] = state
    return {"name": name, "note": note, "export": fx.export([bundle], [journal], ledger), "expected": expected_out}


def accounting() -> dict:
    """offline.accounting.v1: online spend while a slice is leased (D15), and the two close kinds."""

    leased = ("disproved", "OFFLINE_ACCOUNTING_ONLINE_SPEND_WHILE_LEASED")
    matched = ("supported", "OFFLINE_ACCOUNTING_MATCHED")
    reservation = "permit-reservation-1"
    return {
        "claim": "offline.accounting.v1",
        "issuer_manifest": fx.manifest(),
        "cases": [
            _d15_export("online_calls_spent_while_leased", "3 calls spent online between the hold and the close",
                        leased, during=lambda ledger: ledger.online_spend(3)),
            _d15_export("online_spend_while_lease_still_open", "the lease never closed, so it is still open",
                        leased, during=lambda ledger: ledger.online_spend(1), close=False),
            _d15_export("online_reservation_while_leased", "a Permit reserved the slice while it was leased",
                        leased, during=lambda ledger: ledger.permit("reserve", reservation, 1000)),
            _d15_export("helper_carved_while_leased", "a helper slice carved from the leased slice",
                        leased, during=lambda ledger: ledger.carve(fx.HELPER_SLICE, (1000, 1))),
            _d15_export("money_settled_without_prior_reservation",
                        "a money spend while leased, with no reservation made before the lease",
                        leased, during=lambda ledger: (ledger.online_spend(0, 1000),
                                                       ledger.permit("commit", reservation, 1000))),
            _d15_export("settles_reservation_made_before_lease",
                        "a Permit reserved before the lease settles while it is open; keel-api allows this",
                        matched, before=lambda ledger: ledger.permit("reserve", reservation, 1000),
                        during=lambda ledger: (ledger.online_spend(0, 1000),
                                               ledger.permit("commit", reservation, 1000))),
            _d15_export("money_settled_by_a_smaller_commit",
                        "a pre-lease reservation commits 1000 micros; the spend while leased is 2000",
                        leased, before=lambda ledger: ledger.permit("reserve", reservation, 1000),
                        during=lambda ledger: (ledger.online_spend(0, 2000),
                                               ledger.permit("commit", reservation, 1000))),
            _d15_export("unvalidated_close_row_does_not_end_the_lease",
                        "a row that only carries the close key settles nothing; the lease is still open",
                        leased, during=lambda ledger: (ledger.permit("note", f"offline-lease:{fx.LEASE_ID}", 0)
                                                       .update(idempotency_key=f"offline-lease:{fx.LEASE_ID}"
                                                                               ":unreported") or
                                                       _rehash_last(ledger), ledger.online_spend(1)),
                        close=False),
            _d15_export("online_spend_before_lease", "online spend before the hold", matched,
                        before=lambda ledger: ledger.online_spend(2)),
            _d15_export("online_spend_after_close", "online spend after the close row", matched,
                        after=lambda ledger: ledger.online_spend(2)),
            _close_case("tpm_close_charged", "TPM close with the release setting off, marked closed",
                        matched, "closed_remainder_charged"),
            _close_case("file_close_charged", "file-mode close, marked closed", matched,
                        "closed_remainder_charged", anchor="file"),
            _close_case("admin_close_unreported_with_full_journal",
                        "an admin's close-unreported stays closed_unreported even when the whole journal is home",
                        matched, "closed_unreported", kind="unreported"),
            _close_case("close_before_marker_inferred", "a ledger from before the marker: the kind is inferred",
                        matched, "closed_remainder_charged", kind=None),
            _close_case("closed_marker_with_uncharged_allow",
                        "marked as a journal-home close, but an allowed entry has no charge",
                        ("disproved", "OFFLINE_ACCOUNTING_MISSING_CHARGE"), None, charge_all=False),
            _close_case("closed_marker_journal_without_end",
                        "marked as a journal-home close, but the exported journal does not end with the revocation",
                        ("insufficient_evidence", "OFFLINE_ACCOUNTING_CLOSE_KIND_UNSUPPORTED"), None,
                        end_journal=False),
            _close_case("closed_marker_charge_after_close",
                        "marked as a journal-home close, but an allowed entry was charged after the close",
                        ("disproved", "OFFLINE_ACCOUNTING_CHARGE_AFTER_CLOSE"), None, charge_after_close=True),
            _close_case("close_marker_names_another_lease", "the close charge is marked for another lease",
                        ("disproved", "OFFLINE_ACCOUNTING_CLOSE_KIND_UNKNOWN"), None,
                        marker="offline-lease:7a1d0c2e-0000-4000-8000-0000000000f9:closed"),
        ],
    }


def _timing_case(name: str, note: str, allows_at: list[int], issued: int | None, expected: dict) -> dict:
    """Allows at the given times (each signed as [at, at + 500]), then a revocation issued at ``issued``."""

    bundle = fx.lease_bundle()
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    ledger = fx.Ledger()
    ledger.hold("reserve", lease["id"], 0, 5)
    calls = [("database.rows.read", {"table": "orders", "row_limit": 10}), ("ticket.create", {"title": "restock"})]
    for index, at in enumerate(allows_at):
        record, arguments = calls[index % 2]
        ledger.settle(journal.allow(record, arguments, at=at))
    if issued is not None:
        journal.install_revocation(at=T + 40_000, issued=issued)
        ledger.hold("release", lease["id"], 0, 5 - len(allows_at))
    return {"name": name, "note": note, "export": fx.export([bundle], [journal], ledger),
            "expected": {"revocation_issued": issued, **expected}}


def revocation_timing() -> dict:
    """Where each allow's signed interval falls against the revocation's issue time (reporting only)."""

    def counts(before=0, at_or_after=0, overlaps=0):
        return {"before_revocation": before, "at_or_after_revocation": at_or_after,
                "overlaps_revocation": overlaps, "time_unavailable": 0}

    issued = T + 20_000
    return {
        "note": "Each allow is signed with lower_time = at and upper_time = at + 500. before: upper < issued; "
                "at_or_after: lower >= issued; overlaps: lower < issued <= upper. decided_after_revocation "
                "is a deprecated alias of at_or_after_revocation.",
        "issuer_manifest": fx.manifest(),
        "cases": [
            _timing_case("all_before", "both intervals end before the issue time", [T + 10_000, T + 12_000],
                         issued, counts(before=2)),
            _timing_case("upper_one_before", "upper is 1 ms before the issue time", [issued - 501], issued,
                         counts(before=1)),
            _timing_case("upper_equals_issue_time", "upper equals the issue time: overlaps", [issued - 500],
                         issued, counts(overlaps=1)),
            _timing_case("interval_contains_issue_time", "the interval straddles the issue time",
                         [issued - 250], issued, counts(overlaps=1)),
            _timing_case("lower_equals_issue_time", "lower equals the issue time: at or after", [issued],
                         issued, counts(at_or_after=1)),
            _timing_case("mixed", "one before, one overlapping, one after",
                         [T + 10_000, issued - 100, T + 30_000], issued, counts(before=1, at_or_after=1, overlaps=1)),
            _timing_case("no_revocation", "no revocation: nothing to compare, all counts 0",
                         [T + 10_000], None, counts()),
        ],
    }


def _pin_case(name: str, note: str, expected: dict, *, pin: dict | None = None, pinned: bool = True,
              unpinned_call: bool = False) -> dict:
    """A closed lease whose first allow (database.rows.read) writes ``pin`` in place of its pin fields."""

    bundle = fx.lease_bundle(fx.lease_payload(pinned=pinned))
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    ledger = fx.Ledger()
    ledger.hold("reserve", lease["id"], 0, 5)
    ledger.settle(journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=T + 10_000, pin=pin))
    ledger.settle(journal.allow("ticket.create", {"title": "restock"}, at=T + 20_000))
    if unpinned_call:  # the enforcer refuses a tool the lease does not pin; its holder proof is not checked
        journal.refuse("deny", "tool_not_pinned", "mail.send", {"to": "ops"}, at=T + 30_000, proof_valid=False)
    journal.install_revocation(at=T + 40_000)
    ledger.hold("release", lease["id"], 0, 3)
    return {"name": name, "note": note, "export": fx.export([bundle], [journal], ledger), "expected": expected}


def pins() -> dict:
    """D18: every allow carries its tool's pinned destination and schema digest."""

    read = fx.pins()["database.rows.read"]
    ticket = fx.pins()["ticket.create"]
    supported = {"offline.lease.v1": ["supported", "OFFLINE_LEASE_SIGNED"],
                 "offline.journal.v1": ["supported", "OFFLINE_JOURNAL_CLOSED"],
                 "offline.accounting.v1": ["supported", "OFFLINE_ACCOUNTING_MATCHED"]}
    mismatch = {"offline.lease.v1": ["supported", "OFFLINE_LEASE_SIGNED"],
                "offline.journal.v1": ["disproved", "OFFLINE_JOURNAL_PIN_MISMATCH"],
                "offline.accounting.v1": ["insufficient_evidence", "OFFLINE_ACCOUNTING_JOURNAL_UNVERIFIED"]}
    return {
        "note": "keel-offline-policy-v2 leases (D18). Each allow must carry destination and schema_digest equal "
                "to its tool's pin. A keel-offline-policy-v1 lease is not pinned: its lease claim is "
                "insufficient_evidence and its journal and charges are still checked.",
        "issuer_manifest": fx.manifest(),
        "pins": fx.pins(),
        "cases": [
            _pin_case("allows_carry_their_pins", "both allows carry their tool's pin", supported),
            _pin_case("allow_without_destination", "the first allow leaves out destination", mismatch,
                      pin={"destination": None}),
            _pin_case("allow_without_schema_digest", "the first allow leaves out schema_digest", mismatch,
                      pin={"schema_digest": None}),
            _pin_case("allow_names_another_tools_destination", "destination is ticket.create's", mismatch,
                      pin={"destination": ticket["destination"]}),
            _pin_case("allow_names_another_schema", "schema_digest is ticket.create's", mismatch,
                      pin={"schema_digest": ticket["schema_digest"]}),
            _pin_case("allow_destination_differs_in_case", "the destination's host is upper case", mismatch,
                      pin={"destination": read["destination"].upper()}),
            _pin_case("deny_tool_not_pinned", "a call to a tool the lease does not pin is refused and journaled",
                      supported, unpinned_call=True),
            _pin_case("policy_v1_not_pinned", "a v1 lease: no pins, allows carry none",
                      {"offline.lease.v1": ["insufficient_evidence", "OFFLINE_LEASE_TOOLS_NOT_PINNED"],
                       "offline.journal.v1": ["supported", "OFFLINE_JOURNAL_CLOSED"],
                       "offline.accounting.v1": ["supported", "OFFLINE_ACCOUNTING_MATCHED"]},
                      pinned=False),
        ],
    }


ROTATED_AT = T + 30_000


def _rotation_case(name: str, note: str, expected: dict, *, signer: str, named: str | None,
                   issued: int = T + 39_000) -> dict:
    """A closed lease issued under ``issuer``; Keel rotated to ``issuer_next`` at ROTATED_AT, then revoked it."""

    bundle = fx.lease_bundle()
    lease = bundle["lease"]["payload"]
    journal = fx.Journal(lease)
    ledger = fx.Ledger()
    ledger.hold("reserve", lease["id"], 0, 5)
    ledger.settle(journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=T + 10_000))
    ledger.settle(journal.allow("ticket.create", {"title": "restock"}, at=T + 20_000))
    journal.install_revocation(at=T + 40_000, issued=issued, signer=signer, named=named)
    ledger.hold("release", lease["id"], 0, 3)
    return {"name": name, "note": note,
            "export": fx.export([bundle], [journal], ledger, ledger_signer="issuer_next"),
            "expected": expected}


def rotation() -> dict:
    """Revocations Keel signs after rotating its Permit key."""

    def verdicts(journal: list[str], accounting: list[str]) -> dict:
        return {"offline.lease.v1": ["supported", "OFFLINE_LEASE_SIGNED"], "offline.journal.v1": journal,
                "offline.accounting.v1": accounting}

    supported = verdicts(["supported", "OFFLINE_JOURNAL_CLOSED"], ["supported", "OFFLINE_ACCOUNTING_MATCHED"])
    invalid = verdicts(["disproved", "OFFLINE_JOURNAL_REVOCATION_INVALID"],
                       ["insufficient_evidence", "OFFLINE_ACCOUNTING_JOURNAL_UNVERIFIED"])
    return {
        "note": "The lease is signed by issuer, whose manifest entry ends at rotated_at; issuer_next is active "
                "from rotated_at. A revocation whose signed payload has issuer_key_id is checked against that "
                "manifest key, which must be active at the revocation's issued time. A revocation without "
                "issuer_key_id is checked against the lease's own issuer key only. The lease always verifies "
                "against its own key. The ledger head is signed by issuer_next.",
        "rotated_at": ROTATED_AT,
        "issuer_manifest": fx.rotated_manifest(ROTATED_AT),
        "cases": [
            _rotation_case("rotated_in_key", "issued after rotation, signed by issuer_next and naming it",
                           supported, signer="issuer_next", named="issuer_next"),
            _rotation_case("lease_key_named_before_rotation", "issued before rotation, signed by issuer and naming it",
                           supported, signer="issuer", named="issuer", issued=ROTATED_AT - 1_000),
            _rotation_case("lease_key_unnamed", "no issuer_key_id, signed by the lease's key (the earlier form)",
                           supported, signer="issuer", named=None),
            _rotation_case("unknown_key", "signed by a key that is not in the manifest, and naming it",
                           invalid, signer="other", named="other"),
            _rotation_case("rotated_in_key_not_yet_active", "issued before rotation, signed by issuer_next",
                           invalid, signer="issuer_next", named="issuer_next", issued=ROTATED_AT - 1_000),
            _rotation_case("lease_key_after_its_window", "issued after rotation, signed by the retired issuer key",
                           invalid, signer="issuer", named="issuer"),
            _rotation_case("rotated_in_key_unnamed", "signed by issuer_next without naming it",
                           invalid, signer="issuer_next", named=None),
            _rotation_case("names_one_key_signed_by_another", "names issuer_next, signed by issuer",
                           invalid, signer="issuer", named="issuer_next"),
        ],
    }


def _site_export(bundle: dict, journal: fx.Journal, receipts=None) -> dict:
    """The lease and journal only. ``receipts`` None leaves the field out, as a site's own export does."""

    entry = {"bundle": bundle, "revocations": journal.revocations}
    if receipts is not None:
        entry["receipts"] = receipts
    return {"project_id": fx.PROJECT, "offline_leases": [entry], "offline_decisions": journal.entries}


def _rewritten(lease: dict, honest: fx.Journal, edit) -> fx.Journal:
    """A second journal for the lease, signed with the same enforcer key and closed by the same revocation."""

    journal = fx.Journal(lease)
    edit(journal)
    [revoke] = journal.revocations = honest.revocations
    journal._append({"decision": "policy", "reason": "revocation_installed", "revocation": revoke,
                     "lower_time": T + 40_000, "upper_time": T + 40_500})
    return journal


def _read_orders(journal: fx.Journal) -> dict:
    return journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=T + 10_000)


def _padded(journal: fx.Journal) -> None:
    _read_orders(journal)
    for at in (T + 20_000, T + 30_000):
        journal.refuse("deny", "policy_denied", "database.rows.read", {"table": "orders", "row_limit": 80}, at=at,
                       rule_index=1)


def witness() -> dict:
    """offline.journal.v1 against the receipts Keel signed for the uploads."""

    closed, unwitnessed = ("supported", "OFFLINE_JOURNAL_CLOSED"), ("insufficient_evidence", "OFFLINE_JOURNAL_UNWITNESSED")
    invalid, conflict = (("disproved", f"OFFLINE_JOURNAL_RECEIPT_{kind}") for kind in ("INVALID", "CONFLICT"))
    receipt = fx.collection_receipt
    bundle, honest, _ledger = fx.closed_scenario(anchor="file")
    lease, last = bundle["lease"]["payload"], honest.entries[-1]
    cases = []

    def add(name, note, receipts, expected, *, journal=honest, bundle=bundle):
        cases.append({"name": name, "note": note, "export": _site_export(bundle, journal, receipts),
                      "expected": {"verdict": expected[0], "reason_code": expected[1]}})

    add("receipt_for_last_entry", "Keel received the whole journal", [receipt(last)], closed)
    add("receipts_of_two_uploads", "one receipt for each upload, the last for the last entry",
        [receipt(honest.entries[1]), receipt(last)], closed)
    add("receipt_for_entry_before_last", "Keel received entries 1 to 3 of 4", [receipt(honest.entries[2])], unwitnessed)
    add("no_receipts", "an empty list", [], unwitnessed)
    add("receipts_left_out", "a site-only export", None, unwitnessed)
    add("receipt_head_differs", "Keel received another entry 4", [receipt(last, head="0" * 64)], conflict)
    add("receipt_above_last_entry", "Keel received a fifth entry", [receipt(last, sequence=5)], conflict)
    add("receipt_from_unknown_key", "signed by a key that is not in the manifest, and naming it",
        [receipt(last, signer="other", named="other")], invalid)
    add("receipt_from_rotated_in_key", "signed after a rotation by issuer_next, and naming it",
        [receipt(last, signer="issuer_next", named="issuer_next")], closed)
    add("receipt_from_rotated_in_key_unnamed", "signed by issuer_next without naming it",
        [receipt(last, signer="issuer_next", named=None)], invalid)
    add("receipt_from_lease_key_unnamed", "names no key, signed by the lease's own issuer key",
        [receipt(last, named=None)], closed)
    add("receipt_names_one_key_signed_by_another", "names issuer_next, signed by issuer",
        [receipt(last, named="issuer_next")], invalid)
    add("receipt_signed_by_the_enforcer", "the site signs its own receipt and names Keel's key",
        [receipt(last, signer="enforcer")], invalid)
    add("receipt_for_another_lease", "lease_id is another lease's",
        [receipt(last, lease_id="7a1d0c2e-0000-4000-8000-0000000000f9")], invalid)
    add("one_bad_receipt_beside_a_good_one", "a receipt that does not verify is never skipped",
        [receipt(last), receipt(last, signer="other", named="other")], invalid)
    add("receipts_not_a_list", "receipts is an object", {}, invalid)
    add("open_journal_with_receipt", "the journal has no end marker; the receipt does not change that",
        [receipt(honest.entries[2])], ("insufficient_evidence", "OFFLINE_JOURNAL_TAIL_UNKNOWN"),
        journal=_first(honest, 3))
    for anchor in ("file", "tpm"):
        bundle_, honest_, _ledger = fx.closed_scenario(anchor=anchor)
        lease_, held = bundle_["lease"]["payload"], [receipt(honest_.entries[-1])]
        for name, note, edit in (
                ("one_allow_dropped", "E1: the second allow is left out and the journal closed again", _read_orders),
                ("every_call_dropped", "E1b: nothing but the revocation", lambda journal: None),
                ("allow_replaced", "the second allow becomes a refusal, so the length is the honest one", _padded)):
            journal = _rewritten(lease_, honest_, edit)
            add(f"{name}_{anchor}", f"{note}; with Keel's receipt for the honest journal", held, conflict,
                journal=journal, bundle=bundle_)
    add("one_allow_dropped_no_receipt", "E1 without the receipt: nothing shows the rewrite, so it is not supported",
        None, unwitnessed, journal=_rewritten(lease, honest, _read_orders))
    return {
        "note": "offline_leases[].receipts are the inspection.collection.v1 envelopes Keel signed for this lease's "
                "uploads: sequence is the last entry Keel held and head its digest. A receipt with issuer_key_id is "
                "checked against that manifest key, one without against the lease's own issuer key. A receipt "
                "carries no time, so the key's validity window is not checked.",
        "claim": "offline.journal.v1",
        "issuer_manifest": fx.rotated_manifest(ROTATED_AT),
        "cases": cases,
    }


def _first(journal: fx.Journal, count: int) -> fx.Journal:
    out = fx.Journal(journal.lease)
    out.entries, out.revocations = journal.entries[:count], journal.revocations
    return out


def _execution_case(name: str, note: str, expected: tuple[str, str], write, *, counts: dict | None = None,
                    close: bool = True, leave_out: int | None = None) -> dict:
    """``write(journal, first, second)`` adds the receiver's records after two allowed calls."""

    bundle = fx.lease_bundle(fx.lease_payload(anchor="file"))
    journal = fx.Journal(bundle["lease"]["payload"])
    first = _read_orders(journal)
    second = journal.allow("ticket.create", {"title": "restock"}, at=T + 20_000)
    write(journal, first, second)
    if close:
        journal.install_revocation(at=T + 40_000)
    if leave_out is not None:
        del journal.entries[leave_out - 1]
    expected_out: dict = {"verdict": expected[0], "reason_code": expected[1]}
    if counts is not None:
        expected_out["calls"] = {"allows": 2, "confirmed_run": [], "confirmed_not_run": [],
                                 "tool_reported_failure": [], "tool_refused_stage_unknown": [],
                                 "resolved_by_operator": [], "without_receipt": [], "unknown_records": 0, **counts}
    return {"name": name, "note": note, "export": _site_export(bundle, journal), "expected": expected_out}


def execution() -> dict:
    """offline.execution.v1: the receiver's records in a journal, held to its allow entries."""

    confirmed = ("supported", "OFFLINE_EXECUTION_RECORDS_MATCH")  # these leases are in file mode
    unconfirmed = ("insufficient_evidence", "OFFLINE_EXECUTION_UNCONFIRMED")
    invalid, unjournaled, disorder = (("disproved", f"OFFLINE_EXECUTION_{kind}") for kind in (
        "RECORD_INVALID", "CALL_NOT_JOURNALED", "ORDER"))
    other_lease = "7a1d0c2e-0000-4000-8000-0000000000f9"
    before = ("sequence", "decision_digest")  # fields older receivers leave out

    def both(journal, first, second, **changes):
        journal.answer(first, **changes)
        journal.answer(second, **changes)

    def also(act):
        """Both calls answered, and then ``act``."""

        return lambda journal, first, second: (both(journal, first, second), act(journal, first, second))

    def refused_entry(journal):
        journal.refuse("deny", "receiver_blocked", "database.rows.read", {"table": "orders", "row_limit": 10}, at=T + 30_000)

    def unlisted(journal, first, second):
        """A call the enforcer key admitted for entry 3, which the journal shows as a refusal."""

        ghost = fx.Journal(journal.lease)
        ghost.entries = list(journal.entries)
        return ghost.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=T + 25_000,
                           request_id="ghost")

    def resolved(journal, first, second):
        journal.resolve(first)
        journal.answer(second)

    def restarted(journal, first, second):
        both(journal, first, second)
        journal.order = 0
        journal.answer(second, "state_missing", revision=0)

    run = {"confirmed_run": [1, 2]}
    case = _execution_case
    return {
        "note": "receiver_records of a journal entry are envelopes signed by the lease's service_key, inside the "
                "signed entry. Two calls are allowed at entries 1 and 2.",
        "claim": "offline.execution.v1",
        "issuer_manifest": fx.manifest(),
        "cases": [
            case("every_call_answered", "a receipt for each call", confirmed, both, counts=run),
            # Before 0.3.0 the receiver wrote tool_refused for a tool that reported a failure (and may have
            # acted first), for a call it never sent and for its own refusal of a money-moving tool. The receipt
            # does not say which, so entry 1 is not shown as not run. Entry 2 was refused before forwarding.
            case("tool_refused_and_not_forwarded", "an older receiver's tool_refused does not say whether the tool was "
                 "sent the call; the receiver refused the other call itself", unconfirmed,
                 lambda journal, first, second: (journal.answer(first, "tool_refused"),
                                                 journal.answer(second, "stale_sequence", revision=0)),
                 counts={"tool_refused_stage_unknown": [1], "confirmed_not_run": [2]}),
            case("tool_refused_never_shows_not_run", "nor does it without an output, or with revision 0", unconfirmed,
                 lambda journal, first, second: (
                     journal.answer(first, "tool_refused", without=("output_sha256",)),
                     journal.answer(second, "tool_refused", revision=0, without=("output_sha256",))),
                 counts={"tool_refused_stage_unknown": [1, 2]}),
            case("tool_failed_after_forward", "the tool was sent call 1 and reported a failure: it may have acted first",
                 unconfirmed, lambda journal, first, second: (journal.answer(first, "tool_failed"), journal.answer(second)),
                 counts={"tool_reported_failure": [1], "confirmed_run": [2]}),
            case("tool_not_called", "the receiver took call 1 up and never sent it to the tool", confirmed,
                 lambda journal, first, second: (
                     journal.answer(first, "tool_not_called", without=("output_sha256",)), journal.answer(second),
                     journal.state(used=2, highest_sequence=2)),
                 counts={"confirmed_not_run": [1], "confirmed_run": [2]}),
            case("money_moving_refused_by_receiver", "the receiver refused call 2 before taking it up", confirmed,
                 lambda journal, first, second: (
                     journal.answer(first),
                     journal.answer(second, "money_moving_offline", revision=0, without=("output_sha256",)),
                     journal.state(used=1, highest_sequence=1)),
                 counts={"confirmed_run": [1], "confirmed_not_run": [2]}),
            case("tool_failure_is_not_undone_by_a_refusal", "a later refusal of call 1 does not show that the tool, "
                 "which was sent it, did nothing", unconfirmed,
                 lambda journal, first, second: (
                     journal.answer(first, "tool_failed"), journal.answer(first, "stale_sequence", revision=0),
                     journal.answer(second)),
                 counts={"tool_reported_failure": [1], "confirmed_run": [2]}),
            case("resolution_is_not_undone_by_a_refusal", "an operator resolved call 1, which the receiver had "
                 "pending: a later refusal of it does not show that it did not run", unconfirmed,
                 lambda journal, first, second: (
                     journal.resolve(first), journal.answer(first, "deadline", revision=0), journal.answer(second)),
                 counts={"resolved_by_operator": [1], "confirmed_run": [2]}),
            case("refusal_then_duplicate", "the receiver refused call 1 and later says it has seen it before, so it "
                 "took it up after all", unconfirmed,
                 lambda journal, first, second: (
                     journal.answer(first, "deadline", revision=0), journal.answer(first, "duplicate"),
                     journal.answer(second)),
                 counts={"without_receipt": [1], "confirmed_run": [2]}),
            case("refusal_then_committed", "the receiver refused call 1 and forwarded it when it was sent again",
                 confirmed, lambda journal, first, second: (
                     journal.answer(first, "deadline", revision=0), journal.answer(first), journal.answer(second),
                     journal.state(used=2, highest_sequence=2)),
                 counts=run),
            case("receipts_from_older_receiver", "no sequence or decision_digest: matched on id and digest", confirmed,
                 lambda *of: both(*of, without=before), counts=run),
            case("honest_receiver_state", "the receiver's count is the journal's", confirmed,
                 also(lambda journal, *_: journal.state(used=2, highest_sequence=2)), counts=run),
            case("unknown_record_type", "ignored and counted", confirmed,
                 also(lambda journal, *_: journal.waiting.append(
                     fx.sign("other", {"type": "inspection.receiver_note.v1"}))),
                 counts={**run, "unknown_records": 1}),
            case("receipt_without_order", "an invalid delivery is answered with order 0 and no entry", confirmed,
                 also(lambda journal, first, _second: journal.answer(
                     first, "invalid", order=0, revision=0, digest="", without=before)), counts=run),
            case("receiver_state_lost", "a receiver with a new state says state_missing and counts from 1", confirmed,
                 restarted, counts=run),
            case("journal_without_records", "a journal from before the receiver's records", unconfirmed,
                 lambda *_: None, counts={"without_receipt": [1, 2]}),
            case("last_call_of_open_journal", "the receipt of the last call waits for the next entry", unconfirmed,
                 lambda journal, first, _second: (journal.answer(first), refused_entry(journal)), close=False,
                 counts={"confirmed_run": [1], "without_receipt": [2]}),
            case("call_resolved_by_operator", "a person's word does not confirm a call", unconfirmed, resolved,
                 counts={"confirmed_run": [2], "resolved_by_operator": [1]}),
            case("duplicate_does_not_settle", "duplicate says the call was seen before, not what became of it",
                 unconfirmed, lambda journal, first, second: (journal.answer(first, "duplicate"), journal.answer(second)),
                 counts={"confirmed_run": [2], "without_receipt": [1]}),
            case("journal_with_a_gap", "entry 2 is missing: the receipt for it is not a contradiction",
                 ("insufficient_evidence", "OFFLINE_EXECUTION_JOURNAL_INCOMPLETE"), both, leave_out=2),
            case("receipt_without_allow_entry", "a call ran that the journal shows as a refusal", unjournaled,
                 lambda journal, first, second: (both(journal, first, second),
                                                 journal.answer(unlisted(journal, first, second)),
                                                 refused_entry(journal))),
            case("older_receipt_without_allow_entry", "the same from a receiver without sequence and decision_digest",
                 unjournaled, lambda journal, first, second: (
                     both(journal, first, second), journal.answer(unlisted(journal, first, second), without=before),
                     refused_entry(journal))),
            case("tool_refused_without_allow_entry", "the tool was reached, and the journal does not show it",
                 unjournaled, lambda journal, first, second: (
                     both(journal, first, second), journal.answer(unlisted(journal, first, second), "tool_refused"),
                     refused_entry(journal))),
            case("tool_failed_without_allow_entry", "the tool was sent a call, and the journal does not show it",
                 unjournaled, lambda journal, first, second: (
                     both(journal, first, second), journal.answer(unlisted(journal, first, second), "tool_failed"),
                     refused_entry(journal))),
            case("tool_not_called_without_allow_entry", "the receiver took a call up, and the journal does not show it",
                 unjournaled, lambda journal, first, second: (
                     both(journal, first, second), journal.answer(unlisted(journal, first, second), "tool_not_called"),
                     refused_entry(journal))),
            case("state_counts_a_call_it_never_sent", "a call taken up and never sent is still one of the receiver's "
                 "two", confirmed,
                 lambda journal, first, second: (journal.answer(first), journal.answer(second, "tool_not_called"),
                                                 journal.state(used=2, highest_sequence=2)),
                 counts={"confirmed_run": [1], "confirmed_not_run": [2]}),
            case("decision_digest_of_another_entry", "the receipt for call 1 names entry 2's digest", unjournaled,
                 lambda journal, first, second: journal.answer(first, decision_digest=inspection.digest(second))),
            case("sequence_of_another_entry", "the receipt for call 1 names entry 2", unjournaled,
                 lambda journal, first, _second: journal.answer(first, sequence=2)),
            case("request_digest_differs", "the receipt names call 1 with other contents", unjournaled,
                 lambda journal, first, _second: journal.answer(first, digest="0" * 64)),
            case("receipt_before_its_entry", "entry 3 carries a receipt for the call it allows itself", unjournaled,
                 lambda journal, first, second: (
                     journal.answer(unlisted(journal, first, second), without=before),
                     journal.allow("database.rows.read", {"table": "orders", "row_limit": 10}, at=T + 25_000,
                                   request_id="ghost"))),
            case("resolution_without_allow_entry", "an operator resolved a call the journal does not show", unjournaled,
                 lambda journal, first, second: journal.resolve(unlisted(journal, first, second))),
            case("state_counts_more_calls", "the receiver took three calls and the journal allows two", unjournaled,
                 also(lambda journal, *_: journal.state(used=3, highest_sequence=2))),
            case("state_counts_a_pending_call", "two calls used and a third pending", unjournaled,
                 also(lambda journal, *_: journal.state(used=2, pending="ghost", highest_sequence=2))),
            case("state_names_a_later_entry", "the receiver took a call for entry 4 before entry 3 was written",
                 unjournaled, also(lambda journal, *_: journal.state(used=2, highest_sequence=4))),
            case("state_names_the_carrying_entry", "the receiver took a call for entry 3 before entry 3 was written",
                 unjournaled, also(lambda journal, *_: journal.state(used=2, highest_sequence=3))),
            case("state_names_a_refusal", "the receiver took a call for entry 3, which the journal shows as a refusal",
                 unjournaled, lambda journal, first, second: (
                     both(journal, first, second), refused_entry(journal), journal.state(used=2, highest_sequence=3))),
            case("state_counts_a_call_it_did_not_forward", "it took two calls and says it did not forward one of the "
                 "two the journal allows", unjournaled,
                 lambda journal, first, second: (journal.answer(first), journal.answer(second, "deadline"),
                                                 journal.state(used=2, highest_sequence=1))),
            case("honest_state_after_a_refusal", "it took one call and did not forward the other", confirmed,
                 lambda journal, first, second: (journal.answer(first), journal.answer(second, "deadline"),
                                                 journal.state(used=1, highest_sequence=1)),
                 counts={"confirmed_run": [1], "confirmed_not_run": [2]}),
            case("record_signed_by_enforcer", "the enforcer writes its own receipt", invalid,
                 lambda journal, first, _second: journal.answer(first, signer="enforcer")),
            case("record_for_another_lease", "the receipt names another lease", invalid,
                 lambda journal, first, _second: journal.answer(first, lease_id=other_lease)),
            case("records_not_a_list", "receiver_records is an object", invalid,
                 lambda journal, *_: journal._append({
                     "decision": "deny", "reason": "untrusted_time", "restart": True, "receiver_records": {}})),
            case("record_without_type", "the record's payload is empty", invalid,
                 lambda journal, *_: journal.waiting.append(fx.sign("service", {}))),
            case("order_does_not_rise", "two receipts with one order", disorder,
                 lambda journal, first, second: (journal.answer(first), journal.answer(second, order=1))),
        ],
    }


def keys() -> dict:
    return {"note": "Test keys only. Each private key is the seed byte repeated 32 times.",
            "keys": {name: {"seed_byte": seed, "public_key": fx.public(name), "key_id": fx.key_id(name)}
                     for name, seed in fx.SEEDS.items()}}


def render(value) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def build() -> dict[str, bytes]:
    files = {"keys.json": render(keys()), "leases.json": render(leases()),
             "requests.json": render(requests()), "decisions.json": render(decisions()),
             "accounting.json": render(accounting()), "revocation_timing.json": render(revocation_timing()),
             "pins.json": render(pins()), "rotation.json": render(rotation())}
    files["digests.json"] = render({
        "description": "Shared offline enforcement vectors. Pin this file's digest; it pins the others.",
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())},
    })
    # Lease v3 has its own pin file, so digests.json shows that no earlier vector changed.
    files["leases_v3.json"] = render(leases_v3())
    files["digests_v3.json"] = render({
        "description": "Shared lease v3 vectors. Pin this file's digest; it pins the others.",
        "files": {"leases_v3.json": hashlib.sha256(files["leases_v3.json"]).hexdigest()},
    })
    # So do Keel's receipts and the receiver's records.
    late = {"witness.json": render(witness()), "execution.json": render(execution())}
    files |= late
    files["digests_witness.json"] = render({
        "description": "Shared vectors for Keel's receipts and the receiver's records. Pin this file's digest; "
                       "it pins the others.",
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(late.items())},
    })
    return files


if __name__ == "__main__":
    VECTOR_DIR.mkdir(parents=True, exist_ok=True)
    for name, data in build().items():
        (VECTOR_DIR / name).write_bytes(data)
