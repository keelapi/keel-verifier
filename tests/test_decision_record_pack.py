import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import rfc8785

from keel_verifier.decision_records import QUESTIONS, verify_decision_record_pack
from standing_approval_vectors import sign_payload, signing_key


def _sign_record(record):
    key, public = signing_key()
    digest = "sha256:" + hashlib.sha256(rfc8785.dumps(record)).hexdigest()
    return {
        "record": record,
        "digest": digest,
        "signature": "ed25519:" + base64.b64encode(key.sign(digest.encode("ascii"))).decode("ascii"),
    }, public


def test_pack_reports_missing_evidence_and_rejects_nested_dispatch_tampering():
    data = json.loads((Path(__file__).parent / "fixtures/decision_binding_v9.json").read_text())
    decision = sign_payload(data["decision"]["canonical_payload"])
    attrs = data["decision"]["resource_attributes_json"]
    decision["resource_attributes_json"] = attrs
    payload = decision["canonical_payload"]
    attempt = data["dispatch_attempt"]["record"]
    attempt["key_id"] = payload["binding_key_id"]
    attempt["decision_digest"] = "sha256:" + decision["binding_canonical_hash"]
    send, _ = _sign_record(attempt)
    window = {
        "kind": "keel.decision_record_pack.v1",
        "key_id": payload["binding_key_id"],
        "project_id": payload["project_id"],
        "from": payload["issued_at"],
        "to": payload["expires_at"],
        "trust_roots": {"keys": []},
        "related_decisions": {},
        "records": [{
            "id": payload["permit_id"],
            "kind": "decision",
            "coverage": "signed",
            "decision": decision,
            "fact_openings": {},
            "opening_coverage": "withheld",
            "approval": None,
            "attempts": [{"send": send}],
        }],
    }
    pack, public = _sign_record(window)
    result = verify_decision_record_pack(pack, public_key=public)
    assert result.ok, result.error
    answers = result.artifact["records"][0]["answers"]
    assert set(answers) == set(QUESTIONS)
    assert answers["decided_first"]["verdict"] == "verified"
    assert answers["authority"]["verdict"] == "not_covered"
    assert answers["outcome"]["verdict"] == "not_covered"
    assert not verify_decision_record_pack(pack, public_key=None).ok

    altered = deepcopy(window)
    altered["records"][0]["attempts"][0]["send"]["record"]["destination"] = "changed.example"
    resigned, _ = _sign_record(altered)
    assert not verify_decision_record_pack(resigned, public_key=public).ok
