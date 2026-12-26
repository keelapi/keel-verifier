"""In file mode a restored backup cannot be ruled out, and the verdict says so."""

from __future__ import annotations

import offline_fixtures as fx
import pytest
from conftest import as_trust_root

from keel_verifier import offline


def _claims(anchor, tmp_path):
    bundle, journal, ledger = fx.closed_scenario(anchor=anchor, answered=True)
    result = offline.verify_offline_export(
        fx.witnessed(fx.export([bundle], [journal], ledger)), issuer_keys=fx.manifest()["keys"],
        key_manifest_source=as_trust_root(fx.write_manifest(tmp_path)))
    return {claim["name"]: claim for claim in result["claims"]}


def test_file_mode_names_the_restore_limit_and_does_not_say_confirmed(tmp_path):
    claims = _claims("file", tmp_path)
    for name in ("offline.journal.v1", "offline.accounting.v1", "offline.execution.v1"):
        assert claims[name]["verdict"] == "supported", claims[name]
        assert "a restored backup cannot be ruled out" in claims[name]["subjects"][0]["message"]
    assert claims["offline.execution.v1"]["reason_code"] == "OFFLINE_EXECUTION_RECORDS_MATCH"
    assert claims["offline.execution.v1"]["epistemic_state"]["restored_backup"] == "not_ruled_out"
    assert claims["offline.journal.v1"]["epistemic_state"]["restored_backup"] == "not_ruled_out"


@pytest.mark.parametrize("name", offline.CLAIMS)
def test_tpm_mode_is_unchanged(name, tmp_path):
    claim = _claims("tpm", tmp_path)[name]
    assert claim["verdict"] == "supported"
    assert "backup" not in str(claim)
    if name == "offline.execution.v1":
        assert claim["reason_code"] == "OFFLINE_EXECUTION_CONFIRMED"
