# Step-up evidence fixtures

Test data only. Only public keys are stored.

## keel-api vector (byte-identical copy)

Copied with `git show 08dcc89cf:tests/fixtures/step_up_evidence/standing_approval_step_up_evidence_v1.json`
from keel-api (branch `step-up-evidence-export-9583fb`, unmerged).

| File | Source commit | sha256 |
|---|---|---|
| `standing_approval_step_up_evidence_v1.json` | `08dcc89cf` | `1480715e66c6781c1eb26bee488434008247c90264c431092d12c22c2a4b81f3` |

Minted by keel-api `tests/test_step_up_evidence_export.py` with
`KEEL_WRITE_STEP_UP_EVIDENCE_VECTORS=1`. The create, activate and resume
step-ups ran through keel-api's real standing-approval services and its
account-assertion ceremony, then were exported by
`app/services/step_up_evidence.py`. Nothing in the export was edited by hand.

What is test material:

- the step-up key is an in-process P-256 software key (the shared keel-api
  test authenticator), not hardware;
- its packed attestation chains to a throwaway test CA, admitted by a test
  admission snapshot (`test-v1`, entry `test-vendor-model`);
- the credential status manifest is signed by the keel-api test
  permit-binding key; `binding_public_key` and `binding_key_id` are its public
  half. The tests pin it with a trust root generated per run.

`test_only_registration_client_data_json` is the registration
`clientDataJSON` the test used. Keel's exports never carry it (Keel does not
keep it); the tests inject it only to exercise the attestation-signature path
on keel-api-minted bytes. `tests/test_step_up_evidence_v1.py` pins the file's
sha256, so a refresh is explicit.
