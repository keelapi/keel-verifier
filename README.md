# keel-verifier

[![PyPI](https://img.shields.io/pypi/v/keel-verifier.svg)](https://pypi.org/project/keel-verifier/)
[![Python](https://img.shields.io/pypi/pyversions/keel-verifier.svg)](https://pypi.org/project/keel-verifier/)
[![CI](https://github.com/keelapi/keel-verifier/actions/workflows/ci.yml/badge.svg)](https://github.com/keelapi/keel-verifier/actions/workflows/ci.yml)
[![OpenSSF Baseline](https://www.bestpractices.dev/projects/14074/baseline)](https://www.bestpractices.dev/projects/14074)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Independent verifier for Permit-spec governance evidence and Keel audit exports.

## Why this exists

Most AI platforms can tell you what they logged.

This verifier detects post-signing tampering of exported governance evidence. An auditor, customer, regulator, or security team can independently verify decisions, dispatched requests, returned responses, and lifecycle evidence integrity.

Verification runs locally and does not require access to Keel's systems.

## What this verifier can and cannot prove

The verifier proves exported evidence has not been altered after signing. Like any signing system, the trust boundary includes the signer at signing-time. Defending against privileged signing-time manipulation requires a higher-assurance signing architecture beyond the scope of this verifier.

In practical terms:
- Post-signing tampering of any element in the permit lifecycle
  (input, dispatch, provider response, client response, closure
  record) is detected — see the Tampering Detection Matrix in the
  online documentation.
- Pre-signing manipulation by a privileged Keel operator at the
  moment evidence is created is NOT detected by this verifier.
  Defending against that threat model requires hardware-backed
  signing (TEE/HSM), a separate capability tier above what this
  verifier covers.

## Quick Start

`keel-verifier` requires Python 3.10 or newer. Install the released package and inspect
the command you intend to use:

```bash
python -m pip install keel-verifier
keel-verify export --help
```

From a checkout:

```bash
python -m pip install -e .
python -m keel_verifier --help
```

The v0.2.0 invocation pattern still works:

```bash
python -m keel_verifier sample/export.json --self-attested
```

## Single-File Evidence Bundles

Keel evidence bundle v1 is intentionally one file, one command, no network.
When a file has `schema_version=keel.evidence_bundle/v1`, the verifier reads
the embedded `body` and `signature_envelope`, validates `artifact_ref.v1`,
recomputes `signature_envelope.content_hash` over canonical `body`, verifies
the Ed25519 signature, and checks RFC 3161 TSA receipt imprints against the
bundled anchor when receipts are present.

The envelope's embedded `public_key` is only a claim about who signed. Since
3.29.0 the verifier resolves the signer through the trust root (purpose
`export_signing`, matched by `signature_envelope.public_key_id`) and requires
the embedded key to equal it. A bundle signed by any other key exits non-zero:
`BUNDLE_SIGNER_UNTRUSTED` when the trust root has no matching key, and
`BUNDLE_SIGNER_KEY_MISMATCH` when the key id names a trusted key but the
embedded key differs. Bundles from a non-production Keel instance need
`--trust-root`; `--self-attested` checks internal
consistency only and reports itself as such.

```bash
keel-verify export evidence_bundle.json
keel-verify checkpoint checkpoint_bundle.json
```

Legacy split-file exports still verify with `keel-verify export export.json
manifest.json`, but the CLI emits a deprecation warning so operators migrate
downloads to the single-file bundle.

## Downloadable AI Permits

The default AI Permit-to-X download is one compact, signed, human-readable JSON
file. Bare-path invocation is supported:

```bash
keel-verify AI-Permit-to-Pay.json \
  --expected-public-key ed25519:<out-of-band-public-key>
```

Compact contract pins contain identity, version, and SHA-256 rather than copies
of every registry. The verifier resolves each pin only against its bundled,
append-only allowlist and fails closed when a pin is unknown or mismatched. It
then derives the Permit title, lifecycle state, and summary from verified signed
evidence. Editing any signed field therefore produces a TAMPERED verdict.

Legacy `.keelpermit` ZIP packages remain supported. Their manifest is inventory,
not authority: the verifier rejects unsafe paths, duplicate or unlisted members,
digest/size divergence, ambiguous roles, and pointer substitution before it
adjudicates the signed evidence.

The default report states the signed policy rule in plain words (When, Then,
Approver, Requires) and falls back to indented JSON for any rule it cannot
translate exactly. Add `--details` for the exact signed rule as indented JSON,
every claim with its verdict and reason code, and full identifiers; the
verdict and exit code do not change.

Use `--json` for the structured verification report plus regenerated human
artifact. Use `--raw` for the legacy technical evidence output. Raw signed
evidence, canonical bytes, hex/Base64, signatures, digests, and contract pins
remain advanced representations; they are not the default customer view.

## Common Commands

| Task | Command |
| --- | --- |
| Verify a self-attesting evidence bundle | `keel-verify export evidence_bundle.json` |
| Verify a downloadable AI Permit | `keel-verify AI-Permit-to-Pay.json --expected-public-key ed25519:<key>` |
| Verify a signed export | `keel-verify export export.json manifest.json` |
| Walk lifecycle chain entries | `keel-verify export export.json manifest.json --walk-events` |
| Verify closure records | `keel-verify export export.json manifest.json --walk-events --verify-closure` |
| Verify a checkpoint | `keel-verify checkpoint checkpoint.json` |
| Verify a voice-session attestation artifact | `python -m keel_verifier voice_session_export.json` |
| Verify a registered claim | `keel-verify claim delegation_denied_correctly --evidence-file export.json --manifest manifest.json` |
| Refresh cached trust roots | `keel-verify refresh-keys` |
| Verify the installed wheel | `keel-verify self-check` |
| Diagnose the local installation | `keel-verify doctor` |
| Monitor checkpoint consistency once | `keel-verify monitor` |
| Render structured verifier output | `keel-verify render verifier-output.json --format tree` |

### Operational Commands

`keel-verify doctor` checks the installed package, Python runtime, local trust material,
and required tools without verification or network access. Add `--check-network` to opt
in to endpoint reachability checks, and use `--json` for automation. For a wheel
install it also compares every installed file of the package with the hash recorded at
install time, and reports a changed, missing or added file as a problem. That finds
accidental damage and simple edits. It cannot vouch for the tool against someone who
can rewrite both the package and its record: to check that, compare the wheel with the
signed release.

`keel-verify monitor` fetches the public checkpoint-consistency surface once by default
and records state in `~/.keel-verifier/checkpoint-monitor-state.json`. Use `--pin-file`
to compare against a customer-pinned checkpoint root, `--require-rekor` to require Rekor
material, or `--cycles` and `--interval` for repeated checks. This command uses the
network; normal artifact verification does not. It reads the log page by page to its end
at one tree size. Exit `0` means the whole log was read and is consistent, `1` means it
is not consistent or is empty, and `2` (`NOT CHECKED`) means the log could not be read,
which says nothing about the log itself.

`keel-verify render` accepts a `verifier_output.v3.0` JSON document and renders `json`,
`tree`, `graph`, or `html`. Rendering does not re-verify the evidence; verify first and
render the resulting structured output.

Every command provides command-specific usage with `--help`. See
[Exit codes](#exit-codes) for what `0`, `1` and `2` mean.

## What It Verifies

`keel-verify export` verifies a signed compliance export in four layers:

1. The export bytes match the signed manifest `content_hash`.
2. The manifest's Ed25519 signatures verify against a trusted key. `signature` covers the
   `content_hash`, so the export's bytes. When the manifest carries `envelope_signature`,
   that signature covers the manifest's other fields (project, export id, record count,
   dates, labels, list of claims) and must verify too, and so must the `purpose` it states.
3. Workflow evidence siblings and incident bundle workflow files are verified when present.
4. Optional chain-walking checks verify bundled chain entries and closure records, in
   single-file bundles as well as split exports.

An older export whose manifest has no `envelope_signature` is still read. The report says
that the manifest's own fields are not signed, the project in it counts only if the signed
export names the same one, and evidence in the signed export is checked even when the
manifest does not list it. `--require-signed-details` refuses such an export.

A manifest, checkpoint, key list, single-file bundle, scope-state file, workflow evidence
or step-up list with `signature_message: "dsse-digest-v1"` is signed over DSSE framing that
names the kind of document, so its signature cannot be used for another kind. Without the
field the older message applies. Any other value is refused.

Two formats of that signature are read. `keel.compliance_export.envelope.v1` covers a fixed
list of fields. `keel.export_manifest.envelope.v2`, used by Permit proof packs and native
action evidence, covers every field, so nothing can be added either. A JSON export can also
carry a `manifest_commitment`: a statement, inside the signed export, that its manifest is
signed, in which format, and which export it describes. When it is there, a manifest that is
unsigned, signed in another format or about another export fails
(`MANIFEST_COMMITMENT_MISMATCH`), with `--allow-unsigned` too. CSV, JSON Lines and ZIP
exports have no place for that statement; use `--require-signed-details` for them. A format
this version does not read is reported as not checked, never as tampering.

`VERIFIED` and exit code `0` mean the same in the report, `--json` and `--raw`: no claim
was disproved, every check you asked for ran, and the signing key is not one Keel
withdrew. A check that does not apply to the input fails the command instead of being
skipped. JSON in which an object repeats a member name is refused, because two readers can
take different values from it.

`keel-verify checkpoint` verifies integrity checkpoint JSON artifacts: the `chain_heads` composite hash, the Ed25519 checkpoint signature, and an embedded RFC 3161 timestamp when present. The signature of a bare checkpoint covers its composite hash only, so its id, dates and timestamp request details are printed as `(not signed)`. A timestamp whose certificate chain fails against its named authority, or against your `--tsa-ca-bundle`, fails the checkpoint. A chain that could not be judged, for example because the bundled revocation lists are too old, is shown as `NOT VALIDATED` and does not.

`keel-verify claim` adjudicates pack-pinned evidence packs against the verifier's claim registry — see [Claim Verification](#claim-verification-pack-pinned-semantics) below.

Voice-session attestation artifacts are auto-detected by a top-level
`verifier_compatibility` block when passed to the legacy single-file verifier
entry point. The verifier accepts the original schema v1 artifact format
(`artifact_version=1.0.0`, embedded canonical payload material), the schema v3
hash-only format (`artifact_version=1.2.0`,
`payload_materialization=hash_only`), and schema v4 (`artifact_version=1.3.0`),
which Keel has issued since 2026-07-18. Schema v4 is v3 with erasable identity:
the session names its subject only through `session_metadata.evidence_subject_ref`,
and each permit carries `custom_metadata_hash` instead of `custom_metadata`.
A schema v4 chain entry for a verified voice event may also carry
`voice_wire_event_hash` with `voice_verified_key_id`.

```bash
python -m keel_verifier sample/voice_session_export.json --self-attested --no-tsa
python -m keel_verifier sample/voice_session_export_v3.json --self-attested --no-tsa
python -m keel_verifier sample/voice_session_export_v4.json --self-attested --no-tsa
```

For these artifacts, the verifier checks the session chain's per-event hash
linkage, the Ed25519 signature over canonical artifact bytes, the embedded
RFC 3161 timestamp receipt against the project chain head (including CMS
signature, certificate chain, timestamping purpose, time, and release-pinned
revocation checks), and the locked policy snapshot hash. Issuer keys must resolve
through the cached or bundled trust manifest, or an explicit `--public-key` or
`--public-key-url`. Manifest keys must be valid at the signed `issued_at` and
must not be revoked or compromised.

The synthetic samples above demonstrate internal consistency only and report
`SELF-ATTESTED (UNTRUSTED)`. Their timestamps are synthetic, so the examples
explicitly skip TSA validation. Normal verification rejects these samples.
`--no-tsa` always leaves timestamp authenticity unverified. Legacy checkpoint artifacts continue to
use the existing checkpoint verification path.

`keel-verify self-check` verifies the installed wheel form of `keel-verifier`
against the signed release artifact. It verifies the Sigstore-signed release
manifest (full keyless signature and certificate-chain), the Rekor inclusion
proof, the DigiCert and GlobalSign RFC 3161 TSA witnesses (bind-level: the
receipts bind to the signed manifest hash and report `granted` status; release
self-check does not assert TSA cert-chain status),
the embedded manifest's RFC 8785 JCS binding, and the wheel package files
listed in the embedded manifest. It does not claim binary or OCI verification.

## Installed Wheel Self-Check

Run self-check after installing from PyPI:

```bash
python -m pip install keel-verifier
keel-verify self-check
```

Successful output is wheel-scoped:

```text
PASS: keel-verifier self-check passed for installed wheel form
  [OK] form: wheel form selected
  [OK] import_isolation: keel_verifier imported from /path/to/site-packages/keel_verifier/__init__.py matches distribution metadata
  [OK] embedded_manifest: embedded release manifest is present and cycle-safe
  [OK] fetch: release manifest, signature, and TSA sidecar loaded
  [OK] sigstore_signature: signed release manifest verifies against expected GitHub Actions identity
  [OK] rekor_inclusion: Rekor inclusion proof is present and verified by sigstore-python
  [OK] tsa_witnesses: DigiCert and GlobalSign RFC 3161 receipts witness the manifest hash (bind-level; cert-chain validation is opt-in)
  [OK] embedded_binding: embedded manifest JCS hash matches signed release manifest binding
  [OK] per_file_digests: installed wheel files match embedded per-file digests
```

Failure output includes a stable error code:

```text
FAILED: keel-verifier self-check failed for installed wheel form
  [FAIL] per_file_digests: SELF_CHECK_FILE_DIGEST_MISMATCH: installed file digest mismatch: keel_verifier/__init__.py
```

Self-check fetches release provenance online by default and uses a 24 hour cache
under `~/.keel-verifier/cache/`. Use `--offline` to require cached provenance,
`--no-cache` to fetch without reading or writing cache entries, and `--json` for
machine-readable stage results.

Developers with an editable checkout can verify the published PyPI artifact
without leaving that environment:

```bash
keel-verify self-check --published-wheel
keel-verify self-check --published-wheel=VERSION
```

This mode is explicit only: the default self-check never pivots to network
wheel downloads. Published-wheel output labels the PyPI wheel source and the
local installed copy separately.

## Obtaining a Signed Export

Full compliance exports require a Production or Enterprise project. The API key
selects the project; the request body does not accept `project_id`. Request a full
audit export with chain entries when you want lifecycle walking:

```bash
curl -sS -X POST "https://api.keelapi.com/v1/compliance/exports?include_chain_entries=true" \
  -H "Authorization: Bearer $KEEL_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"export_type":"full_audit","format":"json"}'
```

The API returns HTTP 202 with an `export_id` and `status="queued"`. Poll
`GET /v1/compliance/exports/{export_id}` with the same API key until the status is
`completed`. A failed job reports `error_message`; it has no verifiable completed
export. Download `GET /v1/compliance/exports/{export_id}/proof-pack` and extract
the ZIP into one directory. Keep all included artifacts together:

- the export payload, for example `export.json`
- the signed manifest, for example `manifest.json`
- the signed public-key manifest, `key_manifest.json`
- referenced checkpoint and scope-state sidecars, when included

Then run:

```bash
keel-verify export export.json manifest.json \
  --key-manifest key_manifest.json --offline --walk-events --verify-closure
```

`key_manifest.json` comes with the evidence, so it is used only if a key in the
built-in trust root signed it. An unsigned list is refused.

The explicit flag form is also supported:

```bash
keel-verify export --export-file export.json --manifest manifest.json \
  --key-manifest key_manifest.json --offline --walk-events --verify-closure
```

For a non-production instance, add `--trust-root instance-root.json`: a local key
list with the instance's export-signing public key, obtained out of band. It is
used as given, so never pass a file from the evidence pack as `--trust-root`. A per-Permit `permit_audit_bundle` verifies
its declared signature/decision claims; it is not a full audit export for chain
or closure walking. Verification proves the supported signed evidence claims,
not an external effect.

The manifest carries two signatures. `signature` covers the bytes of `export.json`.
`envelope_signature` covers the claim list, export id, project, time and record count.
The verifier checks both:

| `envelope_signature` | Result |
| --- | --- |
| Verifies | The claim list and identity are the ones Keel signed. |
| Does not verify | Exit 1. A claim or identity field was added, removed or changed. |
| Absent, and the signed export says it is a compliance export generated on or after 2026-12-25, or carries `manifest_commitment` | Exit 1. Keel signs the manifest of every such export, so the signature was removed. |
| Absent (exports from before Keel signed it, and single-Permit and native action packs) | Exit 0 if the other checks pass. The output reads `VERIFIED (contents only; manifest details not authenticated)`, and JSON has `artifact.manifest_details.status: unauthenticated` and a line in `diagnostics`. Someone could have removed a claim from such a manifest to hide a failure. |

Add `--require-signed-details` to refuse an export without that signature.

The records are signed in every case. If they show a dispatch at or after a verified
revocation of the same Permit, verification fails, whether or not the claim list asks for
that check. This also holds for single-file bundles, which carry no claim list.

Unsigned export manifests are refused by default. `--allow-unsigned` still checks
the content hash, and the result is `INCOMPLETE` (exit 2), because nothing shows who
made the export:

```bash
keel-verify export export.json manifest.json --allow-unsigned
```

A manifest carries two signatures. The first covers the export's contents. The second, `envelope_signature`, covers the
manifest itself: project, export id, record count, times, filters and the list of required checks. It must verify when
it is present. Older exports do not have it, and an export it was removed from looks the same, so without it the result
says that only the contents were verified. Add `--require-signed-details` to fail instead. A bare checkpoint works the
same way with `identity_signature`, which covers its id and times; a checkpoint bundle signs all of them.

## Chain Walking

`--walk-events` parses `audit_export_bundle` files with `schema_version=2` and `include_chain_entries=true`.

It groups entries by `chain_scope`, sorts by `sequence_number`, recomputes every `record_hash`, verifies `prev_hash` continuity inside the export window, and fails closed on unknown `chain_format_version` values. An entry that states no version is `v1`.

Two record-hash versions are read, also in one chain where `v1` entries are followed by `v2` entries:

- `v1` covers an event's selectors: ids, type, resource, outcome, severity, time and position. It does not cover the payload.
- `v2` also covers the chain scope, the whole payload (`payload_digest`) and the other recorded columns (`metadata_digest`). When the entry says `payload_complete: true`, its payload must match the digest and name the same version, project and Permit. When it says `false`, the payload is partly shown or was erased: the chain is still checked, and the output counts those contents as not checked (`contents_not_checked`). Most of the other columns are not exported, so the digest shows that they were fixed, not what they are.

It also walks `keel.governance_events/v1` exports. A filtered governance-events export discloses only the events that match its filter, so its records are not contiguous. When the signed payload carries a `scope_faithfulness` block, the walk also reads that block's `proof_bridge_records`. For each event the filter left out between two disclosed records, a bridge record carries the chain-hash preimage as selector metadata only: event id and type, resource type and id, outcome, severity, timestamp, sequence number, and previous and record hashes. The v1 record hash covers no payload content, so no payload is needed. Every bridge's hash is recomputed and every link is checked across records and bridges together, so an altered, missing, reordered, or forged bridge fails the walk. Bridges are reported as `proof_bridge_entries` and never count as disclosed records. An unbridged gap is still `WALK_PREV_HASH_DISCONTINUITY`.

The walk does not see two things, and its output says so:

- A changed event payload. The chain hashes cover each event's id, type, resource, outcome, severity, time and position. Payloads are covered only by the signature on the export.
- Events missing from the end. An export that stops early still walks cleanly.

To check the end, give an integrity checkpoint with `--checkpoint`. The checkpoint itself must verify under the same keys. The command exits 1 if the export stops before the checkpoint's last event, holds a different event at that position (`WALK_CHECKPOINT_MISMATCH`), or cannot be compared with it (`WALK_END_NOT_CONFIRMED`). Events added after the checkpoint was made are reported as newer than it.

```bash
keel-verify export export.json manifest.json --walk-events --checkpoint checkpoint.json
```

An export with a signed `scope_faithfulness` block states where it ends and is checked against its own checkpoint, so for it only a contradiction with the checkpoint fails the walk.

`--walk-events` and `--verify-closure` work on a single-file evidence bundle as well as on an export with a manifest. If the file has no chain entries for the check, the command exits 1 and says that the check does not apply.

Schema version 1 exports remain backward compatible. They can still be verified at the export-signature layer, but they do not contain chain entries to walk.

## Closure Verification

`--verify-closure` verifies `permit.closed` entries.

For `closure_v1`, it verifies the closure Ed25519 signature and cross-references provider/client response digests against the bundled lifecycle events.

For `closure_v2`, it also verifies `dispatch_request_digest_v1` against the permit's `binding_request_hash`, verifying that the dispatch-time request body is the one covered by the closure record.

Closure verification uses public keys with purpose `permit_binding_signing`. Pass a signed manifest explicitly when needed:

```bash
keel-verify export export.json manifest.json \
  --key-manifest permit-binding-keys.json \
  --walk-events \
  --verify-closure
```

The bundled trust root lives at `keel_verifier/data/trust_root.json`. It is the
unsigned wheel-bundled anchor and includes the production export and checkpoint
signing keys currently served by `https://api.keelapi.com/v1/compliance/keys`,
plus the production permit-binding key served by
`https://api.keelapi.com/v1/integrity/permit-binding-public-keys`. The GitHub
trust-root publication must be signed as `keel.public_key_manifest.v1` by the
real production export-signing key during the Christian/key-ops publish step.

## AI Permit-to-Work chain verification

Verify a self-contained Work evidence pack directly:

```bash
keel-verify work-chain work-evidence.json
```

Bare-path invocation auto-detects the same profile:

```bash
keel-verify work-evidence.json
```

The verifier independently adjudicates four claims: the Work authority
manifest, child containment, dispatch-boundary liveness, and payment value
conservation. It verifies embedded artifact digests, exact Permit decision
bindings, signed export-scope checkpoints, lifecycle ordering, and the payment
authority comparator. Human output separates authorization from dispatch,
external outcome, settlement, and unestablished facts. Use `--json` for the
stable machine verdict; presentation labels never alter claims or exit status.

An approved Work root keeps its original signed REVIEW decision. Verification requires the separately signed approval transition for that same root, project, request-bound Permit and designated approver; an unsigned `allow` projection cannot establish approval. Typed organization-role, team and approver-group eligibility is Keel’s signed authorization attestation for the immutable root requirement; the pack does not independently prove directory membership or the underlying approval quorum. Exact user and service-principal selectors also require the signed actor to match that user or dedicated approval credential. In ordinary audit exports, a signed Work authority-end event is checked as authority lifecycle evidence. It is counted separately from execution closures and never establishes provider execution or business completion. An export containing only authority-end events cannot satisfy a requested execution-closure claim.

When a pack does not embed its signed public-key manifest, provide one with
`--key-manifest`, or pin a list you obtained from Keel yourself with `--trust-root`. Work evidence is
scope-faithful through its declared cutoff. It does not claim to record every
real-world event or prove payment settlement without the required evidence.

## Standing-Approval Coverage

Keel can let a bounded, passkey-confirmed standing approval satisfy its default
admin review for a narrow class of managed actions. Such a permit is signed
with reason `platform_safety_floor.standing_approval_covered` on every binding
version; the customer policy's `policy_id` and `policy_version` are unchanged.
Binding `v8` is the `v7` payload plus the covering approval's
`standing_approval_version_id` and `terms_digest`, and is used only for these
permits.

The verifier reports a covered permit as "pre-approved by standing approval
`<id>` v`<n>`; no per-action review" and never as human-reviewed. The
approval id and number come from the unsigned `permit_receipt.standing_approval`
block; when that block is absent (older receipts, or `null`) the report names
the signed approval version on `v8`, or just "a standing approval" below `v8`.
When the block is present it must be well formed, the signed reason must be the
covered reason, and on `v8` its version id and terms digest must equal the
signed values. Otherwise `permit.decision.v1` is `disproved`
(`STANDING_APPROVAL_RECEIPT_INVALID`, `STANDING_APPROVAL_RECEIPT_UNSIGNED_COVERAGE`
or `STANDING_APPROVAL_RECEIPT_MISMATCH`). The verifier does not establish the
approval's terms, the approver's passkey assertion over `terms_digest`, or the
identity-provider facts the coverage relied on (gateway-asserted,
Keel-authenticated). Standing approvals never cover Work, so Work packs keep
requiring `v7` and reject `v8`.

## Passkey Step-Up Evidence

A Keel step-up is a WebAuthn assertion, with user verification, over a
challenge that commits to one purpose and one `terms_digest`. Keel's export
`GET /v1/projects/{project_id}/standing-approvals/{approval_id}/step-up-evidence`
(profile `keel.step_up_evidence.v1`) carries each step-up row, the terms it
signed, the version or transition that used it, the key's registration
attestation when Keel holds one, and a Keel-signed credential status manifest.

```bash
keel-verify step-up-evidence step-up-evidence.json
keel-verify step-up-evidence step-up-evidence.json --require-attestation
```

An export with a `step_up_export_statement` carries Keel's signed list of its step-ups: their ids,
order and count. A missing, extra or reordered step-up then fails, and so does an export
that lost the statement, because the signed credential status manifest (v2) says it is due.

In an older export Keel did not sign the list. A step-up that the signed manifest names must
be in the file, but the first line of the output says the list may be incomplete and JSON has
`completeness.verdict: not_established`. The same step-up listed twice fails.

Per step-up the verifier reports `step_up.assertion.v1` (the signature over
the exact terms), `step_up.credential_status.v1` (Keel's signed record of whose
key it is and that it was active) and `step_up.credential_attestation.v1`
(admitted hardware model; not supportable on a Keel export today, because the
registration `clientDataJSON` needed to check the attestation signature is not
kept). These are verifier-local results, not claim-registry ids. With all
three supported the summary is: "A registered hardware security key of an
admitted model, with user verification reported by the key, signed these exact
approval terms." The verifier never establishes that a human read the terms,
who held the key, that the endpoint was uncompromised, the identity-provider
facts at enrollment, or revocation after the manifest's `computed_at`.

## Workflow Intent Verification

`keel-verify export` understands `keel.workflow_evidence/v1` artifacts emitted alongside evidence exports. During the 3.x transition it also accepts the legacy `keel.vanta.workflow_evidence/v1` name with a deprecation warning. When the signed export manifest includes a `sibling_artifacts.workflow_evidence` entry, the verifier checks the sibling file hash, export signature, workflow declaration signatures, workflow amendment signatures, amendment version ordering, declaration `effective_intent_hash`, and any permit `workflow_state_json` snapshots in the main evidence.

Incident evidence zip bundles remain backward compatible. Manifest version 1 bundles without workflow files verify as before. Manifest version 2 bundles must include `workflow_declarations.jsonl` and `workflow_amendments.jsonl`; the verifier validates those files and fails gracefully on unknown manifest versions.

## Claim Verification (Pack-Pinned Semantics)

v2.0.0 adds **pack-pinned semantic verification**: an evidence pack can declare which semantic artifacts it was emitted under (by `(id, sha256)`), and the verifier reproduces those exact semantics from a permanent, append-only allowlist. A version-pinned pack receives reproducible adjudication — any future verifier release must resolve those exact pinned semantics and reach the same claim verdicts, or explicitly decline. It never silently reinterprets a prior pinned claim.

For `closure.dispatch_binding.v1`, streaming dispatch paths emit separate `provider.response.received` and `client.response.delivered` events as digest carriers; non-streaming dispatch paths emit `execution.completed` as the accepted digest carrier. Both shapes carry `provider_response_digest_v1` and `client_response_digest_v1` and are equivalently adjudicated by the verifier.

```bash
keel-verify claim delegation_denied_correctly --evidence-file bundle.json
keel-verify claim delegation_denied_correctly --evidence-file export.json --manifest manifest.json
keel-verify claim permit.operator_approval.v1 path/to/pack/
keel-verify claim permit.counter_signature.v1 path/to/pack/
keel-verify claim permit.audit_attestation.v1 path/to/pack/
```

`delegation_denied_correctly` recomputes the denial from the events in the file. Event
hashes can be recomputed by anyone, so it is `supported` only for a signed evidence bundle
or a signed export with its manifest. A bare file of events that agree with each other is
`insufficient_evidence` (`EVIDENCE_NOT_AUTHENTICATED`, exit code `1`), and
`internal_consistency` says whether they agree.

Each event's contents are checked against the stored event hash. Two recipes are published
for that hash, and the hash does not say which one made it. Since 2026-05-23 Keel also hashes
`session_id` and `caller_event_id` (recipe `keel.governance_event.integrity_digest.v2`).
Evidence that pins a recipe is read with that one, other evidence with both.
`integrity_digest_recipe` names the one that matched. It is `null` for events with record hash
v2, whose payload is checked under the record hash. `fields_not_covered` lists the two fields when
the event states them and nothing checked covers them. If the record leaves out a hashed field,
the answer is `insufficient_evidence` with the field names, not `disproved`.

Claim output is JSON by default. `--json` is accepted for consistency with the
export and checkpoint commands. Permit v2 slot-claim packs may be passed as a
directory containing `export.json`, `manifest.json`, and `key_manifest.json`, or
with explicit `--export-file`, `--manifest`, and `--key-manifest` flags.

A pack's own `key_manifest.json` is used only when its signature verifies under the
bundled trust root, or under the root you pin with `--trust-root`. An unsigned list
inside a pack is left out, the output says so, and the keys come from the trust root.
To use an unsigned list you obtained separately, name it with `--trust-root`.

Naming the pack's own unsigned list with `--trust-root` is refused, also when the file
was copied or renamed. For debugging, `--unauthenticated-key-list` reads any list and
never exits 0.

A pack carries two manifest blocks:

- `claim_set` — which claims the pack asserts, each marked `required: true|false`.
- `semantics_pins` — which semantic artifacts (by `(id, sha256)`) the verifier should resolve.

The verifier resolves and validates each pin against the permanent allowlist, then adjudicates each declared claim.

### Structured per-claim verdicts

`--json` output gains a `claims` array with per-claim verdicts using a four-value enum:

| verdict | meaning |
| --- | --- |
| `supported` | The claim is positively established by the evidence. |
| `disproved` | The evidence contradicts the claim. |
| `insufficient_evidence` | The pack doesn't carry enough to decide. |
| `unverifiable_scope` | The claim falls outside what the verifier is in scope to decide. |

For a pinned pack, every claim the `claim_set` marks `required` must receive `supported` for the pack's overall `ok` to be true. Legacy un-pinned evidence (no `claim_set` / `semantics_pins`) is evaluated under the permanent `keel.pre_pinning_default.v0` profile and is not subject to required-claim enforcement — v1.x exports continue to verify unchanged.

### Specs

- [`spec/verifier-pack-pinning-v0.md`](https://github.com/keelapi/keel-permit/blob/main/spec/verifier-pack-pinning-v0.md) — pack-pinning mechanism.
- [`spec/verifier-claims-v0.md`](https://github.com/keelapi/keel-permit/blob/main/spec/verifier-claims-v0.md) — claim registry and verdict semantics.
- [`spec/permit-chain-v1.md`](https://github.com/keelapi/keel-permit/blob/main/spec/permit-chain-v1.md) — the `permit_chain.delegation_denied_correctly.v1` claim.

## TSA Trust Validation

Checkpoint verification checks embedded RFC 3161 timestamp receipts by confirming
the TSA MessageImprint matches the checkpoint `composite_hash`.

Naming the right hash does not show who issued the token or when. Unless the token's
signature, certificate chain and revocation status also validate against the bundled
trust material, the output says `time not verified` and gives the token's own time only
as a claim. In JSON, `tsa.imprint_verified` and `tsa.time_verified` report the two checks
apart, also per entry of `tsa_receipts`; `verified` is true only when both hold.

A checkpoint's `signature` covers `composite_hash`. Its `checkpoint_id` and `computed_at` are
signed only when it also has an `identity_signature`; otherwise they are marked `(not signed)`.

For strict TSA chain gating, require the bundled DigiCert/GlobalSign trust
bundle to validate the receipt at its RFC 3161 `genTime`:

```bash
keel-verify checkpoint checkpoint.json --require-tsa-chain
```

This uses OpenSSL 3.x with the release-pinned TSA trust bundle to verify the
CMS signature, certificate chain, timestamping purpose, and revocation status at
`genTime`. The bundle keeps every DigiCert and GlobalSign CRL snapshot it has
shipped (append-only). A receipt needs a snapshot whose
`thisUpdate..nextUpdate` window covers its `genTime`, and every snapshot of the
issuer, older or newer, is checked for revocations. A receipt minted inside a
shipped snapshot's window keeps validating with newer verifiers. A `genTime` no
bundled snapshot covers fails closed with
`not_validated_revocation_snapshot_stale`; the one known uncovered window is
2026-09-16T21:36:52Z to 2026-09-17T23:47:20Z (DigiCert Assured ID Root CA CRL).
Because every snapshot counts, a revocation entry dated at or before `genTime`
rejects the receipt even if a later CRL drops it (for example a
`certificateHold` that was later lifted). The issuer path used for these
revocation checks is built only from the bundled certificates, with each link
signature-verified, and must end at a bundled root. `--tsa-ca-bundle` remains available for custom CA material, but
custom bundles are reported as `not_validated` unless release-pinned CRLs cover
that chain. When the release-pinned chain validates, the timestamp is a
cryptographically-validated external timestamp.

## Tampering Matrix

The verifier emits stable `WALK_*` failure codes, including:

- `WALK_RECORD_HASH_MISMATCH`
- `WALK_PREV_HASH_DISCONTINUITY`
- `WALK_SEQUENCE_INVERSION`
- `WALK_UNKNOWN_CHAIN_FORMAT`
- `WALK_CLOSURE_SIGNATURE_INVALID`
- `WALK_CLOSURE_DIGEST_MISMATCH`
- `WALK_CLOSURE_DIGEST_MISSING`
- `WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH`
- `WALK_UNKNOWN_CLOSURE_FORMAT`

Example: if a provider response is modified after signing, verification fails with `WALK_CLOSURE_DIGEST_MISMATCH`.

The authoritative matrix is maintained in the online documentation: https://docs.keelapi.com/12-tampering-detection-matrix

## Trust Model

There are two useful kinds of verification:

- Self-attested: the file agrees with itself. This verifies internal consistency only.
- Trust-root verified: the artifact verifies against a key you trust, such as the bundled production trust root, a pinned public key, or a manifest fetched and saved out-of-band.

Trust sources, strongest first:

| Mode | Flags | Notes |
| --- | --- | --- |
| Pinned key | `--expected-public-key ed25519:...` or `--public-key ed25519:...` | Strongest when obtained out-of-band. |
| Your own trust root | `--trust-root root.json` | Replaces the built-in trust root for this run. Used as given: obtain it from Keel, never from the evidence. |
| Signed key manifest | `--key-manifest keys.json` | Must be signed by a key the trust root holds. May come with the evidence. |
| Signed key manifest URL | `--key-manifest-url URL` | Same rule. Explicit network fetch. |
| Cached manifest | none (set up via `keel-verify refresh-keys`) | Default once cache exists. Lives at `~/.keel-verifier/trust-root.json`. |
| Bundled trust root | none | Always-present floor. No phone-home. |
| Self-attested | `--self-attested` | Development/sample mode only. Does not prove Keel signed the artifact. |
| Unauthenticated key list | `--unauthenticated-key-list keys.json` | Debugging only. Nothing vouches for the list, so the result is never `VERIFIED` and the exit code is never 0. |

`--public-key-url` is also supported for checkpoint verification against the single live checkpoint public-key endpoint.

When no flag is passed, the verifier resolves the trust root in this order: cached `~/.keel-verifier/trust-root.json` (if present) → wheel-bundled `data/trust_root.json`.

A key the manifest marks `revoked` or `compromised` is refused for every artifact type. An export, checkpoint or scope-state key is refused once it is marked, whatever time the artifact claims: whoever holds a stolen key can write any date. A date or reason of compromise counts even where `status` says something else, and so does a revocation whose reason is compromise. A Permit signing key still verifies what it signed inside its validity window before a revocation.

Every key is also refused outside its `valid_from`/`valid_to` window, when it is `retired` with no end date, when the manifest gives it a status the verifier does not know, and when a date cannot be read or the signing time is in the future. A record signed while its key was valid still verifies after the key is retired. Offline collection receipts carry no time, so only a revoked or compromised key is refused for them.

The withdrawals in the bundled trust root also apply to a manifest you supply and to a key given with `--public-key` or `--expected-public-key`, so an older copy of the key list does not bring a withdrawn key back. A cached trust root older than the bundled one is not used.

### Refreshing trust roots after key rotation

The wheel ships a snapshot of the trust root from build time. After a key rotation, a wheel published before the rotation will not verify post-rotation artifacts out of the box. Two resolutions:

1. `pip install --upgrade keel-verifier` — installs the release that carries the new keys.
2. `keel-verify refresh-keys` — fetches a manifest from any trust-root channel and caches it at `~/.keel-verifier/trust-root.json`. The verifier prefers the cache over the bundled snapshot, unless the cached manifest is the older of the two.
3. Pin a manifest at audit time: download it from Keel, archive it, and pass it with `--trust-root <archived-file>`.

After a rotation Keel signs the list with both the previous and the current key. A verifier that knows either one accepts it, as long as that key is not revoked or compromised. A list signed only by a key your release does not know is refused, with a message to install the new release. So is a manifest older than the one already held. A refused list leaves the cache unchanged.

`refresh-keys` flags:

```bash
keel-verify refresh-keys                  # auto: try Keel API, then GitHub
keel-verify refresh-keys --source api     # only try the Keel API
keel-verify refresh-keys --source github  # only try the GitHub mirror
```

## CLI Examples

```bash
keel-verify export export.json manifest.json
keel-verify export export.json manifest.json --walk-events
keel-verify export export.json manifest.json --walk-events --verify-closure
keel-verify export export.json manifest.json --walk-events --checkpoint checkpoint.json
keel-verify export export.json manifest.json --allow-unsigned
keel-verify checkpoint checkpoint.json
keel-verify claim delegation_denied_correctly --evidence-file export.json --manifest manifest.json
keel-verify claim delegation_denied_correctly --evidence-file evidence_bundle.json --json
keel-verify export export.json manifest.json --require-signed-details
keel-verify refresh-keys
keel-verify refresh-keys --source github
python -m keel_verifier sample/export.json --self-attested
python -m keel_verifier sample/export.json --json --self-attested
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Verified. Where part of an older artifact is not signed, the headline names that part. |
| `1` | Refused: a check failed, or evidence that a required check needs is missing. |
| `2` | `INCOMPLETE`: nothing was found false, but something is not proven. Also used for invalid command-line usage. |

Exit `2` from `export` or `checkpoint` names its reason:

- `MANIFEST_SIGNATURE_MISSING`: the manifest is unsigned and `--allow-unsigned` was given.
- `KEY_LIST_UNAUTHENTICATED`: `--unauthenticated-key-list` was given.

`--raw`, `--json` and the normal output always give the same exit code. A script that treats
any non-zero code as a failure stays safe. `--self-attested` still exits `0`: it checks only
that the file agrees with itself, and the output says so.

## Network Behavior

Normal verification does not phone home. Network fetches happen only when you
run `keel-verify refresh-keys` or pass an explicit URL trust-root flag such as
`--public-key-url` or `--key-manifest-url`.

The repository CI workflows also contact live Keel endpoints to detect bundled
trust-root drift.

There is no telemetry.

## Library Use

```python
from keel_verifier import (
    authenticate_claim_evidence,
    verify,
    verify_delegation_denied_correctly,
)

result = verify("sample/export.json", self_attested=True)
if not result.ok:
    raise SystemExit(result.error)

evidence, error = authenticate_claim_evidence("export.json", manifest="manifest.json")
if error:
    raise SystemExit(error)
claim = verify_delegation_denied_correctly(
    evidence, include_semantics=True, evidence_authenticated=True
)
if claim["status"] != "supported":
    raise SystemExit(claim)
```

## Versioning

v2.0.0 introduces pack-pinned semantics and structured claim verdicts.
The documented CLI invocation patterns still work, including `python -m keel_verifier <artifact>`.

## Repository Scope and Related Projects

This repository is the complete source code used to build the `keel-verifier` wheel and
source distribution. No other source repository is compiled into those release assets.

Related, independently released projects are:

- [keel-permit](https://github.com/keelapi/keel-permit): the Permit specification and
  golden conformance corpus. CI checks that corpus, but it is not compiled into the
  `keel-verifier` release.
- [keel-api](https://github.com/keelapi/keel-api): the reference issuer/API. It is not a
  component of the verifier package.
- [Keel documentation](https://docs.keelapi.com): user-facing documentation published
  separately from this package.

## Maintainer

Maintained by Keel API, Inc.

## License

MIT. See `LICENSE`.

### Signed partition ledger checks

Use `keel-verify export bundle.json --key-manifest keys.json --ledger-freshness-challenge VALUE`
with the same fresh 16–256 character value sent to Keel. Freshness covers the
newest record Keel could export when it answered that challenge, nothing later.
Use `--ledger-minimum-last-sequence N` for a trusted positive lower bound.
Either request requires a supported ledger claim. A floor alone cannot prove freshness.
Helper counts require a signed head with `helper_count_complete=true`.
A slot never returns after revoke or expiry. Stop 2 is local, flagged and test-only.

### Offline enforcement checks

`keel-verify offline export.json --key-manifest keys.json` checks offline leases
(`inspection.lease.v2` and `inspection.lease.v3`), the site journals signed under them, and their charges in
the signed budget ledger. `--expected-public-key ed25519:<base64>` trusts one Keel key
instead. It prints four claims:

- `offline.lease.v1`: each lease was signed by a Keel key valid when it was issued,
  is tied to the grant it names, carries the policy its digest names, and fits the
  budget slice it names. Leases are calls only: every tool is priced at an explicit
  0, and a missing price is never read as 0. A lease lives at most 24 hours and cannot
  take a slice another lease still holds. The policy digest is a label for the
  organization's source policy; it is not computed from the compiled rules, so the
  rules replayed are the ones Keel signed into the lease.
  Keys are resolved by the id a record names, and only that key is tried: it must be
  one Ed25519 entry for Keel's Permit signing purpose, active and not revoked or
  compromised when the record was signed. A record that names a key the manifest
  does not hold never falls back to another key. The grant is checked against the
  signer it names in `signing_key.key_id`: a named Keel key whose signature does not
  verify is disproved (`OFFLINE_LEASE_GRANT_SIGNATURE_INVALID`); a named signer that
  is not a pinned Keel key, such as an organization's own key, leaves the lease
  `insufficient_evidence` (`OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED`). A grant that
  names no signer is checked against the lease's own issuer key only. A grant with
  custody tier `keel_custodied` may name Keel's key by keel-api's per-delegator record
  id: sha256 of the RFC 8785 bytes of `{"derivation":
  "keel.authority_edge.keel_custodied_key_id.v1", "public_key_sha256", "project_id",
  "delegator": {"principal_id", "principal_type" (lowercased)}}`. The verifier
  re-derives that id from each pinned Keel key active when the grant was signed, with
  the grant's own project and delegator, and uses only the key that matches.
  The lease's compiled policy is `keel-offline-policy-v2` (D18): it pins each tool
  to a connector, the digest of its schema (sha256 of the schema's RFC 8785 bytes)
  and a destination. The pins must name exactly the lease's tools, each schema
  digest must match the schema the lease carries, the connector must be non-empty,
  and the destination must already be in normal form (`scheme://host:port/path`:
  lower-case `http` or `https` scheme and host, an explicit port, `/` for an empty
  path, no user info, query or fragment); otherwise the lease is disproved
  (`OFFLINE_LEASE_PIN_INVALID`).
  A `keel-offline-policy-v1` lease reports `tools_pinned: false` and is
  `insufficient_evidence` (`OFFLINE_LEASE_TOOLS_NOT_PINNED`). Non-financial is
  declared by the policy, not established by the verifier.
  A v3 lease has the same fields as v2, and its grant's signed `scope` must permit
  every tool it names: `mcp.tool.call` in `action_verbs`, `tool_call` in
  `action_classes`, and a `project_id` resource equal to the lease's project or a
  `prefix*` of it. Text is compared exactly. A scope that is missing, malformed or
  does not permit the tools is disproved (`OFFLINE_LEASE_GRANT_SCOPE_EXCEEDED`). So is
  one with a restriction the site cannot apply, such as another resource, a data class
  or any constraint except `purpose` (`OFFLINE_LEASE_GRANT_SCOPE_UNENFORCEABLE`).
  `purpose` describes the grant; it is not compared with each call. A v3 lease's grant
  may hold an explicit 0 of money with at least 1 call; a missing amount is never 0.
  A v2 lease does not establish that its tools were within the grant's scope: that was
  not checked. A lease version this verifier does not read is `insufficient_evidence`
  (`OFFLINE_LEASE_VERSION_UNSUPPORTED`).
- `offline.journal.v1`: each journal is an unbroken chain signed by the enforcer key
  the lease names, and each policy decision replays from the lease's policy. It is
  supported only when the journal ends with the installed revocation; otherwise it
  reports the missing entries or an unknown tail.
  Whoever holds the enforcer key can write another journal, so it must also match what
  Keel received. Keel signs a receipt (`inspection.collection.v1`) for each upload, with
  the last entry it held (`sequence`) and that entry's digest (`head`); keel-api exports
  them as `offline_leases[].receipts`. A receipt that names another digest for its entry,
  or an entry past the journal's end, is disproved (`OFFLINE_JOURNAL_RECEIPT_CONFLICT`),
  and so is one that does not verify (`OFFLINE_JOURNAL_RECEIPT_INVALID`). When Keel has
  not acknowledged the last entry, the journal is `insufficient_evidence`
  (`OFFLINE_JOURNAL_UNWITNESSED`), and the message names the entries. That is the result
  for a site's own export without receipts. A receipt that names `issuer_key_id` is
  checked against that key in the manifest, one that names none against the lease's own
  issuer key. A receipt carries no time: the key's validity window is not checked, and a
  key marked revoked or compromised is refused.
  Under a pinned lease, every allow must carry its tool's pinned `destination` and
  `schema_digest`; otherwise the journal is disproved (`OFFLINE_JOURNAL_PIN_MISMATCH`).
  After a key rotation, Keel signs a revocation for an older lease with its current
  key. Such a revocation names that key in its signed `issuer_key_id`; the key must be
  in the supplied key manifest and active at the revocation's `issued` time. A
  revocation without `issuer_key_id` is checked against the lease's own issuer key.
  Otherwise the journal is disproved (`OFFLINE_JOURNAL_REVOCATION_INVALID`). The lease
  itself verifies only against its own key.
  For each lease, and in total under `revocation_timing`, it reports where each
  allow's signed time interval falls against the revocation's issue time:
  `before_revocation` (the interval ends before it), `at_or_after_revocation` (it
  starts at or after it), `overlaps_revocation` (it contains it, so the order is not
  known) and `time_unavailable`. This is reporting only; it changes no verdict.
  `decided_after_revocation` is a deprecated alias of `at_or_after_revocation`.
- `offline.accounting.v1`: with `budget.partition_ledger.v2` supported, each allowed
  entry matches one signed ledger charge. It reports settled, outstanding and
  charged-without-journal amounts. Outstanding is never counted as available. Only a
  lease whose signed `anchor` is `tpm` may free its unused calls at close. A
  `file` lease is charged its remainder, and a release of its calls is disproved. A
  closed journal whose remainder the ledger neither frees nor charges is
  `insufficient_evidence`. The outstanding amounts of every lease on a slice must
  together fit the slice's signed remainder. A lease may hold only part of a slice,
  so while a lease is open (from its hold to its close in the ledger) any online
  reservation, online spend or helper slice on that slice is disproved, even on the
  part the lease does not hold. Settling a reservation made before the lease is
  allowed.
  A close that charges the remainder (file mode, or TPM with the release setting
  off) reports `closed_remainder_charged`; an admin close-unreported reports
  `closed_unreported`. Keel names the close kind in the charge's signed
  `reservation_id` (`offline-lease:<id>:closed` or `offline-lease:<id>:unreported`).
  A charge without that marker, from an older ledger, is classed from the journal,
  and `close_kind_source` says which was used.

- `offline.execution.v1`: what the receiver, the component in front of the tool, signed
  about the calls. The enforcer puts the receiver's records into later journal entries
  under `receiver_records`; each is signed by the lease's `service_key`. A record that
  does not verify or names another lease is disproved
  (`OFFLINE_EXECUTION_RECORD_INVALID`). So is one that shows a call the journal does not
  (`OFFLINE_EXECUTION_CALL_NOT_JOURNALED`): a `committed`, `tool_failed`, `tool_not_called` or
  `tool_refused` receipt, or an
  operator's resolution, without an earlier allow entry of the same request id and digest,
  and of the `sequence` and `decision_digest` the receipt states; or a receiver state with
  more calls, or a later entry, than the journal shows. Receipts must come in the
  receiver's own order (`OFFLINE_EXECUTION_ORDER`).
  Each allowed call is then one of these, and the output lists the entries under `execution`:

  | List | The receiver's record | What it shows |
  |---|---|---|
  | `confirmed_run` | `committed` | the tool was sent the call and reported success |
  | `confirmed_not_run` | `tool_not_called`, or a refusal before the call was taken up (`deadline`, `destination_mismatch`, `exhausted`, `money_moving_offline`, `policy_refused`, `revoked`, `stale_sequence`) | the receiver did not send the call to the tool |
  | `tool_reported_failure` | `tool_failed` | the tool was sent the call and reported a failure; it may have acted first |
  | `tool_refused_stage_unknown` | `tool_refused`, from a receiver before keel-enforcer 0.3.0 | that receiver wrote it for a tool's failure and for a call it never sent alike, so it does not say whether the tool was sent the call |
  | `resolved_by_operator` | an operator's resolution | the outcome was unknown and a person stated one |
  | `without_receipt` | none that settles the call | nothing |

  A tool that reports an error may have acted before it failed, so a tool's error is never
  counted as not run. A later record does not make a call more settled: after a tool's
  failure, an operator's resolution or an older `tool_refused`, a refusal of the same call
  changes nothing.
  The claim is supported when every call is in one of the first two lists, and
  `insufficient_evidence` otherwise (`OFFLINE_EXECUTION_UNCONFIRMED`), which is also the
  result for journals from before these records. A missing record never shows that nothing
  ran: the holder of the enforcer key can leave it out. `confirmed_run` is the tool's own
  word that it succeeded. Nothing in an export shows what the call changed outside the tool,
  such as whether a provider settled a payment.

A journal shows what the site's enforcer key signed. It does not show that the
site was honest, or that a call's effect happened. Keel's receipts show a journal that was
rewritten after an upload, not a call left out before the first one. Exit code 0 means every claim is
supported, 1 that one is disproved, 2 that evidence is insufficient.

### Budgets from the root grant to the ledger

`keel-verify grant-ledger-link export.json --key-manifest keys.json --authority-keys
authority-keys.json` checks `budget.grant_ledger_link.v1`: that the calls and money an
offline lease draws on come, step by step, from the signed root grant.

- The lease, signed by Keel, names its grant by digest and its ledger slice by id.
- Above the lease, each grant names its parent grant by digest and each ledger entry
  names its parent slice by id. Both lines are walked together. At every step the
  project, envelope and agent must be the same, and the slice must open with exactly
  the grant's calls and money.
- No grant may give more calls or money than the grant above it. A grant that states no
  call limit under a parent that has one is disproved.
- The ledger's root budget may not be larger than the root grant.

The parent grants come from the export's `offline_parent_grants` section. Without them
the claim is `insufficient_evidence` (`GRANT_PARENTS_MISSING`): not checked, never
supported. `--authority-keys` is the project's response from
`GET /v1/authority/verifier-keys`; it is needed for grants that Keel did not sign. Get
it yourself: keys carried by an export are never used. Exit codes are those of
`keel-verify offline`.

The claim does not show:

- that a ledger entry was opened because of a grant. A v2 ledger entry names no grant,
  so above the lease the link rests on signed ids. Equal amounts are never used as a link.
- that a person approved the root grant. The giver may be a service principal, and Keel
  may have signed for the giver; `root_approver` states both.
- what a top-level agent spent itself. That is not a signed partition movement in a v2
  ledger.
- physical effect, that an enforcer's journal is complete, or that a task was executed
  only once.

For an authority-chain proof, `keel-verify authority-proof ... --check-budgets` adds
`authority.budget_attenuation.v1`, which compares calls and money along the chain and
exits 1 unless it is supported. `permit.authority_chain.v1` compares money only and keeps
its released verdicts.

### From the approval to the settled ledger

`keel-verify conservation export.json --review delegation-1.json --expected-root
<digest> --expected-project <id> --expected-challenge <text> --key-manifest keys.json
--authority-keys authority-keys.json` checks `authority.conservation.v1` for one settled
tree. Give one `--review` for each grant below the root: the signed Permit evidence
bundle of the delegation someone approved. The three expected values are yours: the digest
of the root grant you approved, your project, and the challenge you sent when you asked for
the export. It exits 0 only when every grant was reviewed as issued, every ledger row is
accounted for and the sums close.

The tree can have been used through offline leases, online, or both. When the export has no
lease, the decision records described below are required.

A v2 lease does not say that its tools were within its grant, so this command compares the
lease, and the arguments of every call it allowed, with the signed grant.

When part of the budget was used online, add `--decisions decisions.json`: the project's
signed decision records from `GET /v1/permits/decision-records`, for the whole time from the
first delegation until after the export. Each online charge must then name a Permit that Keel
allowed, under the grant of the slice it was charged to and within that grant's agent, times
and tools, and every call allowed there must have been charged. The Permit's id, signed in
both the ledger and the decision, is the only link; equal counts are never one.

Some things stay outside this check, and the result says which:

- Keel signs only a digest of an online call's arguments. Whether they were within the grant
  is Keel's own decision and is not checked again.
- No signed document names both a slice nobody used and its grant. The export's
  `budget_share_grants` list has the signed grant of every slice, and such a slice is joined
  when exactly one of those grants has its agent, envelope, parent and budget. Without one, or
  with several, the ledger is not accounted for and the result is never `supported`.
- A slice used only online is checked when the export or the decision records carry its chain
  of grants. Without it the result is `insufficient_evidence`.
- Calls by the root agent itself are `unverifiable_scope`.
- A ledger row for a request Keel refused moves nothing. One kind is read and counted in
  `refused_requests`: a request for a slice that asked for more calls, and no money, than its
  parent slice had left, decided by Keel's evaluator version 1 or 2. The row must name the grant that opened its slice and state a balance
  the ledger showed for that slice earlier. Keel writes the row after the refused request has
  ended, so it does not show the balance at the moment of the refusal, and nothing shows that
  Keel recorded every request it refused. Any other refusal row is `unverifiable_scope`
  (`CONSERVATION_REFUSAL_UNEXPLAINED`).
- A helper that was given no budget of its own leaves no row in the ledger. The result's
  `helper_count` is `not_recorded` unless Keel signed that the ledger shows every helper, and
  then only the number of helpers each grant allows is confirmed, never how many tasks they had.

Copies of a grant that contradict each other are `disproved`, even when an intact copy is there
too. A copy left out changes nothing as long as another one is supplied.

### Offline observations

When a site's journal comes home, Keel signs a `keel.offline_observation.v1` record
for each accepted allow, deny, review or throttle. It records the site's answer and
how it was accounted; it is never a Keel decision and authorizes nothing online.
`keel-verify offline-observation observation.json --key-manifest keys.json` checks
one record, given alone, as keel-api's read view, or as
`{"observation": ..., "lease": <lease bundle>, "entry": <journal entry>}`. It prints
the claim `offline.observation.v1`:

- `record`: the record is signed by the Keel key it names, active when the record
  was accepted, and is well formed (status `offline_observed`, execution
  `not_checked`, a charge that fits the decision).
- `lease`: the lease verifies as under `offline.lease.v1`, and the record names it by
  digest, id, project, epoch, enforcer and agent.
- `entry`: the lease's enforcer key signs the entry, the record names it by digest,
  and the record reports its sequence, decision, reason, site, time and holder proof.
- `rules`: the holder proof, the lease's time, the tool pins and a replay of the
  lease's rules that needs no history agree with the decision. A throttle must be one
  that a rate rule of the policy can give.

A record without its lease and entry is `insufficient_evidence`. Continuity, rate
history and accounting require the journal export (`keel-verify offline`); the result
says so, reports the revocation status as current status unknown, and never checks
execution. `--text` prints the offline view: the Decision line ends "Signed by site
enforcer <id>", then `Mode       Offline`. The enforcer is named only from a lease
that verified; otherwise the line reads "Signed by site enforcer (ID not verified)".
The wording comes from keel-permit's presentation registry v29, pinned by digest.
Exit codes are as above.

A record may carry a `decision_context` field inside its signed payload: a
`keel.permit_decision_context.v2` block with mode `offline` and record purpose
`offline_observation`. It must be valid against the schema and say what the record
says: the same enforcer and site, the same lease id, digest and epoch, the observed
decision as its disposition, the reason, the accounting that fits the charge, the
acceptance time as `recorded_at`, and the site's time bounds (or `unknown` when the
site gave none). With the lease, it must also name the lease's signing key, policy
digest and anchor. A block that is invalid or differs is `disproved`. A valid block is
shown on the Context lines and reported as `recorded`; environment and software in it
are what the site reported. A record without the field is legacy: its context reads
"Decision context was not recorded." The Decision line still names the enforcer only
from a lease that verified.

### Decision context

A Permit binding v10 signs a `keel.permit_decision_context.v2` block (keel-permit's
`permit-decision-context-v2.schema.json`, bundled) at the top level of its canonical
payload. It must be online, for authorization, and name the Permit's own binding key
as its authority. The verified Permit view shows it under the Mode line. A binding
from v1 to v9 has no block, and its view says "Online binding verified. Decision
context was not recorded."; nothing is inferred.

Binding v11 has the same fields and may set `decision_context` to null, which gives the
same view as no block. It adds `replay_receipt_due`, always `true`: Keel signs that it
recorded the decision with a replay receipt. The verifier does not look for the receipt.
