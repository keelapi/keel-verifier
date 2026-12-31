# Changelog

## Unreleased

- Read outcome checks (`keel.outcome_check.v1`): Keel's signed records of what an outside system's own record of one Keel-sent action showed later, read through the customer's connector. They arrive as their own record kind, `outcome_checks`, in a decision record pack. One set of rules covers every action; what differs is data in `data/outcome_profiles.v1.json`, which holds Stripe test refunds and pull request merges so far. The verifier checks every signature, that each check belongs to this Permit, dispatch attempt and connector, that no check in the middle is missing, that the approved facts are the signed ones, and that each answer follows from the facts recorded in it. It reports "Record is intact" and "Answer recorded" on two lines: an intact record of an outcome that doesn't match verifies, and exits 0, as a record. A profile or kind of subject this version does not know is unsupported, and the pack is not fully verified. It does not show that the provider said this, that the connector was honest or that no newer check exists.
- Read outcome checks of a whole time window (subject `system_window`): Keel read an outside system's list and matched every entry with the Permits, refusals and sends it held. The lists are data in `data/outcome_lists.v1.json`, the same file keel-api uses, and hold pull request merges so far. The verifier recomputes the scope from a signed Permit, or reports that a project admin named it and that no signed Permit states it, and then never passes an empty list. It checks every decision, approval, rejection and dispatch attempt that an entry names, compares their facts and times with the entry, refuses a pack that gives one send or one single-use Permit to two entries, and recomputes the counts and the answer. A cut-off, unsettled or not separately read list, or a Permit whose earlier uses Keel did not read or cannot compare, never gives "everything listed has a Permit". It does not show that the list was true and whole, that the reader was separate, or that Keel held no Permit for an entry it reports as having none; the output names these as only Keel's word.
- An outcome check may say who started it: a request with an admin key, or a repeat check that an admin turned on (`started_by`). The verifier checks its form, that a schedule is named exactly when a schedule started it, and prints it. It is Keel's word. A record without it is reported as `not_stated`. A repeat check of a place an admin named takes the place from an earlier signed check (`scope_from: earlier_named_check`). The pack must hold that check, and the verifier compares project, list, reader, place and environment with it.
- Read outcome checks of a whole job (subject `job`) and of an agent with everything it delegated (subject `agent_tree`). The verifier works the answer, reasons and counts out again from the signed decisions, approvals, sends and child checks in the pack, with its own copy of the rules. It refuses a child that is missing from the record, extra, repeated, swapped, checked after the roll-up, or from another job, tree or project, and changed counts. When the pack does not hold a record the check names, it lists what was not supplied and does not pass. Grant signatures are checked when you give the authority keys, and are reported as `not_checked` otherwise. The output says what is only Keel's word: that the list of children is whole, how far each send got, when an agent, the project, a Permit or the first giver was stopped and that there was no other stop, how much was used, when a grant was revoked, and whether an action was inside its grant's scope. A send while one of these was stopped is a difference, and a stop whose time is not known is never a match. A job's end needs its signed close or signed revocation in the pack; an end that Keel only states is `job_end_not_signed`. Agents started outside Keel are not covered.
- Read outcome checks made through a separate reader (`separate_customer_reader`), for one action and for lists. The verifier compares the account the reader answered for with the one a project admin fixed: another account is never `matches`, and the output says that the admin stated the account and that Keel's record is the only word for it. It works out again when two sources disagree about an action, and a job or agent tree that holds such an action is never `matches`. A job or tree says how strong the source of each action was, and the weakest one, and the verifier counts them again from the child checks. It does not show that the reader was run by other people or on another machine, or that it told the truth. Live records are held to the same rules, and a connector's own read of a live action never gives `matches`. These records carry new rules versions, so earlier versions report them as unsupported and never pass them.
- Read outcome checks of an action that the customer's own app ran after Keel approved it (subject `customer_action`, `keel.outcome_rules.v3`). Keel sent nothing, and the record says so. The verifier checks the signed decision, a person's approval, the signed end of a revoked Permit and the signed chain of the app's reports, and works out again until when the action was approved, what the reports say together, every reason and the answer. Every report counts: a fact that any of them states differently, a failure or a time outside stays in view, also beside a reader's match. An approval that Keel says ended sooner than the signed decision says is marked `ended_sooner`, is named as only Keel's word, and can only take time away. A record from after Keel was told of it never matches. The app's own word (`customer_reported`) never gives `matches`. A reader's record can, and the reader is never called separate, because Keel does not know which machine acted. Jobs and agent trees that hold such actions carry `keel.outcome_rollup_rules.v3`, have a result `no_report`, and never match when an action rests on the app's word alone. The output says what is only Keel's word, above all that the approved details are those of the request whose fingerprint the Permit signs. Earlier versions report these records as unsupported. A signed check whose times lie at the ends of the calendar, or an app's line without the time it names, is refused instead of ending the command with an error.
- **Release order:** this release must be out before keel-api serves outcome checks. Verifier 3.53.0 reports the kind as unsupported and the pack as not fully verified; it never passes it.

### Offline execution: a tool's error is not proof that the call did not run

- **Verdict change.** `offline.execution.v1` counted a receiver's `tool_refused` receipt as `confirmed_not_run`. Receivers before keel-enforcer 0.3.0 wrote `tool_refused` for a tool that answered with an error (`isError`, a JSON-RPC error, a 3xx or 4xx), for a call they never sent, and for their own refusal of a money-moving tool. A tool can write and then report an error, so that receipt does not show that nothing ran. Such calls are now listed under the new `tool_refused_stage_unknown` and the claim is `insufficient_evidence` (`OFFLINE_EXECUTION_UNCONFIRMED`) where it was `supported`. Signatures verify as before, and no reason code is new.
- The receiver in keel-enforcer 0.3.0 writes `tool_failed` (the tool was sent the call and reported a failure), `tool_not_called` (the call was never sent) and `money_moving_offline` (its own refusal). `tool_failed` is listed under the new `tool_reported_failure` and leaves the claim `insufficient_evidence`; the other two are `confirmed_not_run`. 3.50.0 to 3.54.0 do not know these names and report such calls as `without_receipt`.
- A `tool_failed` or `tool_not_called` receipt for a call the journal does not allow is disproved (`OFFLINE_EXECUTION_CALL_NOT_JOURNALED`), as `committed` and `tool_refused` are.
- **Verdict change.** A later refusal no longer settles a call the receiver had already taken up. An operator's resolution followed by a receiver refusal of the same call was counted as `confirmed_not_run` and could make the claim `supported`; it stays `resolved_by_operator`. A refusal followed by `duplicate` for the same call is `without_receipt`.
- The `execution` rows and the claim's `epistemic_state` gain `tool_reported_failure` and `tool_refused_stage_unknown`. The other fields are unchanged.
- `tests/vectors/offline/execution.json` and `digests_witness.json` change: `tool_refused_and_not_forwarded` now expects entry 1 under `tool_refused_stage_unknown`, and new cases are added. `digests.json` is unchanged.

## 3.54.1

Trust data refresh. The checks, messages, exit codes and output fields are the same as in 3.54.0.

- Added the newest DigiCert certificate revocation lists (Assured ID Root CA, Trusted Root G4 and Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1) to the bundled timestamp trust data. Earlier lists stay in the bundle, so older timestamps keep verifying. The date by which the lists must be refreshed again moves from 2027-01-06T16:40:26Z to 2027-01-14T23:47:20Z.

## 3.54.0

Internal reorganisation. The checks, messages, exit codes and output fields are the same as in 3.53.0.

- The code in `keel_verifier/verifier.py` now lives in `keel_verifier/checks/`, one subject per file. Everything that could be imported from `keel_verifier.verifier` still can.
- **For programs that replace private names.** Setting or deleting a name on `keel_verifier.verifier`, such as `verifier._load_key_manifest`, still changes it for the code that uses it. Going around the module may not: writing to its `__dict__` does not reach that code, and writing to a function's `__globals__` reaches only the code in the same file. Functions and classes now report the file they live in as their `__module__`, so objects pickled with this version cannot be loaded by 3.53.0.

## 3.53.0

This release makes `VERIFIED` and exit code `0` stricter. Good evidence verifies as before. Entries marked **Verdict change** can turn an exit `0` into a `1` or `2`; the exit codes are listed in the README.

### Which keys are trusted

- **Verdict change.** A key list given with `--key-manifest` or `--key-manifest-url`, or found inside a pack, counts only when an export key in the trust root signed it. A list with no signature was accepted, so whoever wrote the evidence could also supply the keys. An unsigned list named with these options now exits 1; one inside a pack is left out, the output says so, and the keys come from the trust root. This applies to every command, including `claim permit.*`, `work-chain` and native action packs. Packs from Keel carry a signed list and verify as before.
- `--trust-root FILE` also works alone, on every command, and is never ignored. The file is used as given and may be unsigned: obtain it from Keel, never from the evidence. **Behaviour change.** It refuses the unsigned list that came with the pack, also when that list was copied under another name.
- Add `--unauthenticated-key-list FILE` for debugging. It never prints `VERIFIED` and never exits 0.
- **Verdict change.** An export, checkpoint or scope-state key with a `compromised_at` or `revoked_at` date, or revoked because of a compromise, is refused whatever its `status` says and whatever time the artifact claims. Where a key id is listed twice and one entry is revoked or compromised, that entry decides. The rule for Permit signing keys is unchanged.
- **Verdict change.** A key is refused outside its `valid_from`/`valid_to` window, when it is retired with no end date, when its status is unknown, when a date cannot be read, and when the signing time is in the future. A record signed while the key was valid still verifies after the key is retired. No Keel production key is retired, and evidence from the two weeks before Keel began to record activation times (2026-04-13 to 2026-04-27) is still accepted.
- Withdrawals in the bundled trust root also apply to a list or key you supply.
- `refresh-keys` refuses a key list older than the one it holds (exit 1, cache unchanged). When the list is signed only by a key this release does not know, as after a rotation, it says to install the new release. A cached list older than the bundled one is ignored, with a warning.
- `refresh-keys` and `--key-manifest` read `additional_signatures`, so a list signed by the previous and the current key is accepted by a verifier that knows either one.
- The JSON output of `claim permit.*` gains `key_list` and, when the pack's list was left out, `key_list_ignored`.

### Export manifests

- `--verify-closure` works on an export whose manifest pins its formats but claims nothing about closures. Such an export was refused with `WALK_UNKNOWN_CLOSURE_FORMAT`. A pack that claims closures must still pin their format.
- **Verdict change.** `envelope_signature` in an export manifest is checked. The first signature covers only the export's bytes, so the manifest's project, export id, record count, times and list of required checks could be changed, and a failed claim could be deleted. An envelope signature that does not verify, is empty, or has lost its version fails (`MANIFEST_ENVELOPE_SIGNATURE_INVALID`), and one of an unknown version fails as not checked (`MANIFEST_ENVELOPE_VERSION_UNSUPPORTED`). An envelope may state its `purpose` (`keel.export_envelope.v1`), which is then signed too.
- **Verdict change.** A compliance export generated on or after 2026-12-25 must have `envelope_signature`; without it verification fails (`MANIFEST_ENVELOPE_SIGNATURE_REMOVED`). Type and date are read from the signed export bytes, not from the manifest.
- Any other export without that signature still exits 0 when its other checks pass, because exports made before Keel signed manifests, and today's single-Permit and native action packs, look like that. The first line says `contents only; manifest details not authenticated`, the diagnostics say `MANIFEST_ENVELOPE_SIGNATURE_MISSING`, and JSON has `artifact.manifest_details`. The manifest's project is `insufficient_evidence` (`EXPORT_SCOPE_PROJECT_ID_UNCONFIRMED`, not required) unless the signed export names it, and a revocation in the signed export is checked even when the manifest does not list it. Add `--require-signed-details` to refuse such exports (exit 1).
- Read manifest signature format `keel.export_manifest.envelope.v2`, which covers every manifest field. keel-api will write it on Permit proof packs and native action evidence. **Release order:** this release must be out before keel-api writes the format, because earlier versions do not read it.
- Read `manifest_commitment`, a statement inside a signed JSON export that its manifest is signed too. When it is there, a manifest whose signature is missing, in another format or about another export fails (`MANIFEST_COMMITMENT_MISMATCH`), with `--allow-unsigned` too. A commitment format this version does not read fails as not checked (`MANIFEST_COMMITMENT_VERSION_UNSUPPORTED`).
- **Verdict change.** A manifest whose project or record count differs from the signed export exits 1. It was reported and exited 0.
- **Verdict change.** `--allow-unsigned` is `INCOMPLETE` and exits 2, where it exited 0.
- A signature Keel made for one kind of document no longer verifies as another. An export is refused when its bytes are a public key list, a checkpoint, an export envelope or the body of a single-file Permit bundle (`EXPORT_SIGNED_AS_OTHER_TYPE`).

### Signatures that name their document type

- Read signatures whose message names what was signed. A document that carries `signature_message: "dsse-digest-v1"` is signed over DSSE framing (`DSSEv1`, a type, the document's `sha256:` digest) in place of the digest alone, so a signature made for one kind of document cannot be used as another. This covers export manifests (both signatures), checkpoints, key lists, single-file bundles, scope-state files, workflow evidence and step-up exports. The expected type comes from the check being run, never from the document. Adding, removing or changing the field makes the signature fail, and an unknown value is refused as not checked (`SIGNATURE_MESSAGE_UNSUPPORTED`).
- Signatures without the field verify as before, with no end date. Keel does not write the field yet. **Release order:** this release must be out before it does, because earlier versions report such a signature as invalid.
- Shared cases for other implementations are in `tests/vectors/signatures/typed_v1.json`.

### Exports and claims

- **Verdict change.** A disproved claim fails `keel-verify export` in every output mode, whether or not the pack marks the claim as required. `--raw` returns the exit code of the normal output; it exited 0 on evidence that disproves a required claim or lacks required evidence.
- **Verdict change.** Signed records that show a dispatch at or after a verified revocation of the same Permit fail verification even when no claim asks for the check. A single-file bundle has no claim list, so it exited 0 without mentioning the violation that its split export reported.
- **Verdict change.** `--walk-events` and `--verify-closure` run on single-file evidence bundles, and with `--allow-unsigned`. They were ignored there. A failed check exits 1, and so does one that does not apply to the file (`REQUESTED_CHECK_NOT_APPLICABLE`).
- The event walk says what it does not check: event payloads, and events missing from the end. The text is in the output and in the claim's `does_not_establish`. Add `--checkpoint FILE` to `keel-verify export --walk-events` to compare the end of the walk with an integrity checkpoint; it exits 1 when the end is not confirmed.
- Read event record hash `v2` (`chain_format_version: "v2"`), which covers an event's whole contents, also in a chain that starts with `v1` entries. `--walk-events` and `delegation_denied_correctly` check it. An entry with `payload_complete: false` keeps the chain verifiable, and its contents are counted as not checked. `--raw` prints `contents_checked` and `contents_not_checked` only when a chain has `v2` entries. An unknown version is never read as `v1`; an entry that states none is `v1`. A `v2` event covers random values, one of which Keel does not export, so `delegation_denied_correctly` relies on the payload digest under its record hash. An event in the form `v2` had before Keel released it, without a random value or an organization, is refused as an unknown format with that reason.
- `--walk-events` also reads the chain of a pack whose claim set does not list the chain claim. It failed with `WALK_UNKNOWN_CHAIN_FORMAT` before.
- **Verdict change.** `keel-verify claim delegation_denied_correctly` is `supported` only for signed evidence. Unsigned events that agree with each other, which anyone can write, are now `insufficient_evidence` (`EVIDENCE_NOT_AUTHENTICATED`) with exit 1. Pass the export's `--manifest`, or give a single-file evidence bundle. In Python, call `authenticate_claim_evidence` and pass `evidence_authenticated=True`.
- **Verdict change.** `delegation_denied_correctly` no longer calls a genuine denial altered (`payload_integrity_mismatch`). Since 2026-05-23 Keel's event hash also covers `session_id` and `caller_event_id`, which the published recipe left out. Recipe `keel.governance_event.integrity_digest.v2` has them. Evidence that pins neither recipe is checked against both, and `integrity_digest_recipe` names the one that matched. `fields_not_covered` lists the two fields when nothing checked covers them. A pin on the wrong recipe, or a record that leaves out a hashed field, is `insufficient_evidence` with that reason. A change to a hashed field is still `disproved`. Evidence that pins v1 is read as before.
- **Verdict change.** `delegation_denied_correctly` reads the records of a `governance_events` export as `--walk-events` does: the chain scope comes from the export's project when a record states none, and the event time is `occurred_at`. A genuine export with record hash `v2` was `disproved` (`record_hash_mismatch`). A record that states a wrong scope still fails.
- **Verdict change.** JSON with a repeated member name is refused in exports, manifests, key lists, checkpoints, bundles and trust files (`EXPORT_JSON_AMBIGUOUS` for exports): readers disagree about which value counts. So is `NaN` or `Infinity` in a bundle or manifest, and characters outside base64 in a signature or public key. A directory, an unreadable file, very deeply nested JSON and text with no canonical JSON form give a failed result, not a traceback.
- A decision-record pack reports revocation: `revocation` on each online decision (`revoked`, `not_revoked` or `not_recorded`) and totals in `artifact.revocation`. It is what the pack says at the time it was generated. A revoked Permit does not fail the pack, since its decision signature is historical.
- **Verdict change.** A decision-record pack whose window had not started when it was generated is refused. One whose window runs past that time is reported as covering only up to it (`covered_to`, `window_note`).
- **Verdict change.** Legacy `.keelpermit` files: every field of the packaged JSON view is compared with the view made from the signed evidence, not only title, status and summary. A changed identity, authorization, lifecycle, outcome or source field, or an added one, fails. A difference in what the packaging verifier wrote about its own run is listed under `package.packaged_view.differs`, and `human_view` is then not `regenerated_matches_packaged`. A packaged HTML page cannot be compared, and the output now says so, also for the packaged verification report.
- **Verdict change.** `step-up-evidence` compares the step-ups with those named in Keel's signed credential status manifest, and fails when one is missing (`STEP_UP_LIST_MISMATCH`). It says that the list may be incomplete, on its first line and in JSON (`completeness`, `step_up_count`), because Keel did not sign the list. The same step-up listed twice now fails (`STEP_UP_RECORD_REPEATED`).
- `step-up-evidence` reads a signed list of the step-ups (`step_up_export_statement`): their ids, order and count, for one approval. When it verifies, the output says that Keel signed the list, and a missing, extra or reordered step-up fails. Credential status manifest v2 says under its own signature that the list is due, so an export that lost it fails (`STEP_UP_EXPORT_STATEMENT_MISSING`). Older exports are still reported as possibly incomplete.
- Read Permit binding `v11`: the fields of `v10`, and `replay_receipt_due`, with which Keel signs that it recorded the decision with a replay receipt. The verifier says so and does not look for the receipt. `decision_context` may be null. An unknown binding version is refused as before.
- The report no longer says an action "matched the permit". It says the closure names the same request as the permit, and adds how executions ended: closure statuses other than closed, a denied permit with an execution, executions without a closure, more than one closure, and provider failures (`artifact.execution_outcomes` in `--json`). Genuine evidence of a violation reads `VIOLATION FOUND`, failures give a `Reason:` line, and a failed check with partial coverage reads `INCOMPLETE`.
- A bundle profile this version does not check is named in every mode (`EVIDENCE_BUNDLE_PROFILE_NOT_ADJUDICATED`). Its verdict is unchanged: only the signature was checked.
- Values on which JSON writers disagree are fixed by shared vectors in `tests/vectors/canonicalization/edge_cases_v1.json`, with the exact bytes for each or the rule to refuse it. A lone surrogate, an integer beyond 2^53 (binding v5 and later) or a non-finite number is reported as a mismatch where it stopped the verifier before. Binding v1 to v4 also refuse a non-finite number now; it was written as `Infinity`, which is not JSON. The bytes for every value Keel can sign are unchanged.
- **Verdict change.** `authority.conservation.v1` reads the ledger row Keel signs for a request it refused (`request_refused`, `keel.budget_request_refusal.v1`). Such a row moves no calls and no money, but the claim had no rule for it, so a tree in which Keel had refused one request was `unverifiable_scope` (`CONSERVATION_LEDGER_ROW_UNEXPLAINED`) and can now be `supported`. One kind is read: a request for a slice that asked for calls, and no money, beyond what its parent slice had left (`child_allocation_parent_remaining`), decided by Keel's evaluator version `1` or `2`. The row must carry no amount, Permit or hold, name the grant that opened its slice, and state as its limit a balance the signed ledger shows for that slice in an earlier row. Keel writes the row after the refused request has ended, so the limit need not be the balance in the row just before it. Any other refusal row (another format, kind or reason, a later evaluator version, a request for money, a limit the ledger never shows) stays `unverifiable_scope`, now with `CONSERVATION_REFUSAL_UNEXPLAINED`; none is counted and none is `disproved`. The result counts the rows read in `conservation.refused_requests` and adds `refused_requests` to `epistemic_state`. Exports need not be made again: the same evidence is read.

### Checkpoints and timestamps

- `keel-verify checkpoint` reads a new `identity_signature` (`keel.integrity_checkpoint.identity.v1`) over the checkpoint's id, times, key, version and list of required checks. Where it is present it must verify. A bare checkpoint without it still verifies and exits 0; the first line says `chain heads only; id and times not authenticated`, those fields are printed as `(not signed)`, and JSON has `artifact.checkpoint_details`. `--require-signed-details` fails instead. Checkpoint bundles already sign all of these. The meaning of the existing signature does not change, and the sample checkpoints carry the new one.
- **Verdict change.** A checkpoint whose chain heads can be read in two ways, or that could be cut from another signed text, is refused: a scope with a space, line break, comma or quote or that starts like JSON, or a hash that is not 64 hex digits. Keel never wrote such a checkpoint, and every genuine composite hash is unchanged.
- **Verdict change.** A checkpoint whose timestamp fails the certificate check of the authority it names (DigiCert or GlobalSign), or of your `--tsa-ca-bundle`, exits 1. A chain that could not be judged stays `insufficient_evidence` and exits 0.
- With `--no-tsa` (`check_tsa=False`) the timestamp is not judged, as before: a checkpoint whose other checks pass still exits 0 when its timestamp would not check out.
- A timestamp is shown as `OK` only when its signature, certificate chain and revocation status validate, with the time inside the token. Any other token that names the right hash reads `HASH MATCHES`, and the first line says `time not verified`. The requested time and the address beside the token are marked `(not signed)`.
- **JSON change.** For checkpoints, `tsa.verified`, `tsa_receipts[].verified` and `VerifyResult.tsa_verified` are true only when the timestamp's chain validates, as they already were for voice attestations. They were true whenever the token named the right hash; that is now `imprint_verified`. `time_verified` and, per receipt, `gen_time` are new.

### Offline evidence

- **Verdict change.** A site refusal this verifier does not reproduce no longer disproves the journal. It is listed, later entries are still checked, and `offline.journal.v1` is `insufficient_evidence` (`OFFLINE_JOURNAL_REFUSAL_NOT_REPRODUCED`). An allow the rules do not give is still `disproved`. `offline.observation.v1` does the same (`OFFLINE_OBSERVATION_REFUSAL_NOT_REPRODUCED`).
- **Verdict change.** For a site in file mode the journal, accounting and execution messages say that a restored backup cannot be ruled out, and `offline.execution.v1` answers `OFFLINE_EXECUTION_RECORDS_MATCH` instead of `OFFLINE_EXECUTION_CONFIRMED`.
- Tool schemas and arguments are read as keel-enforcer reads them: one subset of patterns and integers (`keel_verifier/offline_schema.py`), with shared cases in `tests/vectors/offline_schema/cases.json`. An allow under a schema outside it is `insufficient_evidence` (`OFFLINE_JOURNAL_SCHEMA_UNSUPPORTED`). Arguments nested thousands deep no longer stop the verifier.
- `keel-verify offline` and `offline-observation` no longer disprove a record because Go and Python read it differently. Where the two could still differ, the entry is reported as not checked and the claim is `insufficient_evidence` (`OFFLINE_JOURNAL_ENTRY_UNREADABLE`, `OFFLINE_OBSERVATION_NOT_REPLAYABLE`).

### Other commands and the release

- `keel-verify monitor` reads a log of more than 100 entries to its end, page by page at one tree size. It reported a false alert before. An empty log is not `ok` (exit 1), and a log that could not be read is `NOT CHECKED` (exit 2), not an alert.
- `keel-verify doctor` compares the installed package with the hashes in its install record and reports a changed, missing or added file as a problem.
- The release workflow publishes a tag only if its commit is on `main` and Ruff and the full test suite pass in that workflow. It signs in jobs that install no packages, installs only packages locked by hash (`requirements-release.txt`), gives each job only the permissions it needs, checks every file it passes between jobs against the digests of the job that made it, and checks the Sigstore signature of the wheel and source distribution before it publishes them to PyPI.

### Security keys registered from a Keel account

- Read `permit.review_key_vote.v2`, a counted security-key vote whose signed statement says how the key was registered: through the company's sign-in (`company_identity`), as every v1 key was, or by the signed-in Keel account alone (`account`). The output names the kind, attributed to Keel: the evidence proves the key and its hardware, not how the key came to the account.
- An `account` key counts only where the Permit's signed approval requirement says `auth.key_registration: "account"` and the terms the approver's key signed say the same. A requirement without that field needs a key registered through the company's sign-in, so no existing rule gets weaker (`KEY_VOTE_REGISTRATION_INSUFFICIENT`, `KEY_VOTE_REGISTRATION_TERMS`). Any other value of the field is refused (`APPROVAL_KEY_REGISTRATION`).
- An `account` key must have had a waiting period after it was registered (`KEY_VOTE_WAITING_PERIOD_MISSING`), and the tap must come after it (`KEY_VOTE_BEFORE_FIRST_USE`).
- Results for `permit.review_key_vote.v1` are unchanged. Earlier versions do not read v2 and report such an approval as incomplete, never as verified.

## 3.52.0

- **Verdict change.** `offline.journal.v1` is supported only when Keel acknowledged the journal's last entry. Whoever holds the enforcer key could drop an allowed call, close the journal again and get `supported`. `keel-verify offline` now reads the receipts Keel signs for each upload (`inspection.collection.v1`, in `offline_leases[].receipts`, which keel-api already exports). A closed journal without a receipt for its last entry, such as a site's own export, was `supported` (`OFFLINE_JOURNAL_CLOSED`) and is now `insufficient_evidence` (`OFFLINE_JOURNAL_UNWITNESSED`). A journal that differs from what Keel received is `disproved` (`OFFLINE_JOURNAL_RECEIPT_CONFLICT`), and so is a receipt that does not verify (`OFFLINE_JOURNAL_RECEIPT_INVALID`).
- `authority.conservation.v1` requires a supported journal for every lease, so an export without those receipts is now `insufficient_evidence` there too.
- Add the claim `offline.execution.v1` to `keel-verify offline`. It holds the records the site's receiver signed (`receiver_records` in journal entries) to the journal's allow entries: a call the receiver took and the journal does not show is `disproved`. It counts allowed calls as confirmed run, confirmed not run, resolved by an operator, or without a receipt. A journal from before these records is `insufficient_evidence` (`OFFLINE_EXECUTION_UNCONFIRMED`), so `keel-verify offline` exits 2 for it where it exited 0.
- In `offline.execution.v1`, a call the receiver says it did not forward does not account for one it counts as taken, and the highest entry it names must be a call the journal allows.
- A receipt signed by a Keel key that was later revoked or compromised is left out: it carries no time, so it neither supports a journal (`OFFLINE_JOURNAL_UNWITNESSED`) nor disproves it. The dates `revoked_at` and `compromised_at` count even where `status` still says `active`.
- `check_journal` and `journal_verdict` are unchanged: they do not read receipts, so checks at upload time give the same results.
- The claim registry moves to `verifier-claims.v13`, which extends v12 by digest. New vectors are `witness.json` and `execution.json` in `tests/vectors/offline/`, pinned by `digests_witness.json`. The earlier vector files are unchanged; those that expect `OFFLINE_JOURNAL_CLOSED` carry no receipts and get it once Keel's receipt is added.

## 3.51.2

- Refresh the bundled certificate revocation lists (CRLs) used to check RFC 3161 timestamps. Two DigiCert snapshots are added: Assured ID Root CA number 871 and Trusted Root G4 number 784. The bundle now covers DigiCert timestamps made before 2027-01-06T16:40:26Z; 3.51.1 covers them up to 2026-12-31T23:47:20Z. A timestamp made after the bundle's coverage is reported as not validated (`not_validated_revocation_snapshot_stale`), never as valid, so install this version to check newer timestamps.
- Nothing is removed or rewritten: the 70 snapshots and 6 certificates of 3.51.1 are unchanged, and timestamps that verified before still verify. No claim, verdict, reason code or output field changes.
- The test fixture of live DigiCert and GlobalSign receipts is regenerated.

## 3.51.1

This replaces the 3.51.0 candidate, which was never published. The first four entries are what changed since then. They
change only `authority.conservation.v1`, a claim no published version has.

- Copies of one grant that say different things are now `disproved` (`CONSERVATION_GRANT_CONTRADICTED`): a copy whose contents do not have the digest it is supplied as, two contents under one grant id, or a copy with a signature that does not verify beside another. This holds for every list the export carries, the leases and the decision records, in any order, and whether or not an intact copy is there too. Until now the intact copy was used and the other was ignored. Equal copies, and spare copies left out, still change nothing.
- A ledger slice whose grant is not in the evidence is now `insufficient_evidence` (`CONSERVATION_SLICE_GRANT_MISSING`). It was `unverifiable_scope`, which stays the verdict for rows of another root.
- Times are compared to the microsecond. They were rounded down to a millisecond, so a helper's grant could outlast its parent, or differ from what was reviewed, by up to 999 microseconds unnoticed. Different spellings of one instant are still equal. A time with more than six decimals is `unverifiable_scope` (`CONSERVATION_TIME_FORMAT`). Lease times, which Keel states in milliseconds, are unchanged.
- The result now says what it does not establish about helpers. `helper_count` is `not_recorded` unless Keel signed that the ledger shows every helper; `helpers` lists the slices opened below each grant and the number it allows; more than that is `disproved` (`CONSERVATION_HELPERS_EXCEED_GRANT`). `distinct_tasks` is `not_checked`. Each slice under `unused` says how it was joined to its grant.

- `offline.lease.v1` reads `inspection.lease.v3`. A v3 lease has exactly the fields of a v2 lease; only `type` differs. Its grant's signed `scope` must permit every tool the lease names, each one an MCP tool call: `action_verbs` must contain `mcp.tool.call`, `action_classes` must contain `tool_call`, and a `project_id` resource must cover the lease's project. A missing or malformed scope, or one that does not permit the tools, is disproved (`OFFLINE_LEASE_GRANT_SCOPE_EXCEEDED`). A restriction an offline site cannot apply is disproved, never ignored (`OFFLINE_LEASE_GRANT_SCOPE_UNENFORCEABLE`): any other scope field or resource, any data class, and any constraint except `purpose`, which is accepted as a description and is not compared with each call, and `tools`.
- Read the `tools` constraint of a signed grant: the tools it allows, each as `connector` and `tool`, with optional `limits` on the values an argument may take. It must list every tool a v3 lease names. Each call in a v3 journal is checked against it, and a call it does not allow is replayed as denied with the new reason `outside_grant`; so is a call that has an argument whose name differs from a limited one only by case. `check_journal` takes the grant as `edge`; for a v3 lease without it the result is `insufficient_evidence` (`OFFLINE_JOURNAL_GRANT_REQUIRED`).
- An entry in `tools` can carry `contract`: the SHA-256 of its server's normalized address, the digest of its input schema, and `financial: none`. A v3 lease must pin the tool to that server and schema at a price of 0, or it is disproved (`OFFLINE_LEASE_GRANT_SCOPE_EXCEEDED`). A child grant must keep its parent's contract. An argument can also be limited to a closed range of integers (`minimum`, `maximum`). A reader without this change reports either form as malformed.
- A call whose arguments repeat a name, at any depth, is replayed as denied with the new reason `repeated_argument` under a v3 lease. The rules read one of the two values and the tool receives the signed bytes, so it could act on the other. A v2 lease may refuse such a call the same way. keel-enforcer 0.1.0 allowed them, so a v2 journal that does keeps its verdict and the message now lists those entries. keel-verifier 3.50.0 accepts the new refusal without replaying it.
- Offline call arguments are read as UTF-8 without a byte-order mark, as the enforcer reads them. A journal that refuses a call for a byte-order mark or UTF-16 (`invalid_tool_arguments`) was disproved, and is now accepted.
- `permit.authority_chain.v1` reads `tools` too: a child must carry a limit no wider than its parent's, and an empty or malformed one is refused. It was an unknown constraint before. It compares grants with each other; an online Permit carries only a hash of the call's arguments, so their values are not checked against the limit. The shared cases are in `tests/vectors/grant_tools/vectors.json`.
- A v3 lease's grant may hold no money: `allocated_usd_micros` may be an explicit integer 0 when `allocated_calls` is at least 1. A missing, null, boolean or negative amount, or zero calls, is disproved (`OFFLINE_LEASE_GRANT_MISMATCH`). v2 still needs at least 1 of each.
- A v2 lease does not establish that its tools were within the grant's scope. Its verdicts, codes and vectors are unchanged.
- An `inspection.lease.vN` this verifier does not read is `insufficient_evidence` (`OFFLINE_LEASE_VERSION_UNSUPPORTED`), never supported. It was disproved as `OFFLINE_LEASE_PROFILE`, which stays the code for `inspection.lease.v1` and any other type.
- v3 vectors are in `tests/vectors/offline/leases_v3.json`, pinned by `digests_v3.json`. The 3.50.0 vector files and their `digests.json` are unchanged.
- Add `keel-verify grant-ledger-link <export.json> [--authority-keys <file>]` and the claim `budget.grant_ledger_link.v1`. For each offline lease it walks the lease's grant up to the signed root grant and the lease's slice up to the root of the signed budget ledger, and checks that each step is the same project, envelope and agent and carries the same calls and money. It reads the parent grants from a new optional export section, `offline_parent_grants`; an export without them is reported as not checked (`insufficient_evidence`, `GRANT_PARENTS_MISSING`). A v2 ledger entry names no grant, so above the lease the link rests on signed ids, and the result says so. Equal amounts never make a link.
- Add the claim `authority.budget_attenuation.v1`, which compares calls as well as money along a signed grant chain. `keel-verify authority-proof --check-budgets` adds it to the output; without the option the output is unchanged. Explicit zero money with at least one call is a calls-only grant, and no grant below it may hold money. Missing or malformed amounts are disproved.
- Add `keel-verify conservation <export.json> --review <bundle.json> --expected-root <digest> --expected-project <id> --expected-challenge <text>` and the claim `authority.conservation.v1`. It joins one settled offline tree from the root grant the caller approved to the signed ledger head that answers the caller's challenge: each grant below the root must have a signed, human-reviewed Permit bundle that states its terms and names it by digest, no grant may be wider than the one above it, every lease must have a supported journal and accounting, every ledger row must belong to one of those grants, leases or online calls, and calls and money must add up. Evidence that is missing is `insufficient_evidence`, a contradiction is `disproved`, and other lease formats, other budgets in the ledger, slices that nothing used, and online spending without `--decisions` are `unverifiable_scope`. A v2 lease is accepted when its tools, and the arguments of every call it allowed, are within the signed grant it names; the verifier applies the rules a v3 lease promises. With `--decisions <pack>` (the signed decision records of `GET /v1/permits/decision-records`) online calls are covered too: every charge must name a Permit that Keel allowed under the grant of the slice it was charged to, every call allowed there must have been charged, and the records must cover the time from the first grant to the signed ledger.
- `permit.authority_chain.v1` still compares money only: older signed chains may hold more calls than their parent, and their verdicts must not change. A chain whose money is missing or of a type that cannot be compared used to stop the verifier with a TypeError; it is now `authority_chain.evidence_incomplete`.
- Read delegate exact facts v2 (`keel.facts.delegate_exact.v2`, keel-permit selector v27 and fact profiles v24). A delegation Permit issued under them states its money in USD micros, its call limit, whether it carries a budget at all (`has_budget_partition`), and the tools it allows (`has_tool_limits`, `delegated_tools`). Permits with v1 facts verify exactly as before.
- The claim registry moves to `verifier-claims.v12`, which extends v11 by digest. Vectors are in `tests/vectors/grant_budget/`. No existing verdict changes except as stated here.
- `authority.conservation.v1` also reads a tree no lease was issued from. When the export has no lease and no journal, the signed decision records are required (`CONSERVATION_DECISIONS_MISSING` without them) and every ledger row must belong to a grant or an online call. An export whose ledger shows a lease that the export leaves out is still never supported.
- `authority.conservation.v1` reads `budget_share_grants`, the signed grant of every slice of the ledger. A slice nobody used is joined to the one grant there with its agent, envelope, parent and budget, and still needs its review. With no such grant, or several, the result is not supported. The result lists these slices under `unused`.
- `permit.authority_chain.v1` compares the chain's `effective_not_before` and `effective_not_after` with its grants as times. They were compared as text, so a genuine chain was disproved when a customer signed a grant's time in another spelling than Keel's, for example whole seconds, and the wrong grant's time could be taken as the latest. A time this verifier cannot read exactly (no offset, or more than six decimals) must still match as text. The signed bytes and digests are unchanged.

### Security hardening

These were prepared as 3.50.1, which was never published.

- Every signature check now refuses a key the key manifest marks revoked or compromised. Until now only Permit decisions, Permit revocation statements that name their issuer key, approval statements and the evidence-bundle signer applied that rule. These paths did not, and verified under such a key: closures (`closure_v1`, `closure_v2`), workflow declarations and amendments, the workflow evidence sibling file, work-authority ends, permit-exact child artifacts, legacy split-file exports, bare integrity checkpoints, the checkpoint a scope-state sidecar cites, scope-state sidecars, root-status and key-status events in authority proofs, Permit revocation statements that name no issuer key, and the trust-root key that signs a Work pack's key manifest.
- The rule is the one already in use. A Permit signing key is refused from its revocation or compromise time on and outside its validity window, and keeps verifying what it signed before. An export, checkpoint or scope-state key is refused once the manifest marks it, whatever time the artifact claims. A revoked or compromised status with no date is refused.
- The shared key lookup no longer has a per-caller switch for this check (`reject_terminal_keys` is removed), so no path can skip it. A key pinned by hand with `--public-key` is used as given: it has no manifest entry to check.
- No Keel production key is revoked or compromised, so production evidence verifies unchanged. No reason code is added: each path reports the refusal with its existing trust-root code, and the message names the key's status where the path prints one.
- Co-signer keys (operator approval, counter-signature, audit attestation) and the keys that sign authority edges now refuse an entry marked revoked or compromised that gives no date for it, or a date that does not parse. These two checks compare the revocation or compromise time with the signing time, and until now an entry with no date passed them. The Permit specification requires `revoked_at` on a revoked key, so such an entry is malformed. A key revoked or compromised after the signing time still verifies what it signed before. Existing codes report it: the slot's `..._KEY_NOT_TRUSTED` code, and `authority_revocation.signed_at_at_or_after_revoked_at` or `authority_revocation.compromised_key_retroactive_taint` for an authority edge.
- Still open: an export or checkpoint key that an artifact names by `key_id` is matched without a validity-window check, as 3.29.1 noted. This covers evidence bundles, legacy split-file exports, the workflow evidence sibling file, bare checkpoints and the checkpoint a scope-state sidecar cites. The scope-state sidecar's own key is already checked against its window. The check is deliberately not added here. On split-file exports, the workflow sibling and checkpoints, the time the artifact states (`signed_at`, `computed_at`) is not covered by the signature, so anyone could edit it to fit the window. An evidence bundle's `generated_at` is covered, but whether every genuine bundle falls inside its key's recorded window has not been confirmed.

## 3.50.0

- Add `keel-verify offline <export.json>` and three claims for offline enforcement: `offline.lease.v1` (an `inspection.lease.v2` lease is signed by a Keel key valid when it was issued, tied to its grant and policy, and fits its budget slice), `offline.journal.v1` (the site journal is an unbroken chain signed by the lease's enforcer key, its policy decisions replay from the lease, and it ends with the installed revocation) and `offline.accounting.v1` (each allowed entry is charged once in the signed budget ledger; reports settled, outstanding and charged-without-journal amounts, and never counts outstanding as available). Trust comes from Keel's public keys.
- Offline leases are calls only: a lease that holds no money must price every tool at an explicit 0, and a missing price is never read as 0. A lease that holds money is reported as `insufficient_evidence`. Only a lease whose signed `anchor` is `tpm` may free unused calls at close; for a `file` lease the ledger must charge the remainder, and a release of its calls is disproved.
- The offline checks fail closed where the evidence does not settle a claim: leases may live at most 24 hours; rule conditions must be complete and well formed; the grant's budget share (`budget_envelope_id`, `parent_budget_envelope_id`, `allocated_usd_micros`, `allocated_calls`, as keel-api writes it; a helper may share its parent's envelope) must cover the lease's slice in money and calls; a lease cannot take a slice another lease still holds, and the outstanding amounts of every lease on a slice must fit its signed remainder; no online reservation, online spend or helper slice may land on a slice while a lease on it is open, even on the part the lease does not hold (settling a reservation made before the lease is allowed); a close that charged the remainder (`closed_remainder_charged`) and an admin close-unreported (`closed_unreported`) are told apart by the charge's signed `reservation_id` marker, an unknown marker is disproved, and a charge without the marker is still classed from the journal; each journal entry must name the lease's site and anchor; a request admitted twice is disproved; a review or throttle the verifier cannot replay keeps the journal from being supported; reports without a lease id are disproved; accounting joins only the journal before a gap; and a closed journal whose remainder the ledger neither frees nor charges is `insufficient_evidence`. The lease claim states that the policy digest is a label for the source policy and is not tied to the compiled rules.
- `keel-verify offline` reports each allow's signed time interval against the revocation's issue time, per lease and in total under `revocation_timing`, and in the journal claim's epistemic state: `before_revocation`, `at_or_after_revocation`, `overlaps_revocation` and `time_unavailable`. An allow whose interval contains the issue time was counted as not after the revocation; it is now reported as overlapping. Verdicts are unchanged. `decided_after_revocation` stays as a deprecated alias of `at_or_after_revocation`.
- Offline leases pin their tools (D18). `offline.lease.v1` reads `keel-offline-policy-v2`, whose `pins` give each tool a connector, a schema digest and a destination: the pins must name exactly the lease's tools and match the schemas it carries (`OFFLINE_LEASE_PIN_INVALID`). `offline.journal.v1` requires every allow to carry its tool's pinned `destination` and `schema_digest` (`OFFLINE_JOURNAL_PIN_MISMATCH`). A `keel-offline-policy-v1` lease reports `tools_pinned: false` and is `insufficient_evidence` (`OFFLINE_LEASE_TOOLS_NOT_PINNED`); rehearsal records (`inspection.lease.v1`) are unchanged. That a pinned tool is non-financial is the policy's statement and is not established by the verifier.
- `offline.journal.v1` accepts a revocation Keel signs after rotating its Permit key: a revocation whose signed payload names `issuer_key_id` is checked against that key in the supplied key manifest, which must be active at the revocation's `issued` time. An unknown key, a key not active then, or a signature by another key is disproved (`OFFLINE_JOURNAL_REVOCATION_INVALID`). A revocation without `issuer_key_id` is checked against the lease's own key, as before, and leases still verify only against their own key.
- Offline key trust: every key is resolved by the id the record names, and only that key is tried. It must be one Ed25519 entry for Keel's Permit signing purpose, active and not revoked or compromised when the record was signed; a named unknown key never falls back to another. The grant is now checked against the signer its `signing_key.key_id` names, not any active Keel key: a named Keel key that does not verify is disproved (`OFFLINE_LEASE_GRANT_SIGNATURE_INVALID`), and a named signer that is not a pinned Keel key is `insufficient_evidence` (`OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED`). A grant that names no signer is checked against the lease's own key.
- Decision-record packs count online and offline records apart (`counts.online`, `counts.offline`, `counts.unsupported`) and mark each record's `mode`. A Permit row that records an offline site decision (`current_state.status` `offline_observed`) is no longer accepted as an unsigned legacy decision: this pack format cannot verify it, so it is reported as unsupported and the pack is not verified. A record of any kind other than `decision` or `refusal` is reported the same way. A pack whose only problem is unsupported records prints "not fully verified"; a pack with no such records verifies exactly as before. Packs also read keel-api's `offline_observation` record kind: coverage `signed` carries Keel's `keel.offline_observation.v1` record, which must verify under a pinned key from the pack and match the record's `source`, `record_digest` and project, and be accepted inside the pack's window (Keel's acceptance time, `from` floored to the millisecond, `to` exclusive), or the pack fails integrity. It counts as `observations_signed`, never grants authority, and answers only tamper evidence and offline. Coverage `unsigned_offline_import` is unsupported. When the pack carries Keel's `offline` summary, its `signed_observations` must match the records, and any `positions_without_observation` keep the pack from being fully verified.
- The Permit evidence view adds a `Mode       Online` line directly under the Decision line, and "Revocation: unknown offline" now reads "Revocation: current status unknown". The verdict wording is unchanged. The offline view is the observation reader's (below).
- Bundle keel-permit's `permit-decision-context-v2.schema.json` and read it (`decision_context.valid_context_v2`, `present_context_v2`), checked against keel-permit's 32 golden vectors. v1 keeps its own decoder and a v1 block never reads as v2.
- Read Permit binding v10 (keel-api): every v7 field, `exact_action` (the v9 envelope or null), `standing_approval_version_id` and `terms_digest` (both set or both null) and `decision_context`, a permit-decision-context-v2 block at the top level of the canonical payload, signed with RFC 8785 bytes like v9 and bound with request canonical v6. The block must be online, `record_purpose` `authorization`, name this Permit's binding key as its authority (`enclosing_permit`), and give a disposition that can lead to the signed decision (a reviewed allow keeps `review`); otherwise the binding is disproved (`PERMIT_DECISION_SCHEMA_INVALID`). A v10 that names a standing approval is held to the v8 rules. The verified Permit view gains `decision_context`: the v2 statement for v10, and "Online binding verified. Decision context was not recorded." for a v1–v9 binding without a block. An unknown binding version stays unsupported and is never read as v1.
- Add `keel-verify offline-observation <file>` and the claim `offline.observation.v1`, which reads keel-api's `keel.offline_observation.v1` record (alone, as keel-api's read view, or as `{observation, lease, entry}`): Keel's signature by the key the record names, and with the lease bundle and journal entry, the lease, the enforcer's signature, the entry digest, the holder proof, the tool pins and a replay of the lease's rules that needs no history. A record without its lease and entry is `insufficient_evidence`. Continuity, rate history and accounting are reported as requiring the journal export, the revocation status as current status unknown, and execution as not checked. `--text` prints the offline view: the Decision line ends "Signed by site enforcer <id>", with the enforcer taken only from a lease that verified ("(ID not verified)" otherwise), then `Mode       Offline`, and Boundary lines stating that the record authorizes nothing online.
- `offline.lease.v1` resolves a `keel_custodied` grant that names Keel's key by keel-api's per-delegator record id (`keel.authority_edge.keel_custodied_key_id.v1`: sha256 of the RFC 8785 bytes of the key's public-key sha256, the project and the delegator, its type lowercased). The id is re-derived from each pinned Keel key active when the grant was signed, with the grant's own project and delegator; only a matching key is tried. Before this, keel-api's server-signed grants were `insufficient_evidence` (`OFFLINE_LEASE_GRANT_SIGNER_UNVERIFIED`). A grant naming a manifest key id, or another custody tier, is checked as before.
- `keel.offline_observation.v1` accepts one optional signed payload field, `decision_context`: a permit-decision-context-v2 block (keel-permit 743b6aa) with mode `offline`. It must pass the schema and match the record (enforcer, site, lease id, digest and epoch, disposition, reason, accounting from the charge, `recorded_at` = acceptance time, the site's time bounds or `unknown`), and with the lease, its issuer key, policy digest and anchor; otherwise the record is disproved (`OFFLINE_OBSERVATION_CONTEXT_INVALID`, `OFFLINE_OBSERVATION_CONTEXT_MISMATCH`). A valid block is shown on the Context lines and the epistemic `decision_context` reads `recorded`; a record without it stays "not recorded". Records without the field verify exactly as before.
- Bundle keel-permit's presentation registry v29 (`keel.presentation_registry.v29`, selector v26). It is v28 with one more block, `human_artifact_contract.decision_mode_presentation`, which now supplies the decision-mode wording: the Mode labels, "Attested by Keel" and the "Signed by site enforcer {enforcer_id}" template, "current status unknown", the decision-context statements, the offline results and the offline observation's Boundary lines. The file is checked against its pinned digest. Online text is unchanged, and v29 is read only for this block: which registry renders each Permit's title and profile does not change.
- The claim registry moves to `verifier-claims.v11`, which extends v10 by digest.
- Shared offline vectors live in `tests/vectors/offline/`, pinned by `digests.json`; binding v10 vectors in `tests/vectors/permit_binding_v10/` and offline observation vectors in `tests/vectors/offline_observation/`.
- No existing verdict changes. The experimental `inspection` command and the two budget ledger claims are unchanged; ledger `reserve` and `release` entries remain outside the signed replay.
- Refresh the release-pinned TSA CRL snapshots (scheduled refresh b32cf39). Earlier snapshots are kept unchanged.
- Release review fixes (offline). `offline.observation.v1`: the journal entry must name the verified lease; reversed site time bounds are malformed; a throttle is checked against the signed rate windows under one shared rate history, so a rule an earlier tighter or windowless rule always shadows is disproved; the Decision line names the enforcer only from an entry that verified under the verified lease ("(ID not verified)" otherwise), and the lease's enforcer stays on the Site line; an unverified record's Boundary keeps only "It authorizes nothing online.". Decision-record packs give a failure reason, not the acceptance wording, for an observation that does not verify. `offline.lease.v1` and `offline.accounting.v1`: a carve from the leased slice moves its signed remainder (`parent_remainder`), so a hold larger than what is left after the carve is disproved; a journal-home close (signed `:closed` marker) must follow every journal charge (`OFFLINE_ACCOUNTING_CHARGE_AFTER_CLOSE`); only a signed partition spend on the slice keyed as a close ends a hold; a pre-lease reservation's commit explains only a money spend of the same amount. `offline.journal.v1` counts rate history through an index instead of rescanning it for every entry. `keel-verify offline` loads the key manifest once and gives the lease and ledger checks the same snapshot; a manifest that cannot be loaded is an error, not a verdict. Claim registry v11 states what an observation's decision context does and does not establish.

## 3.49.1

- Refresh the release-pinned DigiCert CRL snapshots in the TSA trust bundle. Earlier snapshots are kept unchanged, and the refresh deadline moves from 2026-12-23 to 2026-12-30.

## 3.49.0

- Verify signed partition ledgers and label online decision context as an issuer statement.
- Fail export verification when a requested freshness challenge or sequence floor cannot be established.

## 3.48.0

- The command line's top line names a signed refusal or a non-allow
  decision, for example "VERIFIED (signed refusal: deny)", so a valid
  signature never reads as an authorized action.
- A decision-record pack no longer reports a standing approval as a
  satisfied approval when the signed decision is a deny, review or throttle.
- An MCP tool-call decision signed before the exact action was signed now
  reads "Authority not checkable: this permit predates the signed exact
  action" instead of an action mismatch. Pack pass/fail is unchanged.

## 3.47.0

### v9 decision records

- Verifies v9 signed decision records (allow, deny, review, throttle), signed
  refusal records (which grant no authority), signed dispatch attempts and
  payment probes, decision handoffs, and portable decision-record packs.
- A pack's grant check uses the signed decision's action, and a delegated
  grant edge may not carry a negative remaining depth.

## 3.46.0

### Human outcome labels: throttle, Keel-side failure and provider failure

Presentation only. No claim, verdict, trust decision, exit code or claim
registry entry changes.

- A signed `deny` whose reason is a rate-limit code (`budget.rate_limit_throttled`,
  `budget_guardrail_rate_throttled`, `rate_limited`) or whose
  `authorization_outcome` is `Throttle` is now labelled as a throttle: report
  title "AI Action Throttled", status "Throttled by rate limit before
  dispatch", and a summary that says it is a rate limit, not a policy denial.
  The codes come from keel-api `THROTTLE_REASON_CODES` and the per-project
  Permit rate limit (`permits.py`, `reason="rate_limited"`).
- A Keel-side failure (`permit.timestamp_unavailable`,
  `budget.evaluation_unavailable`, `budget.pricing_unavailable`,
  `pricing_not_configured`, or an `authorization_outcome`/decision of `error`
  or `held`) is labelled "Keel could not complete the decision", not "Denied".
  `authorization_outcome` is read when present and tolerated when absent. A
  decision other than allow, deny or review yields no schema-v1 human
  artifact, and never an "authorized" sentence.
- Provider receipt `failed` and `rolled_back` are no longer shown as
  "Provider rejected": they read "Provider accepted, then reported failure"
  and "Provider reported rollback", matching `provider_receipt_state_v1`
  (where `failed` and `rolled_back` follow acceptance).
- The text report's Finding now states review, throttle, Keel-side failure
  and other non-ALLOW/DENY decisions instead of omitting them. "⚠ VIOLATION"
  keeps its conditions: a throttle never raises it by itself.
- keel-permit's pinned artifacts are untouched. The new labels live in the
  verifier-owned `data/human_outcome_labels_v1.json`. The
  `keel.permit_human_artifact.v1` schema still fixes a denial artifact's
  title to "AI Action Denied" and its `lifecycle.status` enum, so the JSON
  artifact keeps `title` "AI Action Denied", `status` "denied" for a throttle
  or Keel-side failure, and `status` "provider_rejected" for `failed` and
  `rolled_back` (the raw state stays in `outcome.provider_state`). The
  distinction is carried by `state_label` and `summary.text`.
- `--json`: `artifact.permit` gains `reason` and, when signed,
  `authorization_outcome` (additive).
- Permit packages whose packaged human view was rendered by an earlier
  verifier for a throttle, Keel-side failure or failed/rolled-back provider
  receipt will now report a `state_label`/`summary.text` mismatch.

## 3.45.0

### Generate Text v2: exact model-call Permits without a certified adapter

- Vendor keel-permit 5c3b7e8 (keelapi/keel-permit#78) byte-for-byte through
  `scripts/sync_permit_to_x_artifacts.py`: selector registry v26, fact
  profiles v23, presentation registry v28, the
  `generate-text-exact-facts-v2` schema and its synthetic vectors. Every
  previously vendored artifact is byte-identical.
- An AI Permit-to-Generate Text (AI-PTGT) issued under selector v26 binds the
  provider, model and managed adapter, and needs no adapter certification. A
  model call's body is final only at the gateway's pre-dispatch seal, so the
  v2 fact profile declares `material_request_source:
  sealed_final_request_hash`. For such a profile, `permit.material_request.v1`
  is supported when the signed decision carries a `final_request_hash` and
  every supplied dispatch digest equals it, disproved when one differs
  (`PERMIT_MATERIAL_REQUEST_MISMATCH`), and `insufficient_evidence` when the
  Permit was never sealed (`PERMIT_MATERIAL_REQUEST_NOT_SEALED`). Profiles
  without the field are judged exactly as before. A v2 fact set that carries a
  `certification_id`, a request digest or a raw prompt fails the schema.
- `permit.generate_text_exact_request.v1` still names only Generate Text v1.
  Declared on a v2 Permit, it is disproved
  (`GENERATE_TEXT_EXACT_REQUEST_MISMATCH`).
- Version consumers: the exact-Permit pin allowlist admits selector v26 and
  fact profiles v23; presentation v28 is selector-exclusive to v26 (a Permit
  issued under selector v1-v25 never reaches it and resolves exactly as
  before), and the evidence-contract renderer uses v28 only for selector v26;
  the work-chain selector and fact-profile ranges extend to v26/v23.
- The release workflow pins the qualification corpus to keel-permit 5c3b7e8, the merged keelapi/keel-permit#78.

## 3.44.0 (2026-12-09)

### Voice-session attestations: schema v4

- Voice-session attestations at schema v4 (`artifact_version` `1.3.0`) now
  verify. Keel has issued this version since 2026-07-18; 3.43.1 and earlier
  report `artifact_schema` and `chain_integrity` as "unsupported voice-session
  attestation schema/version" for every such artifact.
- Schema v4 is the v3 hash-only format with erasable identity. The verifier
  applies every v3 rule and also requires, failing closed:
  - `session_metadata.evidence_subject_ref` present, either `null` or a
    non-empty string;
  - every permit in `permits` to carry `custom_metadata_hash` (`null` or
    `sha256:<64 lowercase hex>`) and no `custom_metadata`;
  - a chain entry with `voice_wire_event_hash` to also carry
    `voice_verified_key_id`, and the reverse; the hash must be
    `sha256:<64 lowercase hex>` and the key id a non-empty string. Both fields
    are optional and are covered by the entry's `content_hash`.
- Signature, chain hashing, policy snapshot hash and RFC 3161 checks are the
  same as for v3. Schema v1 and v3 artifacts verify exactly as before. Any
  other `schema_version`, or a v4 artifact whose `artifact_version` is not
  `1.3.0`, still fails `artifact_schema`.
- New sample `sample/voice_session_export_v4.json`, built by Keel's own
  attestation assembly code with a synthetic signing key and a real DigiCert
  RFC 3161 receipt. It verifies with `--self-attested --no-tsa`, or with
  `--public-key ed25519:AcCEzXimxmLlid18yOj1yxHBsFwvCDuavPwrIybTufo=` including
  the timestamp check. Default trust rejects it.

## 3.43.1 (2026-12-08)

### TSA trust

- Refreshed the release-pinned DigiCert CRL snapshots (Assured ID Root CA,
  Trusted Root G4 and the Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1).
  Earlier snapshots stay in the bundle, so older timestamps keep verifying.
  The bundle's CRL refresh deadline moves from 2026-12-16T16:40:26Z to
  2026-12-23T16:40:26Z.

## 3.43.0 (2026-12-04)

### Live-capable v2 exact contracts (candidate, not published)

- Vendors keel-permit 8e4a845 (candidate, unreleased) byte-for-byte through
  `scripts/sync_permit_to_x_artifacts.py`: selector registry v25 (v24 with 54
  v1 selectors replaced in place by v2), fact profiles v22 (every v21 profile
  unchanged plus 54 v2 profiles), consequence registry v14, presentation
  registry v27 (v26 plus 53 v2 profiles), review document templates v4, the
  11 `<family>-exact-facts-v2` schemas and the synthetic
  `live-environment-v2` fact vectors. Every previously vendored artifact is
  byte-identical.
- Exact Permits issued under selector v25 / fact profiles v22 now verify,
  with embedded or compact contract pins. A v2 fact set records the provider
  environment and admits `provider_live` beside the v1 sandbox value. The
  Goal 3A, Stripe payout-account change, commerce, procurement/AP,
  collections, insurance claims, Wave 5, coding workspace, release,
  identity/security and ERP/CRM checks accept a v2 fact set only in one of two
  shapes: live (`provider_live` with the non-demo flag values, for example
  `target_is_dedicated_demo: false`, `record_is_synthetic: false`,
  `stripe_livemode: true`) or sandbox (every v1 value). A live fact set that
  claims a demo target, or a v2 version on an action without a v2 contract,
  is `disproved`. A live collections notice, insurance claim decision or
  insurance claim notice must name an ISO 3166 jurisdiction (`US`, `US-CA`)
  and a live HubSpot portal must be `STANDARD`; a sandbox fact set keeps
  `DEMO-NOT-A-REAL-JURISDICTION` and `DEVELOPER_TEST`. Amounts, value
  conservation, allowlists and every other
  check are unchanged, and v2 facts keep the five-minute signed preflight
  window.
- v1 facts are adjudicated exactly as before: a v1 fact set naming
  `provider_live` still does not verify.
- Presentation: a Permit issued under selector v25 resolves its title through
  presentation registry v27 (for example "AI Permit-to-Transfer", AI-PTT, for
  `keel.action.stripe_connect_transfer_send.v2`). v27 is selector-exclusive:
  Permits issued under selector v1-v24 resolve to the same registry, digest
  and title as in 3.42.0. The v22 cross-history aliases keep resolving through
  presentation registry v24 under every selector. The v2 payout-account
  change has no presentation profile and takes v27's generic title.
- Review document templates v4 load like v3 (`REGISTRY_VERSION_V4`;
  `LATEST_REGISTRY_VERSION` now names v4). v4 replaces the seven tailored
  templates of live-capable semantics in place by their v2 retargets (r2); it
  applies to Permits issued under selector v25. The v1-v3 registries are
  unchanged and stay loadable.
- Keel records the environment the gateway's signed preflight reported. The
  verifier does not observe the provider account, and no v2 action has been
  exercised against a live provider by Keel's certification harness.
- The release workflow's qualification corpus is pinned to keel-permit
  8e4a845, which must be published before this candidate can be released.

## 3.42.0 (2026-12-02)

- Managed MCP Permits: adjudicate the signed tool classification basis
  (`keel.mcp_classification_basis.v1`, Permit constraints key
  `mcp_classification_basis_v1`). The report states who classified the tool
  (Keel's catalog, Keel with gateway facts, a customer admin's description, or
  unclassified), the tool definition "as last listed at" its time, what was taken
  on someone's word, how the project's unknown-tool setting applied, and that
  spend rules are not evaluated for tool calls. It never says Keel checked what
  a tool does. Strict per-artifact versioning: an unknown basis version makes
  the permit decision `unverifiable_scope`; a malformed v1 block is `disproved`.

## 3.41.0 (2026-12-01)

### TSA revocation checks cover every certificate in the chain

- Fixed: the issuer path used for TSA revocation checks could be cut short by
  a certificate carried inside the timestamp token. The certificates in an
  RFC 3161 token are not covered by its signature, and issuers were matched
  by name only, so an intermediate CA's revocation status could go unchecked
  while the receipt still reported `tsa_chain_validated`. OpenSSL path
  validation was not affected. The path is now built only from the
  release-pinned bundle certificates, each issuer is chosen by verifying the
  child certificate's signature with its key, and the path must end at a
  bundled root; otherwise the receipt is `not_validated` with
  `not_validated_release_pinned_chain_unresolved`. A CRL snapshot now counts
  for a certificate only when it is signed by that certificate's resolved
  issuer. Genuine DigiCert and GlobalSign receipts validate as before; reason
  codes and output fields are unchanged.
- CI now runs `scripts/check_tsa_trust_bundle_freshness.py --baseline`
  against the base branch's bundle, so a pull request cannot drop or rewrite a
  shipped CRL snapshot.
- `scripts/refresh_tsa_trust_bundle.py` writes snapshot files only after
  every check of the run has passed, so a failed refresh or import leaves no
  unlisted CRL files behind.

### Older timestamps keep verifying after a CRL refresh

- The TSA trust bundle now keeps every DigiCert and GlobalSign CRL snapshot it
  has shipped instead of only the newest one. Snapshots live under
  `keel_verifier/data/tsa_trust/<provider>/crl_history/<series>/<thisUpdate>.crl.pem`;
  each bundle entry records its `series` and `crl_number`.
- Selection is per receipt. A chain issuer is revocation-covered when any of
  its snapshots has `thisUpdate <= genTime < nextUpdate`. Every snapshot of
  that issuer, older or newer, is checked for a revocation entry with
  `revocationDate` or `invalidityDate` at or before `genTime`. A newer
  snapshot cannot hide an entry an older one carried, so a `certificateHold`
  at or before `genTime` still rejects the receipt even if it was later
  lifted.
- No covering snapshot still fails closed with
  `not_validated_revocation_snapshot_stale`. The one known gap is
  2026-09-16T21:36:52Z to 2026-09-17T23:47:20Z (DigiCert Assured ID Root CA
  CRL), which was never captured.
- 3.40.0 reported the genuine DigiCert receipt minted at
  2026-11-20T19:33:28Z as `invalid` (`not_validated_revocation_snapshot_stale`);
  it validates again. The bundle is backfilled with the 63 distinct CRL
  snapshots shipped since 2026-07-01, so receipts from older verifiers'
  windows validate without installing those verifiers.
- At load, every bundled CRL must verify against a vendored issuer
  certificate, in addition to its hash pin.
- `scripts/refresh_tsa_trust_bundle.py` appends snapshots and never removes
  or rewrites one; when nothing new is published it leaves the bundle
  untouched. `--import-crl` admits archived CRLs through the same
  signature check.
- `scripts/check_tsa_trust_bundle_freshness.py` judges each series by its
  newest snapshot and takes `--baseline` to prove a refresh only appended.
  The TSA maintenance workflow uses it.

## 3.40.0 (2026-12-01)

### Easier-to-read AI Permit report

- `keel-verify <file>` puts one blank line before every section (Decision,
  Change, Policy, Approval, Execution, Integrity, Boundary and the footer).
- The signed policy rule is shown in plain words: `When`, `Then`,
  `Approver` and `Requires`. Only rule shapes that translate exactly are
  rewritten: `allow`, `deny` and `require_human_review` with `eq`, `neq`,
  `in`, `not_in` and comparison conditions (one level of `all` or `any`),
  a project-owner review or a typed approver (user, organization role, team,
  approver group, email or service principal), a hardware security key, an
  identity-provider sign-in level, separation of duties and a decision
  timeout. Anything else is shown as indented JSON under `Rule text`, never
  guessed.
- New `--details`: adds the exact signed rule as indented JSON, every claim
  with its verdict, reason code and whether it is required, and untruncated
  principal identifiers. The checks, verdict and exit code are the same with
  or without it. `--json` is unchanged.

### Security-key approvals

- A counted security-key vote (`permit.review_key_vote.v1`) now reads
  `Hardware security key independently verified for this approval` (or
  `Approval signature verified · Hardware origin unproven`) in the text
  report, with `key-to-approver link attested by Keel`. 3.39.0 printed the
  generic `Transaction-bound signature independently verified` line for it.
  A review-sheet transaction signature keeps that line.
- An execution Permit shows Keel's dispatch-time check that the key was still
  active (`Security key still active at dispatch`).

### TSA trust

- Refreshed the release-pinned DigiCert CRL snapshots. The bundle's CRL
  refresh deadline moves from 2026-12-09T16:40:26Z to 2026-12-16T16:40:26Z.

## 3.39.0 (2026-11-30)

### Security-key proof for reviewed approvals

- A Permit whose review rule requires a security key now carries Keel's
  per-vote statement (`permit.review_key_vote.v1` in `scope_evidence`), signed
  with the Permit-binding key when the approver's WebAuthn step-up was
  redeemed, plus the raw tap and the key's registration evidence. The
  verifier checks the statement's signature and that it names this Permit,
  request, eligible approver, an active key and a time inside the review
  window; that the tap is exactly the one signed for that vote, its challenge
  recomputes from a commitment to these terms, its `clientDataJSON`, rpIdHash,
  UP, UV and ES256/EdDSA signature hold, and its relying party, origin and key
  are the ones Keel signed; and the key's registration attestation against the
  admission snapshot Keel signed.
- Verified votes count toward the credential quorum, once per approver however
  many keys or votes they bring, and set the hardware-key assurance when every
  counted approver's hardware origin verifies. The human artifact shows
  `Hardware security key independently verified for this approval`.
- A key whose tap verifies but whose hardware origin cannot be shown reads
  `Approval signature verified` and `Hardware origin unproven`; a rule that
  requires a hardware key stays incomplete (`ASSURANCE_REQUIRED`). A statement
  without its proof reads `Hardware-key proof not supplied`.
- Eligibility: when the signed rule names the eligible principal, the vote's
  approver must be that principal (checked independently). When it names a
  group, team or role, membership cannot be proven offline: the vote counts
  only if Keel's signed statement asserts this approver was eligible under
  exactly that group, and the result says `group eligibility attested by
  Keel`. Otherwise `KEY_VOTE_ELIGIBILITY_UNATTESTED`; a rule naming no
  eligible approver is `KEY_VOTE_ELIGIBILITY_UNKNOWN`.
- The vote's frozen requirement and review hashes are matched to the execution
  Permit's signed `mcp_review_resume_v1` citation whenever that Permit is
  supplied (native review parent and MCP review journey), failing with
  `KEY_VOTE_REQUIREMENT_MISMATCH` or `KEY_VOTE_REVIEW_MISMATCH`. On the
  approval Permit alone no independent value exists; the result lists that
  limit instead of skipping it silently.
- An execution Permit may carry Keel's separate dispatch-time record
  (`permit.review_key_dispatch_check.v1`) that each counted key was still
  active at dispatch; it is checked against the reviewed Permit's votes.

### Passkey step-up evidence

- New `keel-verify step-up-evidence FILE` for Keel's step-up evidence export
  (profile `keel.step_up_evidence.v1`). A JSON file with that profile is
  detected automatically. Nothing changes for any other input.
- For each step-up it reports three results. They are this verifier's own
  checks, not claim-registry ids:
  - `step_up.assertion.v1`: the challenge recomputes from the commitment;
    `clientDataJSON` is a `webauthn.get` over it from the recorded origin; the
    authenticator data names the recorded RP ID and carries UP and UV and the
    recorded counter; the ES256 or EdDSA signature verifies under the exported
    public key; the terms hash to `terms_digest` and name the standing-approval
    action that used the step-up.
  - `step_up.credential_status.v1`: Keel's credential status manifest is
    signed by a `permit_binding_signing` key that a signed Keel trust root
    pins. It records this key as the user's authority-capable credential,
    active when the step-up was verified, and its status at `computed_at`.
  - `step_up.credential_attestation.v1` (optional, `--require-attestation`):
    a packed `x5c` attestation of this credential and key for this RP, an
    AAGUID admitted exactly once in an admission snapshot that the signed
    manifest (or `--admission-snapshot-hash`) pins, and a certificate path to
    that entry's trust anchor. The attestation signature needs the
    registration `clientDataJSON`. Keel exports do not carry it, so on a Keel
    export this result stops at `insufficient_evidence`
    (`STEP_UP_ATTESTATION_SIGNATURE_UNCHECKED`) with every other check listed.
- The default verdict needs the first two. Every result lists what it does
  not establish: that a human read the terms, who held the key, that the
  endpoint was uncompromised, the identity-provider facts at the key's
  enrollment, revocation after the manifest's `computed_at`, how user
  verification was performed, that Keel redeemed the step-up once, and that
  the named action took effect.
- Test vector: `tests/fixtures/step_up/`, a byte-identical copy of a keel-api
  test export (see `SOURCE.md`).

## 3.38.1 (2026-11-30)

### Approval evidence

- A signed approval requirement that lists `keel_review` alongside another
  method (for example `okta_sso`) is met by either one. The Keel review
  transition is judged as the approval only when signed IdP or credential
  approvals have not already met the quorum. Before, a review-sheet approval
  under such a requirement failed with `REVIEW_TRANSITION_INELIGIBLE`. A
  missing quorum still fails with `APPROVAL_QUORUM_MISSING`, and an ineligible
  Keel approver still fails when it is the only approval.

## 3.38.0 (2026-11-29)

### High-assurance Permit evidence

- Verify approval eligibility according to the signed method. Approval names
  the Keel review transition, account operator key, validated SSO record or
  registered WebAuthn credential that supports it.

- Permit decision signatures must resolve to a trusted permit-binding key at issuance.
  The verifier rejects mismatched key IDs and keys outside their trusted signing window.

- A passkey-only Permit with a signed, nonzero approval requirement and missing signer eligibility now returns `INCOMPLETE / APPROVAL_REQUIREMENT_FORMAT` (exit 1). Version 3.37.1 accepted the member signature in this case. Historical passkey-only Permits without a signed requirement still verify the credential signature and report the quorum as unestablished.

### Stripe payout-account change exact action

- Vendor keel-permit `b137704c` (PR #70) byte-for-byte: selector registry v24
  (every v23 entry unchanged, plus `stripe.external_account.create`), fact
  profiles v21 (every v20 profile unchanged, plus
  `keel.facts.stripe_payout_account_change_exact.v1`), the
  `stripe-payout-account-change-exact-facts-v1` schema and its synthetic
  example. An exact Permit pack for a Stripe Connect payout-account change
  now verifies with embedded or compact contract pins, and its gateway
  snapshot must be fresh at authorization (the five-minute window used by
  the other signed-snapshot tools). It has no presentation profile and shows
  the generic "AI Permit" title.

### Presentation registry v26

- Vendor keel-permit `188540f0` (PR #71) byte-for-byte: presentation registry
  v26 and its schema (an acronym on every profile, `change_fields` with
  explicit stages, and the new `sip.r1` profile). Every other vendored file is
  unchanged from `b137704c`. The release qualification corpus is pinned to
  keel-permit `188540f0`.

## 3.37.1

This release must ship after 3.37.0. Every 3.37.0 behavior is unchanged
except two things below:

- the `permit.decision.v1` provider wire-body recompute, which runs only when
  the evidence carries a provider request body (`binding_request_body` or one
  of its aliases);
- the DigiCert revocation coverage window.

### Trust-material refresh

- Refresh the bundled DigiCert Assured ID Root CA and DigiCert Trusted Root
  G4 certificate-revocation lists after DigiCert's weekly reissue. Refresh
  their pinned hashes, the bundle hash, the coupled public-CA receipt fixture
  and the embedded release manifest. Each new CRL was accepted only after its
  signature verified against the vendored issuer certificate.
  - Assured ID Root CA: CRL number 0x0362 -> 0x0363; last_update
    2026-11-12T23:47:20Z -> 2026-11-19T23:47:20Z; next_update
    2026-12-03T23:47:20Z -> 2026-12-10T23:47:20Z.
  - Trusted Root G4: CRL number 0x030B -> 0x030C; last_update
    2026-11-13T17:42:35Z -> 2026-11-20T17:42:35Z; next_update
    2026-12-04T17:42:35Z -> 2026-12-11T17:42:35Z.
- No certificate was newly revoked. The Trusted G4 TimeStamping RSA4096
  SHA256 2025 CA1 CRL (0x52, next_update 2026-12-09T16:40:26Z) and all three
  GlobalSign CRLs (next_update 2027-01-15T00:00:00Z) are unchanged.
- New DigiCert coverage window: 2026-11-20T17:42:35Z to 2026-12-09T16:40:26Z
  (3.36.0 and 3.37.0: 2026-11-18T16:40:26Z to 2026-12-03T23:47:20Z). The
  earliest bundled next_update moves from 2026-12-03T23:47:20Z to
  2026-12-09T16:40:26Z.
- Stranded window: a DigiCert timestamp with genTime from
  2026-11-18T16:40:26Z to before 2026-11-20T17:42:35Z verifies under 3.37.0
  but is reported `not_validated_revocation_snapshot_stale` under 3.37.1. Use
  the published 3.37.0 for evidence in that window. The two windows overlap,
  so no DigiCert genTime from 2026-11-18T16:40:26Z to 2026-12-09T16:40:26Z is
  left uncovered by both releases. GlobalSign coverage is unchanged.

### Request canonicalization v6

- The Keel Issuer binds the provider request body of every newly issued
  v5-v8 Permit with request canonicalization **v6**: RFC 8785 JCS after
  removing volatile and credential keys (`request_id`, `timestamp`,
  `idempotency_key`, `authorization`, `api_key`, ...) from the top level of
  the body only. Nested content, such as MCP tool arguments, tool and
  response schemas and message parts, is bound verbatim. Permits first bound
  before v6 keep **v5**, which removes those keys at every depth.
- 3.37.0 implemented only v5, so it disproved genuine v6 evidence whose body
  had such a key below the top level
  (`permit.binding.<version>.wire_body_hash_mismatch`), and for v7 and v8 it
  disproved any evidence declaring `binding_request_canonical_version: "v6"`
  (`permit.binding.<version>.request_canonical_version_mismatch`). Both now
  verify. The v6 bytes are byte-identical to the Issuer's
  (`canonical_provider_wire_body(..., binding_request_canonical_version="v6")`).
- The signed binding payload does not carry the request canonical version.
  For v5-v8 the verifier uses the unsigned evidence field
  `binding_request_canonical_version`: `v5` or `v6`; absent or blank means
  `v5`, as the Issuer reads a Permit that records none. For v1-v4 the signed
  binding version still fixes v1 and the field is ignored, as before.
- A v6 match proves the body below the top level is exactly what was bound,
  whichever canonicalizer the Issuer used. A v5 match proves less: values
  under volatile or credential keys below the top level are not bound, and
  an unsigned `v5` can be declared for a v6-bound Permit. When a v5 match
  leaves such paths, the supported verdict now names them in
  `does_not_establish`. The verdict is the same as 3.37.0's.

### MCP `idempotency_key` tool argument (v1 and v5)

- For an MCP dispatch the Issuer keeps `params.arguments.idempotency_key` of
  a `tools/call` body in the v1 and v5 bytes: it is a registered tool
  argument, not Keel metadata. 3.37.0 stripped it for every provider, so it
  disproved genuine v1- or v5-bound MCP evidence carrying that argument. The
  verifier now keeps exactly that path when the signed
  `canonical_payload.provider` is `mcp`, as the Issuer does. Every other
  volatile or credential key is still stripped, and v6 is unaffected (it
  never strips below the top level).

### Compatibility

- **[can reject previously accepted artifacts]** For a v5 or v6 binding,
  a declared `binding_request_canonical_version` other than `v5` or `v6`
  (after trimming whitespace) is now disproved with
  `permit.binding.<version>.request_canonical_version_mismatch`. 3.37.0
  ignored it and recomputed with v5. The Issuer never emits such a value.
- For a v7 or v8 binding, the same reason code's message now names the
  declared value and the accepted versions.
- A supported `permit.decision.v1` whose wire body matched under v5 with
  volatile or credential keys below the top level gains one
  `does_not_establish` entry.
- A DigiCert TSA timestamp's validation follows the new coverage window
  (Trust-material refresh, above).
- Every other `--json` output is byte-identical to 3.37.0's, apart from the
  verifier version.

## 3.37.0

This release must ship after 3.36.0. Every 3.36.0 behavior is unchanged
except for native action packs, below. The native checks run only when a
signed export declares `keel.native_action_pack.v1`.

### Trust material

- Unchanged from 3.36.0. The bundled TSA trust bundle, CRL snapshots and
  public-CA receipt fixtures are byte-identical to 3.36.0's.
- The DigiCert coverage window is therefore the same as 3.36.0's: from
  2026-11-18T16:40:26Z to 2026-12-03T23:47:20Z. No timestamp is stranded
  between 3.36.0 and 3.37.0.

### Native action packs

- New `keel-verify native-action-pack PACK` (a zip or a directory holding
  `export.json`, `manifest.json` and `key_manifest.json`). A zip whose
  `manifest.json` declares `export_type: native_action` is detected
  automatically. The pack's signed `key_manifest.json` is the default key
  manifest; its signer is pinned by the bundled trust root or by
  `--trust-root`.
- When an integrity-verified `export.json` declares
  `keel.native_action_pack.v1`, `export` (default, `--json` and `--raw`)
  also adjudicates the wrapped signed Permit decision (`permit.decision.v1`)
  and the native action checks:
  - `native_action` and `native_decision_inputs_v1` are present together,
    and their unsigned record copies equal the signed originals;
  - the canonical action has exactly the `keel.canonical_action/v1` key set
    at every level, with no float, no unsafe integer, no null except
    `workflow_binding`, and a lifetime of at most 24 hours;
  - `sha256(JCS(canonical_action))` equals both stored
    `action_binding_hash` values;
  - the canonical action's project, principal and installation equal the
    signed Permit's and the decision inputs';
  - the exact review v2 object (`keel.exact_request_review.v2`) has its full
    key set and binds to the approval, the action, the Permit and the
    decision inputs' condition semantics;
  - an approval, when present, is an object, also in a pack with no review;
  - the review decision names its attestation, and the approval names the
    same one;
  - there is at most one `native.action.dispatch_started` and at most one
    `native.action.upstream_result`, each bound to the action, in chain
    order (an `outcome_unknown` result may stand alone);
  - `dispatch_started` names the execution Permit's final-request hash,
    equal to the signed decision's when the pack is that Permit's;
  - a requested claim at evidence level E or F (`--request-level`) is not
    supported. A native pack never supports more than level D.
- The result is reported under `artifact.native_action` (verdict, reason
  code, action id, binding hash, state, level ceiling, and what it does not
  establish: provider execution, external state change, exclusive
  mediation). It is not yet expressed as registered claim ids.

### Compatibility

- Every artifact that is not a `keel.native_action_pack.v1` export produces
  byte-identical `--json` output and the same exit code as 3.36.0.
- **[can reject previously accepted artifacts: native packs only]** 3.36.0
  and earlier accepted a native action pack on export integrity alone; such
  a pack can now fail.
- A zip whose `manifest.json` declares `export_type: native_action` is now
  routed to `native-action-pack` when it is the first positional argument
  (the 3.32.1 routing rule). 3.36.0 passed it to the legacy parser, which
  exits 2 with a usage error.

## 3.36.0

This release must ship after 3.35.0. Every 3.35.0 behavior is unchanged
except the DigiCert revocation coverage window below.

### Trust-material refresh

- Refresh the bundled DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1
  certificate-revocation list after DigiCert's weekly reissue, with its pinned
  hash, the bundle hash, the coupled public-CA receipt fixture and the
  embedded release manifest. CRL number 0x51 -> 0x52; last_update
  2026-11-11T16:40:26Z -> 2026-11-18T16:40:26Z; next_update
  2026-12-02T16:40:26Z -> 2026-12-09T16:40:26Z.
- No certificate was newly revoked. The other two DigiCert CRLs and all three
  GlobalSign CRLs are unchanged.
- New DigiCert coverage window: 2026-11-18T16:40:26Z to 2026-12-03T23:47:20Z
  (3.32.1 through 3.35.0: 2026-11-13T17:42:35Z to 2026-12-02T16:40:26Z).
- Stranded window: a DigiCert timestamp with genTime from
  2026-11-13T17:42:35Z to before 2026-11-18T16:40:26Z verifies under 3.35.0
  but is reported `not_validated_revocation_snapshot_stale` under 3.36.0. Use
  the published 3.35.0 for evidence in that window.

### Permit presentation registry v25 (Aidbox titles)

- Bundle keel-permit presentation registry v25 and its schema (keel-permit
  `fcf1176`). v25 keeps every v24 profile unchanged and adds titles for the
  three synthetic Aidbox semantics of semantic selector registry v23:
  `AI Permit-to-Update-Patient-Mailing-Address` (`AI-PTUPMA`),
  `AI Permit-to-Reschedule-Appointment` (`AI-PTRA`) and
  `AI Permit-to-Release-Records` (`AI-PTRR`).
- A Permit binding names a presentation profile, not a presentation registry.
  v25 is reached only by a selector-v23 Permit whose binding names one of
  these three profile ids, which v24 does not have. Every profile v24 names
  keeps resolving through v24, with the same registry version, digest and
  title.
- Aidbox Permits issued so far carry no presentation profile id. They keep
  the generic `AI Permit` title and report presentation registry v24.
- v24 stays the canonical identity registry
  (`load_permit_presentation_registry()` still returns v24) and stays
  byte-identical.

### Review document templates v2 and v3

- Bundle keel-permit review document templates v2 and v3 and their schemas
  (`keel_verifier/data/permit_to_x/review_document_templates/`, byte-identical
  to keel-permit `fcf1176`). v2 keeps the v1 template and adds a generic rule
  set for semantics with no tailored template. v3 keeps v2's generic rules and
  adds tailored templates for 15 more types, including AI Permit-to-Pay and
  the Aidbox records release. v2 pins presentation registry v24; v3 pins v25.
  v1 is unchanged.
- `keel_verifier.review_document_templates` takes an optional `version`
  (`keel.review_document_templates.v1`, `.v2` or `.v3`) on every function. The
  default stays v1, so existing callers get the same registry, digest and
  templates. `REGISTRY_VERSIONS` lists the bundled versions and
  `LATEST_REGISTRY_VERSION` names v3. An unknown version raises `KeyError`.
- Add `review_document_templates_file_sha256(version)`.
- The verifier does not apply the generic rules or build review documents.
  Templates stay presentation: verdicts, claims, cryptographic checks and exit
  codes are unchanged.

## 3.35.0

### Review document templates v1

This release must ship after 3.34.0. Every 3.34.0 behavior is unchanged.
The TSA trust bundle and CRLs are the same as 3.34.0; a CRL-only release
follows once DigiCert reissues its CRLs.


- Bundle keel-permit review document templates v1 and their schema
  (`keel_verifier/data/permit_to_x/review_document_templates/`, byte-identical
  to keel-permit `dba8832`). A template names, for one trusted Permit
  semantic, the facts a reviewer reads before deciding a held request: each
  field's source, provenance, whether it is essential, and its value labels
  or salted commitment. v1 defines one template,
  `identity_group_access_grant.review.r1`, for adding a person to an Okta
  group.
- Add `keel_verifier.review_document_templates`, which loads the bundled
  registry and returns a template by `template_id` together with the
  registry's RFC 8785 digest and file SHA-256. An unknown `template_id` raises
  `KeyError`; nothing is guessed.
- The templates are presentation: no verifier module imports the loader, and
  verdicts, claims, cryptographic checks and exit codes are unchanged. Trust
  material (CRLs, roots) is unchanged.

## 3.34.0

### Synthetic Aidbox FHIR exact administration actions

This release vendors keel-permit `8016036f` (PR #65) and must ship after
3.33.0. Every 3.33.0 behavior is unchanged.

- Vendors semantic selector registry v23, fact profile registry v20 (each
  with its schema), and `schemas/aidbox-fhir-exact-facts-v1.schema.json`,
  byte-identical to keel-permit. v23 keeps all 104 v22 entries and v20 keeps
  all 103 v19 profiles and the disclosure contract. Each adds exactly three
  exact actions: `healthcare.patient.mailing_address.update`,
  `healthcare.appointment.reschedule` and `healthcare.records.release`
  (connector `aidbox-fhir`, `provider_sandbox`, synthetic records only). The
  synthetic schema examples ship as
  `permit_to_x/test_vectors/fact_profiles/aidbox-v1.json`. Every historical
  artifact is byte-for-byte unchanged.
- Exact Permit packs (`keel.permit_exact/v2`–`v4`) accept selector v23 and
  fact profiles v20 as embedded or compact contract pins.
- The three actions use `keel.commerce_regulated_exact_facts.v1` facts, and
  their commerce/regulated invariants are now enforced. Beyond the schema,
  `permit.type.v1` is `disproved`
  (`PERMIT_COMMERCE_REGULATED_INVARIANT_INVALID`) when the signed preflight
  snapshot expires after `verification_expires_at` or, for a release, after
  `disclosure_expires_at`, or when a reschedule targets the slot it frees.
  The existing preflight freshness rule (`PERMIT_PREFLIGHT_WINDOW_INVALID`)
  applies unchanged.
- These Permits establish the exact authorization only. Dispatch, provider
  outcome and other requested claims still need their own evidence. A
  records-release Permit does not prove a document transfer, and the
  verifier establishes no identity proofing, consent, clinical suitability
  or compliance. Unimplemented requested claims stay `unverifiable_scope`.
- Presentation: bindings issued under selector v23 resolve, and preserved
  entries keep their presentation registry v24 titles. No Aidbox presentation
  profile exists, so these Permits show the generic "AI Permit" title.
- Work v2 resolves selector v23 and fact profiles v20. No Aidbox Work
  journey is claimed.
- The release qualification corpus is pinned to keel-permit `8016036f`. The
  released contract checkout stays `v1.24.0`, and `permit_spec_version`
  stays `1.24.0`.

## 3.33.0

### Standing-approval coverage and permit binding v8

This release ships before keel-api emits standing-approval coverage
(earned-autonomy spec v4, piece V; contract invariant 10).

- A permit decision whose signed reason is
  `platform_safety_floor.standing_approval_covered` (any binding version)
  verifies as before and is reported as "pre-approved by standing approval
  `<id>` v`<n>`; no per-action review". It is never described as
  human-reviewed: `permit.decision.v1` adds "that a human reviewed this
  individual action" and related limits to `does_not_establish`.
- New permit binding version `v8`: the `v7` payload plus
  `standing_approval_version_id` (UUID) and `terms_digest`
  (`sha256:<64 hex>`), RFC 8785 canonical bytes. A `v8` decision must carry
  the covered reason and `allow`; otherwise it is `disproved`
  (`PERMIT_DECISION_SCHEMA_INVALID`).
- The receipt block `permit_receipt.standing_approval` is validated when
  present (absent or `null` is fine). A malformed block, a block on a permit
  whose signed reason is not covered, a signed `issued_at` outside the
  approval's `[authorized_at, expires_at)`, or on `v8` a version id or terms
  digest that differs from the signed value makes `permit.decision.v1`
  `disproved` with `STANDING_APPROVAL_RECEIPT_INVALID`,
  `STANDING_APPROVAL_RECEIPT_UNSIGNED_COVERAGE` or
  `STANDING_APPROVAL_RECEIPT_MISMATCH`.
- `--report` and the human Permit artifact add an admin-review line and
  sentence for covered permits, and `artifact.permit.standing_approval`
  projects the signed and receipt-reported values separately.
- `v8` is accepted wherever `v7` is (authority chain, co-signature quorum,
  permit-v2 slot canonicalization), except Work packs: standing approvals
  never cover Work, so Work roots and children still require `v7`.
- Pinned semantics `keel.permit.decision.v1` now advertises `v8` and the
  standing-approval rule (new hash
  `sha256:8a2b6795606defc1c3f2798bc27ae79d9fd619a529893cde24de4a92bdb8a5a6`);
  the 3.32.1 artifact stays bundled under its hash.
- `semantics/permit/human_summary_v1.json` stays byte-identical to keel-permit's
  canonical artifact; the covered-permit sentence is defined by the verifier.
- Permits without the covered reason, and receipts without the block, verify
  and report exactly as in 3.32.1.

## 3.32.1

### Command-line routing

- `keel-verify` now routes on the first positional argument, so flags can
  come before the file (keelapi/keel-verifier#125). In 3.31.0 and 3.32.0 a
  self-attesting evidence bundle, `.keelpermit` package or work-chain pack
  was detected only as the first argument; `keel-verify --json BUNDLE.json`
  fell through to the legacy checkpoint verifier and failed, and
  `keel-verify --json export BUNDLE.json` failed with a usage error. Both now
  verify the bundle, and `keel-verify export WORK_CHAIN.json` verifies a
  work-chain pack.
- `export` given a work-chain pack refuses the flags the pack verifier can't
  honor (`--walk-events`, `--verify-closure`, `--raw`, `--allow-unsigned`,
  `--expected-public-key`/`--public-key`, `--self-attested`,
  `--key-manifest-url`) with exit 2 instead of ignoring them, and refuses
  `--trust-root` together with `--key-manifest`.
- Verdicts, claims and cryptographic checks are unchanged. Commands that put
  the subcommand or file first behave as before.

### Trust-material refresh

- Refresh the three bundled DigiCert certificate-revocation lists (Trusted G4
  TimeStamping RSA4096 SHA256 2025 CA1, Trusted Root G4, Assured ID Root CA)
  and their pinned hashes, and refresh the coupled public-CA timestamp
  receipt fixture. No certificate was newly revoked. GlobalSign CRLs are
  unchanged.
- A TSA timestamp is validated only when every CRL in its chain covers its
  genTime. Each release therefore covers a moving window of DigiCert
  timestamps:
  - 3.30.1, 3.31.0 and 3.32.0: 2026-11-06T17:42:35Z to 2026-11-25T16:40:26Z.
  - 3.32.1: 2026-11-13T17:42:35Z to 2026-12-02T16:40:26Z.

  Outside its window a release reports the DigiCert timestamp as
  `not_validated_revocation_snapshot_stale`. A DigiCert timestamp from
  2026-11-06T17:42:35Z to before 2026-11-13T17:42:35Z verifies under 3.32.0
  but is reported `not_validated_revocation_snapshot_stale` under 3.32.1; use
  the published 3.32.0 to verify evidence in that window. GlobalSign coverage
  is unchanged (2026-10-07T00:00:00Z to 2027-01-15T00:00:00Z).
- The seven-day release freshness gate requires the next refresh before
  2026-11-25T16:40:26Z.
- Existing trust roots, verifier adjudication logic, historical semantics,
  and freshness requirements are unchanged.

## 3.32.0

### Permit presentation registry v24 (AI-PT acronyms)

- Vendor keel-permit presentation registry v24 and its schema
  (keel-permit `f0af322`). v24 supersedes v23: same rule, with the `AI-PT`
  prefix v22 used instead of `AI-P2` (for example
  `AI Permit-to-Grant-Group-Access` is `AI-PTGGA`). Titles, definitions,
  leading fields and evidence sections are unchanged from v22 and v23.
- v24 is the current canonical identity registry. Permits issued under
  semantic selector registry v22 resolve through it and report
  `keel.presentation_registry.v24`.
- The three v22 cross-history identity aliases read `AI-PTW`, `AI-PTP` and
  `AI-PTT` again, the values v22 published, instead of 3.31.0's `AI-P2W`,
  `AI-P2P` and `AI-P2T`. No other historical Permit changes registry.
- v23 stays vendored and byte-identical; no Permit resolves through it.
- Presentation stays non-authorizing: verdicts, claims, cryptographic checks
  and exit codes are unchanged. Trust material (CRLs, roots) is unchanged
  from 3.31.0.

## 3.31.0

### Permit presentation registry v23

- Vendor keel-permit presentation registry v23 and its schema, plus the v22
  and v23 entries the sync script was missing. v23 gives every canonical
  `AI Permit-to-…` title an explicit `AI-P2` acronym (for example
  `AI Permit-to-Grant-Group-Access` is `AI-P2GGA`). Titles, definitions,
  leading fields and evidence sections are unchanged from v22.
- v23 is the current canonical identity registry. Permits issued under
  semantic selector registry v22 resolve through it and report
  `keel.presentation_registry.v23`.
- The three profiles v22 published as cross-history identity aliases (Work,
  Pay, Transfer) now resolve through v23, so their acronyms read `AI-P2W`,
  `AI-P2P` and `AI-P2T` instead of `AI-PTW`, `AI-PTP` and `AI-PTT`. No
  other historical Permit changes registry: older records keep the
  presentation registry they resolved under.
- Presentation stays non-authorizing: verdicts, claims, cryptographic checks
  and exit codes are unchanged.

## 3.30.1

### Trust-material refresh

- Refresh the three bundled DigiCert certificate-revocation lists (Trusted G4
  TimeStamping RSA4096 SHA256 2025 CA1, Trusted Root G4, Assured ID Root CA)
  and their pinned hashes, and refresh the coupled public-CA timestamp
  receipt fixture. No certificate was newly revoked. GlobalSign CRLs are
  unchanged.
- A TSA timestamp is validated only when every CRL in its chain covers its
  genTime. Each release therefore covers a moving window of DigiCert
  timestamps:
  - 3.29.0, 3.29.1 and 3.30.0: 2026-10-30T17:42:35Z to 2026-11-18T16:40:26Z.
  - 3.30.1: 2026-11-06T17:42:35Z to 2026-11-25T16:40:26Z.

  Outside its window a release reports the DigiCert timestamp as
  `not_validated_revocation_snapshot_stale`. A DigiCert timestamp from
  2026-10-30T17:42:35Z to before 2026-11-06T17:42:35Z still validates with
  3.30.0. GlobalSign coverage is unchanged (2026-10-07T00:00:00Z to
  2027-01-15T00:00:00Z).
- The seven-day release freshness gate requires the next refresh before
  2026-11-18T16:40:26Z.
- Existing trust roots, verifier adjudication logic, historical semantics,
  and freshness requirements are unchanged.

### Release integrity

- Assign the refreshed bundle the new 3.30.1 release identity. Publication
  still requires the tagged release workflow and verification of the
  published wheel against its signed release artifacts.

## 3.30.0

This release contains three security fixes from #119. Each one makes a
verdict stricter, so some artifacts that verified under 3.29.1 now fail.
Changes that can do this are marked **[can reject previously accepted
artifacts]**.

### Security: exact Permit final state comes from signed authority

- The verified summary of a `permit.exact.v2` artifact used to copy
  `decision` and `status` from the producer's unsigned `decision_state`. It
  now takes them from the signed Permit decision
  (`permit_decision.canonical_payload`), or from a review transition that
  verifies and is linked to that Permit.
- **[can reject previously accepted artifacts]** Every exact claim is
  `disproved` with `PERMIT_EXACT_FINAL_STATE_MISMATCH` when
  `decision_state.decision` differs from the signed decision (or from the
  verified transition's `to_decision`), when the signed payload's
  `permit_id` or `project_id` differ from the artifact's, or when
  `review_transition.status` is neither `present` nor `not_present`.
- **[can reject previously accepted artifacts]** A `present` review
  transition must verify and be linked to the signed Permit: same
  `permit_id` and `project_id`, `from_decision` equal to the signed decision,
  and `to_decision` / `to_status` equal to `decision_state`. Otherwise every
  exact claim fails with `PERMIT_EXACT_REVIEW_TRANSITION_UNSUPPORTED`.
- **[can reject previously accepted artifacts]** `permit.type.v1`,
  `permit.exact_target.v1` and `permit.material_request.v1` are always
  adjudicated, even when `declared_claims` leaves them out. A producer can
  no longer skip these baseline checks. Dispatch and provider claims are
  still optional.
- The summary's `status` is `null` when there is no verified transition,
  because the signed decision carries no lifecycle status. Before, it echoed
  the producer's label.

### Security: approval lifecycle is enforced before dispatch

- **[can reject previously accepted artifacts]** The signed event type fixes
  the only final state a review transition can reach. Every transition must
  start from `challenge` / `awaiting_attestation`.
  - Only the released approval, `permit.challenge_approved`, can reach
    `allow` / `attested`.
  - The four released non-approval outcomes verify as a genuine **deny**:
    `permit.challenge_rejected`, `permit.challenge_approval_reservation_denied`
    and `permit.challenge_approval_authority_lapsed` reach `deny` /
    `evaluated`, and `permit.challenge_expired` reaches `deny` / `expired`.
    With an authentic, linked denial, `permit.type.v1`,
    `permit.exact_target.v1` and `permit.material_request.v1` verify as they
    did in 3.29.1, and the verified summary reports `decision: deny` with the
    signed status.
  - Any other event type, or a target that does not match its event type,
    fails every exact claim with `PERMIT_EXACT_REVIEW_TRANSITION_UNSUPPORTED`.
    A denial event can never yield `allow`.
- A Permit whose signed review denied it is never dispatch authority. When
  such a pack carries a trusted dispatch instant, `permit.valid_at_dispatch.v1`
  is `disproved` with `PERMIT_REVIEW_DENIED_DISPATCH`. Without one it stays
  `insufficient_evidence`, as before.
- **[can reject previously accepted artifacts]** The signed `decision_at` of
  any review transition must be present and at or after the Permit's
  `issued_at`, otherwise `PERMIT_EXACT_REVIEW_TRANSITION_TIME_INVALID`
  (`disproved`).
- **[can reject previously accepted artifacts]** The review transition's
  binding key is now resolved only from the key manifest. It must be the
  single active entry for its `key_id` at the signed `decision_at`, and must
  not be revoked or compromised at that time. A missing or unparseable
  `decision_at` now fails.
- **[can reject previously accepted artifacts]** When the signed approval is
  later than the trusted dispatch instant, `permit.valid_at_dispatch.v1` is
  `disproved` with `PERMIT_APPROVAL_AFTER_DISPATCH`, and the certified-boundary
  claim fails with "signed approval occurred after dispatch".
- Approval packs with no dispatch evidence still verify.

### Security: voice-session attestations are anchored to independent trust

- 3.29.1 verified a voice-session attestation's issuer signature against the
  `public_key` embedded in the artifact, so a signature from any key passed.
  It also checked only the TSA receipt's MessageImprint.
- **[can reject previously accepted artifacts]** The issuer key is now
  resolved under purpose `export_signing` from `--public-key`,
  `--public-key-url`, or the cached or bundled trust manifest. A manifest key
  must be valid at the signed `issued_at` and must not be revoked or
  compromised. An embedded `public_key` must equal the trusted key; the
  `ed25519:`-prefixed and bare encodings of the same key compare equal.
- **[can reject previously accepted artifacts]** Each RFC 3161 receipt must
  pass full TSA authenticity validation: CMS signature, certificate chain,
  timestamping purpose, time, and the release-pinned revocation data. A
  missing `project_chain_head.content_hash` fails the timestamp check.
- `--self-attested` checks internal consistency only and the human report
  says `SELF-ATTESTED (UNTRUSTED)`. With `--no-tsa` the timestamp check shows
  `SKIP` and `tsa_verified` is `null`, not `true`.
- Python API: `verify_attestation_artifact()` accepts `public_key`,
  `public_key_url`, `key_manifest` and `self_attested`, and with none of them
  uses the cached or bundled trust manifest. Its result adds `self_attested`,
  `trust_source`, `public_key`, `key_id` and `tsa_trust`.
- The synthetic samples in `sample/voice_session_export*.json` are signed by
  a test key with synthetic timestamps. Normal verification rejects them; the
  README now runs them with `--self-attested --no-tsa`.

### Dependencies

- `securesystemslib` 1.5.0 to 1.5.1 in `pyproject.toml` and
  `requirements.txt`. PyPI yanked 1.5.0 because it breaks sigstore-python when
  installed next to cryptography older than 48
  (secure-systems-lab/securesystemslib#1203). 1.5.1 only adds an import
  fallback for that case. keel-verifier does not import securesystemslib
  directly; it reaches it through `tuf` and `sigstore`, and with the pinned
  cryptography 50.0.1 those code paths are unchanged.

### CI and release workflow

- Every `uses:` in `.github/workflows/` is pinned to the full commit SHA its
  tag pointed to, with the tag in a trailing comment. Behavior is unchanged;
  a moved tag can no longer change what runs.

  | Action | Ref | Commit |
  | --- | --- | --- |
  | `actions/checkout` | `v6` (v6.1.0) | `d23441a48e516b6c34aea4fa41551a30e30af803` |
  | `actions/checkout` | `v4` (v4.4.0) | `11d5960a326750d5838078e36cf38b85af677262` |
  | `actions/setup-python` | `v6` (v6.3.0) | `ece7cb06caefa5fff74198d8649806c4678c61a1` |
  | `actions/setup-python` | `v5` (v5.6.0) | `a26af69be951a213d495a4c3e4e4022e16d87065` |
  | `sigstore/cosign-installer` | `v3` (v3.9.1, annotated tag) | `398d4b0eeef1380460a10c8013a76f728fb906ac` |
  | `softprops/action-gh-release` | `v2` (v2.6.2) | `3bb12739c298aeb8a4eeaf626c5b8d85266b0e65` |
  | `pypa/gh-action-pypi-publish` | `release/v1` branch head (v1.14.3) | `7245906fb61fa33a13554f9d5fb856fe61758086` |

### Upgrade notes

- Exports, proof packs, and exact Permit packs with no review or with an
  approved review verify with the same verdicts as under 3.29.1. One
  exception: a pack whose `declared_claims` leaves out `permit.type.v1`,
  `permit.exact_target.v1` or `permit.material_request.v1` now has that claim
  adjudicated too, and reports it as `disproved` if its evidence fails, where
  3.29.1 left it out of the report. Artifacts signed with ad hoc or test keys,
  or carrying hand-edited `decision_state`, `declared_claims` or review
  transitions, can now fail as described above.
- Exact Permit packs whose review was rejected, expired, refused at
  reservation, or closed because the held authority lapsed verify as deny.
  Their exact-claim verdicts are the same as under 3.29.1.
- Voice-session attestations from staging, demo or local Keel instances need
  `--public-key` or `--public-key-url` for that instance (or
  `verify_attestation_artifact(..., key_manifest=...)`), or `--self-attested`
  for an integrity-only check. Use `--no-tsa` only when you accept an
  unverified timestamp.

## 3.29.1

### Security hardening

- The evidence-bundle signer check now refuses a trust-root entry that is
  revoked or compromised at the bundle's `generated_at`, the rule pinned
  Permit keys already follow. 3.29.0 matched the envelope's `public_key_id`
  in the trust root without checking that entry's status. The bundle reports
  `BUNDLE_SIGNER_UNTRUSTED` and the message names the key's status.
- No Keel production key is revoked or compromised, so production bundles
  verify unchanged. Bundles that carry a `public_key_id` are still matched
  without a validity-window check, and the legacy split-file export path is
  unchanged.

## 3.29.0

### Security: authenticate the evidence-bundle signer

- Self-attesting evidence bundles (`keel.evidence_bundle/v1` and `/v2`) are now
  authenticated against the trust root. Versions 3.4.0 through 3.28.2 verified
  the envelope signature against the bundle's own embedded `public_key` and
  never compared that key to a trusted one, so a bundle signed by any key
  could report as verified. Inner Permit-binding, review, closure, and
  checkpoint signatures were already resolved through the trust root and are
  unchanged.
- The envelope signer is resolved with purpose `export_signing` from the same
  sources as every other trust decision (`--expected-public-key`,
  `--key-manifest[-url]`, `--trust-root`, the cached manifest, then the bundled
  root). The embedded key must equal the resolved key:
  - `BUNDLE_SIGNER_UNTRUSTED` (`insufficient_evidence`, exit 1): no trusted
    key matches the envelope's `public_key_id`. The human report shows
    `UNTRUSTED SIGNER`.
  - `BUNDLE_SIGNER_KEY_MISMATCH` (`disproved`, exit 1): the key id names a
    trusted key but the embedded key differs.
- The rule applies to single-file `export` (structured, `--json`, `--raw`, and
  bare-path invocation), to the reviewed and execution bundles nested in
  `keel.mcp_review_journey/v1`, and to the checkpoint bundle wrapper.
- Reports now record the envelope's `trust_source`, so the human report's
  trust mode names the trust root that authenticated the bundle instead of
  `(not determined)`.
- `--self-attested` keeps the integrity-only check and labels it: the claim
  message, a warning diagnostic, and the human report state that the signer
  was not authenticated.

### Trust-material refresh

- Refresh the three bundled DigiCert certificate-revocation lists (Trusted G4
  TimeStamping RSA4096 SHA256 2025 CA1, Trusted Root G4, Assured ID Root CA)
  and their pinned hashes, and refresh the coupled public-CA timestamp
  receipt fixture.
- 3.29.0 validates DigiCert timestamps from 2026-10-30T17:42:35Z to
  2026-11-18T16:40:26Z. A DigiCert timestamp from before 2026-10-30T17:42:35Z
  still validates with 3.28.2 or 3.28.1. GlobalSign coverage is unchanged
  (2026-10-07T00:00:00Z to 2027-01-15T00:00:00Z).
- The seven-day release freshness gate requires the next refresh before
  2026-11-11T16:40:26Z.

### Upgrade notes

- This is a stricter verdict. Bundles produced by Keel production verify
  unchanged against the bundled root. Bundles from staging, demo, or local
  Keel instances, or signed with ad hoc keys, now need `--key-manifest` or
  `--trust-root` for that instance (or `--self-attested` for an
  integrity-only check).
- After an export-signing key rotation, run `keel-verify refresh-keys` or
  upgrade so the new key is in the trust root.
- Test fixtures that signed bundles with generated keys now pin those keys.
  The historical-compatibility corpus pins for `tests/test_self_attesting_bundle.py`
  and `tests/test_permit_exact.py` were updated accordingly; production
  public bundles were added under `tests/fixtures/production_bundles/` as
  must-pass cases.

## 3.28.2

### Trust-material refresh

- Refresh the bundled DigiCert Trusted Root G4 and DigiCert Assured ID Root
  CA certificate-revocation lists and their pinned hashes, and refresh the
  coupled public-CA timestamp receipt fixture. DigiCert has not reissued the
  Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1 CRL, so that snapshot is
  unchanged.
- A TSA timestamp is validated only when every CRL in its chain covers its
  genTime. Each release therefore covers a moving window of DigiCert
  timestamps:
  - 3.28.1: 2026-10-21T16:40:26Z to 2026-11-05T23:47:20Z.
  - 3.28.2: 2026-10-23T17:42:35Z to 2026-11-11T16:40:26Z.

  Outside its window a release reports the DigiCert timestamp as
  `not_validated_revocation_snapshot_stale`. A DigiCert timestamp from before
  2026-10-23T17:42:35Z still validates with 3.28.1. GlobalSign coverage is
  unchanged (2026-10-07T00:00:00Z to 2027-01-15T00:00:00Z).
- The 3.28.2 deadline is set by the unchanged DigiCert Trusted G4
  TimeStamping RSA4096 SHA256 2025 CA1 CRL. The unchanged seven-day release
  freshness gate requires the next refresh before 2026-11-04T16:40:26Z.
- Existing trust roots, verifier adjudication logic, historical semantics,
  and freshness requirements are unchanged.

### Release integrity

- Assign the refreshed bundle the new 3.28.2 release identity. Publication
  still requires the tagged release workflow and verification of the
  published wheel against its signed release artifacts.

## 3.28.1

### Trust-material refresh

- Refresh the three bundled DigiCert certificate-revocation lists and their
  pinned hashes, and refresh the coupled public-CA timestamp receipt fixture.
- A TSA timestamp is validated only when every CRL in its chain covers its
  genTime. Each release therefore covers a moving window of DigiCert
  timestamps:
  - 3.28.0: 2026-10-14T16:40:26Z to 2026-10-29T23:47:20Z.
  - 3.28.1: 2026-10-21T16:40:26Z to 2026-11-05T23:47:20Z.

  Outside its window a release reports the DigiCert timestamp as
  `not_validated_revocation_snapshot_stale`. A DigiCert timestamp from before
  2026-10-21T16:40:26Z still validates with 3.28.0. GlobalSign coverage is
  unchanged (2026-10-07T00:00:00Z to 2027-01-15T00:00:00Z).
- The 3.28.1 deadline is set by the DigiCert Assured ID Root CA CRL. The
  unchanged seven-day release freshness gate requires the next refresh
  before 2026-10-29T23:47:20Z.
- Existing trust roots, verifier adjudication logic, historical semantics,
  and freshness requirements are unchanged.

### Release integrity

- Assign the refreshed bundle the new 3.28.1 release identity. Publication
  still requires the tagged release workflow and verification of the
  published wheel against its signed release artifacts.

## 3.28.0

A minor release that changes results. An export verification that 3.27.x
reported as `ok: true` with exit 0 can now fail. Consumers pinning `~=3.27`
should not pick this up silently.

### Fixed

- A claim requested with `--walk-events` or `--verify-closure` is now part of
  the result. If such a claim is required and not supported, `export` returns
  `ok: false` and exit 1 in `--json`, report and `--raw` modes. 3.27.x added
  `governance_chain.local_continuity.v1` or `closure.signature.v1` with a
  failing verdict and still reported success, for example for an export
  without chain entries or with no closed Permit to verify.
- A walk or closure check over an export that carries no chain entries is
  now `unverifiable_scope` with `WALK_NO_CHAIN_ENTRIES` or
  `CLOSURE_NO_CHAIN_ENTRIES`. 3.27.x reported the walk as `disproved` with
  the generic `VERIFICATION_FAILED`.

### Added

- `authority-proof EXPORT_FILE [MANIFEST]` verifies a `chain_proof_json`
  authority-inventory export, then adjudicates each Permit's pack with the
  released authority claims (`permit.authority_chain.v1`,
  `authority.revocation_temporal.v1`, `authority.root_status_temporal.v1/v2`,
  `authority.edge_revocation.v1`). Pass the project's authority-edge signing
  keys with `--authority-keys` (from `GET /v1/authority/verifier-keys`) and,
  for the chain claim, Keel's action-class map with `--action-class-map`.
  A refusal pack (`assembled_denial`) gets the composite
  `authority.refusal_after_edge_revocation`, derived only from released
  checks: the signed deny Permit verifies, every recorded edge verifies and
  links to the Permit's signed subject, and a signed revocation of an
  in-chain edge took effect at or before the refusal's signed `issued_at`.
  It is not a registry claim. Exit 1 when integrity fails or any claim is
  `disproved`.
- `export --trust-root FILE` pins the signer of a signed `--key-manifest`,
  such as the complete key manifest a Keel proof pack carries, instead of
  the bundled Keel trust root. Use it for a non-production Keel instance
  whose export signing key you obtained out of band. Only that anchor
  changes; every signature and content-hash check still runs.

### Unchanged

- Claims that were not requested, and manifest-pinned claim requirements,
  are gated exactly as before. Packaged semantics artifacts, the bundled
  trust root and the TSA trust material are byte-identical to 3.27.1.

## 3.27.1

### Trust-material refresh

- Refresh the three bundled DigiCert certificate-revocation lists and their
  pinned hashes, and refresh the coupled public-CA timestamp receipt fixture.
- The earliest bundled CRL deadline is 2026-10-15T00:00:00Z. The unchanged
  seven-day release freshness gate requires publication before
  2026-10-08T00:00:00Z; the unchanged GlobalSign CRLs set that limit.
- Existing trust roots, verifier adjudication logic, historical semantics,
  and freshness requirements are unchanged.

### Release integrity

- Assign the refreshed bundle the new 3.27.1 release identity. Publication
  still requires the tagged release workflow and verification of the
  published wheel against its signed release artifacts.

## 3.27.0

A minor release that changes verdicts. `permit.authority_chain.v1`
attenuation now applies two rules that 3.26.0 did not. Some chains that
3.26.0 reported `supported` are now `disproved`, and one kind it reported
`disproved` is now `supported`. Consumers pinning `~=3.26` should not pick
this up silently.

### Added

- Verify signed MCP review-to-execution journey bundles, including distinct
  reviewed and execution Permit decisions, the signed approval transition,
  exact request linkage, and the signed closure when one is recorded. The
  `mcp.review_journey.v1` claim does not establish provider completion or an
  external effect.

### Changed

- Step D.12 now reads a scope's `resources` as a restriction map: a key a
  scope does not carry is unrestricted. A child edge must keep every
  resource key its parent restricts, with an equal or narrower value, and a
  key only the child carries narrows its authority. A child that omits a
  parent key was reported `supported` and is now `disproved` with
  `authority_chain.broadened_resources`. A child that adds a key was
  reported `disproved` and is now `supported`. Keel's grant creation and
  Permit issuance apply the same rule.
- Step D.14 now requires a child edge to keep every bound its parent sets
  among `max_recipients`, `max_item_amount_usd_micros`, `allow_domains`,
  `deny_external_domains`, and `allowed_hours`. A child that omits one was
  reported `supported` and is now `disproved` with
  `authority_chain.constraint_not_stricter`.

### Unchanged

- A chain whose child edges keep every parent resource key and bound, with
  equal or narrower values, verifies as before. The other
  `permit.authority_chain.v1` steps and the packaged semantics artifacts are
  byte-identical to 3.26.0.

### Release integrity

- Assign a new candidate identity to the changed verifier bytes. Release
  publication requires the `v3.27.0` tag and the release workflow's Sigstore
  signatures, TSA witnesses, GitHub assets, and exact PyPI upload. The
  capability and release workflow pin keel-permit v1.24.0 to merge commit
  `e6c12a1c82bce85e1a906b031dbb30d61a9c2c26`; this source commit establishes
  none of the verifier publication states.

## 3.26.0

A minor release rather than a patch: the event walk now verifies a filtered
export's continuity through its proof bridges, so a correctly bridged export
that 3.25.1 reported as `disproved` now verifies. That changes a verdict, and
consumers pinning `~=3.25` should not pick it up silently.

### Added

- Admit the released `keel.permit.universal_verification.v7` recipe extension,
  vendored byte-identically from keel-permit. It pins `verifier-claims.v7` and
  extends recipe v6 by its exact SHA-256. The reviewed source commit
  `a72f6d897c8bb3146331dc4d9764acdc58c171f4` is preserved by keel-permit's
  v1.24.0 tag at merge commit
  `e6c12a1c82bce85e1a906b031dbb30d61a9c2c26`.

### Fixed

- `governance_chain.local_continuity.v1` now walks a filtered
  `keel.governance_events/v1` export across the gaps its filter leaves. Before
  this change the walk read only `records`. A filtered export's records are
  not contiguous, so its first gap was reported `disproved` with
  `WALK_PREV_HASH_DISCONTINUITY`, even though the chain was intact and the
  signed payload already carried the missing links. The walk now also reads
  the payload's own `scope_faithfulness.segments[].chain_evidence.proof_bridge_records`.
  The released `keel.export.scope_faithfulness.v1` semantics define those
  records as out-of-scope records "supplied only to satisfy continuity".
  Each bridge carries the omitted event's chain-hash preimage as selector
  metadata only, and no payload content, because the v1 record hash covers
  none. The walk recomputes every bridge's `record_hash` and checks
  `prev_hash` continuity across records and bridges together.
- An altered, removed, reordered, relabelled, or forged bridge fails with the
  code a tampered record gets: `WALK_RECORD_HASH_MISMATCH`,
  `WALK_PREV_HASH_DISCONTINUITY`, or `WALK_SEQUENCE_INVERSION`. A run of links
  (sequence and hashes) without a matching preimage cannot close a gap. A
  bridge that restates a disclosed record with different facts is refused as
  a duplicate sequence number. An identical copy is walked once. A present but
  malformed bridge list fails closed.
- Bridges are reported apart from records, as `proof_bridge_entries` in the
  walk summary and in the claim message. They never count as disclosed
  records, so a walk that finds bridges but no records is still
  `insufficient_evidence` (`WALK_NO_EVALUABLE_SUBJECTS`).
- The continuity claim now reads its counts from the walk's final summary
  only. Before, a `chain_scope` value supplied by the export, which the walk
  echoes earlier in its output, could stand in for `entries_walked`. That
  could only ever turn a pass into `insufficient_evidence`, never a failure
  into a pass.

### Unchanged

- Recipe v7's body is JSON-value-identical to recipe v6. Existing v6 bundles
  remain supported, and the recipe admission changes no verdict, claim
  registry, evidence schema, adjudication rule, or presentation statement.
- The v1 record-hash recipe and its pinned artifact
  (`keel.governance_chain.record_hash.v1`) are byte-identical. An unbridged
  gap is still `disproved` (`WALK_PREV_HASH_DISCONTINUITY`), as the golden
  `neg-chain-dropped-interior-event` vector requires. Exports without a
  `scope_faithfulness` block, `audit_export_bundle` walks, and every
  contiguous export are walked exactly as before. Scope-faithfulness
  adjudication itself is unchanged.
- Existing filtered production packs need no reissue. Their bridges were
  already inside the signed payload, so they verify as they are.

### Release integrity

- Assign a new candidate identity to the additional packaged recipe and
  allowlist bytes. Release publication requires the signed `v3.26.0` tag and
  the release workflow's Sigstore signatures, TSA witnesses, GitHub assets,
  and exact PyPI upload. The capability and release workflow pin keel-permit
  v1.24.0 to merge commit
  `e6c12a1c82bce85e1a906b031dbb30d61a9c2c26`; this source commit establishes
  none of the verifier publication states.

## 3.25.1

### Security

- Repin cryptography from 50.0.0 to 50.0.1 so the verifier's installed wheel
  uses the dependency release whose wheels include OpenSSL 4.0.2. The exact
  pin remains part of the reviewed verifier dependency graph.

### Unchanged

- Evidence schemas, claim registries, semantics recipes, adjudication,
  rendering, and the four-verdict model are unchanged from 3.25.0.

### Release integrity

- Assign a new candidate identity to the dependency and packaged-manifest
  bytes. Release publication requires the signed `v3.25.1` tag and the release
  workflow's Sigstore signatures, TSA witnesses, GitHub assets, and exact PyPI
  upload; this source commit establishes none of those states.

## 3.25.0

### Added

- Adjudicate managed MCP Action Mapping evidence (`ACTION_MAPPING_SPEC.md` §8)
  against the **keel-api-owned canonical schema**, vendored byte-identically as
  `keel_verifier/data/permit_to_x/schemas/mcp-action-mapping-evidence-v1.schema.json`.
  Producer and verifier validate one artifact, so a divergence is a byte
  difference rather than a judgement call.
- Add claim registry `verifier-claims.v7`, extending `verifier-claims.v6` by
  exact artifact ID, version, and SHA-256. Four claims are added and none is
  redefined: `permit.mcp_action_mapping_binding.v1`,
  `permit.mcp_governance_interpretation.v1`,
  `permit.mcp_structural_hold_evidence.v1`, and
  `permit.mcp_dispatch_eligibility.v1`.
- Verify the three artifact classes through the paths their authority actually
  supports. `execution` is the pre-dispatch-claim artifact bound into the signed
  execution Permit and names neither relational claim. `structural_decision` is
  a non-approvable hold that created no approval action and no Permit: it is
  **not Permit evidence**, and a Permit carrying one is refused as a category
  error rather than adjudicated leniently. `post_claim_execution` is separate
  durable evidence emitted after both relational claims commit, and is the only
  class that may name a dispatch claim.
- Verify the `challenge_basis_version` `mcp_challenge_basis.v4` tuple, an
  integer `mapping_revision`, the full Source group (project, server boundary
  hash, arguments-hash version, decision-trace identity), the typed
  `claim_record` and `dispatch_claim` objects, and
  `reviewed_authorizer_input_hash` with the contract version captured at that
  evaluation.
- Emit the bounded projection `keel.mcp_action_mapping_bounded_evidence.v1`,
  from the API-owned evidence artifact. The six producer vectors remain
  byte-identical test inputs. Verifier output deliberately narrows the
  post-claim presentation described below.

### Changed

- Replace the interpretation sentence with the §8 exact-review form: *"Keel
  evaluated this exact managed MCP request using the human-approved governance
  interpretation `<governance_action_id>` under exact review, with the
  consequence-critical facts bound in the review material."* The trailing clause
  is load-bearing, so the truncated *"under mandatory review"* form is banned
  outright — it would be emittable in exactly the case §8 withholds it.
- Refuse, rather than merely omit, evidence that overclaims. An artifact
  asserting `approval_set_independently_established` or
  `activation.independently_verified` is disproved: the unique consumption claim
  establishes single consumption, not which approvals satisfied the frozen
  requirement, and binding an activation reference is not verifying the WebAuthn
  ceremony that produced it. Neither becomes true without a bundle carrying and
  validating the canonical qualifying attestations, and no such bundle format
  exists.
- Adjudicate the three Action Mapping artifact classes directly from the
  API-owned evidence contract, claim registry v7, and universal recipe v6. No
  `mcp.tool.call` semantic-selector entry is required or invented.
- Stop rendering an acquired dispatch claim as a point of no return or as work
  already dispatched upstream. The report now says only that Keel recorded the
  claim at the mapping lifecycle epoch and explicitly states that the claim does
  not establish that an upstream request was sent, accepted, or completed.

### Unchanged

- The four-verdict model, every existing fail-closed behavior, and every pinned
  historical registry. Claim registries v0 through v6 and universal recipes v1
  through v5 are byte-identical, and a bundle pinning one of them never sees a
  v7 claim.

### Release integrity

- Release publication requires the signed `v3.25.0` tag and the release
  workflow's Sigstore signatures, TSA witnesses, GitHub assets, and exact PyPI
  upload. Merging this source change alone establishes none of those states.
- The release workflow pins the Action Mapping contract to published
  `keel-permit` v1.23.0 at merge commit `b14ebb9d75cc9f169666877d2dbbe8fb2aad1322`.

## 3.24.3

### Changed

- Report rendering no longer labels the co-signature coverage row "Human
  co-signature". The claim adjudicates a WebAuthn assertion produced by a
  registered co-signer key and bound to a signed Permit decision; whether a
  human held that key is established by no check in the chain, because
  enrolment for this path accepts credentials with no verified authenticator
  attestation. The row now reads "Co-signer key assertion" and, whenever the
  claim is in scope, carries an explicit line stating that it does not
  establish verified human custody of the key, hardware backing, or legal
  identity.

  Presentation only. No verdict changes, no check is relaxed or removed, the
  four-verdict model is unchanged, and the pinned claim registries and
  semantics recipes are untouched.

## 3.24.2

### Security

- Upgrade the reviewed Sigstore trust stack to Sigstore 4.5.0 and
  cryptography 50.0.0, removing the affected OpenSSL runtime from installed
  wheels while preserving offline verification of historical Rekor v1 bundles.
- Read transparency-log evidence through the standardized Sigstore bundle JSON
  model so inclusion-proof and checkpoint checks remain explicit under
  Sigstore 4 without depending on private model internals.

### Release integrity

- Assign a new release identity to the changed verifier and trust-stack bytes;
  the 3.24.2 candidate cannot reuse the signed 3.24.1 release manifest.
- Bind candidate self-check URLs and the expected GitHub Actions signing
  identity exclusively to `refs/tags/v3.24.2`. Until that tag is signed and
  published, online candidate self-check fails closed instead of falling back
  to an earlier release.

## 3.24.1

- Release the v22 Permit presentation identity contract used by API and
  dashboard consumers. Verified semantic profiles may expose the registry-owned
  AI-PTW, AI-PTP, and AI-PTT identities; unknown, invalid, or unbound semantics
  remain generic and fail closed.
- Preserve verification scope: presentation identity does not strengthen
  authorization, dispatch, provider-effect, closure, or external-outcome claims.

## 3.24.0

### Added

- Verify provider-neutral `call.outbound` and exact `call.respond` Work lanes
  issued under keel-permit 1.22.0's v22/v19/v21 registries.
- Require telephony gateway facts to agree with the authenticated delegated
  principal, Work root, authority lane, request digest, provider wire digest,
  and pre-effect dispatch boundary before resolving a specific Permit title.

### Compatibility

- Preserve the direct Vocal Bridge profile and every historical registry.
  Unknown future selector or fact-profile versions continue to fail closed or
  render generically without changing Work verdicts.

## 3.23.1

### Fixed

- Report aggregate claim diagnostics from a required non-supported subject
  whose verdict matches the aggregate verdict. Mixed-subject claims now explain
  the failure that made the claim non-supported instead of presenting a
  contradictory success reason from an earlier supported subject. Historical
  all-supported claim output remains unchanged.

## 3.23.0

### Added

- Verify the canonical `keel.work_authority.v2` evidence pack from
  keel-permit 1.21.1, including the exact signed Work request, complete lane
  partition, heterogeneous actions, distinct authenticated principals, signed
  delegations, and scoped root/authority/delegation/principal/credential
  revocations.
- Reconstruct one root-wide customer-economic-value pool across all monetary
  lanes. Non-monetary lanes must consume zero and cannot convert AI/model
  compute authority into customer spend authority.
- Verify signed provider facts for `provider_verified` value. A caller-supplied
  value-mode label without exact provider evidence fails closed.
- Verify exact frozen-request review transitions independently from the final
  decision. Human approval can be authentic while the resumed request is
  denied under current authority, and a denied child cannot carry dispatch.
- Recompute the non-authorizing `AI Permit-to-Work` summary and disprove any
  mutation of the reported pool, lane, principal, decision, or review result.
- Resolve `AI Permit-to-Place-Outbound-Call` only from the current signed
  server-controlled semantic and exact-fact contracts. Missing or inconsistent
  trusted facts safely downgrade to a generic Permit title.
- Resolve reusable server-controlled message and calendar action-gateway facts
  without letting agents self-select a connector, destination, or Permit title.
- Admit exact payment facts from the server-owned action gateway through the
  immutable semantic-selector v21 delta while preserving the historical
  `action_verb_execute` payment source and all v20 registry bytes.
- Verify provider value fact v2 freshness against the child Permit issuance
  time, a code-pinned provider contract profile, an exact provider-object
  commitment, and a signed validity window no longer than 900 seconds. Provider
  value fact v1 remains supported but does not establish quote freshness.

### Compatibility

- Keep Work v1 on its unchanged payment-only verifier path and permanent
  semantic allowlist. Work v2 uses an independently pinned exact-pack profile;
  unsupported future Work versions still fail closed.
- Accept Work v2 through both the Python entry point and `keel-verify` CLI
  without changing the legacy Work v1 input tuple.

## 3.22.0

### Added

- Verify `keel.work_authority.v2`, so one Work root may carry heterogeneous
  consequential actions - a phone call, a payment, a calendar write - instead of
  payment alone. Each lane binds its own `trusted_action`, and the verifier
  detects mutation of that binding.
- Verify the v2 `value_binding` contract, which separates *authority to act*
  from *authority to spend*. A `none` lane consumes uses but no money, and its
  ledger rows must record zero; declaring a ceiling or currency on such a lane
  is disproved rather than tolerated.
- Verify multi-principal delegation from signed artifacts alone: the root
  package names which worker holds each lane, the child's work binding names
  which worker exercised it, and a mismatch is disproved.
- Reconstruct the root value pool from the value-event ledger and check it
  against the signed `root_value_max_minor`, rather than believing an asserted
  remaining balance.

### Unchanged

- `keel.work_authority.v1` verdicts are unchanged and v1 remains payment-only.
  A v1 authority naming a non-payment action is still disproved, and a v1 lane
  still requires a positive amount on every value event. The v1 code path was
  restructured to dispatch on the contract version; it was checked by replaying
  a real v1 export and its mutations against 3.21.0 and 3.22.0 and comparing
  verdicts, which matched on every case.
- An unrecognised authority contract still returns `unverifiable_scope` /
  `WORK_VERSION_UNSUPPORTED` rather than being optimistically accepted.

### Fixed

- Enforce envelope/payload agreement on permit decision bindings (#91). The
  envelope copies of `binding_version` and `binding_key_id` were not compared
  against their signed `canonical_payload` counterparts, so an artifact whose
  unsigned envelope contradicted its signed payload still verified as
  `supported`. This does not extend authentication to the envelope; it applies
  an invariant the verifier already promised to the two fields that were missing
  it, reusing `PERMIT_DECISION_CANONICAL_PAYLOAD_MISMATCH` with no new verdict or
  reason code.

### Known limitation

- `value_binding: provider_verified` returns `unverifiable_scope`. The pack
  contract carries no trusted provider fact, so the verifier cannot substantiate
  a provider-verified amount and will not treat the artifact's own claim as
  evidence of one.

## 3.21.0

- Verify compact `keel.permit_exact/v4` JSON artifacts whose contract pins
  resolve by version and SHA-256 digest against the verifier's allowlisted
  bundled historical contracts.
- Preserve verification support for legacy `.keelpermit` ZIP packages and
  exact-pack v1-v3 JSON evidence.

## 3.20.0

- Publish the complete 96-action Portfolio Artifact Closure corpus, including
  Great Bank's provider-shaped payment and refund aliases, and independently
  adjudicate every action's exact semantic, fact profile, and AI Permit-to-X.
- Ship the v15 portfolio vectors in the wheel and pin the release workflow to
  `keel-permit v1.18.0` so PyPI installs contain the same released contract
  bytes used by the issuer.
- Vendor byte-identical Wave 5 consequence v12, semantic v17, fact-profile
  v15, presentation v16, exact-facts, and v13 vector artifacts from
  `keel-permit`.
- Verify 33 new exact actions across trust and safety, recruiting, contract
  dispatch, paper trading, supply chain, browser-driven legacy records, sales,
  executive-assistant, marketing, education, research, metered services, and
  safety-gated physical-demo habitats.
- Render every new AI Permit-to-X with an exact committed demo target,
  Issued/Expires lifecycle, registry-defined limits, and an advanced raw view;
  reject wrong environments, stale preflights, cross-action substitution,
  incoherent limits, and missing physical safety facts offline.
- Vendor byte-identical commerce/regulated consequence v11, semantic v16,
  fact-profile v14, presentation v15, exact-facts, and v12 vector artifacts
  from `keel-permit`.
- Verify 15 exact synthetic or provider-sandbox actions across test-storefront
  commerce, benefits determinations/payments/notices, FHIR prior authorization,
  appointment scheduling, healthcare claims, and patient administrative data.
- Render every new human-first AI Permit-to-X title with exact committed target,
  issued/expires lifecycle, and explicit limits without caller-supplied labels.
- Reject stale preflights, cross-action substitution, wrong environments,
  non-synthetic records, incoherent inventory/version/time relations, live or
  duplicate payments, and unsafe regulated-workflow state transitions.
- Vendor byte-identical Procurement/AP consequence v10, semantic v15,
  fact-profile v13, presentation v14, exact-facts, and v11 vector artifacts
  from `keel-permit`.
- Verify Odoo synthetic vendor creation, draft purchase-order issuance, bounded
  spend commitment, invoice approval, exact duplicate rejection, and the
  two-step Odoo plus Stripe-test payment-release saga as separate consequences.
- Render all six human-first Procurement/AP AI Permit-to-X titles with exact
  committed vendor, purchase-order, or invoice targets and issued/expires
  lifecycle without caller-supplied labels.
- Reject stale preflights, cross-action fact-profile substitution, non-synthetic
  or wrong-environment records, over-budget commitments, non-draft/unmatched
  invoices, and live or duplicate Stripe transfer state.
- Vendor byte-identical ERP/CRM consequence v9, semantic v14, fact-profile v12,
  presentation v13, exact-facts, and v10 vector artifacts from `keel-permit`.
- Verify HubSpot developer-test deal-stage changes, single-property synthetic
  customer record updates, and unpublished draft quote creation as three exact
  consequences with short-lived single-use preflight binding.
- Render AI Permit-to-Change-Deal-Stage, AI Permit-to-Update-Customer-Record,
  and AI Permit-to-Create-Quote with exact committed targets, issued/expires
  lifecycle, and explicit draft-only quote limits.
- Reject standard/production portals, non-synthetic records, stale preflights,
  cross-action fact-profile substitution, unallowlisted transitions or fields,
  incoherent quote arithmetic, and quote publication/payment/e-sign enablement.
- Vendor byte-identical Insurance Claims consequence v8, semantic v13,
  fact-profile v11, presentation v12, exact-facts, and v9 vector artifacts from
  `keel-permit`.
- Verify claim determination, bounded settlement, Stripe test claim payment,
  and approved determination notice as four separate consequences.
- Render the four human-first Insurance Claims AI Permit-to-X titles, exact
  committed claim target, issuance, and expiry without caller-supplied labels.
- Reject stale preflights, cross-action fact-profile substitution, outcome and
  reason mismatches, settlement overages, incoherent payment arithmetic,
  unapproved destinations, and mismatched determination notices.
- Vendor byte-identical Collections Arrangement consequence v7, semantic v12,
  fact-profile v10, presentation v11, exact-facts, and v8 vector artifacts from
  `keel-permit`.
- Verify payment collection, provider-backed payment-plan creation, autopay
  change, and approved notice delivery as four separate consequences.
- Render the four human-first Collections AI Permit-to-X titles, exact committed
  targets, issuance, and expiry without accepting caller-supplied labels.
- Reject stale preflights, cross-action fact-profile substitution, over-balance
  collections, incoherent installment arithmetic, no-op autopay changes, and
  arbitrary notice templates or recipients.
- Vendor byte-identical Coding Workspace consequence v6, semantic v11,
  fact-profile v9, presentation v10, exact-facts, and v7 vector artifacts from
  `keel-permit`.
- Verify exact package installation, new-branch push, and pull-request creation
  as separate consequences without implying merge or deployment authority.
- Render human-first AI Permit-to-Install-Package, AI Permit-to-Push-Branch,
  and AI Permit-to-Create-Pull-Request targets with issuance and expiry.
- Reject stale Coding Workspace preflights, cross-action fact-profile
  substitution, non-disposable installs, lifecycle scripts, unsafe branch
  mutation, protected-path changes, duplicate PRs, and implicit merge authority.
- Vendor byte-identical identity/security consequence v5, semantic v10,
  fact-profile v8, presentation v9, exact-facts, and v6 vector artifacts from
  `keel-permit`.
- Resolve exact human artifacts for MFA reset, session revocation, identity
  disablement, group-access grant/removal, and indicator blocking without
  accepting caller-supplied titles.
- Reject stale identity/security preflights, cross-action profile substitution,
  incoherent group/ruleset count transitions, last-privileged-member removal,
  and unsafe lifecycle or provider-state substitutions.
- Vendor byte-identical Merge-to-Production consequence v4, semantic v9,
  fact-profile v7, presentation v8, exact-facts, and v5 vector artifacts from
  `keel-permit`.
- Resolve AI Permit-to-Merge-Pull-Request, AI Permit-to-Deploy-Commit, and
  AI Permit-to-Roll-Back-Deployment from their signed exact-action profiles
  while preserving every historical registry version and title.
- Reject stale release preflights, cross-action fact-profile substitution,
  insufficient observed approvals, commit-to-image revision drift, no-op image
  or config changes, and rollback targets that match the failed release.

## 3.19.0

- Vendor byte-identical Transactional CX consequence v3, semantic v8,
  fact-profile v6, presentation v7, exact-facts, and v4 vector artifacts from
  `keel-permit`.
- Resolve five exact human artifacts offline: refund payment, issue account
  credit, schedule subscription cancellation, withdraw a pending cancellation,
  and resolve a support case.
- Reject stale provider preflight windows, cross-action fact-profile
  substitution, refunds above the observed refundable remainder, inconsistent
  account-credit sign or balance arithmetic, and invalid lifecycle or support
  stage transitions.
- Preserve the historical refund v1 route and title while resolving the new
  governed-MCP refund v2 selector only for `operation=call.tools`.

## 3.18.0

- Vendor the exact Payment & Ledger contracts, fact-profile registry v5,
  semantic selector registry v7, presentation registry v6, and conformance
  vectors from `keel-permit v1.17.0`.
- Resolve and verify signed AI Permit-to-Pay-Invoice,
  AI Permit-to-Record-Ledger-Entry, and AI Permit-to-Reconcile-Payment
  artifacts while retaining byte-identical support for every earlier registry.
- Reject cross-action fact/profile substitution and fail closed when invoice,
  double-entry, or reconciliation preconditions do not validate against the
  signed exact-facts schema.

## 3.17.0

- Vendor the immutable database exact-facts contract, fact-profile registry v4,
  semantic selector registry v6, presentation registry v5, and conformance
  vectors from `keel-permit v1.16.0`.
- Admit exact database contract pins during offline verification while retaining
  byte-identical support for every previously released registry version.
- Validate action-specific database facts and reject cross-action fact-profile
  substitution, including a coherent facts object riding inside a different
  signed semantic binding, before a database Permit can receive a specific title.

## 3.16.0

- Vendor the additive consequence registry, semantic selector registry v5,
  presentation registry v4, and database-action conformance vectors from
  `keel-permit v1.15.0`.
- Resolve exact, signed database action semantics as
  AI Permit-to-Insert-Database-Rows, AI Permit-to-Update-Database-Rows,
  AI Permit-to-Delete-Database-Rows, AI Permit-to-Apply-Database-Migration,
  and AI Permit-to-Export-Dataset while preserving every historical title.
- Keep unknown registry versions, mismatched profile identifiers, and
  unverified caller labels on the generic AI Permit fallback.

## 3.15.0

- Vendor the human-first Permit-to-X v3 presentation registry from
  `keel-permit v1.14.0`, deterministic
  summary semantics, human artifact schema, package manifest schema, and
  conformance vectors from `keel-permit`.
- Derive exact Permit report titles from the already-verified signed semantic
  and presentation profile instead of hardcoding Permit-to-Pay. Preserve the
  historical Refund title while resolving newly issued refund evidence as
  AI Permit-to-Refund-Payment; unknown or mismatched profiles fail generic.
- Add a schema-valid human Permit projection with issued/expires/status fields,
  verifier-derived summary, evidence boundaries, trust mode, and no caller
  authority over title or summary. Verifier JSON includes only fields marked
  safe by the pinned fact profile.
- Verify `.keelpermit` package inventory without extraction, reject traversal,
  links, encryption, duplicate/unlisted files, digest or size drift, ambiguous
  roles, and pointer substitution, then verify signed evidence and regenerate
  the human view. Default output remains human-first; `--json` and `--raw`
  expose advanced views.

## 3.14.0

- Adjudicate `keel.permit_co_signature/v1` bodies in single-file evidence
  bundles, so a downloaded Permit co-signature artifact verifies with
  `keel-verify export <file>` and no manifest sidecar. Previously such a body
  produced an envelope-only `VERIFIED` result with no co-signature claim.
- Accept `keel.evidence_bundle/v2`, which carries the same shape as v1 but
  obliges a reader to adjudicate the declared body profile or fail closed.
  Co-signature evidence ships as v2 so a verifier lacking this support refuses
  the artifact rather than reporting the envelope alone as verified.
- Fail closed when an evidence-bundle body carries co-signature evidence under
  no adjudicable profile, and when a co-signature profile is unknown.
- Reject body-supplied WebAuthn user-verification downgrades in self-attesting
  co-signature bundles; the envelope key is not pinned to the Keel trust root
  and must not be able to weaken the ceremony.
- Adjudicate co-signature quorum only when the requirement is bound into a
  v6-or-later decision binding, where resource attributes are hashed into the
  signed canonical payload.

## 3.13.1

- Verify current `permit_semantic_binding_v2` material in `work-chain.v1`
  roots and action children while preserving historical v1 compatibility.
- Fail closed when a Work Permit carries ambiguous or field/version-mismatched
  semantic-binding material.

## 3.13.0

- Adjudicate `keel.permit_exact/v3` packs and reject unknown future exact-pack
  profiles instead of silently omitting exact consequence claims.
- Verify Work issuance-time and dispatch-time enforcement regimes against the
  keel-permit v1.13.0 claim contract, while preserving an honest
  `not recorded` result for historical v1 runtime proofs.
- Compose digest-pinned universal verification semantics through v4 so newer
  recipes retain every inherited verification rule.
- Verify Work enforcement state independently for the root and every child,
  and fail closed when a partially stamped chain claims enforcement evidence.
- Vendor keel-permit v1.13.0 schemas, claim registry v5, universal semantics
  v4, and their golden corpora under the cross-repository parity gate.
- Refresh the TSA trust bundle and schedule reviewed refresh pull requests
  before its freshness guard can block verifier releases.

## 3.12.0

- Adjudicate the exact Generate Text and Refund consequence claims
  (`permit.generate_text_exact_request.v1`,
  `permit.refund_original_payment_bound.v1`) against the Permit-to-X contract
  released in keel-permit v1.11.0.
- Verify Delegate child continuity (`permit.delegate_child_linkage.v1`):
  intended, created, grant-delegate, and acting-child commitment equality, plus
  action-Permit binding and authority-chain digests when acting-child linkage
  is claimed.
- Bind the Delegate semantic to the signed authority grant and honor transport
  rejection evidence distinctly from provider acceptance or completion.
- Add SHA-256-keyed historical claim-registry snapshots so artifacts issued
  against earlier registries keep resolving their claim definitions after v4.
- Vendor the Permit-to-X v1.11.0 exact-action schemas, fact profiles, semantic
  and claim registries, and golden corpora byte-for-byte under the cross-repo
  parity gate.

## 3.11.2

- Preserve every universal exact claim's pinned `does_not_establish` ceiling
  in structured verifier output, including missing, incomplete, disproved, and
  provider-asserted evidence states.
- Merge result-specific provider limitations with the registry ceiling rather
  than replacing broader settlement, deletion, deployment-health, or external
  outcome limits.

## 3.11.1

- Resolve `keel.permit_bounded_use.v1` child evidence against the existing
  pinned `permit_binding_signing` authority, matching the API runtime signer
  while preserving the artifact's domain-separated version and signature
  profile.
- Keep the trust-purpose mapping deliberately narrow: adapter certification,
  deployment assurance, and runtime enforcement proofs still require their
  own independently pinned signing purposes.

## 3.11.0

- Add the fact-profile-driven `keel.permit_exact/v2` adjudicator and released
  `verifier-claims.v2` extension without changing historical v0/v1 claim
  interpretation.
- Emit structured, consequence-neutral claims for exact Permit type, target,
  material request, dispatch-time validity and revocation, certified
  enforcement, bounded and single use, replay, idempotency, and provider
  receipt states.
- Verify the signed Permit decision as the authority source, embedded
  release-pinned contracts by exact bytes and digests, selector uniqueness,
  profile-specific facts, and privacy-safe low-entropy commitments.
- Verify active adapter certification, customer deployment assurance, runtime
  enforcement proof, and signed monotonic bounded-use transitions as
  digest-bound chains; missing scope-faithful evidence remains explicitly
  unverifiable rather than inferred.
- Add the reusable provider receipt state machine while preserving the
  transport-observation ceiling and claim-level `does_not_establish` for
  provider assertions and external outcomes.
- Vendor the Permit-to-X v1.10.0 universal schemas and cross-repository
  conformance corpus, and add negative coverage for semantic ambiguity,
  expiry, revocation, certificate substitution and expiry, limit overflow,
  replay, idempotency rebinding, provider state ceilings, and low-entropy
  plain hashes.

## 3.10.1

- Make the historical compatibility release gate non-vacuous in tag builds by
  checking out the exact released `keel-permit` v1.9.1 contract and golden
  corpus before packaging. The failed v3.10.0 tag produced no release
  artifacts and is superseded by this patch release.

## 3.10.0

- Cross-bind exact Permit semantics, authorization facts, and payment
  classification to the resource-attribute commitment of a separately
  supported signed Permit decision. Receipt projections are comparison
  evidence only and can no longer supply authority.
- Emit `permit.exact_action.v1` for both success and failure, including a
  signed-bundle negative proving that a divergent receipt cannot be masked by
  otherwise-valid outer-pack and Permit-decision signatures.
- Correct `permit.co_signature.v1` to establish only the WebAuthn ceremony
  when its target is an unsigned export projection; expose the limitation as
  claim-level `does_not_establish`.
- Add target-bound `permit.co_signature.v2` and signed-requirement
  `permit.co_signature.quorum.v1` adjudication, including a self-consistent
  false-target replay negative.
- Adopt released `verifier-claims.v1` while preserving the historical v0
  registry and pinned semantic recipes, and add claim-level
  `does_not_establish` output.
- Resolve semantic registry v3 in Permit presentation so current
  AI Permit-to-Pay evidence retains its specific title.
- Confirm the bundled production-signed trust root, remove its stale
  pre-production note, refresh issuer-verified TSA CRL snapshots, and add a
  scheduled fail-loud refresh workflow.
- Add a release-gated historical compatibility corpus covering issued
  Permits, evidence bundles, registry versions, fact profiles, trust roots,
  exact-action divergence, and co-signature false-target evidence.

## 3.9.0

- Verify canonical `keel.permit_exact/v1` evidence packs for
  AI Permit-to-Pay, including signed exact amount, currency, payment rail,
  request digest, privacy-preserving recipient commitments, and optional
  recipient openings.
- Re-derive `payment.execute` from the signed payment classification in the
  production report pipeline and reject mismatched fact, selector, schema, or
  registry digests.
- Adjudicate the original signed review decision and the separately signed
  human-review transition without treating mutable Permit row state as
  issuance-time evidence.
- Render actionable incomplete-check reasons and exact Permit-to-Pay facts in
  the human report while preserving explicit non-claims for dispatch, provider
  success, and settlement.
- When the selected cached trust root lacks the Permit-binding signing key,
  identify the cache path and recommend the explicit signed-manifest refresh
  command without enabling automatic network access during verification.

## 3.8.0

- Add the reference verifier for MCP payment classification derivation
  (keel.permit.action_classification_derivation.v1). Given a permit's signed
  classification facts and an explicit immutable trust configuration, it
  re-derives the authorized_action offline from signed facts plus the vendored,
  hash-pinned keel-permit artifacts alone, trusting nothing the issuer asserts
  about the classification. Display-only and strictly non-authorizing.
- Vendor the value-movement classification registry, the derivation ruleset, and
  the conformance corpus byte-for-byte from keel-permit, under the cross-repo
  parity guard. All 14 corpus vectors pass against the production module.

## 3.7.0

- Resolve each permit against the semantic registry it was issued under.
  Bindings embed `selector_registry_version` and digests of the registry and
  matched entry; loading a single hardcoded registry meant publishing a new one
  would retitle every historical record to "specific title unavailable". v1
  stays vendored for the life of any record issued under it, and an unrecognised
  version resolves to the historical fallback rather than borrowing a title.
- Vendor semantic registry v2, in which surface is no longer part of authority
  identity. The surface check is applied only where a registry declares one, so
  v1 records keep their constraint and v2 records are not rejected by a missing
  key read as an empty allow-list.

## 3.6.0

- Add independent `work-chain.v1` verification for Work authority, child
  containment, dispatch-boundary liveness, and payment value conservation.
- Add self-contained Work evidence artifact validation, exact Permit binding
  verification, signed export-scope checkpoints, and explicit negative-space
  diagnostics for facts the evidence does not establish.
- Add the generic Permit-to-X human renderer with signed semantic provenance,
  historical presentation resolution, generic fallback, and a presentation
  isolation test proving titles cannot affect claim verdicts or exit status.

## 3.5.1

- Add offline adjudication for `permit.co_signature.v1`, including strict
  Phase-0 WebAuthn verification, independently derived Permit binding,
  signed-pack integrity gating, and Keel-pinned signed co-signer key-status
  resolution with `custody_tier=human_passkey`.
- Extend the pinned claim registry and key-status manifest vocabulary for
  project-scoped co-signer passkeys while retaining legacy key-status manifest
  compatibility.

## 3.5.0

- Add release-pinned TSA chain validation for checkpoint RFC 3161 receipts,
  including offline DigiCert/GlobalSign trust material, timestamping EKU
  enforcement, certificate validity at `genTime`, and CRL revocation checks at
  `genTime`.
- Harden TSA trust regression coverage with real OpenSSL 3 certificate-chain
  negatives and real CRL boundary fixtures, plus a CI OpenSSL 3 gate for the
  load-bearing TSA tests.
- Default checkpoint verification now reports
  `tsa_chain_validation: "not_validated"` for receipts outside the
  release-pinned trust bundle instead of the legacy `tsa_trust_status:
  "skipped"` envelope.

## 3.4.6

- Add the `authority.root_status_temporal.v2` adjudicator: offline-verifiable
  proof that a dispatch did not rely on a root authority after its terminal
  disable time. The adjudicator consumes v1 root-status events for pre-disable
  liveness and v2 events for terminal disable evidence, supports dispatches
  before `disabled_at`, disproves dispatches at or after `disabled_at`, and
  remains masking-resistant by checking terminal disable before
  latest-event-wins status selection. Additive only: the v1 adjudicator,
  schema, and registry entry are unchanged, and the new claim fires only when
  explicitly pinned.

## 3.4.5

- Add the `rail.settlement_reconciled.v1` adjudicator: offline-verifiable proof
  that a rail spend's settled amount reconciles within the permit's spend
  authority (`amount_max`) against an attested settlement record bound into the
  Keel receipt for the bound settlement reference (transaction id + network).
  The settlement record is sourced from a non-Keel authority (the x402
  facilitator's attested settlement for `source_class=facilitator_attested`, or
  an on-chain transaction receipt for `source_class=chain_read`), and the
  adjudicator verifies the reconciliation digest binding the settlement into the
  execution-record hash under the pinned rail settlement-reconciliation
  semantics. This mirrors the `authority.edge_revocation.v1` release shape.
  Additive only: the new adjudicator fires only when the claim is explicitly
  pinned, no existing claim's behavior or semantics hash changes, and the
  claim-registry hash is re-pinned in lockstep with the prior registry
  snapshotted to history.

## 3.4.4

- Add the `authority.edge_revocation.v1` adjudicator: offline-verifiable proof
  that R3's dispatch-time authority-edge revocation was honored before dispatch
  resolution. It adjudicates signed `key.status.v1` governance-chain evidence
  (`key_scope=authority_edge`) for the edge digests in the authority chain,
  recomputing the canonical `event_hash` and verifying the Ed25519 signature
  under an active permit-binding key, and disproves when a verified revocation
  for an in-chain edge digest is effective at or before the resolution time.
  This is the offline mirror of the shipped `authority.root_status_temporal.v1`
  claim and the runtime authority-edge liveness check. Additive only: the new
  adjudicator fires only when the claim is explicitly pinned, no existing
  claim's behavior or semantics hash changes, and the claim-registry hash is
  re-pinned in lockstep with the prior registry snapshotted to history.

## 3.4.3

- Make `keel-verify export` default to the human-readable AI Permit
  verification report, while preserving the legacy technical verifier output
  behind `--raw`.
- Keep `--report` as an explicit compatibility flag for scripts and leave
  `--json` precedence unchanged.

## 3.4.2

- Harden permit v2 signer-slot key resolution by binding each resolved
  signer `key_id` to the SHA-256 digest of the Ed25519 public key bytes.
- Add checkpoint consistency monitoring and keep the release trust-root gate
  closed over signed public-key manifests with Rekor-aware validation.

## 3.4.1

- Add witnessed key-status revocation governance over signed key-status
  manifests, including status-transition coverage for production trust roots.
- Add v7 permit-binding verification support with selector-audit guarding,
  negative corpus coverage, golden vectors, and byte-equivalence floors.
- Add R2c authority-chain and revocation-temporal adjudicators for delegated
  authority evidence.
- Enforce the trust-root publication gate and bundle the now-signed production
  trust root.

## 3.4.0 — self-attesting evidence bundle support

- Add `keel.evidence_bundle/v1` parsing before legacy split-file export
  verification. Single-file bundles verify `artifact_ref.v1`,
  `signature_envelope.content_hash`, Ed25519 signature, and bundled RFC 3161
  TSA receipt imprints without network access.
- Preserve backward compatibility for legacy `export + manifest` verification
  while emitting a deprecation warning for split-file input.
- Accept self-attesting checkpoint bundles in `keel-verify checkpoint` by
  validating the wrapper first, then running the existing checkpoint
  composite-hash, signature, and TSA checks against `bundle.body`.
- CLI auto-detects self-attesting bundles when invoked with a bare file path
  (`python -m keel_verifier <bundle.json>`) and routes to the `export`
  subcommand. Previously the bare form fell through to legacy verification
  and produced a confusing `missing or malformed composite_hash` error.
- Parse `artifact_ref` (artifact_ref.v1 schema) from new-format bundles
- Surface URN as stable artifact identity in verbose output
- Verification is offline-first: URL reachability is diagnostic, never a verification gate
- Forgiving for legacy bundles without artifact_ref (deprecation warning, still verifies)
- Accept `keel.evidence/v1` and `keel.workflow_evidence/v1` while keeping
  legacy Vanta-prefixed schema names verifiable with a deprecation warning

## v3.3.1 — Permit-decision v1-v6 golden vectors (2026-06-13)

- Adds shared golden vectors for `permit.decision.v1` bindings across v1-v6,
  including the v5 RFC 8785 selector shape and v6
  `resource_attributes_canonical_hash`.
- Confirms the existing v5/v6 permit-decision adjudication path accepts signed
  evidence offline and preserves `PERMIT_DECISION_SUPPORTED` verdicts for all
  supported binding versions.
- No runtime verifier changes are required beyond the v3.3.0 v6 implementation.

## v3.3.0 — Binding v6 resource-attributes canonical hash (2026-06-06)

- Adds binding v6 canonical payload support with
  `resource_attributes_canonical_hash` over RFC 8785 canonical
  `resource_attributes_json` bytes, including the locked empty-object digest.
- Verifies v6 permit-decision replay with the four-part invariant: stored v6
  version, present resource-attributes hash, matching recomputed
  resource-attributes hash, and matching signed canonical payload hash.
- Sweeps verifier-side v5 RFC 8785 selectors to v5/v6 while keeping the v6
  recompute-entry predicate exact on `binding_version == "v6"`.

## v3.2.0 — Binding v5 RFC 8785 canonical support (2026-06-05)

- Adds binding v5 (RFC 8785 JCS canonical) as the new default for newly-issued
  permits.
- Verifies v5 permit-decision bindings, including spend-scope and
  delegation-policy sub-hash tamper detection with v5-specific reason codes.
- Adds v5 canonical byte-identity coverage and drift locks while preserving
  v1-v4 golden vectors.

## v3.1.0 — Permit binding-version coverage (2026-06-04)

- Expand `permit.decision.v1` adjudication from v1-only bindings to v1, v2, v3,
  and v4 canonical permit bindings without changing the claim ID.
- Add independent v3 spend-scope and v4 delegation-policy sub-hash recompute
  checks from exported `resource_attributes_json`.
- Port keel-api permit-binding canonical builders into the verifier package for
  byte-identity regression coverage without importing keel-api.

## v3.0.0 — Verifier UX rendering (2026-06-02)

- Add `keel-verify render` for `verifier_output.v3.0` documents with `json`,
  `tree`, `graph`, and `html` output modes.
- Embed the locked 20-outcome render table in the renderer and render
  command help for downstream dashboard and auditor tooling.
- Preserve verification semantics: the render command consumes already
  evaluated `verifier.*` and `execution.*` namespaces and does not re-adjudicate
  provider-attestation outcomes.

## v2.7.0 — Voice-session attestation schema v3 compatibility (2026-05-25)

- Accept voice-session attestation schema v3 artifacts from Keel API's
  hash-only materialization format (`artifact_version=1.2.0`) alongside legacy
  schema v1 artifacts (`artifact_version=1.0.0`).
- Preserve the existing schema v1 verification path while adding schema v3
  chain validation for `payload_materialization=hash_only` and
  `canonicalized_payload_hash` entries.
- Add a synthetic public v3 sample at `sample/voice_session_export_v3.json` and
  regression coverage for v1, v3, and v3 hash tamper detection.

## v2.6.0 — Voice-session attestation support (2026-05-25)

- Add auto-detection for voice-session attestation artifacts via the
  top-level `verifier_compatibility` block while preserving the legacy
  single-file checkpoint verification path.
- Verify session-chain hash linkage, Ed25519 signatures over canonical
  artifact bytes, RFC 3161 timestamp receipts, and embedded policy snapshot
  hashes.
- Add a synthetic public sample at `sample/voice_session_export.json` and
  regression tests for the voice-session happy path, tamper detection, legacy
  backward compatibility, and format auto-detection.

## Unreleased — Permit slot-signature adjudication

- Add verifier adjudication for `permit.operator_approval.v1`,
  `permit.counter_signature.v1`, and `permit.audit_attestation.v1` while
  preserving the earlier `*_approved/*_signed/*_attested` compatibility names.
- Pin the latest slot semantics, including the updated
  `permit.counter_signature.v1` hash
  `sha256:04537c19524dca4098442becbeca7b0377759e323b035dadd7f0cd0c79bc2143`.
- Verify counter-signature `execution_intent_hash` against canonical
  `permit.counter_signature.execution_intent.v1` dispatch facts and use runtime
  failure code `counter_signature.execution_intent_mismatch` on mismatch.
- Add dotted claim CLI subcommands and a 45-record permit v2 slot-signature
  corpus covering positive, negative, and edge fixtures for all three slots.

## v2.5.1 — keel-verify doctor diagnostic command (2026-05-24)

- New: `keel-verify doctor` — environment diagnostic command. Reports install
  form, Python interpreter, import location, sys.path, PYTHONPATH, .pth
  shadows, cache state, and what self-check would do given current state.
- Pure-local by default. Opt-in `--check-network` checks PyPI, Sigstore/Rekor,
  and TSA endpoint reachability with HEAD requests.
- Add `--fail-on-problem` for CI gate usage.

## v2.5.0 — explicit --published-wheel self-check mode (2026-05-24)

- New: `keel-verify self-check --published-wheel[=VERSION]` verifies the
  published wheel from PyPI (downloads + verifies SHA-256 + runs full chain
  against unpacked wheel) instead of the installed copy. Useful for developers
  with editable installs who want to verify published artifacts without leaving
  their dev environment. Output explicitly distinguishes published-wheel
  verification from installed-copy verification.

## v2.4.4 — self-check remediation + shadow-import detection (2026-05-24)

- Self-check emits structured remediation hints for environment-related failures.
- New stage `import_isolation` detects when another `keel_verifier` on `sys.path`
  shadows the installed wheel, with new failure code `SELF_CHECK_SHADOW_IMPORT`.

## v2.4.3 — suppress benign sigstore-python warning (2026-05-23)

- Scoped logging filter for the `Failed to load a trusted root key: unsupported
  key type: 7` warning emitted by sigstore-python 3.x's TUF root loader during
  `keel-verify self-check`. Key type 7 in the installed `sigstore-protobuf-specs`
  enum is `PKIX_ED25519`, and the skipped key is the Rekor v2 transparency log
  (`log2025-1.rekor.sigstore.dev`) that sigstore 3.x does not yet validate
  against. Current bundles are logged in Rekor v1, so skipping the v2 key is
  non-blocking for verification.
- Filter is scoped to the exact warning string only — NOT blanket suppression of
  sigstore-python warnings. To be removed when migrating to sigstore 4.x (after
  Rekor v1 sunset). See upstream pypa/sigstore-python#1423 and #1424.
- Floor pin `sigstore>=3.6.7,<4` (was `>=3.0,<4`).
- Regression test in `tests/test_self_check_happy.py` asserts stderr is clean
  during `verify_sigstore` against a v2.4.2 fixture bundle.
- No runtime verification logic changes from v2.4.2.

## v2.4.2 — source drift fix + trusted publishing (2026-05-23)

- Stop hardcoding `keel_verifier.__version__`; runtime version now comes from
  installed package metadata, with a source-tree fallback matching
  `pyproject.toml`.
- Regenerate the embedded release manifest for v2.4.2 so local-built wheels
  reference the v2.4.2 GitHub Release instead of stale v2.4.0 assets.
- Add version-consistency regression tests covering `pyproject.toml`,
  `keel_verifier.__version__`, the embedded manifest tag, and embedded
  manifest URLs.
- Add a Trusted Publishing PyPI job that publishes the GitHub Actions-built
  wheel and source distribution after the GitHub Release upload. Until
  Trusted Publishing is activated on PyPI, fallback publication must download
  release artifacts from GitHub and upload those files with Twine.
- v2.4.1 is yanked on PyPI because the PyPI upload used a stale local build
  whose embedded manifest still pointed at v2.4.0 release assets.

## v2.4.1 — bundle format fix (2026-05-23, YANKED)

- Switch the release workflow's `cosign sign-blob` calls to
  `--new-bundle-format`, producing Sigstore Bundle Format v0.3 (`mediaType:
  application/vnd.dev.sigstore.bundle+json;version=0.3`). The legacy cosign
  bundle format (`base64Signature` + `cert` + `rekorBundle`) is not readable
  by `sigstore-python`'s `Bundle.from_json()`, which caused `keel-verify
  self-check` to fail at the `sigstore_signature` stage on v2.4.0.
- Update the `RELEASING.md` verification recipe to add `--new-bundle-format`
  to the three `cosign verify-blob` commands. (The SBOM attestation
  `cosign verify-blob-attestation` command is unchanged — DSSE in-toto
  attestations use a different format and were not affected by the bug.)
- v2.4.0 is yanked on PyPI. Releases from v2.4.1 onward use the new bundle
  format throughout.
- **Yank note**: v2.4.1 is yanked on PyPI because the locally built PyPI wheel
  carried stale v2.4.0 runtime metadata and embedded release-manifest URLs.
  The GitHub Release artifacts for v2.4.1 were built by Actions and had the
  corrected v2.4.1 embedded manifest.

## v2.4.0 — A.2: TSA witness + self-check (2026-05-23, YANKED)

- Add `keel-verify self-check` for installed-wheel verification against the signed release manifest (full Sigstore signature + cert chain), the Rekor inclusion proof, the DigiCert and GlobalSign TSA witnesses, the RFC 8785 JCS embedded-manifest binding, and per-file wheel digests.

- Add `keel-verify self-check` for installed-wheel verification against the signed release manifest (full Sigstore signature + cert chain), the Rekor inclusion proof, the DigiCert and GlobalSign TSA witnesses, the RFC 8785 JCS embedded-manifest binding, and per-file wheel digests.
- TSA witness verification is **bind-level by default** — the receipt is parsed, its status is confirmed as `granted`/`granted_with_mods`, and its `messageImprint` is checked to match the signed manifest hash. This mirrors the existing keel-verifier checkpoint-TSA doctrine (`verifier.py:_verify_tsa_receipt`). Full CMS signature and certificate-chain validation against TSA trust roots remains opt-in via the existing `--tsa-ca-bundle` extension pattern.
- **Note**: v2.4.0 is yanked because the release workflow used cosign's
  legacy bundle format for `.sigstore` files, which `sigstore-python`
  cannot parse. v2.4.1 fixes this. See the v2.4.1 entry above.
- Use `asn1crypto` for BER-tolerant ASN.1 parsing of RFC 3161 receipts (replaces `rfc3161-client`, which enforced strict-DER set ordering that real-world DigiCert and GlobalSign receipts do not satisfy).
- Add `embedded_manifests` bindings to the signed release manifest and enforce cycle-prevention rules for the embedded `_release_manifest.json`.
- Add the detached `manifest.json.tsa.json` release sidecar carrying DigiCert and GlobalSign RFC 3161 timestamp receipts for `manifest.json`.
- Add public security reporting policy, README badges, compact common commands, TSA trust-validation docs, and clearer network-behavior wording.
- Accept `--json` on `keel-verify claim delegation_denied_correctly` for documented CLI compatibility; claim output remains JSON by default.
- Add Ruff configuration and CI linting.
- Add an explicit source-distribution manifest so tests, fixtures, samples, tools, and public metadata are included consistently.
- Add Python version classifiers to PyPI metadata so the Python versions badge resolves correctly.
- Ignore local `.claude/` workspace settings at the repository level.

## v2.3.0 — Step 4 permit adjudication (2026-05-22)

- Add verifier-side adjudicators for `permit.decision.v1`, `permit.revoked.v1`, and `permit.dispatch_absence_after_revocation.v1`.
- Add scope-faithful absence adjudication for post-revocation `dispatch.egress_bound` evidence, including the strict lower-bound timestamp rule and the `EXPORT_SCOPE_POST_REVOCATION_DISPATCH_PRESENT` failure code.
- Add `EXPORT_SCOPE_BRIDGE_RECORD_MATCHES_PREDICATE` for bridge/proof records that satisfy the absence predicate while preserving `EXPORT_PROOF_BRIDGE_MISCLASSIFIED` for generic scope-faithfulness bridge validation.
- Bundle Permit v1.4.0 pinned semantics, the permit-revoked event schema, and all historical claim-registry bytes needed to resolve pinned registry references.
- Consume the promoted `keel-permit` v1.4.1 public corpus for the Step 4 permit-claim negative and edge fixtures; local generated unit fixtures remain implementation tests only.
- Finalize the 2.3.0 capability inventory against the claim registry, permit semantics pins, and complete Step 4 failure-code subset.
- Verify wheel package data includes the permit semantics, permit-revoked event schema, and historical claim-registry byte bundle needed by clean installs.

## v2.2.0 — release provenance spine (2026-05-21)

- Release artifacts are now Sigstore-signed through GitHub Actions OIDC and logged to the public Rekor transparency log.
- Add a signed `manifest.json` release manifest covering the wheel, source distribution, SBOM, Sigstore bundles, Rekor log indices, and build-environment metadata.
- Add a release-time CycloneDX SBOM attestation for the wheel.
- Every wheel now carries `keel_verifier/_release_manifest.json` with per-file digests and release-manifest URLs for future installed-package self-verification.
- No new verifier adjudication functionality is included in v2.2.0; installed-wheel self-check follows in v2.4.0.

## v2.1.0 — scope-faithful export adjudication (2026-05-20)

### Added

- Add `checkpoint.scope_state.v1` and `export.scope_faithfulness.v1` adjudication for checkpoint-bound scope-state sidecars and signed scope-faithful export packs.
- Add capability inventory entries for the new claims, the `checkpoint_scope_state_v1` artifact format, the Step 2 failure-code subset, and the newly pinned scope-state/export semantics.
- Add the scope-faithfulness CLI verification surface for export segments backed by scope-state sidecars.
- Add vendored pinned semantics for `keel.scope_state.merkle.v1`, `keel.scope_state.sidecar_format.v1`, and `keel.export.scope_faithfulness.v1`.

### Changed

- Clarify the `export.scope_identity.v1` capability description wording only; pinned semantics and verifier behavior are unchanged.

### Compatibility

- Existing v1.x packs continue to verify under the permanent pre-pinning profile.
- Existing v2.0.x packs are unchanged.
- Scope-faithfulness corpus discovery now consumes the public `keel-permit/test-vectors/verifier_claims/v0` path.

## v2.0.0 (2026-05-19)

- Add pack-pinned semantics: the verifier pins `(semantic_id, sha256)` and dispatches verification logic from a permanent, append-only allowlist. A version-pinned pack receives reproducible adjudication: future verifier releases reach the same claim verdicts or explicitly decline, and never silently reinterpret a prior pinned claim.
- Emit structured per-claim verdicts using the four-value enum `supported`, `disproved`, `insufficient_evidence`, and `unverifiable_scope`. `--json` output gains an additive `claims` array carrying these verdicts; existing top-level fields (`ok`, `self_attested`) are unchanged.
- Enforce required claims: for a pinned pack, every claim its `claim_set` marks `required` is adjudicated; a required claim with no evidence is `insufficient_evidence`; `ok` is true only when every required claim is `supported`.
- Add opt-in TSA-authenticity validation: `--tsa-ca-bundle` runs OpenSSL-backed RFC 3161 TSA trust-chain validation as a separate, opt-in trust extension. It does not check historical revocation.
- Register and adjudicate the new `permit_chain.delegation_denied_correctly.v1` claim for `permit.delegated_denied` events correctly denied under `authority-envelope.v0` semantics.
- Make the packaged verifier the single verification core. The wheel bundles the released verifier artifact set.
- Bump package metadata and module version to v2.0.0.

### Breaking changes

- For pinned packs (those carrying a `claim_set`), required-claim enforcement can fail a pack that previously passed. Legacy and unpinned exports are unaffected.

### Compatibility

- The CLI invocation surface is unchanged. Existing `export` and `checkpoint` invocations, including `python -m keel_verifier <artifact>`, work as before.
- Evidence produced by v1.x — exports and checkpoints without pinned semantics — continues to verify, evaluated under the permanent pre-pinning profile.

## v1.1.0 (2026-05-13)

- Verifies `keel.vanta.workflow_evidence/v1` sibling schema: declaration signatures, amendment ordering and signatures.
- Recognizes incident bundle `manifest_version: 2` with new `workflow_declarations.jsonl` and `workflow_amendments.jsonl` files.
- Re-derives `effective_intent_hash` (`SHA-256(declaration.intent_json ‖ ordered amendments at decision time)`) and verifies it matches the value carried in `permit.workflow_state_json`.
- Workflow declaration and amendment signatures are validated against the existing `permit_binding_signing` public-key purpose from the bundled trust root — no new key sources required.
- Backward compatibility: v1 bundles (no workflow files) verify unchanged.
- Bump package metadata and module version to v1.1.0

## v1.0.4 (2026-05-10)

- Add `refresh-keys` subcommand: pulls a fresh public-key manifest from any of the trust-root channels (Keel API, GitHub) into `~/.keel-verifier/trust-root.json`. Subsequent verifications prefer the cached manifest over the wheel-bundled trust root, so the bundled snapshot does not need to be regenerated when Keel rotates a signing key.
- Trust-root resolution order is now: explicit `--key-manifest[-url]` → cached `~/.keel-verifier/trust-root.json` → wheel-bundled `data/trust_root.json`.
- New `--source` flag on `refresh-keys` (`auto` | `api` | `github`); default `auto` tries channels in order.
- Bump package metadata and module version to v1.0.4

## v1.0.3 (2026-05-07)

- README clarity pass for verifier trust-boundary language
- Add scheduled CI check for bundled trust-root drift against live endpoints
- Bump package metadata to v1.0.3

## v1.0.2 (2026-05-07)

- Bundle permit-binding trust-root keys in `keel_verifier/data/trust_root.json`
- Add test/tool coverage for bundled trust-root key material
- Bump package metadata and module version to v1.0.2

## v1.0.1 (2026-05-07)

- Detect array-order and duplicate-sequence tampering as `WALK_SEQUENCE_INVERSION`
- Update CLI help/documentation URLs to `api.keelapi.com`
- Precision-harden README trust-boundary language
- Bump package metadata and module version to v1.0.1

## v1.0.0 (2026-05-07)

- Add `--walk-events` flag (Phase C verifier walking)
- Add `--verify-closure` flag (Phase C closure record verification)
- Add support for `closure_v2` with `dispatch_request_digest_v1` cross-reference (Phase D)
- Add `WALK_RECORD_HASH_MISMATCH`, `WALK_PREV_HASH_DISCONTINUITY`, `WALK_SEQUENCE_INVERSION`, `WALK_UNKNOWN_CHAIN_FORMAT`, `WALK_CLOSURE_SIGNATURE_INVALID`, `WALK_CLOSURE_DIGEST_MISMATCH`, `WALK_CLOSURE_DIGEST_MISSING`, `WALK_CLOSURE_DISPATCH_DIGEST_MISMATCH`, and `WALK_UNKNOWN_CLOSURE_FORMAT`
- Add `pyproject.toml` for pip-installable distribution
- PyPI package name: `keel-verifier`; console script: `keel-verify`
- Backward compat: `python -m keel_verifier` still works for existing v0.2.0 users
- Bundle production trust root with active-window metadata for currently public export/checkpoint signing keys
- Preserve the no-`app.*` import trust boundary

## v0.2.0

- Added bundled production trust-root verification by default
- Preserved `--self-attested` for development and sample artifacts
- Preserved `python -m keel_verifier <artifact>` invocation
