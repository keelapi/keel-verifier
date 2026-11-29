# AI Permit evidence contract v1

This contract defines the bytes an issuer signs and an offline verifier checks. The executable examples are the signed files in `tests/fixtures/evidence_contract_v1/`. Use its local `key_manifest.json` as the trust input. Its public keys authorize test data only. The generator creates fresh Ed25519 key pairs, a tenant HMAC key and per-field salts for each run. Only public keys and the selected synthetic openings are serialized.

## Decision and review

The existing `body.permit_decision` carries a `permit.decision.v1` signature. Its canonical payload binds the permit ID, policy, request fingerprint and `resource_attributes_canonical_hash`. Recompute the latter over RFC 8785 JSON Canonicalization Scheme (JCS) bytes of `permit_decision.resource_attributes_json`. Verify the native binding hash and Ed25519 signature with the trusted permit-binding key under the native binding version. The decision hash in this contract is the existing unprefixed lowercase `binding_canonical_hash`. New evidence belongs in the signed resource attributes. The receipt can repeat them for display. A verifier reads the copy authenticated by the decision and checks any duplicate it uses.

| Signed attribute | Meaning |
| --- | --- |
| `tenant_id`, `requester_principal_id` | Tenant scope and the authenticated requester's stable ID used for separation of duties. The tenant must match the signed organization ID when supplied. |
| `approval_requirement` | The policy's requirement fixed before review. An explicit threshold of zero means approval is unnecessary. |
| `reviewed_document_digest` | `sha256:` plus lowercase hex SHA-256 of JCS of the server's exact review content. For a string, canonicalize the string itself. The review UI displays the supplied content unchanged. |
| `full_request_hash` | For a new review, `sha256:` plus lowercase SHA-256 of the RFC 8785 bytes of the full canonical request frozen before review. The preimage is the validated PermitRequest.model_dump(mode='json', exclude_none=True) at issuance, before redaction or formatting. The redacted document includes both this hash and the signed decision’s `final_request_hash`, including JSON null when absent. |
| `review_transaction_digest` | Hash the JCS object with exactly `tenant_id`, `permit_id`, `request_fingerprint`, `full_request_hash`, `final_request_hash` and `reviewed_document_digest` using prefixed SHA-256. Copy the signed payload’s `request_fingerprint` and `final_request_hash` verbatim. The latter is bare lowercase SHA-256 or JSON null. Historical decisions without `full_request_hash` use the original four-member object, omitting both `full_request_hash` and `final_request_hash`. |
| `review_withheld_count` | The number of material facts marked `withheld` in the reviewed document, a nonnegative integer signed into the decision. |
| `assurance_profile` | `required_assurance` and `provided_evidence`, described below. |

The approval requirement has these fields.

| Field | Meaning |
| --- | --- |
| `threshold` | Nonnegative integer giving the number of eligible approvals required. An absent requirement on a legacy permit is reported as “approval requirement: not established for this permit version”. |
| `eligible` | Method-specific eligibility as defined below. Omit sensitive group names. |
| `auth` | `methods` is the allowed list of IdP methods ending in `_sso`, `webauthn_passkey`, `webauthn_hardware`, `keel_operator_key` and `keel_review`. `mfa` is `required` or `optional`. `hardware_key` is a boolean. |
| `separation_of_duties` | A list of applicable rules. `not_requester` compares authenticated principal IDs. `distinct_approvers` requires distinct accounts. `distinct_people` requires trusted person-level identity mapping and cannot be established from account IDs alone. |
| `timeout`, `review_document` | ISO 8601 positive duration for review, and `required` or `optional`. Approval must be within both the review window starting at issuance and the permit validity window. Require fresh authenticated sign-in within the policy's timeout at approval. All instants carry UTC offsets. |

A positive requirement supplies eligibility for each listed method. Missing method-specific fields return `INCOMPLETE / APPROVAL_REQUIREMENT_FORMAT`.

- An IdP method uses `eligible.group`, `eligible.idp` and `eligible.idp_issuer`. Compare the immutable group, exact issuer, and method `<idp>_sso` with the signed approval. `group_name` is optional display text. Keel's record of validated sign-in is **Attested by Keel**.
- A credential method uses the signed `permit_co_signature_requirement_v1` signer set and trusted expansion in `permit.co_signature.quorum.v1`, or the supplemental review requirement linked to the signed eligible IdP approvers. The member assertion is **Signed by credential (WebAuthn)**. The trusted registry and signer-set expansion attest to enrollment and eligibility. The signed decision binds guest selector HMACs. At export time, Keel resolves those frozen commitments to the guest principals in accepted invitations and attests to that mapping in the export. The decision signature covers the commitments. The export covers the resolved mapping. Hardware requires a `hardware_attested` policy and a Keel-verified packed attestation for each counted key, including any AAGUID restriction. The verified attestation finding is bound to the key in the signed registry. An observed AAGUID, device name or attestation format alone cannot establish hardware assurance.
- An operator-key method uses `eligible.principal_id` or `eligible.operator_registry: true` for the tenant's operator registry. The scope record `permit.operator_approval.v2` carries the existing operator signature slot and its key-status evidence. Verify the actual decision and issuer-signature hashes, signer, account, time window and existing account key-status recipe. Its provenance reads **Keel's operator key · Attested by Keel**.
- A Keel review uses `eligible.principal_id` or `eligible.group`. Keel attests to the policy admission of a reviewer using the existing `permit.review_transition.v1` signature over the approval event. Match the permit, project, approval decision and window. When the requirement names a `principal_id`, match it to the signed transition's actor. For a group, team or role, Keel attests to membership or role eligibility. The verifier has no independent membership check. This method supplies one vote and reports **Keel review transition · Attested by Keel**.

A native execution Permit whose signed decision cites a reviewed Permit carries the original signed decision, review transition and approval evidence in `permit.native_review_parent.v1`. The verifier matches the tenant, project, cited Permit ID and canonical native action and verifies the earlier approval independently. Each decision keeps its own provider-request binding.

A review document lists its material facts in `material_facts`, an array of objects containing `field_id` and `status`. Status is `shown`, `revealable` or `withheld`. The reviewed-document digest covers this manifest and the full request hash. An eligible signed-in reviewer may reveal a revealable leaf through the audited review endpoint. Exports carry the digests and the withheld count. The full request, manifest and revealed leaf values stay in the review service. New tailored and generic reviews account for every leaf of the canonical request. When a shown template field presents the same authenticated source, its optional `request_paths` array records the covered JSON Pointers once.

A positive signed withheld count renders as `review: partial view (N withheld)` in Approval. A partial view allows approval unless the signed `approval_requirement.require_complete_view` is true. Under that policy, an approval with any withheld material fact violates the requirement. The signed count reports what Keel made available in the document. It cannot establish that the reviewer opened a revealable field.

Generate each tenant's HMAC key separately using cryptographically secure randomness. The stable principal ID is the ASCII prefix `hmac-sha256:` followed by lowercase hexadecimal HMAC-SHA-256 under that key over JCS bytes of the two-element array `[idp_issuer, subject]` from the validated credential. Inputs are exact, case-sensitive strings. Use the same derivation for a human requester and approver. Keep the key and raw subject private. A stable ID establishes account equality within a tenant across sign-ins and disclosure modes. Changing the key changes the IDs.

## Approval statement

Append one signed statement to the existing `body.scope_evidence` array per approver. New statements use `permit.idp_approval.v2`. Historical held decisions without full request evidence retain `permit.idp_approval.v1` and their original review transaction. The statement is a flat object. Hash the JCS of **all** its fields except `canonical_hash` and `signature`. Store the result as `canonical_hash` with the `sha256:` prefix. The Keel signing key signs the UTF-8 bytes of that complete prefixed hash. Encode `signature` as `ed25519:` plus padded standard Base64. Resolve `issuer_key_id` in the trusted manifest under purpose `permit_binding_signing` at `signed_at`. Verify the recomputed hash and the signature independently of the export envelope.

| Signed fields | Meaning |
| --- | --- |
| `version`, `issuer_key_id`, `provenance` | Keel is the issuer of the validation record. Provenance is `Attested by Keel`. |
| `tenant_id`, `permit_id`, `approval_id` | Tenant and permit must match the signed decision. Each approval has a distinct immutable ID. |
| `permit_decision_hash`, `review_transaction_digest`, `reviewed_document_digest` | All three must match the authenticated decision and review. Recompute the transaction digest using the exact signed inputs above. Preserve the historical reviewed hash when linking to an execution Permit. |
| `approver` | `principal_id`, `idp_issuer`, and `display_commitment` to the identity value captured at approval. Capture names, emails, or raw subjects for authorized disclosure only. |
| `eligibility` | Immutable `group`, boolean `eligible`, `checked_at`, and `source` (for example `okta_groups_claim`). Eligibility is the issuer's recorded check. |
| `method`, `sign_in` | The validated sign-in method and `auth_time`, `amr`, `acr` when returned, and `id_token_digest` (prefixed SHA-256 of the original compact token's ASCII bytes). Record only returned correlation IDs as `session_id_commitment` or `transaction_id_commitment`. |
| `decision`, `signed_at` | `approve` or `reject`, and the server-recorded UTC approval time. Only valid approvals count toward quorum. |
| `challenge_nonce_digest`, `challenge_issued_at` | Required in v2. The first is a domain-separated digest of the authenticated review challenge nonce. The second is the UTC issue time derived from its authenticated epoch-second value. |
| `challenge_expires_at` | New v2 statements sign the UTC expiry fixed when the challenge is served. It may include fractional seconds up to microsecond precision. |
| `hardware` | For hardware credentials only, `aaguid`, `model`, `attested`. Verifying a hardware model requires independently verified attestation evidence. |

For v2, decode the challenge nonce's 48 lowercase hexadecimal characters to 24 bytes. Hash the ASCII bytes of `keel.review_challenge_nonce.v1`, one zero byte, then the 24 nonce bytes with SHA-256. Encode `challenge_nonce_digest` as `sha256:` followed by the 64 lowercase hexadecimal digits. The statement signs the digest and `challenge_issued_at`. Approval displays the entire digest. The issuer bounds the signed expiry by the earliest of 15 minutes after issue, the signed-in reviewer’s session expiry, the review deadline and the permit expiry. The verifier requires `challenge_issued_at − 30 seconds ≤ signed_at < challenge_expires_at`. The expiry must fall between issue and 15 minutes after issue, inclusive, and at or before the signed permit expiry when present. The separate decide attempt retains its own 120-second lifetime. For historical v2 statements without an expiry, accept `challenge_issued_at ≤ signed_at ≤ challenge_issued_at + 120 seconds`, inclusive.

Two authenticated v2 statements in the same permit or verified bundle that reuse a nonce digest yield UNSATISFIED, reason `APPROVAL_NONCE_REUSED`, exit 1. This includes the reviewed and execution permits in a journey. An offline verifier detects reuse among the supplied statements. Keel's atomic challenge spending enforces single use across sessions and requests. The verifier applies the original v1 checks to v1 statements, which contain no signed nonce evidence.

The server fixes the request, review content and transaction digest before issuing a single-use challenge. At approval, verify the challenge, current server-side identity and eligibility, credential freshness, transaction binding and separation of duties. Consumption and recording are atomic. A replay carries no second approval. The statement records claims validated by Keel. Customer IdP records can corroborate sign-in. A logged sign-in alone gives no evidence of clicking Approve. P0 relies on Keel's UI displaying the fixed content. WebAuthn and operator approvals use their existing versioned signature formats. Their provenance depends on each checked signature.

### A held decision and its successor

For a held Permit, the approval's `permit_id`, decision hash, reviewed-document digest and transaction digest always identify the original signed held decision. Preserve the original approval bytes and signature across transitions and exports. When the same permit changes state, verify its native signed review transition against the held decision. When Keel issues a distinct successor ALLOW, the export must carry the original signed decision, approvals, and successor decision. In the existing MCP journey format these decisions are in `reviewed_permit_bundle` and `execution_permit_bundle`. Verify the transition and both decision bindings. The successor's signed `mcp_review_resume_v1.reviewed_permit_id` must select the held permit, the project and tenant must match, and the existing journey linkage must establish the same action, fact profile and exact request digest. Recompute the review transaction digest using the **held** permit ID and fingerprint, then independently check the approval requirement and transaction against that reviewed decision. The successor must satisfy its own signed requirements as well. Report the historical approval as authorizing the reviewed transaction only when this chain verifies. A required parent proof that is missing leaves the successor incomplete. A positively conflicting signed link violates the requirement.

## Commitments and disclosure

New commitments use `{"method":"keel.salted_sha256_jcs.v2","digest":"sha256:…"}`. Hash the RFC 8785 bytes of exactly this object.

```json
{
  "profile": "keel.salted_sha256_jcs.v2",
  "tenant_id": "<tenant>",
  "permit_id": "<permit UUID>",
  "approval_id": "<approval UUID or null for an authorization fact>",
  "field_path": "/approver/display_commitment",
  "salt": "<unpadded base64url of 24 random bytes>",
  "value": "Fixture Approver"
}
```

Use a fresh secret 192-bit salt per field per approval, including when the same value recurs. Preserve the value's JSON type and exact value. `field_path` is the canonical JSON Pointer relative to the statement or authorized facts. IDs and the path come from the authenticated target. Compare the full digest using the signed method. Legacy `keel.salted_sha256_jcs.v1` retains its original JCS preimage of `{profile,salt,value}`. Its weaker binding is reported as such.

Named exports use the existing `body.selective_disclosures` array. An external `--openings` file has the same array shape. Each `keel.permit_selective_disclosure.v1` record has its existing `permit_id`, `disclosure_id`, `fact_profile_id`, `audience`, `reason`, `disclosed_at` and `fields`. An approval opening has `disposition: "opening"`, `path: "/approvals/<approval UUID>/<field…>"`, and `opening: {"nonce": "<salt>", "value": …}`. The UUID locates an authenticated statement, never a positional array index. The suffix beginning with the slash is the committed `field_path`. For a permit fact, the path directly locates the signed fact and `approval_id` in the preimage is JSON null. Read the comparison digest from that signed target. A digest supplied only by a disclosure has no authority. Reject a mismatched permit, profile, approval, field or salt before presenting a name. Only `opening` entries reveal commitments. Other existing dispositions, including `cleartext`, prove no commitment opening.

Protected exports withhold openings. Named and Protected exports share the same decision and approvals. A matching disclosure changes only what the holder can read. An invalid supplied opening fails that presentation with `TAMPERED`, exit 1, even when the independent authorization check succeeds. Deleted material may be unrecoverable.

### Limits

Both `full_request_hash` and `request_fingerprint` are unsalted. A holder who knows the other inputs can confirm a guess for a low-entropy withheld value by recomputing the corresponding hash.

## Assurance, sources and verdict

Sign `assurance_profile.required_assurance` including the required integer `quorum` and boolean `phishing_resistant`, `hardware_key` and `timestamp`. Required quorum must agree with `approval_requirement.threshold`. `provided_evidence` lists the evidence kinds present at decision issuance, for example `recorded`, `identity-corroborated`, `cryptographically signed`, or `independently authorized`. Later statements have their own signatures. Compute `verified_assurance` from authenticated evidence and trust inputs. An empty list at issuance records no completed approvals at that time. Plans do not enter the signed assurance profile.

Each claim preserves its provenance. Values are `Attested by Keel`, `Signed by IdP`, `Signed by credential (WebAuthn)`, `Attested by customer`, `Signed by provider` and `Independently timestamped`. The human output names the evidence source once per section. Stronger sources require verification of the corresponding independent signature or timestamp. Attribute Keel-signed OIDC validation to Keel.

| Verdict | Exit | Evidence |
| --- | --- | --- |
| VERIFIED | 0 | The authentic evidence meets its required assurance. This includes a signed refusal with no execution evidence. |
| INCOMPLETE | 1 | Authentic evidence is missing a requirement, for example an ALLOW issued without its required approvals. |
| UNSATISFIED | 1 | Authentic evidence shows a violation, including a duplicate approver, wrong eligible group, requester approving their own request where forbidden, or execution after DENY. |
| INSUFFICIENT ASSURANCE | 1 | The authenticated evidence falls below the customer's `--require-profile`. |
| TAMPERED | 1 | Signed contents, a signature, a bound digest, or a presented opening fails its integrity check. |
| UNTRUSTED SIGNER | 1 | The signer is unknown or outside the accepted trust policy or pin. |
| UNSUPPORTED | 1 | The schema, algorithm or registry pin cannot be interpreted. Supply a reason code. |

Exit 2 is reserved for invalid CLI usage. Existing JSON output keys remain compatible. Name the trust source explicitly. Missing signatures on required approvals lead to INCOMPLETE. A post-signing edit to a complete export fails the outer integrity check before policy evaluation. Protected and valid Named views yield the same verdict and quorum.

## Core-only verification

`--core-only` explicitly selects the independently signed decision and its individually signed, bound statements. Require a trusted decision key, recompute the signed resource-attribute and decision hashes, and verify all required approval statements. Evaluate openings against authenticated commitments. The holder can omit `signature_envelope`, `artifact_ref`, and optional openings. Treat all remaining outer-only facts (including dispatch, provider outcomes, display names and reported key status) as unverified. Never infer that a missing optional record establishes non-execution. Normal export verification always checks the complete outer signature. An invalid signature must never trigger an automatic core-only fallback.

## Money and filenames

Use JSON integers in minor units (`amount_minor`) plus the currency code (`currency`). JCS numbers must be exactly representable as safe integers. For example, USD 50.00 is `{"amount_minor":5000,"currency":"USD"}`.

Lowercase the registry acronym, append a hyphen, the full lowercase permit UUID and `.json`. The acronym must match `^AI-P(T[A-Z]{1,6}|-[A-Z]{2,4})?$`. Examples include `ai-ptgga-<uuid>.json`, `ai-p-rs-<uuid>.json` and the fallback `ai-p-<uuid>.json`. Use the server's Content-Disposition filename for downloads.

## Vector inputs

Every case directory has `permit.json` and `expected.json` with the verdict and exit code. Use the shared manifest for every case, including `untrusted_signer`. Use `--core-only` for `disclosure_deleted`. The `named/openings.json` file can also be supplied externally with `protected/permit.json`. Protected, Named and disclosure-deleted share byte-identical signed decisions and approval statements. The wrong-opening and copied-opening fixtures are independently signed complete exports so that their disclosure checks are reached. The tampered fixture removes the approval after the outer signature. Legacy carries no new approval requirement. Run `python scripts/generate_evidence_contract_v1.py --v2-only` to replace just the v2 cases and their keys in the shared manifest. Running the same command without the option regenerates both sets together.

## Customer assurance checks

Supply `--require-profile policy.json` with a local JSON object such as `{"required_assurance":{"quorum":2,"phishing_resistant":true,"timestamp":true}}`. Optional boolean requirements also include `hardware_key`, `identity_corroborated` and `customer_signed_policy`. A signature over the transaction establishes credential possession under the registered key. A qualifying approver quorum requires distinct eligible approvers and WebAuthn user verification. Keel attests to the registration and the reviewed document binding. The credential signs the decision challenge. The signed challenge does not establish that the holder read the displayed text. Protected exports omit the AAGUID and attestation statement. The credential public key still correlates approvals by the same credential holder across permits. The verifier needs its credential identifier to bind each assertion to the registered key. A credential AAGUID or backup flag cannot establish a hardware model. A miss against the supplied profile produces INSUFFICIENT ASSURANCE (exit 1). An unreadable or invalid customer input is invalid CLI usage (exit 2).

Optional `customer_policy_keys` in the local profile is an array of trust anchors with `tenant_id`, `key_id` and `public_key` (Ed25519, `ed25519:<standard base64>`). The customer signs the RFC 8785 encoding of the policy statement before adding its signature. The statement identifies the tenant, policy ID, version and SHA-256 digest of the RFC 8785 policy definition. The Keel decision commits to the complete statement. Verification establishes customer authorship of the cited policy digest. Keel attests to its use in the decision.

Use `--idp-records records.json` with a trusted customer export and the openings for each committed Okta session or transaction reference. Wrap the ordinary System Log event array as `{"tenant_id":"<Keel tenant>","issuer":"<Okta OIDC issuer>","records":[...]}`. The customer supplies those two scope fields when extracting the array from its Okta tenant or SIEM. Raw events alone do not identify the Keel tenant. The verifier compares the disclosed references with `authenticationContext.externalSessionId` and `transaction.id` on the same successful sign-in event. Distinct approval principals require distinct customer identities. A match corroborates sign-in. The signed approval record identifies the approval action. A withheld opening is INCOMPLETE and a failed comparison to supplied records is UNSATISFIED.

## Proposed transparency commitment

A future transparency log would receive a domain-separated SHA-256 commitment to the signed decision, including its canonical decision hash and signing-key identifier, with fresh secret randomness for that log entry. An inclusion proof and a signed log checkpoint would let a holder demonstrate that this exact commitment was present by a given checkpoint. The log entry would contain neither identities nor openings.
