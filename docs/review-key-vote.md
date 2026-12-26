# Security-key vote records

When a review rule needs a security key, a Permit carries one record per counted approval in `body.scope_evidence`: `{version, statement, proof}`. This page is enough to check one without this package. The executable examples are `tests/fixtures/review_key_vote/permit_review_key_vote_v1.json` and `permit_review_key_vote_v2.json`, exported by keel-api's own code with test keys and a throwaway test CA. `tests/test_review_key_vote_v2_sample.py` checks the second one with nothing but a cryptography library.

All digests are `sha256:` plus lowercase hex SHA-256 of RFC 8785 (JCS) bytes.

## What Keel signs

`statement` has these fields; any other set of fields is refused.

| Field | Meaning |
| --- | --- |
| `version` | `permit.review_key_vote.v1` or `.v2`, the same as the record's. |
| `tenant_id`, `project_id`, `permit_id`, `vote_id`, `approver`, `eligibility` | Whose vote it is, on which Permit, and why the approver could vote. |
| `terms`, `terms_digest` | Exactly what the approver's key signed for, and its digest. |
| `tap_digest` | Digest of `proof.tap`. |
| `credential` | The key: digest of its public key, `rp_id`, `origin`, model (`aaguid`), `registered_at`, `registration_digest` (digest of `proof.registration`), and the list of accepted models it was admitted under. |
| `status_at_approval`, `signed_at` | The key was active when the vote counted. |
| `registration` | v2 only, see below. |
| `provenance`, `issuer_key_id`, `canonical_hash`, `signature` | Digest of the statement without `canonical_hash` and `signature`, and Keel's Ed25519 signature with its Permit-binding key over the ASCII text of `canonical_hash`, `sha256:` included. |

## What the approver's key signs

`proof.tap` is a WebAuthn assertion. Its challenge is the SHA-256 of the JCS bytes of `proof.tap.commitment`, which holds `terms_digest`. So the key's signature covers the terms, and through them the Permit, the request, the review shown and the rule.

## How the key was registered (v2)

`registration` is `{kind, first_use_not_before}`.

| `kind` | Meaning | `first_use_not_before` |
| --- | --- | --- |
| `company_identity` | Registered through the company's sign-in, as every v1 key was. | `null` |
| `account` | Registered by the signed-in Keel account alone. Keel did not verify who the person is. | When the key's waiting period ended. |

The v2 terms are version `keel.step_up.review_approve.terms.v2`: the v1 terms plus `key_registration`, the registration this vote needed.

Rules:

1. An `account` key counts only if the Permit's signed `approval_requirement.auth.key_registration` is `"account"` **and** the terms' `key_registration` is `"account"`. A requirement without that field needs a company-registered key.
2. The terms may ask for more than the requirement, never for less.
3. For an `account` key, `registered_at` < `first_use_not_before` <= the tap.
4. A v1 record never speaks of registration. Versions that do not know v2 report such an approval as incomplete, never as verified.

## What it doesn't show

The kind and the waiting period are Keel's statement. The file proves the key, its hardware and what it signed. It does not prove how the key came to the account, who touched it, or that they read the terms.
