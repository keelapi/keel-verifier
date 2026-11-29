# P3 high-assurance evidence

These proposed checks describe what an offline verifier could establish given evidence from a hardware vendor, customer or provider. Each requires a trust anchor obtained independently of the Permit.

## HSM signing

**Threat.** A compromised signing host copies the decision key and signs Permits elsewhere.

**Evidence.** The Permit would carry its decision signature and a hardware security module’s signed key attestation identifying the public key, device security profile and enforced non-export policy.

**Verifier check.** Validate the attestation chain against an accepted hardware root, check the key attributes and verify the decision signature with that exact public key. This establishes key custody. An authorized caller can still submit a false decision for signing.

## TEE signing

**Threat.** A privileged host substitutes its own signer for the approved signing program.

**Evidence.** A trusted execution environment would issue a platform quote binding the signing public key to the signer’s code measurement, security version and production configuration. The Permit would carry the quote, its endorsement chain and the signature over the decision.

**Verifier check.** Verify the quote and its freshness under the platform root and applicable collateral. Compare the measurement and configuration with the customer’s accepted signer, then verify the decision under the attested key. This establishes which program controlled the signer.

## Attested evaluation

**Threat.** A host supplies a fabricated ALLOW to a genuine signer after skipping evaluation or changing the policy inputs.

**Evidence.** The measured evaluator would bind the exact request digest, applied policy snapshot digest, authenticated input commitments, decision and decision hash into an attested result.

**Verifier check.** Authenticate the evaluator measurement and the result binding. Recompute the digests for disclosed material and match the result to the independently signed Permit. Evidence from each input source would still determine which external facts the evaluator could rely on.

## Customer co-signing at the gateway

**Threat.** Keel authorizes a dispatch without the customer’s agreement. Preventing that dispatch requires a customer-controlled gateway through which provider credentials can be used only after both signatures verify.

**Evidence.** The gateway would countersign the Keel decision hash, exact dispatch request digest, tenant, destination, validity window and single-use dispatch identifier before sending the request. The Permit would carry that signature and its key identifier.

**Verifier check.** Resolve the customer’s gateway key for this tenant and signing time from customer-controlled trust material. Verify both signatures and match the signed request, destination and dispatch identifier to the execution evidence. The customer signature establishes participation in this dispatch. Proving that every dispatch passed through the gateway would also require evidence of its enforcement configuration.

## Provider-signed receipts

**Threat.** Keel reports success after sending a request that the provider rejected, accepted for later processing or completed with a different result.

**Evidence.** The Permit would carry the provider’s original signed receipt bytes and key identifier. The signed fields would identify the transaction, the state the provider asserts and any claimed resulting value. Authenticated dispatch evidence would connect that transaction to this exact request.

**Verifier check.** Verify the provider’s signature under an independently trusted provider key valid at signing. Check the transaction binding, state semantics and any replay or supersession rules in the provider’s receipt format. Render an acceptance as acceptance. Report a completed effect or an after-value only when the provider signs that specific claim.
