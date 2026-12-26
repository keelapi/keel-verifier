// Checks typed_v1.json with Node's own Ed25519 code, sharing nothing with keel-verifier.
// Run: node tests/vectors/signatures/check_typed_v1.mjs
import { createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";

const vectors = JSON.parse(readFileSync(new URL("./typed_v1.json", import.meta.url), "utf8"));
const raw = Buffer.from(vectors.keys.a.public_key.slice("ed25519:".length), "base64");
const key = createPublicKey({
  key: { kty: "OKP", crv: "Ed25519", x: raw.toString("base64url") },
  format: "jwk",
});

function check(row) {
  let message = Buffer.from(row.digest, "ascii");
  if (Object.hasOwn(row, "signature_message")) {
    if (row.signature_message !== "dsse-digest-v1") return "signature_message_unsupported";
    const type = `application/vnd.keel.${row.checked_as}.digest.v1`;
    message = Buffer.from(
      `DSSEv1 ${Buffer.byteLength(type)} ${type} ${message.length} ${row.digest}`,
      "ascii",
    );
  } else if (row.checked_as === "step_up_export") {
    return "signature_message_required";
  }
  const signature = Buffer.from(row.signature.slice("ed25519:".length), "base64");
  return verify(null, message, key, signature) ? "valid" : "signature_invalid";
}

const wrong = vectors.cases.filter(
  (row) => check(row) !== row.reason || row.accepted !== (row.reason === "valid"),
);
for (const row of wrong) console.error(`${row.id}: got ${check(row)}, expected ${row.reason}`);
console.log(`${vectors.cases.length - wrong.length} of ${vectors.cases.length} vectors agree`);
process.exit(wrong.length || !vectors.cases.length ? 1 : 0);
