#!/usr/bin/env node
/**
 * Investor demo: a real local Tessera broker enforces a refund policy.
 *
 *   1. Agent asks to refund $5,000 -> DENIED by policy (no credential, no provider call)
 *   2. Agent asks to refund $42   -> ALLOWED, mock Stripe refund proxied, signed receipt
 *   3. Offline verifier accepts the signed record
 *   4. One byte is changed in the record -> verifier fails: TAMPER TEST FAILED
 *
 * Requires the broker on BROKER_URL and the mock Stripe upstream on MOCK_STRIPE_URL.
 * Outputs receipts and a transcript under OUT_DIR.
 */
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const BROKER_URL = (process.env.BROKER_URL ?? "http://127.0.0.1:8799").replace(/\/$/, "");
const OUT_DIR = process.env.OUT_DIR ?? mkdtempSync(join(tmpdir(), "tessera-investor-demo-"));
let signer = process.env.EXPECTED_SIGNER ?? "";
const VERIFIER = process.env.VERIFIER_CLI ?? "packages/verifier/dist/cli.js";
const DEMO_KEY = process.env.TESSERA_DEMO_KEY ?? "tsk_demo_local";
const DOMAIN = {
  chainId: Number(process.env.CHAIN_ID ?? 84532),
  verifyingContract:
    process.env.RECEIPT_ANCHOR_ADDRESS ?? "0x0000000000000000000000000000000000000000",
};

mkdirSync(OUT_DIR, { recursive: true, mode: 0o700 });

const transcript = [];
function say(line = "") {
  transcript.push(line);
  console.log(line);
}

async function api(path, init = {}) {
  const response = await fetch(`${BROKER_URL}${path}`, {
    ...init,
    headers: {
      authorization: `Bearer ${DEMO_KEY}`,
      "content-type": "application/json",
      ...(init.headers ?? {}),
    },
  });
  const text = await response.text();
  let body;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  return { response, body };
}

function short(value, length = 16) {
  const text = String(value ?? "");
  return text.length > length ? `${text.slice(0, length)}…` : text;
}

say("Tessera — proof of action for AI agents");
say("Real local broker · mock Stripe upstream · policy: refunds capped at $100");
say("");

// 1. Install the refund policy (max $100).
const policy = {
  id: "refund-policy",
  version: 1,
  name: "Refund policy — auto-approve up to $100",
  grants: [
    {
      resource: "stripe:refunds.create",
      constraints: [{ type: "max_number", field: "amount", value: 100 }],
    },
  ],
  fail_open: false,
  mode: "enforce",
};
const putPolicy = await api("/v1/policies/refund-policy", {
  method: "PUT",
  body: JSON.stringify(policy),
});
if (!putPolicy.response.ok) {
  console.error("failed to install policy:", putPolicy.response.status, putPolicy.body);
  process.exit(1);
}
say("Policy installed: refund-policy v1 (max refund $100)");
say("");

// 2. Agent attempts a $5,000 refund.
say("1) Agent: refund $5,000 for charge ch_demo_5000");
const denied = await api("/v1/authorize", {
  method: "POST",
  body: JSON.stringify({
    agentId: "support-refund-agent",
    userId: "user_42",
    tool: "stripe.refunds.create",
    intent: "refund $5,000 duplicate charge",
    args: { amount: 5000, charge: "ch_demo_5000", currency: "usd" },
  }),
});
if (!denied.response.ok) {
  console.error("authorize failed:", denied.response.status, denied.body);
  process.exit(1);
}
const denial = denied.body;
if (!signer) signer = String(denial.receipt?.attestation?.signerKeyId ?? "");
if (!signer) {
  console.error("broker response did not include a signer key id");
  process.exit(1);
}
// codeql[js/http-to-file-access]
writeFileSync(join(OUT_DIR, "denial.json"), JSON.stringify({ domain: DOMAIN, receipt: denial.receipt }, null, 2));
say(`   decision:   ${String(denial.decision).toUpperCase()}`);
say(`   reason:     ${denial.reason}`);
say(`   credential: ${denial.credential ? "issued" : "none issued"}`);
say(`   receipt:    ${short(denial.receiptId, 24)} (signed denial)`);
say("");

// 3. Agent processes a $42 refund.
say("2) Agent: refund $42 for charge ch_demo_42");
const allowed = await api("/v1/authorize", {
  method: "POST",
  body: JSON.stringify({
    agentId: "support-refund-agent",
    userId: "user_42",
    tool: "stripe.refunds.create",
    intent: "refund $42 duplicate charge",
    args: { amount: 42, charge: "ch_demo_42", currency: "usd" },
  }),
});
if (!allowed.response.ok) {
  console.error("authorize failed:", allowed.response.status, allowed.body);
  process.exit(1);
}
const auth = allowed.body;
if (auth.decision !== "allow" || auth.credential?.material?.kind !== "grant") {
  console.error("expected an allowed grant:", auth);
  process.exit(1);
}
if (auth.receipt?.attestation?.signerKeyId && String(auth.receipt.attestation.signerKeyId) !== signer) {
  console.error("allowed receipt signer does not match the denial receipt signer");
  process.exit(1);
}
const grant = auth.credential.material;
const proxied = await api("/v1/proxy", {
  method: "POST",
  body: JSON.stringify({
    grantId: grant.grantId,
    argsHash: auth.credential.argsHash,
    method: "POST",
    path: "/v1/refunds",
    contentType: "application/x-www-form-urlencoded",
    body: "charge=ch_demo_42&amount=42",
  }),
});
if (!proxied.response.ok) {
  console.error("proxy failed:", proxied.response.status, proxied.body);
  process.exit(1);
}
const refund = JSON.parse(proxied.body.body);
const actionRecord = {
  domain: DOMAIN,
  authorization: auth.receipt,
  outcome: proxied.body.outcomeReceipt,
};
const recordPath = join(OUT_DIR, "allowed-action.json");
// codeql[js/http-to-file-access]
writeFileSync(recordPath, JSON.stringify(actionRecord, null, 2));
say(`   decision:   ${String(auth.decision).toUpperCase()}`);
say(`   credential: broker-held grant (never sent to the agent)`);
say(`   provider:   mock Stripe refund ${refund.id} — ${refund.status}`);
say(`   outcome:    ${proxied.body.outcomeReceipt?.outcome?.source ?? "broker_observed"}`);
say(`   receipt:    ${short(auth.receiptId, 24)}`);
say(`   signer:     ${signer}`);
say("");

// 4. Independent offline verifier: valid record.
say("3) Independent CLI verifier — signed record");
const verifyValid = spawnSync(
  process.execPath,
  [VERIFIER, recordPath, "--expected-signer", signer],
  { encoding: "utf8" },
);
const validOutput = (verifyValid.stdout ?? "").trim();
say(validOutput);
if (verifyValid.status !== 0) {
  console.error("expected valid verification to exit 0");
  process.exit(1);
}
say("");

// 5. Tamper with exactly one byte in the signed tool name, then verify again.
const tamperedPath = join(OUT_DIR, "allowed-action-tampered.json");
const originalBytes = readFileSync(recordPath);
const needle = Buffer.from('"stripe.refunds.create"');
const needleAt = originalBytes.indexOf(needle);
if (needleAt === -1) {
  console.error("could not locate signed tool field to tamper");
  process.exit(1);
}
const tamperedBytes = Buffer.from(originalBytes);
const byteOffset = needleAt + needle.length - 2; // final 'e' before closing quote
tamperedBytes[byteOffset] = tamperedBytes[byteOffset] === 0x65 ? 0x66 : 0x65; // e -> f
let differing = 0;
for (let index = 0; index < originalBytes.length; index += 1) {
  if (originalBytes[index] !== tamperedBytes[index]) differing += 1;
}
if (differing !== 1) {
  console.error(`expected exactly one changed byte, got ${differing}`);
  process.exit(1);
}
writeFileSync(tamperedPath, tamperedBytes);
say(`4) Modify exactly one byte in the signed record (${differing} byte changed)`);
const verifyTampered = spawnSync(
  process.execPath,
  [VERIFIER, tamperedPath, "--expected-signer", signer],
  { encoding: "utf8" },
);
const tamperedOutput = (verifyTampered.stdout ?? "").trim();
say(tamperedOutput);
if (verifyTampered.status === 0) {
  console.error("expected tampered verification to fail");
  process.exit(1);
}
say("");
say("TAMPER TEST FAILED");
say("");
say("Tessera — proof of action for AI agents · thetessera.xyz");

// codeql[js/http-to-file-access]
writeFileSync(join(OUT_DIR, "transcript.txt"), `${transcript.join("\n")}\n`);
