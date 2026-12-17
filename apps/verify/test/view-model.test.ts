import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { verifyReceipt } from "@tessera-verify/verify";

import { buildTrustView, extractRecords, tamperPayload } from "../src/view-model.js";

const fixture = JSON.parse(
  readFileSync(new URL("../../../packages/receipt-schema/fixtures/receipt-v2-signed.json", import.meta.url), "utf8"),
) as {
  domain: { chainId: number; verifyingContract: string };
  expectedSigner: string;
  receipt: Record<string, any>;
};

test("builds the chain-of-trust entities from a signed receipt", () => {
  const view = buildTrustView({
    authorization: fixture.receipt,
    verification: { valid: true, recovered: fixture.expectedSigner },
  });
  assert.equal(view.entities.length, 8);
  assert.equal(view.entities.find((entity) => entity.id === "agent")?.title, "billing-agent");
  assert.equal(view.entities.find((entity) => entity.id === "tool")?.title, "stripe.refunds.create");
  assert.equal(view.entities.find((entity) => entity.id === "signature")?.state, "valid");
  assert.equal(view.enforcement.level, "Level 1");
  assert.match(view.summary, /billing-agent/);
});

test("labels scoped credentials and caller-asserted authority", () => {
  const scoped = buildTrustView({
    authorization: {
      ...fixture.receipt,
      credential: { issuer: "stripe" },
    },
    verification: { valid: true, recovered: fixture.expectedSigner },
  });
  assert.equal(scoped.enforcement.level, "Level 2");
  assert.equal(scoped.enforcement.label, "Level 2 · scoped credential");

  const caller = buildTrustView({
    authorization: {
      ...fixture.receipt,
      credential: {},
    },
    verification: { valid: true, recovered: fixture.expectedSigner },
  });
  assert.equal(caller.enforcement.level, "Caller-asserted");
  assert.equal(caller.enforcement.label, "Caller-asserted authority");
});

test("labels a bearer credential with agent-reported outcome as Level 2", () => {
  const view = buildTrustView({
    authorization: {
      ...fixture.receipt,
      credential: {
        issuer: "stripe",
        credentialType: "bearer",
        thumbprint:
          "0x9c29b0e8ec6ea8afe8cc0dbd07857e22a9c936a1eefa75184d1a86247d1a8d97",
        singleUse: true,
        ttlSeconds: 30,
      },
    },
    outcome: {
      ...fixture.receipt,
      outcome: {
        status: "success",
        source: "agent_reported",
        resultHash: `0x${"55".repeat(32)}`,
      },
    },
    verification: { valid: true, recovered: fixture.expectedSigner },
  });
  assert.equal(view.enforcement.level, "Level 2");
  assert.equal(view.enforcement.label, "Level 2 · scoped credential");
});

test("shows the recovered signer, not the signer claimed inside the record", () => {
  const view = buildTrustView({
    authorization: {
      ...fixture.receipt,
      attestation: {
        signerKeyId: "0x000000000000000000000000000000000000dEaD",
      },
    },
    verification: { valid: true, recovered: fixture.expectedSigner },
  });
  const signature = view.entities.find((entity) => entity.id === "signature");
  assert.equal(signature?.hash, fixture.expectedSigner);
  assert.match(String(signature?.detail), /Recovered/);
  assert.doesNotMatch(String(signature?.detail), /0x000000000000000000000000000000000000dEaD/i);
});

test("tampering one signed field invalidates the receipt", () => {
  const tampered = tamperPayload({ receipt: fixture.receipt });
  const result = verifyReceipt(
    tampered.receipt as never,
    fixture.domain,
    fixture.expectedSigner,
  );
  assert.equal(result.valid, false);
  assert.equal(result.matchesExpected, false);
});

test("extractRecords supports direct receipts and chains", () => {
  const direct = extractRecords({ receipt: fixture.receipt });
  assert.equal(direct.authorization?.agent, "billing-agent");
  const chain = extractRecords({
    entries: [
      { receipt: fixture.receipt },
      { receipt: { ...fixture.receipt, nonce: "0x02" } },
    ],
  });
  assert.equal(chain.chainLength, 2);
  assert.equal(chain.authorization?.nonce, "0x02");
});

test("labels a denial as policy-denial, not an executed action", () => {
  const denial = buildTrustView({
    authorization: {
      ...fixture.receipt,
      authorization: { ...fixture.receipt.authorization, decision: "deny" },
      credential: {},
      grant: { ...fixture.receipt.grant, status: "denied", ttlS: 0 },
    },
    verification: { valid: true, recovered: fixture.expectedSigner },
  });
  assert.equal(denial.enforcement.level, "Policy denial");
  assert.equal(denial.entities.find((entity) => entity.id === "credential")?.state, "missing");
  assert.match(denial.summary, /denied/);
});

test("a provider-attested outcome is labelled above plain observation", () => {
  const eventHash = `0x${"ab".repeat(32)}`;
  const attested = buildTrustView({
    authorization: fixture.receipt,
    outcome: {
      ...fixture.receipt,
      outcome: {
        status: "success",
        source: "provider_attested",
        resultHash: eventHash,
        externalRef: "re_1",
        completedAt: "2026-11-11T12:00:05Z",
        attestation: {
          provider: "stripe",
          method: "stripe-signature-hmac-sha256",
          eventId: "evt_1",
          eventType: "refund.updated",
          eventHash,
          verifiedAt: "2026-11-11T12:00:06Z",
        },
      },
    },
    verification: { valid: true, recovered: fixture.expectedSigner },
  });
  assert.equal(attested.enforcement.level, "Level 1+");
  const entity = attested.entities.find((item) => item.id === "provider-attestation");
  assert.equal(entity?.state, "valid");
  assert.match(String(entity?.title), /stripe refund\.updated/);
  assert.equal(
    attested.entities.find((item) => item.id === "outcome")?.detail,
    "Provider-signed event, signature verified by the broker",
  );
});
