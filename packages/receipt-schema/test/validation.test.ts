import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { validateReceipt, type ReceiptV2 } from "../src/index.ts";

function fixture(): ReceiptV2 {
  const url = new URL("../fixtures/receipt-v2-signed.json", import.meta.url);
  const parsed = JSON.parse(readFileSync(url, "utf8")) as { receipt: ReceiptV2 };
  return structuredClone(parsed.receipt);
}

test("accepts the signed v2 fixture", () => {
  assert.deepEqual(validateReceipt(fixture()), []);
});

test("rejects a mismatched agent binding", () => {
  const receipt = fixture();
  receipt.agentMeta.agentId = "other-agent";
  assert.ok(validateReceipt(receipt).some((error) => error.includes("agentMeta.agentId")));
});

test("rejects a mismatched policy binding", () => {
  const receipt = fixture();
  receipt.policy.policyHash = `0x${"11".repeat(32)}`;
  assert.ok(validateReceipt(receipt).some((error) => error.includes("policy.policyHash")));
});

test("rejects a mismatched credential binding", () => {
  const receipt = fixture();
  receipt.credential!.ttlSeconds = 999;
  assert.ok(validateReceipt(receipt).some((error) => error.includes("ttlSeconds")));
});

test("rejects a malformed result hash", () => {
  const receipt = fixture();
  receipt.call.resultHash = "0xnot-a-hash";
  assert.ok(validateReceipt(receipt).some((error) => error.includes("call.resultHash")));
});

test("rejects an unknown outcome status", () => {
  const receipt = fixture();
  receipt.outcome = {
    status: "made-up",
    completedAt: "2026-11-06T12:00:05Z",
  };
  assert.ok(validateReceipt(receipt).some((error) => error.includes("outcome.status")));
});

test("rejects an unknown outcome source", () => {
  const receipt = fixture();
  receipt.outcome = {
    status: "success",
    source: "made-up" as never,
    completedAt: "2026-11-06T12:00:05Z",
  };
  assert.ok(validateReceipt(receipt).some((error) => error.includes("outcome.source")));
});

test("rejects a malformed authorization receipt link", () => {
  const receipt = fixture();
  receipt.authorizationReceiptId = "0xnot-a-hash";
  assert.ok(
    validateReceipt(receipt).some((error) => error.includes("authorizationReceiptId")),
  );
});

test("rejects an unsupported schema version", () => {
  const receipt = fixture() as unknown as { v: number };
  receipt.v = 3;
  assert.ok(validateReceipt(receipt as unknown as ReceiptV2).some((error) => error.includes("unsupported")));
});

test("returns validation errors instead of throwing on malformed v2 input", () => {
  const inputs: unknown[] = [
    null,
    { v: 2 },
    { v: 2, grant: {} },
    {
      v: 2,
      authorization: {},
      call: {},
      grant: {},
      intent: {},
      policy: {},
      principal: {},
      agentMeta: {},
      attestation: {},
    },
  ];
  for (const input of inputs) {
    const errors = validateReceipt(input as ReceiptV2);
    assert.ok(Array.isArray(errors));
    assert.ok(errors.length > 0);
  }
});

// ── Approval binding ────────────────────────────────────────────────────────

function withApproval(): ReceiptV2 {
  const receipt = fixture();
  receipt.approval = {
    approver: "auth0|dana",
    approverType: "human",
    method: "oidc",
    approvedAt: "2026-01-01T00:15:00Z",
    argsHash: receipt.call.argsHash,
    eventHash: `0x${"ab".repeat(32)}`,
    note: "checked ticket SUP-114",
  };
  return receipt;
}

test("accepts an approval bound to the call arguments", () => {
  assert.deepEqual(validateReceipt(withApproval()), []);
});

test("rejects an approval that covers different arguments", () => {
  const receipt = withApproval();
  receipt.approval!.argsHash = `0x${"11".repeat(32)}`;
  assert.ok(
    validateReceipt(receipt).some((error) => error.includes("approval.argsHash must match call.argsHash")),
  );
});

test("rejects an approval on a denial record", () => {
  const receipt = withApproval();
  receipt.authorization.decision = "deny";
  receipt.policy.decision = "deny";
  assert.ok(validateReceipt(receipt).some((error) => error.includes("only valid on an allow")));
});

test("rejects a malformed approval event hash", () => {
  const receipt = withApproval();
  receipt.approval!.eventHash = "0xnotahash";
  assert.ok(validateReceipt(receipt).some((error) => error.includes("approval.eventHash")));
});

function attested(overrides: Partial<NonNullable<NonNullable<ReceiptV2["outcome"]>["attestation"]>> = {}) {
  const receipt = fixture();
  const eventHash = `0x${"ab".repeat(32)}`;
  receipt.outcome = {
    status: "success",
    source: "provider_attested",
    resultHash: eventHash,
    externalRef: "re_123",
    completedAt: "2026-01-01T00:00:00Z",
    attestation: {
      provider: "stripe",
      method: "stripe-signature-hmac-sha256",
      eventId: "evt_1",
      eventType: "refund.updated",
      eventHash,
      verifiedAt: "2026-01-01T00:00:01Z",
      ...overrides,
    },
  };
  receipt.call.resultHash = eventHash;
  return receipt;
}

test("accepts a provider-attested outcome", () => {
  assert.deepEqual(validateReceipt(attested()), []);
});

test("requires attestation evidence on a provider-attested outcome", () => {
  const receipt = attested();
  delete (receipt.outcome as { attestation?: unknown }).attestation;
  assert.ok(validateReceipt(receipt).some((error) => error.includes("require outcome.attestation")));
});

test("rejects an attestation that promotes an unverified hash", () => {
  const receipt = attested();
  receipt.outcome!.resultHash = `0x${"cd".repeat(32)}`;
  assert.ok(
    validateReceipt(receipt).some((error) => error.includes("must equal the attested event hash")),
  );
});

test("rejects attestation evidence on a merely observed outcome", () => {
  const receipt = attested();
  receipt.outcome!.source = "broker_observed";
  assert.ok(
    validateReceipt(receipt).some((error) =>
      error.includes("only valid when outcome.source is provider_attested"),
    ),
  );
});

test("rejects a malformed attested event hash", () => {
  const receipt = attested({ eventHash: "0xnot-a-hash" });
  assert.ok(validateReceipt(receipt).some((error) => error.includes("eventHash must be a 32-byte hash")));
});
