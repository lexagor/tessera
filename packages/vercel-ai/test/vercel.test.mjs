import assert from "node:assert/strict";
import { test } from "node:test";

import { wrapVercelTool } from "../dist/index.js";

const RECEIPT_ID = `0x${"11".repeat(32)}`;
const CREDENTIAL = {
  provider: "mock",
  resource: "demo.tool",
  ttlSeconds: 30,
  singleUse: true,
  argsHash: `0x${"22".repeat(32)}`,
  material: { kind: "bearer", token: "test-token" },
};
function fakeClient(decision = "allow") {
  const calls = [];
  return {
    calls,
    async authorize(input) { calls.push({ type: "authorize", input }); return { decision, reason: "ok", receiptId: RECEIPT_ID, credential: decision === "allow" ? CREDENTIAL : undefined }; },
    async record(input) { calls.push({ type: "record", input }); },
  };
}

test("wraps a Vercel AI tool with authorize, credential injection, and record", async () => {
  const client = fakeClient();
  const tool = {
    name: "demo",
    description: "Demo tool",
    inputSchema: { type: "object" },
    execute: async (args, options) => ({ args, token: options.tesseraCredential.material.token }),
  };
  const wrapped = wrapVercelTool(client, tool, { intent: "demo" });
  const out = await wrapped.execute({ amount: 5 });
  assert.equal(out.token, "test-token");
  assert.equal(client.calls[0].type, "authorize");
  assert.equal(client.calls[0].input.tool, "demo");
  assert.match(client.calls[0].input.toolSchemaHash, /^0x[0-9a-f]{64}$/);
  assert.equal(client.calls[1].type, "record");
});

test("throws when authorization is denied", async () => {
  const client = fakeClient("deny");
  const wrapped = wrapVercelTool(client, { execute: async () => "never" });
  await assert.rejects(() => wrapped.execute({}), /authorization denied/);
  assert.equal(client.calls.length, 1);
});
