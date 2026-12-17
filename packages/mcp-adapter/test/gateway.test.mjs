import assert from "node:assert/strict";
import { test } from "node:test";

import { toolDefinitionHash } from "@tessera-verify/receipt-schema";
import { createMcpGateway } from "../dist/index.js";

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
    async authorize(input) {
      calls.push({ type: "authorize", input });
      return {
        decision,
        reason: decision === "allow" ? "ok" : "denied",
        receiptId: RECEIPT_ID,
        credential: decision === "allow" ? CREDENTIAL : undefined,
      };
    },
    async record(input) {
      calls.push({ type: "record", input });
    },
  };
}

const tool = { name: "demo.tool", description: "Demo", inputSchema: { type: "object" } };

test("gateway lists tools and brokers tools/call", async () => {
  const client = fakeClient();
  const gateway = createMcpGateway({
    client,
    tools: [tool],
    dispatch: async () => ({ content: [{ type: "text", text: "ok" }] }),
  });
  const list = await gateway.handle({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  assert.equal(list.result.tools[0].name, "demo.tool");
  assert.equal(list.result.tools[0]._tessera.pinned, false);
  const call = await gateway.handle({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "demo.tool", arguments: { amount: 1 } },
  });
  assert.equal(call.result.content[0].text, "ok");
  assert.equal(client.calls[0].input.tool, "demo.tool");
  assert.equal(client.calls[1].type, "record");
});

test("gateway refuses a pinned tool whose definition drifted", async () => {
  const client = fakeClient();
  const gateway = createMcpGateway({
    client,
    tools: [tool],
    pinnedDefinitions: { "demo.tool": `0x${"00".repeat(32)}` },
    dispatch: async () => ({ content: [] }),
  });
  const response = await gateway.handle({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "demo.tool", arguments: {} },
  });
  assert.equal(response.error.code, -32001);
  assert.equal(client.calls.length, 0);
});

test("gateway accepts a matching pin and handles HTTP transport", async () => {
  const client = fakeClient();
  const gateway = createMcpGateway({
    client,
    tools: [tool],
    pinnedDefinitions: {
      "demo.tool": toolDefinitionHash({ name: "demo.tool", description: "Demo", inputSchema: { type: "object" } }),
    },
    dispatch: async () => ({ content: [{ type: "text", text: "ok" }] }),
  });
  const response = await gateway.handleHttp(
    new Request("http://localhost/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "demo.tool", arguments: {} } }),
    }),
  );
  assert.equal(response.status, 200);
  assert.equal((await response.json()).result.content[0].text, "ok");
});

test("HTTP tool proxy injects bearer credentials and forwards requests", async () => {
  const { createHttpToolProxy } = await import("../dist/index.js");
  const calls = [];
  const proxy = createHttpToolProxy(fakeClient(), {
    baseUrl: "https://tools.example",
    routes: { "demo.tool": { method: "POST", path: "/run/{id}" } },
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });
  const out = await proxy(
    { name: "demo.tool", arguments: { id: "42", amount: 5 } },
    { ...CREDENTIAL, material: { kind: "bearer", token: "scoped-token" } },
  );
  assert.equal(calls[0].url, "https://tools.example/run/42");
  assert.equal(calls[0].init.headers.authorization, "Bearer scoped-token");
  assert.equal(out.isError, false);
});

test("redacts configured argument paths before authorization", async () => {
  const { redactArguments } = await import("../dist/index.js");
  const out = redactArguments({ card: { number: "4242", cvv: "123" }, amount: 5 }, ["card.number"]);
  assert.equal(out.card.number, "[REDACTED]");
  assert.equal(out.card.cvv, "123");
  assert.equal(out.amount, 5);
});
