import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { handleJsonRpc, TESSERA_MCP_TOOLS } from "../dist/index.js";

function readJson(relativePath) {
  return JSON.parse(readFileSync(new URL(relativePath, import.meta.url), "utf8"));
}

const sandbox = readJson("../../../examples/proof-of-action/sandbox-action.json");
const tampered = readJson("../../../examples/proof-of-action/tamper-test-tampered.json");
const denial = readJson("../../../examples/proof-of-action/live-denial.json");

async function callTool(name, args) {
  return handleJsonRpc({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name, arguments: args },
  });
}

test("initializes with tool capability and clear limits", async () => {
  const response = await handleJsonRpc({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "test-client", version: "1.0.0" },
    },
  });
  assert.equal(response.id, 1);
  assert.equal(response.result.protocolVersion, "2025-06-18");
  assert.equal(response.result.serverInfo.name, "tessera-mcp-server");
  assert.deepEqual(response.result.capabilities, { tools: { listChanged: false } });
  assert.match(response.result.instructions, /does not prove/i);
});

test("negotiates an older supported protocol version", async () => {
  const response = await handleJsonRpc({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2024-11-05" },
  });
  assert.equal(response.result.protocolVersion, "2024-11-05");
});

test("lists read-only verification tools with input schemas", async () => {
  const response = await handleJsonRpc({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/list",
  });
  assert.deepEqual(
    response.result.tools.map((tool) => tool.name),
    ["verify_receipt", "verify_action", "verify_chain", "hash_receipt"],
  );
  assert.equal(response.result.tools.length, TESSERA_MCP_TOOLS.length);
  for (const tool of response.result.tools) {
    assert.equal(typeof tool.description, "string");
    assert.ok(tool.description.length > 80);
    assert.equal(tool.inputSchema.type, "object");
    assert.equal(tool.outputSchema.type, "object");
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.annotations.destructiveHint, false);
    assert.equal(tool.annotations.openWorldHint, false);
  }
});

test("verify_receipt validates a signed proof record", async () => {
  const response = await callTool("verify_receipt", {
    receipt: denial.receipt,
    domain: denial.domain,
    expectedSigner: "0xc35374b171e3be80b62c7612479f4d65e519f4e6",
  });
  assert.equal(response.error, undefined);
  assert.equal(response.result.isError, undefined);
  assert.equal(response.result.structuredContent.valid, true);
  assert.equal(response.result.structuredContent.matchesExpected, true);
  assert.equal(
    response.result.structuredContent.payloadHash,
    "0x337973897995adf16b3dfe61be70054d5b15e51bcc87454971adbaa8cbc8f275",
  );
});

test("verify_receipt detects a tampered record when expectedSigner is supplied", async () => {
  const signer = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
  const original = await callTool("verify_receipt", {
    receipt: sandbox.authorization,
    domain: sandbox.domain,
    expectedSigner: signer,
  });
  assert.equal(original.result.structuredContent.valid, true);
  assert.equal(original.result.structuredContent.recovered, signer);

  const changed = structuredClone(sandbox.authorization);
  changed.call.tool = "stripe.refunds.cancel";
  const response = await callTool("verify_receipt", {
    receipt: changed,
    domain: sandbox.domain,
    expectedSigner: signer,
  });
  assert.equal(response.result.isError, undefined);
  assert.equal(response.result.structuredContent.valid, false);
  assert.equal(response.result.structuredContent.matchesExpected, false);
  assert.notEqual(response.result.structuredContent.recovered, signer);
  assert.ok(response.result.structuredContent.errors.length > 0);
});

test("verify_receipt reports an expected signer mismatch", async () => {
  const response = await callTool("verify_receipt", {
    receipt: denial.receipt,
    domain: denial.domain,
    expectedSigner: "0x0000000000000000000000000000000000000001",
  });
  assert.equal(response.result.structuredContent.valid, false);
  assert.equal(response.result.structuredContent.matchesExpected, false);
  assert.ok(
    response.result.structuredContent.errors.some((error) =>
      error.includes("expectedSigner"),
    ),
  );
});

test("verify_action accepts a linked pair and rejects the tampered pair", async () => {
  const valid = await callTool("verify_action", {
    authorization: sandbox.authorization,
    outcome: sandbox.outcome,
    domain: sandbox.domain,
    expectedSigner: "0x70997970c51812dc3a010c7d01b50e0d17dc79c8",
  });
  assert.equal(valid.result.structuredContent.valid, true);
  assert.equal(valid.result.structuredContent.length, 2);

  const invalid = await callTool("verify_action", {
    authorization: tampered.authorization,
    outcome: tampered.outcome,
    domain: tampered.domain,
  });
  assert.equal(invalid.result.structuredContent.valid, false);
  assert.ok(
    invalid.result.structuredContent.errors.some((error) =>
      error.includes("does not link"),
    ),
  );
});

test("verify_chain validates linked entries and rejects an empty chain", async () => {
  const valid = await callTool("verify_chain", {
    entries: [
      { receipt: sandbox.authorization },
      { receipt: sandbox.outcome },
    ],
    domain: sandbox.domain,
  });
  assert.equal(valid.result.structuredContent.valid, true);
  assert.equal(valid.result.structuredContent.length, 2);

  const empty = await callTool("verify_chain", {
    entries: [],
    domain: sandbox.domain,
  });
  assert.equal(empty.result.structuredContent.valid, false);
  assert.ok(
    empty.result.structuredContent.errors.some((error) => error.includes("empty")),
  );
});

test("hash_receipt matches the verified payload hash and ignores the signature", async () => {
  const response = await callTool("hash_receipt", { receipt: denial.receipt });
  const unsigned = structuredClone(denial.receipt);
  delete unsigned.signature;
  const withoutSignature = await callTool("hash_receipt", { receipt: unsigned });
  assert.equal(
    response.result.structuredContent.payloadHash,
    "0x337973897995adf16b3dfe61be70054d5b15e51bcc87454971adbaa8cbc8f275",
  );
  assert.equal(
    withoutSignature.result.structuredContent.payloadHash,
    response.result.structuredContent.payloadHash,
  );
});

test("tool input errors and protocol errors are distinct", async () => {
  const badArgs = await callTool("verify_receipt", {
    receipt: denial.receipt,
    domain: { chainId: "not-a-number", verifyingContract: "0x0" },
  });
  assert.equal(badArgs.result.isError, true);
  assert.match(badArgs.result.content[0].text, /chainId/);

  const wrapper = await callTool("verify_receipt", {
    receipt: denial,
    domain: denial.domain,
  });
  assert.equal(wrapper.result.isError, true);
  assert.match(wrapper.result.content[0].text, /wrapper/);

  const unknown = await callTool("no_such_tool", {});
  assert.equal(unknown.error.code, -32602);

  const method = await handleJsonRpc({
    jsonrpc: "2.0",
    id: 9,
    method: "does/not/exist",
  });
  assert.equal(method.error.code, -32601);
});

test("handles notifications, ping, empty lists, and batches", async () => {
  assert.equal(
    await handleJsonRpc({ jsonrpc: "2.0", method: "notifications/initialized" }),
    null,
  );
  const ping = await handleJsonRpc({ jsonrpc: "2.0", id: 1, method: "ping" });
  assert.deepEqual(ping.result, {});
  const resources = await handleJsonRpc({
    jsonrpc: "2.0",
    id: 2,
    method: "resources/list",
  });
  assert.deepEqual(resources.result, { resources: [] });
  const prompts = await handleJsonRpc({
    jsonrpc: "2.0",
    id: 3,
    method: "prompts/list",
  });
  assert.deepEqual(prompts.result, { prompts: [] });

  const batch = await handleJsonRpc([
    { jsonrpc: "2.0", id: 4, method: "ping" },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 5, method: "tools/list" },
  ]);
  assert.equal(batch.length, 2);
  assert.deepEqual(
    batch.map((item) => item.id),
    [4, 5],
  );

  const invalid = await handleJsonRpc({ jsonrpc: "1.0", id: 6, method: "ping" });
  assert.equal(invalid.error.code, -32600);
});

test("stdio CLI speaks newline-delimited MCP and stays quiet on stdout", async () => {
  const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
  const child = spawn(process.execPath, [cli], { stdio: ["pipe", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    stdout += chunk;
  });
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });

  const messages = [
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {} },
    },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "verify_receipt",
        arguments: { receipt: denial.receipt, domain: denial.domain },
      },
    },
  ];
  for (const message of messages) {
    child.stdin.write(`${JSON.stringify(message)}\n`);
  }
  child.stdin.end();
  const exitCode = await new Promise((resolve, reject) => {
    child.on("error", reject);
    child.on("close", resolve);
  });

  assert.equal(exitCode, 0);
  assert.equal(stderr, "");
  const responses = stdout
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.deepEqual(
    responses.map((response) => response.id),
    [1, 2, 3],
  );
  assert.equal(responses[0].result.serverInfo.name, "tessera-mcp-server");
  assert.equal(responses[1].result.tools.length, 4);
  assert.equal(responses[2].result.structuredContent.valid, true);
});
