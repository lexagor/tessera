import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { gzipSync } from "node:zlib";

import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils";
import { canonicalize, type ReceiptV2 } from "@tessera-verify/receipt-schema";

import { verifyArchiveBytes, verifyArchiveTar } from "../src/index.js";

const fixture = JSON.parse(
  readFileSync(new URL("../../receipt-schema/fixtures/receipt-v2-signed.json", import.meta.url), "utf8"),
) as { expectedSigner: string; expectedPayloadHash: string; receipt: ReceiptV2 };

const PRIVATE_KEY = hexToBytes("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");

function signManifest(manifest: Record<string, unknown>): Record<string, unknown> {
  const clone = { ...manifest };
  delete clone.signature;
  delete clone.tenant_signature;
  const digest = keccak_256(
    concatBytes(utf8ToBytes("tessera-export-v1"), utf8ToBytes(canonicalize(clone))),
  );
  const signature = secp256k1.sign(digest, PRIVATE_KEY);
  return {
    ...manifest,
    signature: `0x${bytesToHex(concatBytes(signature.toCompactRawBytes(), Uint8Array.from([signature.recovery + 27])))}`,
  };
}

function buildArchive(receipt: ReceiptV2 = fixture.receipt): Uint8Array {
  const exportedAt = "2026-12-17T00:00:00Z";
  const head = fixture.expectedPayloadHash;
  const bundleManifest = signManifest({
    version: 1,
    tenant: receipt.tenant,
    agent: receipt.agent,
    exported_at: exportedAt,
    receipt_count: 1,
    chain_length: 1,
    head,
    merkle_root: head,
    signer: fixture.expectedSigner,
    truncated: false,
    from_index: 0,
  });
  const tenantManifest = signManifest({
    version: 1,
    tenant: receipt.tenant,
    exported_at: exportedAt,
    agent_count: 1,
    receipt_count: 1,
    merkle_root: head,
    agent_heads: [[receipt.agent, head]],
    signer: fixture.expectedSigner,
    truncated: false,
  });
  const entries: Array<[string, Uint8Array]> = [
    ["manifest.json", utf8ToBytes(JSON.stringify(tenantManifest))],
    ["agents/billing-agent.json", utf8ToBytes(JSON.stringify({ manifest: bundleManifest, receipts: [{ payloadHash: head, receipt }] }))],
    ["key-events.json", utf8ToBytes("[]")],
    ["checkpoints.json", utf8ToBytes("[]")],
    ["policies.json", utf8ToBytes("[]")],
  ];
  const blocks: Uint8Array[] = [];
  for (const [name, data] of entries) {
    const header = new Uint8Array(512);
    const encoder = new TextEncoder();
    header.set(encoder.encode(name).subarray(0, 100), 0);
    header.set(encoder.encode("0000644\0"), 100);
    header.set(encoder.encode("0000000\0"), 108);
    header.set(encoder.encode("0000000\0"), 116);
    header.set(encoder.encode(`${data.length.toString(8).padStart(11, "0")}\0`), 124);
    header.set(encoder.encode("00000000000\0"), 136);
    header.fill(32, 148, 156);
    header[156] = "0".charCodeAt(0);
    header.set(encoder.encode("ustar\0"), 257);
    header.set(encoder.encode("00"), 263);
    let sum = 0;
    for (const byte of header) sum += byte;
    header.set(encoder.encode(`${sum.toString(8).padStart(6, "0")}\0 `), 148);
    blocks.push(header, data);
    const padding = (512 - (data.length % 512)) % 512;
    if (padding) blocks.push(new Uint8Array(padding));
  }
  blocks.push(new Uint8Array(1024));
  const total = blocks.reduce((sum, block) => sum + block.length, 0);
  const tar = new Uint8Array(total);
  let offset = 0;
  for (const block of blocks) {
    tar.set(block, offset);
    offset += block.length;
  }
  return tar;
}

test("verifies a signed tenant evidence archive", async () => {
  const tar = buildArchive();
  const direct = verifyArchiveTar(tar, { expectedSigner: fixture.expectedSigner });
  assert.equal(direct.valid, true, direct.errors.join("; "));
  assert.equal(direct.tenant, "acme");
  assert.equal(direct.agents, 1);
  assert.equal(direct.receipts, 1);
  assert.equal(direct.signer, fixture.expectedSigner);

  const gzipped = gzipSync(tar);
  const result = await verifyArchiveBytes(gzipped, { expectedSigner: fixture.expectedSigner });
  assert.equal(result.valid, true, result.errors.join("; "));
});

test("detects a tampered receipt inside an archive", async () => {
  const tampered = structuredClone(fixture.receipt);
  tampered.call.argsHash = `0x${"42".repeat(32)}`;
  const result = verifyArchiveTar(buildArchive(tampered), { expectedSigner: fixture.expectedSigner });
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("merkle root") || error.includes("head")));
});

test("rejects an unexpected archive signer", () => {
  const result = verifyArchiveTar(buildArchive(), {
    expectedSigner: "0x0000000000000000000000000000000000000001",
  });
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("was expected")));
});
