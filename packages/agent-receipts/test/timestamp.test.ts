import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";

import { requestTrustedTimestamp } from "../src/timestamp.js";

// Minimal DER TimeStampResp: SEQUENCE { SEQUENCE { INTEGER status }, SEQUENCE token }
function timestampReply(status: number, token = Buffer.from([0x30, 0x03, 0x02, 0x01, 0x01])): Buffer {
  const statusInfo = Buffer.from([0x30, 0x03, 0x02, 0x01, status]);
  const content = Buffer.concat([statusInfo, token]);
  return Buffer.concat([Buffer.from([0x30, content.length]), content]);
}

test("requests and validates an RFC 3161 timestamp token", async () => {
  let body = Buffer.alloc(0);
  let reply = timestampReply(0);
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      body = Buffer.concat(chunks);
      res.writeHead(200, { "content-type": "application/timestamp-reply" });
      res.end(reply);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  try {
    const token = await requestTrustedTimestamp(
      `http://127.0.0.1:${address.port}`,
      "canonical receipt",
    );
    assert.deepEqual(
      Buffer.from(token, "base64"),
      Buffer.from([0x30, 0x03, 0x02, 0x01, 0x01]),
    );
    assert.equal(body[0], 0x30);

    // A rejection (PKIStatus 2) or non-DER 200 response is refused.
    reply = timestampReply(2);
    await assert.rejects(
      requestTrustedTimestamp(`http://127.0.0.1:${address.port}`, "canonical receipt"),
      /PKIStatus 2/,
    );
    reply = Buffer.from("timestamp-token");
    await assert.rejects(
      requestTrustedTimestamp(`http://127.0.0.1:${address.port}`, "canonical receipt"),
      /DER/,
    );
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});
