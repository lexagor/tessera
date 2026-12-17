import { createHash, randomBytes } from "node:crypto";

function length(value: number): Buffer {
  if (value < 0x80) return Buffer.from([value]);
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(value);
  let start = 0;
  while (start < 3 && bytes[start] === 0) start += 1;
  const body = bytes.subarray(start);
  return Buffer.from([0x80 | body.length, ...body]);
}

function der(tag: number, value: Uint8Array): Buffer {
  return Buffer.concat([Buffer.from([tag]), length(value.length), Buffer.from(value)]);
}

function integer(value: bigint): Buffer {
  let hex = value.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  let body = Buffer.from(hex, "hex");
  if (body[0]! & 0x80) body = Buffer.concat([Buffer.from([0]), body]);
  return der(0x02, body);
}

function oidSha256(): Buffer {
  return der(0x06, Buffer.from("608648016503040201", "hex"));
}

function timestampRequest(digest: Buffer, nonce: bigint): Buffer {
  const messageImprint = der(
    0x30,
    Buffer.concat([der(0x30, Buffer.concat([oidSha256(), der(0x05, Buffer.alloc(0))])), der(0x04, digest)]),
  );
  return der(
    0x30,
    Buffer.concat([integer(1n), messageImprint, integer(nonce), der(0x01, Buffer.from([0xff]))]),
  );
}

interface DerTlv {
  tag: number;
  start: number;
  valueStart: number;
  end: number;
  next: number;
}

function readDerTlv(buffer: Buffer, offset: number, limit = buffer.length): DerTlv {
  if (offset >= limit) throw new Error("TSA response is truncated");
  const tag = buffer[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new Error("TSA response uses an unsupported DER tag");
  let cursor = offset + 1;
  if (cursor >= limit) throw new Error("TSA response is truncated");
  let length = buffer[cursor++]!;
  if (length & 0x80) {
    const octets = length & 0x7f;
    if (octets === 0 || octets > 4 || cursor + octets > limit) {
      throw new Error("TSA response has an invalid DER length");
    }
    length = 0;
    for (let i = 0; i < octets; i += 1) length = length * 256 + buffer[cursor++]!;
  }
  const valueStart = cursor;
  const end = valueStart + length;
  if (end > limit) throw new Error("TSA response has an invalid DER length");
  return { tag, start: offset, valueStart, end, next: end };
}

/** Parse TimeStampResp and return the DER TimeStampToken only when PKIStatus is granted. */
export function parseTimeStampResponse(buffer: Buffer): Buffer {
  const outer = readDerTlv(buffer, 0);
  if (outer.tag !== 0x30 || outer.next !== buffer.length) {
    throw new Error("TSA response is not a DER TimeStampResp");
  }
  const statusInfo = readDerTlv(buffer, outer.valueStart, outer.end);
  if (statusInfo.tag !== 0x30) throw new Error("TSA response is missing PKIStatusInfo");
  const statusInt = readDerTlv(buffer, statusInfo.valueStart, statusInfo.end);
  if (statusInt.tag !== 0x02) throw new Error("TSA response is missing PKIStatus");
  const length = statusInt.end - statusInt.valueStart;
  if (length < 1 || length > 4) throw new Error("TSA response has an invalid PKIStatus");
  let status = 0;
  for (let i = statusInt.valueStart; i < statusInt.end; i += 1) {
    status = status * 256 + buffer[i]!;
  }
  if (status !== 0 && status !== 1) {
    throw new Error(`TSA rejected the timestamp request (PKIStatus ${status})`);
  }
  if (statusInfo.next >= outer.end) {
    throw new Error("TSA response does not include a timestamp token");
  }
  const token = readDerTlv(buffer, statusInfo.next, outer.end);
  if (token.tag !== 0x30 || token.next !== outer.end) {
    throw new Error("TSA response has a malformed timestamp token");
  }
  return buffer.subarray(token.start, token.end);
}

/**
 * Request an RFC 3161 timestamp for the canonical bytes of an Agent Receipt. The returned
 * value is the base64-encoded DER TimeStampToken to place in `action.trusted_timestamp`.
 */
export async function requestTrustedTimestamp(
  tsaUrl: string,
  canonicalPayload: string | Uint8Array,
): Promise<string> {
  const digest = createHash("sha256").update(canonicalPayload).digest();
  const nonce = BigInt(`0x${randomBytes(8).toString("hex")}`);
  const request = timestampRequest(digest, nonce);
  const response = await fetch(tsaUrl, {
    method: "POST",
    headers: {
      "content-type": "application/timestamp-query",
      accept: "application/timestamp-reply",
    },
    body: request,
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) {
    throw new Error(`TSA returned ${response.status}`);
  }
  const body = Buffer.from(await response.arrayBuffer());
  if (body.length > 1_048_576) throw new Error("TSA response exceeded 1 MiB");
  return parseTimeStampResponse(body).toString("base64");
}
