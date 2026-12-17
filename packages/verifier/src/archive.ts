import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils";
import {
  canonicalize,
  payloadHash,
  validateReceipt,
  type AnyReceipt,
} from "@tessera-verify/receipt-schema";

export interface ArchiveVerificationOptions {
  expectedSigner?: string;
  expectedTenantSigner?: string;
}

export interface ArchiveCheck {
  name: string;
  ok: boolean;
  detail?: string;
}

export interface ArchiveVerificationResult {
  valid: boolean;
  tenant?: string;
  exportedAt?: string;
  agents?: number;
  receipts?: number;
  merkleRoot?: string;
  signer?: string;
  tenantSigner?: string | null;
  checks: ArchiveCheck[];
  errors: string[];
}

interface ExportManifest {
  version: number;
  tenant: string;
  agent: string;
  exported_at: string;
  receipt_count: number;
  chain_length: number;
  head: string | null;
  merkle_root: string;
  signer: string;
  signature: string;
  tenant_signer?: string | null;
  tenant_signature?: string | null;
  truncated?: boolean;
  from_index?: number;
  prev_before?: string | null;
  next_from?: number | null;
}

interface ChainEntry {
  payloadHash?: string;
  payload_hash?: string;
  receipt: AnyReceipt;
}

interface ExportBundle {
  manifest: ExportManifest;
  receipts: ChainEntry[];
}

interface TenantExportManifest {
  version: number;
  tenant: string;
  exported_at: string;
  agent_count: number;
  receipt_count: number;
  merkle_root: string;
  agent_heads: Array<[string, string | null]>;
  signer: string;
  signature: string;
  tenant_signer?: string | null;
  tenant_signature?: string | null;
  truncated?: boolean;
  key_events_digest?: string | null;
  checkpoints_digest?: string | null;
  policies_digest?: string | null;
}

interface KeyEvent {
  kind?: string;
  prevHash?: string | null;
  eventHash?: string;
  [key: string]: unknown;
}

interface PolicyVersion {
  contentHash: string;
  document: unknown;
}

const EXPORT_DOMAIN = "tessera-export-v1";
const KEY_EVENT_DOMAIN = "tessera-key-event-v1";

function strip0x(value: string): string {
  return value.startsWith("0x") || value.startsWith("0X") ? value.slice(2) : value;
}

function keccakHex(input: string | Uint8Array): string {
  const bytes = typeof input === "string" ? utf8ToBytes(input) : input;
  return `0x${bytesToHex(keccak_256(bytes))}`;
}

function bytes32(value: string, field: string): Uint8Array {
  const raw = hexToBytes(strip0x(value));
  if (raw.length !== 32) throw new Error(`${field} must be a 32-byte hex value`);
  return raw;
}

function hashJson(value: unknown): string {
  return keccakHex(canonicalize(value));
}

function payloadDigest(domain: string, value: unknown): Uint8Array {
  const canonical = canonicalize(value);
  const domainBytes = utf8ToBytes(domain);
  const canonicalBytes = utf8ToBytes(canonical);
  const preimage = new Uint8Array(domainBytes.length + canonicalBytes.length);
  preimage.set(domainBytes, 0);
  preimage.set(canonicalBytes, domainBytes.length);
  return keccak_256(preimage);
}

function recoverHash(digest: Uint8Array, signatureHex: string): string {
  const raw = hexToBytes(strip0x(signatureHex));
  if (raw.length !== 65) throw new Error("signature must be 65 bytes");
  const parsed = secp256k1.Signature.fromCompact(raw.slice(0, 64));
  if (parsed.hasHighS()) throw new Error("signature is not low-S (malleable)");
  const recovery = raw[64]! >= 27 ? raw[64]! - 27 : raw[64]!;
  if (recovery !== 0 && recovery !== 1) throw new Error("invalid recovery id");
  const signature = parsed.addRecoveryBit(recovery);
  const publicKey = signature.recoverPublicKey(digest).toRawBytes(false);
  const address = keccak_256(publicKey.slice(1)).slice(12);
  return `0x${bytesToHex(address)}`;
}

function manifestDigest(manifest: Record<string, unknown>): Uint8Array {
  const clone: Record<string, unknown> = { ...manifest };
  delete clone.signature;
  delete clone.tenant_signature;
  return payloadDigest(EXPORT_DOMAIN, clone);
}

function hashPair(a: Uint8Array, b: Uint8Array): Uint8Array {
  const aFirst = compareBytes(a, b) <= 0;
  const out = new Uint8Array(64);
  out.set(aFirst ? a : b, 0);
  out.set(aFirst ? b : a, 32);
  return keccak_256(out);
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i += 1) {
    if (a[i] !== b[i]) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}

function merkleRoot(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 0) return new Uint8Array(32);
  let level = leaves;
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) next.push(hashPair(level[i]!, level[i + 1]!));
      else next.push(level[i]!);
    }
    level = next;
  }
  return level[0]!;
}

function hex32(bytes: Uint8Array): string {
  return `0x${bytesToHex(bytes)}`;
}

function sameSigner(actual: string, expected: string): boolean {
  return actual.toLowerCase() === expected.toLowerCase();
}

function verifyManifestSignature(
  manifest: Record<string, unknown>,
  errors: string[],
  label: string,
): void {
  const signer = String(manifest.signer ?? "");
  const signature = String(manifest.signature ?? "");
  if (!signer || !signature) {
    errors.push(`${label}: missing signer or signature`);
    return;
  }
  const recovered = recoverHash(manifestDigest(manifest), signature);
  if (!sameSigner(recovered, signer)) {
    errors.push(`${label}: recovered signer ${recovered} does not match ${signer}`);
  }
  const tenantSigner = manifest.tenant_signer;
  const tenantSignature = manifest.tenant_signature;
  if ((tenantSigner && !tenantSignature) || (!tenantSigner && tenantSignature)) {
    errors.push(`${label}: tenant signer/signature pair is incomplete`);
    return;
  }
  if (tenantSigner && tenantSignature) {
    const recoveredTenant = recoverHash(manifestDigest(manifest), String(tenantSignature));
    if (!sameSigner(recoveredTenant, String(tenantSigner))) {
      errors.push(`${label}: tenant signature does not match tenant_signer`);
    }
  }
}

function verifyBundle(bundle: ExportBundle, errors: string[], label: string): Uint8Array[] {
  const manifest = bundle.manifest;
  const receipts = Array.isArray(bundle.receipts) ? bundle.receipts : [];
  if (manifest.version !== 1) errors.push(`${label}: unsupported export version ${manifest.version}`);
  if (receipts.length !== manifest.receipt_count) {
    errors.push(`${label}: receipt count ${receipts.length} does not match manifest ${manifest.receipt_count}`);
  }
  const fromIndex = manifest.from_index ?? 0;
  const prevBefore = manifest.prev_before ?? null;
  if (fromIndex === 0 && prevBefore !== null) {
    errors.push(`${label}: genesis page must not have prev_before`);
  }
  if (fromIndex > 0 && prevBefore === null && receipts.length > 0) {
    errors.push(`${label}: continuation page is missing prev_before`);
  }
  if (receipts.length === 0) {
    if (manifest.head !== null && manifest.head !== undefined) {
      errors.push(`${label}: empty bundle must not have a head`);
    }
    if (manifest.merkle_root !== hex32(new Uint8Array(32))) {
      errors.push(`${label}: empty bundle merkle root is invalid`);
    }
    verifyManifestSignature(manifest as unknown as Record<string, unknown>, errors, label);
    return [];
  }
  let prev: string | null = prevBefore;
  const leaves: Uint8Array[] = [];
  for (const [index, entry] of receipts.entries()) {
    const receipt = entry.receipt;
    if (!receipt) {
      errors.push(`${label}: receipt ${index} is missing`);
      continue;
    }
    const shapeErrors = validateReceipt(receipt);
    for (const issue of shapeErrors) errors.push(`${label}: receipt ${index}: ${issue}`);
    if (receipt.tenant !== manifest.tenant || receipt.agent !== manifest.agent) {
      errors.push(`${label}: receipt ${index} tenant/agent does not match manifest`);
    }
    if ((receipt.prev ?? null) !== prev) {
      errors.push(`${label}: receipt ${index} prev does not match chain head`);
    }
    let computed: string;
    try {
      computed = payloadHash(receipt);
    } catch (error) {
      errors.push(`${label}: receipt ${index}: ${error instanceof Error ? error.message : String(error)}`);
      continue;
    }
    const stored = entry.payloadHash ?? entry.payload_hash;
    if (stored && !sameSigner(stored, computed)) {
      errors.push(`${label}: receipt ${index} payload hash does not match stored value`);
    }
    prev = computed;
    leaves.push(bytes32(computed, `receipt ${index} payload hash`));
  }
  if ((manifest.head ?? null) !== prev) {
    errors.push(`${label}: manifest head does not match final receipt hash`);
  }
  if (manifest.next_from !== undefined && manifest.next_from !== null && manifest.next_from <= fromIndex) {
    errors.push(`${label}: next_from must move forward`);
  }
  const root = hex32(merkleRoot(leaves));
  if (root !== manifest.merkle_root) {
    errors.push(`${label}: merkle root mismatch`);
  }
  verifyManifestSignature(manifest as unknown as Record<string, unknown>, errors, label);
  return leaves;
}

function verifyKeyEvents(events: KeyEvent[], errors: string[]): void {
  const compacted = events.some((event) => event.kind === "ledger.compacted");
  let prev: string | null | undefined = compacted ? (events[0]?.prevHash ?? null) : null;
  for (const [index, event] of events.entries()) {
    if (event.kind !== "ledger.compacted" && (event.prevHash ?? null) !== prev) {
      errors.push(`key event ${index}: prevHash does not match chain head`);
    }
    const clone: Record<string, unknown> = { ...event };
    delete clone.eventHash;
    delete clone.signature;
    const prevBytes = prev ? bytes32(prev, "key event prevHash") : new Uint8Array(32);
    const canonical = utf8ToBytes(canonicalize(clone));
    const domain = utf8ToBytes(KEY_EVENT_DOMAIN);
    const preimage = new Uint8Array(domain.length + 32 + canonical.length);
    preimage.set(domain, 0);
    preimage.set(prevBytes, domain.length);
    preimage.set(canonical, domain.length + 32);
    const digest = keccakHex(keccak_256(preimage));
    if (!event.eventHash || !sameSigner(String(event.eventHash), digest)) {
      errors.push(`key event ${index}: eventHash mismatch`);
    }
    prev = event.eventHash ?? null;
  }
}

function parseTar(tar: Uint8Array): Map<string, Uint8Array> {
  const files = new Map<string, Uint8Array>();
  let offset = 0;
  const readString = (start: number, length: number): string => {
    let end = start;
    while (end < start + length && tar[end] !== 0) end += 1;
    return new TextDecoder().decode(tar.subarray(start, end));
  };
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    const rawName = readString(offset, 100);
    const prefix = readString(offset + 345, 155);
    const name = (prefix ? `${prefix}/${rawName}` : rawName).replace(/^\.\//, "");
    const sizeText = readString(offset + 124, 12).trim();
    const size = Number.parseInt(sizeText || "0", 8);
    if (!Number.isFinite(size) || size < 0) throw new Error("archive contains an invalid tar entry size");
    const type = String.fromCharCode(tar[offset + 156] ?? 0);
    const dataStart = offset + 512;
    if ((type === "0" || type === "\0" || type === "") && name && !name.endsWith("/")) {
      if (name.startsWith("/") || name.split("/").includes("..")) {
        throw new Error(`archive contains an unsafe path: ${name}`);
      }
      files.set(name, tar.subarray(dataStart, dataStart + size));
    }
    offset = dataStart + Math.ceil(size / 512) * 512;
  }
  return files;
}

function parseJson<T>(files: Map<string, Uint8Array>, name: string, required: boolean): T | null {
  const bytes = files.get(name);
  if (!bytes) {
    if (required) throw new Error(`archive is missing ${name}`);
    return null;
  }
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}

/** Verify an already-decompressed Tessera tenant evidence archive (tar bytes). */
export function verifyArchiveTar(
  tar: Uint8Array,
  options: ArchiveVerificationOptions = {},
): ArchiveVerificationResult {
  const checks: ArchiveCheck[] = [];
  const errors: string[] = [];
  let result: ArchiveVerificationResult = { valid: false, checks, errors };
  try {
    const files = parseTar(tar);
    const manifest = parseJson<TenantExportManifest>(files, "manifest.json", true)!;
    result.tenant = manifest.tenant;
    result.exportedAt = manifest.exported_at;
    result.agents = manifest.agent_count;
    result.receipts = manifest.receipt_count;
    result.merkleRoot = manifest.merkle_root;
    result.signer = manifest.signer;
    result.tenantSigner = manifest.tenant_signer ?? null;
    if (manifest.version !== 1) errors.push(`unsupported tenant manifest version ${manifest.version}`);
    if (options.expectedSigner && !sameSigner(manifest.signer ?? "", options.expectedSigner)) {
      errors.push(`broker signer is ${manifest.signer} but ${options.expectedSigner} was expected`);
    }
    if (
      options.expectedTenantSigner &&
      (!manifest.tenant_signer || !sameSigner(manifest.tenant_signer, options.expectedTenantSigner))
    ) {
      errors.push(`tenant signer does not match expected ${options.expectedTenantSigner}`);
    }

    const agentFiles = [...files.keys()].filter((name) => /^agents\/[^/]+\.json$/.test(name)).sort();
    const bundles = agentFiles.map((name) => parseJson<ExportBundle>(files, name, true)!);
    const sorted = [...bundles].sort((a, b) => a.manifest.agent.localeCompare(b.manifest.agent));
    if (bundles.length !== manifest.agent_count) {
      errors.push(`agent bundle count ${bundles.length} does not match manifest ${manifest.agent_count}`);
    }
    const leaves: Uint8Array[] = [];
    const heads: Array<[string, string | null]> = [];
    let total = 0;
    let truncated = false;
    for (const bundle of sorted) {
      const before = errors.length;
      leaves.push(...verifyBundle(bundle, errors, `agent ${bundle.manifest.agent}`));
      checks.push({
        name: `bundle:${bundle.manifest.agent}`,
        ok: errors.length === before,
      });
      if (bundle.manifest.tenant !== manifest.tenant) {
        errors.push(`agent ${bundle.manifest.agent}: tenant does not match aggregate manifest`);
      }
      total += bundle.manifest.receipt_count;
      truncated = truncated || Boolean(bundle.manifest.truncated);
      heads.push([bundle.manifest.agent, bundle.manifest.head ?? null]);
    }
    if (total !== manifest.receipt_count) {
      errors.push(`total receipt count ${total} does not match manifest ${manifest.receipt_count}`);
    }
    if (truncated !== Boolean(manifest.truncated)) {
      errors.push("truncated flag does not match agent bundles");
    }
    if (JSON.stringify(heads) !== JSON.stringify(manifest.agent_heads ?? [])) {
      errors.push("agent heads do not match aggregate manifest");
    }

    const keyEvents = parseJson<KeyEvent[]>(files, "key-events.json", false) ?? [];
    if (manifest.key_events_digest) {
      const before = errors.length;
      verifyKeyEvents(keyEvents, errors);
      if (hashJson(keyEvents) !== manifest.key_events_digest) {
        errors.push("key-events digest does not match aggregate manifest");
      }
      checks.push({ name: "key-events", ok: errors.length === before });
    }
    const checkpoints = parseJson<unknown[]>(files, "checkpoints.json", false) ?? [];
    if (manifest.checkpoints_digest) {
      const ok = hashJson(checkpoints) === manifest.checkpoints_digest;
      if (!ok) errors.push("checkpoints digest does not match aggregate manifest");
      checks.push({ name: "checkpoints", ok });
    }
    const policies = parseJson<PolicyVersion[]>(files, "policies.json", false) ?? [];
    if (policies.length > 0 && !manifest.policies_digest) {
      errors.push("archive includes policies but manifest has no policies_digest");
    }
    if (manifest.policies_digest) {
      const before = errors.length;
      for (const policy of policies) {
        if (hashJson(policy.document) !== policy.contentHash) {
          errors.push(`policy ${String((policy as { id?: string }).id ?? "unknown")}: content hash mismatch`);
        }
      }
      if (hashJson(policies) !== manifest.policies_digest) {
        errors.push("policies digest does not match aggregate manifest");
      }
      checks.push({ name: "policies", ok: errors.length === before });
    }

    const root = hex32(merkleRoot(leaves));
    if (root !== manifest.merkle_root) {
      errors.push("combined merkle root mismatch");
    }
    checks.push({ name: "combined-merkle-root", ok: root === manifest.merkle_root });
    const beforeSignature = errors.length;
    verifyManifestSignature(
      manifest as unknown as Record<string, unknown>,
      errors,
      "aggregate manifest",
    );
    checks.push({ name: "manifest-signature", ok: errors.length === beforeSignature });
  } catch (error) {
    errors.push(error instanceof Error ? error.message : String(error));
  }
  result = {
    ...result,
    valid: errors.length === 0,
    checks,
    errors,
  };
  return result;
}

/** Decompress a gzip tar archive and verify it locally (browser and Node 22+). */
export async function verifyArchiveBytes(
  bytes: Uint8Array,
  options: ArchiveVerificationOptions = {},
): Promise<ArchiveVerificationResult> {
  const global = globalThis as unknown as {
    DecompressionStream?: new (format: string) => TransformStream<Uint8Array, Uint8Array>;
    Blob?: new (parts: unknown[]) => { stream(): ReadableStream<Uint8Array> };
    Response?: new (body: ReadableStream<Uint8Array>) => { arrayBuffer(): Promise<ArrayBuffer> };
  };
  if (!global.DecompressionStream || !global.Blob || !global.Response) {
    throw new Error("gzip decompression is not available in this environment");
  }
  const stream = new global.Blob([bytes]).stream().pipeThrough(new global.DecompressionStream("gzip"));
  const reader = (stream as unknown as { getReader(): { read(): Promise<{ done: boolean; value?: Uint8Array }>; cancel(): Promise<void> } }).getReader();
  const maxBytes = 256 * 1024 * 1024;
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.length;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error("archive expands beyond the 256 MB verification limit");
      }
      chunks.push(value);
    }
  }
  const tar = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    tar.set(chunk, offset);
    offset += chunk.length;
  }
  return verifyArchiveTar(tar, options);
}
