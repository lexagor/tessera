import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";

/**
 * Receipt types, canonical hashing, and EIP-712 typed-data definitions.
 *
 * The EIP-712 domain/types intentionally mirror the authorization-grant pattern used
 * elsewhere in the stack (hash large payloads off-chain, sign a compact digest).
 */

export interface Receipt {
  v: 1;
  tenant: string;
  agent: string;
  user: string;
  intentHash: string;
  authorization: {
    decision: "allow" | "deny";
    policy: string;
    policyVersion: number;
    resource: string;
    anomalyScore: number;
    policyHash?: string;
  };
  call: { tool: string; argsHash: string; resultHash?: string; toolHash?: string };
  grant: {
    provider: string;
    ttlS: number;
    singleUse: boolean;
    status: "issued" | "used" | "expired" | "revoked";
  };
  ts: string;
  nonce: string;
  prev?: string | null;
  authorizationReceiptId?: string;
  signature?: string | null;
}

export interface PrincipalRef {
  principalId: string;
  principalType: string;
  authorityRef: string;
  authorityHash: string;
  verifiedAt?: string;
  verificationMethod: string;
}

export interface AgentRef {
  agentId: string;
  agentVersion?: string;
  modelId?: string;
  operatorId?: string;
  environment?: string;
}

export interface IntentRef {
  intentHash: string;
  requestedScopes?: string[];
  riskClass?: string;
  declaredPurpose?: string;
}

export interface PolicyRef {
  policyId: string;
  policyVersion: number;
  policyHash: string;
  decision: "allow" | "deny";
  reasonCode?: string;
  evaluatedInputsHash?: string;
  evaluatorVersion?: string;
}

export interface CredentialRef {
  issuer: string;
  credentialType: string;
  thumbprint: string;
  scopes?: string[];
  ttlSeconds: number;
  singleUse: boolean;
  issuanceId: string;
}

/** Human approval that gated the action before a credential was minted. */
export interface ApprovalRef {
  /** Subject of the approving identity (an IdP `sub`), not a display name. */
  approver: string;
  approverType: "human" | "service" | string;
  /** How the approver authenticated: `oidc`, `api-key`, … */
  method: string;
  approvedAt: string;
  /** The argument hash the approver saw; must equal `call.argsHash`. */
  argsHash: string;
  /** `eventHash` of the signed `approval.approved` ledger event. */
  eventHash: string;
  note?: string;
}

/**
 * The provider's own signature-backed claim about an outcome. `method` states which scheme
 * was verified, so a reader knows exactly what "attested" means for this record.
 */
export interface ProviderAttestationRef {
  /** Provider that signed the event, e.g. `stripe`. */
  provider: string;
  /** Verification scheme, e.g. `stripe-signature-hmac-sha256`. */
  method: string;
  eventId: string;
  eventType: string;
  /** Canonical hash of the exact payload the provider signed; equals `resultHash`. */
  eventHash: string;
  verifiedAt: string;
  /** The observed outcome this attestation corroborates, when one was already recorded. */
  attestsReceiptId?: string;
}

export interface OutcomeRef {
  status: "success" | "failure" | "denied" | "timeout" | "unknown" | string;
  source?: "broker_observed" | "agent_reported" | "provider_attested";
  resultHash?: string;
  errorClass?: string;
  externalRef?: string;
  completedAt: string;
  /** Required for `provider_attested` and rejected on every other source. */
  attestation?: ProviderAttestationRef;
}

export interface AttestationRef {
  signerKeyId: string;
  signatureAlg: string;
  timestamp?: string;
  transparencyLogIndex?: number;
  anchorRef?: string;
}

/**
 * V2 action record. The authorization record and its outcome record share `actionId`;
 * the outcome record carries `outcome` and links to the authorization via
 * `authorizationReceiptId` (or the legacy immediate `prev`).
 */
export interface ReceiptV2 extends Omit<Receipt, "v"> {
  v: 2;
  actionId: string;
  principal: PrincipalRef;
  agentMeta: AgentRef;
  intent: IntentRef;
  policy: PolicyRef;
  credential?: CredentialRef;
  /** Present only when the policy required a human decision before issuance. */
  approval?: ApprovalRef;
  outcome?: OutcomeRef;
  authorizationReceiptId?: string;
  attestation: AttestationRef;
}

export type AnyReceipt = Receipt | ReceiptV2;

/**
 * EIP-712 domain for receipt signing. v2 receipts sign under version "2"; legacy v1
 * receipts sign under version "1". Use `receiptDomain(receipt.v)` to pick the right one.
 */
export const RECEIPT_DOMAIN = {
  name: "TesseraReceipt",
  version: "2",
} as const;

export const RECEIPT_DOMAIN_V1 = {
  name: "TesseraReceipt",
  version: "1",
} as const;

export function receiptDomain(version: 1 | 2) {
  return version === 2 ? RECEIPT_DOMAIN : RECEIPT_DOMAIN_V1;
}

/**
 * EIP-712 struct definition for the compact signed digest. The second field is
 * `keccak256(utf8(receipt.agent))` (a string hash), not an address.
 */
export const RECEIPT_TYPES = {
  Receipt: [
    { name: "payloadHash", type: "bytes32" },
    { name: "prev", type: "bytes32" },
    { name: "agentIdHash", type: "bytes32" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

/**
 * Deterministic canonical JSON: keys sorted, no insignificant whitespace, integral floats
 * emitted without a fractional part. Must match the Rust broker's `canonical::canonicalize`.
 */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && Number.isInteger(value)) return String(value);
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v)}`).join(",")}}`;
}

/** Keccak-256 of a UTF-8 string or byte array, hex-encoded with a `0x` prefix. */
export function keccak256Hex(input: string | Uint8Array): string {
  const bytes = typeof input === "string" ? utf8ToBytes(input) : input;
  return `0x${bytesToHex(keccak_256(bytes))}`;
}

/**
 * Hash of an MCP tool definition (name, description, input/output schema, annotations).
 * Matches the Rust broker's `tool_pins::definition_hash`, so clients can send the value
 * the broker compares against the approved pin.
 */
export function toolDefinitionHash(definition: unknown): string {
  return keccak256Hex(canonicalize(definition));
}

/**
 * `keccak256(canonicalize(receipt without "signature"))`.
 * Matches the Rust broker's `receipt::payload_hash_hex`.
 */
export function payloadHash(receipt: AnyReceipt): string {
  const clone: Record<string, unknown> = { ...(receipt as unknown as Record<string, unknown>) };
  delete clone.signature;
  return keccak256Hex(canonicalize(clone));
}

export function isReceiptV2(receipt: AnyReceipt): receipt is ReceiptV2 {
  return receipt.v === 2;
}

const HASH_RE = /^0x[0-9a-fA-F]{64}$/;

/** Structural validation for v2 records; v1 records are returned unchanged. */
export function validateReceipt(receipt: AnyReceipt): string[] {
  const errors: string[] = [];
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    errors.push("receipt must be an object");
    return errors;
  }
  const version = (receipt as { v?: number }).v;
  if (version === 1) return errors;
  if (version !== 2) {
    errors.push(`unsupported receipt version ${String(version)}`);
    return errors;
  }
  const rec = receipt as ReceiptV2;
  // Guard the nested objects before reading them: validation runs on untrusted JSON and
  // must return errors rather than throw a TypeError.
  const requiredObjects = [
    "authorization",
    "call",
    "grant",
    "intent",
    "policy",
    "principal",
    "agentMeta",
    "attestation",
  ] as const;
  let missingObject = false;
  for (const field of requiredObjects) {
    const value = (rec as unknown as Record<string, unknown>)[field];
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      errors.push(`${field} is required`);
      missingObject = true;
    }
  }
  if (missingObject) return errors;
  if (rec.authorization.decision !== "allow" && rec.authorization.decision !== "deny") {
    errors.push("authorization.decision must be allow or deny");
  }
  if (
    typeof rec.authorization.anomalyScore !== "number" ||
    rec.authorization.anomalyScore < 0 ||
    rec.authorization.anomalyScore > 1
  ) {
    errors.push("authorization.anomalyScore must be in [0, 1]");
  }
  if (typeof rec.call.tool !== "string" || !rec.call.tool || rec.call.tool.length > 256) {
    errors.push("call.tool is required (max 256 chars)");
  }
  if (!HASH_RE.test(rec.call.argsHash ?? "")) {
    errors.push("call.argsHash must be a 32-byte hash");
  }
  if (rec.call.resultHash !== undefined && rec.call.resultHash !== null && !HASH_RE.test(rec.call.resultHash)) {
    errors.push("call.resultHash must be a 32-byte hash");
  }
  if (rec.call.toolHash !== undefined && rec.call.toolHash !== null && !HASH_RE.test(rec.call.toolHash)) {
    errors.push("call.toolHash must be a 32-byte hash");
  }
  if (!HASH_RE.test(rec.nonce ?? "")) {
    errors.push("nonce must be a 32-byte hash");
  }
  if (rec.prev !== undefined && rec.prev !== null && !HASH_RE.test(rec.prev)) {
    errors.push("prev must be a 32-byte hash");
  }
  if (typeof rec.ts !== "string" || Number.isNaN(Date.parse(rec.ts))) {
    errors.push("ts must be an RFC 3339 timestamp");
  }
  if (!HASH_RE.test(rec.intentHash)) {
    errors.push("intentHash must be a 32-byte hash");
  }
  const grantStatuses = new Set(["issued", "used", "denied", "expired", "revoked"]);
  if (!grantStatuses.has(rec.grant.status)) {
    errors.push("grant.status is not recognized");
  }
  if (!rec.actionId || rec.actionId.length > 128) {
    errors.push("actionId is required (max 128 chars)");
  }
  if (!rec.principal) errors.push("principal is required");
  else {
    if (!rec.principal.principalId) errors.push("principal.principalId is required");
    if (rec.user !== rec.principal.principalId) {
      errors.push("user must match principal.principalId");
    }
    if (!rec.principal.principalType) errors.push("principal.principalType is required");
    if (!rec.principal.authorityRef) errors.push("principal.authorityRef is required");
    if (!HASH_RE.test(rec.principal.authorityHash)) {
      errors.push("principal.authorityHash must be a 32-byte hash");
    }
    if (!rec.principal.verificationMethod) {
      errors.push("principal.verificationMethod is required");
    }
  }
  if (!rec.agentMeta) errors.push("agentMeta is required");
  else if (rec.agentMeta.agentId !== rec.agent) {
    errors.push("agentMeta.agentId must match agent");
  }
  if (!rec.intent) errors.push("intent is required");
  else if (rec.intent.intentHash !== rec.intentHash) {
    errors.push("intent.intentHash must match intentHash");
  }
  if (!rec.policy) errors.push("policy is required");
  else {
    if (!HASH_RE.test(rec.policy.policyHash)) {
      errors.push("policy.policyHash must be a 32-byte hash");
    }
    if (rec.policy.policyId !== rec.authorization.policy) {
      errors.push("policy.policyId must match authorization.policy");
    }
    if (rec.policy.policyVersion !== rec.authorization.policyVersion) {
      errors.push("policy.policyVersion must match authorization.policyVersion");
    }
    if (rec.policy.decision !== rec.authorization.decision) {
      errors.push("policy.decision must match authorization.decision");
    }
    if (rec.authorization.policyHash !== rec.policy.policyHash) {
      errors.push("authorization.policyHash must match policy.policyHash");
    }
  }
  if (!rec.attestation) errors.push("attestation is required");
  else {
    if (!rec.attestation.signerKeyId) errors.push("attestation.signerKeyId is required");
    if (!rec.attestation.signatureAlg) errors.push("attestation.signatureAlg is required");
  }
  if (rec.authorizationReceiptId && !HASH_RE.test(rec.authorizationReceiptId)) {
    errors.push("authorizationReceiptId must be a 32-byte hash");
  }
  if (
    rec.outcome?.source &&
    rec.outcome.source !== "broker_observed" &&
    rec.outcome.source !== "agent_reported" &&
    rec.outcome.source !== "provider_attested"
  ) {
    errors.push(
      "outcome.source must be broker_observed, agent_reported, or provider_attested",
    );
  }
  if (rec.outcome) {
    const attestation = rec.outcome.attestation;
    if (rec.outcome.source === "provider_attested") {
      if (!attestation) {
        errors.push("provider_attested outcomes require outcome.attestation");
      } else {
        if (!attestation.provider) errors.push("outcome.attestation.provider is required");
        if (!attestation.method) errors.push("outcome.attestation.method is required");
        if (!attestation.eventId) errors.push("outcome.attestation.eventId is required");
        if (!attestation.eventType) errors.push("outcome.attestation.eventType is required");
        if (!HASH_RE.test(attestation.eventHash ?? "")) {
          errors.push("outcome.attestation.eventHash must be a 32-byte hash");
        }
        if (!attestation.verifiedAt || Number.isNaN(Date.parse(attestation.verifiedAt))) {
          errors.push("outcome.attestation.verifiedAt must be an RFC 3339 timestamp");
        }
        if (attestation.attestsReceiptId && !HASH_RE.test(attestation.attestsReceiptId)) {
          errors.push("outcome.attestation.attestsReceiptId must be a 32-byte hash");
        }
        if (rec.outcome.resultHash !== attestation.eventHash) {
          errors.push("provider_attested outcome.resultHash must equal the attested event hash");
        }
      }
    } else if (attestation) {
      errors.push(
        "outcome.attestation is only valid when outcome.source is provider_attested",
      );
    }
  }
  if (rec.authorization.decision === "allow" && !rec.credential) {
    errors.push("allowed records require credential");
  }
  if (rec.credential) {
    if (!HASH_RE.test(rec.credential.thumbprint)) {
      errors.push("credential.thumbprint must be a 32-byte hash");
    }
    if (rec.credential.issuer !== rec.grant.provider) {
      errors.push("credential.issuer must match grant.provider");
    }
    if (rec.credential.ttlSeconds !== rec.grant.ttlS) {
      errors.push("credential.ttlSeconds must match grant.ttlS");
    }
    if (rec.credential.singleUse !== rec.grant.singleUse) {
      errors.push("credential.singleUse must match grant.singleUse");
    }
  }
  if (rec.approval) {
    if (rec.authorization.decision !== "allow") {
      errors.push("approval is only valid on an allow record");
    }
    if (!rec.approval.approver) errors.push("approval.approver is required");
    if (!rec.approval.approverType) errors.push("approval.approverType is required");
    if (!rec.approval.method) errors.push("approval.method is required");
    if (!HASH_RE.test(rec.approval.argsHash)) {
      errors.push("approval.argsHash must be a 32-byte hash");
    }
    if (!HASH_RE.test(rec.approval.eventHash)) {
      errors.push("approval.eventHash must be a 32-byte hash");
    }
    // The approver approved these exact arguments: a mismatch is a substitution.
    if (rec.approval.argsHash !== rec.call.argsHash) {
      errors.push("approval.argsHash must match call.argsHash");
    }
    if (Number.isNaN(Date.parse(rec.approval.approvedAt))) {
      errors.push("approval.approvedAt must be an RFC 3339 timestamp");
    }
  }
  if (rec.call.toolHash && !HASH_RE.test(rec.call.toolHash)) {
    errors.push("call.toolHash must be a 32-byte hash");
  }
  if (rec.call.resultHash && !HASH_RE.test(rec.call.resultHash)) {
    errors.push("call.resultHash must be a 32-byte hash");
  }
  if (rec.outcome) {
    const statuses = new Set(["success", "failure", "denied", "timeout", "unknown"]);
    if (!statuses.has(rec.outcome.status)) {
      errors.push("outcome.status is not recognized");
    }
    if (!rec.outcome.completedAt) errors.push("outcome.completedAt is required");
    if (rec.outcome.resultHash) {
      if (!HASH_RE.test(rec.outcome.resultHash)) {
        errors.push("outcome.resultHash must be a 32-byte hash");
      }
      if (rec.call.resultHash && rec.outcome.resultHash !== rec.call.resultHash) {
        errors.push("outcome.resultHash must match call.resultHash");
      }
    }
  }
  return errors;
}
