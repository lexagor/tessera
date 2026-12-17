import { payloadHash, type AnyReceipt } from "@tessera-verify/receipt-schema";
import {
  verifyAction,
  verifyChain,
  verifyReceipt,
  type ChainEntry,
  type VerifyDomain,
} from "@tessera-verify/verify";

export interface McpToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpToolDefinition {
  name: string;
  title: string;
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
}

export interface McpToolContent {
  type: "text";
  text: string;
}

export interface McpToolResult {
  content: McpToolContent[];
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}

const ADDRESS_PATTERN = "^0x[0-9a-fA-F]{40}$";
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

const READ_ONLY_ANNOTATIONS: McpToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

function domainSchema(): Record<string, unknown> {
  return {
    type: "object",
    description: "EIP-712 domain used to sign the receipt(s).",
    properties: {
      chainId: {
        type: "integer",
        minimum: 0,
        description:
          "EIP-712 chain id used when the receipt was signed, for example 84532 for Base Sepolia.",
      },
      verifyingContract: {
        type: "string",
        pattern: ADDRESS_PATTERN,
        description: "20-byte EIP-712 verifying contract address (0x-prefixed).",
      },
    },
    required: ["chainId", "verifyingContract"],
  };
}

function expectedSignerSchema(): Record<string, unknown> {
  return {
    type: "string",
    pattern: ADDRESS_PATTERN,
    description:
      "Optional expected signer address (0x-prefixed, 20 bytes). When supplied, the result includes matchesExpected and reports a mismatch as an error.",
  };
}

function receiptSchema(description: string): Record<string, unknown> {
  return { type: "object", description };
}

const VERIFY_RECEIPT_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: "object",
  properties: {
    valid: { type: "boolean", description: "True when the receipt is structurally valid and its signature recovers." },
    recovered: { type: "string", description: "Recovered signer address, when a signature could be recovered." },
    payloadHash: { type: "string", description: "Canonical payload hash of the receipt without its signature." },
    matchesExpected: { type: "boolean", description: "Whether the recovered signer matches expectedSigner, when supplied." },
    errors: { type: "array", items: { type: "string" }, description: "Verification errors; empty when valid." },
  },
  required: ["valid", "payloadHash", "errors"],
};

const VERIFY_PAIR_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: "object",
  properties: {
    valid: { type: "boolean", description: "True when all checks pass." },
    length: { type: "integer", description: "Number of receipts checked." },
    recovered: { type: "string", description: "Recovered signer address, when a signature could be recovered." },
    matchesExpected: { type: "boolean", description: "Whether the recovered signer matches expectedSigner, when supplied." },
    errors: { type: "array", items: { type: "string" }, description: "Verification errors; empty when valid." },
  },
  required: ["valid", "length", "errors"],
};

const HASH_RECEIPT_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: "object",
  properties: {
    payloadHash: { type: "string", description: "0x-prefixed 32-byte keccak256 payload hash." },
    algorithm: { type: "string", description: "Canonicalization and hash algorithm description." },
  },
  required: ["payloadHash", "algorithm"],
};

export const TESSERA_MCP_TOOLS: McpToolDefinition[] = [
  {
    name: "verify_receipt",
    title: "Verify a Tessera receipt",
    description:
      "Verify one Tessera v1 or v2 action receipt offline against its EIP-712 domain. Checks the receipt's structural bindings and EIP-712 signature, recovers the signer address, and optionally compares it with expectedSigner. Returns JSON with valid, recovered, payloadHash, matchesExpected (when expectedSigner is supplied), and errors. Use this for a single signed receipt and its domain (chainId and verifyingContract). Supply expectedSigner when you need tamper detection: without it, a changed field can still recover to a different signer address. Verification is local: it proves the signed fields are intact and signed by the recovered key, not that a provider executed the action or that the underlying intent was lawful.",
    inputSchema: {
      type: "object",
      properties: {
        receipt: receiptSchema(
          "Tessera receipt JSON object (v1 or v2). Pass the receipt itself, not a wrapper containing receipt and domain.",
        ),
        domain: domainSchema(),
        expectedSigner: expectedSignerSchema(),
      },
      required: ["receipt", "domain"],
    },
    outputSchema: VERIFY_RECEIPT_OUTPUT_SCHEMA,
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "verify_action",
    title: "Verify a Tessera authorization and outcome pair",
    description:
      "Verify a Tessera authorization receipt and its linked outcome receipt offline. Checks both signatures and structural bindings, requires the same actionId and signer, verifies that the outcome links to the authorization by authorizationReceiptId or legacy prev, and optionally checks expectedSigner. Returns JSON with valid, length, recovered, matchesExpected (when expectedSigner is supplied), and errors. Use this for a complete action pair; supply expectedSigner to require a trusted signer. A valid pair does not prove provider execution when the outcome source is agent_reported.",
    inputSchema: {
      type: "object",
      properties: {
        authorization: receiptSchema(
          "Authorization Tessera receipt JSON object (v1 or v2). Pass the receipt itself, not a wrapper containing receipt and domain.",
        ),
        outcome: receiptSchema(
          "Outcome Tessera receipt JSON object (v1 or v2). Pass the receipt itself, not a wrapper containing receipt and domain.",
        ),
        domain: domainSchema(),
        expectedSigner: expectedSignerSchema(),
      },
      required: ["authorization", "outcome", "domain"],
    },
    outputSchema: VERIFY_PAIR_OUTPUT_SCHEMA,
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "verify_chain",
    title: "Verify a hash-linked Tessera receipt chain",
    description:
      "Verify a hash-linked Tessera receipt chain offline. Checks each receipt's signature and bindings, stored payloadHash links, prev pointers, single-signer consistency, and optional expectedSigner. Pass entries in chain order, each with a receipt and optional payloadHash (or payload_hash). Returns JSON with valid, length, recovered, matchesExpected (when expectedSigner is supplied), and errors. Use this for per-agent receipt chains; supply expectedSigner to require a trusted signer. Anchoring and provider execution are outside this check.",
    inputSchema: {
      type: "object",
      properties: {
        entries: {
          type: "array",
          description:
            "Hash-linked receipts in chain order. Each entry must include a receipt and may include payloadHash or payload_hash.",
          items: {
            type: "object",
            properties: {
              receipt: receiptSchema("Tessera receipt JSON object (v1 or v2)."),
              payloadHash: {
                type: "string",
                description:
                  "Optional stored payload hash for this entry (32-byte 0x-prefixed hex).",
              },
              payload_hash: {
                type: "string",
                description:
                  "Optional snake_case alias for payloadHash (32-byte 0x-prefixed hex).",
              },
            },
            required: ["receipt"],
          },
        },
        domain: domainSchema(),
        expectedSigner: expectedSignerSchema(),
      },
      required: ["entries", "domain"],
    },
    outputSchema: VERIFY_PAIR_OUTPUT_SCHEMA,
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "hash_receipt",
    title: "Hash a Tessera receipt",
    description:
      "Compute the canonical Tessera payload hash for a v1 or v2 receipt: keccak256 of canonical JSON with the signature field removed. Returns JSON with payloadHash and algorithm. Use it to compare chain links, check a stored payloadHash, or reproduce the verifier's tamper check. Hashing does not validate a signature.",
    inputSchema: {
      type: "object",
      properties: {
        receipt: receiptSchema(
          "Tessera receipt JSON object (v1 or v2). Pass the receipt itself, not a wrapper containing receipt and domain.",
        ),
      },
      required: ["receipt"],
    },
    outputSchema: HASH_RECEIPT_OUTPUT_SCHEMA,
    annotations: READ_ONLY_ANNOTATIONS,
  },
];

class ToolInputError extends Error {}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseReceipt(value: unknown, field: string): AnyReceipt {
  if (!isRecord(value)) {
    throw new ToolInputError(`'${field}' must be a JSON object`);
  }
  if (!("v" in value) && isRecord(value.receipt) && isRecord(value.domain)) {
    throw new ToolInputError(
      `'${field}' looks like a wrapper; pass the receipt object itself and supply domain separately`,
    );
  }
  return value as unknown as AnyReceipt;
}

function parseDomain(value: unknown): VerifyDomain {
  if (!isRecord(value)) {
    throw new ToolInputError(
      "'domain' must be a JSON object with chainId and verifyingContract",
    );
  }
  const rawChainId = value.chainId;
  let chainId: number;
  if (
    typeof rawChainId === "number" &&
    Number.isSafeInteger(rawChainId) &&
    rawChainId >= 0
  ) {
    chainId = rawChainId;
  } else if (typeof rawChainId === "string" && /^\d+$/.test(rawChainId)) {
    const parsed = Number(rawChainId);
    if (!Number.isSafeInteger(parsed)) {
      throw new ToolInputError("'domain.chainId' is out of range");
    }
    chainId = parsed;
  } else {
    throw new ToolInputError("'domain.chainId' must be a non-negative integer");
  }
  const contract = value.verifyingContract;
  if (typeof contract !== "string" || !ADDRESS_RE.test(contract)) {
    throw new ToolInputError(
      "'domain.verifyingContract' must be a 0x-prefixed 20-byte address",
    );
  }
  return { chainId, verifyingContract: contract };
}

function parseExpectedSigner(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string" || !ADDRESS_RE.test(value)) {
    throw new ToolInputError("'expectedSigner' must be a 0x-prefixed 20-byte address");
  }
  return value;
}

function parseChainEntries(value: unknown): ChainEntry[] {
  if (!Array.isArray(value)) {
    throw new ToolInputError("'entries' must be an array of chain entries");
  }
  return value.map((entry, index) => {
    if (!isRecord(entry)) {
      throw new ToolInputError(`entries[${index}] must be an object`);
    }
    const receipt = parseReceipt(entry.receipt, `entries[${index}].receipt`);
    const parsed: ChainEntry = { receipt };
    if (entry.payloadHash !== undefined && entry.payloadHash !== null) {
      if (typeof entry.payloadHash !== "string") {
        throw new ToolInputError(`entries[${index}].payloadHash must be a string`);
      }
      parsed.payloadHash = entry.payloadHash;
    }
    if (entry.payload_hash !== undefined && entry.payload_hash !== null) {
      if (typeof entry.payload_hash !== "string") {
        throw new ToolInputError(`entries[${index}].payload_hash must be a string`);
      }
      parsed.payload_hash = entry.payload_hash;
    }
    return parsed;
  });
}

function toolResult(value: Record<string, unknown>): McpToolResult {
  return {
    content: [{ type: "text", text: JSON.stringify(value, null, 2) }],
    structuredContent: value,
  };
}

function toolError(message: string): McpToolResult {
  return {
    isError: true,
    content: [{ type: "text", text: message }],
  };
}

export async function executeTool(
  name: string,
  args: Record<string, unknown>,
): Promise<McpToolResult> {
  try {
    switch (name) {
      case "verify_receipt": {
        const receipt = parseReceipt(args.receipt, "receipt");
        const domain = parseDomain(args.domain);
        const expectedSigner = parseExpectedSigner(args.expectedSigner);
        const result = verifyReceipt(receipt, domain, expectedSigner);
        return toolResult(result as unknown as Record<string, unknown>);
      }
      case "verify_action": {
        const authorization = parseReceipt(args.authorization, "authorization");
        const outcome = parseReceipt(args.outcome, "outcome");
        const domain = parseDomain(args.domain);
        const expectedSigner = parseExpectedSigner(args.expectedSigner);
        const result = verifyAction(authorization, outcome, domain, expectedSigner);
        return toolResult(result as unknown as Record<string, unknown>);
      }
      case "verify_chain": {
        const entries = parseChainEntries(args.entries);
        const domain = parseDomain(args.domain);
        const expectedSigner = parseExpectedSigner(args.expectedSigner);
        const result = verifyChain(entries, domain, expectedSigner);
        return toolResult(result as unknown as Record<string, unknown>);
      }
      case "hash_receipt": {
        const receipt = parseReceipt(args.receipt, "receipt");
        const hash = payloadHash(receipt);
        return toolResult({
          payloadHash: hash,
          algorithm: "keccak256(canonicalize(receipt without signature))",
        });
      }
      default:
        return toolError(`unknown tool: ${name}`);
    }
  } catch (error) {
    if (error instanceof ToolInputError) return toolError(error.message);
    return toolError(
      `verification failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}
