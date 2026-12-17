import { executeTool, TESSERA_MCP_TOOLS, type McpToolResult } from "./tools.js";
import {
  SERVER_NAME,
  SERVER_VERSION,
  SUPPORTED_PROTOCOL_VERSIONS,
} from "./version.js";

export interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: JsonRpcError;
}

export interface InitializeParams {
  protocolVersion?: unknown;
  capabilities?: unknown;
  clientInfo?: unknown;
}

const INSTRUCTIONS =
  "Offline verification tools for Tessera signed action receipts (EIP-712). The server reads JSON arguments and returns verification results; it makes no network calls and needs no credentials. A valid result proves the signed fields and links are intact and signed by the recovered key. Supply expectedSigner and compare it with a signer you trust before treating a record as authentic. A valid result does not prove that a provider executed the action, that a credential stayed secret, or that the underlying intent was lawful.";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function errorResponse(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: { code, message, ...(data === undefined ? {} : { data }) },
  };
}

function selectProtocolVersion(requested: unknown): string {
  if (
    typeof requested === "string" &&
    (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
  ) {
    return requested;
  }
  return SUPPORTED_PROTOCOL_VERSIONS[0]!;
}

function toolCallResult(id: string | number | null, result: McpToolResult): JsonRpcResponse {
  return { jsonrpc: "2.0", id, result };
}

async function handleOne(input: unknown): Promise<JsonRpcResponse | null> {
  if (!isRecord(input)) {
    return errorResponse(null, -32600, "Invalid Request");
  }
  const rawId = input.id;
  const id =
    typeof rawId === "string" || typeof rawId === "number" || rawId === null
      ? rawId
      : null;
  if (input.jsonrpc !== "2.0" || typeof input.method !== "string") {
    return errorResponse(id, -32600, "Invalid Request");
  }
  const method = input.method;
  const params = isRecord(input.params) ? input.params : undefined;
  const isNotification = !("id" in input) || input.id === undefined;

  if (isNotification) {
    // Notifications (for example notifications/initialized) never receive a response.
    return null;
  }

  try {
    if (method === "initialize") {
      const requested = (params as InitializeParams | undefined)?.protocolVersion;
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: selectProtocolVersion(requested),
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
          instructions: INSTRUCTIONS,
        },
      };
    }
    if (method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }
    if (method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools: TESSERA_MCP_TOOLS } };
    }
    if (method === "tools/call") {
      const name = params?.name;
      if (typeof name !== "string" || !name) {
        return errorResponse(id, -32602, "tools/call requires a tool name");
      }
      if (!TESSERA_MCP_TOOLS.some((tool) => tool.name === name)) {
        return errorResponse(id, -32602, `unknown tool: ${name}`);
      }
      const rawArguments = params?.arguments;
      if (rawArguments !== undefined && rawArguments !== null && !isRecord(rawArguments)) {
        return errorResponse(id, -32602, "tools/call arguments must be an object");
      }
      const args = isRecord(rawArguments) ? rawArguments : {};
      const result = await executeTool(name, args);
      return toolCallResult(id, result);
    }
    if (method === "resources/list") {
      return { jsonrpc: "2.0", id, result: { resources: [] } };
    }
    if (method === "prompts/list") {
      return { jsonrpc: "2.0", id, result: { prompts: [] } };
    }
    if (method === "logging/setLevel") {
      return { jsonrpc: "2.0", id, result: {} };
    }
    return errorResponse(id, -32601, `method not found: ${method}`);
  } catch (error) {
    return errorResponse(
      id,
      -32603,
      error instanceof Error ? error.message : String(error),
    );
  }
}

export async function handleJsonRpc(
  input: unknown,
): Promise<JsonRpcResponse | JsonRpcResponse[] | null> {
  if (Array.isArray(input)) {
    if (input.length === 0) {
      return errorResponse(null, -32600, "Invalid Request");
    }
    const responses = await Promise.all(input.map((item) => handleOne(item)));
    const present = responses.filter(
      (response): response is JsonRpcResponse => response !== null,
    );
    return present.length > 0 ? present : null;
  }
  return handleOne(input);
}

export { SERVER_NAME, SERVER_VERSION, SUPPORTED_PROTOCOL_VERSIONS };
