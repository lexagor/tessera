import { toolDefinitionHash } from "@tessera-verify/receipt-schema";
import type { EphemeralCredential, TesseraClient } from "@tessera-verify/sdk-ts";

import { wrapMcpDispatcher, type McpToolCall, type McpToolResult } from "./index.js";

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: unknown;
  annotations?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface McpJsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpJsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export interface McpGatewayOptions {
  client: TesseraClient;
  dispatch: (call: McpToolCall, credential?: EphemeralCredential) => Promise<McpToolResult>;
  tools: McpToolDefinition[];
  /** Approved tool pins keyed by tool name (definition hash). */
  pinnedDefinitions?: Record<string, string>;
  intentFor?: (call: McpToolCall) => string;
  authorityToken?: string;
  /** Per-tool redaction rules: dotted argument paths replaced with "[REDACTED]" before policy evaluation. */
  redactionFields?: Record<string, string[]>;
  /** Per-tool metadata surfaced in tools/list and used for redaction defaults. */
  toolMetadata?: Record<string, { riskLevel?: string; policyId?: string; redactionFields?: string[] }>;
}

/** Return a deep-cloned argument object with configured dotted paths redacted. */
export function redactArguments(
  args: Record<string, unknown>,
  fields: string[],
): Record<string, unknown> {
  if (!fields.length) return args;
  const clone = structuredClone(args ?? {});
  const forbidden = new Set(["__proto__", "prototype", "constructor"]);
  for (const field of fields) {
    const parts = field.split(".").filter(Boolean);
    if (!parts.length || parts.some((part) => forbidden.has(part))) continue;
    let cursor: Record<string, any> = clone;
    let blocked = false;
    for (let index = 0; index < parts.length - 1; index += 1) {
      const key = parts[index]!;
      if (!Object.prototype.hasOwnProperty.call(cursor, key)) {
        blocked = true;
        break;
      }
      const next = cursor[key];
      if (!next || typeof next !== "object" || Array.isArray(next)) {
        blocked = true;
        break;
      }
      cursor = next;
    }
    if (blocked) continue;
    const last = parts.at(-1);
    if (last && Object.prototype.hasOwnProperty.call(cursor, last)) {
      Object.defineProperty(cursor, last, {
        value: "[REDACTED]",
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
  }
  return clone;
}

function toolName(tool: McpToolDefinition): string {
  return String(tool.name ?? "");
}

function toolDefinition(tool: McpToolDefinition): unknown {
  const { name, description, inputSchema, annotations } = tool;
  return { name, description, inputSchema, annotations };
}

/**
 * MCP Streamable-HTTP gateway: exposes `initialize`, `tools/list`, and brokered
 * `tools/call` as JSON-RPC 2.0. Every call is authorized through Tessera; pinned tool
 * definitions that drift from their approved hash are refused before authorization.
 */
export function createMcpGateway(options: McpGatewayOptions) {
  const definitions = new Map(options.tools.map((tool) => [toolName(tool), tool]));
  const toolDefinitions = Object.fromEntries(
    options.tools.map((tool) => [toolName(tool), toolDefinition(tool)]),
  );
  const brokered = wrapMcpDispatcher(options.client, options.dispatch, {
    toolDefinitions,
    intentFor: options.intentFor,
    authorityToken: options.authorityToken,
  });

  async function handleOne(request: McpJsonRpcRequest): Promise<McpJsonRpcResponse | null> {
    const id = request.id ?? null;
    const isNotification = request.id === undefined;
    const reply = (result: unknown): McpJsonRpcResponse => ({ jsonrpc: "2.0", id, result });
    const error = (code: number, message: string, data?: unknown): McpJsonRpcResponse => ({
      jsonrpc: "2.0",
      id,
      error: { code, message, ...(data === undefined ? {} : { data }) },
    });
    try {
      if (request.method === "initialize") {
        return reply({
          protocolVersion: String(request.params?.protocolVersion ?? "2025-06-18"),
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "tessera-mcp-gateway", version: "0.1.3" },
        });
      }
      if (request.method === "notifications/initialized" || request.method === "notifications/cancelled") {
        return null;
      }
      if (request.method === "ping") return reply({});
      if (request.method === "tools/list") {
        return reply({
          tools: options.tools.map((tool) => ({
            name: toolName(tool),
            ...(tool.description ? { description: tool.description } : {}),
            ...(tool.inputSchema ? { inputSchema: tool.inputSchema } : {}),
            ...(tool.annotations ? { annotations: tool.annotations } : {}),
            _tessera: {
              definitionHash: toolDefinitionHash(toolDefinition(tool)),
              pinned: Boolean(options.pinnedDefinitions?.[toolName(tool)]),
              ...(options.toolMetadata?.[toolName(tool)]
                ? {
                    riskLevel: options.toolMetadata[toolName(tool)]?.riskLevel,
                    policyId: options.toolMetadata[toolName(tool)]?.policyId,
                    redactionFields: options.toolMetadata[toolName(tool)]?.redactionFields ?? [],
                  }
                : {}),
            },
          })),
        });
      }
      if (request.method === "tools/call") {
        const name = String(request.params?.name ?? "");
        const args = (request.params?.arguments ?? {}) as Record<string, unknown>;
        if (!definitions.has(name)) return error(-32602, `unknown tool: ${name}`);
        const expected = options.pinnedDefinitions?.[name];
        if (expected) {
          const actual = toolDefinitionHash(toolDefinition(definitions.get(name)!));
          if (actual.toLowerCase() !== expected.toLowerCase()) {
            return error(-32001, `tool '${name}' definition changed since approval`, {
              expectedHash: expected,
              actualHash: actual,
            });
          }
        }
        const redaction =
          options.toolMetadata?.[name]?.redactionFields ?? options.redactionFields?.[name] ?? [];
        const result = await brokered({ name, arguments: redactArguments(args, redaction) });
        return reply(result);
      }
      return error(-32601, `method not found: ${request.method}`);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const name = (err as { name?: string })?.name;
      if (name === "ApprovalRequiredError") {
        return error(-32002, message, (err as { approval?: unknown }).approval);
      }
      return isNotification ? null : error(-32000, message);
    }
  }

  async function handle(
    request: McpJsonRpcRequest | McpJsonRpcRequest[],
  ): Promise<McpJsonRpcResponse | McpJsonRpcResponse[] | null> {
    if (Array.isArray(request)) {
      const responses = (await Promise.all(request.map(handleOne))).filter(
        (item): item is McpJsonRpcResponse => item !== null,
      );
      return responses.length ? responses : null;
    }
    return handleOne(request);
  }

  async function handleHttp(request: { method: string; json(): Promise<unknown> }): Promise<{
    status: number;
    json(): Promise<any>;
    text(): Promise<string>;
  }> {
    const ResponseCtor = (globalThis as unknown as { Response: new (body?: string | null, init?: { status?: number; headers?: Record<string, string> }) => { status: number; json(): Promise<any>; text(): Promise<string> } }).Response;
    if (request.method !== "POST") {
      return new ResponseCtor(JSON.stringify({ error: "MCP gateway expects POST JSON-RPC" }), {
        status: 405,
        headers: { "content-type": "application/json", allow: "POST" },
      });
    }
    let body: McpJsonRpcRequest | McpJsonRpcRequest[];
    try {
      body = (await request.json()) as McpJsonRpcRequest | McpJsonRpcRequest[];
    } catch {
      return new ResponseCtor(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }),
        { status: 400, headers: { "content-type": "application/json" } },
      );
    }
    const response = await handle(body);
    if (response === null) return new ResponseCtor(null, { status: 202 });
    return new ResponseCtor(JSON.stringify(response), {
      status: 200,
      headers: { "content-type": "application/json", "cache-control": "no-store" },
    });
  }

  return { handle, handleHttp, tools: options.tools };
}
