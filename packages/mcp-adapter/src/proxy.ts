import type { EphemeralCredential, TesseraClient } from "@tessera-verify/sdk-ts";

import type { McpToolCall, McpToolResult } from "./index.js";

export interface HttpToolRoute {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  /** Path relative to the configured base URL. */
  path: string;
  query?: Array<[string, string]>;
  contentType?: string;
  headers?: Record<string, string>;
  /** Optional body transform; defaults to the tool arguments as JSON. */
  body?: (args: Record<string, unknown>) => unknown;
}

export interface HttpToolProxyOptions {
  baseUrl: string;
  routes: Record<string, HttpToolRoute>;
  fetchImpl?: typeof fetch;
}

function routePath(path: string, args: Record<string, unknown>): string {
  let output = "";
  let cursor = 0;
  while (cursor < path.length) {
    const start = path.indexOf("{", cursor);
    if (start === -1) {
      output += path.slice(cursor);
      break;
    }
    const end = path.indexOf("}", start + 1);
    if (end === -1) {
      output += path.slice(cursor);
      break;
    }
    output += path.slice(cursor, start);
    const key = path.slice(start + 1, end);
    if (!key || key.includes("{")) {
      output += path.slice(start, end + 1);
      cursor = end + 1;
      continue;
    }
    const value = args[key];
    if (value === undefined || value === null) throw new Error(`missing path argument '${key}'`);
    output += encodeURIComponent(String(value));
    cursor = end + 1;
  }
  return output;
}

/**
 * Drop-in outbound HTTP tool dispatcher for the MCP gateway.
 *
 * - Broker-held grants (`material.kind === "grant"`) are redeemed through the broker proxy, so
 *   the provider credential never enters the agent runtime and the broker records the observed
 *   outcome.
 * - Scoped bearer credentials are injected as an `Authorization: Bearer` header on one request.
 */
export function createHttpToolProxy(
  client: TesseraClient,
  options: HttpToolProxyOptions,
): (call: McpToolCall, credential?: EphemeralCredential) => Promise<McpToolResult> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const baseUrl = options.baseUrl.replace(/\/$/, "");
  return async (call, credential) => {
    if (!credential) throw new Error("tessera: missing credential");
    const route = options.routes[call.name];
    if (!route) throw new Error(`tessera: no HTTP route configured for tool '${call.name}'`);
    const method = route.method ?? "POST";
    const path = routePath(route.path, call.arguments);
    const bodyValue = route.body ? route.body(call.arguments) : call.arguments;
    const body = method === "GET" ? undefined : JSON.stringify(bodyValue ?? {});
    if (credential.material.kind === "grant") {
      const response = await client.proxy({
        grantId: credential.material.grantId,
        argsHash: credential.argsHash,
        method,
        path,
        ...(route.query ? { query: route.query } : {}),
        contentType: route.contentType ?? "application/json",
        ...(body !== undefined ? { body } : {}),
      });
      return {
        isError: response.status >= 400,
        content: [{ type: "text", text: response.body }],
      };
    }
    if (credential.material.kind !== "bearer") {
      throw new Error("tessera: HTTP proxy expects a broker-held grant or bearer credential");
    }
    const query = route.query?.length
      ? `?${new URLSearchParams(route.query).toString()}`
      : "";
    const response = await fetchImpl(`${baseUrl}${path}${query}`, {
      method,
      headers: {
        ...(route.headers ?? {}),
        "content-type": route.contentType ?? "application/json",
        authorization: `Bearer ${credential.material.token}`,
      },
      ...(body !== undefined ? { body } : {}),
    });
    const text = await response.text();
    return {
      isError: !response.ok,
      content: [{ type: "text", text }],
    };
  };
}
