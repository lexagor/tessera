import { createInterface } from "node:readline";

import { handleJsonRpc, type JsonRpcResponse } from "./server.js";

function writeMessage(message: JsonRpcResponse | JsonRpcResponse[]): void {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function idOf(value: unknown): string | number | null {
  if (typeof value === "object" && value !== null && !Array.isArray(value) && "id" in value) {
    const id = (value as { id?: unknown }).id;
    if (typeof id === "string" || typeof id === "number" || id === null) return id;
  }
  return null;
}

/**
 * Serve MCP JSON-RPC 2.0 over stdio using newline-delimited messages.
 * Nothing except protocol responses is written to stdout; diagnostics go to stderr.
 */
export function runStdioServer(): void {
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  let queue: Promise<void> = Promise.resolve();

  input.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    queue = queue
      .then(async () => {
        let parsed: unknown;
        try {
          parsed = JSON.parse(trimmed);
        } catch {
          writeMessage({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          });
          return;
        }
        try {
          const response = await handleJsonRpc(parsed);
          if (response !== null) writeMessage(response);
        } catch (error) {
          writeMessage({
            jsonrpc: "2.0",
            id: idOf(parsed),
            error: {
              code: -32603,
              message: error instanceof Error ? error.message : String(error),
            },
          });
        }
      })
      .catch((error) => {
        process.stderr.write(
          `tessera-mcp-server: ${error instanceof Error ? error.message : String(error)}\n`,
        );
      });
  });

  process.stdout.on("error", (error) => {
    if ((error as NodeJS.ErrnoException).code === "EPIPE") process.exit(0);
  });
  const shutdown = () => process.exit(0);
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
