#!/usr/bin/env node
import { runStdioServer } from "./stdio.js";
import { SERVER_NAME, SERVER_VERSION } from "./version.js";

const args = process.argv.slice(2);

if (args.includes("--help") || args.includes("-h")) {
  process.stdout.write(
    [
      `${SERVER_NAME} ${SERVER_VERSION}`,
      "",
      "Standalone MCP server for offline Tessera receipt verification.",
      "",
      "Usage:",
      `  ${SERVER_NAME} [--help] [--version]`,
      "",
      "Speaks MCP JSON-RPC 2.0 over stdio (newline-delimited messages).",
      "It makes no network calls and requires no credentials.",
      "",
    ].join("\n"),
  );
  process.exit(0);
}

if (args.includes("--version") || args.includes("-v")) {
  process.stdout.write(`${SERVER_VERSION}\n`);
  process.exit(0);
}

if (args.length > 0) {
  process.stderr.write(
    `${SERVER_NAME}: unknown option: ${args[0]}\nRun with --help for usage.\n`,
  );
  process.exit(2);
}

runStdioServer();
