#!/usr/bin/env node
import { readFile } from "node:fs/promises";

interface FixtureCall {
  tool: string;
  args?: Record<string, unknown>;
  agentId?: string;
  userId?: string;
  expect?: { decision?: "allow" | "deny"; wouldDeny?: boolean; requiresApproval?: boolean };
}

interface Fixture {
  policy: Record<string, unknown>;
  calls: FixtureCall[];
}

function usage(): never {
  console.error(
    [
      "Usage: tessera policy test <fixture.json> [options]",
      "",
      "Options:",
      "  --broker-url <url>     Broker URL (default: TESSERA_BROKER_URL)",
      "  --tenant-key <key>     Broker tenant key (default: TESSERA_BROKER_KEY)",
      "  --tenant <name>        Demo tenant header (default: TESSERA_TENANT)",
      "  --json                 Print raw JSON result",
    ].join("\n"),
  );
  process.exit(2);
}

function parseArgs(argv: string[]) {
  const options: Record<string, string> = {};
  let file: string | undefined;
  let json = false;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]!;
    if (arg === "--json") {
      json = true;
    } else if (arg === "--broker-url" || arg === "--tenant-key" || arg === "--tenant") {
      const value = argv[index + 1];
      if (!value) usage();
      options[arg.slice(2)] = value;
      index += 1;
    } else if (arg.startsWith("--")) {
      usage();
    } else if (!file) {
      file = arg;
    } else {
      usage();
    }
  }
  return { file, options, json };
}

async function main(): Promise<void> {
  const [command, subcommand, ...rest] = process.argv.slice(2);
  if (command !== "policy" || subcommand !== "test") usage();
  const { file, options, json } = parseArgs(rest);
  if (!file) usage();
  const fixture = JSON.parse(await readFile(file, "utf8")) as Fixture;
  if (!fixture || typeof fixture !== "object" || !fixture.policy || !Array.isArray(fixture.calls)) {
    console.error("fixture must contain a policy object and a calls array");
    process.exit(2);
  }
  const brokerUrl = (options["broker-url"] ?? process.env.TESSERA_BROKER_URL ?? "http://localhost:8787").replace(/\/$/, "");
  const tenantKey = options["tenant-key"] ?? process.env.TESSERA_BROKER_KEY;
  const tenant = options["tenant"] ?? process.env.TESSERA_TENANT;
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (tenantKey) headers.authorization = `Bearer ${tenantKey}`;
  if (tenant) headers["x-tessera-tenant"] = tenant;
  // The user explicitly passes a fixture file and broker URL; sending the fixture is the CLI's purpose.
  // codeql[js/file-data-in-outbound-network-request]
  const response = await fetch(`${brokerUrl}/v1/policies/simulate`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      policy: fixture.policy,
      calls: fixture.calls.map((call) => ({
        tool: call.tool,
        args: call.args ?? {},
        ...(call.agentId ? { agentId: call.agentId } : {}),
        ...(call.userId ? { userId: call.userId } : {}),
      })),
    }),
  });
  const body = (await response.json().catch(() => ({}))) as {
    results?: Array<Record<string, any>>;
    error?: string;
  };
  if (!response.ok) {
    console.error(body.error ?? `broker returned ${response.status}`);
    process.exit(2);
  }
  const results: Array<Record<string, any>> = (body.results ?? []).map((result, index) => {
    const expect = fixture.calls[index]?.expect ?? {};
    const failures: string[] = [];
    if (expect.decision && expect.decision !== result.decision) failures.push(`expected ${expect.decision}, got ${String(result.decision)}`);
    if (typeof expect.wouldDeny === "boolean" && expect.wouldDeny !== Boolean(result.wouldDeny)) failures.push(`expected wouldDeny=${String(expect.wouldDeny)}, got ${String(result.wouldDeny)}`);
    if (typeof expect.requiresApproval === "boolean" && expect.requiresApproval !== Boolean(result.requiresApproval)) failures.push(`expected requiresApproval=${String(expect.requiresApproval)}, got ${String(result.requiresApproval)}`);
    return { ...result, passed: failures.length === 0, failures };
  });
  const passed = results.every((item) => item.passed);
  if (json) {
    console.log(JSON.stringify({ passed, results }, null, 2));
  } else {
    for (const result of results) {
      const status = result.passed ? "PASS" : "FAIL";
      console.log(`${status} ${result.tool ?? "call"} -> ${String(result.decision)}${result.wouldDeny ? " (would deny under enforce)" : ""}${result.passed ? "" : `: ${result.failures.join("; ")}`}`);
    }
    console.log(passed ? `All ${results.length} fixture call(s) passed.` : `Fixture failed.`);
  }
  process.exit(passed ? 0 : 1);
}

void main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(2);
});
