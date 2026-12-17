import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";

const run = promisify(execFile);

test("tessera policy test calls the simulator and checks expectations", async () => {
  const server = createServer((req, res) => {
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ results: [{ tool: "demo.tool", decision: "allow", wouldDeny: true, requiresApproval: false }] }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  const dir = await mkdtemp(join(tmpdir(), "tessera-cli-"));
  const file = join(dir, "fixture.json");
  await writeFile(file, JSON.stringify({
    policy: { id: "demo", version: 1, name: "Demo", grants: [] },
    calls: [{ tool: "demo.tool", args: {}, expect: { decision: "allow", wouldDeny: true } }],
  }));
  try {
    const out = await run(process.execPath, ["dist/cli.js", "policy", "test", file, "--broker-url", `http://127.0.0.1:${port}`]);
    assert.match(out.stdout, /All 1 fixture call\(s\) passed/);
  } finally {
    server.close();
  }
});
