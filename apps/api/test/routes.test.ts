import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createSign, generateKeyPairSync } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { after, test } from "node:test";

const databaseUrl = process.env.TEST_DATABASE_URL;
const evidenceDir = await mkdtemp(join(tmpdir(), "tessera-api-test-"));
const fixture = JSON.parse(
  readFileSync(
    new URL("../../../packages/receipt-schema/fixtures/receipt-v2-signed.json", import.meta.url),
    "utf8",
  ),
) as {
  domain: { chainId: number; verifyingContract: string };
  expectedSigner: string;
  expectedPayloadHash: string;
  receipt: Record<string, any>;
};

function json(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status;
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify(body));
}

// A properly signed outcome for the fixture authorization, so verification-on-write exercises
// the positive path instead of a cloned-but-unsigned record.
const outcome = JSON.parse(
  readFileSync(new URL("./fixtures/outcome-v2-signed.json", import.meta.url), "utf8"),
) as Record<string, any>;
const outcomeReceiptId = `0x${"ef".repeat(32)}`;
const liveActionId = `action_${Date.now()}`;

const revokedTargets: Array<{ target: string; kind: string; reason: string | null; createdAt: string }> = [];
const workloadKey = generateKeyPairSync("rsa", { modulusLength: 2048 });
const workloadJwk = {
  ...workloadKey.publicKey.export({ format: "jwk" }),
  kid: "workload-test-key",
  use: "sig",
  alg: "RS256",
};
const lastAuthorizeBodies: Array<Record<string, any>> = [];
const mockPolicies = new Set<string>();

const broker = createServer(async (req: IncomingMessage, res: ServerResponse) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  if (url.pathname === "/healthz") return json(res, 200, { status: "ok" });
  if (url.pathname === "/jwks") return json(res, 200, { keys: [workloadJwk] });
  if (url.pathname === "/v1/verify/domain") {
    return json(res, 200, {
      chainId: fixture.domain.chainId,
      verifyingContract: fixture.domain.verifyingContract,
      signer: fixture.expectedSigner,
      signers: [fixture.expectedSigner],
    });
  }
  if (url.pathname === "/v1/authorize") {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw || "{}") as Record<string, any>;
    lastAuthorizeBodies.push(body);
    if (body.stepUp) {
      return json(res, 202, {
        decision: "pending",
        error: "approval_required",
        message: "held",
        approval: {
          actionId: `act_stepup_${Date.now()}`,
          status: "pending",
          tool: body.tool,
          resource: "stripe:refunds.create",
          reason: body.stepUp.reason,
          argsHash: `0x${"ab".repeat(32)}`,
          policyId: "demo",
          policyVersion: 1,
          createdAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
        },
      });
    }
    return json(res, 200, {
      decision: "allow",
      reason: "fixture",
      credential: null,
      receipt: fixture.receipt,
      receiptId: fixture.expectedPayloadHash,
      actionId: liveActionId,
    });
  }
  if (url.pathname === "/v1/proxy") {
    return json(res, 200, {
      status: 200,
      contentType: "application/json",
      body: "{}",
      actionId: liveActionId,
      authorizationReceiptId: fixture.expectedPayloadHash,
      outcomeReceiptId,
      outcomeReceipt: outcome,
      outcomeRecorded: true,
    });
  }
  if (url.pathname.startsWith("/v1/approvals/") && req.method === "POST") {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw || "{}") as { decision?: string; note?: string };
    const actionId = url.pathname.split("/").pop() ?? "act_held_1";
    return json(res, 200, {
      actionId,
      status: body.decision === "approve" ? "approved" : "rejected",
      reason: "decided in test",
      receiptId: body.decision === "approve" ? fixture.expectedPayloadHash : undefined,
      ...(body.decision === "approve"
        ? {
            authorization: {
              decision: "allow",
              reason: "fixture",
              credential: null,
              receipt: fixture.receipt,
              receiptId: fixture.expectedPayloadHash,
              actionId,
            },
          }
        : {}),
    });
  }
  if (url.pathname === "/v1/approvals" && req.method === "GET") {
    return json(res, 200, {
      items: [
        {
          actionId: "act_held_1",
          status: "pending",
          tool: "stripe.refunds.create",
          resource: "stripe:refunds.create",
          reason: "refund above the auto-approve threshold",
          args: { charge: "ch_1", amount: 4900 },
          argsHash: `0x${"ab".repeat(32)}`,
          policyId: "refunds",
          policyVersion: 2,
          createdAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
        },
      ],
    });
  }
  if (url.pathname === "/v1/revoke" && req.method === "POST") {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw || "{}") as { target?: string; kind?: string; reason?: string };
    const item = {
      target: String(body.target ?? ""),
      kind: String(body.kind ?? "agent"),
      reason: body.reason ?? null,
      createdAt: new Date().toISOString(),
    };
    revokedTargets.push(item);
    return json(res, 200, { event: { id: "rev_1", ...item }, provider: null, capability: null, grantRevoked: null, credentialRevoked: null });
  }
  if (url.pathname === "/v1/revocations" && req.method === "GET") {
    return json(res, 200, { items: revokedTargets });
  }
  if (url.pathname === "/v1/tools" && req.method === "GET") {
    return json(res, 200, { count: 1, items: [{ tool: "demo.tool", definitionHash: `0x${"aa".repeat(32)}`, definition: { name: "demo.tool" }, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() }] });
  }
  if (url.pathname.startsWith("/v1/tools/")) {
    return json(res, 200, req.method === "DELETE" ? { deleted: true } : { status: "ok", pin: { tool: url.pathname.split("/").pop(), definitionHash: `0x${"aa".repeat(32)}` } });
  }
  if (url.pathname === "/v1/attestation-endpoints" && req.method === "GET") {
    return json(res, 200, {
      items: [
        {
          id: "att_1",
          provider: "stripe",
          toleranceSeconds: 300,
          createdAt: new Date().toISOString(),
        },
      ],
    });
  }
  if (url.pathname === "/v1/attestation-endpoints" && req.method === "POST") {
    const admin = req.headers["x-tessera-admin"];
    if (admin !== "test-admin-token") {
      return json(res, 403, { error: "not authorized to configure attestation endpoints" });
    }
    return json(res, 200, {
      id: "att_2",
      provider: "stripe",
      path: "/v1/providers/tok_one_time",
    });
  }
  if (url.pathname === "/v1/attestation-endpoints/att_1" && req.method === "DELETE") {
    return json(res, 200, { status: "revoked", id: "att_1" });
  }
  if (url.pathname === "/v1/attestation-events") {
    return json(res, 200, {
      items: [
        {
          tenant: "acme",
          provider: "stripe",
          eventId: "evt_1",
          eventHash: `0x${"cd".repeat(32)}`,
          actionId: liveActionId,
          outcome: "accepted",
          receivedAt: new Date().toISOString(),
        },
      ],
    });
  }
  if (url.pathname === "/v1/policies" && req.method === "GET") {
    return json(res, 200, { items: [] });
  }
  if (url.pathname === "/v1/policies/propose") {
    return json(res, 200, { policy: {}, evidence: [], notes: [] });
  }
  if (url.pathname === "/v1/policies/simulate" && req.method === "POST") {
    return json(res, 200, {
      mode: "enforce",
      policyHash: `0x${"ab".repeat(32)}`,
      results: [
        {
          index: 0,
          tool: "stripe.refunds.create",
          resource: "stripe:refunds.create",
          decision: "allow",
          allow: true,
          wouldDeny: false,
          requiresApproval: false,
          reason: "grant matched",
          strictReason: "grant matched",
          policyId: "refunds",
          policyVersion: 2,
          policyHash: `0x${"ab".repeat(32)}`,
          mode: "enforce",
        },
      ],
    });
  }
  if (url.pathname.startsWith("/v1/policies/")) {
    const policyId = decodeURIComponent(url.pathname.split("/").pop() ?? "");
    if (req.method === "PUT") {
      mockPolicies.add(policyId);
      return json(res, 200, { id: policyId, version: 1 });
    }
    if (req.method === "DELETE") {
      mockPolicies.delete(policyId);
      return json(res, 200, { deleted: true });
    }
    if (req.method === "GET") {
      if (mockPolicies.has(policyId)) return json(res, 200, { id: policyId, version: 1 });
      return json(res, 404, { error: "policy not found" });
    }
    return json(res, 200, { id: policyId, version: 1 });
  }
  if (url.pathname === "/v1/transitions" && req.method === "POST") {
    return json(res, 201, {
      id: "kev_2",
      kind: "authority.stepped_up",
      target: "billing-agent",
      details: { transitionType: "authority.stepped_up" },
    });
  }
  if (url.pathname === "/v1/key-events") {
    return json(res, 200, {
      items: [
        {
          id: "kev_1",
          kind: "authority.revoked",
          keyId: "grant_stripe_1",
          keyName: "grant_stripe_1",
          at: "2026-11-11T12:00:00Z",
          eventHash: `0x${"11".repeat(32)}`,
          details: { transitionType: "authority.revoked", target: "grant_stripe_1" },
        },
      ],
      verified: true,
      signaturesValid: true,
    });
  }
  if (url.pathname === "/v1/export/tenant/archive") {
    res.statusCode = 200;
    res.setHeader("content-type", "application/gzip");
    res.end(Buffer.from("fixture archive"));
    return;
  }
  if (url.pathname === "/v1/integrity") {
    return json(res, 200, {
      chains: { agents: 1, receipts: 2, verified: true, unanchoredAgents: 1, drift: [] },
      anchors: { count: 0, latest: null, pending: 0 },
      keyEvents: { count: 1, verified: true, signaturesValid: true, chainValid: true },
    });
  }
  return json(res, 404, { error: `mock broker has no ${req.method} ${url.pathname}` });
});

const brokerPort = await new Promise<number>((resolve, reject) => {
  broker.once("error", reject);
  broker.listen(0, "127.0.0.1", () => {
    const address = broker.address();
    if (!address || typeof address === "string") return reject(new Error("no broker port"));
    resolve(address.port);
  });
});

process.env.NODE_ENV = "test";
process.env.DATABASE_URL = databaseUrl ?? "postgres://unused";
process.env.AUTH_DEV_MODE = "1";
process.env.BROKER_DEMO_ALLOW = "1";
process.env.BROKER_ADMIN_TOKEN = "test-admin-token";
process.env.BROKER_PUBLIC_URL = "https://broker.example";
process.env.BROKER_URL = `http://127.0.0.1:${brokerPort}`;
process.env.PUBLIC_BASE_URL = "http://localhost:5173";
process.env.VERIFY_BASE_URL = "https://verify.example";
process.env.CONTROL_PLANE_ENC_KEY = "11".repeat(32);
process.env.AGENT_RECEIPT_ED25519_KEY = `0x${"42".repeat(32)}`;
process.env.AGENT_RECEIPT_ISSUER_DID = "did:web:api.test";
process.env.EVIDENCE_DIR = evidenceDir;
process.env.ALLOW_PRIVATE_WEBHOOKS = "1";
process.env.SLACK_SIGNING_SECRET = "test-slack-signing-secret";
process.env.TEAMS_ACTION_SECRET = "test-teams-action-secret";

const canRun = Boolean(databaseUrl);

test("control plane routes: auth, actions, evidence, billing, webhooks", { skip: !canRun }, async () => {
  const { migrate, closeDb, db } = await import("../src/db.js");
  await migrate();
  const { app } = await import("../src/index.js");

  const health = await app.request("/healthz");
  assert.equal(health.status, 200);
  const ready = await app.request("/readyz");
  assert.equal(ready.status, 200);
  const openapi = await app.request("/openapi.json");
  assert.equal(openapi.status, 200);
  assert.equal((await app.request("/v1/openapi.json")).status, 200);

  const config = await app.request("/auth/config");
  assert.equal(config.status, 200);
  assert.equal((await config.json()).devAuth, true);

  const login = await app.request("/auth/dev-login", { redirect: "manual" });
  assert.equal(login.status, 302);
  const devCookie = login.headers.get("set-cookie")?.split(";")[0];
  assert.ok(devCookie?.startsWith("tessera_session="));

  // Isolate this suite from other test files that share the dev account.
  const authModule = await import("../src/auth.js");
  const isolatedUser = await authModule.findOrCreateUser({
    email: `routes-${Date.now()}@example.com`,
    name: "Routes Test",
  });
  const isolatedOrg = await authModule.createOrgForUser(isolatedUser, "Routes Test Workspace");
  const isolatedSession = await authModule.createSession(isolatedUser.id, isolatedOrg.id);
  const auth = { cookie: `tessera_session=${isolatedSession.token}` };

  const session = await app.request("/v1/session", { headers: auth });
  assert.equal(session.status, 200);
  const me = await app.request("/v1/me", { headers: auth });
  assert.equal(me.status, 200);
  const meBody = (await me.json()) as { org: { id: string }; role: string };
  assert.equal(meBody.role, "owner");

  await db()`UPDATE orgs SET plan = 'enterprise', name = 'Test Workspace' WHERE id = ${meBody.org.id}`;
  const patched = await app.request("/v1/org", {
    method: "PATCH",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ name: "Test Workspace" }),
  });
  assert.equal(patched.status, 200);

  const members = await app.request("/v1/members", { headers: auth });
  assert.equal(members.status, 200);

  const exported = await app.request("/v1/org/export", { headers: auth });
  assert.equal(exported.status, 200);
  assert.match(exported.headers.get("content-disposition") ?? "", /tessera-export-/);
  assert.equal(((await exported.json()) as { org: { name: string } }).org.name, "Test Workspace");

  const wrongDelete = await app.request("/v1/org/deletion-request", {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ confirm: "wrong" }),
  });
  assert.equal(wrongDelete.status, 400);
  const requestedDelete = await app.request("/v1/org/deletion-request", {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ confirm: "Test Workspace" }),
  });
  assert.equal(requestedDelete.status, 200);
  assert.match(((await requestedDelete.json()) as { purgeAfter: string }).purgeAfter, /T/);
  const cancelledDelete = await app.request("/v1/org/deletion-cancel", {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: "{}",
  });
  assert.equal(cancelledDelete.status, 200);
  const retention = await app.request("/v1/org/retention", {
    method: "PATCH",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ retentionDays: 90 }),
  });
  assert.equal(retention.status, 200);

  const invite = await app.request("/v1/invites", {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ email: `reviewer-${Date.now()}@example.com`, role: "viewer" }),
  });
  assert.equal(invite.status, 200);
  const inviteBody = (await invite.json()) as { id: string; emailSent: boolean };
  assert.equal(inviteBody.emailSent, false);
  assert.equal((await app.request(`/v1/invites/${inviteBody.id}`, { method: "DELETE", headers: auth })).status, 200);

  const envName = `api-${Date.now()}`;
  const envCreated = await app.request("/v1/environments", {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ name: envName }),
  });
  assert.equal(envCreated.status, 201);
  const environment = (await envCreated.json()) as { id: string; name: string };
  assert.equal(environment.name, envName);
  const envList = await app.request("/v1/environments", { headers: auth });
  assert.equal(envList.status, 200);
  assert.ok(((await envList.json()) as { items: unknown[] }).items.length >= 1);

  const keyCreated = await app.request("/v1/agent-keys", {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ name: "agent-key", expiresInDays: 5 }),
  });
  assert.equal(keyCreated.status, 201);
  const key = (await keyCreated.json()) as { id: string; key: string };
  assert.ok(key.key.startsWith("tsk_live_"));
  assert.equal((await app.request("/v1/agent-keys", { headers: auth })).status, 200);

  const authorized = await app.request("/v1/authorize", {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": key.key },
    body: JSON.stringify({
      agentId: "billing-agent",
      userId: "user_1",
      tool: "stripe.refunds.create",
      intent: "refund",
      args: { charge: "ch_1" },
    }),
  });
  assert.equal(authorized.status, 200);
  const authorization = (await authorized.json()) as { actionId: string; receiptId: string };
  assert.equal(authorization.receiptId, fixture.expectedPayloadHash);

  const actions = await app.request(`/v1/actions?environmentId=${environment.id}`, { headers: auth });
  assert.equal(actions.status, 200);
  assert.equal(((await actions.json()) as { items: unknown[] }).items.length, 1);

  const proxied = await app.request("/v1/proxy", {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": key.key },
    body: JSON.stringify({
      grantId: "grant_stripe_test",
      argsHash: fixture.expectedPayloadHash,
      method: "POST",
      path: "/v1/refunds",
    }),
  });
  assert.equal(proxied.status, 200);
  assert.equal((await proxied.json()).outcomeRecorded, true);

  const detail = await app.request(`/v1/actions/${authorization.actionId}`, { headers: auth });
  assert.equal(detail.status, 200);
  const detailBody = (await detail.json()) as {
    outcomeStatus: string;
    verified: boolean;
    payload: { outcome?: { outcome?: { source?: string } } };
  };
  assert.equal(detailBody.outcomeStatus, "success");
  assert.equal(detailBody.verified, true);
  assert.equal(detailBody.payload.outcome?.outcome?.source, "broker_observed");

  const highView = await app.request(
    `/v1/actions?view=high&environmentId=${environment.id}`,
    { headers: auth },
  );
  assert.equal(highView.status, 200);
  assert.equal(((await highView.json()) as { items: unknown[] }).items.length, 1);
  const attentionView = await app.request(
    `/v1/actions?view=attention&environmentId=${environment.id}`,
    { headers: auth },
  );
  assert.equal(attentionView.status, 200);
  assert.equal(((await attentionView.json()) as { items: unknown[] }).items.length, 0);
  assert.equal(
    (await app.request(`/v1/actions?view=bogus&environmentId=${environment.id}`, {
      headers: auth,
    })).status,
    400,
  );
  const agentReceipt = await app.request(
    `/v1/actions/${authorization.actionId}/agent-receipt`,
    { headers: auth },
  );
  assert.equal(agentReceipt.status, 200);
  const credential = (await agentReceipt.json()) as {
    version: string;
    proof: { type: string; proofValue: string };
  };
  assert.equal(credential.version, "0.5.0");
  assert.equal(credential.proof.type, "Ed25519Signature2020");
  assert.ok(credential.proof.proofValue.startsWith("u"));

  const review = await app.request(`/v1/actions/${authorization.actionId}/review`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ reason: "Refund exceeds the desk limit" }),
  });
  assert.equal(review.status, 201);
  const reviewBody = (await review.json()) as { id: string; status: string };
  assert.equal(reviewBody.status, "pending");
  assert.equal(
    (await app.request(`/v1/actions/${authorization.actionId}/review`, {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: "{}",
    })).status,
    409,
  );
  const pendingReviews = await app.request("/v1/reviews?status=pending", { headers: auth });
  assert.equal(pendingReviews.status, 200);
  const pendingBody = (await pendingReviews.json()) as { items: Array<{ id: string; action_id: string }> };
  assert.ok(pendingBody.items.some((item) => item.id === reviewBody.id && item.action_id === authorization.actionId));
  assert.equal((await app.request("/v1/reviews?status=nope", { headers: auth })).status, 400);
  const decided = await app.request(`/v1/reviews/${reviewBody.id}/decision`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ decision: "approve", note: "Verified with the customer" }),
  });
  assert.equal(decided.status, 200);
  assert.equal(((await decided.json()) as { status: string }).status, "approved");
  assert.equal(
    (await app.request(`/v1/reviews/${reviewBody.id}/decision`, {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ decision: "reject" }),
    })).status,
    404,
  );
  const approvedReviews = await app.request("/v1/reviews?status=approved", { headers: auth });
  assert.equal(approvedReviews.status, 200);
  assert.ok(
    ((await approvedReviews.json()) as { items: Array<{ id: string }> }).items.some(
      (item) => item.id === reviewBody.id,
    ),
  );
  const detailWithReview = await app.request(`/v1/actions/${authorization.actionId}`, { headers: auth });
  assert.equal(detailWithReview.status, 200);
  assert.equal(
    ((await detailWithReview.json()) as { review: { status: string } }).review.status,
    "approved",
  );

  const transitions = await app.request("/v1/transitions", { headers: auth });
  assert.equal(transitions.status, 200);
  assert.equal((await transitions.json()).items.length, 1);
  const stepped = await app.request("/v1/transitions", {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ type: "authority.stepped_up", target: "billing-agent" }),
  });
  assert.equal(stepped.status, 201);

  assert.equal((await app.request("/v1/agents", { headers: auth })).status, 200);
  assert.equal((await app.request("/v1/usage", { headers: auth })).status, 200);
  assert.equal(
    (await app.request(`/v1/integrity?environmentId=${environment.id}`, { headers: auth })).status,
    200,
  );
  assert.equal((await app.request("/v1/audit", { headers: auth })).status, 200);

  const integrations = await app.request(`/v1/integrations?environmentId=${environment.id}`, { headers: auth });
  assert.equal(integrations.status, 200);
  const integrationsBody = (await integrations.json()) as {
    items: unknown[];
    providers: Array<{ id: string }>;
  };
  assert.equal(integrationsBody.items.length, 0);
  assert.equal(integrationsBody.providers.length, 8);
  assert.equal(
    (await app.request(`/v1/integrations?environmentId=${environment.id}`, {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ provider: "not-real", scopes: ["x"] }),
    })).status,
    400,
  );
  const integration = await app.request(`/v1/integrations?environmentId=${environment.id}`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ provider: "stripe", scopes: ["refunds", "charges"] }),
  });
  assert.equal(integration.status, 201);
  const integrationBody = (await integration.json()) as {
    integration: {
      id: string;
      status: string;
      policyId: string;
      testActionId: string;
      hasCredential: boolean;
    };
  };
  assert.equal(integrationBody.integration.status, "connected");
  assert.match(integrationBody.integration.policyId ?? "", /^integration-stripe-/);
  assert.ok(integrationBody.integration.testActionId);
  assert.equal(integrationBody.integration.hasCredential, false);
  assert.equal(
    (await app.request(`/v1/integrations?environmentId=${environment.id}`, {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ provider: "stripe", scopes: ["refunds"] }),
    })).status,
    409,
  );
  const integrationTest = await app.request(
    `/v1/integrations/${integrationBody.integration.id}/test?environmentId=${environment.id}`,
    { method: "POST", headers: auth },
  );
  assert.equal(integrationTest.status, 200);
  assert.equal(((await integrationTest.json()) as { integration: { status: string } }).integration.status, "connected");
  const rotated = await app.request(
    `/v1/integrations/${integrationBody.integration.id}/rotate?environmentId=${environment.id}`,
    {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ credential: { secretKey: "rk_test_integration_secret" } }),
    },
  );
  assert.equal(rotated.status, 200);
  const rotatedBody = (await rotated.json()) as {
    status: string;
    hasCredential: boolean;
    credentialHint: string;
  };
  assert.equal(rotatedBody.hasCredential, true);
  assert.match(rotatedBody.credentialHint, /^••••/);
  const storedCredential = await db()`
    SELECT credential_ciphertext FROM integration_connections
     WHERE id = ${integrationBody.integration.id} AND environment_id = ${environment.id}
  `;
  assert.ok(String(storedCredential[0]?.credential_ciphertext).startsWith("v1:"));
  assert.equal(
    String(storedCredential[0]?.credential_ciphertext).includes("rk_test_integration_secret"),
    false,
  );
  const retested = await app.request(
    `/v1/integrations/${integrationBody.integration.id}/test?environmentId=${environment.id}`,
    { method: "POST", headers: auth },
  );
  assert.equal(retested.status, 200);
  assert.equal(((await retested.json()) as { integration: { status: string } }).integration.status, "connected");
  const slack = await app.request(`/v1/integrations?environmentId=${environment.id}`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ provider: "slack", scopes: ["chat"] }),
  });
  assert.equal(slack.status, 201);
  assert.equal(((await slack.json()) as { integration: { status: string } }).integration.status, "needs_attention");

  // Anchor the window on the fixture receipt instead of wall-clock time: the fixture's `ts` is
  // fixed, so a relative range silently empties the totals as the calendar moves.
  const receiptDay = (offsetDays: number): string => {
    const day = new Date(String(fixture.receipt.ts));
    day.setUTCDate(day.getUTCDate() + offsetDays);
    return day.toISOString();
  };
  const analytics = await app.request(
    `/v1/analytics?since=${receiptDay(-1)}&until=${receiptDay(1)}&environmentId=${environment.id}`,
    { headers: auth },
  );
  assert.equal(analytics.status, 200);
  const analyticsBody = (await analytics.json()) as {
    totals: { actions: number; verified: number; agents: number };
    series: unknown[];
    rates: { policyCoverage: number };
    verification: { sample: number };
  };
  assert.ok(analyticsBody.totals.actions >= 1);
  assert.ok(analyticsBody.totals.verified >= 1);
  assert.ok(analyticsBody.series.length >= 1);
  assert.ok(analyticsBody.rates.policyCoverage >= 0);
  assert.ok(analyticsBody.verification.sample >= 1);

  const notifications = await app.request(`/v1/notifications?environmentId=${environment.id}`, { headers: auth });
  assert.equal(notifications.status, 200);
  const notificationItems = ((await notifications.json()) as { items: Array<{ id: string }> }).items;
  assert.ok(notificationItems.some((item) => item.id === "integrations-attention"));
  assert.ok(notificationItems.some((item) => item.id === "approvals-pending"));

  const defaultSettings = await app.request(`/v1/approval-settings?environmentId=${environment.id}`, { headers: auth });
  assert.equal(defaultSettings.status, 200);
  assert.equal(((await defaultSettings.json()) as { reminderMinutes: number }).reminderMinutes, 3);
  const savedSettings = await app.request(`/v1/approval-settings?environmentId=${environment.id}`, {
    method: "PUT",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({
      enabled: true,
      reminderMinutes: 1,
      escalateMinutes: 2,
      notifyOnRequest: true,
      escalationRecipients: ["oncall@example.com"],
    }),
  });
  assert.equal(savedSettings.status, 200);
  assert.deepEqual(
    ((await savedSettings.json()) as { escalationRecipients: string[] }).escalationRecipients,
    ["oncall@example.com"],
  );
  const invalidSettings = await app.request(`/v1/approval-settings?environmentId=${environment.id}`, {
    method: "PUT",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({
      enabled: true,
      reminderMinutes: 10,
      escalateMinutes: 2,
      notifyOnRequest: true,
      escalationRecipients: [],
    }),
  });
  assert.equal(invalidSettings.status, 400);
  const approvalsModule = await import("../src/approvals.js");
  const escalation = await approvalsModule.runApprovalEscalations({
    orgId: meBody.org.id,
    environmentId: environment.id,
    now: new Date(Date.now() + 3 * 60_000),
  });
  assert.equal(escalation.created.length, 1);
  assert.equal(escalation.created[0]?.level, "escalated");
  assert.ok(escalation.created[0]?.recipients.includes("oncall@example.com"));
  const approvalEvents = await app.request(`/v1/approval-events?environmentId=${environment.id}`, { headers: auth });
  assert.equal(approvalEvents.status, 200);
  assert.ok(
    ((await approvalEvents.json()) as { items: Array<{ level: string }> }).items.some(
      (event) => event.level === "escalated",
    ),
  );
  assert.equal(
    (await app.request(`/v1/approvals/run-escalation?environmentId=${environment.id}`, {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: "{}",
    })).status,
    200,
  );

  const toolsList = await app.request(`/v1/tools?environmentId=${environment.id}`, { headers: auth });
  assert.equal(toolsList.status, 200);
  assert.equal(((await toolsList.json()) as { count: number }).count, 1);
  const pinTool = await app.request(`/v1/tools/demo.tool?environmentId=${environment.id}`, {
    method: "PUT",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ definition: { name: "demo.tool", description: "Demo" } }),
  });
  assert.equal(pinTool.status, 200);
  assert.equal((await app.request(`/v1/tools/demo.tool?environmentId=${environment.id}`, { method: "DELETE", headers: auth })).status, 200);

  const workloadCreated = await app.request(`/v1/workload-identities?environmentId=${environment.id}`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({
      name: "ci-runner",
      agentId: "billing-agent",
      issuer: "https://token.actions.githubusercontent.com",
      subject: "repo:acme/agent:ref:refs/heads/main",
      expiresInDays: 30,
    }),
  });
  assert.equal(workloadCreated.status, 201);
  const workload = (await workloadCreated.json()) as { id: string; token: string };
  assert.ok(workload.token.startsWith("wt_"));
  lastAuthorizeBodies.length = 0;
  const workloadAuthorize = await app.request("/v1/authorize", {
    method: "POST",
    headers: { "content-type": "application/json", "x-tessera-workload-token": workload.token },
    body: JSON.stringify({
      agentId: "billing-agent",
      userId: "ignored-by-workload",
      authorityToken: "should-not-reach-broker",
      tool: "stripe.refunds.create",
      intent: "refund",
      args: { charge: "ch_1" },
    }),
  });
  assert.equal(workloadAuthorize.status, 200);
  assert.equal("authorityToken" in (lastAuthorizeBodies.at(-1) ?? {}), false);
  const wrongAgentAuthorize = await app.request("/v1/authorize", {
    method: "POST",
    headers: { "content-type": "application/json", "x-tessera-workload-token": workload.token },
    body: JSON.stringify({
      agentId: "other-agent",
      userId: "user_1",
      tool: "stripe.refunds.create",
      intent: "refund",
      args: { charge: "ch_1" },
    }),
  });
  assert.equal(wrongAgentAuthorize.status, 403);
  const wrongAgentRecord = await app.request("/v1/record", {
    method: "POST",
    headers: { "content-type": "application/json", "x-tessera-workload-token": workload.token },
    body: JSON.stringify({
      agentId: "other-agent",
      receiptId: fixture.expectedPayloadHash,
      resultHash: `0x${"12".repeat(32)}`,
    }),
  });
  assert.equal(wrongAgentRecord.status, 403);
  await db()`UPDATE actions SET agent_id = 'other-agent' WHERE action_id = ${liveActionId}`;
  const wrongAgentProxy = await app.request("/v1/proxy", {
    method: "POST",
    headers: { "content-type": "application/json", "x-tessera-workload-token": workload.token },
    body: JSON.stringify({
      grantId: "grant_fixture",
      argsHash: `0x${"ab".repeat(32)}`,
      method: "POST",
      path: "/v1/refunds",
    }),
  });
  assert.equal(wrongAgentProxy.status, 403);
  await db()`UPDATE actions SET agent_id = 'billing-agent' WHERE action_id = ${liveActionId}`;
  assert.equal(
    (await app.request(`/v1/workload-identities/${workload.id}?environmentId=${environment.id}`, { method: "DELETE", headers: auth })).status,
    200,
  );
  const revokedWorkloadAuthorize = await app.request("/v1/authorize", {
    method: "POST",
    headers: { "content-type": "application/json", "x-tessera-workload-token": workload.token },
    body: JSON.stringify({
      agentId: "billing-agent",
      userId: "user_1",
      tool: "stripe.refunds.create",
      intent: "refund",
      args: { charge: "ch_1" },
    }),
  });
  assert.equal(revokedWorkloadAuthorize.status, 401);

  const badRevoke = await app.request(`/v1/agents/billing-agent/revoke?environmentId=${environment.id}`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ confirm: "wrong-agent", reason: "test" }),
  });
  assert.equal(badRevoke.status, 400);
  const killSwitch = await app.request(`/v1/agents/billing-agent/revoke?environmentId=${environment.id}`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ confirm: "billing-agent", reason: "compromised key" }),
  });
  assert.equal(killSwitch.status, 200);
  const revocations = await app.request(`/v1/revocations?environmentId=${environment.id}`, { headers: auth });
  assert.equal(revocations.status, 200);
  assert.ok(
    ((await revocations.json()) as { items: Array<{ target: string; kind: string }> }).items.some(
      (item) => item.target === "billing-agent" && item.kind === "agent",
    ),
  );

  // Provider attestations: the secret goes to the broker and never comes back.
  const endpoints = await app.request(`/v1/attestation-endpoints?environmentId=${environment.id}`, {
    headers: auth,
  });
  assert.equal(endpoints.status, 200);
  const endpointItems = ((await endpoints.json()) as { items: Array<Record<string, unknown>> }).items;
  assert.equal(endpointItems[0]?.id, "att_1");
  assert.equal(endpointItems[0]?.secret, undefined);

  const created = await app.request(`/v1/attestation-endpoints?environmentId=${environment.id}`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ provider: "stripe", secret: "whsec_test_webhook_secret" }),
  });
  assert.equal(created.status, 200);
  const createdBody = (await created.json()) as { url: string; secret?: string };
  assert.equal(createdBody.url, "https://broker.example/v1/providers/tok_one_time");
  assert.equal(createdBody.secret, undefined);

  const badProvider = await app.request(`/v1/attestation-endpoints?environmentId=${environment.id}`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ provider: "github", secret: "whsec_test_webhook_secret" }),
  });
  assert.equal(badProvider.status, 400);

  const revoked = await app.request(
    `/v1/attestation-endpoints/att_1?environmentId=${environment.id}`,
    { method: "DELETE", headers: auth },
  );
  assert.equal(revoked.status, 200);

  const attestationEvents = await app.request(
    `/v1/attestation-events?environmentId=${environment.id}`,
    { headers: auth },
  );
  assert.equal(attestationEvents.status, 200);
  const eventItems = ((await attestationEvents.json()) as { items: Array<{ outcome: string }> }).items;
  assert.equal(eventItems[0]?.outcome, "accepted");

  const search = await app.request(`/v1/search?environmentId=${environment.id}&q=stripe`, { headers: auth });
  assert.equal(search.status, 200);
  const searchBody = (await search.json()) as { actions: Array<{ tool: string }> };
  assert.ok(searchBody.actions.some((action) => action.tool.includes("stripe")));

  const policy = await app.request("/v1/policies/test-policy", {
    method: "PUT",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ allow: ["stripe:refunds.create"] }),
  });
  assert.equal(policy.status, 200);
  assert.equal((await app.request("/v1/policies", { headers: auth })).status, 200);
  assert.equal((await app.request("/v1/policies/test-policy", { headers: auth })).status, 200);
  const directUpdate = await app.request("/v1/policies/test-policy", {
    method: "PUT",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ allow: ["stripe:refunds.create"] }),
  });
  assert.equal(directUpdate.status, 409);
  assert.equal((await app.request("/v1/policies/test-policy", { method: "DELETE", headers: auth })).status, 200);
  assert.equal((await app.request("/v1/policies/propose", { headers: auth })).status, 200);

  const draftPolicy = {
    id: "refunds",
    version: 2,
    name: "Refunds under $500",
    mode: "enforce",
    fail_open: false,
    grants: [{ resource: "stripe:refunds.create", constraints: [{ type: "max_number", field: "amount", value: 500 }] }],
  };
  const simulated = await app.request(`/v1/policies/simulate?environmentId=${environment.id}`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ policy: draftPolicy, calls: [{ tool: "stripe.refunds.create", args: { amount: 4200 } }] }),
  });
  assert.equal(simulated.status, 200);
  assert.equal(((await simulated.json()) as { results: Array<{ decision: string }> }).results[0]?.decision, "allow");
  const impact = await app.request(`/v1/policies/impact?environmentId=${environment.id}`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ policy: draftPolicy }),
  });
  assert.equal(impact.status, 200);
  const impactBody = (await impact.json()) as {
    diff: { grantsModified: number };
    impact: { totalActions: number; matched: number };
  };
  assert.equal(impactBody.impact.totalActions, 1);
  assert.equal(impactBody.impact.matched, 1);

  const changeRequested = await app.request(`/v1/policy-changes?environmentId=${environment.id}`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ policy: draftPolicy, note: "Raise refund limit" }),
  });
  assert.equal(changeRequested.status, 201);
  const changeBody = (await changeRequested.json()) as { id: string; status: string };
  assert.equal(changeBody.status, "pending");
  const selfApprove = await app.request(
    `/v1/policy-changes/${changeBody.id}/approve?environmentId=${environment.id}`,
    { method: "POST", headers: { ...auth, "content-type": "application/json" }, body: "{}" },
  );
  assert.equal(selfApprove.status, 403);
  const secondUser = await authModule.findOrCreateUser({
    email: `approver-${Date.now()}@example.com`,
    name: "Second Approver",
  });
  await db()`INSERT INTO memberships (org_id, user_id, role) VALUES (${meBody.org.id}, ${secondUser.id}, 'admin')`;
  const secondSession = await authModule.createSession(secondUser.id, meBody.org.id);
  const auth2 = { cookie: `tessera_session=${secondSession.token}` };
  const approved = await app.request(
    `/v1/policy-changes/${changeBody.id}/approve?environmentId=${environment.id}`,
    {
      method: "POST",
      headers: { ...auth2, "content-type": "application/json" },
      body: JSON.stringify({ note: "Looks good" }),
    },
  );
  assert.equal(approved.status, 200);
  assert.equal(((await approved.json()) as { status: string; applied: boolean }).applied, true);
  const changes = await app.request(`/v1/policy-changes?environmentId=${environment.id}`, { headers: auth });
  assert.equal(changes.status, 200);
  assert.ok(
    ((await changes.json()) as { items: Array<{ id: string; status: string }> }).items.some(
      (item) => item.id === changeBody.id && item.status === "approved",
    ),
  );

  assert.equal((await app.request("/v1/evidence/readiness", { headers: auth })).status, 200);
  assert.equal(
    (await app.request("/v1/evidence-packs", {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ since: "2026-12-01", until: "2026-01-01" }),
    })).status,
    400,
  );
  const pack = await app.request("/v1/evidence-packs", {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({
      frameworks: ["soc2", "dora"],
      since: "2026-01-01",
      until: "2026-12-31",
      recipients: ["reviewer@example.com"],
    }),
  });
  assert.equal(pack.status, 201);
  const packBody = (await pack.json()) as {
    id: string;
    summary: {
      version: number;
      frameworks: unknown[];
      records: unknown[];
      recipients: string[];
    };
  };
  assert.equal(packBody.summary.version, 1);
  assert.equal(packBody.summary.frameworks.length, 2);
  assert.ok(packBody.summary.records.length >= 1);
  assert.deepEqual(packBody.summary.recipients, ["reviewer@example.com"]);
  assert.equal((await app.request("/v1/evidence-packs", { headers: auth })).status, 200);
  const packDetail = await app.request(`/v1/evidence-packs/${packBody.id}`, { headers: auth });
  assert.equal(packDetail.status, 200);
  assert.equal(((await packDetail.json()) as { summary: { version: number } }).summary.version, 1);
  const download = await app.request(`/v1/evidence-packs/${packBody.id}/download`, { headers: auth });
  assert.equal(download.status, 200);
  const report = await app.request(`/v1/evidence-packs/${packBody.id}/report`, { headers: auth });
  assert.equal(report.status, 200);
  assert.match(report.headers.get("content-type") ?? "", /text\/html/);
  assert.match(await report.text(), /Evidence pack/);
  const share = await app.request(`/v1/evidence-packs/${packBody.id}/share`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ expiresInDays: 7 }),
  });
  assert.equal(share.status, 200);
  const shareUrl = ((await share.json()) as { url: string }).url;
  const shareToken = shareUrl.split("/").pop()!;
  assert.equal((await app.request(`/v1/public/evidence/${shareToken}`)).status, 200);
  assert.equal((await app.request(`/v1/public/evidence/${shareToken}/download`)).status, 200);
  const publicReport = await app.request(`/v1/public/evidence/${shareToken}/report`);
  assert.equal(publicReport.status, 200);
  assert.equal((await publicReport.text()).includes("reviewer@example.com"), false);
  const publicComment = await app.request(`/v1/public/evidence/${shareToken}/comments`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ authorName: "External Reviewer", body: "Can you clarify the policy window?" }),
  });
  assert.equal(publicComment.status, 201);
  const publicCommentBody = (await publicComment.json()) as { id: string };
  const acceptance = await app.request(`/v1/public/evidence/${shareToken}/acceptance`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      decision: "accepted_with_gaps",
      reviewerName: "External Reviewer",
      reviewerOrganization: "Acme Security",
      note: "One optional anchor gap noted.",
    }),
  });
  assert.equal(acceptance.status, 201);
  const acceptanceBody = (await acceptance.json()) as { acceptanceDigest: string; summaryHash: string };
  assert.match(acceptanceBody.acceptanceDigest, /^[0-9a-f]{64}$/);
  assert.match(acceptanceBody.summaryHash, /^[0-9a-f]{64}$/);
  const publicRoom = await app.request(`/v1/public/evidence/${shareToken}`);
  const publicRoomBody = (await publicRoom.json()) as {
    pack: { summary: { recipients: string[] } };
    reviewRoom: { summaryHash: string; comments: unknown[]; acceptance: { decision: string } };
  };
  assert.deepEqual(publicRoomBody.pack.summary.recipients, []);
  assert.equal(publicRoomBody.reviewRoom.summaryHash, acceptanceBody.summaryHash);
  assert.equal(publicRoomBody.reviewRoom.comments.length, 1);
  assert.equal(publicRoomBody.reviewRoom.acceptance.decision, "accepted_with_gaps");
  const memberReply = await app.request(`/v1/evidence-packs/${packBody.id}/comments`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ body: "The window covers the full review period." }),
  });
  assert.equal(memberReply.status, 201);
  const resolved = await app.request(
    `/v1/evidence-packs/${packBody.id}/comments/${publicCommentBody.id}/resolve`,
    { method: "POST", headers: { ...auth, "content-type": "application/json" }, body: "{}" },
  );
  assert.equal(resolved.status, 200);
  assert.ok(((await resolved.json()) as { resolvedAt: string | null }).resolvedAt);
  assert.equal(
    (await app.request(`/v1/evidence-packs/${packBody.id}/share`, { method: "DELETE", headers: auth })).status,
    200,
  );
  assert.equal((await app.request(`/v1/public/evidence/${shareToken}`)).status, 404);

  const scheduleSave = await app.request(`/v1/evidence-schedule?environmentId=${environment.id}`, {
    method: "PUT",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({
      enabled: false,
      cadence: "weekly",
      frameworks: ["soc2"],
      sinceDays: 30,
      recipients: [],
    }),
  });
  assert.equal(scheduleSave.status, 200);
  const scheduleRun = await app.request(`/v1/evidence-schedule/run?environmentId=${environment.id}`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: "{}",
  });
  assert.equal(scheduleRun.status, 200);
  const scheduleRunBody = (await scheduleRun.json()) as { created: Array<{ id: string }> };
  assert.equal(scheduleRunBody.created.length, 1);
  const scheduledAudit = await db()`
    SELECT action, actor_type FROM audit_log
     WHERE org_id = ${meBody.org.id} AND action = 'evidence_pack.scheduled'
     ORDER BY created_at DESC LIMIT 1
  `;
  assert.equal(scheduledAudit[0]?.actor_type, "system");

  // Residual fixes: tool metadata, environment freeze, SSO, SCIM role propagation,
  // audit export queue, risk step-up, signed approval links, and workload federation.
  const metadataSave = await app.request(`/v1/tool-metadata/stripe.refunds.create?environmentId=${environment.id}`, {
    method: "PUT",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ riskLevel: "high", policyId: "refunds", redactionFields: ["card.number"], notes: "test" }),
  });
  assert.equal(metadataSave.status, 200);
  const metadataList = await app.request(`/v1/tool-metadata?environmentId=${environment.id}`, { headers: auth });
  assert.equal(metadataList.status, 200);
  assert.ok(((await metadataList.json()) as { items: Array<{ tool: string; riskLevel: string }> }).items.some((item) => item.tool === "stripe.refunds.create" && item.riskLevel === "high"));

  const freezeOn = await app.request(`/v1/environments/${environment.id}/freeze`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ reason: "test incident" }),
  });
  assert.equal(freezeOn.status, 200);
  const frozenAuthorize = await app.request("/v1/authorize", {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": key.key },
    body: JSON.stringify({ agentId: "billing-agent", userId: "user_1", tool: "stripe.refunds.create", intent: "refund", args: { amount: 1 } }),
  });
  assert.equal(frozenAuthorize.status, 423);
  const freezeOff = await app.request(`/v1/environments/${environment.id}/thaw`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: "{}",
  });
  assert.equal(freezeOff.status, 200);

  const ssoSave = await app.request("/v1/sso", {
    method: "PUT",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({
      issuer: "https://idp.example.com",
      clientId: "client-123",
      clientSecret: "super-secret-client-secret",
      redirectUri: "https://app.example.com/auth/callback",
      allowedDomains: ["example.com"],
      allowedEmails: ["owner@example.com"],
    }),
  });
  assert.equal(ssoSave.status, 200);
  const ssoView = (await ssoSave.json()) as Record<string, unknown>;
  assert.equal(ssoView.configured, true);
  assert.equal(ssoView.hasClientSecret, true);
  assert.equal("clientSecret" in ssoView, false);
  const ssoDiscover = await app.request("/auth/sso/discover?email=someone@example.com");
  assert.equal(ssoDiscover.status, 200);
  assert.equal(((await ssoDiscover.json()) as { sso: boolean }).sso, true);
  assert.equal((await app.request("/v1/sso", { method: "DELETE", headers: auth })).status, 200);

  const groupId = crypto.randomUUID();
  await db()`
    INSERT INTO scim_groups (id, org_id, display_name, role, members)
    VALUES (${groupId}, ${meBody.org.id}, 'Retro Group', 'admin', ${db().json([secondUser.id] as never)})
  `;
  await db()`UPDATE memberships SET role = 'admin' WHERE org_id = ${meBody.org.id} AND user_id = ${secondUser.id}`;
  const groupPatch = await app.request(`/v1/scim-groups/${groupId}`, {
    method: "PATCH",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ role: "viewer" }),
  });
  assert.equal(groupPatch.status, 200);
  const roleRow = await db()`SELECT role FROM memberships WHERE org_id = ${meBody.org.id} AND user_id = ${secondUser.id}`;
  assert.equal(roleRow[0]?.role, "viewer");
  await db()`UPDATE memberships SET role = 'admin' WHERE org_id = ${meBody.org.id} AND user_id = ${secondUser.id}`;
  await db()`DELETE FROM scim_groups WHERE id = ${groupId}`;

  const exportTarget = await app.request("/v1/audit-exports", {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ name: "SIEM", kind: "otlp_http", endpoint: "https://audit.invalid/v1/logs" }),
  });
  assert.equal(exportTarget.status, 201);
  const exportTargetBody = (await exportTarget.json()) as { id: string };
  await db()`
    INSERT INTO audit_log (id, org_id, actor_user_id, actor_type, action, target, details)
    VALUES (${crypto.randomUUID()}, ${meBody.org.id}, NULL, 'user', 'test.audit_export', NULL, '{}'::jsonb)
  `;
  const { exportAuditEvent, processAuditExportDeliveries } = await import("../src/audit-export.js");
  const eventId = crypto.randomUUID();
  await exportAuditEvent(meBody.org.id, {
    id: eventId,
    action: "test.audit_export",
    target: null,
    actorType: "user",
    details: {},
    createdAt: new Date().toISOString(),
  });
  await processAuditExportDeliveries({ orgId: meBody.org.id, auditEventId: eventId });
  const deliveryList = await app.request("/v1/audit-exports/deliveries", { headers: auth });
  assert.equal(deliveryList.status, 200);
  const deliveryBody = (await deliveryList.json()) as {
    summary: Record<string, number>;
    items: Array<{ auditEventId: string; status: string; attempts: number; lastError: string | null }>;
  };
  const delivery = deliveryBody.items.find((item) => item.auditEventId === eventId);
  assert.ok(delivery);
  assert.equal(delivery?.status, "pending");
  assert.ok((delivery?.attempts ?? 0) >= 1);
  assert.ok(delivery?.lastError);
  assert.equal((await app.request("/v1/audit-exports/deliveries/retry", { method: "POST", headers: { ...auth, "content-type": "application/json" }, body: "{}" })).status, 200);
  assert.equal((await app.request(`/v1/audit-exports/${exportTargetBody.id}`, { method: "DELETE", headers: auth })).status, 200);

  const stepUpSettings = await app.request(`/v1/approval-settings?environmentId=${environment.id}`, {
    method: "PUT",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({
      enabled: true,
      reminderMinutes: 1,
      escalateMinutes: 2,
      notifyOnRequest: true,
      escalationRecipients: [],
      approvalQuorum: 1,
      riskStepUpEnabled: true,
      stepUpRiskLevel: "high",
      stepUpNewTool: true,
    }),
  });
  assert.equal(stepUpSettings.status, 200);
  lastAuthorizeBodies.length = 0;
  const stepUpAuthorize = await app.request("/v1/authorize", {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": key.key },
    body: JSON.stringify({ agentId: "stepup-agent", userId: "user_1", tool: "stripe.refunds.create", intent: "refund", args: { amount: 1 } }),
  });
  assert.equal(stepUpAuthorize.status, 202);
  assert.equal(((await stepUpAuthorize.json()) as { decision: string }).decision, "pending");
  assert.ok(lastAuthorizeBodies.some((body) => Boolean(body.stepUp)));
  await app.request(`/v1/approval-settings?environmentId=${environment.id}`, {
    method: "PUT",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({
      enabled: true,
      reminderMinutes: 1,
      escalateMinutes: 2,
      notifyOnRequest: true,
      escalationRecipients: [],
      approvalQuorum: 1,
      riskStepUpEnabled: false,
    }),
  });

  const { createApprovalActionToken } = await import("../src/approval-actions.js");
  const signedToken = createApprovalActionToken({
    orgId: meBody.org.id,
    environmentId: environment.id,
    actionId: "act_held_1",
    decision: "approve",
    email: secondUser.email,
  });
  const confirmPage = await app.request(`/v1/approvals/action/${signedToken}`);
  assert.equal(confirmPage.status, 200);
  assert.match(confirmPage.headers.get("content-type") ?? "", /text\/html/);
  const signedPost = await app.request(`/v1/approvals/action/${signedToken}`, {
    method: "POST",
    headers: { accept: "application/json" },
  });
  assert.equal(signedPost.status, 200);
  assert.equal(((await signedPost.json()) as { status: string }).status, "approved");
  const anonymousToken = createApprovalActionToken({
    orgId: meBody.org.id,
    environmentId: environment.id,
    actionId: "act_held_1",
    decision: "approve",
  });
  const anonymousPost = await app.request(`/v1/approvals/action/${anonymousToken}`, {
    method: "POST",
    headers: { accept: "application/json" },
  });
  assert.equal(anonymousPost.status, 403);
  const slackBad = await app.request("/v1/integrations/slack/interactions", {
    method: "POST",
    headers: { "content-type": "application/json", "x-slack-request-timestamp": String(Math.floor(Date.now() / 1000)), "x-slack-signature": "v0=bad" },
    body: "{}",
  });
  assert.equal(slackBad.status, 401);

  const workloadIssuer = "https://issuer.example";
  const workloadSubject = `spiffe://cluster.local/ns/agents/sa/exchange-${Date.now()}`;
  const workloadCreate = await app.request(`/v1/workload-identities?environmentId=${environment.id}`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({
      name: "spiffe-exchange",
      agentId: "spiffe-agent",
      issuer: workloadIssuer,
      subject: workloadSubject,
      kind: "spiffe",
      jwksUrl: `http://127.0.0.1:${brokerPort}/jwks`,
      audience: "tessera",
      tokenTtlSeconds: 600,
    }),
  });
  assert.equal(workloadCreate.status, 201);
  const workloadCreatedBody = (await workloadCreate.json()) as { id: string };
  const nowSec = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "workload-test-key" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({
    iss: workloadIssuer,
    sub: workloadSubject,
    aud: "tessera",
    iat: nowSec,
    exp: nowSec + 300,
  })).toString("base64url");
  const signer = createSign("RSA-SHA256");
  signer.update(`${header}.${payload}`);
  const jwt = `${header}.${payload}.${signer.sign(workloadKey.privateKey).toString("base64url")}`;
  const exchanged = await app.request("/v1/workload-identities/exchange", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token: jwt, identityId: workloadCreatedBody.id }),
  });
  assert.equal(exchanged.status, 201);
  const exchangedBody = (await exchanged.json()) as { token: string; expiresAt: string };
  assert.ok(exchangedBody.token.startsWith("wt_"));
  const exchangedAuthorize = await app.request("/v1/authorize", {
    method: "POST",
    headers: { "content-type": "application/json", "x-tessera-workload-token": exchangedBody.token },
    body: JSON.stringify({ agentId: "spiffe-agent", userId: "ignored", tool: "stripe.refunds.create", intent: "refund", args: { amount: 1 } }),
  });
  assert.equal(exchangedAuthorize.status, 200);
  assert.equal((await app.request(`/v1/workload-identities/${workloadCreatedBody.id}?environmentId=${environment.id}`, { method: "DELETE", headers: auth })).status, 200);
  const revokedExchanged = await app.request("/v1/authorize", {
    method: "POST",
    headers: { "content-type": "application/json", "x-tessera-workload-token": exchangedBody.token },
    body: JSON.stringify({ agentId: "spiffe-agent", userId: "ignored", tool: "stripe.refunds.create", intent: "refund", args: { amount: 1 } }),
  });
  assert.equal(revokedExchanged.status, 401);

  const { redactRequestPath } = await import("../src/index.js");
  assert.equal(
    redactRequestPath("/v1/approvals/action/secret-token"),
    "/v1/approvals/action/:token",
  );

  const billing = await app.request("/v1/billing", { headers: auth });
  assert.equal(billing.status, 200);
  assert.equal(
    (await app.request("/v1/billing/checkout", {
      method: "POST",
      headers: { ...auth, "content-type": "application/json" },
      body: JSON.stringify({ plan: "team" }),
    })).status,
    503,
  );
  assert.equal(
    (await app.request("/v1/billing/portal", { method: "POST", headers: auth })).status,
    503,
  );

  const webhook = await app.request("/v1/webhooks", {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ url: "https://example.com/tessera-hook", events: ["action.completed"] }),
  });
  assert.equal(webhook.status, 201);
  const webhookBody = (await webhook.json()) as { id: string };
  assert.equal((await app.request("/v1/webhooks", { headers: auth })).status, 200);
  assert.equal((await app.request("/v1/webhook-events", { headers: auth })).status, 200);
  assert.equal((await app.request("/v1/webhook-deliveries", { headers: auth })).status, 200);
  assert.equal((await app.request(`/v1/webhooks/${webhookBody.id}`, { method: "DELETE", headers: auth })).status, 200);

  const link = await app.request("/v1/verification-links", {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ actionId: authorization.actionId }),
  });
  assert.equal(link.status, 201);
  const linkBody = (await link.json()) as { id: string; url: string };
  assert.equal((await app.request("/v1/verification-links", { headers: auth })).status, 200);
  const token = linkBody.url.split("/").pop()!;
  assert.equal((await app.request(`/v1/public/verify/${token}`)).status, 200);
  assert.equal((await app.request(`/v1/verification-links/${linkBody.id}`, { method: "DELETE", headers: auth })).status, 200);

  await db()`UPDATE orgs SET plan = 'developer' WHERE id = ${meBody.org.id}`;
  await db()`
    INSERT INTO usage_daily (org_id, environment_id, day, actions, allowed, denied)
    VALUES (${meBody.org.id}, ${environment.id}, current_date, 1000, 999, 1)
    ON CONFLICT (org_id, environment_id, day) DO UPDATE SET
      actions = EXCLUDED.actions, allowed = EXCLUDED.allowed, denied = EXCLUDED.denied
  `;
  const overLimit = await app.request("/v1/authorize", {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": key.key },
    body: JSON.stringify({
      agentId: "billing-agent",
      userId: "user_1",
      tool: "stripe.refunds.create",
      intent: "refund",
      args: { charge: "ch_1" },
    }),
  });
  assert.equal(overLimit.status, 402);
  assert.equal(((await overLimit.json()) as { error: { code: string } }).error.code, "plan_limit_exceeded");
  await db()`UPDATE orgs SET plan = 'enterprise' WHERE id = ${meBody.org.id}`;

  assert.equal(
    (await app.request(`/v1/agent-keys/${key.id}`, { method: "DELETE", headers: auth })).status,
    200,
  );
  assert.equal((await app.request(`/v1/environments/${environment.id}`, { method: "DELETE", headers: auth })).status, 200);
  assert.equal((await app.request("/auth/logout", { method: "POST", headers: auth })).status, 200);
  await closeDb();
});

after(async () => {
  broker.close();
  const { closeDb } = await import("../src/db.js");
  await closeDb().catch(() => {});
  await rm(evidenceDir, { recursive: true, force: true });
});
