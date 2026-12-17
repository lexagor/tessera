import { createHmac, timingSafeEqual } from "node:crypto";

import { Hono } from "hono";

import { verifyApprovalActionToken } from "./approval-actions.js";
import { ApprovalDecisionError, decideApprovalForUser } from "./approval-service.js";
import type { AppEnv } from "./auth.js";
import * as broker from "./broker.js";
import { clientIp } from "./client-ip.js";
import { db, withAdminContext } from "./db.js";
import { env } from "./env.js";
import { rateLimit } from "./rate-limit.js";
import type { Environment } from "./types.js";

export const approvalActionRoutes = new Hono<AppEnv>();

approvalActionRoutes.use("*", async (_c, next) => withAdminContext(next));

const actionRateLimit = rateLimit({
  name: "approval-action",
  limit: 60,
  key: (c) => `approval-action:${clientIp(c)}`,
});
approvalActionRoutes.use("/v1/approvals/action/*", actionRateLimit);
approvalActionRoutes.use("/v1/integrations/slack/interactions", actionRateLimit);
approvalActionRoutes.use("/v1/integrations/teams/actions", actionRateLimit);

function escapeHtml(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (char) => {
    switch (char) {
      case "&":
        return "&amp;";
      case "<":
        return "&lt;";
      case ">":
        return "&gt;";
      case '"':
        return "&quot;";
      default:
        return "&#39;";
    }
  });
}

function htmlPage(title: string, body: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title></head><body><main><h1>${escapeHtml(title)}</h1>${body}</main></body></html>`;
}

async function loadEnvironment(orgId: string, environmentId: string) {
  const rows = await db()`
    SELECT id, org_id, name, slug, broker_tenant, broker_key_enc, broker_key_id
      FROM environments
     WHERE id = ${environmentId} AND org_id = ${orgId}
     LIMIT 1
  `;
  return (rows[0] as unknown as (Environment & { broker_key_enc: string | null; broker_key_id: string | null }) | undefined) ?? null;
}

async function resolveEmailActor(orgId: string, email: string) {
  const rows = await db()`
    SELECT u.id, u.email, u.oidc_subject, m.role
      FROM users u
      JOIN memberships m ON m.user_id = u.id
     WHERE lower(u.email) = ${email.toLowerCase()} AND m.org_id = ${orgId}
     LIMIT 1
  `;
  const row = rows[0] as Record<string, any> | undefined;
  if (!row) return null;
  if (row.role !== "owner" && row.role !== "admin") return null;
  return {
    userId: String(row.id),
    approverId: String(row.oidc_subject ?? row.id),
  };
}

async function processSignedActionToken(
  rawToken: string,
  options: { note?: string; method?: string } = {},
): Promise<
  | { ok: true; decision: "approve" | "reject"; status: string; actionId: string; pendingQuorum?: { approvals: number; required: number } }
  | { ok: false; status: number; code: string; message: string }
> {
  const token = verifyApprovalActionToken(rawToken);
  if (!token) {
    return { ok: false, status: 400, code: "invalid_token", message: "Approval link is invalid or expired" };
  }
  const environment = await loadEnvironment(token.orgId, token.environmentId);
  if (!environment) {
    return { ok: false, status: 404, code: "not_found", message: "Environment not found" };
  }
  let actor: { userId: string | null; approverId: string; method: string };
  if (token.email) {
    const user = await resolveEmailActor(token.orgId, token.email);
    if (!user) {
      return {
        ok: false,
        status: 403,
        code: "forbidden",
        message: "Only a workspace owner or admin can decide this approval",
      };
    }
    actor = {
      userId: user.userId,
      approverId: user.approverId,
      method: options.method ?? "signed-email-link",
    };
  } else {
    actor = {
      userId: null,
      approverId: `signed-action-link:${token.actionId.slice(0, 8)}`,
      method: options.method ?? "signed-action-link",
    };
  }
  try {
    const outcome = await decideApprovalForUser({
      orgId: token.orgId,
      environment,
      actionId: token.actionId,
      decision: token.decision,
      note: options.note,
      actor,
    });
    if (outcome.kind === "pending_quorum") {
      return {
        ok: true,
        decision: token.decision,
        status: "pending_quorum",
        actionId: token.actionId,
        pendingQuorum: { approvals: outcome.approvals, required: outcome.required },
      };
    }
    return {
      ok: true,
      decision: token.decision,
      status: String(outcome.result.status ?? "decided"),
      actionId: token.actionId,
    };
  } catch (error) {
    if (error instanceof ApprovalDecisionError) {
      return { ok: false, status: error.status, code: error.code, message: error.message };
    }
    if (error instanceof broker.BrokerError) {
      return {
        ok: false,
        status: error.status,
        code: "broker_error",
        message: error.message,
      };
    }
    throw error;
  }
}

approvalActionRoutes.get("/v1/approvals/action/:token", async (c) => {
  const token = verifyApprovalActionToken(c.req.param("token"));
  c.header("x-robots-tag", "noindex");
  if (!token) {
    return c.html(
      htmlPage("Approval link unavailable", "<p>This approval link is invalid or has expired.</p>"),
      400,
    );
  }
  const verb = token.decision === "approve" ? "Approve" : "Reject";
  return c.html(
    htmlPage(
      `${verb} held action`,
      `<p>Action <code>${escapeHtml(token.actionId)}</code> will be <strong>${token.decision === "approve" ? "approved" : "rejected"}</strong>.</p>
<form method="post"><button type="submit">${verb}</button></form>
<p>Only a workspace owner or admin can decide a held action.</p>`,
    ),
  );
});

approvalActionRoutes.post("/v1/approvals/action/:token", async (c) => {
  c.header("x-robots-tag", "noindex");
  const wantsJson = (c.req.header("accept") ?? "").includes("application/json");
  const outcome = await processSignedActionToken(c.req.param("token"));
  if (!outcome.ok) {
    if (wantsJson) return c.json({ error: { code: outcome.code, message: outcome.message } }, outcome.status as 400);
    return c.html(htmlPage("Approval could not be decided", `<p>${escapeHtml(outcome.message)}</p>`), outcome.status as 400);
  }
  if (outcome.pendingQuorum) {
    const message = `Approval recorded (${outcome.pendingQuorum.approvals}/${outcome.pendingQuorum.required}). Another approver is required.`;
    if (wantsJson) {
      return c.json(
        {
          actionId: outcome.actionId,
          status: "pending_quorum",
          approvals: outcome.pendingQuorum.approvals,
          required: outcome.pendingQuorum.required,
        },
        202,
      );
    }
    return c.html(htmlPage("Approval recorded", `<p>${escapeHtml(message)}</p>`), 202);
  }
  if (wantsJson) {
    return c.json({ actionId: outcome.actionId, status: outcome.status, decision: outcome.decision });
  }
  return c.html(
    htmlPage(
      outcome.decision === "approve" ? "Action approved" : "Action rejected",
      `<p>The held action was ${outcome.decision === "approve" ? "approved and released" : "rejected"}.</p>`,
    ),
  );
});

function slackSignatureValid(rawBody: string, timestamp: string, signature: string): boolean {
  const secret = env.SLACK_SIGNING_SECRET;
  if (!secret) return false;
  const numeric = Number(timestamp);
  if (!Number.isFinite(numeric)) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - numeric) > 300) return false;
  const expected = `v0=${createHmac("sha256", secret)
    .update(`v0:${timestamp}:${rawBody}`)
    .digest("hex")}`;
  const suppliedBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);
  return (
    suppliedBuffer.length === expectedBuffer.length &&
    timingSafeEqual(suppliedBuffer, expectedBuffer)
  );
}

async function slackUserEmail(userId: string): Promise<string | null> {
  if (!env.SLACK_BOT_TOKEN) return null;
  const response = await fetch(
    `https://slack.com/api/users.info?user=${encodeURIComponent(userId)}`,
    {
      headers: { authorization: `Bearer ${env.SLACK_BOT_TOKEN}` },
      signal: AbortSignal.timeout(5_000),
    },
  ).catch(() => null);
  if (!response?.ok) return null;
  const body = (await response.json().catch(() => null)) as {
    ok?: boolean;
    user?: { profile?: { email?: string } };
  } | null;
  return body?.ok && body.user?.profile?.email ? body.user.profile.email : null;
}

approvalActionRoutes.post("/v1/integrations/slack/interactions", async (c) => {
  if (!env.SLACK_SIGNING_SECRET) {
    return c.json({ error: "Slack interactivity is not configured" }, 503);
  }
  const rawBody = await c.req.text();
  const timestamp = c.req.header("x-slack-request-timestamp") ?? "";
  const signature = c.req.header("x-slack-signature") ?? "";
  if (!slackSignatureValid(rawBody, timestamp, signature)) {
    return c.json({ error: "Invalid Slack signature" }, 401);
  }
  let payload: Record<string, any>;
  try {
    const contentType = c.req.header("content-type") ?? "";
    if (contentType.includes("application/json")) {
      payload = JSON.parse(rawBody) as Record<string, any>;
    } else {
      const encoded = new URLSearchParams(rawBody).get("payload");
      payload = JSON.parse(encoded ?? rawBody) as Record<string, any>;
    }
  } catch {
    return c.json({ error: "Invalid Slack payload" }, 400);
  }
  if (payload.type === "url_verification" && typeof payload.challenge === "string") {
    return c.json({ challenge: payload.challenge });
  }
  const action = Array.isArray(payload.actions) ? payload.actions[0] : null;
  const tokenValue = typeof action?.value === "string" ? action.value : null;
  if (!tokenValue) {
    return c.json({ response_type: "ephemeral", text: "No approval action was found." }, 200);
  }
  const slackUserId = typeof payload.user?.id === "string" ? payload.user.id : null;
  if (!slackUserId) {
    return c.json({ response_type: "ephemeral", text: "Could not identify the Slack user." }, 403);
  }
  const email = await slackUserEmail(slackUserId);
  if (!email) {
    return c.json(
      { response_type: "ephemeral", text: "Slack user email could not be verified." },
      403,
    );
  }
  const token = verifyApprovalActionToken(tokenValue);
  if (!token) {
    return c.json({ response_type: "ephemeral", text: "Approval link is invalid or expired." }, 400);
  }
  const actor = await resolveEmailActor(token.orgId, email);
  if (!actor) {
    return c.json(
      { response_type: "ephemeral", text: "Only a workspace owner or admin can decide this approval." },
      403,
    );
  }
  try {
    const environment = await loadEnvironment(token.orgId, token.environmentId);
    if (!environment) {
      return c.json({ response_type: "ephemeral", text: "Environment not found." }, 404);
    }
    const outcome = await decideApprovalForUser({
      orgId: token.orgId,
      environment,
      actionId: token.actionId,
      decision: token.decision,
      note: typeof payload.user?.name === "string" ? `Decided in Slack by ${payload.user.name}` : undefined,
      actor: { userId: actor.userId, approverId: actor.approverId, method: "slack-interaction" },
    });
    if (outcome.kind === "pending_quorum") {
      return c.json({
        response_type: "ephemeral",
        text: `Approval recorded (${outcome.approvals}/${outcome.required}). Another approver is required.`,
      });
    }
    return c.json({
      response_type: "ephemeral",
      text: `Action ${token.decision === "approve" ? "approved" : "rejected"}.`,
    });
  } catch (error) {
    if (error instanceof ApprovalDecisionError) {
      return c.json({ response_type: "ephemeral", text: error.message }, error.status as 400);
    }
    if (error instanceof broker.BrokerError) {
      return c.json({ response_type: "ephemeral", text: error.message }, error.status as 400);
    }
    throw error;
  }
});

approvalActionRoutes.post("/v1/integrations/teams/actions", async (c) => {
  if (!env.TEAMS_ACTION_SECRET) {
    return c.json({ error: "Teams action webhook is not configured" }, 503);
  }
  const supplied = c.req.header("x-tessera-teams-secret") ?? "";
  const suppliedBuffer = Buffer.from(supplied);
  const expectedBuffer = Buffer.from(env.TEAMS_ACTION_SECRET);
  if (
    suppliedBuffer.length !== expectedBuffer.length ||
    !timingSafeEqual(suppliedBuffer, expectedBuffer)
  ) {
    return c.json({ error: "Invalid Teams webhook secret" }, 401);
  }
  const body = (await c.req.json().catch(() => null)) as
    | { token?: unknown; note?: unknown }
    | null;
  if (!body || typeof body.token !== "string") {
    return c.json({ error: "token is required" }, 400);
  }
  const outcome = await processSignedActionToken(body.token, {
    note: typeof body.note === "string" ? body.note.slice(0, 512) : undefined,
    method: "teams-action",
  });
  if (!outcome.ok) {
    return c.json({ error: { code: outcome.code, message: outcome.message } }, outcome.status as 400);
  }
  if (outcome.pendingQuorum) {
    return c.json(
      {
        actionId: outcome.actionId,
        status: "pending_quorum",
        approvals: outcome.pendingQuorum.approvals,
        required: outcome.pendingQuorum.required,
      },
      202,
    );
  }
  return c.json({ actionId: outcome.actionId, status: outcome.status, decision: outcome.decision });
});
