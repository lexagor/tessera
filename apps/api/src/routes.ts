import { Hono } from "hono";
import {
  buildAgentReceipt,
  canonicalAgentReceiptForTimestamp,
  requestTrustedTimestamp,
  signAgentReceipt,
} from "@tessera/agent-receipts";
import { canonicalize, type ReceiptV2 } from "@tessera-verify/receipt-schema";
import { getCookie } from "hono/cookie";
import { z } from "zod";

import { audit } from "./audit.js";
import {
  allowAuthorityMint,
  authorityConfigured,
  mintAuthorityToken,
  verifyAuthorityToken,
} from "./authority.js";
import { persistAction, persistOutcome } from "./actions.js";
import { buildAnalytics } from "./analytics.js";
import { buildNotifications } from "./notifications.js";
import { searchResources } from "./search.js";
import { rateLimit } from "./rate-limit.js";
import { parseDateParam } from "./time.js";
import {
  type AppEnv,
  createOrgForUser,
  findMembership,
  requireRole,
  requireSession,
  sessionCookieName,
} from "./auth.js";
import * as broker from "./broker.js";
import { clientIp } from "./client-ip.js";
import { trustedWriteOrigin } from "./csrf.js";
import {
  encryptSecret,
  keyPrefix,
  newAgentKey,
  randomToken,
  sha256,
  slugify,
  uuid,
} from "./crypto.js";
import { db, withOrgContext, withOrgWriteLock } from "./db.js";
import { env, verifyBaseUrl } from "./env.js";
import { evidenceStorage } from "./evidence-storage.js";
import { newScimToken } from "./scim.js";
import { deleteOrgSsoConfig, getOrgSsoView, saveOrgSsoConfig } from "./sso.js";
import { deletionRequestEmail, inviteEmail, sendEmail } from "./email.js";
import {
  IntegrationError,
  PROVIDERS,
  createIntegration,
  listIntegrations,
  rotateIntegration,
  testIntegration,
} from "./integrations.js";
import {
  buildEvidenceSummary,
  normalizeEvidenceFilters,
  publicEvidenceSummary,
  type EvidencePackSummary,
} from "./evidence.js";
import { renderEvidenceReport } from "./evidence-report.js";
import {
  getApprovalSettings,
  listApprovalEvents,
  loadApprovalSettings,
  recordApprovalNotification,
  runApprovalEscalations,
  saveApprovalSettings,
} from "./approvals.js";
import { ApprovalDecisionError, decideApprovalForUser } from "./approval-service.js";
import { evaluateRiskStepUp } from "./risk-step-up.js";
import { validateJwksUrl } from "./workload-federation.js";
import {
  diffEvidenceSummaries,
  getEvidenceSchedule,
  runDueEvidencePackSchedules,
  saveEvidenceSchedule,
  type EvidenceCadence,
} from "./evidence-automation.js";
import {
  buildPolicyImpact,
  diffPolicies,
  validatePolicyDocument,
  type ActionImpactRow,
  type PolicyDocument,
} from "./policy-impact.js";
import type { Environment, SessionContext } from "./types.js";
import { WEBHOOK_EVENTS, createWebhookEndpoint, emitWebhook } from "./webhooks.js";
import { environmentCount, monthlyActionCount, planFor } from "./plans.js";
import { getBillingState, getStripe, priceForPlan, setStripeCustomer } from "./billing.js";

export const routes = new Hono<AppEnv>();

const agentWritePath = /^\/v1\/(?:authorize|record|proxy)$/;
const writeRateLimit = rateLimit({
  name: "write",
  limit: env.RATE_LIMIT_WRITE_PER_MINUTE,
  key: (c) => {
    // Agent hot-path routes authenticate only by API key, so ignore any session cookie there.
    // Everything else is session-authenticated; ignore caller-supplied agent headers there so
    // a logged-in caller cannot rotate a fake header for a fresh bucket.
    const apiKey = (
      c.req.header("x-api-key") ||
      c.req.header("authorization")?.replace(/^Bearer\s+/i, "") ||
      ""
    ).trim();
    if (agentWritePath.test(c.req.path)) {
      // The key prefix is already non-secret and stored for display, so it is a safe,
      // non-reversible-enough bucket identifier without keeping the full key in Redis.
      return apiKey ? `agent:${keyPrefix(apiKey)}` : `ip:${clientIp(c)}`;
    }
    // Session-authenticated writes are bucketed per client IP: hashing an arbitrary,
    // unverified cookie value would let an attacker rotate fake cookies for a fresh bucket.
    return `ip:${clientIp(c)}`;
  },
});

const publicRateLimit = rateLimit({
  name: "public",
  limit: env.RATE_LIMIT_PUBLIC_PER_MINUTE,
  key: (c) => `public:${clientIp(c)}`,
});

routes.use("/v1/*", async (c, next) => {
  if (c.req.method === "GET" || c.req.method === "HEAD") return next();
  return writeRateLimit(c, next);
});

routes.use("/v1/public/*", publicRateLimit);

function fail(c: any, status: number, code: string, message: string) {
  return c.json({ error: { code, message } }, status);
}

function session(c: any): SessionContext {
  return c.get("session");
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

async function getEnvironment(
  orgId: string,
  id: string,
): Promise<(Environment & { broker_key_enc: string | null; broker_key_id: string | null }) | null> {
  if (!UUID_RE.test(id)) return null;
  const rows = await db()`
    SELECT id, org_id, name, slug, broker_tenant, broker_key_enc, broker_key_id
      FROM environments WHERE id = ${id} AND org_id = ${orgId}
  `;
  return (
    (rows[0] as unknown as Environment & {
      broker_key_enc: string | null;
      broker_key_id: string | null;
    }) ?? null
  );
}

async function currentEnvironment(
  c: any,
  s: SessionContext,
): Promise<(Environment & { broker_key_enc: string | null; broker_key_id: string | null }) | null> {
  const requested = c.req.query("environmentId");
  if (requested) return getEnvironment(s.org.id, requested);
  const rows = await db()`
    SELECT id, org_id, name, slug, broker_tenant, broker_key_enc, broker_key_id
      FROM environments WHERE org_id = ${s.org.id} ORDER BY created_at LIMIT 1
  `;
  return (
    (rows[0] as unknown as Environment & {
      broker_key_enc: string | null;
      broker_key_id: string | null;
    }) ?? null
  );
}

function requestBody(c: any): Promise<unknown> {
  return c.req.json().catch(() => ({}));
}

/** Webhook URLs often embed bearer secrets (e.g. Slack incoming webhooks); keep only host. */
function redactWebhookUrl(raw: string): string {
  try {
    const url = new URL(raw);
    return `${url.protocol}//${url.host}/…`;
  } catch {
    return "[invalid webhook url]";
  }
}

// ── Public verification ─────────────────────────────────────────────────────

routes.get("/v1/public/verify/:token", async (c) => {
  const token = c.req.param("token");
  const rows = await db()`
    SELECT vl.id, vl.expires_at, vl.revoked_at, a.payload
      FROM verification_links vl
      JOIN actions a ON a.action_id = vl.action_id
     WHERE vl.token_hash = ${sha256(token)}
     LIMIT 1
  `;
  const link = rows[0];
  if (!link || link.revoked_at || new Date(link.expires_at as string) <= new Date()) {
    return fail(c, 404, "not_found", "Verification link is invalid or expired");
  }
  await db()`UPDATE verification_links SET view_count = view_count + 1 WHERE id = ${link.id as string}`;
  const payload = link.payload as {
    authorization?: unknown;
    outcome?: unknown;
  };
  const authorization = payload.authorization as Parameters<typeof broker.verifyRecord>[0];
  if (!authorization) return fail(c, 404, "not_found", "Action record is missing");
  const outcome = (payload.outcome as Parameters<typeof broker.verifyRecord>[1]) ?? null;
  let verification: Awaited<ReturnType<typeof broker.verifyRecord>>;
  let domain: Awaited<ReturnType<typeof broker.verifyDomain>>["domain"] | null = null;
  let signer: string | null = null;
  try {
    const verifiedDomain = await broker.verifyDomain();
    domain = verifiedDomain.domain;
    signer = verifiedDomain.signer;
    verification = await broker.verifyRecord(authorization, outcome);
  } catch {
    verification = { valid: false, errors: ["verification service unavailable"] };
  }
  c.header("x-robots-tag", "noindex");
  return c.json({
    expiresAt: link.expires_at,
    domain,
    signer,
    verification,
    records: { authorization, outcome },
  });
});

// ── Public evidence reviewer links ──────────────────────────────────────────

async function sharedEvidencePack(token: string): Promise<Record<string, any> | null> {
  const rows = await db()`
    SELECT ep.id, ep.org_id, ep.environment_id, ep.status, ep.object_key, ep.summary,
           ep.created_at, ep.expires_at, ep.share_expires_at,
           e.name AS environment_name, o.name AS org_name
      FROM evidence_packs ep
      JOIN environments e ON e.id = ep.environment_id
      JOIN orgs o ON o.id = ep.org_id
     WHERE ep.share_token_hash = ${sha256(token)}
       AND ep.share_expires_at IS NOT NULL
       AND ep.share_expires_at > now()
       AND ep.status = 'ready'
     LIMIT 1
  `;
  return (rows[0] as Record<string, any> | undefined) ?? null;
}

function reviewCommentView(row: Record<string, any>, includePrivate = false) {
  return {
    id: row.id,
    authorKind: row.author_kind,
    authorName: row.author_name,
    ...(includePrivate ? { authorEmail: row.author_email } : {}),
    body: row.body,
    createdAt: row.created_at,
    resolvedAt: row.resolved_at,
  };
}

function reviewAcceptanceView(row: Record<string, any>, includePrivate = false) {
  return {
    id: row.id,
    decision: row.decision,
    reviewerName: row.reviewer_name,
    ...(includePrivate ? { reviewerEmail: row.reviewer_email } : {}),
    reviewerOrganization: row.reviewer_organization,
    note: row.note,
    summaryHash: row.summary_hash,
    acceptanceDigest: row.acceptance_digest,
    checklist: Array.isArray(row.checklist) ? row.checklist : [],
    createdAt: row.created_at,
  };
}

async function evidenceReviewRoom(packId: string, summary: EvidencePackSummary, includePrivate = false) {
  const summaryHash = sha256(canonicalize(summary));
  const comments = await db()`
    SELECT id, author_kind, author_name, author_email, body, created_at, resolved_at
      FROM evidence_pack_comments
     WHERE pack_id = ${packId}
     ORDER BY created_at ASC
     LIMIT 200
  `;
  const acceptances = await db()`
    SELECT id, decision, reviewer_name, reviewer_email, reviewer_organization, note,
           summary_hash, acceptance_digest, checklist, created_at
      FROM evidence_pack_acceptances
     WHERE pack_id = ${packId}
     ORDER BY created_at DESC
     LIMIT 20
  `;
  const views = acceptances.map((row) => reviewAcceptanceView(row as Record<string, any>, includePrivate));
  return {
    summaryHash,
    comments: comments.map((row) => reviewCommentView(row as Record<string, any>, includePrivate)),
    acceptances: views,
    acceptance: views[0] ?? null,
  };
}

routes.get("/v1/public/evidence/:token", async (c) => {
  const pack = await sharedEvidencePack(c.req.param("token"));
  if (!pack) return fail(c, 404, "not_found", "Reviewer link is invalid or expired");
  const rawSummary = pack.summary as EvidencePackSummary;
  if (!rawSummary || rawSummary.version !== 1) {
    return fail(c, 409, "rebuild_required", "This pack predates reviewer reports; rebuild it");
  }
  const summary = publicEvidenceSummary(rawSummary);
  c.header("x-robots-tag", "noindex");
  return c.json({
    pack: {
      id: pack.id,
      createdAt: pack.created_at,
      expiresAt: pack.expires_at,
      shareExpiresAt: pack.share_expires_at,
      summary,
    },
    org: { name: pack.org_name },
    environment: { name: pack.environment_name },
    downloadUrl: `/v1/public/evidence/${encodeURIComponent(c.req.param("token"))}/download`,
    reportUrl: `/v1/public/evidence/${encodeURIComponent(c.req.param("token"))}/report`,
    verifyUrl: verifyBaseUrl,
    securityContact: "security@thetessera.xyz",
    reviewRoom: await evidenceReviewRoom(String(pack.id), rawSummary, false),
  });
});

routes.post("/v1/public/evidence/:token/comments", async (c) => {
  const pack = await sharedEvidencePack(c.req.param("token"));
  if (!pack) return fail(c, 404, "not_found", "Reviewer link is invalid or expired");
  const body = z
    .object({
      authorName: z.string().trim().min(1).max(120),
      authorEmail: z.string().trim().max(200).optional(),
      body: z.string().trim().min(1).max(4000),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "A name and comment are required");
  const authorEmail = body.data.authorEmail?.trim() || null;
  if (authorEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(authorEmail)) {
    return fail(c, 400, "invalid_request", "Reviewer email is not valid");
  }
  const id = uuid();
  await db()`
    INSERT INTO evidence_pack_comments
      (id, pack_id, org_id, environment_id, author_kind, author_name, author_email, body)
    VALUES
      (${id}, ${pack.id}, ${pack.org_id}, ${pack.environment_id}, 'reviewer',
       ${body.data.authorName}, ${authorEmail}, ${body.data.body})
  `;
  await audit({
    orgId: String(pack.org_id),
    actorType: "reviewer",
    action: "evidence_pack.commented",
    target: String(pack.id),
    details: { reviewerName: body.data.authorName },
  });
  void emitWebhook(String(pack.org_id), "evidence_pack.commented", {
    evidencePackId: String(pack.id),
    authorKind: "reviewer",
  });
  const rows = await db()`
    SELECT id, author_kind, author_name, author_email, body, created_at, resolved_at
      FROM evidence_pack_comments WHERE id = ${id}
  `;
  return c.json(reviewCommentView(rows[0] as Record<string, any>), 201);
});

routes.post("/v1/public/evidence/:token/acceptance", async (c) => {
  const pack = await sharedEvidencePack(c.req.param("token"));
  if (!pack) return fail(c, 404, "not_found", "Reviewer link is invalid or expired");
  const summary = pack.summary as EvidencePackSummary;
  if (!summary || summary.version !== 1) {
    return fail(c, 409, "rebuild_required", "This pack predates reviewer reports; rebuild it");
  }
  const body = z
    .object({
      decision: z.enum(["accepted", "accepted_with_gaps", "changes_requested"]),
      reviewerName: z.string().trim().min(1).max(120),
      reviewerEmail: z.string().trim().max(200).optional(),
      reviewerOrganization: z.string().trim().max(160).optional(),
      note: z.string().trim().max(2000).optional(),
      checklist: z
        .array(
          z.object({
            id: z.string().trim().min(1).max(120),
            label: z.string().trim().min(1).max(240),
            checked: z.boolean(),
          }),
        )
        .max(40)
        .optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) {
    return fail(c, 400, "invalid_request", "A reviewer name and decision are required");
  }
  const reviewerEmail = body.data.reviewerEmail?.trim() || null;
  if (reviewerEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(reviewerEmail)) {
    return fail(c, 400, "invalid_request", "Reviewer email is not valid");
  }
  const createdAt = new Date().toISOString();
  const summaryHash = sha256(canonicalize(summary));
  const acceptanceDigest = sha256(
    canonicalize({
      packId: String(pack.id),
      summaryHash,
      decision: body.data.decision,
      reviewerName: body.data.reviewerName,
      reviewerEmail,
      reviewerOrganization: body.data.reviewerOrganization?.trim() || null,
      note: body.data.note?.trim() || null,
      checklist: (body.data.checklist ?? []).map((item) => ({
        id: item.id,
        label: item.label,
        checked: item.checked,
      })),
      createdAt,
    }),
  );
  const id = uuid();
  await db()`
    INSERT INTO evidence_pack_acceptances
      (id, pack_id, org_id, environment_id, decision, reviewer_name, reviewer_email,
       reviewer_organization, note, summary_hash, acceptance_digest, checklist, created_at)
    VALUES
      (${id}, ${pack.id}, ${pack.org_id}, ${pack.environment_id}, ${body.data.decision},
       ${body.data.reviewerName}, ${reviewerEmail}, ${body.data.reviewerOrganization?.trim() || null},
       ${body.data.note?.trim() || null}, ${summaryHash}, ${acceptanceDigest},
       ${db().json((body.data.checklist ?? []) as never)}, ${createdAt})
  `;
  await audit({
    orgId: String(pack.org_id),
    actorType: "reviewer",
    action: "evidence_pack.acceptance_recorded",
    target: String(pack.id),
    details: {
      decision: body.data.decision,
      reviewerName: body.data.reviewerName,
      reviewerOrganization: body.data.reviewerOrganization?.trim() || null,
    },
  });
  void emitWebhook(String(pack.org_id), "evidence_pack.acceptance_recorded", {
    evidencePackId: String(pack.id),
    decision: body.data.decision,
  });
  const rows = await db()`
    SELECT id, decision, reviewer_name, reviewer_email, reviewer_organization, note,
           summary_hash, acceptance_digest, checklist, created_at
      FROM evidence_pack_acceptances WHERE id = ${id}
  `;
  return c.json(reviewAcceptanceView(rows[0] as Record<string, any>), 201);
});

routes.get("/v1/public/evidence/:token/download", async (c) => {
  const pack = await sharedEvidencePack(c.req.param("token"));
  if (!pack?.object_key) return fail(c, 404, "not_found", "Reviewer link is invalid or expired");
  let file: Uint8Array;
  try {
    file = await evidenceStorage().get(pack.object_key as string);
  } catch {
    return fail(c, 404, "not_found", "Evidence pack not found");
  }
  return new Response(file, {
    status: 200,
    headers: {
      "content-type": "application/gzip",
      "content-disposition": `attachment; filename="tessera-evidence-${pack.id}.tar.gz"`,
      "cache-control": "no-store",
      "x-robots-tag": "noindex",
    },
  });
});

routes.get("/v1/public/evidence/:token/report", async (c) => {
  const pack = await sharedEvidencePack(c.req.param("token"));
  if (!pack) return fail(c, 404, "not_found", "Reviewer link is invalid or expired");
  const rawSummary = pack.summary as EvidencePackSummary;
  if (!rawSummary || rawSummary.version !== 1) {
    return fail(c, 409, "rebuild_required", "This pack predates reviewer reports; rebuild it");
  }
  const summary = publicEvidenceSummary(rawSummary);
  const html = renderEvidenceReport(
    summary,
    {
      id: String(pack.id),
      createdAt: String(pack.created_at),
      expiresAt: pack.expires_at ? String(pack.expires_at) : null,
    },
    await evidenceReviewRoom(String(pack.id), rawSummary, false),
    { publicView: true },
  );
  return new Response(html, {
    status: 200,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "content-disposition": `attachment; filename="tessera-evidence-${pack.id}.html"`,
      "cache-control": "no-store",
      "x-robots-tag": "noindex",
    },
  });
});

// ── Auth-protected control plane ────────────────────────────────────────────

routes.use("/v1/*", async (c, next) => {
  if (c.req.method !== "GET" && c.req.method !== "HEAD") {
    const origin = c.req.header("origin");
    const trusted = trustedWriteOrigin(origin);
    const hasSessionCookie = Boolean(getCookie(c, sessionCookieName()));
    if ((origin && !trusted) || (hasSessionCookie && !trusted)) {
      return fail(c, 403, "forbidden", "Cross-origin write rejected");
    }
  }
  await next();
});

routes.use("/v1/*", async (c, next) => {
  // Agent hot-path endpoints authenticate with an agent API key, not a portal session.
  if (["/v1/authorize", "/v1/record", "/v1/proxy"].includes(c.req.path)) {
    return next();
  }
  return requireSession(c, next);
});

routes.use("/v1/*", async (c, next) => {
  const s = c.get("session") as SessionContext | undefined;
  if (!s) return next();
  return withOrgContext(s.org.id, next);
});

routes.get("/v1/me", async (c) => {
  const s = session(c);
  const environments = await db()`
    SELECT id, name, slug, broker_tenant
      FROM environments WHERE org_id = ${s.org.id} ORDER BY created_at
  `;
  return c.json({
    user: s.user,
    org: s.org,
    role: s.role,
    environments,
  });
});

routes.patch("/v1/org", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const body = z.object({ name: z.string().min(1).max(128) }).safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid organization name");
  const rows = await db()`
    UPDATE orgs SET name = ${body.data.name} WHERE id = ${s.org.id}
    RETURNING id, name, slug, plan
  `;
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "org.updated",
    target: s.org.id,
    details: { name: body.data.name },
  });
  return c.json(rows[0]);
});

routes.get("/v1/org/export", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const [orgRows, members, invites, environments, agents, actions, auditRows, usage, webhookRows] =
    await Promise.all([
      db()`
        SELECT id, name, slug, plan, retention_days, deletion_requested_at, deletion_scheduled_for, created_at
          FROM orgs WHERE id = ${s.org.id}
      `,
      db()`
        SELECT u.id, u.email, u.name, m.role, m.created_at
          FROM memberships m JOIN users u ON u.id = m.user_id
         WHERE m.org_id = ${s.org.id} ORDER BY m.created_at
      `,
      db()`
        SELECT id, email, role, expires_at, accepted_at, created_at
          FROM invites WHERE org_id = ${s.org.id} ORDER BY created_at DESC
      `,
      db()`
        SELECT id, name, slug, broker_tenant, created_at
          FROM environments WHERE org_id = ${s.org.id} ORDER BY created_at
      `,
      db()`
        SELECT a.id, a.environment_id, a.agent_id, a.name, a.created_at, a.last_seen_at
          FROM agents a JOIN environments e ON e.id = a.environment_id
         WHERE e.org_id = ${s.org.id} ORDER BY a.created_at
      `,
      db()`
        SELECT action_id, environment_id, agent_id, principal_id, tool, decision, outcome_status,
               policy_id, policy_version, policy_hash, credential_issuer, credential_thumbprint,
               receipt_id, outcome_receipt_id, created_at, completed_at, verified, payload
          FROM actions WHERE org_id = ${s.org.id}
         ORDER BY created_at DESC LIMIT 10000
      `,
      db()`
        SELECT id, actor_user_id, actor_type, action, target, details, created_at
          FROM audit_log WHERE org_id = ${s.org.id}
         ORDER BY created_at DESC LIMIT 10000
      `,
      db()`
        SELECT environment_id, day, actions, allowed, denied
          FROM usage_daily WHERE org_id = ${s.org.id} ORDER BY day DESC LIMIT 3660
      `,
      db()`
        SELECT id, url, events, active, created_at
          FROM webhook_endpoints WHERE org_id = ${s.org.id} ORDER BY created_at DESC
      `,
    ]);
  const payload = {
    version: 1,
    generatedAt: new Date().toISOString(),
    scope: { type: "org", orgId: s.org.id },
    org: orgRows[0] ?? s.org,
    members,
    invites,
    environments,
    agents,
    actions,
    auditLog: auditRows,
    usage,
    webhooks: (webhookRows as Array<Record<string, unknown>>).map((row) => ({
      ...row,
      url: redactWebhookUrl(String(row.url ?? "")),
    })),
    limits: {
      actions: 10000,
      actionsTruncated: actions.length >= 10000,
      auditTruncated: auditRows.length >= 10000,
    },
    notes: [
      "Broker receipts remain in the broker tenant and are included in evidence packs.",
      "Secrets, broker keys, webhook signing secrets, and session tokens are not exported.",
    ],
  };
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "org.exported",
    target: s.org.id,
    details: { actions: actions.length, auditEvents: auditRows.length },
  });
  c.header("content-disposition", `attachment; filename="tessera-export-${s.org.slug}.json"`);
  c.header("cache-control", "no-store");
  return c.json(payload);
});

routes.post("/v1/org/deletion-request", requireRole("owner"), async (c) => {
  const s = session(c);
  const body = z.object({ confirm: z.string() }).safeParse(await requestBody(c));
  if (!body.success || body.data.confirm !== s.org.name) {
    return fail(c, 400, "invalid_request", "Type the workspace name exactly to confirm");
  }
  const rows = await db()`
    UPDATE orgs
       SET deletion_requested_at = now(),
           deletion_scheduled_for = now() + interval '30 days'
     WHERE id = ${s.org.id}
    RETURNING deletion_scheduled_for
  `;
  const purgeAfter = String(rows[0]?.deletion_scheduled_for);
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "org.deletion_requested",
    target: s.org.id,
    details: { purgeAfter },
  });
  void sendEmail(
    deletionRequestEmail({
      to: s.user.email,
      orgName: s.org.name,
      purgeAfter,
    }),
  ).catch(() => undefined);
  return c.json({ deletionRequestedAt: new Date().toISOString(), purgeAfter });
});

routes.post("/v1/org/deletion-cancel", requireRole("owner"), async (c) => {
  const s = session(c);
  await db()`
    UPDATE orgs
       SET deletion_requested_at = NULL,
           deletion_scheduled_for = NULL
     WHERE id = ${s.org.id}
  `;
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "org.deletion_cancelled",
    target: s.org.id,
    details: {},
  });
  return c.json({ deletionRequestedAt: null, purgeAfter: null });
});

routes.patch("/v1/org/retention", requireRole("owner"), async (c) => {
  const s = session(c);
  const body = z.object({ retentionDays: z.number().int().min(30).max(3650) }).safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "retentionDays must be 30–3650");
  await db()`UPDATE orgs SET retention_days = ${body.data.retentionDays} WHERE id = ${s.org.id}`;
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "org.retention_updated",
    target: s.org.id,
    details: { retentionDays: body.data.retentionDays },
  });
  return c.json({ retentionDays: body.data.retentionDays });
});

routes.get("/v1/scim-tokens", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT id, name, created_at, last_used_at, expires_at, revoked_at
      FROM scim_tokens WHERE org_id = ${s.org.id}
     ORDER BY created_at DESC
  `;
  return c.json({ items: rows, endpoint: "/scim/v2" });
});

routes.post("/v1/scim-tokens", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const body = z
    .object({
      name: z.string().min(1).max(80).default("Identity provider"),
      expiresInDays: z.coerce.number().int().min(1).max(365).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Token name is required");
  const generated = newScimToken();
  const id = uuid();
  const expiresAt = body.data.expiresInDays
    ? new Date(Date.now() + body.data.expiresInDays * 86_400_000).toISOString()
    : null;
  await db()`
    INSERT INTO scim_tokens (id, org_id, name, token_hash, created_by, expires_at)
    VALUES (${id}, ${s.org.id}, ${body.data.name}, ${generated.hash}, ${s.user.id}, ${expiresAt})
  `;
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "scim_token.created",
    target: id,
    details: { name: body.data.name },
  });
  return c.json(
    {
      id,
      name: body.data.name,
      token: generated.token,
      expiresAt,
      endpoint: "/scim/v2",
      notice: "Store this SCIM token now; it will not be shown again.",
    },
    201,
  );
});

routes.delete("/v1/scim-tokens/:id", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const result = await db()`
    UPDATE scim_tokens SET revoked_at = now()
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id} AND revoked_at IS NULL
  `;
  if (result.count > 0) {
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "scim_token.revoked",
      target: c.req.param("id"),
    });
  }
  return c.json({ revoked: result.count > 0 });
});

routes.get("/v1/members", async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT u.id, u.email, u.name, m.role, m.created_at
      FROM memberships m JOIN users u ON u.id = m.user_id
     WHERE m.org_id = ${s.org.id} ORDER BY m.created_at
  `;
  return c.json({ items: rows });
});

routes.get("/v1/invites", async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT id, email, role, expires_at, accepted_at, created_at
      FROM invites WHERE org_id = ${s.org.id} ORDER BY created_at DESC
  `;
  return c.json({ items: rows });
});

routes.post("/v1/invites", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const body = z
    .object({
      email: z.string().email(),
      role: z.enum(["admin", "member", "viewer"]).default("member"),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Valid email and role are required");
  const email = body.data.email.toLowerCase();
  const plan = planFor(s.org.plan);
  const token = randomToken(32);
  const id = uuid();
  const expiresAt = new Date(Date.now() + 7 * 86_400_000).toISOString();
  const inviteUrl = `${env.PUBLIC_BASE_URL.replace(/\/$/, "")}/invite/${token}`;
  const inviteFailure = await withOrgWriteLock(s.org.id, async () => {
    const seats = await db()`
      SELECT (
        (SELECT count(*) FROM memberships WHERE org_id = ${s.org.id}) +
        (SELECT count(*) FROM invites
          WHERE org_id = ${s.org.id} AND accepted_at IS NULL AND expires_at > now())
      )::int AS total
    `;
    if (Number(seats[0]?.total ?? 0) >= plan.members) {
      return {
        status: 402,
        code: "plan_limit_exceeded",
        message: `The ${plan.name} plan includes ${plan.members} seats. Upgrade to invite more teammates.`,
      };
    }
    const existing = await db()`
      SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id
       WHERE m.org_id = ${s.org.id} AND lower(u.email) = ${email}
    `;
    if (existing.length > 0) {
      return { status: 409, code: "conflict", message: "That email is already a member" };
    }
    const pendingInvite = await db()`
      SELECT 1 FROM invites
       WHERE org_id = ${s.org.id}
         AND lower(email) = ${email}
         AND accepted_at IS NULL
         AND expires_at > now()
    `;
    if (pendingInvite.length > 0) {
      return { status: 409, code: "conflict", message: "That email already has a pending invite" };
    }
    await db()`
      INSERT INTO invites (id, org_id, email, role, token_hash, expires_at)
      VALUES (${id}, ${s.org.id}, ${email}, ${body.data.role}, ${sha256(token)}, ${expiresAt})
    `;
    return null;
  });
  if (inviteFailure) return fail(c, inviteFailure.status, inviteFailure.code, inviteFailure.message);
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "invite.created",
    target: id,
    details: { email, role: body.data.role },
  });
  const delivery = await sendEmail(
    inviteEmail({
      to: email,
      inviteUrl,
      orgName: s.org.name,
      inviterEmail: s.user.email,
      role: body.data.role,
    }),
  ).catch(() => ({ sent: false, provider: "resend" as const }));
  return c.json({
    id,
    email,
    role: body.data.role,
    expiresAt,
    inviteUrl,
    emailSent: delivery.sent,
    emailProvider: delivery.provider,
    notice: delivery.sent
      ? "Invite email sent. The invited user must sign in with this email."
      : "The invited user must sign in with this email; share the invite URL if needed.",
  });
});

routes.delete("/v1/invites/:id", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const result = await db()`
    DELETE FROM invites WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
  `;
  if (result.count > 0) {
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "invite.revoked",
      target: c.req.param("id"),
      details: {},
    });
  }
  return c.json({ deleted: result.count > 0 });
});

// ── Environments ───────────────────────────────────────────────────────────

routes.get("/v1/environments", async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT e.id, e.name, e.slug, e.broker_tenant, e.created_at,
           (SELECT count(*)::int FROM agent_keys k WHERE k.environment_id = e.id AND k.revoked_at IS NULL) AS agent_keys
      FROM environments e WHERE e.org_id = ${s.org.id} ORDER BY e.created_at
  `;
  return c.json({ items: rows });
});

routes.post("/v1/environments", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const body = z
    .object({
      name: z.string().min(1).max(64),
      slug: z.string().min(1).max(48).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Environment name is required");
  const plan = planFor(s.org.plan);
  const slug = slugify(body.data.slug || body.data.name);
  const brokerTenant = `${s.org.slug}-${slug}`.slice(0, 120);
  const id = uuid();
  const created = await withOrgWriteLock(s.org.id, async () => {
    if ((await environmentCount(s.org.id)) >= plan.environments) {
      return {
        error: {
          status: 402,
          code: "plan_limit_exceeded",
          message: `The ${plan.name} plan includes ${plan.environments} environments. Upgrade to add more.`,
        },
      } as const;
    }
    const existing = await db()`
      SELECT 1 FROM environments WHERE org_id = ${s.org.id} AND slug = ${slug}
    `;
    if (existing.length > 0) {
      return {
        error: { status: 409, code: "conflict", message: "That environment already exists" },
      } as const;
    }
    let encryptedKey: string | null = null;
    let brokerKeyId: string | null = null;
    try {
      const brokerKey = await broker.createBrokerKey(brokerTenant, `${s.org.slug}/${slug}`);
      if (brokerKey.key) encryptedKey = encryptSecret(brokerKey.key);
      brokerKeyId = brokerKey.id;
    } catch (error) {
      if (!env.BROKER_DEMO_ALLOW) {
        return {
          error: {
            status: 502,
            code: "broker_error",
            message: error instanceof Error ? error.message : "Could not provision broker tenant",
          },
        } as const;
      }
    }
    const rows = await db()`
      INSERT INTO environments (id, org_id, name, slug, broker_tenant, broker_key_enc, broker_key_id)
      VALUES (${id}, ${s.org.id}, ${body.data.name}, ${slug}, ${brokerTenant}, ${encryptedKey}, ${brokerKeyId})
      RETURNING id, name, slug, broker_tenant, created_at
    `;
    return { row: rows[0] } as const;
  });
  if ("error" in created && created.error) {
    return fail(c, created.error.status, created.error.code, created.error.message);
  }
  const rows = [created.row];
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "environment.created",
    target: id,
    details: { name: body.data.name, slug },
  });
  void emitWebhook(s.org.id, "environment.created", {
    environmentId: id,
    name: body.data.name,
    slug,
  });
  return c.json(rows[0], 201);
});

routes.delete("/v1/environments/:id", requireRole("owner"), async (c) => {
  const s = session(c);
  const environment = await getEnvironment(s.org.id, c.req.param("id"));
  if (environment) {
    const held = await db()`
      SELECT 1 FROM evidence_packs
       WHERE org_id = ${s.org.id} AND environment_id = ${environment.id} AND legal_hold = true
       LIMIT 1
    `;
    if (held.length) {
      return fail(c, 409, "legal_hold", "Clear legal hold on evidence packs before deleting this environment");
    }
  }
  if (environment?.broker_key_id) {
    try {
      await broker.revokeBrokerKey(environment);
    } catch (error) {
      console.error("broker key revocation failed", error);
    }
  }
  const packRows = await db()`
    SELECT object_key FROM evidence_packs
     WHERE org_id = ${s.org.id} AND environment_id = ${c.req.param("id")}
       AND object_key IS NOT NULL
  `;
  const result = await db()`
    DELETE FROM environments WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
  `;
  if (result.count > 0) {
    // The DB cascade removes the pack rows; also remove the stored archive objects so
    // deleting an environment does not leave orphaned customer evidence on disk/S3.
    for (const row of packRows) {
      try {
        await evidenceStorage().delete(String(row.object_key));
      } catch (error) {
        console.error("evidence object cleanup failed", error);
      }
    }
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "environment.deleted",
      target: c.req.param("id"),
    });
  }
  return c.json({ deleted: result.count > 0 });
});

// ── Agent keys ─────────────────────────────────────────────────────────────

routes.get("/v1/agent-keys", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "No environment yet");
  const rows = await db()`
    SELECT k.id, k.name, k.prefix, k.created_at, k.last_used_at, k.revoked_at,
           k.expires_at, k.delegation_mode, k.delegated_user_id,
           u.email AS delegated_email, u.name AS delegated_name
      FROM agent_keys k
      LEFT JOIN users u ON u.id = k.delegated_user_id
     WHERE k.environment_id = ${environment.id}
     ORDER BY k.created_at DESC
  `;
  return c.json({ items: rows });
});

routes.post("/v1/agent-keys", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const body = z
    .object({
      name: z.string().min(1).max(64),
      expiresInDays: z.coerce.number().int().min(1).max(365).optional(),
      delegationMode: z.enum(["caller", "owner", "token"]).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Key name is required");
  const delegationMode =
    body.data.delegationMode ?? (authorityConfigured() ? "owner" : "caller");
  if (delegationMode !== "caller" && !authorityConfigured()) {
    return fail(
      c,
      503,
      "authority_not_configured",
      "Set TESSERA_AUTHORITY_HMAC_SECRET before creating delegated agent keys.",
    );
  }
  const generated = newAgentKey();
  const id = uuid();
  const expiresAt = body.data.expiresInDays
    ? new Date(Date.now() + body.data.expiresInDays * 86_400_000).toISOString()
    : null;
  await db()`
    INSERT INTO agent_keys
      (id, environment_id, name, prefix, key_hash, expires_at, delegation_mode, delegated_user_id)
    VALUES
      (${id}, ${environment.id}, ${body.data.name}, ${generated.prefix}, ${generated.hash},
       ${expiresAt}, ${delegationMode}, ${delegationMode === "caller" ? null : s.user.id})
  `;
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "agent_key.created",
    target: id,
    details: {
      name: body.data.name,
      environmentId: environment.id,
      delegationMode,
      delegatedTo: delegationMode === "caller" ? null : s.user.email,
    },
  });
  void emitWebhook(s.org.id, "agent_key.created", {
    agentKeyId: id,
    environmentId: environment.id,
    name: body.data.name,
    prefix: generated.prefix,
  });
  return c.json(
    {
      id,
      name: body.data.name,
      prefix: generated.prefix,
      key: generated.key,
      expiresAt,
      delegationMode,
      delegatedTo: delegationMode === "caller" ? null : s.user.email,
      notice: "Store this key now; it will not be shown again.",
    },
    201,
  );
});

routes.delete("/v1/agent-keys/:id", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "No environment yet");
  const result = await db()`
    UPDATE agent_keys SET revoked_at = now()
     WHERE id = ${c.req.param("id")} AND environment_id = ${environment.id} AND revoked_at IS NULL
  `;
  if (result.count > 0) {
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "agent_key.revoked",
      target: c.req.param("id"),
    });
    void emitWebhook(s.org.id, "agent_key.revoked", {
      agentKeyId: c.req.param("id"),
      environmentId: environment.id,
    });
  }
  return c.json({ revoked: result.count > 0 });
});

// ── Agent hot path (API-key auth) ───────────────────────────────────────────

routes.post("/v1/authority-tokens", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  if (!authorityConfigured()) {
    return fail(
      c,
      503,
      "authority_not_configured",
      "Set TESSERA_AUTHORITY_HMAC_SECRET to issue delegation tokens.",
    );
  }
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  if (!allowAuthorityMint(`user:${s.user.id}`, env.TESSERA_AUTHORITY_MINT_PER_MINUTE)) {
    return fail(
      c,
      429,
      "rate_limited",
      "Too many authority tokens issued; retry in a minute.",
    );
  }
  const body = z
    .object({
      agentId: z.string().min(1).max(128),
      ttlSeconds: z.coerce.number().int().min(30).max(86_400).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "agentId is required");
  const minted = mintAuthorityToken({
    userId: s.user.id,
    oidcSubject: s.user.oidc_subject,
    orgId: s.org.id,
    environmentId: environment.id,
    agentId: body.data.agentId,
    tenant: environment.broker_tenant,
    ttlSeconds: body.data.ttlSeconds,
  });
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "authority.token_issued",
    target: minted.claims.jti,
    details: {
      environmentId: environment.id,
      agentId: body.data.agentId,
      expiresAt: minted.expiresAt,
    },
  });
  return c.json({
    token: minted.token,
    tokenType: "Bearer",
    expiresAt: minted.expiresAt,
    claims: minted.claims,
    usage: "Pass this value as authorityToken on POST /v1/authorize.",
  });
});

const authorizeSchema = z
  .object({
    agentId: z.string().min(1).max(128),
    userId: z.string().min(1).max(256),
    tool: z.string().min(1).max(256),
    intent: z.string().min(1).max(8192),
    args: z.record(z.string(), z.unknown()).default({}),
    toolSchemaHash: z.string().optional(),
    principal: z.record(z.string(), z.unknown()).optional(),
    authorityToken: z.string().max(8192).optional(),
    agentMeta: z.record(z.string(), z.unknown()).optional(),
    requestedScopes: z.array(z.string()).optional(),
    riskClass: z.string().optional(),
    declaredPurpose: z.string().optional(),
  })
  .passthrough();

const recordSchema = z
  .object({
    agentId: z.string().min(1),
    receiptId: z.string().min(1),
    resultHash: z.string().regex(/^0x[0-9a-fA-F]{64}$/),
    status: z.string().optional(),
    errorClass: z.string().optional(),
    externalRef: z.string().optional(),
    completedAt: z.string().optional(),
  })
  .passthrough();

async function agentContext(c: any) {
  const workloadToken = c.req.header("x-tessera-workload-token");
  if (workloadToken) {
    const workloadHash = sha256(workloadToken);
    const rows = await db()`
      SELECT wi.id, wi.agent_id, wi.issuer, wi.subject, wi.environment_id,
             e.id AS env_id, e.org_id, e.name, e.slug, e.broker_tenant,
             e.broker_key_enc, e.broker_key_id
        FROM workload_identities wi
        JOIN environments e ON e.id = wi.environment_id
       WHERE (
               wi.token_hash = ${workloadHash}
               OR EXISTS (
                 SELECT 1 FROM workload_identity_tokens wit
                  WHERE wit.identity_id = wi.id
                    AND wit.token_hash = ${workloadHash}
                    AND wit.revoked_at IS NULL
                    AND wit.expires_at > now()
               )
             )
         AND wi.revoked_at IS NULL
         AND (wi.expires_at IS NULL OR wi.expires_at > now())
       LIMIT 1
    `;
    const row = rows[0];
    if (!row) return null;
    return {
      keyId: `workload:${row.id as string}`,
      scopes: {},
      delegationMode: "caller" as const,
      delegatedUser: null,
      workload: {
        id: row.id as string,
        agentId: String(row.agent_id),
        issuer: String(row.issuer),
        subject: String(row.subject),
      },
      environment: {
        id: row.env_id as string,
        org_id: row.org_id as string,
        name: row.name as string,
        slug: row.slug as string,
        broker_tenant: row.broker_tenant as string,
        broker_key_enc: (row.broker_key_enc as string | null) ?? null,
        broker_key_id: (row.broker_key_id as string | null) ?? null,
      } as Environment & { broker_key_enc: string | null; broker_key_id: string | null },
    };
  }
  const raw =
    c.req.header("x-api-key") ||
    c.req.header("authorization")?.replace(/^Bearer\s+/i, "") ||
    "";
  if (!raw) return null;
  const rows = await db()`
    SELECT k.id, k.environment_id, k.scopes, k.expires_at, k.revoked_at,
           k.delegation_mode, k.delegated_user_id,
           u.email AS delegated_email, u.name AS delegated_name, u.oidc_subject,
           e.id AS env_id, e.org_id, e.name, e.slug, e.broker_tenant,
           e.broker_key_enc, e.broker_key_id
      FROM agent_keys k
      JOIN environments e ON e.id = k.environment_id
      LEFT JOIN users u ON u.id = k.delegated_user_id
     WHERE k.key_hash = ${sha256(raw)} LIMIT 1
  `;
  const row = rows[0];
  if (!row || row.revoked_at) return null;
  if (row.expires_at && new Date(row.expires_at as string) <= new Date()) return null;
  await db()`UPDATE agent_keys SET last_used_at = now() WHERE id = ${row.id as string}`;
  return {
    keyId: row.id as string,
    scopes: (row.scopes as Record<string, unknown>) ?? {},
    delegationMode: String(row.delegation_mode ?? "caller") as "caller" | "owner" | "token",
    delegatedUser: row.delegated_user_id
      ? {
          id: row.delegated_user_id as string,
          email: row.delegated_email as string,
          name: (row.delegated_name as string | null) ?? null,
          oidcSubject: (row.oidc_subject as string | null) ?? null,
        }
      : null,
    environment: {
      id: row.env_id as string,
      org_id: row.org_id as string,
      name: row.name as string,
      slug: row.slug as string,
      broker_tenant: row.broker_tenant as string,
      broker_key_enc: (row.broker_key_enc as string | null) ?? null,
      broker_key_id: (row.broker_key_id as string | null) ?? null,
    } as Environment & { broker_key_enc: string | null; broker_key_id: string | null },
  };
}

function agentAuthError(c: unknown) {
  return fail(c, 401, "unauthorized", "Invalid or missing agent API key");
}

async function environmentFrozen(environmentId: string): Promise<boolean> {
  const rows = await db()`
    SELECT 1 FROM environment_freezes
     WHERE environment_id = ${environmentId} AND thawed_at IS NULL
     LIMIT 1
  `;
  return rows.length > 0;
}

function frozenError(c: any) {
  return fail(c, 423, "environment_frozen", "Environment is frozen by an incident-response control");
}

routes.post("/v1/authorize", async (c) => {
  const auth = await agentContext(c);
  if (!auth) return agentAuthError(c);
  if (await environmentFrozen(auth.environment.id)) return frozenError(c);
  const parsed = authorizeSchema.safeParse(await requestBody(c));
  if (!parsed.success) return fail(c, 400, "invalid_request", "Invalid authorize payload");
  const organization = await db()`SELECT plan FROM orgs WHERE id = ${auth.environment.org_id}`;
  const plan = planFor(String(organization[0]?.plan ?? "team"));
  if ((await monthlyActionCount(auth.environment.org_id)) >= plan.actionsPerMonth) {
    return fail(
      c,
      402,
      "plan_limit_exceeded",
      `The ${plan.name} plan includes ${plan.actionsPerMonth.toLocaleString()} actions per month. Upgrade to continue.`,
    );
  }
  const workload = (auth as { workload?: { agentId: string; issuer: string; subject: string } }).workload;
  if (workload) {
    if (parsed.data.agentId !== workload.agentId) {
      return fail(c, 403, "forbidden", "Workload identity is bound to a different agent");
    }
  }
  let authorizeBody: Record<string, unknown> = { ...parsed.data };
  if (workload) {
    authorizeBody = { ...authorizeBody, userId: workload.subject };
    delete authorizeBody.principal;
    // Workload identity is the authority for this call; never let a caller-supplied token
    // override the bound workload subject.
    delete authorizeBody.authorityToken;
  }
  try {
    if (auth.delegationMode === "owner") {
      if (parsed.data.authorityToken) {
        return fail(
          c,
          400,
          "invalid_request",
          "Owner-bound agent keys must not supply authorityToken.",
        );
      }
      if (!auth.delegatedUser) {
        return fail(c, 409, "conflict", "This agent key has no delegated user.");
      }
      if (!authorityConfigured()) {
        return fail(
          c,
          503,
          "authority_not_configured",
          "Set TESSERA_AUTHORITY_HMAC_SECRET to use owner-bound agent keys.",
        );
      }
      const minted = mintAuthorityToken({
        userId: auth.delegatedUser.id,
        oidcSubject: auth.delegatedUser.oidcSubject,
        orgId: auth.environment.org_id,
        environmentId: auth.environment.id,
        agentId: parsed.data.agentId,
        tenant: auth.environment.broker_tenant,
      });
      authorizeBody = {
        ...authorizeBody,
        userId: auth.delegatedUser.id,
        authorityToken: minted.token,
      };
      delete authorizeBody.principal;
    } else if (auth.delegationMode === "token") {
      if (!parsed.data.authorityToken) {
        return fail(c, 400, "invalid_request", "This agent key requires authorityToken.");
      }
      verifyAuthorityToken(parsed.data.authorityToken, {
        tenant: auth.environment.broker_tenant,
        orgId: auth.environment.org_id,
        environmentId: auth.environment.id,
        agentId: parsed.data.agentId,
      });
    }
  } catch (error) {
    return fail(
      c,
      401,
      "invalid_authority",
      error instanceof Error ? error.message : "Invalid authority token",
    );
  }
  // Server-side risk step-up: never trust a caller-supplied stepUp field.
  delete authorizeBody.stepUp;
  try {
    const approvalSettings = await loadApprovalSettings(
      auth.environment.org_id,
      auth.environment.id,
    );
    if (approvalSettings.riskStepUpEnabled) {
      const stepUp = await evaluateRiskStepUp({
        orgId: auth.environment.org_id,
        environmentId: auth.environment.id,
        agentId: parsed.data.agentId,
        tool: parsed.data.tool,
        args: parsed.data.args,
        riskClass: parsed.data.riskClass,
        settings: approvalSettings,
      });
      if (stepUp) {
        authorizeBody = {
          ...authorizeBody,
          stepUp: { reason: stepUp.reason, ttlSeconds: stepUp.ttlSeconds },
        };
      }
    }
  } catch {
    // Fail closed: if risk step-up settings/evaluation cannot be read, do not issue a grant.
    return fail(
      c,
      503,
      "risk_step_up_unavailable",
      "Risk evaluation is unavailable; the action was not authorized",
    );
  }
  const idempotencyKey = c.req.header("idempotency-key");
  try {
    const response = await broker.authorize(auth.environment, authorizeBody, idempotencyKey);
    // A held action has no receipt yet: notify the humans instead of logging an action.
    const approval = response.approval as Record<string, unknown> | undefined;
    if (response.decision === "pending" && approval) {
      await recordApprovalNotification({
        orgId: auth.environment.org_id,
        environment: auth.environment,
        hold: { ...approval, agentId: parsed.data.agentId, tool: parsed.data.tool },
        level: "requested",
      }).catch((error) => {
        console.error("approval notification failed", error);
      });
      return c.json(response, 202);
    }
    await persistAction(auth.environment, response);
    return c.json(response);
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

routes.post("/v1/record", async (c) => {
  const auth = await agentContext(c);
  if (!auth) return agentAuthError(c);
  if (await environmentFrozen(auth.environment.id)) return frozenError(c);
  const parsed = recordSchema.safeParse(await requestBody(c));
  if (!parsed.success) return fail(c, 400, "invalid_request", "Invalid record payload");
  const workload = (auth as { workload?: { agentId: string } }).workload;
  if (workload && parsed.data.agentId !== workload.agentId) {
    return fail(c, 403, "forbidden", "Workload identity is bound to a different agent");
  }
  const idempotencyKey = c.req.header("idempotency-key");
  try {
    const response = await broker.record(auth.environment, parsed.data, idempotencyKey);
    await persistOutcome(auth.environment, parsed.data.receiptId, response);
    return c.json(response);
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

routes.post("/v1/proxy", async (c) => {
  const auth = await agentContext(c);
  if (!auth) return agentAuthError(c);
  if (await environmentFrozen(auth.environment.id)) return frozenError(c);
  const workload = (auth as { workload?: { agentId: string } }).workload;
  const rawProxyBody = await requestBody(c);
  const proxyBody =
    rawProxyBody && typeof rawProxyBody === "object" && !Array.isArray(rawProxyBody)
      ? { ...(rawProxyBody as Record<string, unknown>) }
      : rawProxyBody;
  if (workload) {
    if (!proxyBody || typeof proxyBody !== "object" || Array.isArray(proxyBody)) {
      return fail(c, 400, "invalid_request", "Invalid proxy request");
    }
    const grantId = (proxyBody as Record<string, unknown>).grantId;
    if (typeof grantId !== "string" || !grantId) {
      return fail(c, 400, "invalid_request", "grantId is required");
    }
    // Workload tokens are bound to one agent; ensure the grant belongs to that agent.
    const grantRows = await db()`
      SELECT agent_id FROM actions
       WHERE org_id = ${auth.environment.org_id}
         AND environment_id = ${auth.environment.id}
         AND payload->'authorization'->'credential'->>'issuanceId' = ${grantId}
       LIMIT 1
    `;
    if (!grantRows[0] || String(grantRows[0].agent_id) !== workload.agentId) {
      return fail(c, 403, "forbidden", "Workload identity is bound to a different agent");
    }
    (proxyBody as Record<string, unknown>).agentId = workload.agentId;
  }
  try {
    const response = (await broker.proxy(
      auth.environment,
      proxyBody,
      c.req.header("idempotency-key"),
    )) as {
      outcomeRecorded?: boolean;
      authorizationReceiptId?: string;
      outcomeReceiptId?: string;
      outcomeReceipt?: Record<string, unknown>;
    } & Record<string, unknown>;
    if (
      response.outcomeRecorded &&
      response.authorizationReceiptId &&
      response.outcomeReceipt
    ) {
      await persistOutcome(auth.environment, response.authorizationReceiptId, {
        status: "recorded",
        receiptId: response.outcomeReceiptId ?? "",
        receipt: response.outcomeReceipt,
      });
    }
    return c.json(response);
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

// ── Actions, agents, usage, audit ──────────────────────────────────────────

routes.get("/v1/actions", async (c) => {
  const s = session(c);
  const rawLimit = c.req.query("limit");
  const parsedLimit = rawLimit === undefined ? 50 : Number(rawLimit);
  if (!Number.isFinite(parsedLimit)) {
    return fail(c, 400, "invalid_request", "limit must be a number");
  }
  const limit = Math.min(Math.max(Math.trunc(parsedLimit), 1), 100);
  const environmentId = c.req.query("environmentId");
  const agentId = c.req.query("agentId");
  const tool = c.req.query("tool");
  const decision = c.req.query("decision");
  const outcome = c.req.query("outcome");
  const view = c.req.query("view");
  const cursor = c.req.query("cursor");
  if (view && !["attention", "blocked", "high", "unverified"].includes(view)) {
    return fail(c, 400, "invalid_request", "Invalid action view");
  }
  let since: string | null = null;
  let until: string | null = null;
  try {
    if (c.req.query("since")) since = parseDateParam(c.req.query("since"), new Date()).toISOString();
    if (c.req.query("until")) until = parseDateParam(c.req.query("until"), new Date(), true).toISOString();
  } catch (error) {
    return fail(c, 400, "invalid_request", error instanceof Error ? error.message : "Invalid date range");
  }
  let query = db()`
    SELECT action_id, environment_id, agent_id, principal_id, tool, decision,
           outcome_status, policy_id, policy_version, policy_hash, credential_issuer,
           credential_thumbprint, receipt_id, created_at, completed_at, verified
      FROM actions WHERE org_id = ${s.org.id}
  `;
  if (environmentId) query = db()`${query} AND environment_id = ${environmentId}`;
  if (agentId) query = db()`${query} AND agent_id = ${agentId}`;
  if (tool) query = db()`${query} AND tool = ${tool}`;
  if (decision) query = db()`${query} AND decision = ${decision}`;
  if (outcome) query = db()`${query} AND outcome_status = ${outcome}`;
  if (view === "attention") {
    query = db()`${query} AND (decision = 'deny' OR outcome_status = 'failure')`;
  } else if (view === "blocked") {
    query = db()`${query} AND decision = 'deny'`;
  } else if (view === "unverified") {
    query = db()`${query} AND outcome_status IN ('success', 'failure', 'timeout') AND verified IS NOT TRUE`;
  } else if (view === "high") {
    // Mirrors the portal's risk heuristic so the view is server-side and paginates correctly.
    query = db()`${query} AND (
      decision = 'deny'
      OR lower(tool) LIKE '%refund%'
      OR lower(tool) LIKE '%payment%'
      OR lower(tool) LIKE '%charge%'
      OR lower(tool) LIKE '%delete%'
      OR lower(tool) LIKE '%send%'
      OR lower(tool) LIKE '%write%'
    )`;
  }
  if (since) query = db()`${query} AND created_at >= ${since}`;
  if (until) query = db()`${query} AND created_at <= ${until}`;
  if (cursor) {
    try {
      const [createdAt, actionId] = Buffer.from(cursor, "base64url").toString("utf8").split("|");
      if (!createdAt || !actionId) return fail(c, 400, "invalid_cursor", "Invalid cursor");
      if (Number.isNaN(Date.parse(createdAt))) {
        return fail(c, 400, "invalid_cursor", "Invalid cursor");
      }
      query = db()`${query} AND (created_at, action_id) < (${createdAt}::timestamptz, ${actionId})`;
    } catch {
      return fail(c, 400, "invalid_cursor", "Invalid cursor");
    }
  }
  const rows = await db()`${query} ORDER BY created_at DESC, action_id DESC LIMIT ${limit + 1}`;
  const items = rows.slice(0, limit);
  const last = items[items.length - 1];
  const nextCursor =
    rows.length > limit && last
      ? Buffer.from(`${new Date(last.created_at as string).toISOString()}|${last.action_id}`).toString("base64url")
      : null;
  return c.json({ items: items.map(actionSummary), nextCursor });
});

routes.get("/v1/actions/:actionId", async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT * FROM actions WHERE action_id = ${c.req.param("actionId")} AND org_id = ${s.org.id}
  `;
  const action = rows[0];
  if (!action) return fail(c, 404, "not_found", "Action not found");
  const reviewRows = await db()`
    SELECT id, status, reason, resolution_note, created_at, resolved_at
      FROM action_reviews WHERE action_id = ${action.action_id as string} LIMIT 1
  `;
  let verification: Awaited<ReturnType<typeof broker.verifyRecord>> | null = null;
  const payload = action.payload as { authorization?: any; outcome?: any };
  if (payload.authorization) {
    try {
      verification = await broker.verifyRecord(payload.authorization, payload.outcome ?? null);
      if (verification.valid) {
        await db()`
          UPDATE actions
             SET verified = true,
                 verified_at = COALESCE(verified_at, now())
           WHERE action_id = ${action.action_id as string}
        `;
      } else if (!verification.errors.includes("verification service unavailable")) {
        await db()`
          UPDATE actions
             SET verified = false,
                 verified_at = NULL
           WHERE action_id = ${action.action_id as string}
        `;
      }
    } catch {
      verification = { valid: false, errors: ["verification service unavailable"] };
    }
  }
  return c.json({
    ...actionSummary(action),
    verified: verification?.valid ?? action.verified,
    payload: action.payload,
    review: reviewRows[0] ?? null,
    verification,
  });
});

routes.get("/v1/actions/:actionId/agent-receipt", async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT environment_id, payload FROM actions
     WHERE action_id = ${c.req.param("actionId")} AND org_id = ${s.org.id}
  `;
  const action = rows[0];
  if (!action) return fail(c, 404, "not_found", "Action not found");
  if (!env.AGENT_RECEIPT_ED25519_KEY) {
    return fail(c, 503, "not_configured", "Agent Receipts export is not configured");
  }
  const environment = await getEnvironment(s.org.id, action.environment_id as string);
  if (!environment) return fail(c, 404, "not_found", "Environment not found");
  const payload = action.payload as { authorization?: ReceiptV2; outcome?: ReceiptV2 | null };
  if (!payload.authorization) return fail(c, 404, "not_found", "Authorization record is missing");
  const issuanceDate = new Date().toISOString();
  let credential = buildAgentReceipt({
    authorization: payload.authorization,
    outcome: payload.outcome ?? null,
    tenant: environment.broker_tenant,
    issuerDid:
      env.AGENT_RECEIPT_ISSUER_DID ??
      `did:web:${new URL(env.PUBLIC_BASE_URL).host}`,
    issuanceDate,
  });
  if (env.AGENT_RECEIPT_TSA_URL) {
    const trustedTimestamp = await requestTrustedTimestamp(
      env.AGENT_RECEIPT_TSA_URL,
      canonicalAgentReceiptForTimestamp(credential),
    );
    credential = buildAgentReceipt({
      authorization: payload.authorization,
      outcome: payload.outcome ?? null,
      tenant: environment.broker_tenant,
      issuerDid:
        env.AGENT_RECEIPT_ISSUER_DID ??
        `did:web:${new URL(env.PUBLIC_BASE_URL).host}`,
      issuanceDate,
      trustedTimestamp,
    });
  }
  credential = signAgentReceipt(credential, env.AGENT_RECEIPT_ED25519_KEY);
  return c.body(JSON.stringify(credential), 200, {
    "content-type": "application/ld+json",
    "content-disposition": `attachment; filename="agent-receipt-${c.req.param("actionId")}.json"`,
  });
});

routes.get("/v1/agents", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  const rows = await db()`
    SELECT agent_id,
           count(*)::int AS actions,
           max(created_at) AS last_seen,
           sum(CASE WHEN decision = 'deny' THEN 1 ELSE 0 END)::int AS denied,
           sum(CASE WHEN outcome_status = 'success' THEN 1 ELSE 0 END)::int AS succeeded
      FROM actions
     WHERE org_id = ${s.org.id} AND environment_id = ${environment.id}
     GROUP BY agent_id ORDER BY last_seen DESC LIMIT 200
  `;
  return c.json({ items: rows });
});

routes.get("/v1/workload-identities", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  const rows = await db()`
    SELECT id, environment_id, agent_id, name, issuer, subject, kind, jwks_url, audience,
           token_ttl_seconds, created_at, expires_at, revoked_at
      FROM workload_identities
     WHERE org_id = ${s.org.id} AND environment_id = ${environment.id}
     ORDER BY created_at DESC LIMIT 100
  `;
  return c.json({
    items: rows.map((row) => ({
      id: row.id,
      environmentId: row.environment_id,
      agentId: row.agent_id,
      name: row.name,
      issuer: row.issuer,
      subject: row.subject,
      kind: row.kind ?? "token",
      jwksUrl: row.jwks_url ?? null,
      audience: row.audience ?? null,
      tokenTtlSeconds: row.token_ttl_seconds ?? null,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      revokedAt: row.revoked_at,
    })),
  });
});

routes.post("/v1/workload-identities", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const body = z
    .object({
      name: z.string().trim().min(1).max(120),
      agentId: z.string().trim().min(1).max(128).regex(/^[A-Za-z0-9._:@-]+$/),
      issuer: z.string().trim().min(1).max(256),
      subject: z.string().trim().min(1).max(256),
      kind: z.enum(["token", "spiffe", "kubernetes", "aws", "gcp", "azure"]).optional(),
      jwksUrl: z.string().url().max(2048).optional(),
      audience: z.string().trim().min(1).max(256).optional(),
      tokenTtlSeconds: z.number().int().min(60).max(86_400).optional(),
      expiresInDays: z.number().int().min(1).max(365).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid workload identity request");
  if (body.data.jwksUrl) {
    try {
      validateJwksUrl(body.data.jwksUrl);
    } catch (error) {
      return fail(
        c,
        400,
        "invalid_request",
        error instanceof Error ? error.message : "Invalid JWKS URL",
      );
    }
  }
  const token = `wt_${randomToken(32)}`;
  const id = uuid();
  const expiresAt = body.data.expiresInDays
    ? new Date(Date.now() + body.data.expiresInDays * 86_400_000).toISOString()
    : null;
  await db()`
    INSERT INTO workload_identities
      (id, org_id, environment_id, agent_id, name, issuer, subject, kind, jwks_url,
       audience, token_ttl_seconds, token_hash, created_by, expires_at)
    VALUES
      (${id}, ${s.org.id}, ${environment.id}, ${body.data.agentId}, ${body.data.name},
       ${body.data.issuer}, ${body.data.subject}, ${body.data.kind ?? "token"},
       ${body.data.jwksUrl ?? null}, ${body.data.audience ?? null},
       ${body.data.tokenTtlSeconds ?? null}, ${sha256(token)}, ${s.user.id}, ${expiresAt})
  `;
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "workload_identity.created",
    target: id,
    details: {
      environmentId: environment.id,
      agentId: body.data.agentId,
      issuer: body.data.issuer,
      subject: body.data.subject,
    },
  });
  void emitWebhook(s.org.id, "workload_identity.created", {
    workloadIdentityId: id,
    environmentId: environment.id,
    agentId: body.data.agentId,
  });
  return c.json(
    {
      id,
      name: body.data.name,
      agentId: body.data.agentId,
      issuer: body.data.issuer,
      subject: body.data.subject,
      kind: body.data.kind ?? "token",
      jwksUrl: body.data.jwksUrl ?? null,
      audience: body.data.audience ?? null,
      tokenTtlSeconds: body.data.tokenTtlSeconds ?? null,
      token,
      expiresAt,
      notice: "Store this workload token now. It is shown once and sent as x-tessera-workload-token.",
    },
    201,
  );
});

routes.delete("/v1/workload-identities/:id", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const result = await db()`
    UPDATE workload_identities
       SET revoked_at = now()
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id} AND revoked_at IS NULL
     RETURNING id, environment_id, agent_id
  `;
  if (!result[0]) return fail(c, 404, "not_found", "Workload identity not found");
  await db()`
    UPDATE workload_identity_tokens SET revoked_at = now()
     WHERE identity_id = ${c.req.param("id")} AND revoked_at IS NULL
  `;
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "workload_identity.revoked",
    target: c.req.param("id"),
    details: { environmentId: result[0].environment_id, agentId: result[0].agent_id },
  });
  void emitWebhook(s.org.id, "workload_identity.revoked", {
    workloadIdentityId: c.req.param("id"),
    environmentId: result[0].environment_id,
    agentId: result[0].agent_id,
  });
  return c.json({ revoked: true });
});

routes.get("/v1/tools", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ count: 0, items: [] });
  try {
    return c.json(await broker.listToolPins(environment));
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

routes.put("/v1/tools/:tool", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const body = z.object({ definition: z.record(z.string(), z.unknown()) }).safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "definition must be a JSON object");
  const tool = decodeURIComponent(c.req.param("tool"));
  try {
    const result = await broker.putToolPin(environment, tool, body.data.definition);
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "tool.pinned",
      target: tool,
      details: { environmentId: environment.id, definitionHash: (result.pin as Record<string, unknown> | undefined)?.definitionHash ?? null },
    });
    void emitWebhook(s.org.id, "tool.pinned", { tool, environmentId: environment.id });
    return c.json(result);
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

routes.delete("/v1/tools/:tool", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const tool = decodeURIComponent(c.req.param("tool"));
  try {
    const result = await broker.deleteToolPin(environment, tool);
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "tool.unpinned",
      target: tool,
      details: { environmentId: environment.id },
    });
    void emitWebhook(s.org.id, "tool.unpinned", { tool, environmentId: environment.id });
    return c.json(result);
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

routes.get("/v1/revocations", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  try {
    return c.json(await broker.listRevocations(environment));
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(
        error.body ?? { error: { code: "broker_error", message: error.message } },
        error.status as 400,
      );
    }
    throw error;
  }
});

routes.post("/v1/agents/:agentId/revoke", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const agentId = decodeURIComponent(c.req.param("agentId"));
  const body = z
    .object({
      confirm: z.string(),
      reason: z.string().trim().max(500).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Confirmation and reason are required");
  if (body.data.confirm !== agentId) {
    return fail(c, 400, "invalid_request", "Type the exact agent id to confirm the kill switch");
  }
  try {
    const result = await broker.revokeAgent(
      environment,
      agentId,
      body.data.reason || "agent kill switch activated",
    );
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "agent.revoked",
      target: agentId,
      details: {
        environmentId: environment.id,
        reason: body.data.reason || "agent kill switch activated",
      },
    });
    void emitWebhook(s.org.id, "agent.revoked", {
      agentId,
      environmentId: environment.id,
      reason: body.data.reason || "agent kill switch activated",
    });
    return c.json(result);
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(
        error.body ?? { error: { code: "broker_error", message: error.message } },
        error.status as 400,
      );
    }
    throw error;
  }
});

routes.get("/v1/integrity", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) {
    return c.json({
      chains: { agents: 0, receipts: 0, unanchoredAgents: 0, driftedAgents: 0, drift: [] },
      anchors: { count: 0, pending: 0, latest: null },
      keyEvents: { count: 0, verified: true, chainValid: true, signaturesValid: true },
    });
  }
  try {
    return c.json(await broker.integrity(environment));
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

routes.get("/v1/usage", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) {
    const plan = planFor(s.org.plan);
    return c.json({ items: [], plan: plan.name, limit: plan.actionsPerMonth, used: 0, remaining: plan.actionsPerMonth });
  }
  const rows = await db()`
    SELECT day, actions, allowed, denied
      FROM usage_daily
     WHERE org_id = ${s.org.id} AND environment_id = ${environment.id}
     ORDER BY day DESC LIMIT 31
  `;
  // Plan limits are enforced org-wide against the current calendar month
  // (`monthlyActionCount`). Report the same basis here so the usage card and the
  // authorize check cannot disagree when there are multiple environments.
  const total = await monthlyActionCount(s.org.id);
  const plan = planFor(s.org.plan);
  const limit = plan.actionsPerMonth;
  return c.json({
    plan: plan.name,
    limit,
    used: total,
    remaining: Math.max(0, limit - total),
    items: rows,
  });
});

routes.get("/v1/audit", async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT id, actor_user_id, actor_type, action, target, details, created_at
      FROM audit_log WHERE org_id = ${s.org.id}
     ORDER BY created_at DESC LIMIT 100
  `;
  return c.json({ items: rows });
});

// ── Analytics and notifications ────────────────────────────────────────────

routes.get("/v1/analytics", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  try {
    return c.json(
      await buildAnalytics({
        orgId: s.org.id,
        environment,
        range: c.req.query("range"),
        since: c.req.query("since"),
        until: c.req.query("until"),
        agentId: c.req.query("agentId"),
      }),
    );
  } catch (error) {
    return fail(c, 400, "invalid_request", error instanceof Error ? error.message : "Invalid analytics scope");
  }
});

routes.get("/v1/notifications", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  return c.json({ items: await buildNotifications(s.org.id, environment) });
});

routes.get("/v1/search", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ actions: [], agents: [], policies: [], verificationLinks: [] });
  return c.json(await searchResources(s.org.id, environment, c.req.query("q") ?? ""));
});

// ── Integrations ───────────────────────────────────────────────────────────

function integrationFailure(c: any, error: unknown) {
  if (error instanceof IntegrationError) {
    return fail(c, error.status, error.code, error.message);
  }
  throw error;
}

routes.get("/v1/integrations", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [], providers: PROVIDERS });
  return c.json({
    items: await listIntegrations(s.org.id, environment.id),
    providers: PROVIDERS,
  });
});

routes.post("/v1/integrations", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const body = z
    .object({
      provider: z.string().min(1).max(64),
      name: z.string().trim().min(1).max(80).optional(),
      scopes: z.array(z.string().min(1).max(64)).min(1).max(20).optional(),
      credential: z.record(z.string(), z.string()).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid integration request");
  try {
    const result = await createIntegration({
      orgId: s.org.id,
      environment,
      user: { id: s.user.id, email: s.user.email },
      providerId: body.data.provider,
      name: body.data.name,
      scopes: body.data.scopes,
      credential: body.data.credential,
    });
    return c.json(result, 201);
  } catch (error) {
    return integrationFailure(c, error);
  }
});

routes.post("/v1/integrations/:id/test", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  try {
    return c.json(
      await testIntegration({
        orgId: s.org.id,
        environment,
        user: { id: s.user.id },
        id: c.req.param("id"),
      }),
    );
  } catch (error) {
    return integrationFailure(c, error);
  }
});

routes.post("/v1/integrations/:id/rotate", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const body = z
    .object({ credential: z.record(z.string(), z.string()).optional() })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid credential payload");
  try {
    return c.json(
      await rotateIntegration({
        orgId: s.org.id,
        environment,
        user: { id: s.user.id },
        id: c.req.param("id"),
        credential: body.data.credential,
      }),
    );
  } catch (error) {
    return integrationFailure(c, error);
  }
});

// ── Tool metadata, environment freeze, SCIM groups, audit exports, drills ──

routes.get("/v1/tool-metadata", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  const rows = await db()`
    SELECT tool, risk_level, policy_id, redaction_fields, notes, updated_at
      FROM tool_registry_metadata
     WHERE org_id = ${s.org.id} AND environment_id = ${environment.id}
     ORDER BY tool
  `;
  return c.json({
    items: rows.map((row) => ({
      tool: row.tool,
      riskLevel: row.risk_level,
      policyId: row.policy_id,
      redactionFields: row.redaction_fields,
      notes: row.notes,
      updatedAt: row.updated_at,
    })),
  });
});

routes.put("/v1/tool-metadata/:tool", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const body = z
    .object({
      riskLevel: z.enum(["low", "medium", "high", "critical"]).default("medium"),
      policyId: z.string().trim().max(128).optional(),
      redactionFields: z.array(z.string().trim().min(1).max(120)).max(50).default([]),
      notes: z.string().trim().max(1000).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid tool metadata");
  const tool = decodeURIComponent(c.req.param("tool"));
  const rows = await db()`
    INSERT INTO tool_registry_metadata
      (org_id, environment_id, tool, risk_level, policy_id, redaction_fields, notes, updated_by, updated_at)
    VALUES
      (${s.org.id}, ${environment.id}, ${tool}, ${body.data.riskLevel}, ${body.data.policyId || null},
       ${db().array(body.data.redactionFields)}, ${body.data.notes || null}, ${s.user.id}, now())
    ON CONFLICT (environment_id, tool) DO UPDATE SET
      risk_level = EXCLUDED.risk_level,
      policy_id = EXCLUDED.policy_id,
      redaction_fields = EXCLUDED.redaction_fields,
      notes = EXCLUDED.notes,
      updated_by = EXCLUDED.updated_by,
      updated_at = now()
    RETURNING tool, risk_level, policy_id, redaction_fields, notes, updated_at
  `;
  await audit({ orgId: s.org.id, actorUserId: s.user.id, action: "tool.metadata_updated", target: tool, details: { environmentId: environment.id, riskLevel: body.data.riskLevel } });
  const row = rows[0]!;
  return c.json({
    tool: row.tool,
    riskLevel: row.risk_level,
    policyId: row.policy_id,
    redactionFields: row.redaction_fields,
    notes: row.notes,
    updatedAt: row.updated_at,
  });
});

routes.get("/v1/environments/:id/freeze", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await getEnvironment(s.org.id, c.req.param("id"));
  if (!environment) return fail(c, 404, "not_found", "Environment not found");
  const rows = await db()`
    SELECT reason, created_at, thawed_at FROM environment_freezes
     WHERE org_id = ${s.org.id} AND environment_id = ${environment.id}
     LIMIT 1
  `;
  const row = rows[0] as Record<string, any> | undefined;
  return c.json({
    frozen: Boolean(row && !row.thawed_at),
    reason: row?.reason ?? null,
    frozenAt: row?.created_at ?? null,
    thawedAt: row?.thawed_at ?? null,
  });
});

routes.post("/v1/environments/:id/freeze", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await getEnvironment(s.org.id, c.req.param("id"));
  if (!environment) return fail(c, 404, "not_found", "Environment not found");
  const body = z.object({ reason: z.string().trim().max(500).optional() }).safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid freeze request");
  await db()`
    INSERT INTO environment_freezes (org_id, environment_id, frozen_by, reason, created_at, thawed_at, thawed_by)
    VALUES (${s.org.id}, ${environment.id}, ${s.user.id}, ${body.data.reason || "incident response"}, now(), NULL, NULL)
    ON CONFLICT (org_id, environment_id) DO UPDATE SET
      frozen_by = EXCLUDED.frozen_by, reason = EXCLUDED.reason, created_at = now(),
      thawed_at = NULL, thawed_by = NULL
  `;
  await audit({ orgId: s.org.id, actorUserId: s.user.id, action: "environment.frozen", target: environment.id, details: { reason: body.data.reason || "incident response" } });
  void emitWebhook(s.org.id, "environment.frozen", { environmentId: environment.id, reason: body.data.reason || "incident response" });
  return c.json({ frozen: true, environmentId: environment.id });
});

routes.post("/v1/environments/:id/thaw", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await getEnvironment(s.org.id, c.req.param("id"));
  if (!environment) return fail(c, 404, "not_found", "Environment not found");
  await db()`
    UPDATE environment_freezes SET thawed_at = now(), thawed_by = ${s.user.id}
     WHERE org_id = ${s.org.id} AND environment_id = ${environment.id} AND thawed_at IS NULL
  `;
  await audit({ orgId: s.org.id, actorUserId: s.user.id, action: "environment.thawed", target: environment.id, details: {} });
  void emitWebhook(s.org.id, "environment.thawed", { environmentId: environment.id });
  return c.json({ frozen: false, environmentId: environment.id });
});

routes.get("/v1/scim-groups", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT id, display_name, role, members, updated_at
      FROM scim_groups WHERE org_id = ${s.org.id} ORDER BY display_name
  `;
  return c.json({
    items: rows.map((row) => ({
      id: row.id,
      displayName: row.display_name,
      role: row.role,
      memberCount: Array.isArray(row.members) ? row.members.length : 0,
      updatedAt: row.updated_at,
    })),
  });
});

routes.patch("/v1/scim-groups/:id", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const body = z.object({ role: z.enum(["admin", "member", "viewer"]) }).safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "role must be admin, member, or viewer");
  const outcome = await withOrgWriteLock(s.org.id, async () => {
    const rows = await db()`
      UPDATE scim_groups SET role = ${body.data.role}, updated_at = now()
       WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
       RETURNING id, display_name, role, members
    `;
    if (!rows[0]) return null;
    const memberIds = Array.isArray(rows[0].members)
      ? (rows[0].members as unknown[]).filter((value): value is string => typeof value === "string")
      : [];
    let updatedMembers = 0;
    for (const memberId of memberIds) {
      const updated = await db()`
        UPDATE memberships SET role = ${body.data.role}
         WHERE org_id = ${s.org.id} AND user_id = ${memberId} AND role <> 'owner'
         RETURNING user_id
      `;
      updatedMembers += updated.length;
    }
    return {
      id: String(rows[0].id),
      displayName: String(rows[0].display_name),
      role: String(rows[0].role),
      updatedMembers,
    };
  });
  if (!outcome) return fail(c, 404, "not_found", "SCIM group not found");
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "scim.group_role_updated",
    target: outcome.id,
    details: { role: body.data.role, updatedMembers: outcome.updatedMembers },
  });
  return c.json(outcome);
});

routes.get("/v1/sso", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  return c.json(await getOrgSsoView(s.org.id));
});

routes.put("/v1/sso", requireRole("owner"), async (c) => {
  const s = session(c);
  const body = z
    .object({
      enabled: z.boolean().optional(),
      issuer: z.string().trim().min(1).max(2048),
      clientId: z.string().trim().min(1).max(256),
      clientSecret: z.string().trim().min(1).max(2048).optional(),
      redirectUri: z.string().trim().min(1).max(2048),
      allowedDomains: z.array(z.string().trim().min(1).max(255)).max(100).optional(),
      allowedEmails: z.array(z.string().trim().email().max(254)).max(100).optional(),
      scopes: z.string().trim().max(256).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", body.error.issues[0]?.message ?? "Invalid SSO configuration");
  try {
    const saved = await saveOrgSsoConfig(s.org.id, s.user.id, body.data);
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "sso.configured",
      target: s.org.id,
      details: { issuer: saved.issuer, clientId: saved.clientId, enabled: saved.enabled },
    });
    return c.json(saved);
  } catch (error) {
    return fail(c, 400, "invalid_request", error instanceof Error ? error.message : "Invalid SSO configuration");
  }
});

routes.delete("/v1/sso", requireRole("owner"), async (c) => {
  const s = session(c);
  const deleted = await deleteOrgSsoConfig(s.org.id);
  if (!deleted) return fail(c, 404, "not_found", "No SSO configuration is stored");
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "sso.removed",
    target: s.org.id,
    details: {},
  });
  return c.json({ deleted: true });
});

routes.get("/v1/audit-exports", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const { listAuditExportTargets } = await import("./audit-export.js");
  return c.json({ items: await listAuditExportTargets(s.org.id) });
});

routes.post("/v1/audit-exports", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const body = z
    .object({
      name: z.string().trim().min(1).max(120),
      kind: z.enum(["otlp_http", "syslog_udp", "webhook"]),
      endpoint: z.string().trim().min(1).max(2048),
      enabled: z.boolean().optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid audit export target");
  try {
    const { createAuditExportTarget } = await import("./audit-export.js");
    const target = await createAuditExportTarget(s.org.id, s.user.id, body.data);
    await audit({ orgId: s.org.id, actorUserId: s.user.id, action: "audit.export_created", target: target.id, details: { kind: target.kind } });
    return c.json(target, 201);
  } catch (error) {
    return fail(c, 400, "invalid_request", error instanceof Error ? error.message : "Invalid endpoint");
  }
});

routes.get("/v1/audit-exports/deliveries", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const { listAuditExportDeliveries } = await import("./audit-export.js");
  return c.json(await listAuditExportDeliveries(s.org.id));
});

routes.post("/v1/audit-exports/deliveries/retry", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const { retryAuditExportDeliveries, processAuditExportDeliveries } = await import("./audit-export.js");
  const reset = await retryAuditExportDeliveries(s.org.id);
  const result = await processAuditExportDeliveries({ orgId: s.org.id });
  await audit({ orgId: s.org.id, actorUserId: s.user.id, action: "audit.export_retried", target: s.org.id, details: { reset, ...result } });
  return c.json({ reset, ...result });
});

routes.delete("/v1/audit-exports/:id", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const { deleteAuditExportTarget } = await import("./audit-export.js");
  const deleted = await deleteAuditExportTarget(s.org.id, c.req.param("id"));
  if (!deleted) return fail(c, 404, "not_found", "Audit export target not found");
  await audit({ orgId: s.org.id, actorUserId: s.user.id, action: "audit.export_deleted", target: c.req.param("id"), details: {} });
  return c.json({ deleted: true });
});

routes.get("/v1/revocation-drills", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  const rows = await db()`
    SELECT id, target, status, report, report_digest, created_at
      FROM revocation_drills
     WHERE org_id = ${s.org.id} AND environment_id = ${environment.id}
     ORDER BY created_at DESC LIMIT 20
  `;
  return c.json({
    items: rows.map((row) => ({
      id: row.id,
      target: row.target,
      status: row.status,
      report: row.report,
      reportDigest: row.report_digest,
      createdAt: row.created_at,
    })),
  });
});

routes.post("/v1/revocation-drills", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const id = uuid();
  const target = `drill-${id.slice(0, 8)}`;
  const startedAt = Date.now();
  try {
    const outcome = (await broker.revokeAgent(environment, target, "scheduled revocation drill")) as Record<string, any>;
    const listed = await broker.listRevocations(environment);
    const items = Array.isArray(listed.items) ? listed.items : [];
    const checks = [
      { name: "broker-revocation-recorded", ok: Boolean(outcome.event?.id) },
      { name: "revocation-listed", ok: items.some((item: any) => item.target === target && item.kind === "agent") },
      { name: "signed-ledger-event", ok: Boolean(outcome.event) },
    ];
    const report = {
      drillId: id,
      environmentId: environment.id,
      target,
      startedAt: new Date(startedAt).toISOString(),
      durationMs: Date.now() - startedAt,
      checks,
      ledgerEvent: outcome.event ?? null,
      valid: checks.every((check) => check.ok),
    };
    const reportDigest = sha256(canonicalize(report));
    const status = report.valid ? "passed" : "failed";
    await db()`
      INSERT INTO revocation_drills (id, org_id, environment_id, target, status, report, report_digest, created_by)
      VALUES (${id}, ${s.org.id}, ${environment.id}, ${target}, ${status},
              ${db().json(report as never)}, ${reportDigest}, ${s.user.id})
    `;
    await audit({ orgId: s.org.id, actorUserId: s.user.id, action: "revocation.drill_completed", target: id, details: { environmentId: environment.id, status, reportDigest } });
    return c.json({ id, target, status, report, reportDigest, createdAt: new Date().toISOString() }, 201);
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

// ── Policies ───────────────────────────────────────────────────────────────

routes.get("/v1/policies", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  try {
    return c.json(await broker.listPolicies(environment));
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

routes.get("/v1/policies/propose", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  try {
    return c.json(await broker.proposePolicy(environment));
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

routes.get("/v1/policies/:id", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  try {
    return c.json(await broker.getPolicy(environment, c.req.param("id")));
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

routes.put("/v1/policies/:id", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  try {
    try {
      await broker.getPolicy(environment, c.req.param("id"));
      return fail(
        c,
        409,
        "approval_required",
        "Existing policies must be updated through the change-approval workflow (POST /v1/policy-changes)",
      );
    } catch (error) {
      if (!(error instanceof broker.BrokerError && error.status === 404)) throw error;
    }
    const result = await broker.putPolicy(environment, c.req.param("id"), await requestBody(c));
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "policy.upserted",
      target: c.req.param("id"),
      details: { environmentId: environment.id },
    });
    void emitWebhook(s.org.id, "policy.upserted", {
      policyId: c.req.param("id"),
      environmentId: environment.id,
    });
    return c.json(result);
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

routes.delete("/v1/policies/:id", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  try {
    const result = await broker.deletePolicy(environment, c.req.param("id"));
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "policy.deleted",
      target: c.req.param("id"),
      details: { environmentId: environment.id },
    });
    return c.json(result);
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

// ── Policy simulation, impact preview, and change approval ─────────────────

routes.post("/v1/policies/simulate", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const body = await requestBody(c);
  const policy = validatePolicyDocument((body as { policy?: unknown })?.policy);
  const calls = (body as { calls?: unknown })?.calls;
  if (!policy || !Array.isArray(calls) || calls.length === 0) {
    return fail(c, 400, "invalid_request", "A policy document and at least one sample call are required");
  }
  if (
    calls.some(
      (call) =>
        !call ||
        typeof call !== "object" ||
        typeof (call as { tool?: unknown }).tool !== "string" ||
        !(call as { tool: string }).tool.trim(),
    )
  ) {
    return fail(c, 400, "invalid_request", "Each sample call needs a tool name");
  }
  try {
    return c.json(await broker.simulatePolicy(environment, policy, calls as Array<{ tool: string; args?: unknown; agentId?: string; userId?: string }>));
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

routes.post("/v1/policies/impact", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const body = await requestBody(c);
  const proposed = validatePolicyDocument((body as { policy?: unknown })?.policy);
  if (!proposed) return fail(c, 400, "invalid_request", "Invalid policy document");
  let current: PolicyDocument | null = null;
  try {
    const result = (await broker.getPolicy(environment, proposed.id)) as { policy?: PolicyDocument };
    current = result.policy ? validatePolicyDocument(result.policy) : null;
  } catch (error) {
    if (!(error instanceof broker.BrokerError && error.status === 404)) {
      if (error instanceof broker.BrokerError) {
        return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
      }
      throw error;
    }
  }
  const rows = await db()`
    SELECT action_id, agent_id, tool, decision, outcome_status, policy_id, policy_version, created_at
      FROM actions
     WHERE org_id = ${s.org.id} AND environment_id = ${environment.id}
     ORDER BY created_at DESC
     LIMIT 500
  `;
  const actions: ActionImpactRow[] = rows.map((row) => ({
    actionId: String(row.action_id),
    agentId: String(row.agent_id),
    tool: String(row.tool),
    decision: String(row.decision),
    outcomeStatus: row.outcome_status ? String(row.outcome_status) : null,
    policyId: row.policy_id ? String(row.policy_id) : null,
    policyVersion: row.policy_version === null || row.policy_version === undefined ? null : Number(row.policy_version),
    createdAt: new Date(row.created_at as string).toISOString(),
  }));
  const impact = buildPolicyImpact(proposed, current, actions);
  return c.json({
    current,
    diff: diffPolicies(current, proposed),
    impact,
  });
});

type PolicyChangeRow = Record<string, any>;

function policyChangeView(row: PolicyChangeRow) {
  return {
    id: row.id,
    environmentId: row.environment_id,
    policyId: row.policy_id,
    policyVersion: row.policy_version,
    proposedPolicy: row.proposed_policy,
    summary: row.summary,
    note: row.note,
    status: row.status,
    requestedBy: row.requested_by
      ? { id: row.requested_by, email: row.requested_by_email, name: row.requested_by_name }
      : null,
    decidedBy: row.decided_by
      ? { id: row.decided_by, email: row.decided_by_email, name: row.decided_by_name }
      : null,
    decisionNote: row.decision_note,
    activateAt: row.activate_at,
    previousPolicy: row.previous_policy ?? null,
    createdAt: row.created_at,
    decidedAt: row.decided_at,
  };
}

async function loadPolicyChange(
  orgId: string,
  id: string,
  environmentId: string,
): Promise<PolicyChangeRow | null> {
  if (!UUID_RE.test(id)) return null;
  const rows = await db()`
    SELECT pcr.*, u.email AS requested_by_email, u.name AS requested_by_name,
           d.email AS decided_by_email, d.name AS decided_by_name
      FROM policy_change_requests pcr
      LEFT JOIN users u ON u.id = pcr.requested_by
      LEFT JOIN users d ON d.id = pcr.decided_by
     WHERE pcr.id = ${id} AND pcr.org_id = ${orgId} AND pcr.environment_id = ${environmentId}
     LIMIT 1
  `;
  return (rows[0] as PolicyChangeRow | undefined) ?? null;
}

routes.get("/v1/policy-changes", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  const requestedStatus = c.req.query("status");
  const status =
    requestedStatus && ["pending", "scheduled", "approved", "rejected", "cancelled"].includes(requestedStatus)
      ? requestedStatus
      : null;
  const rows = await db()`
    SELECT pcr.*, u.email AS requested_by_email, u.name AS requested_by_name,
           d.email AS decided_by_email, d.name AS decided_by_name
      FROM policy_change_requests pcr
      LEFT JOIN users u ON u.id = pcr.requested_by
      LEFT JOIN users d ON d.id = pcr.decided_by
     WHERE pcr.org_id = ${s.org.id}
       AND pcr.environment_id = ${environment.id}
       AND (${status}::text IS NULL OR pcr.status = ${status})
     ORDER BY pcr.created_at DESC
     LIMIT 50
  `;
  return c.json({ items: rows.map((row) => policyChangeView(row as PolicyChangeRow)) });
});

routes.post("/v1/policy-changes", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const body = z
    .object({
      policy: z.unknown(),
      note: z.string().max(1000).optional(),
      activateAt: z.string().datetime().optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid policy change request");
  const proposed = validatePolicyDocument(body.data.policy);
  if (!proposed) return fail(c, 400, "invalid_request", "Invalid policy document");
  let current: PolicyDocument | null = null;
  try {
    const result = (await broker.getPolicy(environment, proposed.id)) as { policy?: PolicyDocument };
    current = result.policy ? validatePolicyDocument(result.policy) : null;
  } catch (error) {
    if (!(error instanceof broker.BrokerError && error.status === 404)) {
      if (error instanceof broker.BrokerError) {
        return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
      }
      throw error;
    }
  }
  const rows = await db()`
    SELECT action_id, agent_id, tool, decision, outcome_status, policy_id, policy_version, created_at
      FROM actions
     WHERE org_id = ${s.org.id} AND environment_id = ${environment.id}
     ORDER BY created_at DESC
     LIMIT 500
  `;
  const actions: ActionImpactRow[] = rows.map((row) => ({
    actionId: String(row.action_id),
    agentId: String(row.agent_id),
    tool: String(row.tool),
    decision: String(row.decision),
    outcomeStatus: row.outcome_status ? String(row.outcome_status) : null,
    policyId: row.policy_id ? String(row.policy_id) : null,
    policyVersion: row.policy_version === null || row.policy_version === undefined ? null : Number(row.policy_version),
    createdAt: new Date(row.created_at as string).toISOString(),
  }));
  const diff = diffPolicies(current, proposed);
  const impact = buildPolicyImpact(proposed, current, actions);
  const summary = {
    diff,
    impact: {
      totalActions: impact.totalActions,
      matched: impact.matched,
      unmatched: impact.unmatched,
      newlyGoverned: impact.newlyGoverned,
      droppedFromScope: impact.droppedFromScope,
      wouldBlockUncovered: impact.wouldBlockUncovered,
      mayAllowPreviouslyDenied: impact.mayAllowPreviouslyDenied,
      approvalGated: impact.approvalGated,
    },
  };
  const id = uuid();
  await db()`
    INSERT INTO policy_change_requests
      (id, org_id, environment_id, policy_id, policy_version, proposed_policy, previous_policy,
       summary, note, requested_by, activate_at)
    VALUES
      (${id}, ${s.org.id}, ${environment.id}, ${proposed.id}, ${proposed.version},
       ${db().json(proposed as never)}, ${current ? db().json(current as never) : null},
       ${db().json(summary as never)}, ${body.data.note ?? null}, ${s.user.id},
       ${body.data.activateAt ?? null})
  `;
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "policy.change_requested",
    target: id,
    details: { environmentId: environment.id, policyId: proposed.id, version: proposed.version },
  });
  void emitWebhook(s.org.id, "policy.change_requested", {
    changeId: id,
    policyId: proposed.id,
    version: proposed.version,
    environmentId: environment.id,
  });
  const created = await loadPolicyChange(s.org.id, id, environment.id);
  return c.json(policyChangeView(created!), 201);
});

routes.post("/v1/policy-changes/:id/approve", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const body = z
    .object({ note: z.string().max(1000).optional(), activateAt: z.string().datetime().optional() })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid approval request");
  const requestedEnv = c.req.query("environmentId");
  if (requestedEnv && !UUID_RE.test(requestedEnv)) return fail(c, 404, "not_found", "Policy change request not found");
  const rows = UUID_RE.test(c.req.param("id"))
    ? await db()`
        SELECT pcr.*, u.email AS requested_by_email, u.name AS requested_by_name,
               d.email AS decided_by_email, d.name AS decided_by_name
          FROM policy_change_requests pcr
          LEFT JOIN users u ON u.id = pcr.requested_by
          LEFT JOIN users d ON d.id = pcr.decided_by
         WHERE pcr.id = ${c.req.param("id")} AND pcr.org_id = ${s.org.id}
           AND (${requestedEnv ?? null}::uuid IS NULL OR pcr.environment_id = ${requestedEnv ?? null}::uuid)
         LIMIT 1
      `
    : [];
  const row = rows[0] as PolicyChangeRow | undefined;
  if (!row) return fail(c, 404, "not_found", "Policy change request not found");
  if (row.status !== "pending") return fail(c, 409, "conflict", `Policy change is already ${row.status}`);
  if (row.requested_by && String(row.requested_by) === s.user.id) {
    return fail(c, 403, "forbidden", "A different owner or admin must approve this policy change");
  }
  const environment = await getEnvironment(s.org.id, String(row.environment_id));
  if (!environment) return fail(c, 404, "not_found", "Environment not found");
  const activateAt = body.data.activateAt ?? (row.activate_at ? new Date(row.activate_at as string).toISOString() : null);
  const scheduled = Boolean(activateAt && new Date(activateAt).getTime() > Date.now() + 1000);
  const claimed = await db()`
    UPDATE policy_change_requests
       SET status = ${scheduled ? "scheduled" : "approved"}, decided_by = ${s.user.id}, decided_at = now(),
           decision_note = ${body.data.note ?? null}, activate_at = ${activateAt}
     WHERE id = ${row.id as string} AND org_id = ${s.org.id} AND status = 'pending'
     RETURNING id
  `;
  if (!claimed[0]) return fail(c, 409, "conflict", "Policy change was already decided");
  if (!scheduled) {
    try {
      await broker.putPolicy(environment, String(row.policy_id), row.proposed_policy);
    } catch (error) {
      await db()`
        UPDATE policy_change_requests
           SET status = 'pending', decided_by = NULL, decided_at = NULL, decision_note = NULL
         WHERE id = ${row.id as string} AND org_id = ${s.org.id} AND status = 'approved'
      `.catch(() => {});
      if (error instanceof broker.BrokerError) {
        return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
      }
      throw error;
    }
  }
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: scheduled ? "policy.change_scheduled" : "policy.change_approved",
    target: String(row.id),
    details: { environmentId: String(row.environment_id), policyId: String(row.policy_id), version: Number(row.policy_version), activateAt },
  });
  if (!scheduled) {
    void emitWebhook(s.org.id, "policy.upserted", {
      policyId: String(row.policy_id),
      environmentId: String(row.environment_id),
      version: Number(row.policy_version),
    });
  }
  void emitWebhook(s.org.id, "policy.change_approved", {
    changeId: String(row.id),
    policyId: String(row.policy_id),
    environmentId: String(row.environment_id),
    scheduled,
  });
  const updated = await loadPolicyChange(s.org.id, String(row.id), String(row.environment_id));
  return c.json({ ...policyChangeView(updated!), applied: true });
});

routes.post("/v1/policy-changes/:id/reject", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const body = z.object({ note: z.string().max(1000).optional() }).safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid rejection request");
  const requestedEnv = c.req.query("environmentId");
  if (requestedEnv && !UUID_RE.test(requestedEnv)) return fail(c, 404, "not_found", "Policy change request not found");
  const rows = UUID_RE.test(c.req.param("id"))
    ? await db()`
        SELECT pcr.*, u.email AS requested_by_email, u.name AS requested_by_name,
               d.email AS decided_by_email, d.name AS decided_by_name
          FROM policy_change_requests pcr
          LEFT JOIN users u ON u.id = pcr.requested_by
          LEFT JOIN users d ON d.id = pcr.decided_by
         WHERE pcr.id = ${c.req.param("id")} AND pcr.org_id = ${s.org.id}
           AND (${requestedEnv ?? null}::uuid IS NULL OR pcr.environment_id = ${requestedEnv ?? null}::uuid)
         LIMIT 1
      `
    : [];
  const row = rows[0] as PolicyChangeRow | undefined;
  if (!row) return fail(c, 404, "not_found", "Policy change request not found");
  if (row.status !== "pending") return fail(c, 409, "conflict", `Policy change is already ${row.status}`);
  const rejectedRows = await db()`
    UPDATE policy_change_requests
       SET status = 'rejected', decided_by = ${s.user.id}, decided_at = now(),
           decision_note = ${body.data.note ?? null}
     WHERE id = ${row.id as string} AND org_id = ${s.org.id} AND status = 'pending'
     RETURNING id
  `;
  if (!rejectedRows[0]) return fail(c, 409, "conflict", "Policy change was already decided");
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "policy.change_rejected",
    target: String(row.id),
    details: { environmentId: String(row.environment_id), policyId: String(row.policy_id) },
  });
  void emitWebhook(s.org.id, "policy.change_rejected", {
    changeId: String(row.id),
    policyId: String(row.policy_id),
    environmentId: String(row.environment_id),
  });
  const updated = await loadPolicyChange(s.org.id, String(row.id), String(row.environment_id));
  return c.json(policyChangeView(updated!));
});

routes.post("/v1/policy-changes/:id/cancel", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const requestedEnv = c.req.query("environmentId");
  if (requestedEnv && !UUID_RE.test(requestedEnv)) return fail(c, 404, "not_found", "Policy change request not found");
  const rows = UUID_RE.test(c.req.param("id"))
    ? await db()`
        SELECT pcr.*, u.email AS requested_by_email, u.name AS requested_by_name,
               d.email AS decided_by_email, d.name AS decided_by_name
          FROM policy_change_requests pcr
          LEFT JOIN users u ON u.id = pcr.requested_by
          LEFT JOIN users d ON d.id = pcr.decided_by
         WHERE pcr.id = ${c.req.param("id")} AND pcr.org_id = ${s.org.id}
           AND (${requestedEnv ?? null}::uuid IS NULL OR pcr.environment_id = ${requestedEnv ?? null}::uuid)
         LIMIT 1
      `
    : [];
  const row = rows[0] as PolicyChangeRow | undefined;
  if (!row) return fail(c, 404, "not_found", "Policy change request not found");
  if (row.status !== "pending") return fail(c, 409, "conflict", `Policy change is already ${row.status}`);
  await db()`
    UPDATE policy_change_requests
       SET status = 'cancelled', decided_by = ${s.user.id}, decided_at = now()
     WHERE id = ${row.id as string} AND org_id = ${s.org.id} AND status = 'pending'
  `;
  const updated = await loadPolicyChange(s.org.id, String(row.id), String(row.environment_id));
  return c.json(policyChangeView(updated!));
});

routes.post("/v1/policies/:id/rollback", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const rows = await db()`
    SELECT id, previous_policy, policy_version, decided_at
      FROM policy_change_requests
     WHERE org_id = ${s.org.id}
       AND environment_id = ${environment.id}
       AND policy_id = ${c.req.param("id")}
       AND status = 'approved'
       AND previous_policy IS NOT NULL
     ORDER BY decided_at DESC NULLS LAST, created_at DESC
     LIMIT 1
  `;
  const previous = rows[0] as Record<string, any> | undefined;
  if (!previous?.previous_policy) {
    return fail(c, 404, "not_found", "No previous policy version is available to roll back to");
  }
  try {
    const result = await broker.putPolicy(environment, c.req.param("id"), previous.previous_policy);
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "policy.rolled_back",
      target: c.req.param("id"),
      details: { environmentId: environment.id, fromChangeId: previous.id, previousVersion: Number(previous.policy_version) - 1 },
    });
    void emitWebhook(s.org.id, "policy.upserted", {
      policyId: c.req.param("id"),
      environmentId: environment.id,
      rolledBack: true,
    });
    return c.json({ status: "ok", policy: previous.previous_policy, broker: result });
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

routes.get("/v1/policy-drift", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  let policies: Array<Record<string, any>> = [];
  try {
    const response = (await broker.listPolicies(environment)) as { items?: Array<Record<string, any>> };
    policies = Array.isArray(response.items) ? response.items : [];
  } catch {
    return c.json({ items: [] });
  }
  const shadow = policies.filter((policy) => policy.mode === "monitor" || policy.mode === "recommend");
  if (!shadow.length) return c.json({ items: [] });
  const ids = shadow.map((policy) => String(policy.id));
  const rows = await db()`
    SELECT action_id, agent_id, tool, decision, outcome_status, policy_id, created_at,
           payload->'authorization'->'authorization'->>'anomalyScore' AS anomaly_score
      FROM actions
     WHERE org_id = ${s.org.id}
       AND environment_id = ${environment.id}
       AND policy_id = ANY(${db().array(ids)})
     ORDER BY created_at DESC
     LIMIT 1000
  `;
  const violations = rows.filter((row) => Number(row.anomaly_score ?? 0) > 0);
  const items = shadow.map((policy) => {
    const id = String(policy.id);
    const policyActions = rows.filter((row) => String(row.policy_id) === id);
    const policyViolations = violations.filter((row) => String(row.policy_id) === id);
    return {
      policyId: id,
      name: String(policy.name ?? id),
      mode: String(policy.mode ?? "monitor"),
      version: Number(policy.version ?? 0),
      totalActions: policyActions.length,
      violations: policyViolations.length,
      violationRate: policyActions.length ? policyViolations.length / policyActions.length : 0,
      recentViolations: policyViolations.slice(0, 10).map((row) => ({
        actionId: String(row.action_id),
        agentId: String(row.agent_id),
        tool: String(row.tool),
        decision: String(row.decision),
        outcomeStatus: row.outcome_status ? String(row.outcome_status) : null,
        createdAt: new Date(row.created_at as string).toISOString(),
      })),
    };
  });
  return c.json({ items });
});

// ── Reviews ────────────────────────────────────────────────────────────────

routes.post("/v1/actions/:actionId/review", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const body = z
    .object({ reason: z.string().max(512).optional() })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid review request");
  const rows = await db()`
    SELECT action_id, environment_id, agent_id, tool, decision, outcome_status
      FROM actions WHERE action_id = ${c.req.param("actionId")} AND org_id = ${s.org.id}
  `;
  const action = rows[0];
  if (!action) return fail(c, 404, "not_found", "Action not found");
  const id = uuid();
  try {
    await db()`
      INSERT INTO action_reviews (id, org_id, environment_id, action_id, reason, requested_by)
      VALUES (${id}, ${s.org.id}, ${action.environment_id as string}, ${action.action_id as string}, ${body.data.reason ?? null}, ${s.user.id})
    `;
  } catch (error) {
    if (typeof error === "object" && error && "code" in error && error.code === "23505") {
      return fail(c, 409, "conflict", "This action is already in the review queue");
    }
    throw error;
  }
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "action.review_requested",
    target: action.action_id as string,
    details: { reason: body.data.reason ?? null },
  });
  return c.json({ id, actionId: action.action_id, status: "pending" }, 201);
});

routes.get("/v1/reviews", async (c) => {
  const s = session(c);
  const status = c.req.query("status") ?? "pending";
  if (!["pending", "approved", "rejected", "all"].includes(status)) {
    return fail(c, 400, "invalid_request", "Invalid review status");
  }
  const rows = await db()`
    SELECT r.id, r.action_id, r.status, r.reason, r.resolution_note, r.created_at, r.resolved_at,
           a.agent_id, a.principal_id, a.tool, a.decision, a.outcome_status, a.created_at AS action_created_at
      FROM action_reviews r JOIN actions a ON a.action_id = r.action_id
     WHERE r.org_id = ${s.org.id}
       AND (${status} = 'all' OR r.status = ${status})
     ORDER BY r.created_at DESC LIMIT 100
  `;
  return c.json({ items: rows });
});

routes.post("/v1/reviews/:id/decision", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const body = z
    .object({
      decision: z.enum(["approve", "reject"]),
      note: z.string().max(512).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "decision must be approve or reject");
  const rows = await db()`
    UPDATE action_reviews
       SET status = ${body.data.decision === "approve" ? "approved" : "rejected"},
           resolution_note = ${body.data.note ?? null},
           resolved_by = ${s.user.id},
           resolved_at = now()
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id} AND status = 'pending'
    RETURNING id, action_id, status, resolved_at
  `;
  if (!rows[0]) return fail(c, 404, "not_found", "Pending review not found");
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: `action.review_${body.data.decision === "approve" ? "approved" : "rejected"}`,
    target: rows[0].action_id as string,
    details: { reviewId: rows[0].id, note: body.data.note ?? null },
  });
  return c.json(rows[0]);
});

// ── Human approval gate ────────────────────────────────────────────────────
//
// A policy may hold an action for an authenticated human. Unlike the post-hoc review
// queue above, nothing is executed until the hold is decided, and the approver identity is
// taken from the verified session — never from the request body.

const approvalStatuses = ["pending", "approved", "rejected", "expired", "all"];

routes.get("/v1/approval-settings", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "No environment");
  return c.json(await getApprovalSettings(s.org.id, environment.id));
});

routes.put("/v1/approval-settings", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "No environment");
  const body = z
    .object({
      enabled: z.boolean(),
      reminderMinutes: z.number().int().min(1).max(1440),
      escalateMinutes: z.number().int().min(1).max(1440),
      notifyOnRequest: z.boolean(),
      escalationRecipients: z.array(z.string().email()).max(20),
      approvalQuorum: z.number().int().min(1).max(10).optional(),
      slackWebhookUrl: z.string().max(2048).optional(),
      teamsWebhookUrl: z.string().max(2048).optional(),
      riskStepUpEnabled: z.boolean().optional(),
      stepUpRiskLevel: z.enum(["medium", "high", "critical"]).optional(),
      stepUpAmountThreshold: z.number().positive().nullable().optional(),
      stepUpNewTool: z.boolean().optional(),
      stepUpVelocityThreshold: z.number().int().min(1).max(10_000).nullable().optional(),
    })
    .refine((value) => value.escalateMinutes >= value.reminderMinutes, {
      message: "escalateMinutes must be greater than or equal to reminderMinutes",
    })
    .safeParse(await requestBody(c));
  if (!body.success) {
    return fail(
      c,
      400,
      "invalid_request",
      body.error.issues[0]?.message ?? "Invalid approval escalation settings",
    );
  }
  const current = await getApprovalSettings(s.org.id, environment.id);
  try {
    const saved = await saveApprovalSettings(
      s.org.id,
      environment.id,
      {
        enabled: body.data.enabled,
        reminderMinutes: body.data.reminderMinutes,
        escalateMinutes: body.data.escalateMinutes,
        notifyOnRequest: body.data.notifyOnRequest,
        escalationRecipients: body.data.escalationRecipients,
        approvalQuorum: body.data.approvalQuorum ?? current.approvalQuorum ?? 1,
        slackWebhookConfigured: current.slackWebhookConfigured,
        teamsWebhookConfigured: current.teamsWebhookConfigured,
        riskStepUpEnabled: body.data.riskStepUpEnabled ?? current.riskStepUpEnabled,
        stepUpRiskLevel: body.data.stepUpRiskLevel ?? current.stepUpRiskLevel,
        stepUpAmountThreshold:
          body.data.stepUpAmountThreshold === undefined
            ? current.stepUpAmountThreshold
            : body.data.stepUpAmountThreshold,
        stepUpNewTool: body.data.stepUpNewTool ?? current.stepUpNewTool,
        stepUpVelocityThreshold:
          body.data.stepUpVelocityThreshold === undefined
            ? current.stepUpVelocityThreshold
            : body.data.stepUpVelocityThreshold,
        slackWebhookUrl: body.data.slackWebhookUrl,
        teamsWebhookUrl: body.data.teamsWebhookUrl,
      },
      s.user.id,
    );
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "approval.settings_updated",
      target: environment.id,
      details: {
        enabled: saved.enabled,
        reminderMinutes: saved.reminderMinutes,
        escalateMinutes: saved.escalateMinutes,
        recipientCount: saved.escalationRecipients.length,
        approvalQuorum: saved.approvalQuorum,
        riskStepUpEnabled: saved.riskStepUpEnabled,
      },
    });
    return c.json(saved);
  } catch (error) {
    return fail(
      c,
      400,
      "invalid_request",
      error instanceof Error ? error.message : "Invalid approval settings",
    );
  }
});

routes.get("/v1/approval-events", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  return c.json({ items: await listApprovalEvents(s.org.id, environment.id) });
});

routes.post("/v1/approvals/run-escalation", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "No environment");
  const result = await runApprovalEscalations({
    orgId: s.org.id,
    environmentId: environment.id,
  });
  return c.json(result);
});

routes.get("/v1/approvals", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "No environment");
  const status = c.req.query("status") ?? "pending";
  if (!approvalStatuses.includes(status)) {
    return fail(c, 400, "invalid_request", "status must be pending, approved, rejected, expired, or all");
  }
  try {
    return c.json(await broker.listApprovals(environment, status));
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(
        error.body ?? { error: { code: "broker_error", message: error.message } },
        error.status as 400,
      );
    }
    throw error;
  }
});

routes.post("/v1/approvals/:actionId", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "No environment");
  const body = z
    .object({
      decision: z.enum(["approve", "reject"]),
      note: z.string().max(512).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) {
    return fail(c, 400, "invalid_request", "decision must be approve or reject");
  }
  const actionId = c.req.param("actionId");
  try {
    const outcome = await decideApprovalForUser({
      orgId: s.org.id,
      environment,
      actionId,
      decision: body.data.decision,
      note: body.data.note,
      actor: {
        userId: s.user.id,
        approverId: s.user.oidc_subject ?? s.user.id,
        method: "oidc-session",
      },
    });
    if (outcome.kind === "pending_quorum") {
      return c.json(
        {
          actionId: outcome.actionId,
          status: "pending_quorum",
          approvals: outcome.approvals,
          required: outcome.required,
        },
        202,
      );
    }
    return c.json(outcome.result);
  } catch (error) {
    if (error instanceof ApprovalDecisionError) {
      return fail(c, error.status, error.code, error.message);
    }
    if (error instanceof broker.BrokerError) {
      return c.json(
        error.body ?? { error: { code: "broker_error", message: error.message } },
        error.status as 400,
      );
    }
    throw error;
  }
});

// ── Provider attestations ──────────────────────────────────────────────────
//
// A provider-attested outcome is signed by the provider, not by us. The webhook secret is
// held by the broker and never returned; the control plane only ever sees the endpoint id
// and the one-time public URL.

const attestationProviders = ["stripe"] as const;

routes.get("/v1/attestation-endpoints", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  try {
    return c.json(await broker.listAttestationEndpoints(environment));
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(
        error.body ?? { error: { code: "broker_error", message: error.message } },
        error.status as 400,
      );
    }
    throw error;
  }
});

routes.post("/v1/attestation-endpoints", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const body = z
    .object({
      provider: z.enum(attestationProviders),
      // The provider's webhook signing secret. Stored encrypted by the broker and never
      // returned by any endpoint.
      secret: z.string().min(16).max(512),
      toleranceSeconds: z.number().int().min(30).max(86_400).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) {
    return fail(
      c,
      400,
      "invalid_request",
      "provider must be stripe, and secret must be 16-512 characters",
    );
  }
  try {
    const created = await broker.createAttestationEndpoint(environment, body.data);
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "attestation.endpoint_created",
      target: created.id,
      // Never the secret: only what identifies the endpoint.
      details: { provider: created.provider, environmentId: environment.id },
    });
    const base = (env.BROKER_PUBLIC_URL ?? env.BROKER_URL).replace(/\/$/, "");
    return c.json({
      id: created.id,
      provider: created.provider,
      // Shown once. Providers post to this URL; the token is not recoverable later.
      url: `${base}${created.path}`,
    });
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(
        error.body ?? { error: { code: "broker_error", message: error.message } },
        error.status as 400,
      );
    }
    throw error;
  }
});

routes.delete(
  "/v1/attestation-endpoints/:id",
  requireRole("owner", "admin"),
  async (c) => {
    const s = session(c);
    const environment = await currentEnvironment(c, s);
    if (!environment) return fail(c, 404, "not_found", "No environment");
    const id = c.req.param("id");
    try {
      const result = await broker.revokeAttestationEndpoint(environment, id);
      await audit({
        orgId: s.org.id,
        actorUserId: s.user.id,
        action: "attestation.endpoint_revoked",
        target: id,
        details: { environmentId: environment.id },
      });
      return c.json(result);
    } catch (error) {
      if (error instanceof broker.BrokerError) {
        return c.json(
          error.body ?? { error: { code: "broker_error", message: error.message } },
          error.status as 400,
        );
      }
      throw error;
    }
  },
);

routes.get("/v1/attestation-events", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  const limit = Number(c.req.query("limit") ?? 50);
  try {
    return c.json(
      await broker.listAttestationEvents(
        environment,
        Number.isFinite(limit) ? Math.min(Math.max(limit, 1), 200) : 50,
      ),
    );
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(
        error.body ?? { error: { code: "broker_error", message: error.message } },
        error.status as 400,
      );
    }
    throw error;
  }
});

// ── Authority transitions ──────────────────────────────────────────────────

routes.get("/v1/transitions", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [], verified: true });
  try {
    const result = await broker.keyEvents(environment);
    const items = Array.isArray(result.items)
      ? result.items.filter(
          (event: any) => event?.details?.transitionType,
        )
      : [];
    return c.json({ ...result, items });
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(
        error.body ?? { error: { code: "broker_error", message: error.message } },
        error.status as 400,
      );
    }
    throw error;
  }
});

routes.post("/v1/transitions", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const body = z
    .object({
      type: z.enum([
        "authority.stepped_up",
        "authority.narrowed",
        "authority.granted",
        "authority.delegated",
        "authority.changed",
      ]),
      target: z.string().min(1).max(256),
      reason: z.string().max(512).optional(),
      details: z.record(z.string(), z.unknown()).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid transition");
  try {
    const event = await broker.appendTransition(environment, body.data);
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: body.data.type,
      target: body.data.target,
      details: { environmentId: environment.id, reason: body.data.reason ?? null },
    });
    return c.json(event, 201);
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(
        error.body ?? { error: { code: "broker_error", message: error.message } },
        error.status as 400,
      );
    }
    throw error;
  }
});

// ── Evidence packs ─────────────────────────────────────────────────────────

routes.get("/v1/evidence/readiness", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const frameworks = c.req.query("frameworks")?.split(",").filter(Boolean);
  try {
    const filters = normalizeEvidenceFilters({
      frameworks,
      since: c.req.query("since"),
      until: c.req.query("until"),
      agentId: c.req.query("agentId"),
    });
    return c.json(await buildEvidenceSummary(s.org.name, environment, filters));
  } catch (error) {
    return fail(c, 400, "invalid_request", error instanceof Error ? error.message : "Invalid evidence scope");
  }
});

routes.get("/v1/evidence-packs", async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  const rows = await db()`
    SELECT id, environment_id, status, filters, summary, created_at, expires_at, share_expires_at
      FROM evidence_packs
     WHERE org_id = ${s.org.id} AND environment_id = ${environment.id}
     ORDER BY created_at DESC LIMIT 50
  `;
  return c.json({
    items: rows.map((row) => ({
      ...row,
      hasShare: Boolean(
        row.share_expires_at && new Date(row.share_expires_at as string) > new Date(),
      ),
      downloadUrl: `/v1/evidence-packs/${row.id}/download`,
      reportUrl: `/v1/evidence-packs/${row.id}/report`,
    })),
  });
});

routes.post("/v1/evidence-packs", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const id = uuid();
  let filters;
  let summary: EvidencePackSummary;
  try {
    filters = normalizeEvidenceFilters(await requestBody(c));
    if (filters.agentId) {
      return fail(c, 400, "invalid_request", "Agent-scoped packs are not supported; the signed archive is environment-wide");
    }
    summary = await buildEvidenceSummary(s.org.name, environment, filters, { plannedPack: true });
  } catch (error) {
    return fail(c, 400, "invalid_request", error instanceof Error ? error.message : "Invalid evidence scope");
  }
  try {
    const archive = await broker.exportTenantArchive(environment);
    const objectKey = await evidenceStorage().put(`${id}.tar.gz`, archive);
    await db()`
      INSERT INTO evidence_packs (id, org_id, environment_id, status, object_key, filters, summary, created_by)
      VALUES (${id}, ${s.org.id}, ${environment.id}, 'ready', ${objectKey}, ${db().json(filters as never)}, ${db().json(summary as never)}, ${s.user.id})
    `;
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "evidence_pack.created",
      target: id,
      details: {
        environmentId: environment.id,
        bytes: archive.byteLength,
        frameworks: filters.frameworks,
        since: filters.since,
        until: filters.until,
      },
    });
    void emitWebhook(s.org.id, "evidence_pack.created", {
      evidencePackId: id,
      environmentId: environment.id,
      bytes: archive.byteLength,
    });
    return c.json(
      {
        id,
        status: "ready",
        bytes: archive.byteLength,
        summary,
        downloadUrl: `/v1/evidence-packs/${id}/download`,
        reportUrl: `/v1/evidence-packs/${id}/report`,
      },
      201,
    );
  } catch (error) {
    console.error("evidence pack export failed", error);
    await db()`
      INSERT INTO evidence_packs (id, org_id, environment_id, status, filters, summary, created_by)
      VALUES (${id}, ${s.org.id}, ${environment.id}, 'failed', ${db().json(filters as never)}, ${db().json(summary as never)}, ${s.user.id})
    `;
    return fail(c, 502, "broker_error", "Could not export evidence");
  }
});

routes.get("/v1/evidence-packs/:id", async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT id, environment_id, status, filters, summary, created_at, expires_at, share_expires_at
      FROM evidence_packs
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
  `;
  const pack = rows[0];
  if (!pack) return fail(c, 404, "not_found", "Evidence pack not found");
  const summary = pack.summary as EvidencePackSummary;
  return c.json({
    ...pack,
    hasShare: Boolean(
      pack.share_expires_at && new Date(pack.share_expires_at as string) > new Date(),
    ),
    downloadUrl: `/v1/evidence-packs/${pack.id}/download`,
    reportUrl: `/v1/evidence-packs/${pack.id}/report`,
    reviewRoom:
      summary && summary.version === 1
        ? await evidenceReviewRoom(String(pack.id), summary, true)
        : null,
  });
});

routes.post("/v1/evidence-packs/:id/comments", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT id, org_id, environment_id, status FROM evidence_packs
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
  `;
  const pack = rows[0];
  if (!pack || pack.status !== "ready") return fail(c, 404, "not_found", "Evidence pack not found");
  const body = z
    .object({ body: z.string().trim().min(1).max(4000) })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "A comment body is required");
  const id = uuid();
  await db()`
    INSERT INTO evidence_pack_comments
      (id, pack_id, org_id, environment_id, author_kind, author_name, author_email, author_user_id, body)
    VALUES
      (${id}, ${pack.id}, ${pack.org_id}, ${pack.environment_id}, 'member',
       ${s.user.name ?? s.user.email}, ${s.user.email}, ${s.user.id}, ${body.data.body})
  `;
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "evidence_pack.commented",
    target: String(pack.id),
    details: { authorKind: "member" },
  });
  const commentRows = await db()`
    SELECT id, author_kind, author_name, author_email, body, created_at, resolved_at
      FROM evidence_pack_comments WHERE id = ${id}
  `;
  return c.json(reviewCommentView(commentRows[0] as Record<string, any>), 201);
});

routes.post("/v1/evidence-packs/:id/comments/:commentId/resolve", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const result = await db()`
    UPDATE evidence_pack_comments
       SET resolved_at = COALESCE(resolved_at, now()), resolved_by = COALESCE(resolved_by, ${s.user.id})
     WHERE id = ${c.req.param("commentId")} AND pack_id = ${c.req.param("id")} AND org_id = ${s.org.id}
     RETURNING id, author_kind, author_name, author_email, body, created_at, resolved_at
  `;
  if (!result[0]) return fail(c, 404, "not_found", "Comment not found");
  return c.json(reviewCommentView(result[0] as Record<string, any>));
});

routes.get("/v1/evidence-packs/:id/report", async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT id, summary, created_at, expires_at, status
      FROM evidence_packs
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
  `;
  const pack = rows[0];
  if (!pack || pack.status !== "ready") return fail(c, 404, "not_found", "Evidence pack not found");
  const summary = pack.summary as EvidencePackSummary;
  if (!summary || summary.version !== 1) {
    return fail(c, 409, "rebuild_required", "This pack predates reviewer reports; rebuild it");
  }
  const html = renderEvidenceReport(
    summary,
    {
      id: String(pack.id),
      createdAt: String(pack.created_at),
      expiresAt: pack.expires_at ? String(pack.expires_at) : null,
    },
    await evidenceReviewRoom(String(pack.id), summary, true),
  );
  return new Response(html, {
    status: 200,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "content-disposition": `attachment; filename="tessera-evidence-${pack.id}.html"`,
      "cache-control": "no-store",
    },
  });
});

routes.post("/v1/evidence-packs/:id/share", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const body = z
    .object({ expiresInDays: z.number().int().min(1).max(90).optional() })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "expiresInDays must be between 1 and 90");
  const rows = await db()`
    SELECT id, status FROM evidence_packs WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
  `;
  const pack = rows[0];
  if (!pack || pack.status !== "ready") return fail(c, 404, "not_found", "Evidence pack not found");
  const token = randomToken(32);
  const expiresAt = new Date(Date.now() + (body.data.expiresInDays ?? 30) * 86_400_000);
  await db()`
    UPDATE evidence_packs
       SET share_token_hash = ${sha256(token)}, share_expires_at = ${expiresAt.toISOString()}
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
  `;
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "evidence_pack.shared",
    target: c.req.param("id"),
    details: { expiresAt: expiresAt.toISOString() },
  });
  return c.json({
    url: `${env.PUBLIC_BASE_URL.replace(/\/$/, "")}/evidence/share/${token}`,
    expiresAt: expiresAt.toISOString(),
  });
});

routes.delete("/v1/evidence-packs/:id/share", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const result = await db()`
    UPDATE evidence_packs
       SET share_token_hash = NULL, share_expires_at = NULL
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
  `;
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "evidence_pack.share_revoked",
    target: c.req.param("id"),
    details: {},
  });
  return c.json({ revoked: result.count > 0 });
});

routes.get("/v1/evidence-packs/:id/download", async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT object_key, status FROM evidence_packs
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
  `;
  const pack = rows[0];
  if (!pack || pack.status !== "ready" || !pack.object_key) {
    return fail(c, 404, "not_found", "Evidence pack not found");
  }
  let file: Uint8Array;
  try {
    file = await evidenceStorage().get(pack.object_key as string);
  } catch {
    return fail(c, 404, "not_found", "Evidence pack not found");
  }
  return new Response(file, {
    status: 200,
    headers: {
      "content-type": "application/gzip",
      "content-disposition": `attachment; filename="tessera-evidence-${c.req.param("id")}.tar.gz"`,
      "cache-control": "no-store",
    },
  });
});

routes.get("/v1/evidence-schedule", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "No environment");
  return c.json(await getEvidenceSchedule(s.org.id, environment.id));
});

routes.put("/v1/evidence-schedule", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "No environment");
  const body = z
    .object({
      enabled: z.boolean(),
      cadence: z.enum(["daily", "weekly", "monthly"]),
      frameworks: z.array(z.enum(["soc2", "iso42001", "eu-ai-act", "nist-ai-rmf", "dora"])).min(1),
      sinceDays: z.number().int().min(1).max(3650),
      recipients: z.array(z.string().email()).max(20),
      slackWebhookUrl: z.string().max(2048).optional(),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", body.error.issues[0]?.message ?? "Invalid schedule");
  const saved = await saveEvidenceSchedule(s.org.id, environment.id, body.data, s.user.id);
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "evidence.schedule_updated",
    target: environment.id,
    details: { enabled: saved.enabled, cadence: saved.cadence, recipientCount: saved.recipients.length },
  });
  return c.json(saved);
});

routes.post("/v1/evidence-schedule/run", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "No environment");
  const result = await runDueEvidencePackSchedules({
    orgId: s.org.id,
    environmentId: environment.id,
    force: true,
  });
  return c.json(result);
});

routes.post("/v1/evidence-packs/:id/legal-hold", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const body = z.object({ legalHold: z.boolean() }).safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "legalHold must be a boolean");
  const rows = await db()`
    UPDATE evidence_packs
       SET legal_hold = ${body.data.legalHold}
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
     RETURNING id, legal_hold
  `;
  if (!rows[0]) return fail(c, 404, "not_found", "Evidence pack not found");
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: body.data.legalHold ? "evidence_pack.legal_hold_set" : "evidence_pack.legal_hold_cleared",
    target: c.req.param("id"),
    details: {},
  });
  return c.json({ id: rows[0].id, legalHold: rows[0].legal_hold });
});

routes.get("/v1/evidence-packs/:id/diff", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT id, environment_id, summary, created_at
      FROM evidence_packs
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
     LIMIT 1
  `;
  const current = rows[0] as Record<string, any> | undefined;
  if (!current) return fail(c, 404, "not_found", "Evidence pack not found");
  const currentSummary = current.summary as EvidencePackSummary;
  if (!currentSummary || currentSummary.version !== 1) {
    return fail(c, 409, "rebuild_required", "This pack predates reviewer reports; rebuild it");
  }
  const previousRows = await db()`
    SELECT id, summary, created_at
      FROM evidence_packs
     WHERE org_id = ${s.org.id}
       AND environment_id = ${current.environment_id as string}
       AND status = 'ready'
       AND created_at < ${current.created_at as string}
       AND id <> ${current.id as string}
     ORDER BY created_at DESC
     LIMIT 1
  `;
  const previous = previousRows[0] as Record<string, any> | undefined;
  const previousSummary = previous?.summary as EvidencePackSummary | undefined;
  return c.json(
    diffEvidenceSummaries(
      currentSummary,
      previousSummary && previousSummary.version === 1 ? previousSummary : null,
      previous ? { id: String(previous.id), createdAt: new Date(previous.created_at as string).toISOString() } : null,
    ),
  );
});

routes.get("/v1/policy-fixtures", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return c.json({ items: [] });
  const rows = await db()`
    SELECT id, name, policy_id, fixture, created_at, updated_at
      FROM policy_test_fixtures
     WHERE org_id = ${s.org.id} AND environment_id = ${environment.id}
     ORDER BY created_at DESC LIMIT 100
  `;
  return c.json({
    items: rows.map((row) => ({
      id: row.id,
      name: row.name,
      policyId: row.policy_id,
      fixture: row.fixture,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    })),
  });
});

routes.post("/v1/policy-fixtures", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "Create an environment first");
  const body = z
    .object({
      name: z.string().trim().min(1).max(160),
      policyId: z.string().trim().min(1).max(128),
      fixture: z.record(z.string(), z.unknown()),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "Invalid policy fixture");
  const calls = (body.data.fixture as { calls?: unknown }).calls;
  if (!Array.isArray(calls) || calls.length === 0) {
    return fail(c, 400, "invalid_request", "Fixture must include a non-empty calls array");
  }
  const id = uuid();
  await db()`
    INSERT INTO policy_test_fixtures (id, org_id, environment_id, name, policy_id, fixture, created_by)
    VALUES (${id}, ${s.org.id}, ${environment.id}, ${body.data.name}, ${body.data.policyId},
            ${db().json(body.data.fixture as never)}, ${s.user.id})
  `;
  await audit({ orgId: s.org.id, actorUserId: s.user.id, action: "policy.fixture_created", target: id, details: { policyId: body.data.policyId } });
  return c.json({ id, name: body.data.name, policyId: body.data.policyId, fixture: body.data.fixture }, 201);
});

routes.delete("/v1/policy-fixtures/:id", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const result = await db()`
    DELETE FROM policy_test_fixtures
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
     RETURNING id
  `;
  if (!result[0]) return fail(c, 404, "not_found", "Fixture not found");
  return c.json({ deleted: true });
});

routes.post("/v1/policy-fixtures/:id/run", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const environment = await currentEnvironment(c, s);
  if (!environment) return fail(c, 404, "not_found", "No environment");
  const rows = await db()`
    SELECT id, policy_id, fixture FROM policy_test_fixtures
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id} AND environment_id = ${environment.id}
     LIMIT 1
  `;
  const row = rows[0] as Record<string, any> | undefined;
  if (!row) return fail(c, 404, "not_found", "Fixture not found");
  const fixture = row.fixture as { policy?: unknown; calls?: Array<Record<string, unknown>> };
  let policy = fixture.policy;
  if (!policy) {
    try {
      const current = (await broker.getPolicy(environment, String(row.policy_id))) as { policy?: unknown };
      policy = current.policy;
    } catch (error) {
      if (error instanceof broker.BrokerError) {
        return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
      }
      throw error;
    }
  }
  try {
    const simulated = (await broker.simulatePolicy(
      environment,
      policy,
      (fixture.calls ?? []) as Array<{ tool: string; args?: unknown; agentId?: string; userId?: string }>,
    )) as { results?: Array<Record<string, any>> };
    const results = simulated.results ?? [];
    const resultsWithExpectations = results.map((result, index) => {
      const expect = ((fixture.calls ?? [])[index]?.expect ?? {}) as Record<string, unknown>;
      const failures: string[] = [];
      if (expect.decision && expect.decision !== result.decision) failures.push(`expected ${String(expect.decision)}, got ${String(result.decision)}`);
      if (typeof expect.wouldDeny === "boolean" && expect.wouldDeny !== Boolean(result.wouldDeny)) failures.push(`expected wouldDeny=${String(expect.wouldDeny)}`);
      if (typeof expect.requiresApproval === "boolean" && expect.requiresApproval !== Boolean(result.requiresApproval)) failures.push(`expected requiresApproval=${String(expect.requiresApproval)}`);
      return { ...result, passed: failures.length === 0, failures };
    });
    return c.json({
      passed: resultsWithExpectations.every((item) => item.passed),
      results: resultsWithExpectations,
    });
  } catch (error) {
    if (error instanceof broker.BrokerError) {
      return c.json(error.body ?? { error: { code: "broker_error", message: error.message } }, error.status as 400);
    }
    throw error;
  }
});

// ── Billing ────────────────────────────────────────────────────────────────

routes.get("/v1/billing", async (c) => {
  const s = session(c);
  const state = await getBillingState(s.org.id);
  if (s.role !== "owner" && s.role !== "admin") {
    return c.json({ ...state, customerId: null, subscriptionId: null });
  }
  return c.json(state);
});

routes.post("/v1/billing/checkout", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const body = z
    .object({ plan: z.enum(["team", "growth"]) })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "plan must be team or growth");
  const client = getStripe();
  const price = priceForPlan(body.data.plan);
  if (!client || !price) {
    return fail(c, 503, "not_configured", "Stripe billing is not configured");
  }
  const billing = await getBillingState(s.org.id);
  let customerId = billing.customerId;
  if (!customerId) {
    const customer = await client.customers.create({
      email: s.user.email,
      name: s.org.name,
      metadata: { orgId: s.org.id },
    });
    customerId = customer.id;
    await setStripeCustomer(s.org.id, customerId);
  }
  if (!customerId) return fail(c, 500, "internal_error", "Could not create billing customer");
  const base = env.PUBLIC_BASE_URL.replace(/\/$/, "");
  const checkoutSession = await client.checkout.sessions.create({
    mode: "subscription",
    customer: customerId,
    line_items: [{ price, quantity: 1 }],
    success_url: `${base}/settings?billing=success`,
    cancel_url: `${base}/settings?billing=cancelled`,
    client_reference_id: s.org.id,
    metadata: { orgId: s.org.id, plan: body.data.plan },
    subscription_data: { metadata: { orgId: s.org.id, plan: body.data.plan } },
    allow_promotion_codes: true,
  });
  return c.json({ url: checkoutSession.url });
});

routes.post("/v1/billing/portal", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const client = getStripe();
  if (!client) return fail(c, 503, "not_configured", "Stripe billing is not configured");
  const billing = await getBillingState(s.org.id);
  if (!billing.customerId) return fail(c, 404, "not_found", "No billing customer yet");
  const portalSession = await client.billingPortal.sessions.create({
    customer: billing.customerId,
    return_url: env.STRIPE_PORTAL_RETURN_URL ?? `${env.PUBLIC_BASE_URL.replace(/\/$/, "")}/settings`,
  });
  return c.json({ url: portalSession.url });
});

// ── Webhooks ───────────────────────────────────────────────────────────────

routes.get("/v1/webhooks", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT id, url, events, active, created_at
      FROM webhook_endpoints WHERE org_id = ${s.org.id}
     ORDER BY created_at DESC
  `;
  return c.json({ items: rows });
});

routes.post("/v1/webhooks", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const body = z
    .object({
      url: z.string().url(),
      events: z.array(z.string()).default([]),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "A valid webhook URL is required");
  try {
    const created = await createWebhookEndpoint({
      orgId: s.org.id,
      url: body.data.url,
      events: body.data.events,
    });
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "webhook.created",
      target: created.id,
      details: { urlHost: redactWebhookUrl(body.data.url), events: body.data.events },
    });
    return c.json(
      {
        id: created.id,
        url: body.data.url,
        events: body.data.events.length ? body.data.events : ["*"],
        secret: created.secret,
        notice: "Store this signing secret now; it will not be shown again.",
      },
      201,
    );
  } catch (error) {
    return fail(c, 400, "invalid_request", error instanceof Error ? error.message : String(error));
  }
});

routes.delete("/v1/webhooks/:id", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const result = await db()`
    DELETE FROM webhook_endpoints WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id}
  `;
  if (result.count > 0) {
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "webhook.deleted",
      target: c.req.param("id"),
      details: {},
    });
  }
  return c.json({ deleted: result.count > 0 });
});

routes.get("/v1/webhook-deliveries", requireRole("owner", "admin"), async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT id, endpoint_id, event, status, attempts, last_error, created_at, delivered_at
      FROM webhook_deliveries WHERE org_id = ${s.org.id}
     ORDER BY created_at DESC LIMIT 100
  `;
  return c.json({ items: rows });
});

routes.get("/v1/webhook-events", (c) => c.json({ events: WEBHOOK_EVENTS }));

// ── Verification links ─────────────────────────────────────────────────────

routes.get("/v1/verification-links", async (c) => {
  const s = session(c);
  const rows = await db()`
    SELECT vl.id, vl.action_id, vl.expires_at, vl.created_at, vl.view_count, vl.revoked_at
      FROM verification_links vl
     WHERE vl.org_id = ${s.org.id}
     ORDER BY vl.created_at DESC LIMIT 100
  `;
  return c.json({ items: rows });
});

routes.post("/v1/verification-links", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const body = z
    .object({
      actionId: z.string().min(1),
      expiresInDays: z.coerce.number().int().min(1).max(365).default(30),
    })
    .safeParse(await requestBody(c));
  if (!body.success) return fail(c, 400, "invalid_request", "actionId is required");
  const action = await db()`
    SELECT action_id, environment_id FROM actions
     WHERE action_id = ${body.data.actionId} AND org_id = ${s.org.id}
  `;
  if (!action[0]) return fail(c, 404, "not_found", "Action not found");
  const token = randomToken(32);
  const id = uuid();
  const expiresAt = new Date(Date.now() + body.data.expiresInDays * 86_400_000).toISOString();
  await db()`
    INSERT INTO verification_links (id, org_id, environment_id, action_id, token_hash, expires_at, created_by)
    VALUES (${id}, ${s.org.id}, ${action[0].environment_id as string}, ${body.data.actionId}, ${sha256(token)}, ${expiresAt}, ${s.user.id})
  `;
  await audit({
    orgId: s.org.id,
    actorUserId: s.user.id,
    action: "verification_link.created",
    target: id,
    details: { actionId: body.data.actionId, expiresAt },
  });
  void emitWebhook(s.org.id, "verification_link.created", {
    verificationLinkId: id,
    actionId: body.data.actionId,
    expiresAt,
  });
  return c.json(
    {
      id,
      actionId: body.data.actionId,
      expiresAt,
      url: `${verifyBaseUrl}/verify/${token}`,
    },
    201,
  );
});

routes.delete("/v1/verification-links/:id", requireRole("owner", "admin", "member"), async (c) => {
  const s = session(c);
  const result = await db()`
    UPDATE verification_links SET revoked_at = now()
     WHERE id = ${c.req.param("id")} AND org_id = ${s.org.id} AND revoked_at IS NULL
  `;
  if (result.count > 0) {
    await audit({
      orgId: s.org.id,
      actorUserId: s.user.id,
      action: "verification_link.revoked",
      target: c.req.param("id"),
      details: {},
    });
  }
  return c.json({ revoked: result.count > 0 });
});

// ── Helpers ────────────────────────────────────────────────────────────────

function actionSummary(row: Record<string, any>) {
  return {
    actionId: row.action_id,
    environmentId: row.environment_id,
    agentId: row.agent_id,
    principalId: row.principal_id,
    tool: row.tool,
    decision: row.decision,
    outcomeStatus: row.outcome_status,
    policyId: row.policy_id,
    policyVersion: row.policy_version,
    policyHash: row.policy_hash,
    credentialIssuer: row.credential_issuer,
    credentialThumbprint: row.credential_thumbprint,
    receiptId: row.receipt_id,
    createdAt: row.created_at,
    completedAt: row.completed_at,
    verified: row.verified,
  };
}
