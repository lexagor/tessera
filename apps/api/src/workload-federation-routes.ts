import { Hono } from "hono";
import { z } from "zod";

import { audit } from "./audit.js";
import type { AppEnv } from "./auth.js";
import { clientIp } from "./client-ip.js";
import { randomToken, sha256, uuid } from "./crypto.js";
import { db, withAdminContext } from "./db.js";
import { rateLimit } from "./rate-limit.js";
import { emitWebhook } from "./webhooks.js";
import {
  decodeWorkloadTokenUnverified,
  verifyWorkloadJwt,
} from "./workload-federation.js";

export const workloadFederationRoutes = new Hono<AppEnv>();

workloadFederationRoutes.use("*", async (_c, next) => withAdminContext(next));

const exchangeRateLimit = rateLimit({
  name: "workload-exchange",
  limit: 60,
  key: (c) => `workload-exchange:${clientIp(c)}`,
});
workloadFederationRoutes.use("/v1/workload-identities/exchange", exchangeRateLimit);

workloadFederationRoutes.post("/v1/workload-identities/exchange", async (c) => {
  const body = z
    .object({
      token: z.string().min(10).max(16_384),
      identityId: z.string().uuid().optional(),
      orgSlug: z.string().trim().min(1).max(128).optional(),
    })
    .safeParse(await c.req.json().catch(() => ({})));
  if (!body.success) {
    return c.json({ error: { code: "invalid_request", message: "token is required" } }, 400);
  }
  const decoded = decodeWorkloadTokenUnverified(body.data.token);
  const issuer = decoded?.claims.iss;
  const subject = decoded?.claims.sub;
  if (typeof issuer !== "string" || typeof subject !== "string" || !issuer || !subject) {
    return c.json({ error: { code: "invalid_token", message: "Workload token is not a valid JWT" } }, 400);
  }
  const rows = await db()`
    SELECT wi.id, wi.org_id, wi.environment_id, wi.agent_id, wi.name, wi.issuer, wi.subject,
           wi.kind, wi.jwks_url, wi.audience, wi.token_ttl_seconds, wi.expires_at,
           e.broker_tenant, o.slug AS org_slug
      FROM workload_identities wi
      JOIN environments e ON e.id = wi.environment_id
      JOIN orgs o ON o.id = wi.org_id
     WHERE wi.issuer = ${issuer}
       AND wi.subject = ${subject}
       AND wi.revoked_at IS NULL
       AND (wi.expires_at IS NULL OR wi.expires_at > now())
       AND (${body.data.identityId ?? null}::uuid IS NULL OR wi.id = ${body.data.identityId ?? null}::uuid)
       AND (${body.data.orgSlug ?? null}::text IS NULL OR o.slug = ${body.data.orgSlug ?? null}::text)
     ORDER BY wi.created_at DESC
     LIMIT 3
  `;
  if (rows.length === 0) {
    return c.json(
      { error: { code: "unauthorized", message: "No active workload identity matches this token" } },
      401,
    );
  }
  if (rows.length > 1) {
    return c.json(
      {
        error: {
          code: "ambiguous_identity",
          message: "Multiple workload identities match this token; supply identityId or orgSlug",
        },
      },
      409,
    );
  }
  const identity = rows[0] as Record<string, any>;
  let verified;
  try {
    verified = await verifyWorkloadJwt({
      token: body.data.token,
      issuer: String(identity.issuer),
      jwksUrl: identity.jwks_url ? String(identity.jwks_url) : null,
      audience: identity.audience ? String(identity.audience) : null,
    });
  } catch (error) {
    return c.json(
      {
        error: {
          code: "invalid_token",
          message: error instanceof Error ? error.message : "Workload token verification failed",
        },
      },
      401,
    );
  }
  const configuredTtl = Number(identity.token_ttl_seconds ?? 3600);
  let ttlSeconds = Number.isFinite(configuredTtl) ? Math.min(86_400, Math.max(60, configuredTtl)) : 3600;
  if (identity.expires_at) {
    const remaining = Math.floor((new Date(identity.expires_at as string).getTime() - Date.now()) / 1000);
    if (remaining <= 0) {
      return c.json({ error: { code: "unauthorized", message: "Workload identity is expired" } }, 401);
    }
    ttlSeconds = Math.min(ttlSeconds, remaining);
  }
  const token = `wt_${randomToken(32)}`;
  const tokenId = uuid();
  const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();
  await db()`
    DELETE FROM workload_identity_tokens
     WHERE identity_id = ${identity.id as string}
       AND (expires_at < now() OR revoked_at IS NOT NULL)
  `;
  await db()`
    INSERT INTO workload_identity_tokens (id, org_id, identity_id, token_hash, expires_at)
    VALUES (${tokenId}, ${identity.org_id as string}, ${identity.id as string}, ${sha256(token)}, ${expiresAt})
  `;
  await audit({
    orgId: String(identity.org_id),
    actorType: "workload",
    action: "workload_identity.exchanged",
    target: String(identity.id),
    details: {
      environmentId: String(identity.environment_id),
      agentId: String(identity.agent_id),
      issuer: verified.issuer,
      subject: verified.subject,
      kind: String(identity.kind ?? "token"),
      expiresAt,
    },
  });
  void emitWebhook(String(identity.org_id), "workload_identity.exchanged", {
    workloadIdentityId: String(identity.id),
    environmentId: String(identity.environment_id),
    agentId: String(identity.agent_id),
    expiresAt,
  });
  return c.json(
    {
      token,
      tokenType: "x-tessera-workload-token",
      expiresAt,
      identity: {
        id: identity.id,
        name: identity.name,
        agentId: identity.agent_id,
        kind: identity.kind ?? "token",
        issuer: identity.issuer,
        subject: identity.subject,
        environmentId: identity.environment_id,
      },
      usage: "Send this value as x-tessera-workload-token on /v1/authorize, /v1/record, or /v1/proxy.",
    },
    201,
  );
});
