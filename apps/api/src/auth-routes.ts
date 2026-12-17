import { Hono } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { generators, Issuer, type Client } from "openid-client";

import {
  OidcIdentityConflict,
  type AppEnv,
  clearSessionCookie,
  createSession,
  destroySession,
  findMembership,
  findOidcUser,
  oidcCookieName,
  oidcCookieOptions,
  requireSession,
  sessionCookieName,
  setSessionCookie,
  upsertOidcUser,
} from "./auth.js";
import { clientIp } from "./client-ip.js";
import { sha256 } from "./crypto.js";
import { trustedWriteOrigin } from "./csrf.js";
import { db, withAdminContext } from "./db.js";
import { cookieSecure, devAuthEnabled, env, isProduction, requireOidcConfig } from "./env.js";
import { evaluateOidcAccess } from "./oidc-access.js";
import { decodeOidcState, encodeOidcState } from "./oidc-state.js";
import { rateLimit } from "./rate-limit.js";
import {
  findOrgSsoByEmail,
  findOrgSsoBySlug,
  getOrgSsoConfig,
  type OrgSsoConfig,
} from "./sso.js";

export const authRoutes = new Hono<AppEnv>();

const authRateLimit = rateLimit({
  name: "auth",
  limit: env.RATE_LIMIT_AUTH_PER_MINUTE,
  key: (c) => `auth:${clientIp(c)}`,
});
authRoutes.use("/auth/login", authRateLimit);
authRoutes.use("/auth/callback", authRateLimit);
authRoutes.use("/auth/dev-login", authRateLimit);
authRoutes.use("/auth/sso/discover", authRateLimit);

// Identity bootstrap, state exchange, and session creation happen before an org is known.
authRoutes.use("*", async (_c, next) => withAdminContext(next));

interface ResolvedOidcConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  scopes: string;
  allowedDomains: string[];
  allowedEmails: string[];
  unverifiedDemoEmails: string[];
  orgId: string | null;
  orgSlug: string | null;
  cacheKey: string;
}

const oidcClients = new Map<string, Client>();

function splitList(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

function fromOrgConfig(config: OrgSsoConfig): ResolvedOidcConfig {
  return {
    issuer: config.issuer,
    clientId: config.clientId,
    clientSecret: config.clientSecret,
    redirectUri: config.redirectUri,
    scopes: config.scopes || "openid email profile",
    allowedDomains: config.allowedDomains,
    allowedEmails: config.allowedEmails,
    unverifiedDemoEmails: [],
    orgId: config.orgId,
    orgSlug: config.orgSlug ?? null,
    cacheKey: `org:${config.orgId}:${config.issuer}:${config.clientId}:${config.updatedAt ?? ""}`,
  };
}

function fromEnvConfig(): ResolvedOidcConfig {
  const config = requireOidcConfig();
  return {
    issuer: config.issuer,
    clientId: config.clientId,
    clientSecret: config.clientSecret,
    redirectUri: config.redirectUri,
    scopes: "openid email profile",
    allowedDomains: splitList(env.OIDC_ALLOWED_DOMAINS),
    allowedEmails: splitList(env.OIDC_ALLOWED_EMAILS),
    unverifiedDemoEmails: splitList(env.OIDC_UNVERIFIED_DEMO_EMAILS),
    orgId: null,
    orgSlug: null,
    cacheKey: `env:${config.issuer}:${config.clientId}:${config.redirectUri}`,
  };
}

async function getOidcClient(config: ResolvedOidcConfig): Promise<Client> {
  const cached = oidcClients.get(config.cacheKey);
  if (cached) return cached;
  const issuer = await Issuer.discover(config.issuer);
  const client = new issuer.Client({
    client_id: config.clientId,
    client_secret: config.clientSecret,
    redirect_uris: [config.redirectUri],
    response_types: ["code"],
  });
  if (oidcClients.size > 200) oidcClients.clear();
  oidcClients.set(config.cacheKey, client);
  return client;
}

authRoutes.get("/auth/config", async (c) => {
  const sso = await db()`SELECT 1 FROM org_sso_configs WHERE enabled = true LIMIT 1`;
  return c.json({
    devAuth: devAuthEnabled,
    oidc: Boolean(env.OIDC_ISSUER),
    sso: sso.length > 0 || Boolean(env.OIDC_ISSUER),
  });
});

authRoutes.get("/auth/sso/discover", async (c) => {
  const email = c.req.query("email")?.trim().toLowerCase();
  const org = c.req.query("org")?.trim().toLowerCase();
  if (!email && !org) return c.json({ error: "email or org is required" }, 400);
  const config = org ? await findOrgSsoBySlug(org) : await findOrgSsoByEmail(email ?? "");
  if (!config || !config.orgSlug) return c.json({ sso: false });
  return c.json({
    sso: true,
    orgSlug: config.orgSlug,
    loginUrl: `/auth/login?org=${encodeURIComponent(config.orgSlug)}`,
  });
});

authRoutes.get("/auth/login", async (c) => {
  const orgParam = c.req.query("org")?.trim().toLowerCase();
  const emailParam = c.req.query("email")?.trim().toLowerCase();
  let resolved: ResolvedOidcConfig | null = null;
  if (orgParam) {
    const orgConfig = await findOrgSsoBySlug(orgParam);
    if (!orgConfig) return c.json({ error: "Workspace SSO is not configured for that organization" }, 404);
    resolved = fromOrgConfig(orgConfig);
  } else if (emailParam) {
    const orgConfig = await findOrgSsoByEmail(emailParam);
    if (orgConfig) {
      resolved = fromOrgConfig(orgConfig);
    } else if (!env.OIDC_ISSUER) {
      return c.json({ error: "No SSO configuration was found for that email domain" }, 404);
    }
  }
  if (!resolved) {
    if (devAuthEnabled && !env.OIDC_ISSUER) {
      return c.redirect("/auth/dev-login");
    }
    resolved = fromEnvConfig();
  }
  const client = await getOidcClient(resolved);
  const state = generators.state();
  const nonce = generators.nonce();
  const verifier = generators.codeVerifier();
  const challenge = generators.codeChallenge(verifier);
  const url = client.authorizationUrl({
    scope: resolved.scopes,
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  setCookie(
    c,
    oidcCookieName(),
    encodeOidcState({ state, nonce, verifier, ssoOrgId: resolved.orgId }),
    oidcCookieOptions(),
  );
  return c.redirect(url);
});

authRoutes.get("/auth/dev-login", async (c) => {
  if (!devAuthEnabled) return c.json({ error: "dev auth is disabled" }, 404);
  const user = await upsertOidcUser({
    email: "dev@tessera.local",
    name: "Dev User",
    subject: "dev",
  });
  const membership = await findMembership(user.id);
  // Rotate any previous session so a login never leaves an older session token valid.
  const previousSession = getCookie(c, sessionCookieName());
  if (previousSession) {
    await db()`DELETE FROM sessions WHERE token_hash = ${sha256(previousSession)}`;
  }
  const session = await createSession(user.id, membership?.org.id ?? null);
  setSessionCookie(c, session.token);
  return c.redirect(env.PUBLIC_BASE_URL);
});

authRoutes.get("/auth/callback", async (c) => {
  const raw = getCookie(c, oidcCookieName());
  if (!raw) return c.json({ error: "missing OIDC state" }, 400);
  deleteCookie(c, oidcCookieName(), { path: "/", secure: cookieSecure });
  const stored = decodeOidcState(raw);
  if (!stored) return c.json({ error: "invalid OIDC state" }, 400);
  let config: ResolvedOidcConfig;
  if (stored.ssoOrgId) {
    const orgConfig = await getOrgSsoConfig(stored.ssoOrgId);
    if (!orgConfig) return c.json({ error: "Workspace SSO configuration is no longer available" }, 400);
    config = fromOrgConfig(orgConfig);
  } else {
    config = fromEnvConfig();
  }
  const client = await getOidcClient(config);
  const params = client.callbackParams(c.req.url);
  let tokenSet;
  try {
    tokenSet = await client.callback(config.redirectUri, params, {
      state: stored.state,
      nonce: stored.nonce,
      code_verifier: stored.verifier,
    });
  } catch (error) {
    // Do not log the full error object: OIDC client errors can include provider responses.
    console.error(
      "OIDC callback rejected:",
      error instanceof Error ? error.message.slice(0, 200) : "unknown error",
    );
    return c.json({ error: "OIDC callback could not be validated" }, 400);
  }
  let claims = tokenSet.claims();
  if (!claims.email) {
    try {
      const userinfo = await client.userinfo(tokenSet);
      claims = { ...claims, ...userinfo };
    } catch {
      return c.json({ error: "OIDC userinfo request failed" }, 400);
    }
  }
  const email = typeof claims.email === "string" ? claims.email.toLowerCase() : null;
  if (!email) return c.json({ error: "OIDC response has no email" }, 400);
  const subject = typeof claims.sub === "string" ? claims.sub : null;
  if (!subject) return c.json({ error: "OIDC response has no subject" }, 400);
  const emailVerified = claims.email_verified === true;
  const invite = await db()`
    SELECT role FROM invites
     WHERE lower(email) = ${email}
       AND accepted_at IS NULL
       AND expires_at > now()
       AND (${config.orgId}::uuid IS NULL OR org_id = ${config.orgId}::uuid)
     ORDER BY created_at LIMIT 1
  `;
  const existing = await findOidcUser({ issuer: config.issuer, subject });
  // For per-org SSO, an existing identity from another workspace must not bypass this
  // workspace's domain/email/invite gate; only existing membership in this org counts.
  let existingInOrg = false;
  if (existing && config.orgId) {
    const rows = await db()`
      SELECT 1 FROM memberships WHERE org_id = ${config.orgId} AND user_id = ${existing.id} LIMIT 1
    `;
    existingInOrg = rows.length > 0;
  }
  let bootstrapAllowed = false;
  if (!existing && !config.orgId && env.BOOTSTRAP_EMAIL?.toLowerCase() === email) {
    const users = await db()`SELECT 1 FROM users LIMIT 1`;
    bootstrapAllowed = users.length === 0;
  }
  const access = evaluateOidcAccess({
    production: isProduction,
    email,
    emailVerified,
    allowedDomains: config.allowedDomains,
    allowedEmails: config.allowedEmails,
    unverifiedDemoEmails: config.unverifiedDemoEmails,
    hasInvite: invite.length > 0,
    existingIdentity: config.orgId ? existingInOrg : Boolean(existing),
    bootstrapAllowed,
  });
  if (!access.allowed) {
    return c.json(
      {
        error:
          access.reason === "email_unverified"
            ? "OIDC email must be verified"
            : "This email is not invited to this workspace",
      },
      403,
    );
  }
  let user: Awaited<ReturnType<typeof upsertOidcUser>>;
  try {
    user = await upsertOidcUser({
      email,
      name: typeof claims.name === "string" ? claims.name : null,
      issuer: config.issuer,
      subject,
      emailVerified,
      orgId: config.orgId,
    });
  } catch (error) {
    if (error instanceof OidcIdentityConflict) {
      return c.json({ error: error.message }, 409);
    }
    throw error;
  }
  let sessionOrgId: string | null = null;
  if (config.orgId) {
    const membershipRows = await db()`
      SELECT org_id FROM memberships WHERE org_id = ${config.orgId} AND user_id = ${user.id} LIMIT 1
    `;
    sessionOrgId = membershipRows[0] ? config.orgId : null;
  }
  if (!sessionOrgId) {
    const membership = await findMembership(user.id);
    sessionOrgId = membership?.org.id ?? null;
  }
  // Rotate any previous session so a login never leaves an older session token valid.
  const previousSession = getCookie(c, sessionCookieName());
  if (previousSession) {
    await db()`DELETE FROM sessions WHERE token_hash = ${sha256(previousSession)}`;
  }
  const session = await createSession(user.id, sessionOrgId);
  setSessionCookie(c, session.token);
  return c.redirect(env.PUBLIC_BASE_URL);
});

authRoutes.post("/auth/logout", requireSession, async (c) => {
  if (!trustedWriteOrigin(c.req.header("origin"))) {
    return c.json({ error: "Cross-origin write rejected" }, 403);
  }
  await destroySession(c);
  clearSessionCookie(c);
  let logoutUrl: string | null = null;
  if (env.OIDC_LOGOUT_URL) {
    const url = new URL(env.OIDC_LOGOUT_URL);
    if (env.OIDC_CLIENT_ID) url.searchParams.set("client_id", env.OIDC_CLIENT_ID);
    url.searchParams.set("returnTo", env.PUBLIC_BASE_URL);
    logoutUrl = url.toString();
  }
  return c.json({ ok: true, logoutUrl });
});
