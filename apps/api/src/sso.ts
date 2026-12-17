import { decryptSecret, encryptSecret } from "./crypto.js";
import { db } from "./db.js";
import { env, isProduction } from "./env.js";
import { isPrivateHostname } from "./safe-webhook.js";

export interface OrgSsoView {
  configured: boolean;
  enabled: boolean;
  issuer: string | null;
  clientId: string | null;
  redirectUri: string | null;
  allowedDomains: string[];
  allowedEmails: string[];
  scopes: string;
  hasClientSecret: boolean;
  orgSlug?: string;
  orgName?: string;
  updatedAt: string | null;
}

export interface OrgSsoConfig {
  orgId: string;
  enabled: boolean;
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  allowedDomains: string[];
  allowedEmails: string[];
  scopes: string;
  orgSlug?: string;
  orgName?: string;
  updatedAt: string | null;
}

function cleanList(values: unknown): string[] {
  if (!Array.isArray(values)) return [];
  return Array.from(
    new Set(
      values
        .map((value) => (typeof value === "string" ? value.trim().toLowerCase() : ""))
        .filter(Boolean),
    ),
  ).slice(0, 100);
}

function cleanDomains(values: unknown): string[] {
  return cleanList(values).map((domain) => {
    const normalized = domain.replace(/^@/, "");
    if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(normalized) || normalized.includes("..")) {
      throw new Error(`Invalid allowed domain '${domain}'`);
    }
    return normalized;
  });
}

function validateUrl(value: string, field: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${field} must be a valid URL`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`${field} must use http or https`);
  }
  if (isProduction && url.protocol !== "https:") {
    throw new Error(`${field} must use https in production`);
  }
  if (url.username || url.password) throw new Error(`${field} must not contain credentials`);
  if (isProduction && isPrivateHostname(url.hostname)) {
    throw new Error(`${field} must not point to a private or reserved host`);
  }
  return url.toString();
}

function viewFromRow(row: Record<string, any> | undefined): OrgSsoView {
  if (!row) {
    return {
      configured: false,
      enabled: false,
      issuer: null,
      clientId: null,
      redirectUri: null,
      allowedDomains: [],
      allowedEmails: [],
      scopes: "openid email profile",
      hasClientSecret: false,
      updatedAt: null,
    };
  }
  return {
    configured: true,
    enabled: Boolean(row.enabled),
    issuer: String(row.issuer),
    clientId: String(row.client_id),
    redirectUri: String(row.redirect_uri),
    allowedDomains: Array.isArray(row.allowed_domains) ? row.allowed_domains.map(String) : [],
    allowedEmails: Array.isArray(row.allowed_emails) ? row.allowed_emails.map(String) : [],
    scopes: String(row.scopes ?? "openid email profile"),
    hasClientSecret: Boolean(row.client_secret_enc),
    orgSlug: row.org_slug ? String(row.org_slug) : undefined,
    orgName: row.org_name ? String(row.org_name) : undefined,
    updatedAt: row.updated_at ? new Date(row.updated_at as string).toISOString() : null,
  };
}

export async function getOrgSsoView(orgId: string): Promise<OrgSsoView> {
  const rows = await db()`
    SELECT s.*, o.slug AS org_slug, o.name AS org_name
      FROM org_sso_configs s
      JOIN orgs o ON o.id = s.org_id
     WHERE s.org_id = ${orgId}
     LIMIT 1
  `;
  return viewFromRow(rows[0] as Record<string, any> | undefined);
}

export async function getOrgSsoConfig(orgId: string): Promise<OrgSsoConfig | null> {
  const rows = await db()`
    SELECT s.*, o.slug AS org_slug, o.name AS org_name
      FROM org_sso_configs s
      JOIN orgs o ON o.id = s.org_id
     WHERE s.org_id = ${orgId} AND s.enabled = true
     LIMIT 1
  `;
  const row = rows[0] as Record<string, any> | undefined;
  if (!row) return null;
  const view = viewFromRow(row);
  return {
    orgId: String(row.org_id),
    enabled: view.enabled,
    issuer: String(row.issuer),
    clientId: String(row.client_id),
    clientSecret: decryptSecret(String(row.client_secret_enc)),
    redirectUri: String(row.redirect_uri),
    allowedDomains: view.allowedDomains,
    allowedEmails: view.allowedEmails,
    scopes: view.scopes,
    orgSlug: view.orgSlug,
    orgName: view.orgName,
    updatedAt: view.updatedAt,
  };
}

export async function findOrgSsoBySlug(slug: string): Promise<OrgSsoConfig | null> {
  const rows = await db()`
    SELECT s.*, o.slug AS org_slug, o.name AS org_name
      FROM org_sso_configs s
      JOIN orgs o ON o.id = s.org_id
     WHERE o.slug = ${slug} AND s.enabled = true
     LIMIT 1
  `;
  const row = rows[0] as Record<string, any> | undefined;
  if (!row) return null;
  const view = viewFromRow(row);
  return {
    orgId: String(row.org_id),
    enabled: view.enabled,
    issuer: String(row.issuer),
    clientId: String(row.client_id),
    clientSecret: decryptSecret(String(row.client_secret_enc)),
    redirectUri: String(row.redirect_uri),
    allowedDomains: view.allowedDomains,
    allowedEmails: view.allowedEmails,
    scopes: view.scopes,
    orgSlug: view.orgSlug,
    orgName: view.orgName,
    updatedAt: view.updatedAt,
  };
}

export async function findOrgSsoByEmail(email: string): Promise<OrgSsoConfig | null> {
  const normalized = email.trim().toLowerCase();
  const domain = normalized.includes("@") ? normalized.slice(normalized.lastIndexOf("@") + 1) : "";
  if (!domain) return null;
  const rows = await db()`
    SELECT s.*, o.slug AS org_slug, o.name AS org_name
      FROM org_sso_configs s
      JOIN orgs o ON o.id = s.org_id
     WHERE s.enabled = true
       AND (
         ${normalized} = ANY(s.allowed_emails)
         OR ${domain} = ANY(s.allowed_domains)
       )
     ORDER BY (${normalized} = ANY(s.allowed_emails)) DESC, s.updated_at DESC
     LIMIT 1
  `;
  const row = rows[0] as Record<string, any> | undefined;
  if (!row) return null;
  const view = viewFromRow(row);
  return {
    orgId: String(row.org_id),
    enabled: view.enabled,
    issuer: String(row.issuer),
    clientId: String(row.client_id),
    clientSecret: decryptSecret(String(row.client_secret_enc)),
    redirectUri: String(row.redirect_uri),
    allowedDomains: view.allowedDomains,
    allowedEmails: view.allowedEmails,
    scopes: view.scopes,
    orgSlug: view.orgSlug,
    orgName: view.orgName,
    updatedAt: view.updatedAt,
  };
}

export async function saveOrgSsoConfig(
  orgId: string,
  userId: string,
  input: {
    enabled?: boolean;
    issuer: string;
    clientId: string;
    clientSecret?: string;
    redirectUri: string;
    allowedDomains?: unknown;
    allowedEmails?: unknown;
    scopes?: string;
  },
): Promise<OrgSsoView> {
  const issuer = validateUrl(input.issuer.trim(), "issuer");
  const redirectUri = validateUrl(input.redirectUri.trim(), "redirectUri");
  const clientId = input.clientId.trim();
  if (!clientId || clientId.length > 256) throw new Error("clientId is required");
  const existingRows = await db()`SELECT client_secret_enc FROM org_sso_configs WHERE org_id = ${orgId} LIMIT 1`;
  const existingSecret = existingRows[0]?.client_secret_enc as string | undefined;
  const secret = input.clientSecret?.trim();
  if (!secret && !existingSecret) throw new Error("clientSecret is required");
  const secretEnc = secret ? encryptSecret(secret) : existingSecret!;
  if (isProduction) {
    const publicHost = new URL(env.PUBLIC_BASE_URL).host;
    const redirect = new URL(redirectUri);
    if (redirect.host !== publicHost || redirect.pathname !== "/auth/callback") {
      throw new Error(
        "redirectUri must be the Tessera app origin with path /auth/callback in production",
      );
    }
  }
  const allowedDomains = cleanDomains(input.allowedDomains);
  const allowedEmails = cleanList(input.allowedEmails);
  const scopes = (input.scopes?.trim() || "openid email profile").slice(0, 256);
  await db()`
    INSERT INTO org_sso_configs
      (org_id, enabled, issuer, client_id, client_secret_enc, redirect_uri,
       allowed_domains, allowed_emails, scopes, created_by, updated_at)
    VALUES
      (${orgId}, ${input.enabled !== false}, ${issuer}, ${clientId}, ${secretEnc},
       ${redirectUri}, ${db().array(allowedDomains)}, ${db().array(allowedEmails)},
       ${scopes}, ${userId}, now())
    ON CONFLICT (org_id) DO UPDATE SET
      enabled = EXCLUDED.enabled,
      issuer = EXCLUDED.issuer,
      client_id = EXCLUDED.client_id,
      client_secret_enc = EXCLUDED.client_secret_enc,
      redirect_uri = EXCLUDED.redirect_uri,
      allowed_domains = EXCLUDED.allowed_domains,
      allowed_emails = EXCLUDED.allowed_emails,
      scopes = EXCLUDED.scopes,
      updated_at = now()
  `;
  return getOrgSsoView(orgId);
}

export async function deleteOrgSsoConfig(orgId: string): Promise<boolean> {
  const rows = await db()`DELETE FROM org_sso_configs WHERE org_id = ${orgId} RETURNING org_id`;
  return rows.length > 0;
}

