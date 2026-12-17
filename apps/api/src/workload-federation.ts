import { constants, createPublicKey, verify as cryptoVerify, type JsonWebKey } from "node:crypto";

import { env, isProduction } from "./env.js";
import { isPrivateHostname, safeGetJson } from "./safe-webhook.js";

export interface VerifiedWorkloadToken {
  issuer: string;
  subject: string;
  audience: string[];
  claims: Record<string, unknown>;
}

interface JwtHeader {
  alg?: string;
  kid?: string;
  typ?: string;
}

const ALGORITHMS: Record<
  string,
  { hash: string | null; dsaEncoding?: "ieee-p1363"; pss?: boolean; kty: string[] }
> = {
  RS256: { hash: "RSA-SHA256", kty: ["RSA"] },
  RS384: { hash: "RSA-SHA384", kty: ["RSA"] },
  RS512: { hash: "RSA-SHA512", kty: ["RSA"] },
  PS256: { hash: "RSA-SHA256", pss: true, kty: ["RSA"] },
  PS384: { hash: "RSA-SHA384", pss: true, kty: ["RSA"] },
  PS512: { hash: "RSA-SHA512", pss: true, kty: ["RSA"] },
  ES256: { hash: "sha256", kty: ["EC"], dsaEncoding: "ieee-p1363" },
  ES384: { hash: "sha384", kty: ["EC"], dsaEncoding: "ieee-p1363" },
  ES512: { hash: "sha512", kty: ["EC"], dsaEncoding: "ieee-p1363" },
  EdDSA: { hash: null, kty: ["OKP"] },
};

const jwksCache = new Map<string, { fetchedAt: number; keys: JsonWebKey[] }>();
const discoveryCache = new Map<string, { fetchedAt: number; jwksUri: string }>();
const CACHE_MS = 5 * 60_000;

function decodeSegment(segment: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export function decodeWorkloadTokenUnverified(token: string): {
  header: JwtHeader;
  claims: Record<string, unknown>;
} | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const header = decodeSegment(parts[0]!) as JwtHeader | null;
  const claims = decodeSegment(parts[1]!);
  if (!header || !claims) return null;
  return { header, claims };
}

export function validateJwksUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("JWKS URL is not valid");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("JWKS URL must use http or https");
  }
  if (isProduction && url.protocol !== "https:") {
    throw new Error("JWKS URL must use https in production");
  }
  if (url.username || url.password) throw new Error("JWKS URL must not contain credentials");
  if (!env.ALLOW_PRIVATE_WEBHOOKS && isPrivateHostname(url.hostname)) {
    throw new Error("Private JWKS hosts are not allowed");
  }
  return url;
}

async function resolveJwksUri(input: { jwksUrl?: string | null; issuer: string }): Promise<string> {
  if (input.jwksUrl) return validateJwksUrl(input.jwksUrl).toString();
  if (env.WORKLOAD_OIDC_JWKS_URL) return validateJwksUrl(env.WORKLOAD_OIDC_JWKS_URL).toString();
  const issuer = input.issuer.replace(/\/$/, "");
  const cached = discoveryCache.get(issuer);
  if (cached && Date.now() - cached.fetchedAt < CACHE_MS) return cached.jwksUri;
  const discoveryUrl = validateJwksUrl(`${issuer}/.well-known/openid-configuration`).toString();
  const document = (await safeGetJson(discoveryUrl)) as { jwks_uri?: unknown } | null;
  if (!document || typeof document.jwks_uri !== "string") {
    throw new Error("OIDC discovery document has no jwks_uri");
  }
  const jwksUri = validateJwksUrl(document.jwks_uri).toString();
  if (discoveryCache.size > 200) discoveryCache.clear();
  discoveryCache.set(issuer, { fetchedAt: Date.now(), jwksUri });
  return jwksUri;
}

async function fetchJwks(jwksUri: string, force = false): Promise<JsonWebKey[]> {
  const cached = jwksCache.get(jwksUri);
  if (!force && cached && Date.now() - cached.fetchedAt < CACHE_MS) return cached.keys;
  const document = (await safeGetJson(jwksUri)) as { keys?: unknown } | null;
  if (!document || !Array.isArray(document.keys)) {
    throw new Error("JWKS document has no keys");
  }
  const keys = document.keys.filter(
    (key): key is JsonWebKey =>
      Boolean(key) && typeof key === "object" && typeof (key as { kty?: unknown }).kty === "string",
  );
  if (!keys.length) throw new Error("JWKS document has no usable keys");
  if (jwksCache.size > 200) jwksCache.clear();
  jwksCache.set(jwksUri, { fetchedAt: Date.now(), keys });
  return keys;
}

export async function verifyWorkloadJwt(input: {
  token: string;
  issuer: string;
  jwksUrl?: string | null;
  audience?: string | null;
  now?: number;
}): Promise<VerifiedWorkloadToken> {
  const decoded = decodeWorkloadTokenUnverified(input.token);
  if (!decoded) throw new Error("Workload token is not a valid JWT");
  const { header, claims } = decoded;
  const algorithm = header.alg && ALGORITHMS[header.alg];
  if (!algorithm) throw new Error("Workload token algorithm is not supported");
  const issuer = claims.iss;
  const subject = claims.sub;
  if (typeof issuer !== "string" || typeof subject !== "string" || !issuer || !subject) {
    throw new Error("Workload token is missing iss or sub");
  }
  if (issuer !== input.issuer) throw new Error("Workload token issuer does not match the identity");
  if (env.WORKLOAD_OIDC_ISSUER && issuer !== env.WORKLOAD_OIDC_ISSUER) {
    throw new Error("Workload token issuer is not the configured federation issuer");
  }
  const now = input.now ?? Math.floor(Date.now() / 1000);
  const skew = 30;
  if (typeof claims.exp !== "number" || claims.exp <= now - skew) {
    throw new Error("Workload token is expired");
  }
  if (typeof claims.nbf === "number" && claims.nbf > now + skew) {
    throw new Error("Workload token is not valid yet");
  }
  if (typeof claims.iat === "number" && claims.iat > now + skew) {
    throw new Error("Workload token was issued in the future");
  }
  const audiences = Array.isArray(claims.aud)
    ? claims.aud.filter((value): value is string => typeof value === "string")
    : typeof claims.aud === "string"
      ? [claims.aud]
      : [];
  const expectedAudience = input.audience ?? env.WORKLOAD_OIDC_AUDIENCE ?? null;
  if (expectedAudience && !audiences.includes(expectedAudience)) {
    throw new Error("Workload token audience does not match");
  }
  const jwksUri = await resolveJwksUri({ jwksUrl: input.jwksUrl, issuer });
  let keys = await fetchJwks(jwksUri);
  let candidates = header.kid
    ? keys.filter((key) => (key as { kid?: string }).kid === header.kid)
    : keys;
  if (!candidates.length) {
    // Key rotation: retry once with a fresh JWKS before rejecting the token.
    keys = await fetchJwks(jwksUri, true);
    candidates = header.kid
      ? keys.filter((key) => (key as { kid?: string }).kid === header.kid)
      : keys;
  }
  if (!candidates.length) throw new Error("Workload token key id was not found in JWKS");
  const parts = input.token.split(".");
  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`);
  const signature = Buffer.from(parts[2]!, "base64url");
  let verified = false;
  for (const jwk of candidates) {
    if (!algorithm.kty.includes(jwk.kty ?? "")) continue;
    if (jwk.alg && jwk.alg !== header.alg) continue;
    if ((jwk as { use?: string }).use && (jwk as { use?: string }).use !== "sig") continue;
    try {
      const key = createPublicKey({ key: jwk, format: "jwk" });
      const options: {
        key: ReturnType<typeof createPublicKey>;
        dsaEncoding?: "ieee-p1363";
        padding?: number;
        saltLength?: number;
      } = {
        key,
        ...(algorithm.dsaEncoding ? { dsaEncoding: algorithm.dsaEncoding } : {}),
        ...(algorithm.pss
          ? {
              padding: constants.RSA_PKCS1_PSS_PADDING,
              saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
            }
          : {}),
      };
      if (algorithm.hash === null) {
        verified = cryptoVerify(null, signingInput, options, signature);
      } else {
        verified = cryptoVerify(algorithm.hash, signingInput, options, signature);
      }
      if (verified) break;
    } catch {
      // try the next key
    }
  }
  if (!verified) throw new Error("Workload token signature is invalid");
  return { issuer, subject, audience: audiences, claims };
}
