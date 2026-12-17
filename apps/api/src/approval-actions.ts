import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

import { env } from "./env.js";

export interface ApprovalActionToken {
  version: 1;
  orgId: string;
  environmentId: string;
  actionId: string;
  decision: "approve" | "reject";
  expiresAt: number;
  email?: string | null;
}

let developmentSecret: string | null = null;

function secret(): string {
  if (env.APPROVAL_ACTION_SECRET) return env.APPROVAL_ACTION_SECRET;
  if (env.OIDC_STATE_SECRET) return env.OIDC_STATE_SECRET;
  if (env.CONTROL_PLANE_ENC_KEY) return env.CONTROL_PLANE_ENC_KEY;
  if (env.TESSERA_AUTHORITY_HMAC_SECRET) return env.TESSERA_AUTHORITY_HMAC_SECRET;
  developmentSecret ??= randomBytes(32).toString("hex");
  return developmentSecret;
}

function signature(payload: string): string {
  return createHmac("sha256", secret()).update(payload).digest("base64url");
}

export function createApprovalActionToken(input: {
  orgId: string;
  environmentId: string;
  actionId: string;
  decision: "approve" | "reject";
  expiresAt?: Date;
  email?: string | null;
}): string {
  const expiresAt = input.expiresAt ?? new Date(Date.now() + 7 * 86_400_000);
  const payload = Buffer.from(
    JSON.stringify({
      v: 1,
      orgId: input.orgId,
      environmentId: input.environmentId,
      actionId: input.actionId,
      decision: input.decision,
      exp: Math.floor(expiresAt.getTime() / 1000),
      ...(input.email ? { email: input.email.toLowerCase() } : {}),
    }),
  ).toString("base64url");
  return `${payload}.${signature(payload)}`;
}

export function verifyApprovalActionToken(raw: string): ApprovalActionToken | null {
  const [payload, supplied, extra] = raw.split(".");
  if (!payload || !supplied || extra) return null;
  const expected = signature(payload);
  const suppliedBuffer = Buffer.from(supplied);
  const expectedBuffer = Buffer.from(expected);
  if (
    suppliedBuffer.length !== expectedBuffer.length ||
    !timingSafeEqual(suppliedBuffer, expectedBuffer)
  ) {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const value = parsed as Record<string, unknown>;
  if (value.v !== 1) return null;
  if (
    typeof value.orgId !== "string" ||
    typeof value.environmentId !== "string" ||
    typeof value.actionId !== "string" ||
    (value.decision !== "approve" && value.decision !== "reject") ||
    typeof value.exp !== "number"
  ) {
    return null;
  }
  const now = Math.floor(Date.now() / 1000);
  if (value.exp <= now || value.exp > now + 60 * 60 * 24 * 30) return null;
  return {
    version: 1,
    orgId: value.orgId,
    environmentId: value.environmentId,
    actionId: value.actionId,
    decision: value.decision,
    expiresAt: value.exp,
    email: typeof value.email === "string" ? value.email : null,
  };
}
