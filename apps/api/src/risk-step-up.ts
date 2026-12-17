import type { ApprovalSettingsRecord, StepUpRiskLevel } from "./approvals.js";
import { db } from "./db.js";

const RISK_RANK: Record<string, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

const AMOUNT_KEYS = new Set([
  "amount",
  "value",
  "total",
  "price",
  "cost",
  "spend",
  "budget",
  "usd",
  "eur",
  "gbp",
  "cents",
  "refund_amount",
  "refundamount",
]);

function maxAmountInArgs(value: unknown, depth = 0): number {
  if (depth > 6) return 0;
  if (typeof value === "number" && Number.isFinite(value)) return Math.abs(value);
  if (typeof value === "string" && /^-?\d+(\.\d+)?$/.test(value.trim())) {
    return Math.abs(Number(value));
  }
  if (Array.isArray(value)) {
    return value.reduce((max: number, item) => Math.max(max, maxAmountInArgs(item, depth + 1)), 0);
  }
  if (value && typeof value === "object") {
    let max = 0;
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      if (AMOUNT_KEYS.has(key.toLowerCase())) {
        max = Math.max(max, maxAmountInArgs(item, depth + 1));
      } else if (item && typeof item === "object") {
        max = Math.max(max, maxAmountInArgs(item, depth + 1));
      }
    }
    return max;
  }
  return 0;
}

export interface StepUpDecision {
  reason: string;
  ttlSeconds: number;
  reasons: string[];
}

/**
 * Evaluate API-layer risk step-up heuristics for an otherwise-allowed authorize call.
 * The broker still evaluates policy and decides allow/deny; when step-up triggers it creates
 * a human-approval hold even if the policy grant does not set requiresApproval.
 */
export async function evaluateRiskStepUp(input: {
  orgId: string;
  environmentId: string;
  agentId: string;
  tool: string;
  args: Record<string, unknown>;
  riskClass?: string;
  settings: ApprovalSettingsRecord;
}): Promise<StepUpDecision | null> {
  const { settings } = input;
  if (!settings.riskStepUpEnabled) return null;
  const reasons: string[] = [];
  const thresholdRank = RISK_RANK[settings.stepUpRiskLevel as StepUpRiskLevel] ?? 2;

  const metadataRows = await db()`
    SELECT risk_level FROM tool_registry_metadata
     WHERE org_id = ${input.orgId}
       AND environment_id = ${input.environmentId}
       AND tool = ${input.tool}
     LIMIT 1
  `;
  const metadataRisk = metadataRows[0]?.risk_level
    ? String(metadataRows[0].risk_level).toLowerCase()
    : null;
  const declaredRisk = input.riskClass?.toLowerCase().match(/medium|high|critical/)?.[0] ?? null;
  const effectiveRisk =
    (RISK_RANK[metadataRisk ?? ""] ?? -1) >= (RISK_RANK[declaredRisk ?? ""] ?? -1)
      ? metadataRisk
      : declaredRisk;
  if (effectiveRisk && (RISK_RANK[effectiveRisk] ?? -1) >= thresholdRank) {
    reasons.push(`tool risk level '${effectiveRisk}' meets the step-up threshold '${settings.stepUpRiskLevel}'`);
  }

  if (
    settings.stepUpAmountThreshold !== null &&
    Number.isFinite(settings.stepUpAmountThreshold) &&
    settings.stepUpAmountThreshold > 0
  ) {
    const amount = maxAmountInArgs(input.args);
    if (amount >= settings.stepUpAmountThreshold) {
      reasons.push(
        `argument amount ${amount} meets or exceeds the step-up threshold ${settings.stepUpAmountThreshold}`,
      );
    }
  }

  if (settings.stepUpNewTool) {
    const prior = await db()`
      SELECT 1 FROM actions
       WHERE org_id = ${input.orgId}
         AND environment_id = ${input.environmentId}
         AND agent_id = ${input.agentId}
         AND tool = ${input.tool}
       LIMIT 1
    `;
    if (prior.length === 0) {
      reasons.push(`first use of tool '${input.tool}' by agent '${input.agentId}'`);
    }
  }

  if (
    settings.stepUpVelocityThreshold !== null &&
    Number.isFinite(settings.stepUpVelocityThreshold) &&
    settings.stepUpVelocityThreshold > 0
  ) {
    const rows = await db()`
      SELECT count(*)::int AS count FROM actions
       WHERE org_id = ${input.orgId}
         AND environment_id = ${input.environmentId}
         AND agent_id = ${input.agentId}
         AND created_at > now() - interval '1 hour'
    `;
    const count = Number(rows[0]?.count ?? 0);
    if (count >= settings.stepUpVelocityThreshold) {
      reasons.push(
        `agent '${input.agentId}' reached the step-up velocity threshold (${count} actions in the last hour, threshold ${settings.stepUpVelocityThreshold})`,
      );
    }
  }

  if (reasons.length === 0) return null;
  return { reason: `risk step-up: ${reasons.join("; ")}`, ttlSeconds: 900, reasons };
}
