import { uuid } from "./crypto.js";
import * as broker from "./broker.js";
import { db, runAfterCommit, withDetachedAdminContext } from "./db.js";
import type { Environment } from "./types.js";
import { emitWebhook } from "./webhooks.js";

/**
 * Verify the persisted record as soon as it changes, so evidence readiness, analytics and
 * alerting do not depend on someone opening the action detail page. This runs after the write
 * response no longer waits on it and is best-effort: a broker outage leaves `verified`
 * untouched and never fails the write.
 */
async function verifyPersistedAction(
  actionId: string,
  environmentId: string,
): Promise<void> {
  try {
    await withDetachedAdminContext(async () => {
      const rows = await db()`
        SELECT payload FROM actions
         WHERE action_id = ${actionId} AND environment_id = ${environmentId}
      `;
      const payload = rows[0]?.payload as
        | { authorization?: Parameters<typeof broker.verifyRecord>[0]; outcome?: Parameters<typeof broker.verifyRecord>[1] }
        | undefined;
      if (!payload?.authorization) return;
      const verification = await broker.verifyRecord(
        payload.authorization,
        payload.outcome ?? null,
      );
      if (verification.valid) {
        await db()`
          UPDATE actions
             SET verified = true,
                 verified_at = COALESCE(verified_at, now())
           WHERE action_id = ${actionId} AND environment_id = ${environmentId}
        `;
      } else {
        await db()`
          UPDATE actions
             SET verified = false,
                 verified_at = NULL
           WHERE action_id = ${actionId} AND environment_id = ${environmentId}
        `;
      }
    });
  } catch {
    // Leave the stored verification state as it is; a later check or detail view retries.
  }
}

export async function persistAction(
  environment: Environment & { broker_key_enc: string | null },
  response: Record<string, unknown>,
): Promise<void> {
  const receipt = response.receipt as Record<string, any>;
  const actionId = String(response.actionId || receipt.actionId || "");
  if (!actionId || !receipt) return;
  const authorization = receipt.authorization ?? {};
  const policy = receipt.policy ?? {};
  const credential = receipt.credential ?? {};
  const outcome = receipt.outcome ?? null;
  const createdAt = (receipt.ts as string) || new Date().toISOString();
  const inserted = await db()`
    INSERT INTO actions (
      action_id, org_id, environment_id, agent_id, principal_id, tool, decision,
      outcome_status, policy_id, policy_version, policy_hash, credential_issuer,
      credential_thumbprint, receipt_id, outcome_receipt_id, created_at, completed_at,
      verified, payload
    ) VALUES (
      ${actionId},
      ${environment.org_id},
      ${environment.id},
      ${String(receipt.agent ?? "")},
      ${String(receipt.principal?.principalId ?? receipt.user ?? "")},
      ${String(receipt.call?.tool ?? "")},
      ${String(authorization.decision ?? "deny")},
      ${outcome?.status ?? (authorization.decision === "deny" ? "denied" : null)},
      ${String(policy.policyId ?? authorization.policy ?? "")},
      ${Number(policy.policyVersion ?? authorization.policyVersion ?? 0)},
      ${policy.policyHash ?? null},
      ${credential.issuer ?? receipt.grant?.provider ?? null},
      ${credential.thumbprint ?? null},
      ${String(response.receiptId ?? "")},
      ${null},
      ${createdAt},
      ${outcome?.completedAt ?? null},
      ${null},
      ${db().json({ authorization: receipt, outcome: null } as never)}
    )
    ON CONFLICT (action_id) DO NOTHING
    RETURNING action_id
  `;
  if (inserted.length === 0) return;
  void emitWebhook(
    environment.org_id,
    authorization.decision === "deny" ? "action.denied" : "action.created",
    {
      actionId,
      environmentId: environment.id,
      agentId: String(receipt.agent ?? ""),
      principalId: String(receipt.principal?.principalId ?? receipt.user ?? ""),
      tool: String(receipt.call?.tool ?? ""),
      decision: String(authorization.decision ?? "deny"),
      receiptId: String(response.receiptId ?? ""),
      createdAt,
    },
  );
  await db()`
    INSERT INTO agents (id, environment_id, agent_id, last_seen_at)
    VALUES (${uuid()}, ${environment.id}, ${String(receipt.agent ?? "")}, now())
    ON CONFLICT (environment_id, agent_id) DO UPDATE SET last_seen_at = now()
  `;
  await db()`
    INSERT INTO usage_daily (org_id, environment_id, day, actions, allowed, denied)
    VALUES (
      ${environment.org_id}, ${environment.id}, current_date, 1,
      ${authorization.decision === "allow" ? 1 : 0},
      ${authorization.decision === "allow" ? 0 : 1}
    )
    ON CONFLICT (org_id, environment_id, day) DO UPDATE SET
      actions = usage_daily.actions + 1,
      allowed = usage_daily.allowed + EXCLUDED.allowed,
      denied = usage_daily.denied + EXCLUDED.denied
  `;
  // Off the response path, and only after the tenant transaction commits so the detached
  // verifier can see the new action row.
  runAfterCommit(() => verifyPersistedAction(actionId, environment.id));
}

export async function persistOutcome(
  environment: Environment & { broker_key_enc: string | null },
  authorizationReceiptId: string,
  response: Record<string, unknown>,
): Promise<void> {
  const receipt = response.receipt as Record<string, any> | undefined;
  if (!receipt || response.status === "duplicate") return;
  const outcome = receipt.outcome ?? {};
  const updated = await db()`
    UPDATE actions
       SET outcome_status = ${outcome.status ?? null},
           outcome_receipt_id = ${String(response.receiptId ?? "")},
           completed_at = ${outcome.completedAt ?? null},
           verified = NULL,
           verified_at = NULL,
           payload = jsonb_set(payload, '{outcome}', ${db().json(receipt as never)})
     WHERE receipt_id = ${authorizationReceiptId}
       AND environment_id = ${environment.id}
    RETURNING action_id, agent_id, tool
  `;
  const updatedRow = updated[0];
  if (updatedRow) {
    const actionId = String(updatedRow.action_id);
    void emitWebhook(environment.org_id, "action.completed", {
      actionId,
      environmentId: environment.id,
      agentId: String(updatedRow.agent_id),
      tool: String(updatedRow.tool),
      outcomeStatus: String(outcome.status ?? "unknown"),
      outcomeReceiptId: String(response.receiptId ?? ""),
      completedAt: outcome.completedAt ?? new Date().toISOString(),
    });
    runAfterCommit(() => verifyPersistedAction(actionId, environment.id));
  }
}
