import * as broker from "./broker.js";
import { audit } from "./audit.js";
import { db } from "./db.js";
import { emitWebhook } from "./webhooks.js";
import type { Environment } from "./types.js";

/** Apply approved policy changes whose scheduled activation time has arrived. */
export async function runScheduledPolicyChanges(now = new Date()): Promise<{ applied: string[] }> {
  const rows = await db()`
    SELECT id, org_id, environment_id, policy_id, policy_version, proposed_policy
      FROM policy_change_requests
     WHERE status = 'scheduled'
       AND activate_at IS NOT NULL
       AND activate_at <= ${now.toISOString()}
     ORDER BY activate_at ASC
     LIMIT 50
  `;
  const applied: string[] = [];
  for (const row of rows) {
    const envRows = await db()`
      SELECT id, org_id, name, slug, broker_tenant, broker_key_enc, broker_key_id
        FROM environments WHERE id = ${row.environment_id as string} AND org_id = ${row.org_id as string}
      LIMIT 1
    `;
    const environment = envRows[0] as unknown as
      | (Environment & { broker_key_enc: string | null; broker_key_id: string | null })
      | undefined;
    if (!environment) continue;
    const claimed = await db()`
      UPDATE policy_change_requests
         SET status = 'approved', decided_at = COALESCE(decided_at, now())
       WHERE id = ${row.id as string} AND status = 'scheduled'
       RETURNING id
    `;
    if (!claimed[0]) continue;
    try {
      await broker.putPolicy(environment, String(row.policy_id), row.proposed_policy);
      await audit({
        orgId: String(row.org_id),
        actorType: "system",
        action: "policy.change_activated",
        target: String(row.id),
        details: { environmentId: String(row.environment_id), policyId: String(row.policy_id), version: Number(row.policy_version) },
      });
      void emitWebhook(String(row.org_id), "policy.upserted", {
        policyId: String(row.policy_id),
        environmentId: String(row.environment_id),
        version: Number(row.policy_version),
        scheduled: true,
      });
      applied.push(String(row.id));
    } catch (error) {
      await db()`
        UPDATE policy_change_requests SET status = 'scheduled'
         WHERE id = ${row.id as string} AND status = 'approved'
      `.catch(() => {});
      console.error("scheduled policy activation failed", error);
    }
  }
  return { applied };
}
