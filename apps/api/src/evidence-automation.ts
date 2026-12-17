import { audit } from "./audit.js";
import * as broker from "./broker.js";
import { decryptSecret, encryptSecret, uuid } from "./crypto.js";
import { db } from "./db.js";
import { emailConfigured, evidencePackEmail, sendEmail } from "./email.js";
import { env } from "./env.js";
import {
  FRAMEWORK_IDS,
  buildEvidenceSummary,
  type EvidenceFilters,
  type EvidencePackSummary,
  type FrameworkId,
} from "./evidence.js";
import { evidenceStorage } from "./evidence-storage.js";
import { safeWebhookPost } from "./safe-webhook.js";
import type { Environment } from "./types.js";
import { emitWebhook, validateWebhookUrl } from "./webhooks.js";

export type EvidenceCadence = "daily" | "weekly" | "monthly";

export interface EvidenceSchedule {
  enabled: boolean;
  cadence: EvidenceCadence;
  frameworks: FrameworkId[];
  sinceDays: number;
  recipients: string[];
  hasSlackWebhook: boolean;
  nextRunAt: string | null;
}

const CADENCE_MS: Record<EvidenceCadence, number> = {
  daily: 86_400_000,
  weekly: 7 * 86_400_000,
  monthly: 30 * 86_400_000,
};

function scheduleView(row: Record<string, any> | undefined): EvidenceSchedule {
  if (!row) {
    return {
      enabled: false,
      cadence: "weekly",
      frameworks: [...FRAMEWORK_IDS],
      sinceDays: 30,
      recipients: [],
      hasSlackWebhook: false,
      nextRunAt: null,
    };
  }
  return {
    enabled: Boolean(row.enabled),
    cadence: String(row.cadence ?? "weekly") as EvidenceCadence,
    frameworks: Array.isArray(row.frameworks)
      ? row.frameworks.filter((item: unknown): item is FrameworkId =>
          FRAMEWORK_IDS.includes(item as FrameworkId),
        )
      : [...FRAMEWORK_IDS],
    sinceDays: Number(row.since_days ?? 30),
    recipients: Array.isArray(row.recipients) ? row.recipients.map(String) : [],
    hasSlackWebhook: Boolean(row.slack_webhook_enc),
    nextRunAt: row.next_run_at ? new Date(row.next_run_at).toISOString() : null,
  };
}

export async function getEvidenceSchedule(orgId: string, environmentId: string): Promise<EvidenceSchedule> {
  const rows = await db()`
    SELECT enabled, cadence, frameworks, since_days, recipients, slack_webhook_enc, next_run_at
      FROM evidence_pack_schedules
     WHERE org_id = ${orgId} AND environment_id = ${environmentId}
     LIMIT 1
  `;
  return scheduleView(rows[0] as Record<string, any> | undefined);
}

export async function saveEvidenceSchedule(
  orgId: string,
  environmentId: string,
  input: {
    enabled: boolean;
    cadence: EvidenceCadence;
    frameworks: FrameworkId[];
    sinceDays: number;
    recipients: string[];
    slackWebhookUrl?: string;
  },
  userId: string,
): Promise<EvidenceSchedule> {
  const existingRows = await db()`
    SELECT slack_webhook_enc, enabled, next_run_at FROM evidence_pack_schedules
     WHERE org_id = ${orgId} AND environment_id = ${environmentId}
     LIMIT 1
  `;
  const existing = existingRows[0] as Record<string, any> | undefined;
  let slackWebhookEnc: string | null = (existing?.slack_webhook_enc as string | null) ?? null;
  if (input.slackWebhookUrl !== undefined) {
    const trimmed = input.slackWebhookUrl.trim();
    if (!trimmed) {
      slackWebhookEnc = null;
    } else {
      slackWebhookEnc = encryptSecret(validateWebhookUrl(trimmed));
    }
  }
  const interval = CADENCE_MS[input.cadence];
  const nextRunAt =
    input.enabled && (!existing?.enabled || !existing?.next_run_at)
      ? new Date(Date.now() + interval).toISOString()
      : existing?.next_run_at
        ? new Date(existing.next_run_at as string).toISOString()
        : new Date(Date.now() + interval).toISOString();
  const rows = await db()`
    INSERT INTO evidence_pack_schedules
      (id, org_id, environment_id, enabled, cadence, next_run_at, frameworks, since_days,
       recipients, slack_webhook_enc, updated_by)
    VALUES
      (${uuid()}, ${orgId}, ${environmentId}, ${input.enabled}, ${input.cadence}, ${nextRunAt},
       ${db().array(input.frameworks)}, ${input.sinceDays}, ${db().array(input.recipients)},
       ${slackWebhookEnc}, ${userId})
    ON CONFLICT (org_id, environment_id) DO UPDATE SET
      enabled = EXCLUDED.enabled,
      cadence = EXCLUDED.cadence,
      frameworks = EXCLUDED.frameworks,
      since_days = EXCLUDED.since_days,
      recipients = EXCLUDED.recipients,
      slack_webhook_enc = EXCLUDED.slack_webhook_enc,
      next_run_at = CASE
        WHEN EXCLUDED.enabled AND (evidence_pack_schedules.enabled = false OR evidence_pack_schedules.next_run_at IS NULL)
          THEN EXCLUDED.next_run_at
        ELSE evidence_pack_schedules.next_run_at
      END,
      updated_by = EXCLUDED.updated_by,
      updated_at = now()
    RETURNING enabled, cadence, frameworks, since_days, recipients, slack_webhook_enc, next_run_at
  `;
  return scheduleView(rows[0] as Record<string, any>);
}

async function createScheduledPack(input: {
  orgId: string;
  orgName: string;
  environment: Environment & { broker_key_enc: string | null; broker_key_id: string | null };
  frameworks: FrameworkId[];
  sinceDays: number;
  recipients: string[];
  slackWebhookUrl: string | null;
}): Promise<{ id: string; summary: EvidencePackSummary }> {
  const until = new Date();
  const since = new Date(until.getTime() - input.sinceDays * 86_400_000);
  const filters: EvidenceFilters = {
    frameworks: input.frameworks.length ? input.frameworks : [...FRAMEWORK_IDS],
    since: since.toISOString(),
    until: until.toISOString(),
    agentId: null,
    recipients: input.recipients,
  };
  const summary = await buildEvidenceSummary(input.orgName, input.environment, filters, {
    plannedPack: true,
  });
  const id = uuid();
  const archive = await broker.exportTenantArchive(input.environment);
  const objectKey = await evidenceStorage().put(`${id}.tar.gz`, archive);
  await db()`
    INSERT INTO evidence_packs (id, org_id, environment_id, status, object_key, filters, summary, created_by)
    VALUES (${id}, ${input.orgId}, ${input.environment.id}, 'ready', ${objectKey},
            ${db().json(filters as never)}, ${db().json(summary as never)}, NULL)
  `;
  await audit({
    orgId: input.orgId,
    actorType: "system",
    action: "evidence_pack.scheduled",
    target: id,
    details: { environmentId: input.environment.id, bytes: archive.byteLength },
  });
  void emitWebhook(input.orgId, "evidence_pack.created", {
    evidencePackId: id,
    environmentId: input.environment.id,
    bytes: archive.byteLength,
    scheduled: true,
  });
  const base = (env.PUBLIC_BASE_URL ?? "").replace(/\/$/, "");
  const packUrl = `${base}/evidence/${id}`;
  if (emailConfigured() && input.recipients.length) {
    void Promise.allSettled(
      input.recipients.map((to) =>
        sendEmail(
          evidencePackEmail({
            to,
            orgName: input.orgName,
            environmentName: input.environment.name,
            packId: id,
            score: summary.readiness.score,
            packUrl,
          }),
        ),
      ),
    );
  }
  if (input.slackWebhookUrl) {
    void safeWebhookPost({
      url: input.slackWebhookUrl,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        text: `Tessera evidence pack ready: ${input.orgName} / ${input.environment.name} — ${summary.readiness.score}% coverage. ${packUrl}`,
      }),
    }).catch(() => console.error("slack evidence delivery failed"));
  }
  return { id, summary };
}

export async function runDueEvidencePackSchedules(
  options: { orgId?: string; environmentId?: string; now?: Date; force?: boolean } = {},
): Promise<{ created: Array<{ id: string; environmentId: string }> }> {
  const now = options.now ?? new Date();
  const rows = await db()`
    SELECT s.id, s.org_id, s.environment_id, s.cadence, s.frameworks, s.since_days,
           s.recipients, s.slack_webhook_enc, s.next_run_at, e.name, e.slug, e.broker_tenant,
           e.broker_key_enc, e.broker_key_id, o.name AS org_name
      FROM evidence_pack_schedules s
      JOIN environments e ON e.id = s.environment_id
      JOIN orgs o ON o.id = s.org_id
     WHERE (s.enabled = true OR ${options.force ? true : false})
       AND (${options.force ? true : false} OR s.next_run_at <= ${now.toISOString()})
       AND (${options.orgId ?? null}::uuid IS NULL OR s.org_id = ${options.orgId ?? null}::uuid)
       AND (${options.environmentId ?? null}::uuid IS NULL OR s.environment_id = ${options.environmentId ?? null}::uuid)
     ORDER BY s.next_run_at ASC
     LIMIT 50
  `;
  const created: Array<{ id: string; environmentId: string }> = [];
  for (const row of rows) {
    const cadence = String(row.cadence ?? "weekly") as EvidenceCadence;
    const next = new Date(now.getTime() + (CADENCE_MS[cadence] ?? CADENCE_MS.weekly)).toISOString();
    const claimed = await db()`
      UPDATE evidence_pack_schedules
         SET next_run_at = ${next}, updated_at = now()
       WHERE id = ${row.id as string}
         AND next_run_at = ${row.next_run_at as string}
       RETURNING id
    `;
    if (!claimed[0]) continue;
    const environment = {
      id: String(row.environment_id),
      org_id: String(row.org_id),
      name: String(row.name),
      slug: String(row.slug),
      broker_tenant: String(row.broker_tenant),
      broker_key_enc: (row.broker_key_enc as string | null) ?? null,
      broker_key_id: (row.broker_key_id as string | null) ?? null,
    };
    const frameworks = (Array.isArray(row.frameworks) ? row.frameworks : []).filter(
      (item: unknown): item is FrameworkId => FRAMEWORK_IDS.includes(item as FrameworkId),
    );
    try {
      let slackWebhookUrl: string | null = null;
      if (row.slack_webhook_enc) {
        try {
          slackWebhookUrl = decryptSecret(String(row.slack_webhook_enc));
        } catch {
          slackWebhookUrl = null;
        }
      }
      const pack = await createScheduledPack({
        orgId: String(row.org_id),
        orgName: String(row.org_name),
        environment,
        frameworks,
        sinceDays: Number(row.since_days ?? 30),
        recipients: Array.isArray(row.recipients) ? row.recipients.map(String) : [],
        slackWebhookUrl,
      });
      created.push({ id: pack.id, environmentId: environment.id });
    } catch (error) {
      // Retry a failed scheduled pack sooner than the next cadence window.
      await db()`
        UPDATE evidence_pack_schedules
           SET next_run_at = ${new Date(now.getTime() + 5 * 60_000).toISOString()}, updated_at = now()
         WHERE id = ${row.id as string} AND next_run_at = ${next}
      `.catch(() => {});
      console.error("scheduled evidence pack failed", error);
    }
  }
  return { created };
}

export interface EvidenceDiff {
  fromPack: { id: string; createdAt: string } | null;
  readiness: { before: number; after: number; delta: number };
  inventory: Record<string, { before: number; after: number; delta: number }>;
  frameworks: Array<{ id: string; name: string; before: number; after: number; delta: number }>;
  records: {
    added: number;
    removed: number;
    changed: number;
    addedItems: Array<{ actionId: string; tool: string; agentId: string }>;
    removedItems: Array<{ actionId: string; tool: string; agentId: string }>;
  };
  policies: {
    added: string[];
    removed: string[];
    changed: string[];
  };
  counts: {
    reviews: { before: number; after: number; delta: number };
    transitions: { before: number; after: number; delta: number };
    verificationLinks: { before: number; after: number; delta: number };
  };
}

function recordKey(record: EvidencePackSummary["records"][number]): string {
  return [
    record.actionId,
    record.tool,
    record.agentId,
    record.decision,
    record.outcomeStatus ?? "",
    record.outcomeSource ?? "",
    record.policyId ?? "",
    record.policyVersion ?? "",
    record.verified ?? "",
  ].join("|");
}

export function diffEvidenceSummaries(
  current: EvidencePackSummary,
  previous: EvidencePackSummary | null,
  previousMeta: { id: string; createdAt: string } | null = null,
): EvidenceDiff {
  const beforeRecords = new Map((previous?.records ?? []).map((r) => [r.actionId, r]));
  const afterRecords = new Map(current.records.map((r) => [r.actionId, r]));
  const addedItems = [...afterRecords.values()]
    .filter((r) => !beforeRecords.has(r.actionId))
    .slice(0, 20)
    .map((r) => ({ actionId: r.actionId, tool: r.tool, agentId: r.agentId }));
  const removedItems = [...beforeRecords.values()]
    .filter((r) => !afterRecords.has(r.actionId))
    .slice(0, 20)
    .map((r) => ({ actionId: r.actionId, tool: r.tool, agentId: r.agentId }));
  let changed = 0;
  for (const [actionId, after] of afterRecords) {
    const before = beforeRecords.get(actionId);
    if (before && recordKey(before) !== recordKey(after)) changed += 1;
  }
  const inventory: EvidenceDiff["inventory"] = {};
  for (const key of Object.keys(current.inventory) as Array<keyof EvidencePackSummary["inventory"]>) {
    const before = previous ? Number(previous.inventory[key] ?? 0) : 0;
    const after = Number(current.inventory[key] ?? 0);
    inventory[key] = { before, after, delta: after - before };
  }
  const previousFrameworks = new Map((previous?.frameworks ?? []).map((f) => [f.id, f]));
  const currentFrameworks = new Map(current.frameworks.map((f) => [f.id, f]));
  const frameworks = [...new Set([...previousFrameworks.keys(), ...currentFrameworks.keys()])].map((id) => {
    const before = previousFrameworks.get(id);
    const after = currentFrameworks.get(id);
    return {
      id,
      name: after?.name ?? before?.name ?? id,
      before: before?.readiness ?? 0,
      after: after?.readiness ?? 0,
      delta: (after?.readiness ?? 0) - (before?.readiness ?? 0),
    };
  });
  const previousPolicies = new Map((previous?.policies ?? []).map((p) => [p.id, JSON.stringify(p)]));
  const currentPolicies = new Map(current.policies.map((p) => [p.id, JSON.stringify(p)]));
  const policies = {
    added: current.policies.filter((p) => !previousPolicies.has(p.id)).map((p) => p.id),
    removed: (previous?.policies ?? []).filter((p) => !currentPolicies.has(p.id)).map((p) => p.id),
    changed: current.policies
      .filter((p) => previousPolicies.has(p.id) && previousPolicies.get(p.id) !== currentPolicies.get(p.id))
      .map((p) => p.id),
  };
  const deltaCount = (before: number, after: number) => ({ before, after, delta: after - before });
  return {
    fromPack: previousMeta,
    readiness: {
      before: previous?.readiness.score ?? 0,
      after: current.readiness.score,
      delta: current.readiness.score - (previous?.readiness.score ?? 0),
    },
    inventory,
    frameworks,
    records: {
      added: addedItems.length,
      removed: removedItems.length,
      changed,
      addedItems,
      removedItems,
    },
    policies,
    counts: {
      reviews: deltaCount(previous?.reviews.total ?? 0, current.reviews.total),
      transitions: deltaCount(previous?.transitions.length ?? 0, current.transitions.length),
      verificationLinks: deltaCount(previous?.verificationLinks.length ?? 0, current.verificationLinks.length),
    },
  };
}
