import { createSocket } from "node:dgram";
import { randomUUID } from "node:crypto";
import { isIP } from "node:net";

import { db } from "./db.js";
import { env, isProduction } from "./env.js";
import { isPrivateHostname, safeWebhookPost } from "./safe-webhook.js";
import { validateWebhookUrl } from "./webhooks.js";

export interface AuditExportTarget {
  id: string;
  name: string;
  kind: "otlp_http" | "syslog_udp" | "webhook";
  endpoint: string;
  enabled: boolean;
  createdAt: string;
}

export interface AuditExportDelivery {
  id: string;
  targetId: string;
  targetName: string | null;
  targetKind: string | null;
  auditEventId: string;
  status: "pending" | "delivered" | "failed" | "dead";
  attempts: number;
  nextAttemptAt: string;
  lastError: string | null;
  deliveredAt: string | null;
  createdAt: string;
}

export interface AuditEventPayload {
  event: "audit";
  orgId: string;
  id: string;
  action: string;
  target: string | null;
  actorType: string;
  actorUserId?: string | null;
  details: Record<string, unknown>;
  createdAt: string;
}

const MAX_ATTEMPTS = 8;

function validateEndpoint(kind: AuditExportTarget["kind"], raw: string): string {
  const value = raw.trim();
  if (kind === "webhook") return validateWebhookUrl(value);
  if (kind === "otlp_http") {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new Error("OTLP endpoint must be a valid URL");
    }
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      throw new Error("OTLP endpoint must use http or https");
    }
    if (isProduction && url.protocol !== "https:") {
      throw new Error("OTLP endpoint must use https in production");
    }
    if (url.username || url.password) throw new Error("OTLP endpoint must not contain credentials");
    if (!env.ALLOW_PRIVATE_WEBHOOKS && isPrivateHostname(url.hostname)) {
      throw new Error("Private OTLP export hosts are not allowed");
    }
    return url.toString();
  }
  if (!/^[A-Za-z0-9.\-\[\]:]+:\d{1,5}$/.test(value)) {
    throw new Error("Syslog endpoint must be host:port");
  }
  const colon = value.lastIndexOf(":");
  const host = value.slice(0, colon).replace(/^\[|\]$/g, "");
  const port = Number(value.slice(colon + 1));
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Syslog endpoint must be host:port with a valid port");
  }
  if (!env.ALLOW_PRIVATE_WEBHOOKS && isPrivateHostname(host)) {
    throw new Error("Private syslog hosts are not allowed");
  }
  return value;
}

export async function listAuditExportTargets(orgId: string): Promise<AuditExportTarget[]> {
  const rows = await db()`
    SELECT id, name, kind, endpoint, enabled, created_at
      FROM audit_export_targets
     WHERE org_id = ${orgId}
     ORDER BY created_at DESC
  `;
  return rows.map((row) => ({
    id: String(row.id),
    name: String(row.name),
    kind: String(row.kind) as AuditExportTarget["kind"],
    endpoint: String(row.endpoint),
    enabled: Boolean(row.enabled),
    createdAt: new Date(row.created_at as string).toISOString(),
  }));
}

export async function createAuditExportTarget(
  orgId: string,
  userId: string,
  input: { name: string; kind: AuditExportTarget["kind"]; endpoint: string; enabled?: boolean },
): Promise<AuditExportTarget> {
  const endpoint = validateEndpoint(input.kind, input.endpoint);
  const id = randomUUID();
  await db()`
    INSERT INTO audit_export_targets (id, org_id, name, kind, endpoint, enabled, created_by)
    VALUES (${id}, ${orgId}, ${input.name}, ${input.kind}, ${endpoint}, ${input.enabled !== false}, ${userId})
  `;
  return {
    id,
    name: input.name,
    kind: input.kind,
    endpoint,
    enabled: input.enabled !== false,
    createdAt: new Date().toISOString(),
  };
}

export async function deleteAuditExportTarget(orgId: string, id: string): Promise<boolean> {
  const result = await db()`
    DELETE FROM audit_export_targets WHERE id = ${id} AND org_id = ${orgId} RETURNING id
  `;
  return result.length > 0;
}

export async function listAuditExportDeliveries(
  orgId: string,
  limit = 50,
): Promise<{ items: AuditExportDelivery[]; summary: Record<string, number> }> {
  const rows = await db()`
    SELECT d.id, d.target_id, d.audit_event_id, d.status, d.attempts, d.next_attempt_at,
           d.last_error, d.delivered_at, d.created_at,
           t.name AS target_name, t.kind AS target_kind
      FROM audit_export_deliveries d
      LEFT JOIN audit_export_targets t ON t.id = d.target_id
     WHERE d.org_id = ${orgId}
     ORDER BY d.created_at DESC
     LIMIT ${limit}
  `;
  const counts = await db()`
    SELECT status, count(*)::int AS count
      FROM audit_export_deliveries
     WHERE org_id = ${orgId}
     GROUP BY status
  `;
  const summary: Record<string, number> = { pending: 0, delivered: 0, failed: 0, dead: 0 };
  for (const row of counts) summary[String(row.status)] = Number(row.count ?? 0);
  return {
    summary,
    items: rows.map((row) => ({
      id: String(row.id),
      targetId: String(row.target_id),
      targetName: row.target_name ? String(row.target_name) : null,
      targetKind: row.target_kind ? String(row.target_kind) : null,
      auditEventId: String(row.audit_event_id),
      status: String(row.status) as AuditExportDelivery["status"],
      attempts: Number(row.attempts ?? 0),
      nextAttemptAt: new Date(row.next_attempt_at as string).toISOString(),
      lastError: row.last_error ? String(row.last_error) : null,
      deliveredAt: row.delivered_at ? new Date(row.delivered_at as string).toISOString() : null,
      createdAt: new Date(row.created_at as string).toISOString(),
    })),
  };
}

export async function retryAuditExportDeliveries(orgId: string): Promise<number> {
  const rows = await db()`
    UPDATE audit_export_deliveries
       SET status = 'pending', attempts = 0, next_attempt_at = now(), last_error = NULL
     WHERE org_id = ${orgId} AND status IN ('pending', 'failed', 'dead')
     RETURNING id
  `;
  return rows.length;
}

function sendSyslog(endpoint: string, line: string): Promise<void> {
  const index = endpoint.lastIndexOf(":");
  if (index <= 0) return Promise.reject(new Error("Invalid syslog endpoint"));
  const host = endpoint.slice(0, index).replace(/^\[|\]$/g, "");
  const port = Number(endpoint.slice(index + 1));
  if (!Number.isFinite(port) || port < 1 || port > 65535) {
    return Promise.reject(new Error("Invalid syslog port"));
  }
  const family = isIP(host) === 6 ? "udp6" : "udp4";
  return new Promise((resolve, reject) => {
    const socket = createSocket(family);
    const timer = setTimeout(() => {
      socket.close();
      reject(new Error("Syslog delivery timed out"));
    }, 5_000);
    const finish = (error?: Error) => {
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        // already closed
      }
      if (error) reject(error);
      else resolve();
    };
    socket.on("error", (error) => finish(error));
    socket.send(Buffer.from(line), port, host, (error) => finish(error ?? undefined));
  });
}

function otlpBody(orgId: string, event: AuditEventPayload): string {
  return JSON.stringify({
    resourceLogs: [
      {
        resource: {
          attributes: [
            { key: "service.name", value: { stringValue: "tessera-api" } },
            { key: "tessera.org_id", value: { stringValue: orgId } },
          ],
        },
        scopeLogs: [
          {
            scope: { name: "tessera.audit" },
            logRecords: [
              {
                timeUnixNano: String(Date.parse(event.createdAt) * 1_000_000),
                severityText:
                  event.action.includes("revoked") || event.action.includes("frozen") ? "WARN" : "INFO",
                body: { stringValue: JSON.stringify(event) },
                attributes: [
                  { key: "audit.action", value: { stringValue: event.action } },
                  ...(event.target ? [{ key: "audit.target", value: { stringValue: event.target } }] : []),
                ],
              },
            ],
          },
        ],
      },
    ],
  });
}

async function deliverPayload(
  target: Pick<AuditExportTarget, "kind" | "endpoint">,
  payload: AuditEventPayload,
): Promise<void> {
  // Re-validate at delivery time: targets could have been written before stricter rules.
  const endpoint = validateEndpoint(target.kind, target.endpoint);
  if (target.kind === "syslog_udp") {
    await sendSyslog(endpoint, `<134>1 ${payload.createdAt} tessera audit - - - ${JSON.stringify(payload)}`);
    return;
  }
  if (target.kind === "webhook") {
    await safeWebhookPost({
      url: endpoint,
      headers: { "content-type": "application/json", "x-tessera-event": "audit" },
      body: JSON.stringify(payload),
    });
    return;
  }
  const response = await safeWebhookPost({
    url: endpoint,
    headers: { "content-type": "application/json" },
    body: otlpBody(payload.orgId, payload),
    timeoutMs: 10_000,
  });
  if (response.status < 200 || response.status >= 300) {
    throw new Error(`OTLP export returned ${response.status}`);
  }
}

function backoffSeconds(attempts: number): number {
  return Math.min(3_600, 30 * 2 ** Math.max(0, attempts - 1));
}

export async function processAuditExportDeliveries(options: {
  orgId?: string;
  auditEventId?: string;
  limit?: number;
} = {}): Promise<{ processed: number; delivered: number; retried: number; dead: number }> {
  const limit = Math.min(Math.max(options.limit ?? 50, 1), 200);
  const candidates = await db()`
    SELECT d.id, d.org_id, d.target_id, d.audit_event_id, d.payload, d.attempts,
           t.kind, t.endpoint, t.enabled
      FROM audit_export_deliveries d
      JOIN audit_export_targets t ON t.id = d.target_id
     WHERE d.status = 'pending'
       AND d.next_attempt_at <= now()
       AND (${options.orgId ?? null}::uuid IS NULL OR d.org_id = ${options.orgId ?? null}::uuid)
       AND (${options.auditEventId ?? null}::text IS NULL OR d.audit_event_id = ${options.auditEventId ?? null}::text)
     ORDER BY d.created_at ASC
     LIMIT ${limit}
  `;
  let delivered = 0;
  let retried = 0;
  let dead = 0;
  for (const row of candidates) {
    const claimed = await db()`
      UPDATE audit_export_deliveries
         SET attempts = attempts + 1
       WHERE id = ${row.id as string} AND status = 'pending'
       RETURNING attempts
    `;
    if (!claimed[0]) continue;
    const attempts = Number(claimed[0].attempts ?? 1);
    if (!row.enabled) {
      await db()`
        UPDATE audit_export_deliveries
           SET status = 'dead', last_error = 'Export target is disabled', next_attempt_at = now()
         WHERE id = ${row.id as string}
      `;
      dead += 1;
      continue;
    }
    const payload = row.payload as AuditEventPayload;
    try {
      await deliverPayload(
        { kind: String(row.kind) as AuditExportTarget["kind"], endpoint: String(row.endpoint) },
        payload,
      );
      await db()`
        UPDATE audit_export_deliveries
           SET status = 'delivered', delivered_at = now(), last_error = NULL
         WHERE id = ${row.id as string}
      `;
      delivered += 1;
    } catch (error) {
      const message = (error instanceof Error ? error.message : String(error)).slice(0, 500);
      if (attempts >= MAX_ATTEMPTS) {
        await db()`
          UPDATE audit_export_deliveries
             SET status = 'dead', last_error = ${message}
           WHERE id = ${row.id as string}
        `;
        dead += 1;
      } else {
        const delay = backoffSeconds(attempts);
        await db()`
          UPDATE audit_export_deliveries
             SET last_error = ${message},
                 next_attempt_at = now() + (${delay} || ' seconds')::interval
           WHERE id = ${row.id as string}
        `;
        retried += 1;
      }
    }
  }
  return { processed: candidates.length, delivered, retried, dead };
}

/**
 * Durable audit export: enqueue one delivery row per enabled target, then attempt immediate
 * delivery. Failed attempts stay queued with exponential backoff and are retried by the worker.
 */
export async function exportAuditEvent(
  orgId: string,
  event: {
    id: string;
    action: string;
    target: string | null;
    actorType: string;
    actorUserId?: string | null;
    details: Record<string, unknown>;
    createdAt: string;
  },
): Promise<void> {
  let targets: AuditExportTarget[] = [];
  try {
    targets = await listAuditExportTargets(orgId);
  } catch {
    return;
  }
  const enabled = targets.filter((target) => target.enabled);
  if (!enabled.length) return;
  const payload: AuditEventPayload = { event: "audit", orgId, ...event };
  for (const target of enabled) {
    await db()`
      INSERT INTO audit_export_deliveries
        (id, org_id, target_id, audit_event_id, payload, status, next_attempt_at)
      VALUES
        (${randomUUID()}, ${orgId}, ${target.id}, ${event.id}, ${db().json(payload as never)},
         'pending', now())
      ON CONFLICT (target_id, audit_event_id) DO NOTHING
    `;
  }
  await processAuditExportDeliveries({ orgId, auditEventId: event.id, limit: enabled.length });
}
