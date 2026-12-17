import { uuid } from "./crypto.js";
import { db, withDetachedAdminContext } from "./db.js";
import { exportAuditEvent } from "./audit-export.js";

export async function audit(input: {
  orgId: string;
  actorUserId?: string | null;
  actorType?: string;
  action: string;
  target?: string | null;
  details?: Record<string, unknown>;
}): Promise<void> {
  const id = uuid();
  const createdAt = new Date().toISOString();
  await db()`
    INSERT INTO audit_log (id, org_id, actor_user_id, actor_type, action, target, details)
    VALUES (
      ${id},
      ${input.orgId},
      ${input.actorUserId ?? null},
      ${input.actorType ?? "user"},
      ${input.action},
      ${input.target ?? null},
      ${db().json((input.details ?? {}) as never)}
    )
  `;
  // Run detached from the request transaction so a rolled-back/committed request cannot
  // interfere with durable export delivery.
  void withDetachedAdminContext(() =>
    exportAuditEvent(input.orgId, {
      id,
      action: input.action,
      target: input.target ?? null,
      actorType: input.actorType ?? "user",
      actorUserId: input.actorUserId ?? null,
      details: input.details ?? {},
      createdAt,
    }),
  ).catch(() => {});
}
