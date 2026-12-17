import { AsyncLocalStorage } from "node:async_hooks";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import postgres, { type Sql } from "postgres";

import { env, isProduction } from "./env.js";

let client: Sql | null = null;
const transactionScope = new AsyncLocalStorage<Sql>();
const afterCommitScope = new AsyncLocalStorage<Array<() => Promise<void> | void>>();

export const controlPlaneRlsEnabled = env.CONTROL_PLANE_RLS;

function connectRoot(): Sql {
  if (!client) {
    client = postgres(env.DATABASE_URL, {
      max: 10,
      idle_timeout: 20,
      connect_timeout: 10,
      connection: {
        application_name: "tessera-api",
        statement_timeout: 15_000,
        lock_timeout: 5_000,
        idle_in_transaction_session_timeout: 10_000,
      },
      onnotice: () => {},
    });
  }
  return client;
}

export function db(): Sql {
  return transactionScope.getStore() ?? connectRoot();
}

const CONTROL_PLANE_RLS_TABLES = [
  "orgs",
  "memberships",
  "invites",
  "sessions",
  "environments",
  "agents",
  "agent_keys",
  "actions",
  "action_reviews",
  "usage_daily",
  "verification_links",
  "evidence_packs",
  "audit_log",
  "webhook_endpoints",
  "webhook_deliveries",
  "integration_connections",
  "billing_subscriptions",
  "scim_tokens",
  "scim_groups",
  "policy_change_requests",
  "evidence_pack_comments",
  "evidence_pack_acceptances",
  "approval_escalation_settings",
  "approval_notification_events",
  "workload_identities",
  "evidence_pack_schedules",
  "policy_test_fixtures",
  "tool_registry_metadata",
  "environment_freezes",
  "approval_votes",
  "audit_export_targets",
  "revocation_drills",
  "org_sso_configs",
  "audit_export_deliveries",
  "workload_identity_tokens",
] as const;

/** Production must fail closed if migration 015 policies are missing. */
export async function assertControlPlaneRlsPolicies(): Promise<void> {
  if (!isProduction) return;
  const rows = await db()`
    SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
           (SELECT count(*) FROM pg_policies p
             WHERE p.schemaname = 'public' AND p.tablename = c.relname) AS policies
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
  `;
  const byName = new Map(rows.map((row) => [String(row.relname), row]));
  const missing = CONTROL_PLANE_RLS_TABLES.filter((name) => {
    const row = byName.get(name);
    return !row || row.relrowsecurity !== true || row.relforcerowsecurity !== true || Number(row.policies) < 1;
  });
  if (missing.length > 0) {
    throw new Error(`control-plane RLS is incomplete for: ${missing.join(", ")}; run migration 015`);
  }
}

/** Production must not run the control plane as a Postgres superuser. */
export async function assertProductionDatabaseRole(): Promise<void> {
  if (!isProduction) return;
  const rows = await db()`
    SELECT current_user,
           current_setting('is_superuser') AS is_superuser,
           COALESCE((SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user), false) AS bypassrls
  `;
  const role = rows[0] as
    | { current_user?: string; is_superuser?: string; bypassrls?: boolean }
    | undefined;
  if (role?.is_superuser === "on" || role?.bypassrls === true) {
    throw new Error(
      `DATABASE_URL user '${role.current_user ?? "unknown"}' can bypass RLS (superuser or BYPASSRLS); use the non-superuser tessera_app role`,
    );
  }
}

/** Schedule work that must run only after the current transaction commits. */
export function runAfterCommit(fn: () => Promise<void> | void): void {
  const callbacks = afterCommitScope.getStore();
  if (callbacks) {
    callbacks.push(fn);
    return;
  }
  void Promise.resolve().then(fn).catch(() => {});
}

function flushAfterCommit(callbacks: Array<() => Promise<void> | void>): void {
  for (const callback of callbacks) {
    void Promise.resolve().then(callback).catch(() => {});
  }
}

/** Run a tenant request inside a transaction with the control-plane RLS GUC set. */
export async function withOrgContext<T>(orgId: string, fn: () => Promise<T>): Promise<T> {
  if (!controlPlaneRlsEnabled || transactionScope.getStore()) return fn();
  const callbacks: Array<() => Promise<void> | void> = [];
  const result = await (db().begin(async (tx) => {
    await tx`
      SELECT set_config('app.rls', '1', true),
             set_config('app.org_id', ${orgId}, true),
             set_config('app.admin', '0', true)
    `;
    return transactionScope.run(tx as unknown as Sql, () => afterCommitScope.run(callbacks, fn));
  }) as unknown as Promise<T>);
  flushAfterCommit(callbacks);
  return result;
}

/**
 * Serialize a short read-check-write section for one organization (for example seat-count
 * checks followed by membership insertion). Takes a transaction-scoped advisory lock, reusing
 * the current request transaction when one exists.
 */
export async function withOrgWriteLock<T>(orgId: string, fn: () => Promise<T>): Promise<T> {
  const existing = transactionScope.getStore();
  if (existing) {
    await existing`SELECT pg_advisory_xact_lock(hashtext(${orgId})::bigint)`;
    return fn();
  }
  const callbacks: Array<() => Promise<void> | void> = [];
  const result = await (db().begin(async (tx) => {
    if (controlPlaneRlsEnabled) {
      await tx`
        SELECT set_config('app.rls', '1', true),
               set_config('app.org_id', ${orgId}, true),
               set_config('app.admin', '0', true)
      `;
    }
    await tx`SELECT pg_advisory_xact_lock(hashtext(${orgId})::bigint)`;
    return transactionScope.run(tx as unknown as Sql, () => afterCommitScope.run(callbacks, fn));
  }) as unknown as Promise<T>);
  flushAfterCommit(callbacks);
  return result;
}

/** Run an explicitly privileged operation (identity bootstrap, cleanup, webhook worker). */
export async function withAdminContext<T>(fn: () => Promise<T>): Promise<T> {
  if (!controlPlaneRlsEnabled || transactionScope.getStore()) return fn();
  const callbacks: Array<() => Promise<void> | void> = [];
  const result = await (db().begin(async (tx) => {
    await tx`
      SELECT set_config('app.rls', '1', true),
             set_config('app.org_id', '', true),
             set_config('app.admin', '1', true)
    `;
    return transactionScope.run(tx as unknown as Sql, () => afterCommitScope.run(callbacks, fn));
  }) as unknown as Promise<T>);
  flushAfterCommit(callbacks);
  return result;
}

/** Open a separate privileged transaction even when a request transaction is active. */
export async function withDetachedAdminContext<T>(fn: () => Promise<T>): Promise<T> {
  if (!controlPlaneRlsEnabled) return fn();
  const callbacks: Array<() => Promise<void> | void> = [];
  const result = await (connectRoot().begin(async (tx) => {
    await tx`
      SELECT set_config('app.rls', '1', true),
             set_config('app.org_id', '', true),
             set_config('app.admin', '1', true)
    `;
    return transactionScope.run(tx as unknown as Sql, () => afterCommitScope.run(callbacks, fn));
  }) as unknown as Promise<T>);
  flushAfterCommit(callbacks);
  return result;
}

/** Escape hatch for code that must not inherit a request transaction (use deliberately). */
export function detachedDb(): Sql {
  return connectRoot();
}

export async function closeDb(): Promise<void> {
  if (client) {
    await client.end({ timeout: 5 });
    client = null;
  }
}

const HERE = dirname(fileURLToPath(import.meta.url));
const MIGRATIONS = join(HERE, "..", "migrations");

/** Run the idempotent SQL migrations in lexical order. */
export async function migrate(): Promise<void> {
  const connection = await db().reserve();
  try {
    await connection`SELECT pg_advisory_lock(hashtext('tessera_api_migrations'))`;
    await connection`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        name TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )
    `;
    const files = readdirSync(MIGRATIONS)
      .filter((file) => file.endsWith(".sql"))
      .sort();
    for (const file of files) {
      const applied = await connection`
        SELECT 1 FROM schema_migrations WHERE name = ${file}
      `;
      if (applied.length > 0) continue;
      const body = readFileSync(join(MIGRATIONS, file), "utf8");
      await connection.unsafe("BEGIN");
      try {
        await connection.unsafe(body);
        await connection`INSERT INTO schema_migrations (name) VALUES (${file})`;
        await connection.unsafe("COMMIT");
      } catch (error) {
        await connection.unsafe("ROLLBACK").catch(() => {});
        throw error;
      }
    }
  } finally {
    await connection`
      SELECT pg_advisory_unlock(hashtext('tessera_api_migrations'))
    `.catch(() => {});
    connection.release();
  }
}
