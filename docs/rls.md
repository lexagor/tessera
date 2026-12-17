# Row-Level Security (defense in depth)

Tessera scopes every query by `tenant`, but a future code change could forget a predicate.
Postgres row-level security closes that gap: once enabled, the database itself refuses
cross-tenant rows.

## Runtime role

Production should run the API and broker as `tessera_app`, a `NOSUPERUSER NOBYPASSRLS` role.
The production compose init script creates it on a fresh Postgres volume. Both services refuse
production startup if `DATABASE_URL` resolves to a superuser.

## Enable

After the first broker migration has created the broker tables:

```bash
psql "$DATABASE_URL" -f infra/sql/rls.sql
```

In the production compose stack:

```bash
docker compose -f infra/docker/docker-compose.yml \
  -f infra/docker/docker-compose.prod.yml exec -T postgres \
  psql -U tessera -d tessera -f /sql/rls.sql
```

This applies `ENABLE` + `FORCE ROW LEVEL SECURITY` and a `tenant_isolation` policy to every
tenant table (`receipt_chain` and its partitions, `policies`, `policy_versions`, `stripe_grants`,
`telemetry_*`, `revocations`, `api_keys`, `anchors`, `anchor_targets`, `approval_requests`,
`provider_attestation_endpoints`, `provider_attestation_events`, `key_events`, `tool_pins`,
`chain_checkpoints`, `alert_acks`, `alert_targets`, `remediation_policies`).

## How it works

The policy is:

```sql
USING (tenant = coalesce(nullif(current_setting('app.tenant', true), ''), tenant))
```

- **Tenant-scoped code paths** open their transaction via `db::tenant_tx(pool, tenant)`,
  which runs `set_config('app.tenant', $1, true)` (transaction-local). While set, the policy
  restricts every statement on those tables to that tenant — even a buggy unfiltered
  `SELECT`.
- **Administrative jobs** (scheduler sweeps, retention pruning, API-key bootstrap) do not set
  the GUC, so `current_setting(..., true)` is `NULL`, the `coalesce` falls back to the row's
  own tenant, and the policy allows the full cross-tenant scan.

Because the setting is transaction-local, it cannot leak to another request that reuses
the same pooled connection.

> **Gotchas.**
> - Postgres **superusers bypass RLS** entirely, and table owners bypass it unless
>   `FORCE ROW LEVEL SECURITY` is set (this script sets it). **Run the broker as a
>   non-superuser role** with table grants; otherwise RLS is a no-op.
> - The policy treats both `NULL` and `''` as "administrative access", because a custom GUC
>   can read back as an empty string on a reused connection. Tenant transactions always set a
>   real tenant id, so this fallback is only reachable by admin paths.

## Which code paths set `app.tenant`

| Store | Tenant-scoped methods | Admin methods (no GUC) |
|---|---|---|
| `chain_pg` | `head_hash`, `append`, `find`, `chain`, `len`, `agents_for_tenant` | `tenants`, `prune_idle_agents`, `truncate`, `migrate` |
| `policy_pg` | `list`, `get`, `upsert`, `delete` | `truncate`, `migrate` |
| `anchoring_pg` | `record`, `list`, `latest`, `pending`, `update`, target `set`/`get` | `truncate`, `migrate` |
| `telemetry_pg` | `record`, `stats` | `truncate`, `migrate` |
| `revocation_pg` | `revoke`, `is_revoked`, `list` | `truncate`, `migrate` |
| `auth_pg` | `create`, `list`, `revoke` | `authenticate` (looks up by key hash before the tenant is known) |
| `approvals_pg` | `put`, `get`, `list`, `transition`, `expire` | `migrate` |
| `attestations_pg` | `put_endpoint`, `endpoint`, `list_endpoints`, `revoke_endpoint`, `record_event`, `events` | `endpoint_by_token` (the webhook token is what identifies the tenant), `migrate` |

`authenticate` deliberately runs without the GUC: it maps a presented key to its tenant, so
the tenant is not yet known. It is keyed by a unique key hash and returns only the tenant id.

`attestations_pg::endpoint_by_token` is the same shape: a provider webhook carries no Tessera
key and no tenant header, so the 32-byte URL token (stored only as a SHA-256 hash) is the only
identifier. It returns exactly one endpoint row — tenant, provider, encrypted secret, tolerance —
and every subsequent read or write for that event runs inside `tenant_tx` for the tenant the
token resolved to.

## Verify

```bash
TEST_DATABASE_URL=postgres://user@127.0.0.1:5432/tessera_test \
  cargo test --manifest-path apps/broker/Cargo.toml --test rls_postgres
```

The test applies `rls.sql`, writes rows for two tenants, and asserts that an **unfiltered**
`SELECT count(*) FROM receipt_chain` returns only the current tenant's rows while an
administrative query still sees all of them.

## Automated check

`infra/scripts/check-rls.sh` is a read-only readiness check. It fails if a present tenant table
lacks `ENABLE`/`FORCE ROW LEVEL SECURITY` or has no policy; missing optional tables are skipped.

```bash
DATABASE_URL="$DATABASE_URL" RLS_REQUIRE_TABLES=1 infra/scripts/check-rls.sh

# On a Compose host:
POSTGRES_CONTAINER=docker-postgres-1 POSTGRES_PASSWORD="$POSTGRES_PASSWORD" \
  infra/scripts/check-rls.sh
```

CI runs this after the Rust/Postgres tests. Run it after applying migrations and after any
migration that creates a broker tenant table. A failure blocks the release.
