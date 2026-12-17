-- Workload identity tokens: short-lived, revocable credentials bound to an agent and a
-- workload subject (issuer + subject) for CI jobs, Kubernetes service accounts, and
-- non-human runtimes. The token is shown once; only its SHA-256 hash is stored.

CREATE TABLE IF NOT EXISTS workload_identities (
    id             UUID PRIMARY KEY,
    org_id         UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    agent_id       TEXT NOT NULL,
    name           TEXT NOT NULL,
    issuer         TEXT NOT NULL,
    subject        TEXT NOT NULL,
    token_hash     TEXT NOT NULL UNIQUE,
    created_by     UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ,
    revoked_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS workload_identities_env_idx
    ON workload_identities (org_id, environment_id, created_at DESC);

ALTER TABLE workload_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE workload_identities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON workload_identities;
CREATE POLICY tenant_isolation ON workload_identities
    USING (
        coalesce(current_setting('app.rls', true), '') <> '1'
        OR coalesce(current_setting('app.admin', true), '') = '1'
        OR org_id = nullif(current_setting('app.org_id', true), '')::uuid
    )
    WITH CHECK (
        coalesce(current_setting('app.rls', true), '') <> '1'
        OR coalesce(current_setting('app.admin', true), '') = '1'
        OR org_id = nullif(current_setting('app.org_id', true), '')::uuid
    );
