-- Policy change approval workflow: draft policy changes are queued for a second owner/admin
-- before they are applied to the broker. Immutable snapshot of the proposed policy is kept
-- with the decision and audit metadata.

CREATE TABLE IF NOT EXISTS policy_change_requests (
    id              UUID PRIMARY KEY,
    org_id          UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    environment_id  UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    policy_id       TEXT NOT NULL,
    policy_version  INTEGER NOT NULL,
    proposed_policy JSONB NOT NULL,
    summary         JSONB NOT NULL DEFAULT '{}'::jsonb,
    note            TEXT,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'cancelled')),
    requested_by    UUID REFERENCES users(id) ON DELETE SET NULL,
    decided_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    decision_note   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at      TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS policy_change_requests_org_idx
    ON policy_change_requests (org_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS policy_change_requests_env_idx
    ON policy_change_requests (environment_id, status, created_at DESC);

ALTER TABLE policy_change_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_change_requests FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON policy_change_requests;
CREATE POLICY tenant_isolation ON policy_change_requests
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
