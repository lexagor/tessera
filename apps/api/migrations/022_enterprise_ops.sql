-- Enterprise ops: tool metadata, environment freeze, approval quorum votes,
-- audit export targets, revocation drills, workload identity kind, approval quorum setting.

ALTER TABLE approval_escalation_settings
    ADD COLUMN IF NOT EXISTS approval_quorum INTEGER NOT NULL DEFAULT 1 CHECK (approval_quorum >= 1 AND approval_quorum <= 10);

ALTER TABLE workload_identities
    ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'token';

CREATE TABLE IF NOT EXISTS tool_registry_metadata (
    org_id             UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    environment_id     UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    tool               TEXT NOT NULL,
    risk_level         TEXT NOT NULL DEFAULT 'medium' CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
    policy_id          TEXT,
    redaction_fields   TEXT[] NOT NULL DEFAULT '{}'::text[],
    notes              TEXT,
    updated_by         UUID REFERENCES users(id) ON DELETE SET NULL,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (environment_id, tool)
);

CREATE TABLE IF NOT EXISTS environment_freezes (
    org_id         UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    frozen_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    reason         TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    thawed_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    thawed_at      TIMESTAMPTZ,
    PRIMARY KEY (org_id, environment_id)
);

CREATE TABLE IF NOT EXISTS approval_votes (
    id             UUID PRIMARY KEY,
    org_id         UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    action_id      TEXT NOT NULL,
    user_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    decision       TEXT NOT NULL CHECK (decision IN ('approve', 'reject')),
    note           TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (action_id, user_id)
);
CREATE INDEX IF NOT EXISTS approval_votes_action_idx ON approval_votes (action_id);

CREATE TABLE IF NOT EXISTS audit_export_targets (
    id          UUID PRIMARY KEY,
    org_id      UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('otlp_http', 'syslog_udp', 'webhook')),
    endpoint    TEXT NOT NULL,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    created_by  UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS revocation_drills (
    id            UUID PRIMARY KEY,
    org_id        UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    target        TEXT NOT NULL,
    status        TEXT NOT NULL,
    report        JSONB NOT NULL,
    report_digest TEXT NOT NULL,
    created_by    UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS revocation_drills_env_idx ON revocation_drills (org_id, environment_id, created_at DESC);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'tool_registry_metadata', 'environment_freezes', 'approval_votes',
        'audit_export_targets', 'revocation_drills'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
        EXECUTE format($fmt$
            CREATE POLICY tenant_isolation ON %I
                USING (
                    coalesce(current_setting('app.rls', true), '') <> '1'
                    OR coalesce(current_setting('app.admin', true), '') = '1'
                    OR org_id = nullif(current_setting('app.org_id', true), '')::uuid
                )
                WITH CHECK (
                    coalesce(current_setting('app.rls', true), '') <> '1'
                    OR coalesce(current_setting('app.admin', true), '') = '1'
                    OR org_id = nullif(current_setting('app.org_id', true), '')::uuid
                )
        $fmt$, t);
    END LOOP;
END $$;
