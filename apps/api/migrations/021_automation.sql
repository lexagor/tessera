-- Evidence pack automation, WORM/legal hold metadata, reviewer checklist sign-off,
-- policy test fixtures, scheduled policy activation, and rollback snapshots.

ALTER TABLE evidence_packs ADD COLUMN IF NOT EXISTS legal_hold BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE evidence_pack_acceptances
    ADD COLUMN IF NOT EXISTS checklist JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE TABLE IF NOT EXISTS evidence_pack_schedules (
    id                 UUID PRIMARY KEY,
    org_id             UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    environment_id     UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    enabled            BOOLEAN NOT NULL DEFAULT false,
    cadence            TEXT NOT NULL DEFAULT 'weekly' CHECK (cadence IN ('daily', 'weekly', 'monthly')),
    next_run_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    frameworks         TEXT[] NOT NULL DEFAULT ARRAY['soc2', 'iso42001', 'eu-ai-act', 'nist-ai-rmf', 'dora']::text[],
    since_days         INTEGER NOT NULL DEFAULT 30 CHECK (since_days >= 1 AND since_days <= 3650),
    recipients         TEXT[] NOT NULL DEFAULT '{}'::text[],
    slack_webhook_enc  TEXT,
    updated_by         UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, environment_id)
);
CREATE INDEX IF NOT EXISTS evidence_pack_schedules_due_idx
    ON evidence_pack_schedules (next_run_at) WHERE enabled = true;

CREATE TABLE IF NOT EXISTS policy_test_fixtures (
    id             UUID PRIMARY KEY,
    org_id         UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    policy_id      TEXT NOT NULL,
    fixture        JSONB NOT NULL,
    created_by     UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS policy_test_fixtures_env_idx
    ON policy_test_fixtures (org_id, environment_id, created_at DESC);

ALTER TABLE policy_change_requests
    ADD COLUMN IF NOT EXISTS activate_at TIMESTAMPTZ;
ALTER TABLE policy_change_requests
    ADD COLUMN IF NOT EXISTS previous_policy JSONB;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conrelid = 'policy_change_requests'::regclass
           AND conname = 'policy_change_requests_status_check'
    ) THEN
        ALTER TABLE policy_change_requests DROP CONSTRAINT policy_change_requests_status_check;
    END IF;
    ALTER TABLE policy_change_requests
        ADD CONSTRAINT policy_change_requests_status_check
        CHECK (status IN ('pending', 'scheduled', 'approved', 'rejected', 'cancelled'));
END $$;

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['evidence_pack_schedules', 'policy_test_fixtures'] LOOP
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
