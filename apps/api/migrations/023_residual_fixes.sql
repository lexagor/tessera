-- Residual enterprise fixes:
--   * per-org SSO configuration
--   * durable audit export delivery queue with retry
--   * short-lived exchanged workload tokens (SPIFFE/OIDC/cloud federation)
--   * approval chat integrations, risk-based step-up policy settings

ALTER TABLE approval_escalation_settings
    ADD COLUMN IF NOT EXISTS slack_webhook_enc TEXT,
    ADD COLUMN IF NOT EXISTS teams_webhook_enc TEXT,
    ADD COLUMN IF NOT EXISTS risk_step_up_enabled BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS step_up_risk_level TEXT NOT NULL DEFAULT 'high'
        CHECK (step_up_risk_level IN ('medium', 'high', 'critical')),
    ADD COLUMN IF NOT EXISTS step_up_amount_threshold DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS step_up_new_tool BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS step_up_velocity_threshold INTEGER;

ALTER TABLE workload_identities
    ADD COLUMN IF NOT EXISTS jwks_url TEXT,
    ADD COLUMN IF NOT EXISTS audience TEXT,
    ADD COLUMN IF NOT EXISTS token_ttl_seconds INTEGER;

CREATE TABLE IF NOT EXISTS org_sso_configs (
    org_id              UUID PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    enabled             BOOLEAN NOT NULL DEFAULT true,
    issuer              TEXT NOT NULL,
    client_id           TEXT NOT NULL,
    client_secret_enc   TEXT NOT NULL,
    redirect_uri        TEXT NOT NULL,
    allowed_domains     TEXT[] NOT NULL DEFAULT '{}'::text[],
    allowed_emails      TEXT[] NOT NULL DEFAULT '{}'::text[],
    scopes              TEXT NOT NULL DEFAULT 'openid email profile',
    created_by          UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_export_deliveries (
    id              UUID PRIMARY KEY,
    org_id          UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    target_id       UUID NOT NULL REFERENCES audit_export_targets(id) ON DELETE CASCADE,
    audit_event_id  TEXT NOT NULL,
    payload         JSONB NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'delivered', 'failed', 'dead')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error      TEXT,
    delivered_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (target_id, audit_event_id)
);
CREATE INDEX IF NOT EXISTS audit_export_deliveries_due_idx
    ON audit_export_deliveries (status, next_attempt_at);
CREATE INDEX IF NOT EXISTS audit_export_deliveries_org_idx
    ON audit_export_deliveries (org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS workload_identity_tokens (
    id          UUID PRIMARY KEY,
    org_id      UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    identity_id UUID NOT NULL REFERENCES workload_identities(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS workload_identity_tokens_identity_idx
    ON workload_identity_tokens (identity_id, expires_at DESC);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'org_sso_configs', 'audit_export_deliveries', 'workload_identity_tokens'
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
