-- Approval notification settings and escalation events.
-- Escalation events are deduplicated per (action_id, level) so the background worker can run
-- frequently without spamming approvers.

CREATE TABLE IF NOT EXISTS approval_escalation_settings (
    id                    UUID PRIMARY KEY,
    org_id                UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    environment_id        UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    enabled               BOOLEAN NOT NULL DEFAULT true,
    reminder_minutes      INTEGER NOT NULL DEFAULT 3 CHECK (reminder_minutes >= 1 AND reminder_minutes <= 1440),
    escalate_minutes      INTEGER NOT NULL DEFAULT 7 CHECK (escalate_minutes >= 1 AND escalate_minutes <= 1440),
    notify_on_request     BOOLEAN NOT NULL DEFAULT true,
    escalation_recipients TEXT[] NOT NULL DEFAULT '{}'::text[],
    updated_by            UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, environment_id),
    CHECK (escalate_minutes >= reminder_minutes)
);

CREATE TABLE IF NOT EXISTS approval_notification_events (
    id             UUID PRIMARY KEY,
    org_id         UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    action_id      TEXT NOT NULL,
    level          TEXT NOT NULL CHECK (level IN ('requested', 'reminder', 'escalated')),
    recipients     TEXT[] NOT NULL DEFAULT '{}'::text[],
    channels       TEXT[] NOT NULL DEFAULT '{}'::text[],
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (action_id, level)
);
CREATE INDEX IF NOT EXISTS approval_notification_events_env_idx
    ON approval_notification_events (org_id, environment_id, created_at DESC);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['approval_escalation_settings', 'approval_notification_events'] LOOP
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
