-- Reviewer review room: comments and acceptance records on shared evidence packs.
-- Reviewers authenticate with the pack share token; internal members use their session.

CREATE TABLE IF NOT EXISTS evidence_pack_comments (
    id             UUID PRIMARY KEY,
    pack_id        UUID NOT NULL REFERENCES evidence_packs(id) ON DELETE CASCADE,
    org_id         UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    author_kind    TEXT NOT NULL CHECK (author_kind IN ('reviewer', 'member')),
    author_name    TEXT,
    author_email   TEXT,
    author_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    body           TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at    TIMESTAMPTZ,
    resolved_by    UUID REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS evidence_pack_comments_pack_idx
    ON evidence_pack_comments (pack_id, created_at ASC);

CREATE TABLE IF NOT EXISTS evidence_pack_acceptances (
    id                    UUID PRIMARY KEY,
    pack_id               UUID NOT NULL REFERENCES evidence_packs(id) ON DELETE CASCADE,
    org_id                UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    environment_id        UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    decision              TEXT NOT NULL CHECK (decision IN ('accepted', 'accepted_with_gaps', 'changes_requested')),
    reviewer_name         TEXT NOT NULL,
    reviewer_email        TEXT,
    reviewer_organization TEXT,
    note                  TEXT,
    summary_hash          TEXT NOT NULL,
    acceptance_digest     TEXT NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS evidence_pack_acceptances_pack_idx
    ON evidence_pack_acceptances (pack_id, created_at DESC);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['evidence_pack_comments', 'evidence_pack_acceptances'] LOOP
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
