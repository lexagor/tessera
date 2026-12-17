//! Postgres-backed approval holds.
//!
//! Durable so a broker restart does not silently release (or lose) a pending approval: a
//! restarted broker still sees the hold, and its expiry still fails closed.

use async_trait::async_trait;
use sqlx::{PgPool, Row};

use crate::approvals::{ApprovalRequest, ApprovalStatus, ApprovalStore, Approver};
use crate::error::BrokerError;

const DDL: &str = r#"
CREATE TABLE IF NOT EXISTS approval_requests (
    tenant              TEXT             NOT NULL,
    action_id           TEXT             NOT NULL,
    agent_id            TEXT             NOT NULL,
    user_id             TEXT             NOT NULL,
    tool                TEXT             NOT NULL,
    resource            TEXT             NOT NULL,
    intent              TEXT             NOT NULL,
    args                JSONB            NOT NULL,
    args_hash           TEXT             NOT NULL,
    intent_hash         TEXT             NOT NULL,
    requested_scopes    JSONB            NOT NULL DEFAULT '[]'::jsonb,
    risk_class          TEXT,
    declared_purpose    TEXT,
    tool_schema_hash    TEXT,
    principal           JSONB            NOT NULL,
    agent_meta          JSONB            NOT NULL,
    policy_id           TEXT             NOT NULL,
    policy_version      INTEGER          NOT NULL,
    policy_hash         TEXT             NOT NULL,
    anomaly_score       DOUBLE PRECISION NOT NULL,
    ttl_seconds         INTEGER          NOT NULL,
    reason              TEXT             NOT NULL,
    created_at          TIMESTAMPTZ      NOT NULL,
    expires_at          TIMESTAMPTZ      NOT NULL,
    status              TEXT             NOT NULL,
    decided_at          TIMESTAMPTZ,
    approver            JSONB,
    note                TEXT,
    decision_event_hash TEXT,
    PRIMARY KEY (tenant, action_id)
);
CREATE INDEX IF NOT EXISTS approval_requests_pending
    ON approval_requests (tenant, status, created_at DESC);
ALTER TABLE approval_requests ADD COLUMN IF NOT EXISTS step_up BOOLEAN NOT NULL DEFAULT false;
"#;

pub struct PostgresApprovals {
    pool: PgPool,
}

impl PostgresApprovals {
    pub fn new(url: &str) -> Result<Self, BrokerError> {
        Ok(Self {
            pool: crate::db::connect_pool(url, 3)?,
        })
    }
}

fn map(err: sqlx::Error) -> BrokerError {
    BrokerError::Internal(format!("postgres: {err}"))
}

fn to_request(row: &sqlx::postgres::PgRow) -> Result<ApprovalRequest, BrokerError> {
    let status: String = row.get("status");
    let approver: Option<serde_json::Value> = row.get("approver");
    let created_at: chrono::DateTime<chrono::Utc> = row.get("created_at");
    let expires_at: chrono::DateTime<chrono::Utc> = row.get("expires_at");
    let decided_at: Option<chrono::DateTime<chrono::Utc>> = row.get("decided_at");
    let requested_scopes: serde_json::Value = row.get("requested_scopes");
    Ok(ApprovalRequest {
        tenant: row.get("tenant"),
        action_id: row.get("action_id"),
        agent_id: row.get("agent_id"),
        user_id: row.get("user_id"),
        tool: row.get("tool"),
        resource: row.get("resource"),
        intent: row.get("intent"),
        args: row.get("args"),
        args_hash: row.get("args_hash"),
        intent_hash: row.get("intent_hash"),
        requested_scopes: serde_json::from_value(requested_scopes).unwrap_or_default(),
        risk_class: row.get("risk_class"),
        declared_purpose: row.get("declared_purpose"),
        tool_schema_hash: row.get("tool_schema_hash"),
        principal: row.get("principal"),
        agent_meta: row.get("agent_meta"),
        policy_id: row.get("policy_id"),
        policy_version: u32::try_from(row.get::<i32, _>("policy_version"))
            .map_err(|_| BrokerError::Internal("invalid approval policy_version".into()))?,
        policy_hash: row.get("policy_hash"),
        anomaly_score: row.get("anomaly_score"),
        ttl_seconds: u32::try_from(row.get::<i32, _>("ttl_seconds"))
            .map_err(|_| BrokerError::Internal("invalid approval ttl_seconds".into()))?,
        reason: row.get("reason"),
        created_at: created_at.to_rfc3339(),
        expires_at: expires_at.to_rfc3339(),
        status: status.parse()?,
        decided_at: decided_at.map(|at| at.to_rfc3339()),
        approver: approver
            .map(serde_json::from_value::<Approver>)
            .transpose()
            .map_err(|e| BrokerError::Internal(format!("invalid approver: {e}")))?,
        note: row.get("note"),
        decision_event_hash: row.get("decision_event_hash"),
        step_up: row.get("step_up"),
    })
}

#[async_trait]
impl ApprovalStore for PostgresApprovals {
    async fn migrate(&self) -> Result<(), BrokerError> {
        sqlx::raw_sql(DDL).execute(&self.pool).await.map_err(map)?;
        Ok(())
    }

    async fn put(&self, request: ApprovalRequest) -> Result<(), BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, &request.tenant).await?;
        sqlx::query(
            "INSERT INTO approval_requests (
                tenant, action_id, agent_id, user_id, tool, resource, intent, args, args_hash,
                intent_hash, requested_scopes, risk_class, declared_purpose, tool_schema_hash,
                principal, agent_meta, policy_id, policy_version, policy_hash, anomaly_score,
                ttl_seconds, reason, created_at, expires_at, status, step_up
             ) VALUES (
                $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,
                $22,$23,$24,$25,$26
             )
             ON CONFLICT (tenant, action_id) DO NOTHING",
        )
        .bind(&request.tenant)
        .bind(&request.action_id)
        .bind(&request.agent_id)
        .bind(&request.user_id)
        .bind(&request.tool)
        .bind(&request.resource)
        .bind(&request.intent)
        .bind(&request.args)
        .bind(&request.args_hash)
        .bind(&request.intent_hash)
        .bind(serde_json::to_value(&request.requested_scopes).unwrap_or_default())
        .bind(&request.risk_class)
        .bind(&request.declared_purpose)
        .bind(&request.tool_schema_hash)
        .bind(&request.principal)
        .bind(&request.agent_meta)
        .bind(&request.policy_id)
        .bind(request.policy_version as i32)
        .bind(&request.policy_hash)
        .bind(request.anomaly_score)
        .bind(request.ttl_seconds as i32)
        .bind(&request.reason)
        .bind(parse_time(&request.created_at)?)
        .bind(parse_time(&request.expires_at)?)
        .bind(request.status.as_str())
        .bind(request.step_up)
        .execute(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        Ok(())
    }

    async fn get(
        &self,
        tenant: &str,
        action_id: &str,
    ) -> Result<Option<ApprovalRequest>, BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, tenant).await?;
        let row =
            sqlx::query("SELECT * FROM approval_requests WHERE tenant = $1 AND action_id = $2")
                .bind(tenant)
                .bind(action_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map)?;
        tx.commit().await.map_err(map)?;
        row.as_ref().map(to_request).transpose()
    }

    async fn find_pending(
        &self,
        tenant: &str,
        agent_id: &str,
        user_id: &str,
        tool: &str,
        args_hash: &str,
    ) -> Result<Option<ApprovalRequest>, BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, tenant).await?;
        let row = sqlx::query(
            "SELECT * FROM approval_requests
              WHERE tenant = $1 AND agent_id = $2 AND user_id = $3 AND tool = $4
                AND args_hash = $5 AND status = 'pending' AND expires_at > now()
              ORDER BY created_at DESC LIMIT 1",
        )
        .bind(tenant)
        .bind(agent_id)
        .bind(user_id)
        .bind(tool)
        .bind(args_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        row.as_ref().map(to_request).transpose()
    }

    async fn list(
        &self,
        tenant: &str,
        status: Option<ApprovalStatus>,
    ) -> Result<Vec<ApprovalRequest>, BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, tenant).await?;
        let rows = sqlx::query(
            "SELECT * FROM approval_requests
              WHERE tenant = $1 AND ($2::text IS NULL OR status = $2)
              ORDER BY created_at DESC LIMIT 200",
        )
        .bind(tenant)
        .bind(status.map(|status| status.as_str()))
        .fetch_all(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        rows.iter().map(to_request).collect()
    }

    async fn transition(
        &self,
        tenant: &str,
        action_id: &str,
        next: &ApprovalRequest,
    ) -> Result<Option<ApprovalRequest>, BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, tenant).await?;
        // The `status = 'pending'` predicate is the single-winner guarantee: a second
        // approver (or a replica racing the first) updates zero rows and gets `None`.
        let row = sqlx::query(
            "UPDATE approval_requests SET
                status = $3, decided_at = $4, approver = $5, note = $6, decision_event_hash = $7
              WHERE tenant = $1 AND action_id = $2 AND status = 'pending' AND expires_at > now()
              RETURNING *",
        )
        .bind(tenant)
        .bind(action_id)
        .bind(next.status.as_str())
        .bind(
            next.decided_at
                .as_deref()
                .map(parse_time)
                .transpose()?
                .unwrap_or_else(chrono::Utc::now),
        )
        .bind(
            next.approver
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(|e| BrokerError::Internal(format!("serialize approver: {e}")))?,
        )
        .bind(&next.note)
        .bind(&next.decision_event_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        row.as_ref().map(to_request).transpose()
    }

    async fn set_decision_event(
        &self,
        tenant: &str,
        action_id: &str,
        event_hash: &str,
    ) -> Result<(), BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, tenant).await?;
        sqlx::query(
            "UPDATE approval_requests SET decision_event_hash = $3
              WHERE tenant = $1 AND action_id = $2",
        )
        .bind(tenant)
        .bind(action_id)
        .bind(event_hash)
        .execute(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        Ok(())
    }

    async fn expire_due(
        &self,
        tenant: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Vec<ApprovalRequest>, BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, tenant).await?;
        let rows = sqlx::query(
            "UPDATE approval_requests
                SET status = 'expired', decided_at = $2
              WHERE tenant = $1 AND status = 'pending' AND expires_at <= $2
              RETURNING *",
        )
        .bind(tenant)
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        rows.iter().map(to_request).collect()
    }

    async fn prune_before(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, BrokerError> {
        let result = sqlx::query(
            "DELETE FROM approval_requests
              WHERE status <> 'pending'
                AND COALESCE(decided_at, expires_at) < $1",
        )
        .bind(cutoff)
        .execute(&self.pool)
        .await
        .map_err(map)?;
        Ok(result.rows_affected())
    }
}

fn parse_time(value: &str) -> Result<chrono::DateTime<chrono::Utc>, BrokerError> {
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|at| at.with_timezone(&chrono::Utc))
        .map_err(|e| BrokerError::Internal(format!("invalid approval timestamp: {e}")))
}
