//! Postgres-backed provider attestation endpoints and processed events.
//!
//! Both tables are RLS-protected. Endpoint resolution by URL token runs without a tenant GUC
//! (the token is what identifies the tenant), which the policies treat as administrative
//! access; every other query is tenant-scoped.

use async_trait::async_trait;
use sqlx::{PgPool, Row};

use crate::attestations::{AttestationEndpoint, AttestationStore, RecordedEvent};
use crate::error::BrokerError;

const DDL: &str = r#"
CREATE TABLE IF NOT EXISTS provider_attestation_endpoints (
    id                TEXT             PRIMARY KEY,
    tenant            TEXT             NOT NULL,
    provider          TEXT             NOT NULL,
    token_hash        TEXT             NOT NULL UNIQUE,
    secret            TEXT             NOT NULL,
    tolerance_seconds BIGINT           NOT NULL,
    created_at        TIMESTAMPTZ      NOT NULL,
    revoked_at        TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS provider_attestation_endpoints_tenant
    ON provider_attestation_endpoints (tenant, created_at DESC);
CREATE TABLE IF NOT EXISTS provider_attestation_events (
    tenant      TEXT             NOT NULL,
    provider    TEXT             NOT NULL,
    event_id    TEXT             NOT NULL,
    event_hash  TEXT             NOT NULL,
    action_id   TEXT,
    outcome     TEXT             NOT NULL,
    received_at TIMESTAMPTZ      NOT NULL,
    PRIMARY KEY (tenant, provider, event_id)
);
CREATE INDEX IF NOT EXISTS provider_attestation_events_tenant
    ON provider_attestation_events (tenant, received_at DESC);
"#;

pub struct PostgresAttestations {
    pool: PgPool,
}

impl PostgresAttestations {
    pub fn new(url: &str) -> Result<Self, BrokerError> {
        Ok(Self {
            pool: crate::db::connect_pool(url, 3)?,
        })
    }
}

fn map(err: sqlx::Error) -> BrokerError {
    BrokerError::Internal(format!("postgres: {err}"))
}

fn to_endpoint(row: &sqlx::postgres::PgRow) -> Result<AttestationEndpoint, BrokerError> {
    let created_at: chrono::DateTime<chrono::Utc> = row.get("created_at");
    let revoked_at: Option<chrono::DateTime<chrono::Utc>> = row.get("revoked_at");
    let tolerance: i64 = row.get("tolerance_seconds");
    Ok(AttestationEndpoint {
        id: row.get("id"),
        tenant: row.get("tenant"),
        provider: row.get("provider"),
        token_hash: row.get("token_hash"),
        secret: row.get("secret"),
        tolerance_seconds: u64::try_from(tolerance)
            .map_err(|_| BrokerError::Internal("invalid endpoint tolerance".into()))?,
        created_at: created_at.to_rfc3339(),
        revoked_at: revoked_at.map(|at| at.to_rfc3339()),
    })
}

fn to_event(row: &sqlx::postgres::PgRow) -> Result<RecordedEvent, BrokerError> {
    let received_at: chrono::DateTime<chrono::Utc> = row.get("received_at");
    Ok(RecordedEvent {
        tenant: row.get("tenant"),
        provider: row.get("provider"),
        event_id: row.get("event_id"),
        event_hash: row.get("event_hash"),
        action_id: row.get("action_id"),
        outcome: row.get("outcome"),
        received_at: received_at.to_rfc3339(),
    })
}

fn parse_time(value: &str) -> Result<chrono::DateTime<chrono::Utc>, BrokerError> {
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|at| at.with_timezone(&chrono::Utc))
        .map_err(|e| BrokerError::Internal(format!("bad timestamp '{value}': {e}")))
}

#[async_trait]
impl AttestationStore for PostgresAttestations {
    async fn migrate(&self) -> Result<(), BrokerError> {
        sqlx::raw_sql(DDL).execute(&self.pool).await.map_err(map)?;
        Ok(())
    }

    async fn put_endpoint(&self, endpoint: AttestationEndpoint) -> Result<(), BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, &endpoint.tenant).await?;
        sqlx::query(
            "INSERT INTO provider_attestation_endpoints (
                id, tenant, provider, token_hash, secret, tolerance_seconds, created_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&endpoint.id)
        .bind(&endpoint.tenant)
        .bind(&endpoint.provider)
        .bind(&endpoint.token_hash)
        .bind(&endpoint.secret)
        .bind(endpoint.tolerance_seconds as i64)
        .bind(parse_time(&endpoint.created_at)?)
        .execute(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        Ok(())
    }

    async fn endpoint_by_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<AttestationEndpoint>, BrokerError> {
        // No tenant GUC: the token identifies the tenant.
        let row = sqlx::query("SELECT * FROM provider_attestation_endpoints WHERE token_hash = $1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(map)?;
        row.as_ref().map(to_endpoint).transpose()
    }

    async fn endpoint(
        &self,
        tenant: &str,
        id: &str,
    ) -> Result<Option<AttestationEndpoint>, BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, tenant).await?;
        let row = sqlx::query(
            "SELECT * FROM provider_attestation_endpoints WHERE tenant = $1 AND id = $2",
        )
        .bind(tenant)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        row.as_ref().map(to_endpoint).transpose()
    }

    async fn list_endpoints(&self, tenant: &str) -> Result<Vec<AttestationEndpoint>, BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, tenant).await?;
        let rows = sqlx::query(
            "SELECT * FROM provider_attestation_endpoints
              WHERE tenant = $1 ORDER BY created_at DESC LIMIT 200",
        )
        .bind(tenant)
        .fetch_all(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        rows.iter().map(to_endpoint).collect()
    }

    async fn revoke_endpoint(&self, tenant: &str, id: &str, at: &str) -> Result<bool, BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, tenant).await?;
        let result = sqlx::query(
            "UPDATE provider_attestation_endpoints SET revoked_at = $3
              WHERE tenant = $1 AND id = $2 AND revoked_at IS NULL",
        )
        .bind(tenant)
        .bind(id)
        .bind(parse_time(at)?)
        .execute(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        Ok(result.rows_affected() > 0)
    }

    async fn record_event(&self, event: RecordedEvent) -> Result<bool, BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, &event.tenant).await?;
        let result = sqlx::query(
            "INSERT INTO provider_attestation_events (
                tenant, provider, event_id, event_hash, action_id, outcome, received_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT (tenant, provider, event_id) DO NOTHING",
        )
        .bind(&event.tenant)
        .bind(&event.provider)
        .bind(&event.event_id)
        .bind(&event.event_hash)
        .bind(&event.action_id)
        .bind(&event.outcome)
        .bind(parse_time(&event.received_at)?)
        .execute(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        Ok(result.rows_affected() > 0)
    }

    async fn release_event(
        &self,
        tenant: &str,
        provider: &str,
        event_id: &str,
    ) -> Result<(), BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, tenant).await?;
        sqlx::query(
            "DELETE FROM provider_attestation_events
              WHERE tenant = $1 AND provider = $2 AND event_id = $3",
        )
        .bind(tenant)
        .bind(provider)
        .bind(event_id)
        .execute(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        Ok(())
    }

    async fn events(&self, tenant: &str, limit: usize) -> Result<Vec<RecordedEvent>, BrokerError> {
        let mut tx = crate::db::tenant_tx(&self.pool, tenant).await?;
        let rows = sqlx::query(
            "SELECT * FROM provider_attestation_events
              WHERE tenant = $1 ORDER BY received_at DESC LIMIT $2",
        )
        .bind(tenant)
        .bind(limit.min(200) as i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(map)?;
        tx.commit().await.map_err(map)?;
        rows.iter().map(to_event).collect()
    }
}
