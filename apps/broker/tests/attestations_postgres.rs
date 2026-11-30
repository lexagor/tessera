//! Postgres-backed provider attestation storage (skipped unless `TEST_DATABASE_URL` is set).
//!
//! The interesting property here is asymmetric access: a provider webhook resolves its tenant
//! through the URL token with **no** tenant GUC, and everything after that is tenant-scoped.

use std::path::PathBuf;

use tessera_broker::attestations::{
    sha256_hex, AttestationEndpoint, AttestationStore, Provider, RecordedEvent,
};
use tessera_broker::attestations_pg::PostgresAttestations;

static DB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn db_url() -> Option<String> {
    std::env::var("TEST_DATABASE_URL")
        .ok()
        .filter(|s| !s.is_empty())
}

fn rls_sql() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../infra/sql/rls.sql");
    std::fs::read_to_string(path).expect("read rls.sql")
}

fn unique(prefix: &str) -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    format!(
        "{prefix}-{}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

fn endpoint(tenant: &str, id: &str, token: &str) -> AttestationEndpoint {
    AttestationEndpoint {
        id: id.to_string(),
        tenant: tenant.to_string(),
        provider: Provider::Stripe.as_str().to_string(),
        token_hash: sha256_hex(token),
        secret: "v1:not-a-real-envelope".to_string(),
        tolerance_seconds: 300,
        created_at: chrono::Utc::now().to_rfc3339(),
        revoked_at: None,
    }
}

fn event(tenant: &str, event_id: &str, outcome: &str) -> RecordedEvent {
    RecordedEvent {
        tenant: tenant.to_string(),
        provider: "stripe".to_string(),
        event_id: event_id.to_string(),
        event_hash: sha256_hex(event_id),
        action_id: Some("act_1".to_string()),
        outcome: outcome.to_string(),
        received_at: chrono::Utc::now().to_rfc3339(),
    }
}

#[tokio::test]
async fn token_lookup_is_global_but_reads_and_writes_are_tenant_scoped() {
    let Some(url) = db_url() else {
        eprintln!("skipping: TEST_DATABASE_URL not set");
        return;
    };
    let _guard = DB_LOCK.lock().await;
    let store = PostgresAttestations::new(&url).unwrap();
    store.migrate().await.unwrap();
    // Apply RLS the same way a deployment does, after tables exist.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    sqlx::raw_sql(&rls_sql()).execute(&pool).await.unwrap();

    let tenant_a = unique("tenant-a");
    let tenant_b = unique("tenant-b");
    let id_a = unique("att");
    let token_a = unique("token");
    store
        .put_endpoint(endpoint(&tenant_a, &id_a, &token_a))
        .await
        .unwrap();

    // A provider webhook knows only the token, so this lookup runs without a tenant GUC.
    let resolved = store
        .endpoint_by_token(&sha256_hex(&token_a))
        .await
        .unwrap()
        .expect("endpoint resolved from token");
    assert_eq!(resolved.tenant, tenant_a);
    assert_eq!(resolved.id, id_a);

    // Everything else is tenant-scoped: another tenant cannot see or revoke it.
    assert!(store.endpoint(&tenant_b, &id_a).await.unwrap().is_none());
    assert!(store.list_endpoints(&tenant_b).await.unwrap().is_empty());
    assert!(!store
        .revoke_endpoint(&tenant_b, &id_a, &chrono::Utc::now().to_rfc3339())
        .await
        .unwrap());
    assert_eq!(store.list_endpoints(&tenant_a).await.unwrap().len(), 1);

    // Event replay is refused by the primary key, per tenant.
    assert!(store
        .record_event(event(&tenant_a, "evt_1", "accepted"))
        .await
        .unwrap());
    assert!(!store
        .record_event(event(&tenant_a, "evt_1", "accepted"))
        .await
        .unwrap());
    // The same provider event id in another tenant is a different event.
    assert!(store
        .record_event(event(&tenant_b, "evt_1", "accepted"))
        .await
        .unwrap());

    let events_a = store.events(&tenant_a, 10).await.unwrap();
    assert_eq!(events_a.len(), 1);
    assert_eq!(events_a[0].event_id, "evt_1");
    assert_eq!(store.events(&tenant_b, 10).await.unwrap().len(), 1);

    // RLS, not just the WHERE clause: an unfiltered count inside another tenant's transaction
    // must see nothing, while the owning tenant sees its own rows.
    // A superuser bypasses RLS, so assert as a non-login app role the way production runs.
    sqlx::raw_sql(
        "DO $$ BEGIN
             IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tessera_rls_test') THEN
                 CREATE ROLE tessera_rls_test NOLOGIN;
             END IF;
         END $$;
         GRANT USAGE ON SCHEMA public TO tessera_rls_test;
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO tessera_rls_test;",
    )
    .execute(&pool)
    .await
    .unwrap();
    let unscoped = |tenant: String| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("SET LOCAL ROLE tessera_rls_test")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("SELECT set_config('app.tenant', $1, true)")
                .bind(&tenant)
                .execute(&mut *tx)
                .await
                .unwrap();
            let row: (i64,) = sqlx::query_as("SELECT count(*) FROM provider_attestation_endpoints")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            tx.rollback().await.unwrap();
            row.0
        }
    };
    assert_eq!(unscoped(tenant_b.clone()).await, 0);
    assert!(unscoped(tenant_a.clone()).await >= 1);

    // Revocation is one-way and scoped to the owning tenant.
    assert!(store
        .revoke_endpoint(&tenant_a, &id_a, &chrono::Utc::now().to_rfc3339())
        .await
        .unwrap());
    assert!(!store
        .revoke_endpoint(&tenant_a, &id_a, &chrono::Utc::now().to_rfc3339())
        .await
        .unwrap());
    let revoked = store
        .endpoint_by_token(&sha256_hex(&token_a))
        .await
        .unwrap()
        .expect("row still exists");
    assert!(revoked.revoked_at.is_some());
}
