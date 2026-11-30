//! Provider-attested outcome end-to-end tests.
//!
//! The flow under test is the whole guarantee: the broker stamps a reference on the upstream
//! call, the provider echoes that reference in a signed webhook, the broker verifies the
//! signature with a secret the tenant never holds, and the verified claim lands on the receipt
//! chain as a linked `provider_attested` record.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{json, Value};
use tower::ServiceExt;

use tessera_broker::attestations::{
    hmac_sha256_hex, Provider, ProviderHeaders, ACTION_REFERENCE_PREFIX,
};
use tessera_broker::authorize::{AuthorizeRequest, AuthorizeService};
use tessera_broker::chain::{AppendOutcome, ChainEntry, ChainStore, MemoryChainStore};
use tessera_broker::config::StripeConfig;
use tessera_broker::error::BrokerError;
use tessera_broker::issuers::stripe::StripeIssuer;
use tessera_broker::issuers::{CredentialMaterial, IssuerRegistry};
use tessera_broker::netguard::EgressGuard;
use tessera_broker::policy::{demo_policy, InMemoryPolicyStore};
use tessera_broker::proxy::{ProxyRequest, ProxyResponse};
use tessera_broker::receipt::ReceiptSigner;
use tessera_broker::secrets::Envelope;
use tessera_broker::ApiKeyStore;

const TEST_KEY: &str = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const ZERO_ADDR: &str = "0x0000000000000000000000000000000000000000";
const SECRET: &str = "rk_test_secret";
const WEBHOOK_SECRET: &str = "whsec_test_webhook_secret";
const ADMIN_TOKEN: &str = "test-admin-token";
const ENV_KEY: &str = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

/// Mock upstream echoing the headers it received, so the test can read the broker's
/// `Idempotency-Key` exactly as the provider would.
async fn echo(headers: HeaderMap, _body: Bytes) -> Json<Value> {
    Json(json!({
        "auth": headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or(""),
        "idempotencyKey": headers
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
    }))
}

async fn spawn_upstream() -> String {
    let app = Router::new().route("/v1/refunds", any(echo));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn service(api_base: String) -> Arc<AuthorizeService> {
    service_with_secrets(
        api_base,
        Some(Arc::new(Envelope::from_hex(ENV_KEY).unwrap())),
    )
}

fn service_with_secrets(api_base: String, secrets: Option<Arc<Envelope>>) -> Arc<AuthorizeService> {
    service_with_chain(api_base, secrets, Arc::new(MemoryChainStore::new()))
}

fn service_with_chain(
    api_base: String,
    secrets: Option<Arc<Envelope>>,
    chain: Arc<dyn ChainStore>,
) -> Arc<AuthorizeService> {
    let signer =
        Arc::new(ReceiptSigner::from_hex_or_random(Some(TEST_KEY), 84532, ZERO_ADDR).unwrap());
    let mut keys = HashMap::new();
    keys.insert("refunds_create".to_string(), SECRET.to_string());
    let mut issuers = IssuerRegistry::new();
    issuers.register(Arc::new(StripeIssuer::new(StripeConfig {
        restricted_keys: keys,
        api_base,
    })));
    Arc::new(AuthorizeService {
        policies: Arc::new(InMemoryPolicyStore::new()),
        issuers: Arc::new(issuers),
        authority: Default::default(),
        signer,
        chain,
        telemetry: Arc::new(tessera_broker::telemetry::MemoryTelemetryStore::new()),
        anchor: None,
        anchors: Arc::new(tessera_broker::anchoring::MemoryAnchorStore::new()),
        anchor_targets: Arc::new(tessera_broker::anchoring::MemoryAnchorTargetStore::new()),
        secrets,
        rpc_policy: Arc::new(tessera_broker::netguard::RpcPolicy::new(true, vec![])),
        egress: Arc::new(EgressGuard::permissive()),
        rate_limiter: Arc::new(tessera_broker::ratelimit::MemoryRateLimiter::new()),
        agent_rate_limit_per_min: None,
        retention_days: 90,
        anchor_confirmations: 12,
        anchor_reorg_grace_secs: 300,
        revocations: Arc::new(tessera_broker::revocation::MemoryRevocationStore::new()),
        http: reqwest::Client::new(),
        alert_acks: Arc::new(tessera_broker::alert_acks::MemoryAlertAcks::new()),
        key_events: Arc::new(tessera_broker::key_events::MemoryKeyEvents::new()),
        chain_checkpoints: Arc::new(
            tessera_broker::chain_checkpoints::MemoryChainCheckpoints::new(),
        ),
        quota: Arc::new(tessera_broker::quota::QuotaManager::disabled()),
        remediation_policies: Arc::new(
            tessera_broker::remediation::MemoryRemediationPolicies::new(),
        ),
        approvals: Arc::new(tessera_broker::approvals::MemoryApprovals::new()),
        attestations: Arc::new(tessera_broker::attestations::MemoryAttestations::new()),
        attestation_tolerance_seconds: 300,
        approval_ttl_seconds: 900,
        tool_pins: Arc::new(tessera_broker::tool_pins::MemoryToolPins::new()),
        alert_router: Arc::new(tessera_broker::alerts::AlertRouter::new(
            Arc::new(tessera_broker::alerts::MemoryAlertTargetStore::new()),
            None,
            None,
        )),
        key_expiry_alert_days: 0,
        key_rotation_max_age_hours: None,
        default_ttl_seconds: 30,
        max_ttl_seconds: 3600,
        signing_key_history: Vec::new(),
        anchor_gap_threshold: 100,
        ledger_retention_days: 0,
        archive_dir: None,
        archive_interval_secs: 3600,
        archive_replica_dir: None,
        archive_retention_days: 0,
        alert_webhook_url: None,
        alert_webhook_token: None,
        alert_repeat_secs: 3600,
        alert_retry_secs: 60,
        gap_alerts: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        tool_rate_limits: Vec::new(),
        demo_policy: Some(demo_policy()),
    })
}

async fn authorize_and_proxy(
    svc: &AuthorizeService,
    tenant: &str,
) -> (tessera_broker::authorize::AuthorizeResponse, ProxyResponse) {
    let args = json!({ "amount": 4200 });
    let auth = svc
        .authorize(
            tenant,
            AuthorizeRequest {
                agent_id: "billing".into(),
                user_id: "u".into(),
                tool: "stripe.refunds.create".into(),
                intent: "refund".into(),
                args: args.clone(),
                tool_schema_hash: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let grant_id = match auth.credential.as_ref().map(|c| &c.material) {
        Some(CredentialMaterial::Grant { grant_id, .. }) => grant_id.clone(),
        other => panic!("expected grant, got {other:?}"),
    };
    let response = svc
        .proxy(
            tenant,
            ProxyRequest {
                grant_id,
                args_hash: tessera_broker::canonical::hash_json(&args),
                method: "POST".into(),
                path: "/v1/refunds".into(),
                query: vec![],
                content_type: None,
                body: Some("amount=4200".into()),
            },
        )
        .await
        .unwrap();
    (auth, response)
}

/// The `Idempotency-Key` the provider would have seen on the upstream call.
fn echoed_idempotency_key(response: &ProxyResponse) -> String {
    let body: Value = serde_json::from_str(&response.body).expect("upstream echo is JSON");
    body["idempotencyKey"]
        .as_str()
        .filter(|key| !key.is_empty())
        .expect("broker stamped an idempotency key")
        .to_string()
}

fn event_body(idempotency_key: &str, event_id: &str, event_type: &str, status: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": event_id,
        "type": event_type,
        "created": 1_700_000_000,
        "request": { "id": "req_1", "idempotency_key": idempotency_key },
        "data": { "object": { "id": "re_1", "object": "refund", "status": status } },
    }))
    .unwrap()
}

fn signed_headers(secret: &str, timestamp: i64, body: &[u8]) -> ProviderHeaders {
    let mut signed = Vec::new();
    signed.extend_from_slice(timestamp.to_string().as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(body);
    ProviderHeaders {
        signature: Some(format!(
            "t={timestamp},v1={}",
            hmac_sha256_hex(secret, &signed)
        )),
        event_id: None,
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Create an endpoint and return its URL token.
async fn endpoint_token(svc: &AuthorizeService, tenant: &str) -> String {
    let created = svc
        .create_attestation_endpoint(tenant, Provider::Stripe, WEBHOOK_SECRET, 300)
        .await
        .unwrap();
    created
        .path
        .strip_prefix("/v1/providers/")
        .expect("endpoint path carries the token")
        .to_string()
}

#[tokio::test]
async fn provider_attestation_corroborates_the_observed_outcome() {
    let svc = service(spawn_upstream().await);
    let (auth, proxied) = authorize_and_proxy(&svc, "acme").await;
    let observed = proxied
        .outcome_receipt_id
        .clone()
        .expect("observed outcome");
    let key = echoed_idempotency_key(&proxied);
    assert_eq!(key, format!("{ACTION_REFERENCE_PREFIX}{}", auth.action_id));

    let token = endpoint_token(&svc, "acme").await;
    let body = event_body(&key, "evt_1", "refund.updated", "succeeded");
    let ingest = svc
        .ingest_provider_event(&token, signed_headers(WEBHOOK_SECRET, now(), &body), &body)
        .await
        .unwrap();

    assert_eq!(ingest.status, "recorded");
    assert_eq!(ingest.outcome.as_deref(), Some("success"));
    let attestation_receipt_id = ingest.receipt_id.clone().expect("receipt id");

    let chain = svc.chain.chain("acme", "billing").await.unwrap();
    assert_eq!(
        chain.len(),
        3,
        "authorization, observed outcome, attestation"
    );
    let record = chain
        .iter()
        .find(|entry| entry.payload_hash == attestation_receipt_id)
        .expect("attestation record on the chain")
        .receipt
        .clone();
    assert_eq!(
        record.authorization_receipt_id.as_deref(),
        Some(auth.receipt_id.as_str())
    );
    let outcome = record.outcome.expect("outcome");
    assert_eq!(outcome.source.as_deref(), Some("provider_attested"));
    assert_eq!(outcome.status, "success");
    assert_eq!(outcome.external_ref.as_deref(), Some("re_1"));
    let attestation = outcome.attestation.expect("provider attestation");
    assert_eq!(attestation.provider, "stripe");
    assert_eq!(attestation.method, "stripe-signature-hmac-sha256");
    assert_eq!(attestation.event_id, "evt_1");
    assert_eq!(attestation.event_type, "refund.updated");
    assert_eq!(attestation.event_hash, outcome.result_hash.clone().unwrap());
    assert_eq!(
        attestation.attests_receipt_id.as_deref(),
        Some(observed.as_str()),
        "the attestation names the observation it corroborates"
    );
    // The chain still verifies end to end, signature included.
    assert!(svc.verify_chain("acme", "billing").await.unwrap());
}

#[tokio::test]
async fn replaying_the_same_event_writes_nothing() {
    let svc = service(spawn_upstream().await);
    let (_auth, proxied) = authorize_and_proxy(&svc, "acme").await;
    let key = echoed_idempotency_key(&proxied);
    let token = endpoint_token(&svc, "acme").await;
    let body = event_body(&key, "evt_1", "refund.updated", "succeeded");

    let first = svc
        .ingest_provider_event(&token, signed_headers(WEBHOOK_SECRET, now(), &body), &body)
        .await
        .unwrap();
    assert_eq!(first.status, "recorded");
    let second = svc
        .ingest_provider_event(&token, signed_headers(WEBHOOK_SECRET, now(), &body), &body)
        .await
        .unwrap();
    assert_eq!(second.status, "duplicate");
    assert!(second.receipt_id.is_none());

    let chain = svc.chain.chain("acme", "billing").await.unwrap();
    assert_eq!(chain.len(), 3, "a replay appends nothing");
}

#[tokio::test]
async fn a_wrong_webhook_secret_is_refused() {
    let svc = service(spawn_upstream().await);
    let (_auth, proxied) = authorize_and_proxy(&svc, "acme").await;
    let key = echoed_idempotency_key(&proxied);
    let token = endpoint_token(&svc, "acme").await;
    let body = event_body(&key, "evt_1", "refund.updated", "succeeded");

    let error = svc
        .ingest_provider_event(
            &token,
            signed_headers("whsec_attacker", now(), &body),
            &body,
        )
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("invalid provider signature"),
        "{error}"
    );
    assert_eq!(svc.chain.chain("acme", "billing").await.unwrap().len(), 2);
    assert!(
        svc.attestation_events("acme", 10).await.unwrap().is_empty(),
        "a forgery is not recorded as a processed event"
    );
}

#[tokio::test]
async fn a_stale_signature_is_refused() {
    let svc = service(spawn_upstream().await);
    let (_auth, proxied) = authorize_and_proxy(&svc, "acme").await;
    let key = echoed_idempotency_key(&proxied);
    let token = endpoint_token(&svc, "acme").await;
    let body = event_body(&key, "evt_1", "refund.updated", "succeeded");

    let error = svc
        .ingest_provider_event(
            &token,
            signed_headers(WEBHOOK_SECRET, now() - 400, &body),
            &body,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("tolerance"), "{error}");
}

#[tokio::test]
async fn an_event_for_an_unknown_action_is_unbound() {
    let svc = service(spawn_upstream().await);
    let (auth, proxied) = authorize_and_proxy(&svc, "acme").await;
    let key = echoed_idempotency_key(&proxied);
    let token = endpoint_token(&svc, "acme").await;
    let body = event_body(
        &format!("{ACTION_REFERENCE_PREFIX}act_does_not_exist"),
        "evt_2",
        "refund.updated",
        "succeeded",
    );

    let ingest = svc
        .ingest_provider_event(&token, signed_headers(WEBHOOK_SECRET, now(), &body), &body)
        .await
        .unwrap();
    assert_eq!(ingest.status, "unbound");
    assert!(ingest.receipt_id.is_none());
    assert_eq!(svc.chain.chain("acme", "billing").await.unwrap().len(), 2);

    let events = svc.attestation_events("acme", 10).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome, "unbound");
    // The key still ties it to the call the broker made.
    assert_eq!(key, format!("{ACTION_REFERENCE_PREFIX}{}", auth.action_id));
}

#[tokio::test]
async fn a_verified_event_without_a_reference_is_unbound() {
    let svc = service(spawn_upstream().await);
    let (_auth, _proxied) = authorize_and_proxy(&svc, "acme").await;
    let token = endpoint_token(&svc, "acme").await;
    let body = serde_json::to_vec(&json!({
        "id": "evt_3",
        "type": "charge.succeeded",
        "created": 1_700_000_000,
        "data": { "object": { "id": "ch_1", "status": "succeeded" } },
    }))
    .unwrap();
    let ingest = svc
        .ingest_provider_event(&token, signed_headers(WEBHOOK_SECRET, now(), &body), &body)
        .await
        .unwrap();
    assert_eq!(ingest.status, "unbound");
}

#[tokio::test]
async fn a_revoked_endpoint_cannot_ingest() {
    let svc = service(spawn_upstream().await);
    let (_auth, proxied) = authorize_and_proxy(&svc, "acme").await;
    let key = echoed_idempotency_key(&proxied);
    let token = endpoint_token(&svc, "acme").await;
    let endpoints = svc.list_attestation_endpoints("acme").await.unwrap();
    assert_eq!(endpoints.len(), 1);
    assert!(endpoints[0].path.is_none(), "the token is never re-exposed");
    assert!(svc
        .revoke_attestation_endpoint("acme", &endpoints[0].id)
        .await
        .unwrap());
    let body = event_body(&key, "evt_4", "refund.updated", "succeeded");
    let error = svc
        .ingest_provider_event(&token, signed_headers(WEBHOOK_SECRET, now(), &body), &body)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("unknown attestation endpoint"),
        "{error}"
    );
}

#[tokio::test]
async fn another_tenants_endpoint_cannot_attest_this_action() {
    let svc = service(spawn_upstream().await);
    let (auth, proxied) = authorize_and_proxy(&svc, "acme").await;
    let key = echoed_idempotency_key(&proxied);
    let other_token = endpoint_token(&svc, "globex").await;
    let body = event_body(&key, "evt_5", "refund.updated", "succeeded");

    let ingest = svc
        .ingest_provider_event(
            &other_token,
            signed_headers(WEBHOOK_SECRET, now(), &body),
            &body,
        )
        .await
        .unwrap();
    assert_eq!(ingest.status, "unbound", "action lookups are tenant-scoped");
    assert_eq!(svc.chain.chain("acme", "billing").await.unwrap().len(), 2);
    assert_eq!(auth.receipt.agent, "billing");
}

#[tokio::test]
async fn endpoint_creation_requires_an_encryption_key() {
    let svc = service_with_secrets(spawn_upstream().await, None);
    let error = svc
        .create_attestation_endpoint("acme", Provider::Stripe, WEBHOOK_SECRET, 300)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("TENANT_SECRET_ENC_KEY"),
        "{error}"
    );
}

/// A short secret is refused rather than stored: a guessable webhook secret is no signature.
#[tokio::test]
async fn weak_webhook_secrets_are_refused() {
    let svc = service(spawn_upstream().await);
    let error = svc
        .create_attestation_endpoint("acme", Provider::Stripe, "short", 300)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("16-512 characters"), "{error}");
}

// ── HTTP surface ────────────────────────────────────────────────────────────

fn app(svc: Arc<AuthorizeService>, keys: Arc<tessera_broker::MemoryApiKeyStore>) -> Router {
    tessera_broker::http::app(Arc::new(tessera_broker::AppState {
        service: svc,
        keys,
        demo_allow: false,
        admin_token: Some(ADMIN_TOKEN.into()),
        rate_limit_per_min: None,
        public_rate_limit_per_min: Some(600),
        rate_limiter: Arc::new(tessera_broker::ratelimit::MemoryRateLimiter::new()),
        trusted_proxies: Arc::new(tessera_broker::clientip::TrustedProxies::default()),
        cache: Arc::new(tessera_broker::cache::MemoryCache::new()),
        chain_read_limit: 1_000,
        heavy_route_rate_limit: None,
    }))
}

/// `oneshot` bypasses the TCP stack, so supply the peer address the limiter reads.
fn post(app: &Router, uri: &str, signature: &str, body: Vec<u8>) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .header("stripe-signature", signature)
        .body(Body::from(body))
        .unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            40_000,
        ))));
    let _ = app;
    request
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn public_webhook_route_verifies_and_records_without_a_tessera_key() {
    let svc = service(spawn_upstream().await);
    let (_auth, proxied) = authorize_and_proxy(&svc, "acme").await;
    let key = echoed_idempotency_key(&proxied);
    let token = endpoint_token(&svc, "acme").await;
    let app = app(
        svc.clone(),
        Arc::new(tessera_broker::MemoryApiKeyStore::new()),
    );

    let body = event_body(&key, "evt_http_1", "refund.updated", "succeeded");
    let signature = signed_headers(WEBHOOK_SECRET, now(), &body)
        .signature
        .unwrap();
    let (status, payload) = send(
        &app,
        post(
            &app,
            &format!("/v1/providers/{token}"),
            &signature,
            body.clone(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{payload}");
    assert_eq!(payload["status"], "recorded");
    assert_eq!(payload["outcome"], "success");

    let (status, payload) = send(
        &app,
        post(
            &app,
            &format!("/v1/providers/{token}"),
            &signature,
            body.clone(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["status"], "duplicate");

    let (status, _) = send(
        &app,
        post(
            &app,
            &format!("/v1/providers/{token}"),
            &signature,
            body.iter().copied().chain(b" ".iter().copied()).collect(),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a tampered body fails the signature"
    );

    let (status, _) = send(
        &app,
        post(&app, "/v1/providers/not-a-real-token", &signature, body),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(svc.chain.chain("acme", "billing").await.unwrap().len(), 3);
}

#[tokio::test]
async fn attestation_endpoints_require_a_full_tenant_key() {
    let svc = service(spawn_upstream().await);
    let keys = Arc::new(tessera_broker::MemoryApiKeyStore::new());
    let (_monitor, monitor_key) = keys
        .create(
            "acme",
            "monitor",
            None,
            tessera_broker::auth::NewKeyOptions {
                scope: tessera_broker::auth::KeyScope {
                    capabilities: vec!["read".into()],
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (_full, full_key) = keys
        .create("acme", "full", None, Default::default())
        .await
        .unwrap();
    let app = app(svc, keys.clone());

    let get =
        |key: Option<&str>| {
            let mut builder = Request::builder()
                .method("GET")
                .uri("/v1/attestation-endpoints");
            if let Some(key) = key {
                builder = builder.header("authorization", format!("Bearer {key}"));
            }
            let mut request = builder.body(Body::empty()).unwrap();
            request.extensions_mut().insert(axum::extract::ConnectInfo(
                std::net::SocketAddr::from(([127, 0, 0, 1], 40_001)),
            ));
            request
        };

    assert_eq!(
        send(&app, get(None)).await.0,
        StatusCode::UNAUTHORIZED,
        "attestation config is not public"
    );
    assert_eq!(
        send(&app, get(Some(&monitor_key))).await.0,
        StatusCode::FORBIDDEN,
        "a read-only key cannot read webhook secrets config"
    );
    let (status, payload) = send(&app, get(Some(&full_key))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["items"], json!([]));
}

#[tokio::test]
async fn a_scoped_key_cannot_create_an_endpoint() {
    let svc = service(spawn_upstream().await);
    let keys = Arc::new(tessera_broker::MemoryApiKeyStore::new());
    let (_monitor, monitor_key) = keys
        .create(
            "acme",
            "monitor",
            None,
            tessera_broker::auth::NewKeyOptions {
                scope: tessera_broker::auth::KeyScope {
                    capabilities: vec!["read".into()],
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let app = app(svc.clone(), keys);

    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/attestation-endpoints")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {monitor_key}"))
        .header("x-tessera-admin", ADMIN_TOKEN)
        .body(Body::from(
            json!({ "provider": "stripe", "secret": WEBHOOK_SECRET }).to_string(),
        ))
        .unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            40_002,
        ))));
    assert_eq!(send(&app, request).await.0, StatusCode::FORBIDDEN);
    assert!(svc
        .list_attestation_endpoints("acme")
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn an_unsupported_provider_is_rejected() {
    let svc = service(spawn_upstream().await);
    let keys = Arc::new(tessera_broker::MemoryApiKeyStore::new());
    let (_full, full_key) = keys
        .create("acme", "full", None, Default::default())
        .await
        .unwrap();
    let app = app(svc, keys);
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/attestation-endpoints")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {full_key}"))
        .header("x-tessera-admin", ADMIN_TOKEN)
        .body(Body::from(
            json!({ "provider": "github", "secret": WEBHOOK_SECRET }).to_string(),
        ))
        .unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            40_003,
        ))));
    let (status, payload) = send(&app, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    assert!(
        payload["error"]
            .as_str()
            .unwrap()
            .contains("unsupported attestation provider"),
        "{payload}"
    );
}

/// A chain that reports one optimistic-append conflict, to prove a failed append does not
/// burn the provider event id.
struct ConflictOnceChain {
    inner: MemoryChainStore,
    fail_next: AtomicBool,
}

#[async_trait::async_trait]
impl ChainStore for ConflictOnceChain {
    async fn head_hash(&self, tenant: &str, agent: &str) -> Result<Option<String>, BrokerError> {
        self.inner.head_hash(tenant, agent).await
    }

    async fn append(
        &self,
        tenant: &str,
        agent: &str,
        entry: ChainEntry,
    ) -> Result<AppendOutcome, BrokerError> {
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Ok(AppendOutcome::Conflict);
        }
        self.inner.append(tenant, agent, entry).await
    }

    async fn find(
        &self,
        tenant: &str,
        agent: &str,
        payload_hash: &str,
    ) -> Result<Option<tessera_broker::receipt::GrantReceipt>, BrokerError> {
        self.inner.find(tenant, agent, payload_hash).await
    }

    async fn find_by_action_id(
        &self,
        tenant: &str,
        action_id: &str,
    ) -> Result<Option<ChainEntry>, BrokerError> {
        self.inner.find_by_action_id(tenant, action_id).await
    }

    async fn chain(&self, tenant: &str, agent: &str) -> Result<Vec<ChainEntry>, BrokerError> {
        self.inner.chain(tenant, agent).await
    }

    async fn len(&self, tenant: &str, agent: &str) -> Result<usize, BrokerError> {
        self.inner.len(tenant, agent).await
    }
}

#[tokio::test]
async fn a_failed_append_keeps_the_event_retryable() {
    let chain = Arc::new(ConflictOnceChain {
        inner: MemoryChainStore::new(),
        fail_next: AtomicBool::new(false),
    });
    let svc = service_with_chain(
        spawn_upstream().await,
        Some(Arc::new(Envelope::from_hex(ENV_KEY).unwrap())),
        chain.clone(),
    );
    let (_auth, proxied) = authorize_and_proxy(&svc, "acme").await;
    let key = echoed_idempotency_key(&proxied);
    let token = endpoint_token(&svc, "acme").await;
    let body = event_body(&key, "evt_retry", "refund.updated", "succeeded");
    let headers = signed_headers(WEBHOOK_SECRET, now(), &body);

    // The first delivery loses the head race.
    chain.fail_next.store(true, Ordering::SeqCst);
    let conflict = svc
        .ingest_provider_event(&token, headers.clone(), &body)
        .await
        .unwrap_err();
    assert!(conflict.to_string().contains("retry"), "{conflict}");
    assert_eq!(svc.chain.chain("acme", "billing").await.unwrap().len(), 2);

    // The provider retries: the event was released, so this is not a phantom duplicate.
    let retried = svc
        .ingest_provider_event(&token, headers, &body)
        .await
        .unwrap();
    assert_eq!(retried.status, "recorded");
    assert!(retried.receipt_id.is_some());
    assert_eq!(svc.chain.chain("acme", "billing").await.unwrap().len(), 3);
    assert!(svc.verify_chain("acme", "billing").await.unwrap());
}
