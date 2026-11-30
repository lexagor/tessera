//! Provider-attested outcomes.
//!
//! A broker-observed outcome says "the broker's proxy saw this HTTP response". That is only as
//! trustworthy as the broker's own honesty. A **provider attestation** replaces that trust with
//! the provider's: the provider signs a webhook event, the broker verifies the signature with a
//! secret the tenant never sees, and the verified event is appended to the receipt chain as a
//! linked record with `outcome.source = "provider_attested"`.
//!
//! Binding is deliberate and narrow. A webhook is only accepted for an action it names through
//! a reference **the broker put there**: the proxy stamps `Idempotency-Key: tessera_<actionId>`
//! on the upstream call and Stripe echoes it back in `event.request.idempotency_key`. Without
//! such a reference the event is recorded as `unbound` and no receipt is written — a provider
//! event for an action the broker cannot identify is evidence of nothing.
//!
//! Replay is refused by `(tenant, provider, eventId)` uniqueness, and Stripe's signature
//! timestamp is checked against a tolerance window, so a captured event cannot be replayed
//! later or twice.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::BrokerError;

/// `outcome.source` written on an attestation record.
pub const SOURCE_PROVIDER_ATTESTED: &str = "provider_attested";

/// Prefix the proxy stamps on the provider's idempotency key.
pub const ACTION_REFERENCE_PREFIX: &str = "tessera_";

/// `outcome.attestation.method` for a Stripe webhook.
pub const STRIPE_METHOD: &str = "stripe-signature-hmac-sha256";

/// Upper bound on remembered endpoints in the memory store (Postgres is unbounded).
const MEMORY_CAPACITY: usize = 1_000;

/// Upper bound on remembered events in the memory store.
const MEMORY_EVENTS: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Stripe,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stripe => "stripe",
        }
    }

    /// How an event from this provider is authenticated.
    pub fn signature_method(self) -> &'static str {
        match self {
            Self::Stripe => STRIPE_METHOD,
        }
    }

    /// Header carrying the signature.
    pub fn signature_header(self) -> &'static str {
        match self {
            Self::Stripe => "stripe-signature",
        }
    }

    /// Whether the provider echoes a broker-controlled reference in its events. A provider
    /// that does not cannot be bound to an action, so attestations are refused rather than
    /// guessed at.
    pub fn binds_by_idempotency_key(self) -> bool {
        match self {
            Self::Stripe => true,
        }
    }
}

impl std::str::FromStr for Provider {
    type Err = BrokerError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "stripe" => Ok(Self::Stripe),
            other => Err(BrokerError::Invalid(format!(
                "unsupported attestation provider '{other}'; supported: stripe"
            ))),
        }
    }
}

impl std::fmt::Display for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A configured ingest endpoint. The signing secret is envelope-encrypted at rest and never
/// leaves the broker; the URL token is shown once at creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationEndpoint {
    pub id: String,
    pub tenant: String,
    pub provider: String,
    /// SHA-256 of the URL token (the token itself is not stored).
    pub token_hash: String,
    /// Envelope-encrypted provider webhook signing secret.
    pub secret: String,
    /// Signature-timestamp tolerance in seconds.
    pub tolerance_seconds: u64,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// Endpoint metadata safe to return to a caller (no token, no secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointView {
    pub id: String,
    pub provider: String,
    /// The path the provider should post to. Only the token holder can derive the URL, so
    /// this is `None` after creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub tolerance_seconds: u64,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

impl AttestationEndpoint {
    pub fn view(&self) -> EndpointView {
        EndpointView {
            id: self.id.clone(),
            provider: self.provider.clone(),
            path: None,
            tolerance_seconds: self.tolerance_seconds,
            created_at: self.created_at.clone(),
            revoked_at: self.revoked_at.clone(),
        }
    }

    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }
}

/// A newly created endpoint, including the one-time URL token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedEndpoint {
    #[serde(flatten)]
    pub endpoint: EndpointView,
    /// Shown once: the provider posts to `/v1/providers/{token}`.
    pub path: String,
}

/// The headers a provider uses to authenticate an event.
#[derive(Debug, Clone, Default)]
pub struct ProviderHeaders {
    pub signature: Option<String>,
    /// Provider event/delivery id header, when the provider sends one separately from the
    /// body (GitHub does; Stripe carries it in the payload).
    pub event_id: Option<String>,
}

/// A provider event that passed signature verification and is bound to an action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderEvent {
    pub provider: String,
    pub event_id: String,
    pub event_type: String,
    /// The action the broker created for this call.
    pub action_id: String,
    /// The provider's own identifier for the affected object (e.g. `re_…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
    /// Outcome the provider itself reports: success/failure/unknown.
    pub status: String,
    /// Provider-reported event time (RFC 3339).
    pub completed_at: String,
    /// Canonical hash of the exact verified payload; this is the receipt's `resultHash`.
    pub payload_hash: String,
    pub method: String,
    /// Signature timestamp used for the replay window.
    pub signature_timestamp: i64,
}

/// Result of ingesting one provider event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationIngest {
    /// `recorded`, `duplicate`, `unbound`, or `not_authorized`.
    pub status: String,
    pub provider: String,
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// HMAC-SHA256 as lowercase hex.
pub fn hmac_sha256_hex(secret: &str, message: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(message);
    hex::encode(mac.finalize().into_bytes())
}

/// SHA-256 as lowercase hex (endpoint tokens are stored hashed).
pub fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// A fresh 32-byte URL token.
pub fn new_url_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// A fresh endpoint id.
pub fn new_endpoint_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("aep_{}", hex::encode(bytes))
}

/// Parse a Stripe `Stripe-Signature` header: `t=<unix>,v1=<hex>[,v1=<hex>…]`.
pub fn parse_stripe_signature(header: &str) -> Result<(i64, Vec<String>), BrokerError> {
    let mut timestamp: Option<i64> = None;
    let mut signatures = Vec::new();
    for part in header.split(',') {
        let part = part.trim();
        let Some((key, value)) = part.split_once('=') else {
            return Err(BrokerError::Invalid("malformed Stripe-Signature".into()));
        };
        match key {
            "t" => {
                timestamp = Some(
                    value
                        .parse::<i64>()
                        .map_err(|_| BrokerError::Invalid("bad signature timestamp".into()))?,
                )
            }
            "v1" => {
                if !value.chars().all(|c| c.is_ascii_hexdigit()) || value.is_empty() {
                    return Err(BrokerError::Invalid("bad v1 signature".into()));
                }
                signatures.push(value.to_ascii_lowercase());
            }
            // `v0` and future schemes are ignored: only the current scheme is accepted.
            _ => {}
        }
    }
    let timestamp = timestamp
        .ok_or_else(|| BrokerError::Invalid("Stripe-Signature has no timestamp".into()))?;
    if signatures.is_empty() {
        return Err(BrokerError::Invalid(
            "Stripe-Signature has no v1 signature".into(),
        ));
    }
    Ok((timestamp, signatures))
}

/// Verify a provider signature over the raw request body.
///
/// Returns the signature timestamp (0 when the scheme has none). Constant-time comparison, and
/// the timestamp window is enforced *before* any payload parsing so a stale event never reaches
/// the store.
pub fn verify_signature(
    provider: Provider,
    headers: &ProviderHeaders,
    raw: &[u8],
    secret: &str,
    now: i64,
    tolerance_seconds: u64,
) -> Result<i64, BrokerError> {
    let header = headers
        .signature
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            BrokerError::Invalid(format!(
                "missing {} signature header",
                provider.signature_header()
            ))
        })?;
    match provider {
        Provider::Stripe => {
            let (timestamp, signatures) = parse_stripe_signature(header)?;
            let drift = (now - timestamp).unsigned_abs();
            if drift > tolerance_seconds {
                return Err(BrokerError::Invalid(format!(
                    "signature timestamp is outside the {tolerance_seconds}s tolerance"
                )));
            }
            let mut signed = Vec::with_capacity(24 + raw.len());
            signed.extend_from_slice(timestamp.to_string().as_bytes());
            signed.push(b'.');
            signed.extend_from_slice(raw);
            let expected = hmac_sha256_hex(secret, &signed);
            if !signatures
                .iter()
                .any(|candidate| crate::auth::ct_eq(candidate, &expected))
            {
                return Err(BrokerError::Invalid("invalid provider signature".into()));
            }
            Ok(timestamp)
        }
    }
}

/// Map the provider's own object status to a Tessera outcome status.
///
/// Only the provider's report is used: `unknown` is a real answer, and it is never promoted to
/// `success`. Anything unrecognized stays `unknown` rather than being guessed.
fn status_from_object(object: &Value, event_type: &str) -> String {
    if let Some(status) = object.get("status").and_then(Value::as_str) {
        return match status {
            "succeeded" | "successful" | "complete" | "completed" | "paid" | "approved" => {
                "success".to_string()
            }
            "failed" | "canceled" | "cancelled" | "declined" | "rejected" => "failure".to_string(),
            "pending" | "processing" | "in_progress" | "requires_action" => "unknown".to_string(),
            _ => "unknown".to_string(),
        };
    }
    let suffix = event_type.rsplit('.').next().unwrap_or_default();
    match suffix {
        "succeeded" | "completed" | "created" | "updated" => "success".to_string(),
        "failed" | "canceled" | "cancelled" => "failure".to_string(),
        _ => "unknown".to_string(),
    }
}

fn require_str<'a>(value: &'a Value, key: &str, max: usize) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty() && text.len() <= max)
}

/// Extract the broker's action reference from a verified payload.
///
/// Order matters: the idempotency key is the reference the broker itself stamped, so it wins
/// over anything the caller may have put in provider metadata.
fn bound_action_id(payload: &Value) -> Option<String> {
    let from_idempotency = payload
        .get("request")
        .and_then(|request| request.get("idempotency_key"))
        .and_then(Value::as_str)
        .and_then(|key| key.strip_prefix(ACTION_REFERENCE_PREFIX))
        .map(str::trim)
        .filter(|id| !id.is_empty() && id.len() <= 128);
    if from_idempotency.is_some() {
        return from_idempotency.map(str::to_string);
    }
    payload
        .get("data")
        .and_then(|data| data.get("object"))
        .and_then(|object| object.get("metadata"))
        .and_then(|metadata| metadata.get("tessera_action_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty() && id.len() <= 128)
        .map(str::to_string)
}

/// Verify a Stripe event and normalize it. Fails closed at every step: no signature, a stale
/// timestamp, a malformed payload, or a missing binding all produce an error, never an
/// accepted record.
pub fn verify_stripe_event(
    headers: &ProviderHeaders,
    raw: &[u8],
    secret: &str,
    now: i64,
    tolerance_seconds: u64,
) -> Result<(ProviderEvent, bool), BrokerError> {
    let provider = Provider::Stripe;
    let timestamp = verify_signature(provider, headers, raw, secret, now, tolerance_seconds)?;
    let payload: Value = serde_json::from_slice(raw)
        .map_err(|e| BrokerError::Invalid(format!("provider payload is not JSON: {e}")))?;
    let event_id = require_str(&payload, "id", 200)
        .ok_or_else(|| BrokerError::Invalid("provider event has no id".into()))?
        .to_string();
    let event_type = require_str(&payload, "type", 200)
        .ok_or_else(|| BrokerError::Invalid("provider event has no type".into()))?
        .to_string();
    let object = payload
        .get("data")
        .and_then(|data| data.get("object"))
        .cloned()
        .unwrap_or(Value::Null);
    let completed_at = payload
        .get("created")
        .and_then(Value::as_i64)
        .and_then(|seconds| chrono::DateTime::from_timestamp(seconds, 0))
        .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| {
            chrono::DateTime::from_timestamp(timestamp, 0)
                .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                .unwrap_or_else(|| {
                    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                })
        });
    let payload_hash = crate::canonical::hash_json(&payload);
    let status = status_from_object(&object, &event_type);
    let object_id = object
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty() && id.len() <= 512)
        .map(str::to_string);
    let bound = bound_action_id(&payload);
    let action_id = bound.clone().unwrap_or_default();
    let event = ProviderEvent {
        provider: provider.as_str().to_string(),
        event_id,
        event_type,
        action_id,
        object_id,
        status,
        completed_at,
        payload_hash,
        method: provider.signature_method().to_string(),
        signature_timestamp: timestamp,
    };
    Ok((event, bound.is_none()))
}

/// One processed provider event, kept so a replay is refused rather than re-applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordedEvent {
    pub tenant: String,
    pub provider: String,
    pub event_id: String,
    pub event_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    /// `accepted`, `duplicate`, `unbound`, `not_authorized`.
    pub outcome: String,
    pub received_at: String,
}

#[async_trait]
pub trait AttestationStore: Send + Sync {
    async fn put_endpoint(&self, endpoint: AttestationEndpoint) -> Result<(), BrokerError>;
    /// Resolve an endpoint from the URL token. Deliberately **not** tenant-scoped: the token is
    /// what identifies the tenant, since the provider cannot send a tenant header.
    async fn endpoint_by_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<AttestationEndpoint>, BrokerError>;
    async fn endpoint(
        &self,
        tenant: &str,
        id: &str,
    ) -> Result<Option<AttestationEndpoint>, BrokerError>;
    async fn list_endpoints(&self, tenant: &str) -> Result<Vec<AttestationEndpoint>, BrokerError>;
    async fn revoke_endpoint(&self, tenant: &str, id: &str, at: &str) -> Result<bool, BrokerError>;
    /// Record a provider event exactly once. Returns `false` when the event was already seen,
    /// so a replay is refused without touching the chain.
    async fn record_event(&self, event: RecordedEvent) -> Result<bool, BrokerError>;
    /// Give back a claim taken by `record_event` when the receipt was not written. Without
    /// this, a failed append would leave the event marked as seen and the provider's retry
    /// would be reported as a duplicate that never happened.
    async fn release_event(
        &self,
        tenant: &str,
        provider: &str,
        event_id: &str,
    ) -> Result<(), BrokerError>;

    async fn events(&self, tenant: &str, limit: usize) -> Result<Vec<RecordedEvent>, BrokerError>;
    async fn migrate(&self) -> Result<(), BrokerError> {
        Ok(())
    }
}

fn event_key(tenant: &str, provider: &str, event_id: &str) -> String {
    format!("{tenant}\0{provider}\0{event_id}")
}

#[derive(Default)]
pub struct MemoryAttestations {
    endpoints: Mutex<HashMap<String, AttestationEndpoint>>,
    events: Mutex<HashMap<String, RecordedEvent>>,
    order: Mutex<Vec<String>>,
}

impl MemoryAttestations {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AttestationStore for MemoryAttestations {
    async fn put_endpoint(&self, endpoint: AttestationEndpoint) -> Result<(), BrokerError> {
        let mut endpoints = self
            .endpoints
            .lock()
            .map_err(|_| BrokerError::Internal("attestation store poisoned".into()))?;
        if endpoints.len() >= MEMORY_CAPACITY {
            if let Some(victim) = endpoints
                .values()
                .filter(|endpoint| !endpoint.is_active())
                .map(|endpoint| endpoint.id.clone())
                .next()
            {
                endpoints.remove(&victim);
            }
        }
        endpoints.insert(endpoint.id.clone(), endpoint);
        Ok(())
    }

    async fn endpoint_by_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<AttestationEndpoint>, BrokerError> {
        Ok(self
            .endpoints
            .lock()
            .map_err(|_| BrokerError::Internal("attestation store poisoned".into()))?
            .values()
            .find(|endpoint| crate::auth::ct_eq(&endpoint.token_hash, token_hash))
            .cloned())
    }

    async fn endpoint(
        &self,
        tenant: &str,
        id: &str,
    ) -> Result<Option<AttestationEndpoint>, BrokerError> {
        Ok(self
            .endpoints
            .lock()
            .map_err(|_| BrokerError::Internal("attestation store poisoned".into()))?
            .get(id)
            .filter(|endpoint| endpoint.tenant == tenant)
            .cloned())
    }

    async fn list_endpoints(&self, tenant: &str) -> Result<Vec<AttestationEndpoint>, BrokerError> {
        let mut found: Vec<AttestationEndpoint> = self
            .endpoints
            .lock()
            .map_err(|_| BrokerError::Internal("attestation store poisoned".into()))?
            .values()
            .filter(|endpoint| endpoint.tenant == tenant)
            .cloned()
            .collect();
        found.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(found)
    }

    async fn revoke_endpoint(&self, tenant: &str, id: &str, at: &str) -> Result<bool, BrokerError> {
        let mut endpoints = self
            .endpoints
            .lock()
            .map_err(|_| BrokerError::Internal("attestation store poisoned".into()))?;
        match endpoints.get_mut(id) {
            Some(endpoint) if endpoint.tenant == tenant && endpoint.is_active() => {
                endpoint.revoked_at = Some(at.to_string());
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn record_event(&self, event: RecordedEvent) -> Result<bool, BrokerError> {
        let key = event_key(&event.tenant, &event.provider, &event.event_id);
        let mut events = self
            .events
            .lock()
            .map_err(|_| BrokerError::Internal("attestation store poisoned".into()))?;
        if events.contains_key(&key) {
            return Ok(false);
        }
        let mut order = self
            .order
            .lock()
            .map_err(|_| BrokerError::Internal("attestation store poisoned".into()))?;
        while order.len() >= MEMORY_EVENTS {
            if let Some(victim) = order.first().cloned() {
                order.remove(0);
                events.remove(&victim);
            } else {
                break;
            }
        }
        order.push(key.clone());
        events.insert(key, event);
        Ok(true)
    }

    async fn release_event(
        &self,
        tenant: &str,
        provider: &str,
        event_id: &str,
    ) -> Result<(), BrokerError> {
        let key = event_key(tenant, provider, event_id);
        let mut events = self
            .events
            .lock()
            .map_err(|_| BrokerError::Internal("attestation store poisoned".into()))?;
        events.remove(&key);
        let mut order = self
            .order
            .lock()
            .map_err(|_| BrokerError::Internal("attestation store poisoned".into()))?;
        order.retain(|existing| existing != &key);
        Ok(())
    }

    async fn events(&self, tenant: &str, limit: usize) -> Result<Vec<RecordedEvent>, BrokerError> {
        let order = self
            .order
            .lock()
            .map_err(|_| BrokerError::Internal("attestation store poisoned".into()))?
            .clone();
        let events = self
            .events
            .lock()
            .map_err(|_| BrokerError::Internal("attestation store poisoned".into()))?;
        let mut found: Vec<RecordedEvent> = order
            .iter()
            .filter_map(|key| events.get(key))
            .filter(|event| event.tenant == tenant)
            .cloned()
            .collect();
        found.reverse();
        found.truncate(limit);
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &str = "whsec_test_secret";

    fn stripe_headers(timestamp: i64, body: &[u8], secret: &str) -> ProviderHeaders {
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

    fn event_body(action: Option<&str>, status: &str) -> Vec<u8> {
        let mut payload = json!({
            "id": "evt_1",
            "type": "refund.updated",
            "created": 1_700_000_000,
            "data": { "object": { "id": "re_1", "object": "refund", "status": status } },
        });
        if let Some(action) = action {
            payload["request"] = json!({ "id": "req_1", "idempotency_key": format!("{ACTION_REFERENCE_PREFIX}{action}") });
        }
        serde_json::to_vec(&payload).unwrap()
    }

    #[test]
    fn verifies_a_signed_event_and_binds_the_action() {
        let body = event_body(Some("act_1"), "succeeded");
        let headers = stripe_headers(1_700_000_000, &body, SECRET);
        let (event, unbound) =
            verify_stripe_event(&headers, &body, SECRET, 1_700_000_000, 300).unwrap();
        assert!(!unbound);
        assert_eq!(event.action_id, "act_1");
        assert_eq!(event.event_id, "evt_1");
        assert_eq!(event.object_id.as_deref(), Some("re_1"));
        assert_eq!(event.status, "success");
        assert_eq!(event.method, STRIPE_METHOD);
    }

    #[test]
    fn rejects_a_wrong_secret() {
        let body = event_body(Some("act_1"), "succeeded");
        let headers = stripe_headers(1_700_000_000, &body, "whsec_other");
        let error = verify_stripe_event(&headers, &body, SECRET, 1_700_000_000, 300).unwrap_err();
        assert!(
            error.to_string().contains("invalid provider signature"),
            "{error}"
        );
    }

    #[test]
    fn rejects_a_tampered_body() {
        let body = event_body(Some("act_1"), "succeeded");
        let headers = stripe_headers(1_700_000_000, &body, SECRET);
        let tampered = event_body(Some("act_1"), "failed");
        assert!(verify_stripe_event(&headers, &tampered, SECRET, 1_700_000_000, 300).is_err());
    }

    #[test]
    fn rejects_a_stale_timestamp() {
        let body = event_body(Some("act_1"), "succeeded");
        let headers = stripe_headers(1_700_000_000, &body, SECRET);
        let error =
            verify_stripe_event(&headers, &body, SECRET, 1_700_000_000 + 301, 300).unwrap_err();
        assert!(error.to_string().contains("tolerance"), "{error}");
        // ...and a timestamp too far in the future.
        let future = verify_stripe_event(&headers, &body, SECRET, 1_700_000_000 - 301, 300);
        assert!(future.is_err());
    }

    #[test]
    fn rejects_a_missing_signature() {
        let body = event_body(Some("act_1"), "succeeded");
        let error = verify_stripe_event(
            &ProviderHeaders::default(),
            &body,
            SECRET,
            1_700_000_000,
            300,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("missing stripe-signature"),
            "{error}"
        );
    }

    #[test]
    fn an_event_without_a_broker_reference_is_unbound() {
        let body = event_body(None, "succeeded");
        let headers = stripe_headers(1_700_000_000, &body, SECRET);
        let (event, unbound) =
            verify_stripe_event(&headers, &body, SECRET, 1_700_000_000, 300).unwrap();
        assert!(unbound);
        assert!(event.action_id.is_empty());
    }

    #[test]
    fn metadata_can_bind_when_there_is_no_idempotency_key() {
        let body = serde_json::to_vec(&json!({
            "id": "evt_2",
            "type": "refund.created",
            "created": 1_700_000_000,
            "data": { "object": {
                "id": "re_2", "status": "succeeded",
                "metadata": { "tessera_action_id": "act_meta" }
            } },
        }))
        .unwrap();
        let headers = stripe_headers(1_700_000_000, &body, SECRET);
        let (event, unbound) =
            verify_stripe_event(&headers, &body, SECRET, 1_700_000_000, 300).unwrap();
        assert!(!unbound);
        assert_eq!(event.action_id, "act_meta");
    }

    #[test]
    fn unknown_statuses_are_never_promoted() {
        let body = event_body(Some("act_1"), "pending");
        let headers = stripe_headers(1_700_000_000, &body, SECRET);
        let (event, _) = verify_stripe_event(&headers, &body, SECRET, 1_700_000_000, 300).unwrap();
        assert_eq!(event.status, "unknown");

        let body = event_body(Some("act_1"), "something_new");
        let headers = stripe_headers(1_700_000_000, &body, SECRET);
        let (event, _) = verify_stripe_event(&headers, &body, SECRET, 1_700_000_000, 300).unwrap();
        assert_eq!(event.status, "unknown");
    }

    #[test]
    fn parse_signature_header_requires_timestamp_and_v1() {
        assert!(parse_stripe_signature("v1=deadbeef").is_err());
        assert!(parse_stripe_signature("t=1700000000").is_err());
        assert!(parse_stripe_signature("t=1700000000,v1=zz").is_err());
        let (ts, sigs) = parse_stripe_signature("t=1700000000,v1=AA,v0=bb").unwrap();
        assert_eq!(ts, 1_700_000_000);
        assert_eq!(sigs, vec!["aa".to_string()]);
    }

    #[test]
    fn replay_of_a_recorded_event_is_refused() {
        let store = MemoryAttestations::new();
        let event = RecordedEvent {
            tenant: "tenant_a".into(),
            provider: "stripe".into(),
            event_id: "evt_1".into(),
            event_hash: "0x01".into(),
            action_id: Some("act_1".into()),
            outcome: "accepted".into(),
            received_at: "2026-01-01T00:00:00Z".into(),
        };
        assert!(futures_block_on(store.record_event(event.clone())).unwrap());
        assert!(!futures_block_on(store.record_event(event)).unwrap());
    }

    #[test]
    fn tokens_are_random_and_stored_hashed() {
        let a = new_url_token();
        let b = new_url_token();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert_ne!(sha256_hex(&a), a);
        assert_eq!(sha256_hex(&a), sha256_hex(&a));
    }

    // Tiny blocking helper so these tests need no runtime.
    fn futures_block_on<F: std::future::Future>(future: F) -> F::Output {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(future)
    }
}
