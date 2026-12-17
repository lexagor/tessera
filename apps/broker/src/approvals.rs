//! Receipt-bound human approval holds.
//!
//! A policy grant may require approval. When it does, the broker **authorizes nothing** at
//! request time: it records a signed `approval.requested` event in the key-event ledger,
//! stores the exact request in a hold, and returns `pending` with no credential. Only after an
//! authenticated approver accepts does the broker mint the credential and write the allow
//! receipt — with the approval bound into it. Expiry is a deny, never an implicit allow.
//!
//! The hold is deliberately immutable in the fields that matter: the approver decides on
//! `argsHash`, and the approved call is executed from the stored request, so the arguments the
//! human saw are the arguments that run.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::BrokerError;

/// Ledger event kinds. These live in the same signed, hash-linked ledger as key events and
/// `authority.stepped_up` transitions, so the approval record is exportable and verifiable.
pub const APPROVAL_REQUESTED: &str = "approval.requested";
pub const APPROVAL_APPROVED: &str = "approval.approved";
pub const APPROVAL_REJECTED: &str = "approval.rejected";
pub const APPROVAL_EXPIRED: &str = "approval.expired";

/// Upper bound on in-memory holds (the Postgres store is unbounded but retained).
const MEMORY_CAPACITY: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
}

impl ApprovalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
        }
    }

    pub fn is_pending(self) -> bool {
        self == Self::Pending
    }
}

impl std::str::FromStr for ApprovalStatus {
    type Err = BrokerError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            "expired" => Ok(Self::Expired),
            other => Err(BrokerError::Invalid(format!(
                "unknown approval status '{other}'"
            ))),
        }
    }
}

/// Who decided, and how that identity was established.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Approver {
    /// Stable subject from the IdP (e.g. `auth0|…`), not a display name.
    pub id: String,
    /// `human` for a person, `service` for a machine approver.
    #[serde(default = "default_approver_type")]
    pub approver_type: String,
    /// How the subject was authenticated: `oidc`, `api-key`, …
    pub method: String,
}

fn default_approver_type() -> String {
    "human".to_string()
}

/// The wire shape of a hold returned to a caller (no credential, no receipt).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingApproval {
    pub action_id: String,
    /// Always `pending` on this shape.
    pub status: String,
    pub reason: String,
    pub tool: String,
    pub resource: String,
    pub args_hash: String,
    pub policy_id: String,
    pub policy_version: u32,
    pub created_at: String,
    pub expires_at: String,
}

impl PendingApproval {
    pub fn from_request(request: &ApprovalRequest) -> Self {
        Self {
            action_id: request.action_id.clone(),
            status: request.status.as_str().to_string(),
            reason: request.reason.clone(),
            tool: request.tool.clone(),
            resource: request.resource.clone(),
            args_hash: request.args_hash.clone(),
            policy_id: request.policy_id.clone(),
            policy_version: request.policy_version,
            created_at: request.created_at.clone(),
            expires_at: request.expires_at.clone(),
        }
    }
}

impl std::fmt::Display for PendingApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "action {} is held for human approval until {}",
            self.action_id, self.expires_at
        )
    }
}

/// One pending/decided approval hold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalRequest {
    pub tenant: String,
    pub action_id: String,
    pub agent_id: String,
    /// Verified (or caller-asserted) delegating principal, resolved at request time.
    pub user_id: String,
    pub tool: String,
    pub resource: String,
    /// The declared intent string, kept so the released request is byte-identical to the
    /// one the approver saw (the receipt binds `intentHash = keccak(intent)`).
    pub intent: String,
    /// The exact arguments the approver is approving. The approved call executes these.
    pub args: Value,
    pub args_hash: String,
    pub intent_hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requested_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_schema_hash: Option<String>,
    /// Resolved receipt fields, stored as JSON so the hold survives broker upgrades.
    pub principal: Value,
    pub agent_meta: Value,
    pub policy_id: String,
    pub policy_version: u32,
    /// Canonical policy content hash at request time. A change invalidates the hold.
    pub policy_hash: String,
    pub anomaly_score: f64,
    /// Credential TTL the policy allowed when the hold was created.
    pub ttl_seconds: u32,
    pub reason: String,
    pub created_at: String,
    pub expires_at: String,
    pub status: ApprovalStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<Approver>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// `eventHash` of the terminal ledger event (`approved`/`rejected`/`expired`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_event_hash: Option<String>,
    /// True when the hold was created by API risk step-up rather than a policy grant's
    /// `requiresApproval` flag. On release the policy must still allow the call, but does
    /// not need to carry `requiresApproval`.
    #[serde(default)]
    pub step_up: bool,
}

impl ApprovalRequest {
    pub fn expires_at(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        chrono::DateTime::parse_from_rfc3339(&self.expires_at)
            .ok()
            .map(|at| at.with_timezone(&chrono::Utc))
    }

    /// A hold is actionable only while pending and inside its window.
    pub fn is_actionable(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        match self.expires_at() {
            Some(expires_at) => self.status.is_pending() && now < expires_at,
            None => false,
        }
    }

    /// Rebuild the request that produced this hold. The approved call executes exactly this:
    /// the stored argument object (never the caller's retry) and the stored intent string.
    pub fn to_authorize_request(&self) -> Result<crate::authorize::AuthorizeRequest, BrokerError> {
        Ok(crate::authorize::AuthorizeRequest {
            agent_id: self.agent_id.clone(),
            user_id: self.user_id.clone(),
            tool: self.tool.clone(),
            intent: self.intent.clone(),
            args: self.args.clone(),
            tool_schema_hash: self.tool_schema_hash.clone(),
            principal: None,
            authority_token: None,
            agent_meta: None,
            requested_scopes: Some(self.requested_scopes.clone()),
            risk_class: self.risk_class.clone(),
            declared_purpose: self.declared_purpose.clone(),
            step_up: None,
        })
    }

    /// The signed ledger payload for this hold, minus the decision.
    pub fn ledger_details(&self) -> Value {
        serde_json::json!({
            "actionId": self.action_id,
            "agentId": self.agent_id,
            "userId": self.user_id,
            "tool": self.tool,
            "resource": self.resource,
            "argsHash": self.args_hash,
            "policyId": self.policy_id,
            "policyVersion": self.policy_version,
            "policyHash": self.policy_hash,
            "reason": self.reason,
            "expiresAt": self.expires_at,
            "stepUp": self.step_up,
        })
    }
}

#[async_trait]
pub trait ApprovalStore: Send + Sync {
    async fn put(&self, request: ApprovalRequest) -> Result<(), BrokerError>;
    async fn get(
        &self,
        tenant: &str,
        action_id: &str,
    ) -> Result<Option<ApprovalRequest>, BrokerError>;
    /// An actionable hold for the same call, so a retried request reuses one hold instead
    /// of filling the approver's queue with duplicates.
    async fn find_pending(
        &self,
        tenant: &str,
        agent_id: &str,
        user_id: &str,
        tool: &str,
        args_hash: &str,
    ) -> Result<Option<ApprovalRequest>, BrokerError>;
    async fn list(
        &self,
        tenant: &str,
        status: Option<ApprovalStatus>,
    ) -> Result<Vec<ApprovalRequest>, BrokerError>;
    /// Atomically replace a **pending** hold with `next`. Returns `None` when the hold is
    /// missing, already decided, or expired-by-state, so two approvers cannot both win and
    /// no credential is minted twice.
    async fn transition(
        &self,
        tenant: &str,
        action_id: &str,
        next: &ApprovalRequest,
    ) -> Result<Option<ApprovalRequest>, BrokerError>;
    /// Record the terminal ledger event hash on a decided hold.
    async fn set_decision_event(
        &self,
        tenant: &str,
        action_id: &str,
        event_hash: &str,
    ) -> Result<(), BrokerError>;
    /// Mark every pending hold past `now` as expired and return those transitions.
    async fn expire_due(
        &self,
        tenant: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Vec<ApprovalRequest>, BrokerError>;
    /// Drop terminal (approved/rejected/expired) holds older than `cutoff`. Pending holds are
    /// never pruned. Holds carry the stored argument object, so retention bounds that data.
    async fn prune_before(
        &self,
        _cutoff: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, BrokerError> {
        Ok(0)
    }
    async fn migrate(&self) -> Result<(), BrokerError> {
        Ok(())
    }
}

fn key(tenant: &str, action_id: &str) -> String {
    format!("{tenant}\0{action_id}")
}

#[derive(Default)]
pub struct MemoryApprovals {
    holds: Mutex<HashMap<String, ApprovalRequest>>,
}

impl MemoryApprovals {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, HashMap<String, ApprovalRequest>>, BrokerError> {
        self.holds
            .lock()
            .map_err(|_| BrokerError::Internal("approval store poisoned".into()))
    }

    /// Keep memory bounded: drop the oldest decided hold first, then the oldest pending one.
    fn evict(&self, holds: &mut HashMap<String, ApprovalRequest>) {
        while holds.len() >= MEMORY_CAPACITY {
            let victim = holds
                .iter()
                .filter(|(_, request)| !request.status.is_pending())
                .min_by(|a, b| a.1.created_at.cmp(&b.1.created_at))
                .or_else(|| {
                    holds
                        .iter()
                        .min_by(|a, b| a.1.created_at.cmp(&b.1.created_at))
                })
                .map(|(key, _)| key.clone());
            match victim {
                Some(key) => {
                    holds.remove(&key);
                }
                None => break,
            }
        }
    }
}

#[async_trait]
impl ApprovalStore for MemoryApprovals {
    async fn put(&self, request: ApprovalRequest) -> Result<(), BrokerError> {
        let mut holds = self.lock()?;
        self.evict(&mut holds);
        holds.insert(key(&request.tenant, &request.action_id), request);
        Ok(())
    }

    async fn get(
        &self,
        tenant: &str,
        action_id: &str,
    ) -> Result<Option<ApprovalRequest>, BrokerError> {
        Ok(self.lock()?.get(&key(tenant, action_id)).cloned())
    }

    async fn find_pending(
        &self,
        tenant: &str,
        agent_id: &str,
        user_id: &str,
        tool: &str,
        args_hash: &str,
    ) -> Result<Option<ApprovalRequest>, BrokerError> {
        let now = chrono::Utc::now();
        let found = self
            .lock()?
            .values()
            .filter(|request| {
                request.tenant == tenant
                    && request.agent_id == agent_id
                    && request.user_id == user_id
                    && request.tool == tool
                    && request.args_hash == args_hash
                    && request.is_actionable(now)
            })
            .max_by(|a, b| a.created_at.cmp(&b.created_at))
            .cloned();
        Ok(found)
    }

    async fn list(
        &self,
        tenant: &str,
        status: Option<ApprovalStatus>,
    ) -> Result<Vec<ApprovalRequest>, BrokerError> {
        let mut items: Vec<ApprovalRequest> = self
            .lock()?
            .values()
            .filter(|request| request.tenant == tenant)
            .filter(|request| status.map(|want| request.status == want).unwrap_or(true))
            .cloned()
            .collect();
        items.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(items)
    }

    async fn transition(
        &self,
        tenant: &str,
        action_id: &str,
        next: &ApprovalRequest,
    ) -> Result<Option<ApprovalRequest>, BrokerError> {
        let mut holds = self.lock()?;
        let Some(current) = holds.get_mut(&key(tenant, action_id)) else {
            return Ok(None);
        };
        if !current.is_actionable(chrono::Utc::now()) {
            return Ok(None);
        }
        if next.tenant != tenant || next.action_id != action_id {
            return Ok(None);
        }
        *current = next.clone();
        Ok(Some(next.clone()))
    }

    async fn set_decision_event(
        &self,
        tenant: &str,
        action_id: &str,
        event_hash: &str,
    ) -> Result<(), BrokerError> {
        let mut holds = self.lock()?;
        if let Some(request) = holds.get_mut(&key(tenant, action_id)) {
            request.decision_event_hash = Some(event_hash.to_string());
        }
        Ok(())
    }

    async fn expire_due(
        &self,
        tenant: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Vec<ApprovalRequest>, BrokerError> {
        let mut holds = self.lock()?;
        let mut expired = Vec::new();
        for request in holds.values_mut() {
            if request.tenant != tenant || !request.status.is_pending() {
                continue;
            }
            if request.expires_at().map(|at| at <= now).unwrap_or(true) {
                request.status = ApprovalStatus::Expired;
                request.decided_at = Some(now.to_rfc3339());
                expired.push(request.clone());
            }
        }
        expired.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(expired)
    }

    async fn prune_before(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, BrokerError> {
        let mut holds = self.lock()?;
        let before = holds.len();
        holds.retain(|_, request| {
            if request.status.is_pending() {
                return true;
            }
            let terminal_at = request
                .decided_at
                .as_deref()
                .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
                .map(|at| at.with_timezone(&chrono::Utc))
                .or_else(|| request.expires_at());
            terminal_at.map(|at| at >= cutoff).unwrap_or(true)
        });
        Ok((before - holds.len()) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hold(action_id: &str, expires_in_mins: i64) -> ApprovalRequest {
        let now = chrono::Utc::now();
        ApprovalRequest {
            tenant: "acme".into(),
            action_id: action_id.into(),
            agent_id: "refund-agent".into(),
            user_id: "user_1".into(),
            tool: "stripe.refunds.create".into(),
            resource: "stripe:refunds.create".into(),
            intent: "refund a duplicate charge".into(),
            args: serde_json::json!({ "amount": 4900 }),
            args_hash: "0xargs".into(),
            intent_hash: "0xintent".into(),
            requested_scopes: vec![],
            risk_class: None,
            declared_purpose: None,
            tool_schema_hash: None,
            principal: serde_json::json!({ "principalId": "user_1" }),
            agent_meta: serde_json::json!({ "agentId": "refund-agent" }),
            policy_id: "refunds".into(),
            policy_version: 3,
            policy_hash: "0xpolicy".into(),
            anomaly_score: 0.0,
            ttl_seconds: 30,
            reason: "over threshold".into(),
            created_at: now.to_rfc3339(),
            expires_at: (now + chrono::Duration::minutes(expires_in_mins)).to_rfc3339(),
            status: ApprovalStatus::Pending,
            decided_at: None,
            approver: None,
            note: None,
            decision_event_hash: None,
            step_up: false,
        }
    }

    #[tokio::test]
    async fn a_hold_can_only_be_decided_once() {
        let store = MemoryApprovals::new();
        store.put(hold("act_1", 15)).await.unwrap();

        let mut approved = hold("act_1", 15);
        approved.status = ApprovalStatus::Approved;
        assert!(store
            .transition("acme", "act_1", &approved)
            .await
            .unwrap()
            .is_some());

        let mut rejected = hold("act_1", 15);
        rejected.status = ApprovalStatus::Rejected;
        assert!(store
            .transition("acme", "act_1", &rejected)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            store.get("acme", "act_1").await.unwrap().unwrap().status,
            ApprovalStatus::Approved
        );
    }

    #[tokio::test]
    async fn expiry_is_fail_closed() {
        let store = MemoryApprovals::new();
        store.put(hold("act_1", 15)).await.unwrap();

        let now = chrono::Utc::now() + chrono::Duration::minutes(16);
        let expired = store.expire_due("acme", now).await.unwrap();
        assert_eq!(expired.len(), 1);

        // An expired hold cannot be approved afterwards.
        let mut approved = hold("act_1", 15);
        approved.status = ApprovalStatus::Approved;
        assert!(store
            .transition("acme", "act_1", &approved)
            .await
            .unwrap()
            .is_none());
    }

    #[test]
    fn actionable_is_time_and_status_bounded() {
        let request = hold("act_1", 15);
        let before = chrono::Utc::now();
        let after = chrono::Utc::now() + chrono::Duration::minutes(16);
        assert!(request.is_actionable(before));
        assert!(!request.is_actionable(after));
    }

    #[tokio::test]
    async fn retention_prunes_only_terminal_holds() {
        let store = MemoryApprovals::new();
        let mut decided = hold("act_done", 15);
        decided.status = ApprovalStatus::Rejected;
        decided.decided_at = Some((chrono::Utc::now() - chrono::Duration::days(10)).to_rfc3339());
        store.put(decided).await.unwrap();
        store.put(hold("act_pending", 15)).await.unwrap();
        let cutoff = chrono::Utc::now() - chrono::Duration::days(5);
        assert_eq!(store.prune_before(cutoff).await.unwrap(), 1);
        assert!(store.get("acme", "act_done").await.unwrap().is_none());
        assert!(store.get("acme", "act_pending").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn holds_are_tenant_scoped() {
        let store = MemoryApprovals::new();
        store.put(hold("act_1", 15)).await.unwrap();
        assert!(store.get("other", "act_1").await.unwrap().is_none());
    }
}
