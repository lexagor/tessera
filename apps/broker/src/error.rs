//! Broker error type.

#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    #[error("policy denied: {0}")]
    Denied(String),
    #[error("issuer error: {0}")]
    Issuer(String),
    #[error("receipt error: {0}")]
    Receipt(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("throttled: {0}")]
    Throttled(String),
    /// A state conflict (already decided, superseded, window closed). Nothing was minted.
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("not configured: {0}")]
    NotConfigured(String),
    /// The policy permits the call but a human decision is required before anything is
    /// minted. This is not a failure: it is the hold, and it carries the pending action.
    #[error("approval required: {0}")]
    ApprovalRequired(Box<crate::approvals::PendingApproval>),
    #[error("internal error: {0}")]
    Internal(String),
}
