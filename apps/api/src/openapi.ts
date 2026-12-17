export const openapi = {
  openapi: "3.1.0",
  info: {
    title: "Tessera Control Plane API",
    version: "0.1.3",
    description:
      "Accounts, environments, agent credentials, actions, evidence, and verification links. Receipt truth remains in the broker.",
  },
  servers: [{ url: "/" }],
  paths: {
    "/healthz": { get: { summary: "Liveness" } },
    "/readyz": { get: { summary: "Readiness (database + broker)" } },
    "/v1/me": { get: { summary: "Current user, org, role, environments" } },
    "/v1/session": { get: { summary: "Current user, org, and role from the session" } },
    "/v1/org": { patch: { summary: "Rename the active organization" } },
    "/v1/org/export": { get: { summary: "Export organization metadata, members, and action read model as JSON" } },
    "/v1/org/deletion-request": { post: { summary: "Request deletion with a 30-day grace period" } },
    "/v1/org/deletion-cancel": { post: { summary: "Cancel a pending deletion request" } },
    "/v1/org/retention": { patch: { summary: "Set the organization retention period" } },
    "/v1/scim-tokens": {
      get: { summary: "List organization-scoped SCIM provisioning tokens" },
      post: { summary: "Create a SCIM bearer token (shown once)" },
    },
    "/v1/scim-tokens/{id}": { delete: { summary: "Revoke a SCIM token" } },
    "/v1/members": { get: { summary: "Organization members" } },
    "/v1/invites": {
      get: { summary: "Pending invites" },
      post: { summary: "Invite a member" },
    },
    "/v1/invites/{id}": { delete: { summary: "Revoke a pending invite" } },
    "/v1/environments": {
      get: { summary: "List environments" },
      post: { summary: "Create an environment and broker tenant" },
    },
    "/v1/environments/{id}": {
      delete: { summary: "Delete an environment and revoke its broker key (owner only)" },
    },
    "/v1/agent-keys": {
      get: { summary: "List agent keys and their human delegation binding" },
      post: { summary: "Create an agent API key (caller, owner-bound, or token-delegated)" },
    },
    "/v1/agent-keys/{id}": { delete: { summary: "Revoke an agent API key" } },
    "/v1/authority-tokens": {
      post: { summary: "Mint a short-lived per-call authority token for an agent" },
    },
    "/v1/actions": {
      get: { summary: "Search actions with optional agent, tool, decision, outcome, and time filters" },
    },
    "/v1/analytics": {
      get: { summary: "Action trends, policy coverage, risk, heatmap, and time-to-verification" },
    },
    "/v1/notifications": {
      get: { summary: "Derived alerts for reviews, failures, integrations, evidence, and keys" },
    },
    "/v1/search": {
      get: { summary: "Search agents, actions, policies, and verification links" },
    },
    "/v1/actions/{actionId}": { get: { summary: "Action detail and verification" } },
    "/v1/actions/{actionId}/agent-receipt": {
      get: { summary: "Export an Agent Receipts v0.5.0 W3C credential" },
    },
    "/v1/actions/{actionId}/review": {
      post: { summary: "Send an action to the human review queue" },
    },
    "/v1/reviews": {
      get: { summary: "List action reviews" },
    },
    "/v1/reviews/{id}/decision": {
      post: { summary: "Approve or reject a pending action review" },
    },
    "/v1/transitions": {
      get: { summary: "Signed authority transition ledger for the environment" },
      post: { summary: "Record a signed authority transition" },
    },
    "/v1/agents": { get: { summary: "Agent summaries for the active environment" } },
    "/v1/integrity": {
      get: { summary: "Chain, anchor, and key-event integrity for the active environment" },
    },
    "/v1/integrations": {
      get: { summary: "Integration coverage, provider catalog, and credential posture" },
      post: { summary: "Connect a provider, create its first policy, and issue a test action" },
    },
    "/v1/integrations/{id}/test": {
      post: { summary: "Test a provider connection and update its credential posture" },
    },
    "/v1/integrations/{id}/rotate": {
      post: { summary: "Rotate the encrypted credential for a provider connection" },
    },
    "/v1/usage": { get: { summary: "Usage and plan limits" } },
    "/v1/billing": { get: { summary: "Plan, subscription, and usage" } },
    "/v1/billing/checkout": { post: { summary: "Create a Stripe Checkout session" } },
    "/v1/billing/portal": { post: { summary: "Open the Stripe billing portal" } },
    "/v1/webhooks/stripe": { post: { summary: "Stripe billing webhook" } },
    "/v1/policies": { get: { summary: "List policies" } },
    "/v1/policies/propose": { get: { summary: "Propose a policy from traffic" } },
    "/v1/policies/simulate": { post: { summary: "Simulate a draft policy against sample calls" } },
    "/v1/policies/impact": { post: { summary: "Preview resource-level impact against recent actions" } },
    "/v1/policy-changes": {
      get: { summary: "List policy change requests" },
      post: { summary: "Request a policy change for second-approver review" },
    },
    "/v1/policy-changes/{id}/approve": { post: { summary: "Approve and apply a pending policy change" } },
    "/v1/policy-changes/{id}/reject": { post: { summary: "Reject a pending policy change" } },
    "/v1/policy-changes/{id}/cancel": { post: { summary: "Cancel a pending policy change request" } },
    "/v1/policies/{id}/rollback": { post: { summary: "Roll back a policy to the previous approved version" } },
    "/v1/policy-drift": { get: { summary: "Shadow-mode policy drift against observed traffic" } },
    "/v1/policy-fixtures": {
      get: { summary: "List saved policy test fixtures" },
      post: { summary: "Save a policy test fixture" },
    },
    "/v1/policy-fixtures/{id}": { delete: { summary: "Delete a policy test fixture" } },
    "/v1/policy-fixtures/{id}/run": { post: { summary: "Run a saved policy test fixture against the simulator" } },
    "/v1/policies/{id}": {
      get: { summary: "Read a policy" },
      put: { summary: "Upsert a policy version" },
      delete: { summary: "Delete a policy" },
    },
    "/v1/evidence/readiness": {
      get: { summary: "Evidence readiness, framework coverage, and gaps" },
    },
    "/v1/evidence-packs": {
      get: { summary: "List evidence packs" },
      post: { summary: "Build an evidence pack with a reviewer summary" },
    },
    "/v1/evidence-packs/{id}": { get: { summary: "Evidence pack detail and reviewer summary" } },
    "/v1/evidence-packs/{id}/download": { get: { summary: "Download an evidence pack" } },
    "/v1/evidence-packs/{id}/report": { get: { summary: "Download the reviewer report" } },
    "/v1/evidence-packs/{id}/diff": { get: { summary: "Diff this evidence pack against the previous pack" } },
    "/v1/evidence-packs/{id}/legal-hold": { post: { summary: "Set or clear legal hold metadata on an evidence pack" } },
    "/v1/evidence-schedule": {
      get: { summary: "Scheduled evidence pack settings" },
      put: { summary: "Update scheduled evidence pack settings" },
    },
    "/v1/evidence-schedule/run": { post: { summary: "Generate a scheduled evidence pack now" } },
    "/v1/evidence-packs/{id}/share": {
      post: { summary: "Create a bearer reviewer link" },
      delete: { summary: "Revoke the reviewer link" },
    },
    "/v1/evidence-packs/{id}/comments": { post: { summary: "Reply in an evidence pack review room" } },
    "/v1/evidence-packs/{id}/comments/{commentId}/resolve": { post: { summary: "Resolve a review-room comment" } },
    "/v1/public/evidence/{token}": {
      get: { summary: "Public evidence pack summary, review room, and acceptance state (no session)" },
    },
    "/v1/public/evidence/{token}/comments": { post: { summary: "Post a reviewer question or comment" } },
    "/v1/public/evidence/{token}/acceptance": { post: { summary: "Record a reviewer acceptance decision" } },
    "/v1/public/evidence/{token}/download": {
      get: { summary: "Public evidence archive download" },
    },
    "/v1/public/evidence/{token}/report": {
      get: { summary: "Public reviewer report" },
    },
    "/v1/audit": { get: { summary: "Recent control-plane audit events" } },
    "/v1/verification-links": {
      get: { summary: "List verification links" },
      post: { summary: "Create a public verification link" },
    },
    "/v1/verification-links/{id}": {
      delete: { summary: "Revoke a verification link" },
    },
    "/v1/webhooks": {
      get: { summary: "List webhook endpoints" },
      post: { summary: "Create a signed webhook endpoint" },
    },
    "/v1/webhooks/{id}": { delete: { summary: "Delete a webhook endpoint" } },
    "/v1/webhook-deliveries": { get: { summary: "Recent webhook deliveries" } },
    "/v1/webhook-events": { get: { summary: "Supported webhook events" } },
    "/v1/public/verify/{token}": {
      get: { summary: "Public verification payload (no session)" },
    },
    "/v1/authorize": { post: { summary: "Proxy an authorize call to the broker" } },
    "/v1/record": { post: { summary: "Proxy an outcome record to the broker" } },
    "/v1/proxy": { post: { summary: "Proxy a broker-held grant call" } },
    "/v1/approvals": {
      get: { summary: "List human-approval holds (pending by default)" },
    },
    "/v1/approvals/{actionId}": {
      post: { summary: "Approve or reject a held action (owner/admin, approver from the session)" },
    },
    "/v1/approvals/run-escalation": {
      post: { summary: "Run approval reminder/escalation checks now" },
    },
    "/v1/approval-settings": {
      get: { summary: "Approval notification and escalation settings" },
      put: { summary: "Update approval notification and escalation settings" },
    },
    "/v1/approval-events": {
      get: { summary: "Recent approval notification/escalation events" },
    },
    "/v1/revocations": {
      get: { summary: "List revoked agents and grants" },
    },
    "/v1/workload-identities": {
      get: { summary: "List workload identity tokens bound to agents" },
      post: { summary: "Create a workload identity token (shown once)" },
    },
    "/v1/workload-identities/{id}": { delete: { summary: "Revoke a workload identity token" } },
    "/v1/tools": { get: { summary: "List approved tool-definition pins" } },
    "/v1/tool-metadata": { get: { summary: "List per-tool risk, policy, and redaction metadata" } },
    "/v1/tool-metadata/{tool}": { put: { summary: "Set per-tool risk, policy default, and redaction fields" } },
    "/v1/environments/{id}/freeze": {
      get: { summary: "Environment freeze status" },
      post: { summary: "Freeze an environment (incident response)" },
    },
    "/v1/environments/{id}/thaw": { post: { summary: "Thaw a frozen environment" } },
    "/v1/scim-groups": { get: { summary: "List SCIM groups and mapped roles" } },
    "/v1/scim-groups/{id}": { patch: { summary: "Update a SCIM group's mapped role" } },
    "/v1/audit-exports": {
      get: { summary: "List audit export targets" },
      post: { summary: "Add an OTLP/syslog/webhook audit export target" },
    },
    "/v1/audit-exports/{id}": { delete: { summary: "Remove an audit export target" } },
    "/v1/revocation-drills": {
      get: { summary: "List revocation drills" },
      post: { summary: "Run a revocation drill with a signed report" },
    },
    "/v1/sso": {
      get: { summary: "Per-org customer SSO (OIDC) configuration" },
      put: { summary: "Configure per-org SSO (owner only; client secret stored encrypted)" },
      delete: { summary: "Remove per-org SSO configuration" },
    },
    "/v1/audit-exports/deliveries": {
      get: { summary: "Durable audit export delivery queue and status summary" },
    },
    "/v1/audit-exports/deliveries/retry": {
      post: { summary: "Retry pending/dead audit export deliveries" },
    },
    "/v1/approvals/action/{token}": {
      get: { summary: "Signed approval action confirmation page (no side effect)" },
      post: { summary: "Execute a signed approval action link" },
    },
    "/v1/integrations/slack/interactions": {
      post: { summary: "Slack interactive approval callback (signature verified)" },
    },
    "/v1/integrations/teams/actions": {
      post: { summary: "Teams approval action webhook (shared secret verified)" },
    },
    "/v1/workload-identities/exchange": {
      post: { summary: "Exchange a verified SPIFFE/OIDC/cloud JWT for a short-lived workload token" },
    },
    "/v1/tools/{tool}": {
      put: { summary: "Pin an approved tool definition (rug-pull defense)" },
      delete: { summary: "Remove a tool pin" },
    },
    "/v1/agents/{agentId}/revoke": {
      post: { summary: "Activate the agent kill switch (revoke the agent immediately)" },
    },
    "/v1/attestation-endpoints": {
      get: { summary: "List provider webhook endpoints (secrets are never returned)" },
      post: {
        summary: "Register a provider webhook endpoint; returns the one-time public URL",
      },
    },
    "/v1/attestation-endpoints/{id}": {
      delete: { summary: "Revoke a provider webhook endpoint" },
    },
    "/v1/attestation-events": {
      get: { summary: "Provider events the broker accepted, left unbound, or deduplicated" },
    },
  },
} as const;
