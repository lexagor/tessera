# Workload identity

Workload identity tokens let CI jobs, Kubernetes service accounts, and non-human runtimes
authenticate as an agent without a long-lived static agent API key.

1. Create a token with `POST /v1/workload-identities` (owner/admin):
   `{ name, agentId, issuer, subject, expiresInDays? }`.
2. The response contains `token` (`wt_…`) once. Only its SHA-256 hash is stored.
3. The workload sends `x-tessera-workload-token: wt_…` on `POST /v1/authorize` (or `/record`,
   `/proxy`). The token is bound to the environment and `agentId`; a call for a different agent is
   rejected with `403`. The workload `subject` becomes the recorded principal user id.
4. Revoke with `DELETE /v1/workload-identities/{id}`. Expired/revoked tokens are rejected like
   revoked agent keys.
5. `GET /v1/workload-identities` lists metadata (never the token). Creation/revocation is audited
   and emits `workload_identity.created` / `workload_identity.revoked` webhooks.


## SPIFFE / cloud workload federation

The `issuer` and `subject` fields can carry workload identity identifiers from external systems:
SPIFFE IDs (`spiffe://cluster.local/ns/agents/sa/billing`), Kubernetes service-account subjects,
or cloud workload identity subjects (AWS IAM role ARN, GCP service account, Azure managed
identity). The `kind` field (`token`, `spiffe`, `kubernetes`, `aws`, `gcp`, `azure`) records the
identity family for audit and policy. Tokens remain revocable and agent-bound; the broker records
the workload subject as the action principal. For direct broker-side OIDC/JWKS verification, set
`OIDC_JWKS_URL`, `OIDC_ISSUER`, and `OIDC_AUDIENCE` on the broker and present an asymmetric
authority token.


## Live workload federation exchange

Workload identities can exchange an external signed JWT for a short-lived Tessera workload token:

1. Create the identity with `issuer`, `subject`, optional `kind`, `jwksUrl`, `audience`, and
   `tokenTtlSeconds` (`POST /v1/workload-identities`). If `jwksUrl` is omitted, the API uses
   `WORKLOAD_OIDC_JWKS_URL` or OIDC discovery at `<issuer>/.well-known/openid-configuration`.
2. The workload presents its JWT (SPIFFE JWT-SVID, Kubernetes projected service-account token,
   GitHub Actions OIDC token, or cloud workload identity token) to
   `POST /v1/workload-identities/exchange` with `{ "token": "<jwt>" }` (plus `identityId` or
   `orgSlug` if multiple identities share the same issuer/subject).
3. The API verifies the signature against JWKS (RS/PS/ES/EdDSA), checks `iss`, `sub`, `exp`,
   `nbf`, and `aud`, matches an active non-revoked identity, and returns a short-lived
   `wt_…` token (default 1 hour, capped by `tokenTtlSeconds` and the identity expiry). Only the
   SHA-256 hash of issued tokens is stored in `workload_identity_tokens`; revoking the identity
   revokes all exchanged tokens immediately.
4. Send the returned token as `x-tessera-workload-token` on `/v1/authorize`, `/v1/record`, or
   `/v1/proxy`. Exchange and revocation are audited and emitted as webhook events.
