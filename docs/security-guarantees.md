# Security Guarantees

This page is the source of truth for what Tessera enforces, observes, and proves. It is
deliberately narrower than marketing language: every row states what the broker can enforce at
the provider boundary, what it can only record, and what it cannot prove.

## Guarantee matrix

| Provider / path | Credential | Argument-bound? | Single-use? | Outcome source | Revocation | What the receipt proves |
|---|---|---:|---:|---|---|---|
| Stripe broker-held grant | Broker-held restricted key; agent gets a grant id | **Yes** — proxy re-checks `argsHash` and grant expiry | **Yes** | **Broker-observed** | Broker invalidates the grant; the provider key is never exposed | Policy allowed this exact call, the broker proxied it, and the linked outcome was observed |
| Stripe direct API | Not supported by the broker path | — | — | — | — | — |
| AWS STS | Short-lived STS session scoped by session policy and TTL | **No** — provider does not bind arbitrary tool arguments | **No** | Caller-reported | New sessions can be denied; an existing STS session remains valid until expiry | The broker authorized issuance and recorded the caller-reported outcome; it does not prove the exact post-issuance arguments |
| GitHub App installation token | Installation token scoped to repos/permissions and TTL | **No** — provider does not bind arbitrary tool arguments | **No** | Caller-reported | Native provider revocation | The broker authorized issuance and recorded the caller-reported outcome; the token could be reused within its scope until expiry/revocation |
| OAuth2 / bearer credential | Provider-scoped token | **No** | Provider-dependent | Caller-reported | Provider-dependent | The broker authorized issuance and recorded the caller-reported outcome |
| MCP adapter, direct bearer | Provider token injected by the adapter | **No** | Provider-dependent | Caller-reported | Provider-dependent | The exact `authorize` request and the self-reported outcome are signed; execution is not observed |
| LangChain wrapper, direct bearer | Provider token injected by the wrapper | **No** | Provider-dependent | Caller-reported | Provider-dependent | The exact `authorize` request and the self-reported outcome are signed; execution is not observed |
| `/v1/proxy` (broker-held grant) | Broker-held provider secret | **Yes** | **Yes** | **Broker-observed** | Broker grant invalidation | The broker forwarded one scoped request and signed the observed response |
| `/v1/record` | None | **No** — the agent reports the result hash/status | — | Caller-reported | — | The agent reported an outcome bound to the authorization receipt |
| Receipt chain | EIP-712 signed records | Hash-bound to the recorded fields | — | Mixed | — | Records are tamper-evident from the point of the signed/anchored evidence; they are not an immutable database |
| Anchored Merkle root | External chain transaction | — | — | — | — | A batch existed with a given root by the anchor time; it does not prove semantic correctness of the provider call |
| Stripe provider-signed webhook (`provider_attested`) | None — the provider signs with a secret the tenant configured from Stripe and the broker stores encrypted | **Yes** — the event must echo the broker's `Idempotency-Key` | Delivery is deduplicated per `(tenant, provider, eventId)` | **Provider-attested** | Revoke the endpoint; earlier records stay valid | That Stripe signed an event naming this exact action, that the broker verified the signature, and that the event is linked to the authorization and to any earlier observation |
| Human-approval hold (`requiresApproval`) | None until an approver accepts; then the same credential path as the row above | **Yes** — approval is bound to `argsHash` | **Yes** (released once) | Depends on the released path | Approver rejection/expiry mints nothing; an approved grant can be revoked | Policy required a human, this subject approved **these exact arguments**, and the approval is in the signed receipt and ledger |
| Control plane | Org/environment scoping + Postgres RLS | — | — | — | Session/API-key revocation | The requested tenant scope is authorized by the API and enforced by control-plane RLS |

## Enforcement levels

Use these labels in reviews and demos. They describe the evidence path, not a certification.

- **Level 1 — broker-proxied / argument-bound / broker-observed:** the broker holds the provider
  credential, re-checks the exact `argsHash` at execution time, forwards one request, and signs
  the observed response. Example: Stripe broker-held grant via `/v1/proxy`.
- **Level 1+ — provider-attested:** a Level 1 proxied call, plus a separate linked record
  carrying the provider's own signature over an event that names this exact action. Two
  independent parties signed the same action. It proves what the provider asserted about itself,
  not that the assertion is true, and it is available only for providers that echo a
  broker-controlled reference (today: Stripe). Example: `stripe.refunds.create` via
  `/v1/proxy` followed by a `refund.updated` webhook. See
  [`provider-attestations.md`](provider-attestations.md).
- **Level 2 — scoped credential / caller-reported:** the broker authorizes issuance of a
  provider-scoped credential and signs the authorization plus the agent-reported outcome. It
  does not observe the provider call or prove the exact argument use. Examples: AWS STS, GitHub
  installation tokens, OAuth bearer credentials, LangChain and MCP direct-bearer paths.
- **Caller-asserted authority:** the principal in the receipt is supplied by the caller rather
  than derived from a verified authority token. The record proves what the broker recorded, not
  who delegated it. With `TESSERA_AUTHORITY_HMAC_SECRET` configured, owner-bound agent keys
  produce `verificationMethod: "hmac-jwt"` records instead.
- **Authority tokens are scoped and single-use.** The broker checks issuer, audience,
  tenant/agent binding, expiry, and `jti` replay; a token for agent A in environment A cannot
  authorize agent B. The replay cache is Redis-backed when `REDIS_URL` is configured and
  in-memory otherwise.

## Human approval

`requiresApproval` on a policy grant is the only path where a human decision gates execution
rather than documenting it afterwards. It is enforced in the broker:

- The request returns `202` and **no credential is issued**, so there is nothing to execute with.
  Expiry is a deny, and a rejected or expired hold produces a signed `deny` record.
- The approval is bound to the argument hash the approver saw. The released credential is
  requested from the stored argument object, not from a client retry.
- The approver subject is derived from the verified control-plane session, and the broker
  endpoint itself requires a full tenant key — a scoped agent key cannot approve its own action.
- What it does not prove: that the approver read the arguments carefully, that the approver's
  identity was not itself compromised, or that the approval is lawful. It proves the broker
  recorded a named, authenticated subject approving these exact arguments within the window.
- **The hold stores the argument object**, because an approver has to see what they are
  approving. Reading or deciding a hold therefore requires an **unrestricted** tenant key — a
  scoped agent key is refused with `403` even if it has the `read` capability — and deciding one
  additionally requires the broker's operator (`x-tessera-admin`) token. The signed evidence
  carries only `argsHash`, and the `202` returned to the agent contains the hash and never the
  stored object.

## Provider attestation

`POST /v1/providers/:token` is the only unauthenticated route that can append to a receipt chain.
It is safe to be public because the **provider's** signature authenticates the body, and the URL
token only selects which tenant's signing secret to verify against:

- The token is 32 random bytes, returned once at creation and stored only as a SHA-256 hash.
- The webhook secret is envelope-encrypted (`TENANT_SECRET_ENC_KEY`) and never returned; if that
  key is unset, endpoint creation fails closed.
- Signatures cover the raw request bytes with a timestamp that must fall inside the tolerance
  window, so a captured body cannot be replayed later or edited.
- `(tenant, provider, event_id)` is a primary key, so the same event can only be written once,
  even under concurrent delivery.
- A verified event that names no action is recorded as `unbound` and writes no receipt. Action
  lookups are tenant-scoped, so an endpoint for one tenant cannot attest another tenant's action.
- What it does not prove: that the provider is honest, that the business intent was lawful, or
  that an earlier observed outcome was wrong. An attestation is an **additional** linked record;
  it never mutates the broker's own observation.

## Important nuances

- **Argument binding is a provider path property, not a property of every credential.** Only the
  broker-held grant/proxy path re-checks the exact argument hash at execution time. Native AWS,
  GitHub, and OAuth bearer credentials are scoped by the provider, not by the tool arguments.
- **Broker-observed is stronger than caller-reported.** A proxied response can be signed by the
  broker. A direct credential outcome is only what the agent reported. A provider attestation is
  stronger than either about *what the provider says happened*, but it is still the provider's
  claim about itself, and it is only available where the provider echoes a broker reference.
- **A receipt proves what was signed.** It does not prove the provider executed correctly, that
  the agent did not leak a credential, or that the underlying business intent was lawful.
- **Hash chains are tamper-evident, not tamper-proof.** Anchors, exports, and independent
  verification make retroactive edits detectable; a database administrator can still rewrite
  local state if no external evidence exists.
- **Control-plane isolation is application- and database-enforced.** The broker has Postgres RLS
  for broker tables; the API runs tenant requests in transactions with `app.org_id` and forces
  RLS on 19 control-plane tables. Auth bootstrap/cleanup use an explicit admin context. Both
  paths have dedicated RLS tests.

## Failure behavior

- KMS/HSM signing failures are **fail-closed**: receipt and anchor signing return an error; no
  unsigned fallback record is written.
- Provider transport timeouts are bounded and return structured issuer errors. The proxy records
  a broker-observed failure outcome when the authorization was already bound to a grant.
- API plan limits return `402 plan_limit_exceeded` before the broker is called.
- Authority-token replay-cache failures are fail-closed; a token that cannot be checked for
  replay is rejected.
- The API rejects oversized bodies, applies request timeouts and auth/public/write rate limits,
  and sends HSTS/CSP/frame/referrer/permissions headers at the edge for production hosts.
- Webhook delivery rejects redirects, private/reserved DNS results, and non-HTTPS production
  targets; workers claim deliveries with a database lease.
- Broker outbound HTTP does not follow redirects. With `EGRESS_ALLOWLIST`, hostnames that
  resolve into private/reserved space are refused.
- Production startup refuses a Postgres `DATABASE_URL` that resolves to a superuser; the
  runtime role must be `tessera_app`.
- Circuit breakers are not implemented yet; the current boundary is connect/total request
  timeouts plus fail-closed handling.

## Code and test anchors

- Broker-held Stripe grant: `apps/broker/src/issuers/stripe.rs`, `apps/broker/src/proxy.rs`, `apps/broker/tests/proxy_e2e.rs`
- Proxy outcome provenance: `apps/broker/src/authorize.rs` (`proxy_scoped`, `record_proxy_outcome`)
- Provider attestations: `apps/broker/src/attestations.rs`, `apps/broker/src/attestations_pg.rs`,
  `apps/broker/src/authorize.rs` (`ingest_provider_event`, `record_provider_attestation`),
  `apps/broker/tests/attestations_e2e.rs`, `packages/receipt-schema`
- Idempotency and request binding: `apps/broker/src/http.rs`, `apps/broker/tests/authorize_e2e.rs`
- Revocation: `apps/broker/src/revocation.rs`, `apps/broker/src/authorize.rs`, `apps/broker/tests/authorize_e2e.rs`
- Receipt integrity: `apps/broker/src/receipt.rs`, `apps/broker/tests/verify.rs`, `packages/verifier`
- Human authority binding: `apps/api/src/authority.ts`, `apps/api/src/routes.ts`,
  `apps/broker/src/authority.rs`, `apps/broker/src/cache.rs`, `apps/api/test/authority.test.ts`,
  `apps/api/test/oidc.test.ts`, `apps/broker/tests/authorize_e2e.rs`
- Cross-tenant API isolation: `apps/api/test/tenant-isolation.test.ts` (actions, reviews, evidence, keys, integrations, analytics, notifications, search)
- Broker RLS: `infra/sql/rls.sql`, `apps/broker/tests/rls_postgres.rs`
- Control-plane RLS: `apps/api/migrations/015_control_plane_rls.sql`,
  `apps/api/src/db.ts`, `apps/api/test/control-plane-rls*.test.ts`,
  `infra/scripts/check-control-plane-rls.sh`
- KMS/HSM bridge: `apps/broker/src/signer.rs`, `apps/broker/tests/kms_signer.rs`

## Sales-safe wording

> Tessera enforces per-action policy and produces signed, independently verifiable records. For
> broker-held grants, Tessera observes the provider response and binds it to the exact
> authorized arguments. For native AWS, GitHub, and OAuth bearer credentials, Tessera binds the
> authorization and the reported outcome, but the provider — not Tessera — scopes the credential.

## Policy rollout governance

- **Scheduled activation:** an approved policy change can carry an `activateAt` time; it stays
  in `scheduled` state until the automation worker applies it to the broker.
- **One-click rollback:** `POST /v1/policies/{id}/rollback` restores the previous policy
  snapshot captured when the last approved change was requested (owner/admin, audited).
- **Policy fixtures:** `POST /v1/policy-fixtures` stores a fixture of sample calls and expected
  decisions; `POST /v1/policy-fixtures/{id}/run` evaluates it with the broker simulator. The
  `tessera policy test fixture.json` CLI command runs the same checks from CI.
- **Shadow-mode drift:** `GET /v1/policy-drift` reports advisory violations on monitor/recommend
  policies from observed traffic, so operators can see what enforcement would have blocked.
