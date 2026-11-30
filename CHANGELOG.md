# Changelog

## Unreleased

### Security

- **`ReceiptAnchor` access control.** Anchoring was permissionless: the `onlyTenant` modifier was
  an empty TODO, so any account could append a Merkle root under any tenant id and
  `verifyLatest` would accept an attacker-chosen batch. Anchoring is now permissioned — the
  deployer is the anchor operator and may anchor for any tenant, and
  `setTenantSigner(tenant, signer, bool)` grants (and revokes) a signer scoped to one tenant.
  Admin handover is two-step (`transferAdmin` / `acceptAdmin`). Added `latestBatch`, richer
  errors and events, and 9 access-control tests. Unauthorized anchoring now reverts instead of
  corrupting a tenant's latest root.
- Foundry build artifacts (`contracts/receipts/out`, `cache`) are no longer committed; CI builds
  them. A stale committed artifact can no longer disagree with the source.

### Added — provider-attested outcomes

- A proxied call can now be corroborated by the **provider's own signature**. The broker stamps
  `Idempotency-Key: tessera_<actionId>` on outbound Stripe calls, holds the webhook signing
  secret (envelope-encrypted with `TENANT_SECRET_ENC_KEY`), and verifies provider events at a
  token-addressed public endpoint (`POST /v1/providers/:token`) against the raw request bytes and
  a timestamp window.
- A verified, bound event appends a **new linked record** rather than rewriting the broker's
  observation: `outcome.source = "provider_attested"`, `attestation.attestsReceiptId` naming the
  observed outcome it corroborates, `resultHash` equal to the hash of the exact signed payload.
  Outcome lookups skip attestation records, so an attestation can never displace an observation.
- Fail-closed throughout: providers that cannot echo a broker reference cannot be configured
  (`501`); an event naming no action is stored as `unbound` with no receipt; replay is refused by
  a `(tenant, provider, event_id)` primary key; another tenant's endpoint cannot attest your
  action (`unbound`); bad signatures, tampered bodies, and stale timestamps write nothing.
- Config is operator-only (unrestricted tenant key + `x-tessera-admin`); the URL token is
  returned once and stored as a SHA-256 hash. Control plane: `GET/POST /v1/attestation-endpoints`,
  `DELETE /v1/attestation-endpoints/:id`, `GET /v1/attestation-events` (owner/admin), with
  `BROKER_PUBLIC_URL` used for the one-time webhook URL.
- Receipt schema (Rust and TypeScript): `provider_attested` source plus a required `attestation`
  block, rejected on every other source. Verifier and portal label such records
  `Level 1+ · provider-attested`. Metrics: `tessera_attestations_{accepted,rejected,duplicate}_total`.
- A webhook that loses the optimistic-append race releases its event id, so the provider's
  retry can append instead of being reported as a duplicate that never happened. Startup
  migrations now include both attestation tables, and `migrations_postgres` asserts them.
- Scope, stated plainly: Stripe only for now, because it is the only supported provider that
  echoes a broker-controlled reference in a signed event. See
  [`docs/provider-attestations.md`](docs/provider-attestations.md).

### Added — receipt-bound human approval (`requiresApproval`)

- Policy grants can set `requiresApproval` (and `approvalTtlSeconds`). When a grant matches, the
  broker authorizes **nothing**: it writes a signed `approval.requested` event, stores a durable
  hold (memory or Postgres, RLS-covered), and returns `202` with the pending action. No receipt,
  no credential, nothing to execute with.
- `POST /v1/approvals/:actionId` decides the hold. Approval releases the grant with the same
  credential path, and the allow receipt binds an `approval` block: approver subject, method,
  `approvedAt`, the `argsHash` the approver saw, and the `eventHash` of the signed
  `approval.approved` ledger event. Rejection writes a signed `deny` record with the same
  `actionId`; expiry and policy drift fail closed.
- Single-winner enforcement: the pending→decided transition is atomic, so two approvers cannot
  both mint a credential. Retried authorize calls reuse the existing hold.
- `GET /v1/approvals`, `POST /v1/approvals/:actionId` in the control plane derive the approver
  from the verified OIDC session (owner/admin only).
- SDK: `AuthorizeResult` consumers now get a typed `ApprovalRequiredError` carrying the pending
  action instead of a half-populated result.
- Receipt schema: optional `approval` field with Rust and TypeScript validation (an approval on a
  denial, or one covering different arguments, is rejected). Metrics:
  `tessera_authorize_holds_total`, `tessera_approvals_{approved,rejected,expired}_total`.

### Added — portal approval queue

- New **Approvals** page (`/approvals`) for the holds introduced by `requiresApproval`: the
  pending queue with the exact argument object being approved, the `argsHash` the credential will
  bind to, the policy and version, the requesting agent and principal, the reason, and a live
  expiry countdown. Owners and admins decide with an optional note (recorded in the signed
  ledger); members can read but not decide; held calls that lapsed render as expired and cannot
  be approved.
- Deciding invalidates actions/analytics caches and links to the action created by the release.
  Decisions surface `409` conflicts honestly ("another approver may have decided it, or the
  window closed") and refresh the queue.
- `action.approval_requested` now also produces an in-app notification
  (`approvals-pending`, critical, with the soonest deadline) and a command-palette entry.

### Added

- `tessera-verify` GitHub Action (`.github/actions/verify`) for verifying receipts and chains in
  any CI workflow, with expected-signer enforcement, diff annotations, a job summary, and
  fail-closed handling of malformed files. Dogfooded by `.github/workflows/verify-receipts.yml`,
  which also asserts a tampered record is rejected. See `docs/github-action.md`.

### Added — P2 hardening follow-up

- Control-plane RLS behind `CONTROL_PLANE_RLS`, with org/admin transaction helpers and tests.
- SCIM token expiry and per-token rate limiting.
- Keyless cosign image signing, CodeQL, OpenSSF Scorecard, and image signature verification.
- Backup freshness check, evidence restore drill, tenant purge script, and DR runbook.
- Enforced CSP with a hashed JSON-LD allowance and externalized docs search script.

### Added — P2 enterprise readiness

- SCIM 2.0 Users provisioning with organization-scoped bearer tokens and Settings UI.
- SOC 2 readiness mapping, penetration-test scope, incident-response runbook, support policy,
  multi-AZ/DR design, enterprise SSO/SCIM docs, independent-review package, case-study and
  reviewer-acceptance templates, financial model calculator, and fundraise checklist.
- KMS/HSM benchmark harness and Caddy `/scim/*` routing.

### Added — P1 design-partner readiness

- Evidence packs can use an S3-compatible bucket (`EVIDENCE_S3_*`) with a local fallback.
- Transactional invite/deletion email via Resend (`EMAIL_PROVIDER=resend`).
- Tenant JSON export, 30-day deletion request/cancel, and retention setting.
- Automated broker RLS verification (`infra/scripts/check-rls.sh`) in CI.
- Staging Compose overlay and release/rollback runbook.
- Privacy, terms, DPA, subprocessor, security-contact, data-lifecycle, control-plane RLS,
  Auth0 production, KMS production, edge/DNS, load-testing, and dependency-update docs.
- Renovate config and a dependency-free authorize load harness.

### Changed

- Public pricing and paid-plan messaging were removed while billing remains disabled.

### Security

- Authority tokens now carry and validate `tenant`/`agent_id` scope, enforce `iss`/`aud`,
  require a `jti`, and reject replay through a Redis-or-memory cache.
- Added a `kid` keyring with optional previous-secret overlap for safe HMAC rotation.
- Added a per-user rate limit to `POST /v1/authority-tokens`.

### Site

- Rebuilt the marketing main page in the Vercel-light direction with a proof-card hero,
  security-review narrative, Level 1/2 explanation, design-partner CTA, and verified-action
  link.
- Added `/app`, `/login`, and `/verify` redirects from the marketing domain.
- Added favicon, manifest, OG image, canonical/OG metadata, sitemap, and robots.txt.
- Unified the docs pages on the light Vercel-style surface.
- Rebuilt the public verifier in the same light product style, with local sample auto-load, a
  side-by-side record/trust view, and consistent navigation/footer.

## 0.1.3 — 2026-11-12

### Fixed

- Republished the npm packages from `pnpm pack` tarballs so `workspace:*` dependencies are
  replaced with published versions. npm `0.1.2` packages are deprecated; install `0.1.3` or
  later.
- Documented the npm 2FA / bypass-token publishing path and the workspace-protocol packaging
  pitfall.
- Clarified that PyPI `tessera-verify==0.1.2` remains the current Python release.

## 0.1.2 — 2026-11-12

### Added

- Human authority binding for agent keys: OIDC-authenticated users can bind a key to their
  identity, and the API mints short-lived HS256 delegation tokens for broker verification.
- Explicit per-call authority tokens for agents acting on behalf of multiple end users.
- Delegation status in the portal Agent keys and Action Detail views.
- Release artifacts: npm tarballs, Python wheel/sdist, and SHA256 checksums.
- Vercel AI SDK and PydanticAI examples.
- Concurrency/load benchmark coverage and a cloud benchmark runbook.

### Changed

- Public domain and deployment targets moved to `thetessera.xyz`,
  `app.thetessera.xyz`, and `verify.thetessera.xyz`.
- README/package docs now distinguish published npm/PyPI packages from pending npm packages.
- `tessera-verify==0.1.2` is published on PyPI.
- Release workflow publishes only when the corresponding repository secret is configured;
  GitHub Release artifacts are always built.

### Fixed

- Corrected package version drift between npm and Python.
- Clarified the difference between caller-asserted authority, broker-proxied execution, and
  scoped-credential execution in the portal and verifier.

## 0.1.1 — 2026-11-11

- Published the initial npm verifier/SDK/LangChain packages.
- Added the Python `tessera-verify` source distribution and broker parity methods.
- Added the verifier chain-of-trust view, tamper demo, and local benchmarks.
