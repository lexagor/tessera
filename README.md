# Tessera

[![Tessera investor demo — a $5,000 refund is denied by policy, a $42 refund is allowed with a signed receipt, and tampering one byte fails verification](docs/assets/tessera-investor-demo.gif)](docs/assets/tessera-investor-demo.mp4)

*63-second narrated demo with a professional ElevenLabs voiceover — [watch the MP4](docs/assets/tessera-investor-demo.mp4). Real local broker run with a mock Stripe upstream: policy denies the $5,000 refund, allows the $42 refund with a signed broker-observed receipt, the browser verifier and CLI verify the record offline, and one changed byte fails verification. Reproduce it with [`examples/investor-demo/run-demo.sh`](examples/investor-demo/run-demo.sh).*

> Proof of action for AI agents.

[thetessera.xyz](https://thetessera.xyz) · [docs](https://thetessera.xyz/docs/)

Built by [@logosmonger](https://x.com/logosmonger) — happy to chat about agent security
architecture.

Tessera enforces what an agent may do, then binds the agent, the delegating human, the intent,
the policy, the tool definition, the credential, and the outcome into a signed action record.
A third party can verify that record offline — without trusting Tessera, the agent vendor, or
either party's logs.

```
Agent runtime / SDK / MCP adapter
        │  agent API key + exact tool call + args
        ▼
Control plane (orgs, sessions, environments, agent keys, action read model)
        │  environment-scoped broker credential
        ▼
Rust broker (authorize → CEL policy → scoped credential / broker-held grant)
        │                                   │
        ▼                                   ▼
Provider API / proxy                 EIP-712 signed receipt
                                            │
                                            ▼
                                  Hash-linked chain + anchors
                                            │
                                            ▼
                              Public verifier / evidence pack
```

Status: **Core implementation complete. Hosted control plane is live at `thetessera.xyz` (currently in free early access for selected engineering teams).** The
Rust broker ships the authorize → broker → receipt → chain → verify loop with provider
adapters, broker-observed proxy outcomes, authority transitions, revocation, KMS/HSM bridge
signing, quotas, and 300+ tests. The control plane (`apps/api`) and tenant portal (`apps/portal`)
cover OIDC sessions, environments, agent keys, actions, the human approval queue, integrations,
evidence packs, reviewer reports and share links, verification links, authority transitions,
analytics, usage, and audit.
Agent Receipts v0.5 specification export, LangChain tool wrapping, and the MCP adapter are
implemented. Agent keys can be owner-bound to an OIDC-authenticated human or use a short-lived
per-call authority token. The broker validates issuer/audience, tenant/agent scope, expiry, and
single-use `jti`, supports `kid` key rotation, and records `verificationMethod: hmac-jwt`.
A policy grant can also require **human approval** (`requiresApproval`): the broker then mints
nothing until an authenticated approver accepts, and the released receipt binds that subject,
the exact `argsHash` they approved, and the signed ledger event. Rejections and expiries are
signed denials; nothing is minted on the way out.
Auth0 login is live. Design Partner Program (Q1 Cohort): onboarding engineering teams deploying
autonomous agents with write/spend permissions.

## Verify a proof of action

**Proof index:** <https://thetessera.xyz/proof/>

Ways to check the system without an account:

- **Live deployment denial** — <https://thetessera.xyz/proof/live-denial.html>. A real request to
  create a refund in a dedicated public-proof tenant was denied because the amount exceeded the
  policy limit. No credential was issued and no provider call was made.
- **Sandbox allow + outcome** — <https://thetessera.xyz/proof/sandbox-action.html>. A local
  broker authorised a mock Stripe refund and signed the linked, agent-reported outcome.
- **Live Stripe test-mode refund** — <https://thetessera.xyz/proof/stripe-test-refund.html>. A
  real test-mode Stripe API call through a broker-held restricted key, with a
  `broker_observed` success and no live money movement.
- **Tamper test** — <https://thetessera.xyz/proof/tamper-test.html>. The Stripe record with one
  signed field changed fails offline verification.
- **Interactive verifier** — <https://verify.thetessera.xyz/verify/>. Runs in the browser and never
  uploads a record. JSON you paste is verified entirely locally; a record opened from a
  verification link is fetched from the public endpoint first, then verified locally.

The records are portable JSON with EIP-712 signatures and are committed under
[`examples/proof-of-action`](examples/proof-of-action/) with the verifier command and expected
output. The static pages and the JSON do not expire; hosted reviewer links are time-limited. They
are real signed records, not screenshots, and each page states what it does and does not prove.

Machine-readable index with signers, levels, expiries, caveats, and SHA-256 hashes:
<https://thetessera.xyz/proof/manifest.json>. A redacted format sample of the reviewer
evidence pack is at <https://thetessera.xyz/proof/reviewer-pack-sample.html>.

## Provider-attested outcomes

A broker-observed outcome is signed by the broker. For providers that echo a broker-controlled
reference in a signed event, the broker can go one step further: it stamps
`Idempotency-Key: tessera_<actionId>` on the outbound call, holds the webhook signing secret,
verifies the provider's own signature over the raw body, and appends a **separate** linked record
with `outcome.source = "provider_attested"`. Two independent parties then sign the same action —
the broker forwarded it, the provider confirmed what happened.

Nothing is inferred: an event is accepted only if it names the broker's reference, replay is
refused by `(provider, eventId)`, and an event that names no action is recorded as `unbound`
with no receipt. Stripe is supported today; providers that cannot bind are rejected at
configuration time. See [`docs/provider-attestations.md`](docs/provider-attestations.md).

## Verify receipts in CI

Add the `tessera-verify` GitHub Action to any workflow and a tampered or wrongly-signed
record fails the build:

```yaml
- uses: lexagor/tessera/.github/actions/verify@main
  with:
    path: evidence/**/*.json
    expected-signer: "0xc35374b171e3be80b62c7612479f4d65e519f4e6"
```

It installs the published verifier, verifies each record offline, annotates failures on the
diff, and writes a summary table. See [`docs/github-action.md`](docs/github-action.md).

## MCP server

[![Tessera MCP server on Glama](https://glama.ai/mcp/servers/lexagor/tessera/badges/score.svg)](https://glama.ai/mcp/servers/lexagor/tessera) [![TDQS: A · 4.4/5.0](https://img.shields.io/badge/TDQS-A%20%C2%B7%204.4%2F5.0-brightgreen)](https://glama.ai/mcp/servers/lexagor/tessera)

`@tessera-verify/mcp-server` is a standalone stdio MCP server for offline verification of Tessera
receipts. It exposes `verify_receipt`, `verify_action`, `verify_chain`, and `hash_receipt` with no
broker, network access, or credentials required. It is published on npm at **0.1.4** and in the
official MCP Registry as `io.github.lexagor/tessera`.

- [Try it on Glama](https://glama.ai/mcp/servers/lexagor/tessera) — browse the server's tools,
  check its quality score, and test it online with [MCP Inspector](https://glama.ai/mcp/inspector).
- [Official MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.lexagor/tessera) —
  metadata for `io.github.lexagor/tessera`.
- [Read the docs](docs/mcp-server.md) and [package README](packages/mcp-server/README.md) for
  client configuration and Docker usage.

## Packages

Registry state:

- `@tessera-verify/receipt-schema`, `verify`, `sdk-ts`, `langchain`, `mcp-adapter`, and
  `mcp-server` are live on npm at **0.1.4**.
- npm **0.1.2** is deprecated because it was published with unresolved `workspace:*`
  dependencies. Install `0.1.4` or later.
- `tessera-verify` (Python, import `tessera_verify`) is live on PyPI at **0.1.2**:

```bash
pip install tessera-verify
```

```bash
npm install @tessera-verify/receipt-schema
npm install @tessera-verify/verify
npm install @tessera-verify/sdk-ts
npm install @tessera-verify/langchain
npm install @tessera-verify/mcp-adapter
npm install @tessera-verify/mcp-server
```

- `@tessera-verify/receipt-schema` — receipt types, canonical hashing, EIP-712 definitions
- `@tessera-verify/verify` — independent verifier and `tessera-verify` CLI
- `@tessera-verify/sdk-ts` — agent SDK
- `@tessera-verify/langchain` — LangChain tool wrapper
- `@tessera-verify/mcp-server` — standalone MCP server for offline receipt verification
- `@tessera-verify/mcp-adapter` — MCP middleware for brokered tool calls
- `tessera-verify-pydantic-ai` (Python, source in `packages/pydantic-ai`) — PydanticAI tool wrapper

## Performance

Measured on an Apple Silicon (ARM64) machine with 16 GB RAM and a mock issuer (not a production
benchmark):

- policy evaluation + CEL: **4.70 µs**;
- EIP-712 receipt signing: **23.42 µs**;
- HTTP authorize p50/p95/p99: **3.87 / 6.10 / 10.25 ms** (in-memory) and **8.12 / 22.34 /
  28.03 ms** (Postgres);
- offline v2 verification: **~1.00 ms**, 2,243-byte receipt.

See [`BENCHMARKS.md`](BENCHMARKS.md) for hardware, commands, and caveats.

## Why

- Agents are moving from read-only to **write + spend** authority.
- Static API keys in agent runtimes are a top exfiltration vector.
- Traditional IAM answers "who is the agent" and "what app can it reach." It does not bind the
  exact tool call, the human authority behind it, and the outcome into portable evidence.
- Enterprise security reviews stall agent deals because vendors cannot prove what an agent did
  on whose authority, and that the record was not altered.

## What the broker does

1. **Authorize** the declared intent against policy (deterministic constraints + CEL).
2. **Broker** a single-use, `argsHash`-bound credential — or a broker-held grant the agent
   never sees.
3. **Bind** the principal authority, policy hash, tool definition, credential thumbprint, and
   outcome into a v2 action record.
4. **Receipt** the decision and outcome as an EIP-712-signed artifact.
5. **Chain** records per agent and optionally anchor Merkle roots.
6. **Verify** independently, and **revoke** natively where the provider allows.

## Quickstart

Run the broker (in-memory stores, demo mode):

```bash
cd apps/broker
BROKER_PORT=8787 TESSERA_DEMO_ALLOW=1 cargo run
```

Call it with the SDK:

```bash
pnpm install
cd examples/governed-agent
TESSERA_API_KEY=tsk_demo_local pnpm start
```

Full loop against real providers + a real chain, one command (mock Stripe + anvil + broker):

```bash
./examples/golden-path/run-local.sh
```

Verify a record offline (TypeScript verifier):

```bash
npm install @tessera-verify/verify
npx tessera-verify receipt.json
# or run the local verification page:
pnpm --filter @tessera/verify-app dev
```

The hosted portal includes a guided **Quickstart** at `/quickstart`: create an environment, apply
a policy template, create an agent key, and produce a signed policy-check proof without calling
a provider.

Full control plane + portal + verifier (local dev auth, demo broker mode):

```bash
docker compose -f infra/docker/docker-compose.yml up --build
# portal:   http://localhost:8080
# verifier: http://localhost:8080/verify/
# site:     http://localhost:8081/docs/
```

With Postgres/Redis (production stores):

```bash
docker compose -f infra/docker/docker-compose.yml up
```

Kubernetes: `infra/k8s/helm/tessera` (see its README).

## Demo

See [`docs/demo-script.md`](docs/demo-script.md) for the 45-second recording script covering
the policy decision, human authority binding, denial, verification, tamper detection, and
evidence pack.

## Repository layout

```
apps/broker        Rust service: authorize + issue ephemeral credentials + signed records
apps/api           TypeScript control plane (Hono): OIDC, tenancy, actions, evidence
apps/portal        Vite + React tenant portal
apps/verify        Public verifier: links, offline bundles, tamper demo
apps/site          Static landing page + docs site
packages/sdk-ts    Drop-in TS SDK (wrap Stripe/GitHub/Slack/MCP clients)
packages/sdk-py    Python SDK
packages/verifier  Independent receipt verifier (TypeScript)
packages/ui        Shared portal/verifier design tokens and primitives
packages/core-policy  Shared policy model (CEL)
packages/receipt-schema  Receipt JSON schema + EIP-712 types
packages/issuers   Provider adapters (AWS STS, GitHub App, Stripe, OAuth2)
packages/mcp-adapter  MCP middleware
packages/mcp-server  Standalone MCP verification server
packages/langchain  LangChain tool wrapper
packages/agent-receipts  Agent Receipts v0.5.0 / W3C VC export
contracts/receipts Foundry anchor contract
infra/docker       VPS-ready compose
examples/          Runnable agent examples, including Vercel AI SDK and PydanticAI
docs/              Architecture, threat model, receipt spec, controls, RFCs
```

## Documentation

This repository contains the open-source core, SDKs, and public documentation.

- [`CHANGELOG.md`](CHANGELOG.md) — release history
- [`BENCHMARKS.md`](BENCHMARKS.md) — reproducible broker, HTTP, concurrency, and verifier benchmarks
- [`docs/benchmarks-cloud.md`](docs/benchmarks-cloud.md) — cloud/KMS benchmark runbook
- [`examples/vercel-ai-agent`](examples/vercel-ai-agent) — Vercel AI SDK tool wrapper example
- [`examples/pydantic-ai-agent`](examples/pydantic-ai-agent) — PydanticAI tool wrapper example
- [`docs/proof-of-action.md`](docs/proof-of-action.md) — positioning, ICP, objections, and 90-day plan
- [`docs/receipt-spec.md`](docs/receipt-spec.md) — receipt schema and chain
- [`docs/architecture.md`](docs/architecture.md) — system design
- [`docs/threat-model.md`](docs/threat-model.md) — threats and controls
- [`docs/controls-matrix.md`](docs/controls-matrix.md) — invariant → code → test map
- [`docs/audit-readiness.md`](docs/audit-readiness.md) — scope, invariants, how to reproduce
- [`docs/audit-brief.md`](docs/audit-brief.md) — submission-ready audit brief
- [`docs/security-guarantees.md`](docs/security-guarantees.md) — provider-by-provider enforcement and evidence guarantees
- [`docs/github-action.md`](docs/github-action.md) — verify receipts in CI and fail the build on tamper
- [`docs/mcp-server.md`](docs/mcp-server.md) — standalone MCP server for offline receipt verification
- [`docs/mcp-gateway.md`](docs/mcp-gateway.md) — brokered MCP gateway and tool metadata
- [`docs/provider-attestations.md`](docs/provider-attestations.md) — provider-signed outcomes, binding rules, and limits
- [`docs/trust-center.md`](docs/trust-center.md) — security posture and data handling
- [`docs/webhooks.md`](docs/webhooks.md) — signed event delivery and retries
- [`docs/authority-transitions.md`](docs/authority-transitions.md) — revocations, rotations, and step-ups
- [`docs/integrations.md`](docs/integrations.md) — provider coverage, credential posture, and setup tests
- [`docs/analytics.md`](docs/analytics.md) — analytics definitions, alerts, search, and shortcuts
- [`docs/evidence-packs.md`](docs/evidence-packs.md) — framework coverage, reviewer reports, and share links
- [`docs/distribution.md`](docs/distribution.md) — public repo, npm packages, and verifier rollout
- [`docs/demo-script.md`](docs/demo-script.md) — product demo recording sequence
- [`docs/pricing.md`](docs/pricing.md) — early-access plans and current usage limits
- [`docs/rls.md`](docs/rls.md) — broker row-level security and automated check
- [`docs/data-lifecycle.md`](docs/data-lifecycle.md) — export, deletion request, retention, and purge
- [`docs/dependency-updates.md`](docs/dependency-updates.md) — Renovate policy
- [`docs/supply-chain.md`](docs/supply-chain.md) — signing, SBOM, CodeQL, Scorecard, and verification
- [`docs/privacy.md`](docs/privacy.md), [`docs/terms.md`](docs/terms.md), [`docs/dpa.md`](docs/dpa.md), [`docs/subprocessors.md`](docs/subprocessors.md) — legal and data-processing terms
- [`docs/security-sla.md`](docs/security-sla.md) — security contact and response targets
- [`docs/support-sla.md`](docs/support-sla.md) — support channels and response targets
- [`docs/enterprise-sso.md`](docs/enterprise-sso.md) — Auth0 Organizations and SCIM model
- [`docs/scim.md`](docs/scim.md) — SCIM Users and Groups API
- [`docs/golden-path.md`](docs/golden-path.md) — full loop against real providers
- [`docs/rfcs/0001-action-broker.md`](docs/rfcs/0001-action-broker.md) — action broker spec

## License

Apache-2.0. See [`LICENSE`](LICENSE).
