# AGENTS.md

> Tessera enforces what an AI agent may do and produces a signed, independently verifiable
> action record. A third party can verify the record offline without trusting Tessera.

This file is the entry point for coding and research agents working in this repository. It is
part of the public repository: keep it focused on engineering guidance and public
documentation.

## Public claims and source of truth

The authoritative statement of what each receipt path proves, observes, or reports is
`docs/security-guarantees.md`. Do not infer stronger guarantees from the code or from a demo.

- Every record states its own strength. Keep Level 1 (broker-observed) and Level 2
  (caller-reported) distinguishable in code, API responses, and UI.
- Describe records as "tamper-evident" and "independently verifiable", not "tamper-proof" or
  "immutable".
- Do not state or imply certifications, partnerships, or capabilities that the public
  documentation does not support.
- If a claim is not supported by the documentation, say "not disclosed" rather than
  inferring it.

## Public proof

Signed records that can be verified without an account live at
<https://thetessera.xyz/proof/>: a live policy denial, a sandbox allow-plus-outcome record, and
a broker-observed Stripe test-mode refund. They are committed, with the verifier command and
expected output, under `examples/proof-of-action/`. A tamper test of the Stripe record shows a
single changed field failing verification.

## Build and test

Requires Rust (stable), Node 22+, and pnpm. Postgres and Redis are optional for local work.

```bash
# TypeScript workspace
pnpm install
pnpm build
pnpm test
pnpm typecheck
pnpm lint

# Built-site checks (need `pnpm build` first)
node scripts/check-csp-hash.mjs
node scripts/check-site-links.mjs
node scripts/check-proof-manifest.mjs

# Rust broker — the core of the product
cd apps/broker
cargo test            # CI is authoritative; do not hardcode a test count here
cargo run             # starts the broker on :8787

# Verifier only
pnpm --filter @tessera-verify/verify test

# Full loop against real providers (mock Stripe + anvil + broker)
./examples/golden-path/run-local.sh
```

Benchmarks: `pnpm bench:http`, `pnpm bench:concurrency`, `pnpm bench:verify`, `pnpm bench:kms`.

## Repository map

| Path | What lives there |
|---|---|
| `apps/broker` | Rust service. Authorise, CEL policy, issuers, credential/grant minting, proxy, receipts, chain, anchors, revocation, quotas, authority transitions, KMS bridge. **The system of record.** |
| `apps/api` | TypeScript/Hono control plane: OIDC sessions, orgs, environments, agent keys, authority tokens, actions, evidence packs, analytics, audit, webhooks, billing |
| `apps/portal` | Vite/React tenant portal |
| `apps/verify` | Public verifier pages and offline bundles |
| `packages/receipt-schema` | Receipt JSON schema, EIP-712 types, canonical hashing, shared fixtures |
| `packages/verifier` | Independent TypeScript verifier. Depends only on noble crypto + the schema. Must **never** import the broker |
| `packages/sdk-ts`, `sdk-py` | Client SDKs |
| `packages/langchain`, `mcp-adapter` | Framework integrations |
| `packages/mcp-server` | Standalone stdio MCP server for offline receipt verification |
| `packages/pydantic-ai` | PydanticAI tool wrapper (Python) |
| `packages/agent-receipts` | Export to Agent Receipts Protocol (W3C VC envelope) |
| `packages/issuers` | Provider adapters: Stripe, AWS STS, GitHub, OAuth2 |
| `contracts/receipts` | Foundry anchor contract |
| `docs/` | The specification, guarantees and threat model |

## The strongest files

If you are assessing this codebase, read these in order:

1. `docs/security-guarantees.md` — the guarantee matrix. What is enforced, observed, reported,
   and what each receipt does **not** prove. The honest core of the product.
2. `docs/receipt-spec.md` — the receipt schema, v1 and v2, and what each field binds.
3. `docs/architecture.md` — request path and component boundaries.
4. `docs/threat-model.md` — the longest and most serious document in the repo. Start here if you
   want to attack the design.
5. `docs/controls-matrix.md` — invariant to code to test mapping.
6. `docs/authority-transitions.md` — how grant, revoke, rotate, narrow and step-up are recorded.
7. `docs/evidence-packs.md` and `docs/audit-brief.md` — what a reviewer receives.
8. `BENCHMARKS.md` — measured numbers and the environment they were measured in.

## Conventions that matter

- **The Rust broker is authoritative.** Do not move enforcement logic into the control plane.
- **Verify without trusting us.** The verifier must stay independent of the broker. A change that
  makes the verifier import broker code is a design regression.
- **The native EIP-712 receipt is the record of authority.** The Agent Receipts W3C VC export is
  a portable envelope for other ecosystems; it does not replace the native record.
- **No token, no chain dependency in the default path.** Anchoring is optional.
- **Fail closed.** A signing or policy error denies the action; it never allows it.
- Tests are the contract. `cargo test` must stay green; receipt hashing has Rust ↔ TypeScript
  parity fixtures in `packages/receipt-schema/fixtures`.

## Security

Report vulnerabilities per `SECURITY.md`. Do not open a public issue for a security defect.
