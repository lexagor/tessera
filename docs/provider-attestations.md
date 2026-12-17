# Provider-attested outcomes

A **provider-attested** outcome is a record whose central claim is signed by the provider, not by
Tessera and not by the agent. It is the strongest outcome evidence Tessera can carry, and it is
deliberately narrow: one provider, one binding mechanism, one extra record on the chain.

## What it proves — and what it does not

It proves:

- A provider-signed event exists, and the broker verified its signature with the webhook
  signing secret the tenant configured from the provider dashboard and the broker stores
  encrypted (the tenant never receives it back from the API).
- That event names **this** action: the reference is one the broker stamped on the outbound
  provider call and the provider echoed back inside the signed payload.
- The event arrived within the configured replay window, was delivered once
  (`provider`, `eventId` is a primary key), and belongs to the tenant that owns the endpoint.

It does not prove:

- That the provider is honest. A provider can sign a false statement about itself.
- That the business intent was lawful, or that a human read the arguments.
- That the observed outcome the broker recorded earlier was wrong — an attestation is an
  additional linked record, never an overwrite.

Receipts state which of these apply, per record, in `outcome.source` and
`outcome.attestation.method`.

## Why a provider must echo a broker reference

An event that merely *looks* related is not evidence. Every attestable provider must echo a
reference the provider itself received from Tessera, inside the signed payload:

| Provider | Binding mechanism | Event field | Status |
|---|---|---|---|
| Stripe | `Idempotency-Key: tessera_<actionId>` stamped by the broker proxy | `event.request.idempotency_key` (fallback: `data.object.metadata.tessera_action_id`) | Supported |
| GitHub | — | — | Not supported: no broker-controlled value is echoed in an installation-token call |
| AWS STS | — | — | Not supported: STS has no signed result event |

Endpoint creation **refuses** a provider that cannot bind (`501 not_configured`). A verified
event that names no action is recorded as `unbound` and writes no receipt, so the provider stops
retrying and an operator can still see that it arrived.

The binding is only stamped for `stripe.refunds.create`-style proxied calls through broker-held
grants — the only path where Tessera makes the upstream call. A direct-bearer call never carries
the header, so it can never be attested.

## Data flow

```
agent ── authorize ──▶ broker: policy allow, grant issued
agent ── proxy ──────▶ broker: ── POST provider (Idempotency-Key: tessera_<actionId>) ──▶ provider
                                ◀── provider response (broker-observed outcome appended)
provider ── webhook ─▶ broker /v1/providers/<token>: verify signature, bind event, append
                                provider_attested record (prev = head, attestsReceiptId = observed)
```

The webhook URL carries a 32-byte random token that selects the tenant and its signing secret.
The token is returned **once**, at creation; only its SHA-256 is stored. The webhook secret is
envelope-encrypted with `TENANT_SECRET_ENC_KEY`, the same key the broker uses for provider
credentials, and is never returned by any endpoint.

## Setup (Stripe)

1. Set `TENANT_SECRET_ENC_KEY` on the broker. Without it, endpoint creation fails closed
   (`501`) rather than storing a secret in the clear.
2. Register the endpoint:

   ```bash
   curl -X POST "$CONTROL_PLANE/v1/attestation-endpoints?environmentId=$ENV" \
     -H "authorization: Bearer $SESSION" -H 'content-type: application/json' \
     -d '{"provider":"stripe","secret":"whsec_…"}'
   # → {"id":"att_…","provider":"stripe","url":"https://broker.example/v1/providers/<token>"}
   ```

   Owner/admin only, and the broker additionally requires the operator token. The response
   contains the only copy of the URL; it cannot be recovered later.
3. In the Stripe dashboard, add that URL as a webhook endpoint for the events you care about
   (`refund.updated`, `charge.refunded`, …) and use the same signing secret you supplied.
4. Send one proxied call and confirm the record appears: `GET /v1/attestation-events` lists
   `accepted` / `unbound` / `duplicate` / `not_authorized` per event.

Set `BROKER_PUBLIC_URL` when the broker is only reachable inside the network, so the URL handed
to the tenant is the publicly reachable one.

To revoke, `DELETE /v1/attestation-endpoints/:id`. Delivery to a revoked token returns `404`;
existing records are untouched.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `TENANT_SECRET_ENC_KEY` | — | Envelope key for the webhook secret. Required. |
| `ATTESTATION_TOLERANCE_SECONDS` | `300` | Default signature-timestamp window (clamped `30..86400`). Per-endpoint `toleranceSeconds` overrides it. |
| `BROKER_PUBLIC_URL` | `BROKER_URL` | Base URL used to build the one-time public webhook URL. |

## Failure behavior

- **Bad signature, tampered body, stale or future timestamp:** `400`, nothing recorded, the
  attempt still counted in `tessera_attestations_rejected_total`.
- **Unknown or revoked token:** `404`, no tenant is disclosed.
- **Replay (same `eventId`):** `200` with `"status":"duplicate"`; no second record.
- **No action reference:** `202` with `"status":"unbound"`, an event row, and no receipt.
- **Action not authorized, or unknown in this tenant:** `202` with `"status":"not_authorized"`
  or `"unbound"`. Action lookups are tenant-scoped, so another tenant's endpoint cannot attest
  your action.
- **Chain head moved during ingestion:** `409`, and the provider retries (the event is already
  marked `accepted`, so the retry is treated as a duplicate — inspect
  `/v1/attestation-events`).

## Verification

`outcome.source = "provider_attested"` records must satisfy, in both the Rust validator and
`@tessera-verify/receipt-schema`:

- `outcome.attestation` present, with `provider`, `method`, `eventId`, `eventType`, a 32-byte
  `eventHash`, and an RFC 3339 `verifiedAt`.
- `outcome.resultHash === outcome.attestation.eventHash`.
- `outcome.attestation` absent on `broker_observed` / `agent_reported` records.

The verifier UI and portal label such records `Level 1+ · provider-attested`, above plain
broker observation, because two independent parties signed the same action: the broker forwarded
it and the provider confirmed what happened.

## Code and tests

- `apps/broker/src/attestations.rs` — provider registry, signature verification, status mapping.
- `apps/broker/src/attestations_pg.rs` — endpoints and event replay tables.
- `apps/broker/src/authorize.rs` (`ingest_provider_event`, `record_provider_attestation`).
- `apps/broker/src/proxy.rs` — stamps `Idempotency-Key: tessera_<actionId>`.
- `apps/broker/tests/attestations_e2e.rs` — signature, replay, tenant isolation, unbound events,
  revoked endpoints, and the public HTTP route.
- `packages/receipt-schema` — schema, TypeScript types, and validator tests.
