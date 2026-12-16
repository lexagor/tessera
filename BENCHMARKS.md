# Benchmarks

These are measured numbers, not aspirational targets. They are intentionally split into
in-memory and Postgres runs so broker overhead is not confused with database or provider
latency.

## Environment

| | |
|---|---|
| Machine | Apple Silicon (ARM64), 16 GB RAM |
| OS | macOS 27.2 |
| Rust | 1.98.1 |
| Node | 22.23.4 |
| Broker baseline | benchmark harness + k256 0.14 upgrade |
| Issuer | mock Stripe issuer, no live provider calls |

## Commands

```bash
# Rust microbenchmarks
cd apps/broker
cargo bench --bench crypto -- --noplot

# HTTP authorize latency (broker running with demo mode + mock issuer)
BENCH_REQUESTS=200 BENCH_CONCURRENCY=4 pnpm bench:http

# Offline verification (published verifier package)
pnpm bench:verify
```

For the Postgres HTTP run, start the broker with `DATABASE_URL` pointed at a disposable
database and set `TESSERA_ENDPOINT=http://127.0.0.1:<port>`.

## Microbenchmarks

| Benchmark | Result |
|---|---:|
| Policy evaluation (constraint + CEL) | 4.70 µs |
| Canonical JSON + Keccak hash | 1.30 µs |
| Receipt payload hash | 5.37 µs |
| EIP-712 receipt signing | 23.42 µs |

## HTTP authorize latency

**In-memory broker, mock issuer, 200 requests, concurrency 4:**

| Metric | Result |
|---|---:|
| Throughput | 955 req/s |
| Mean | 4.17 ms |
| p50 | 3.87 ms |
| p95 | 6.10 ms |
| p99 | 10.25 ms |

**Postgres broker, mock issuer, 200 requests, concurrency 4:**

| Metric | Result |
|---|---:|
| Throughput | 410 req/s |
| Mean | 9.72 ms |
| p50 | 8.12 ms |
| p95 | 22.34 ms |
| p99 | 28.03 ms |

These runs include the HTTP client (Node `fetch`) and loopback overhead, so they are
end-to-end client-observed numbers, not pure server-side timings.

## Concurrency and chain integrity

Run the same-agent concurrency probe against a Postgres-backed broker:

```bash
BENCH_REQUESTS=1000 BENCH_CONCURRENCY=32 BENCH_AGENTS=1 \
TESSERA_ENDPOINT=http://127.0.0.1:8787 TESSERA_API_KEY=... \
pnpm bench:concurrency
```

The script reports status codes, p50/p95/p99, and checks each affected chain with
`GET /v1/chain/:agent`. Use `BENCH_AGENTS=32` to test independent agent chains and
`BENCH_VERIFY_CHAINS=0` to skip verification. See
[`docs/benchmarks-cloud.md`](docs/benchmarks-cloud.md) for the cloud/KMS runbook.

**Local Postgres broker, same agent, 240 requests, concurrency 24:**

| Metric | Result |
|---|---:|
| Throughput | 500.9 req/s |
| p50 | 44.98 ms |
| p95 | 50.46 ms |
| p99 | 66.66 ms |
| Errors | 0 |
| Chain length / verified | 240 / true |

This run exercises per-agent chain serialization. Higher same-agent concurrency increases
queueing by design; independent agents run in parallel.

## Offline verification

Fixture: signed v2 receipt from `packages/receipt-schema/fixtures/receipt-v2-signed.json`.

| Metric | Result |
|---|---:|
| Receipt size | 2,243 bytes |
| Iterations | 10,000 |
| Mean | 1.000 ms |
| p50 | 0.977 ms |
| p95 | 1.130 ms |
| p99 | 1.204 ms |

Verification uses the published `@tessera-verify/verify` code path and makes no network call.

## Time to first receipt (local golden path)

`examples/golden-path/run-local.sh` includes a fresh broker build, mock Stripe, optional anvil,
the broker, and the golden-path harness.

| Run | Wall time |
|---|---:|
| Cold run including `cargo build` | ~14 s |
| Warm run (broker already built, services restart) | ~1.5 s |

This is the harness duration, not the human onboarding time from `git clone`. It excludes
dependency installation and Foundry setup.

## Caveats

- The mock issuer removes provider latency; real Stripe/AWS/GitHub latency is additive.
- The Postgres run uses a disposable local database and local loopback.
- These numbers are for regression tracking and diligence conversations, not a production SLA.
- Re-run on the target hardware before quoting numbers externally.
