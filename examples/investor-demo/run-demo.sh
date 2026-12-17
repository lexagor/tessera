#!/usr/bin/env bash
# Reproducible local run for the investor screencast.
# Starts mock Stripe + a local demo broker, runs the $5,000 deny / $42 allow flow,
# verifies the signed record, flips one byte, and shows TAMPER TEST FAILED.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
BROKER_PORT="${BROKER_PORT:-8799}"
MOCK_STRIPE_PORT="${MOCK_STRIPE_PORT:-12111}"
OUT_DIR="${OUT_DIR:-/tmp/tessera-investor-demo}"

for required in node curl openssl; do
  command -v "$required" >/dev/null 2>&1 || { echo "missing $required" >&2; exit 1; }
done

BROKER_BIN="$ROOT/apps/broker/target/debug/tessera-broker"
if [[ ! -x "$BROKER_BIN" ]]; then
  (cd "$ROOT/apps/broker" && cargo build --quiet)
fi
if [[ ! -f "$ROOT/packages/verifier/dist/cli.js" ]]; then
  (cd "$ROOT" && corepack pnpm --filter @tessera-verify/verify build)
fi

LOG_DIR="$(mktemp -d)"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$LOG_DIR"
}
trap cleanup EXIT INT TERM

MOCK_STRIPE_PORT="$MOCK_STRIPE_PORT" node "$ROOT/examples/golden-path/mock-stripe.mjs" >"$LOG_DIR/mock-stripe.log" 2>&1 &
PIDS+=($!)

(
  export BROKER_PORT="$BROKER_PORT"
  export BROKER_HOST="127.0.0.1"
  # Fresh local signing key for each demo run; never a real credential.
  export BROKER_SIGNING_KEY="0x$(openssl rand -hex 32)"
  export TESSERA_DEMO_ALLOW=1
  export TESSERA_DEMO_KEY="tsk_demo_local"
  export TENANT_SECRET_ENC_KEY="0x1111111111111111111111111111111111111111111111111111111111111111"
  export STRIPE_RESTRICTED_KEYS="refunds_create=rk_test_local"
  export STRIPE_API_BASE="http://127.0.0.1:$MOCK_STRIPE_PORT"
  export EGRESS_ALLOW_PRIVATE=1
  export CHAIN_ID="84532"
  export RECEIPT_ANCHOR_ADDRESS="0x0000000000000000000000000000000000000000"
  unset DATABASE_URL REDIS_URL
  exec "$BROKER_BIN"
) >"$LOG_DIR/broker.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 80); do
  curl -sf "http://127.0.0.1:$BROKER_PORT/healthz" >/dev/null 2>&1 && break
  sleep 0.15
done
if ! curl -sf "http://127.0.0.1:$BROKER_PORT/healthz" >/dev/null 2>&1; then
  echo "broker failed to start:" >&2
  cat "$LOG_DIR/broker.log" >&2
  exit 1
fi

BROKER_URL="http://127.0.0.1:$BROKER_PORT" \
OUT_DIR="$OUT_DIR" \
VERIFIER_CLI="$ROOT/packages/verifier/dist/cli.js" \
  node "$ROOT/examples/investor-demo/demo.mjs"
