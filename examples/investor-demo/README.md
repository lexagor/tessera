# Investor demo

A 63-second narrated screencast with a professional ElevenLabs voiceover showing the core Tessera loop:

1. An agent requests a **$5,000 refund**; the broker's `refund-policy` caps refunds at $100 and
   returns a signed **DENY** receipt. No credential is issued and no provider call is made.
2. The agent requests a **$42 refund**; the broker allows it, issues a broker-held grant, proxies
   one mock Stripe refund, and records a signed **broker-observed** outcome receipt.
3. The independent `tessera-verify` CLI validates the signed record offline.
4. One byte in the signed record is changed (`e` → `f` in `authorization.call.tool`); the
   verifier rejects it and the demo prints **TAMPER TEST FAILED**.

The run uses a real local Rust broker with the development signing key and a mock Stripe
upstream. No real money moves. The signed records are real; the provider is mocked. Tessera
records are **tamper-evident**, not tamper-proof.

## Reproduce the run

```bash
./examples/investor-demo/run-demo.sh
```

Outputs land in `/tmp/tessera-investor-demo/` (`transcript.txt`, `denial.json`,
`allowed-action.json`, `allowed-action-tampered.json`).

## Re-render the screencast

Requires Google Chrome, ffmpeg, and an ElevenLabs API key in `.env` (created by
`npx -y @elevenlabs/cli@latest onboard init`; macOS `say` is used only as a fallback). The
renderer captures the real public verifier UI, reads the real run transcript, and writes
`docs/assets/tessera-investor-demo.mp4` (with voiceover), `.gif`, and `-poster.jpg`. Override
the default voice with `ELEVENLABS_VOICE_ID` (default: Daniel — Steady Broadcaster).

```bash
OUT_DIR=/tmp/tessera-investor-demo node examples/investor-demo/render-screencast.mjs
```
