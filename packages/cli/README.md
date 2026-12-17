# @tessera-verify/cli

```bash
npm install -g @tessera-verify/cli
tessera policy test fixtures.json \
  --broker-url http://localhost:8787 \
  --tenant-key "$TESSERA_BROKER_KEY"
```

Fixture format:

```json
{
  "policy": { "id": "refunds", "version": 2, "name": "Refunds", "grants": [] },
  "calls": [
    { "tool": "stripe.refunds.create", "args": { "amount": 4200 }, "expect": { "decision": "allow", "wouldDeny": true } }
  ]
}
```

`expect` supports `decision`, `wouldDeny`, and `requiresApproval`. Exit code is non-zero on any
failing fixture. Environment defaults: `TESSERA_BROKER_URL`, `TESSERA_BROKER_KEY`,
`TESSERA_TENANT`.
