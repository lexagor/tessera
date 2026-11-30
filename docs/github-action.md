# Verify receipts in CI (GitHub Action)

`tessera-verify` checks Tessera action records and receipt chains **offline**, using the
independent verifier — no Tessera service, account, or database is involved. Add it to a
workflow and any tampered or re-signed record fails the build.

The action installs the published [`@tessera-verify/verify`](https://www.npmjs.com/package/@tessera-verify/verify)
CLI, verifies each file, annotates the diff on failure, and writes a summary table.

## Quick start

```yaml
name: Verify agent receipts
on: [push, pull_request]

permissions:
  contents: read

jobs:
  receipts:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: lexagor/tessera/.github/actions/verify@main
        with:
          path: |
            evidence/**/*.json
            examples/proof-of-action/live-denial.json
          expected-signer: "0xc35374b171e3be80b62c7612479f4d65e519f4e6"
```

Pin `@main` to a tag or commit SHA in production workflows.

```yaml
- uses: lexagor/tessera/.github/actions/verify@v0.1.3
```

## Inputs

| Input | Default | Purpose |
|---|---|---|
| `path` | *(required)* | Files or globs, separated by newlines, commas, or spaces. `**` is supported. |
| `chain-id` | — | EIP-712 chain id, for files without an embedded `domain`. |
| `contract` | — | EIP-712 verifying contract, for files without an embedded `domain`. |
| `expected-signer` | — | Required signer address. Set this: it turns "the record is internally valid" into "this record was produced by the signer I trust". |
| `version` | `0.1.3` | `@tessera-verify/verify` version to install. |
| `node-version` | `22` | Node.js used to run the verifier. |
| `fail-on-empty` | `true` | Fail when a pattern matches no files, so a path typo cannot silently pass. |
| `summary` | `true` | Write a result table to the job summary. |

Outputs: `verified` and `failed` (counts).

## Accepted file shapes

A file may contain any of:

- a single receipt (`{"v":2,…}` or a v1 receipt) — optionally wrapped as `{"receipt":…,"domain":…}`
- an authorization + outcome pair — `{"authorization":…,"outcome":…,"domain":…}`
- a chain — `{"entries":[…],"domain":…}`

An embedded `domain` (`{chainId, verifyingContract}`) is used automatically; otherwise pass
`chain-id` and `contract`.

## Exit behavior

The verifier exits `0` for valid, `1` for invalid, and `2` for usage or IO errors. The action
treats all non-zero exits as failures — a malformed file must never pass silently.

## Verify locally

```bash
npm install @tessera-verify/verify
npx tessera-verify evidence/action.json \
  --expected-signer 0xc35374b171e3be80b62c7612479f4d65e519f4e6
```

## What this proves, and what it does not

A passing run proves each record's EIP-712 signature, its payload hash, its chain linkage
(for chains), and that the signer is the one you expected. It does **not** prove the provider
executed the call, that the outcome was observed by the broker rather than reported by the
agent, or that the record's claims are lawful. Check the record's stated level
(`broker-observed` vs `caller-reported`) — see
[`security-guarantees.md`](security-guarantees.md).

Failing closed is the point: a receipt that cannot be verified is a receipt that should not
be trusted in a build, an audit, or a merge.
