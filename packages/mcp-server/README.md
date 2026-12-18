# @tessera-verify/mcp-server

[![Tessera MCP server on Glama](https://glama.ai/mcp/servers/lexagor/tessera/badges/score.svg)](https://glama.ai/mcp/servers/lexagor/tessera) [![TDQS: A · 4.4/5.0](https://img.shields.io/badge/TDQS-A%20%C2%B7%204.4%2F5.0-brightgreen)](https://glama.ai/mcp/servers/lexagor/tessera)

Standalone MCP server that exposes offline Tessera receipt verification tools. It needs no
broker, no network access, and no credentials. Every tool is read-only and returns deterministic
JSON.

This package is the verifier side of MCP. For brokering live tool calls through Tessera policy
and credentials, use [`@tessera-verify/mcp-adapter`](../mcp-adapter/README.md) instead.

## Glama

[![TDQS: A · 4.4/5.0](https://img.shields.io/badge/TDQS-A%20%C2%B7%204.4%2F5.0-brightgreen)](https://glama.ai/mcp/servers/lexagor/tessera)

The server is listed on [Glama](https://glama.ai/mcp/servers/lexagor/tessera). On the listing you
can browse the server's tools and check its quality score, and test it online using
[MCP Inspector](https://glama.ai/mcp/inspector).

## Install and run

```bash
npm install @tessera-verify/mcp-server
npx @tessera-verify/mcp-server
```

The package is also published to the official MCP Registry as `io.github.lexagor/tessera`
(`server.json` at the repository root; `mcpName` in `package.json` matches it). Registry entry:
<https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.lexagor/tessera>.

From a source checkout:

```bash
pnpm install
pnpm --filter @tessera-verify/mcp-server build
node packages/mcp-server/dist/cli.js
```

### MCP client configuration

```json
{
  "mcpServers": {
    "tessera": {
      "command": "npx",
      "args": ["-y", "@tessera-verify/mcp-server"]
    }
  }
}
```

The process speaks MCP JSON-RPC 2.0 over stdio (newline-delimited messages) and writes nothing
but protocol responses to stdout. `--help` and `--version` print CLI information.

For Cline one-click setup, see [`llms-install.md`](../../llms-install.md).

### Docker

The repository root `Dockerfile` builds this server with no secrets:

```bash
docker build -t tessera-mcp .
docker run -i --rm tessera-mcp
```

The container uses stdio. Do not publish a port for stdio mode.

## Tools

| Tool | Inputs | Returns |
|---|---|---|
| `verify_receipt` | `receipt`, `domain` (`chainId`, `verifyingContract`), optional `expectedSigner` | `valid`, `recovered`, `payloadHash`, `matchesExpected`, `errors` |
| `verify_action` | `authorization`, `outcome`, `domain`, optional `expectedSigner` | `valid`, `length`, `recovered`, `matchesExpected`, `errors` |
| `verify_chain` | `entries` (`[{receipt, payloadHash?}]`), `domain`, optional `expectedSigner` | `valid`, `length`, `recovered`, `matchesExpected`, `errors` |
| `hash_receipt` | `receipt` | `payloadHash`, `algorithm` |

- `verify_receipt` checks one v1 or v2 receipt's structural bindings and EIP-712 signature and
  recovers the signer.
- `verify_action` checks an authorization/outcome pair, including the same `actionId` and signer
  and the link through `authorizationReceiptId` or legacy `prev`.
- `verify_chain` checks a hash-linked chain: signatures, stored `payloadHash` values, `prev`
  links, and single-signer consistency.
- `hash_receipt` computes `keccak256(canonicalize(receipt without signature))`.

The verification tools accept `domain.chainId` (non-negative integer) and
`domain.verifyingContract` (`0x`-prefixed 20-byte address), plus optional `expectedSigner`.
`hash_receipt` accepts only `receipt` and does not verify a signature. `expectedSigner` is
optional, but supply it when you need tamper detection or authenticity: without it, a changed
single receipt can still recover to a different signer address, and a pair or chain signed by
another key can still be internally consistent.

## Example

Verify the committed live-denial proof record:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"verify_receipt","arguments":{"receipt":{"v":2,"...":"..."},"domain":{"chainId":84532,"verifyingContract":"0x0000000000000000000000000000000000000000"},"expectedSigner":"0xc35374b171e3be80b62c7612479f4d65e519f4e6"}}}' \
  | node packages/mcp-server/dist/cli.js
```

A complete receipt is in [`examples/proof-of-action/`](../../examples/proof-of-action/).

## What verification proves

Verification runs locally against the receipt bytes and the supplied EIP-712 domain. A valid
result proves that the signed fields and hash links are intact and were signed by the recovered
key. With `expectedSigner`, it also proves the recovered key matches the signer you trust.

It does not prove that a provider executed the action, that a credential stayed secret, that the
signer was honest, or that the underlying intent was lawful. See
[`docs/security-guarantees.md`](../../docs/security-guarantees.md) for per-path guarantees and
limits.
