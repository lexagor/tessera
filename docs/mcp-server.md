# MCP server (offline verification)

`@tessera-verify/mcp-server` is a standalone stdio MCP server for offline verification of Tessera
action receipts. It starts with no secrets, makes no network calls, and exposes only read-only
tools. It complements [`@tessera-verify/mcp-adapter`](../packages/mcp-adapter/README.md):

- **mcp-adapter / gateway** — authorizes live `tools/call` requests through the Tessera broker and
  injects scoped credentials.
- **mcp-server** — verifies signed records offline from JSON arguments; it does not call the
  broker or a provider.

## Tools

| Tool | Inputs | Output |
|---|---|---|
| `verify_receipt` | `receipt`, `domain`, optional `expectedSigner` | `valid`, `recovered`, `payloadHash`, `matchesExpected`, `errors` |
| `verify_action` | `authorization`, `outcome`, `domain`, optional `expectedSigner` | `valid`, `length`, `recovered`, `matchesExpected`, `errors` |
| `verify_chain` | `entries`, `domain`, optional `expectedSigner` | `valid`, `length`, `recovered`, `matchesExpected`, `errors` |
| `hash_receipt` | `receipt` | `payloadHash`, `algorithm` |

`domain` is `{ "chainId": <non-negative integer>, "verifyingContract": "0x…" }` (20-byte
address). `entries` is an ordered array of `{ "receipt": {…}, "payloadHash": "0x…" }`; the stored
hash is optional and `payload_hash` is accepted as an alias.

## Run

Install from npm and run over stdio:

```bash
npm install @tessera-verify/mcp-server
npx @tessera-verify/mcp-server
```

From a source checkout:

```bash
pnpm install
pnpm --filter @tessera-verify/mcp-server build
node packages/mcp-server/dist/cli.js
```

The process speaks MCP JSON-RPC 2.0 over stdio (newline-delimited messages). It supports
`initialize`, `ping`, `tools/list`, `tools/call`, and returns empty `resources/list` and
`prompts/list` results. Diagnostics go to stderr; stdout carries only protocol responses.

For Cline one-click setup, see [`llms-install.md`](../llms-install.md).

MCP client configuration:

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

The package is published on npm at `0.1.4` and to the official MCP Registry as
`io.github.lexagor/tessera` (`server.json` at the repository root, with the matching `mcpName`
in `packages/mcp-server/package.json`). Registry entry:
<https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.lexagor/tessera>.

## Docker and Glama

The repository root [`Dockerfile`](../Dockerfile) builds the standalone server for Glama and local
use:

```bash
docker build -t tessera-mcp .
docker run -i --rm tessera-mcp
```

The image starts with no environment variables and speaks stdio. `glama.json` at the repository
root names the maintainer for claiming the Glama listing. Glama wraps stdio servers in its hosted
Streamable-HTTP gateway; the server itself has no listening port.

The listing is live at <https://glama.ai/mcp/servers/lexagor/tessera>. On Glama you can browse the
server's tools and check its quality score, and test it online using
[MCP Inspector](https://glama.ai/mcp/inspector). Glama's Tool Definition Quality Score for the
server is **TDQS: A (4.4/5.0)** across its four tools:
[![TDQS: A · 4.4/5.0](https://img.shields.io/badge/TDQS-A%20%C2%B7%204.4%2F5.0-brightgreen)](https://glama.ai/mcp/servers/lexagor/tessera)

## Guarantees and limits

Each tool runs the published `@tessera-verify/verify` code path locally. A valid result means the
receipt's signed fields and hash links are intact and the EIP-712 signature recovers to the
reported signer. When `expectedSigner` is supplied, the recovered signer must match it.

Supply `expectedSigner` when authenticity or tamper detection matters:

- Without `expectedSigner`, changing a field in a single receipt changes the recovered signer
  address, but `valid` can still be `true` because the signature still recovers to *some* key.
- A pair or chain re-signed consistently by another key can verify without `expectedSigner`;
  with it, the signer mismatch is an error.

Verification does not prove that a provider executed the action, that a credential stayed secret,
that the signer was honest, or that the underlying intent was lawful. For per-path guarantees,
see [`security-guarantees.md`](security-guarantees.md). For live brokered tool calls, see
[`mcp-gateway.md`](mcp-gateway.md).
