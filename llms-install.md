# Tessera MCP server — installation for Cline

Install the standalone stdio MCP server `@tessera-verify/mcp-server` for offline verification of
Tessera signed action receipts. It needs no API key, no broker, no network access, and no
credentials. All four tools are read-only.

## Requirements

- Node.js 22 or newer (includes `npm` / `npx`)

## Verify the package

```bash
npx -y @tessera-verify/mcp-server --version
# expected: 0.1.4
```

## Configure Cline

Add this entry to Cline's MCP settings (`cline_mcp_settings.json`):

```json
{
  "mcpServers": {
    "tessera": {
      "command": "npx",
      "args": ["-y", "@tessera-verify/mcp-server"],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

No environment variables are required. The server speaks MCP JSON-RPC 2.0 over stdio and writes
only protocol responses to stdout.

## Tools

- `verify_receipt` — verify one Tessera v1/v2 receipt offline against its EIP-712 domain.
- `verify_action` — verify an authorization/outcome pair and their link.
- `verify_chain` — verify a hash-linked receipt chain.
- `hash_receipt` — compute a receipt's canonical payload hash.

The verification tools (`verify_receipt`, `verify_action`, `verify_chain`) accept `domain`
(`chainId`, `verifyingContract`) and optional `expectedSigner`. Supply `expectedSigner` when
authenticity or tamper detection matters. `hash_receipt` accepts only `receipt`; it computes the
canonical payload hash and does not verify a signature.

## Links

- Repository: https://github.com/lexagor/tessera
- Package: https://www.npmjs.com/package/@tessera-verify/mcp-server
- MCP server docs: https://github.com/lexagor/tessera/blob/main/docs/mcp-server.md
- Glama listing (TDQS: A, 4.4/5.0): https://glama.ai/mcp/servers/lexagor/tessera
- Official MCP Registry: https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.lexagor/tessera
