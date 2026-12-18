# MCP gateway

`@tessera-verify/mcp-server` is the standalone offline verification server (no broker or
network); see [`mcp-server.md`](mcp-server.md). The gateway below brokers live `tools/call`
requests through Tessera.

`@tessera-verify/mcp-adapter` includes a Streamable-HTTP MCP gateway (`createMcpGateway`) that
exposes `initialize`, `tools/list`, and brokered `tools/call` as JSON-RPC 2.0.

- Every `tools/call` is authorized through Tessera, receives a scoped credential, and records its
  outcome. Broker-held grants are observed and recorded by the broker.
- Tool definitions are hashed (`keccak256(canonical JSON)`) and exposed as `_tessera.definitionHash`.
  When a definition is pinned in the tool registry, a call whose live definition hash differs is
  refused with JSON-RPC error `-32001` before authorization (rug-pull defense).
- Approval-required calls return JSON-RPC error `-32002` with the pending approval body.
- Use `handleHttp(request)` from a Node/Fetch handler or `handle(jsonRpc)` from an existing server.

The control plane exposes the registry at `GET /v1/tools`, `PUT /v1/tools/{tool}`, and
`DELETE /v1/tools/{tool}` (owner/admin for writes). The portal has a **Tool registry** page for
pinning, editing, and unpinning reviewed definitions.

Framework packages:

- `@tessera-verify/vercel-ai` — `wrapVercelTool` / `wrapVercelTools` inject the scoped credential
  into Vercel AI SDK `execute(args, options)` as `options.tesseraCredential`.
- `tessera-verify-pydantic-ai` — `wrap_tool` / `create_wrapped_tool` for PydanticAI tool functions.


## Outbound HTTP proxy and per-tool metadata

- `createHttpToolProxy(client, { baseUrl, routes })` turns an MCP gateway's dispatcher into an
  outbound HTTP proxy. Broker-held grants are redeemed through `client.proxy` (the provider secret
  never reaches the runtime); scoped bearer credentials are injected as one request's
  `Authorization: Bearer` header.
- Per-tool metadata (`GET /v1/tool-metadata`, `PUT /v1/tool-metadata/{tool}`) stores risk level,
  default policy id, and dotted argument redaction paths. The portal **Tool registry** page edits
  metadata and includes a guided MCP server onboarding flow that pins definitions and generates
  gateway setup code.
- `createMcpGateway` accepts `toolMetadata` / `redactionFields`; configured argument paths are
  replaced with `[REDACTED]` before authorization, and metadata is exposed in `tools/list`.
