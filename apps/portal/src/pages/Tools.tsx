import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api, environmentQuery } from "../api";
import { useWorkspace } from "../App";
import { Badge, Button, Card, EmptyState, ErrorBanner, PageHeader, Skeleton, formatDate, shortHash } from "@tessera/ui";

interface ToolPin {
  tool: string;
  definitionHash: string;
  definition: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

const EXAMPLE = {
  name: "stripe.refunds.create",
  description: "Create a refund for a charge.",
  inputSchema: {
    type: "object",
    properties: { charge: { type: "string" }, amount: { type: "number" } },
    required: ["charge", "amount"],
  },
  annotations: { readOnlyHint: false },
};

export function ToolsPage() {
  const { environmentId, me } = useWorkspace();
  const queryClient = useQueryClient();
  const canManage = me.role === "owner" || me.role === "admin";
  const [toolName, setToolName] = useState("stripe.refunds.create");
  const [definitionDraft, setDefinitionDraft] = useState(JSON.stringify(EXAMPLE, null, 2));
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [metaTool, setMetaTool] = useState("stripe.refunds.create");
  const [metaRisk, setMetaRisk] = useState("high");
  const [metaPolicy, setMetaPolicy] = useState("");
  const [metaRedaction, setMetaRedaction] = useState("");
  const [metaNotes, setMetaNotes] = useState("");
  const [serverName, setServerName] = useState("billing-mcp");
  const [serverUrl, setServerUrl] = useState("https://mcp.example.com");
  const [serverTools, setServerTools] = useState(JSON.stringify([EXAMPLE], null, 2));
  const [setupSnippet, setSetupSnippet] = useState<string | null>(null);

  const tools = useQuery({
    queryKey: ["tools", environmentId],
    queryFn: () => api<{ count: number; items: ToolPin[] }>(`/v1/tools${environmentQuery(environmentId)}`),
    enabled: Boolean(environmentId),
  });

  const save = useMutation({
    mutationFn: async () => {
      let definition: Record<string, unknown>;
      try {
        definition = JSON.parse(definitionDraft) as Record<string, unknown>;
      } catch {
        throw new Error("Tool definition must be valid JSON.");
      }
      if (!definition || typeof definition !== "object" || Array.isArray(definition)) {
        throw new Error("Tool definition must be a JSON object.");
      }
      return api(`/v1/tools/${encodeURIComponent(toolName)}${environmentQuery(environmentId)}`, {
        method: "PUT",
        body: JSON.stringify({ definition }),
      });
    },
    onSuccess: async () => {
      setError(null);
      setNotice(`Pinned ${toolName}. Calls must present the same definition hash.`);
      await queryClient.invalidateQueries({ queryKey: ["tools"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const metadata = useQuery({
    queryKey: ["tool-metadata", environmentId],
    queryFn: () => api<{ items: Array<{ tool: string; riskLevel: string; policyId: string | null; redactionFields: string[]; notes: string | null }> }>(`/v1/tool-metadata${environmentQuery(environmentId)}`),
    enabled: Boolean(environmentId),
  });
  const saveMetadata = useMutation({
    mutationFn: () =>
      api(`/v1/tool-metadata/${encodeURIComponent(metaTool)}${environmentQuery(environmentId)}`, {
        method: "PUT",
        body: JSON.stringify({
          riskLevel: metaRisk,
          policyId: metaPolicy || undefined,
          redactionFields: metaRedaction.split(",").map((item) => item.trim()).filter(Boolean),
          notes: metaNotes || undefined,
        }),
      }),
    onSuccess: async () => {
      setNotice(`Saved metadata for ${metaTool}.`);
      setError(null);
      await queryClient.invalidateQueries({ queryKey: ["tool-metadata"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });
  const connectServer = useMutation({
    mutationFn: async () => {
      let tools: Array<Record<string, unknown>>;
      try {
        const parsed = JSON.parse(serverTools);
        tools = Array.isArray(parsed) ? parsed : [parsed];
      } catch {
        throw new Error("Tools JSON must be an array of MCP tool definitions.");
      }
      const pinned: string[] = [];
      for (const tool of tools) {
        const name = String(tool.name ?? "");
        if (!name) throw new Error("Every tool definition needs a name.");
        await api(`/v1/tools/${encodeURIComponent(name)}${environmentQuery(environmentId)}`, {
          method: "PUT",
          body: JSON.stringify({ definition: tool }),
        });
        pinned.push(name);
      }
      return { pinned };
    },
    onSuccess: async ({ pinned }) => {
      setError(null);
      setNotice(`Pinned ${pinned.length} tool definition${pinned.length === 1 ? "" : "s"} for ${serverName}.`);
      setSetupSnippet(`import { createClient } from "@tessera-verify/sdk-ts";
import { createMcpGateway, createHttpToolProxy } from "@tessera-verify/mcp-adapter";

const tessera = createClient({ endpoint: process.env.TESSERA_ENDPOINT!, apiKey: process.env.TESSERA_API_KEY!, agentId: "mcp-${serverName}", userId: "user_42" });

const gateway = createMcpGateway({
  client: tessera,
  tools: ${JSON.stringify(toolsPlaceholder(pinned))},
  pinnedDefinitions: {}, // load from GET /v1/tools
  dispatch: createHttpToolProxy(tessera, {
    baseUrl: "${serverUrl}",
    routes: { ${pinned.map((name) => `"${name}": { method: "POST", path: "/${name}" }`).join(", ")} },
  }),
});

// POST JSON-RPC to gateway.handleHttp(request)`);
      await queryClient.invalidateQueries({ queryKey: ["tools"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  function toolsPlaceholder(names: string[]) {
    return names.map((name) => ({ name, description: "", inputSchema: { type: "object" } }));
  }

  const remove = useMutation({
    mutationFn: (tool: string) =>
      api(`/v1/tools/${encodeURIComponent(tool)}${environmentQuery(environmentId)}`, { method: "DELETE" }),
    onSuccess: async () => {
      setError(null);
      setNotice("Tool pin removed.");
      await queryClient.invalidateQueries({ queryKey: ["tools"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  function edit(pin: ToolPin) {
    setToolName(pin.tool);
    setDefinitionDraft(JSON.stringify(pin.definition, null, 2));
    setNotice(null);
    setError(null);
  }

  return (
    <>
      <PageHeader
        title="Tool registry"
        subtitle="Approve exact tool definitions so an MCP server or tool manifest cannot change after review."
      />
      <ErrorBanner message={error} />
      {notice ? <div className="tf-notice ok" role="status"><span>{notice}</span></div> : null}

      <div className="tf-grid" style={{ gridTemplateColumns: "1fr 1fr", alignItems: "start" }}>
        <Card>
          <div className="tf-kpi-label">Approved pins</div>
          <h2 style={{ margin: "6px 0 12px", fontSize: 18 }}>Pinned tool definitions</h2>
          {tools.isLoading ? (
            <div className="tf-list">
              {Array.from({ length: 3 }).map((_, index) => (
                <div key={index} className="tf-list-row"><Skeleton width="60%" height={12} /></div>
              ))}
            </div>
          ) : tools.data?.items.length ? (
            <div className="tf-list">
              {tools.data.items.map((pin) => (
                <div className="tf-review-item" key={pin.tool}>
                  <div className="tf-review-main">
                    <div className="tf-review-title">
                      <strong className="tf-mono">{pin.tool}</strong>
                      <Badge tone="ok">pinned</Badge>
                    </div>
                    <div className="tf-muted tf-mono" style={{ fontSize: 10 }}>
                      {shortHash(pin.definitionHash, 18)} · updated {formatDate(pin.updatedAt)}
                    </div>
                    <div className="tf-muted" style={{ fontSize: 11 }}>
                      {String(pin.definition.description ?? "No description")}
                    </div>
                  </div>
                  {canManage ? (
                    <div className="tf-review-actions">
                      <Button variant="ghost" onClick={() => edit(pin)}>Edit</Button>
                      <Button variant="danger" onClick={() => remove.mutate(pin.tool)} disabled={remove.isPending}>Unpin</Button>
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          ) : (
            <EmptyState title="No pinned tools yet">
              Pin a reviewed MCP tool definition to detect silent changes (rug pulls) at call time.
            </EmptyState>
          )}
        </Card>

        <Card>
          <div className="tf-kpi-label">Pin a definition</div>
          <h2 style={{ margin: "6px 0 12px", fontSize: 18 }}>Approve a tool manifest</h2>
          {!canManage ? (
            <p className="tf-muted">Only owners and admins can pin or unpin tool definitions.</p>
          ) : null}
          <label className="tf-field">Tool name
            <input
              className="tf-input"
              value={toolName}
              disabled={!canManage}
              onChange={(event) => setToolName(event.target.value)}
              placeholder="stripe.refunds.create"
            />
          </label>
          <label className="tf-field" style={{ marginTop: 12 }}>Definition JSON
            <textarea
              className="tf-textarea"
              style={{ minHeight: 260 }}
              value={definitionDraft}
              disabled={!canManage}
              onChange={(event) => setDefinitionDraft(event.target.value)}
              spellCheck={false}
            />
          </label>
          <div className="tf-actions" style={{ marginTop: 12 }}>
            <Button variant="primary" onClick={() => save.mutate()} disabled={!canManage || save.isPending || !toolName.trim()}>
              {save.isPending ? "Pinning…" : "Pin definition"}
            </Button>
            <Button variant="ghost" onClick={() => { setToolName(""); setDefinitionDraft(JSON.stringify(EXAMPLE, null, 2)); }}>
              Reset example
            </Button>
          </div>
          <p className="tf-muted" style={{ marginTop: 10, fontSize: 11 }}>
            The hash is keccak256 of the canonical JSON definition. The MCP gateway refuses a
            call when the live definition hash differs from the approved pin.
          </p>
        </Card>
      </div>

      <div className="tf-grid" style={{ gridTemplateColumns: "1fr 1fr", marginTop: 16, alignItems: "start" }}>
        <Card>
          <div className="tf-kpi-label">Per-tool metadata</div>
          <h2 style={{ margin: "6px 0 12px", fontSize: 18 }}>Risk, default policy, and redaction</h2>
          <div className="tf-form-grid">
            <label className="tf-field">Tool
              <input className="tf-input" value={metaTool} onChange={(event) => setMetaTool(event.target.value)} />
            </label>
            <label className="tf-field">Risk level
              <select className="tf-select" value={metaRisk} onChange={(event) => setMetaRisk(event.target.value)}>
                {["low", "medium", "high", "critical"].map((level) => <option key={level} value={level}>{level}</option>)}
              </select>
            </label>
            <label className="tf-field">Default policy id
              <input className="tf-input" value={metaPolicy} onChange={(event) => setMetaPolicy(event.target.value)} placeholder="refunds" />
            </label>
            <label className="tf-field">Redaction fields (comma-separated paths)
              <input className="tf-input" value={metaRedaction} onChange={(event) => setMetaRedaction(event.target.value)} placeholder="card.number, card.cvv" />
            </label>
          </div>
          <label className="tf-field" style={{ marginTop: 10 }}>Notes
            <input className="tf-input" value={metaNotes} onChange={(event) => setMetaNotes(event.target.value)} />
          </label>
          <div className="tf-actions" style={{ marginTop: 10 }}>
            <Button onClick={() => saveMetadata.mutate()} disabled={!canManage || saveMetadata.isPending}>Save metadata</Button>
          </div>
          {metadata.data?.items.length ? (
            <div className="tf-list" style={{ marginTop: 12 }}>
              {metadata.data.items.map((item) => (
                <div className="tf-list-row" key={item.tool}>
                  <div>
                    <div className="tf-mono">{item.tool}</div>
                    <div className="tf-muted" style={{ fontSize: 11 }}>
                      {item.policyId ?? "no default policy"} · redact: {item.redactionFields.join(", ") || "none"}
                    </div>
                  </div>
                  <Badge tone={item.riskLevel === "critical" || item.riskLevel === "high" ? "bad" : item.riskLevel === "medium" ? "warn" : "ok"}>{item.riskLevel}</Badge>
                </div>
              ))}
            </div>
          ) : null}
        </Card>

        <Card>
          <div className="tf-kpi-label">Connect an MCP server</div>
          <h2 style={{ margin: "6px 0 12px", fontSize: 18 }}>5-minute onboarding</h2>
          <label className="tf-field">Server name
            <input className="tf-input" value={serverName} onChange={(event) => setServerName(event.target.value)} />
          </label>
          <label className="tf-field" style={{ marginTop: 10 }}>Upstream base URL
            <input className="tf-input" value={serverUrl} onChange={(event) => setServerUrl(event.target.value)} />
          </label>
          <label className="tf-field" style={{ marginTop: 10 }}>Tools JSON (from tools/list)
            <textarea className="tf-textarea" style={{ minHeight: 180 }} value={serverTools} onChange={(event) => setServerTools(event.target.value)} spellCheck={false} />
          </label>
          <div className="tf-actions" style={{ marginTop: 10 }}>
            <Button variant="primary" onClick={() => connectServer.mutate()} disabled={!canManage || connectServer.isPending}>
              {connectServer.isPending ? "Pinning…" : "Pin tools & generate gateway"}
            </Button>
          </div>
          {setupSnippet ? (
            <pre className="tf-code" style={{ marginTop: 12, whiteSpace: "pre-wrap", overflowX: "auto" }}>{setupSnippet}</pre>
          ) : null}
        </Card>
      </div>
    </>
  );
}
