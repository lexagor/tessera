import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { api, environmentQuery, type ActionSummary, type AgentSummary } from "../api";
import { useWorkspace } from "../App";
import { Badge, Button, Card, EmptyState, ErrorBanner, ErrorState, PageHeader, Skeleton, formatDate } from "@tessera/ui";
import { RiskBadge, Sparkline } from "../components/Charts";
import { relativeTime, riskForTool, riskRank, type RiskLevel } from "../lib/risk";

function recentDays(): string[] {
  return Array.from({ length: 14 }, (_, index) => {
    const date = new Date();
    date.setDate(date.getDate() - (13 - index));
    return date.toISOString().slice(0, 10);
  });
}

function agentSpark(actions: ActionSummary[]): number[] {
  const days = recentDays();
  return days.map(
    (day) => actions.filter((action) => String(action.createdAt).slice(0, 10) === day).length,
  );
}

export function AgentsPage() {
  const { environmentId, me } = useWorkspace();
  const queryClient = useQueryClient();
  const canManage = me.role === "owner" || me.role === "admin";
  const [freezeNotice, setFreezeNotice] = useState<string | null>(null);
  const [freezeError, setFreezeError] = useState<string | null>(null);
  const [workloadName, setWorkloadName] = useState("");
  const [workloadAgentId, setWorkloadAgentId] = useState("");
  const [workloadIssuer, setWorkloadIssuer] = useState("");
  const [workloadSubject, setWorkloadSubject] = useState("");
  const [workloadKind, setWorkloadKind] = useState("spiffe");
  const [workloadJwksUrl, setWorkloadJwksUrl] = useState("");
  const [workloadAudience, setWorkloadAudience] = useState("");
  const [workloadToken, setWorkloadToken] = useState<string | null>(null);
  const [workloadNotice, setWorkloadNotice] = useState<string | null>(null);
  const [workloadError, setWorkloadError] = useState<string | null>(null);
  const agents = useQuery({
    queryKey: ["agents", environmentId],
    queryFn: () => api<{ items: AgentSummary[] }>(`/v1/agents${environmentQuery(environmentId)}`),
    enabled: Boolean(environmentId),
  });
  const actions = useQuery({
    queryKey: ["actions", environmentId, "agents"],
    queryFn: () =>
      api<{ items: ActionSummary[] }>(
        `/v1/actions?limit=100${environmentId ? `&environmentId=${environmentId}` : ""}`,
      ),
    enabled: Boolean(environmentId),
  });
  const revocations = useQuery({
    queryKey: ["revocations", environmentId],
    queryFn: () =>
      api<{ items: Array<{ target: string; kind: string; reason: string | null; createdAt: string }> }>(
        `/v1/revocations${environmentQuery(environmentId)}`,
      ),
    enabled: Boolean(environmentId),
  });
  const freeze = useQuery({
    queryKey: ["environment-freeze", environmentId],
    queryFn: () =>
      api<{ frozen: boolean; reason: string | null; frozenAt: string | null }>(
        `/v1/environments/${encodeURIComponent(environmentId)}/freeze`,
      ),
    enabled: Boolean(environmentId),
  });
  const toggleFreeze = useMutation({
    mutationFn: (thaw: boolean) =>
      api(`/v1/environments/${encodeURIComponent(environmentId)}/${thaw ? "thaw" : "freeze"}`, {
        method: "POST",
        body: JSON.stringify({ reason: thaw ? undefined : "incident response freeze" }),
      }),
    onSuccess: async (_data, thaw) => {
      setFreezeError(null);
      setFreezeNotice(thaw ? "Environment thawed." : "Environment frozen. New agent authorizations are blocked.");
      await queryClient.invalidateQueries({ queryKey: ["environment-freeze"] });
    },
    onError: (err) => {
      setFreezeNotice(null);
      setFreezeError(err instanceof Error ? err.message : String(err));
    },
  });
  const workloadIdentities = useQuery({
    queryKey: ["workload-identities", environmentId],
    queryFn: () =>
      api<{
        items: Array<{
          id: string;
          name: string;
          agentId: string;
          issuer: string;
          subject: string;
          kind: string;
          jwksUrl: string | null;
          audience: string | null;
          expiresAt: string | null;
          revokedAt: string | null;
        }>;
      }>(`/v1/workload-identities${environmentQuery(environmentId)}`),
    enabled: Boolean(environmentId),
  });
  const createWorkload = useMutation({
    mutationFn: () =>
      api<{ token: string; expiresAt: string | null }>(
        `/v1/workload-identities${environmentQuery(environmentId)}`,
        {
          method: "POST",
          body: JSON.stringify({
            name: workloadName,
            agentId: workloadAgentId,
            issuer: workloadIssuer,
            subject: workloadSubject,
            kind: workloadKind,
            ...(workloadJwksUrl.trim() ? { jwksUrl: workloadJwksUrl.trim() } : {}),
            ...(workloadAudience.trim() ? { audience: workloadAudience.trim() } : {}),
          }),
        },
      ),
    onSuccess: async (result) => {
      setWorkloadError(null);
      setWorkloadToken(result.token);
      setWorkloadName("");
      setWorkloadAgentId("");
      setWorkloadSubject("");
      setWorkloadJwksUrl("");
      setWorkloadAudience("");
      setWorkloadNotice("Workload identity created. Store the token now; it is shown once.");
      await queryClient.invalidateQueries({ queryKey: ["workload-identities"] });
    },
    onError: (err) => {
      setWorkloadNotice(null);
      setWorkloadError(err instanceof Error ? err.message : String(err));
    },
  });
  const revokeWorkload = useMutation({
    mutationFn: (id: string) =>
      api(`/v1/workload-identities/${encodeURIComponent(id)}${environmentQuery(environmentId)}`, {
        method: "DELETE",
      }),
    onSuccess: async () => {
      setWorkloadError(null);
      setWorkloadNotice("Workload identity revoked.");
      await queryClient.invalidateQueries({ queryKey: ["workload-identities"] });
    },
    onError: (err) => {
      setWorkloadNotice(null);
      setWorkloadError(err instanceof Error ? err.message : String(err));
    },
  });
  const revokedAgents = new Set(
    (revocations.data?.items ?? [])
      .filter((item) => item.kind === "agent")
      .map((item) => item.target),
  );

  const grouped = useMemo(() => {
    const map = new Map<string, ActionSummary[]>();
    for (const action of actions.data?.items ?? []) {
      const current = map.get(action.agentId) ?? [];
      current.push(action);
      map.set(action.agentId, current);
    }
    return map;
  }, [actions.data]);

  return (
    <>
      <PageHeader
        title="Agents"
        subtitle="The actors in this environment, their blast radius, and their recent behavior."
        actions={
          <>
            {freeze.data?.frozen ? <Badge tone="bad">environment frozen</Badge> : null}
            {canManage ? (
              <Button
                variant={freeze.data?.frozen ? "primary" : "danger"}
                onClick={() => toggleFreeze.mutate(Boolean(freeze.data?.frozen))}
                disabled={toggleFreeze.isPending || !environmentId}
              >
                {toggleFreeze.isPending ? "Updating…" : freeze.data?.frozen ? "Thaw environment" : "Freeze environment"}
              </Button>
            ) : null}
            <Link className="tf-btn" to="/keys">Agent keys</Link>
          </>
        }
      />
      <ErrorBanner message={freezeError} />
      {freezeNotice ? <div className="tf-notice ok" role="status"><span>{freezeNotice}</span></div> : null}
      {agents.isLoading || actions.isLoading ? (
        <div className="tf-agent-grid">
          {Array.from({ length: 4 }).map((_, index) => (
            <Card key={index}>
              <Skeleton width="42%" height={16} />
              <Skeleton width="70%" height={10} style={{ marginTop: 12 }} />
              <Skeleton width="100%" height={36} style={{ marginTop: 18 }} />
              <Skeleton width="60%" height={10} style={{ marginTop: 14 }} />
            </Card>
          ))}
        </div>
      ) : agents.isError || actions.isError ? (
        <Card>
          <ErrorState
            title="Agents are unavailable"
            message={agents.error instanceof Error ? agents.error.message : "Could not load the agent inventory."}
            action={<Button onClick={() => { void agents.refetch(); void actions.refetch(); }}>Retry</Button>}
          />
        </Card>
      ) : agents.data?.items.length ? (
        <div className="tf-agent-grid">
          {agents.data.items.map((agent) => {
            const agentActions = grouped.get(agent.agent_id) ?? [];
            const risk = agentActions.reduce<RiskLevel>((current, action) => {
              const next = riskForTool(action.tool, action.decision).level;
              return riskRank(next) > riskRank(current) ? next : current;
            }, "low");
            const tools = new Set(agentActions.map((action) => action.tool));
            const failed = agentActions.filter((action) => action.outcomeStatus === "failure").length;
            return (
              <Link className="tf-agent-card" to={`/agents/${encodeURIComponent(agent.agent_id)}`} key={agent.agent_id}>
                <Card>
                  <div className="tf-agent-card-head">
                    <span className="tf-agent-avatar tf-agent-avatar-lg">{agent.agent_id.slice(0, 1).toUpperCase()}</span>
                    <div className="tf-agent-card-name">
                      <strong>{agent.agent_id}</strong>
                      <span className="tf-muted">last seen {relativeTime(agent.last_seen)}</span>
                    </div>
                    {revokedAgents.has(agent.agent_id) ? <Badge tone="bad">revoked</Badge> : null}
                    <RiskBadge level={risk} />
                  </div>
                  <div className="tf-agent-card-stats">
                    <span><strong>{agent.actions}</strong> actions</span>
                    <span><strong>{tools.size}</strong> tools</span>
                    <span><strong>{failed}</strong> failed</span>
                    <span><strong>{agent.denied}</strong> denied</span>
                  </div>
                  <div className="tf-agent-card-spark">
                    <Sparkline values={agentSpark(agentActions)} width={240} height={36} />
                  </div>
                  <div className="tf-agent-card-foot">
                    <span className="tf-muted">{formatDate(agent.last_seen)}</span>
                    <span className="tf-agent-open">Open profile →</span>
                  </div>
                </Card>
              </Link>
            );
          })}
        </div>
      ) : (
        <Card>
          <EmptyState title="No agents yet">
            Once an agent calls the API with a valid agent key, it appears here.
          </EmptyState>
        </Card>
      )}

      <Card style={{ marginTop: 16 }}>
        <div className="tf-actions" style={{ justifyContent: "space-between" }}>
          <div>
            <div className="tf-kpi-label">Workload identities</div>
            <h2 style={{ margin: "6px 0 4px", fontSize: 18 }}>Non-human tokens &amp; SPIFFE/OIDC federation</h2>
          </div>
          <Badge tone="muted">{workloadIdentities.data?.items.length ?? 0} identities</Badge>
        </div>
        <p className="tf-muted">
          Bind an agent to a workload subject (SPIFFE ID, Kubernetes service account, GitHub Actions
          OIDC, or cloud workload identity). Exchange a signed JWT at{" "}
          <span className="tf-mono">POST /v1/workload-identities/exchange</span> for a short-lived{" "}
          <span className="tf-mono">wt_</span> token sent as <span className="tf-mono">x-tessera-workload-token</span>.
        </p>
        {canManage ? (
          <div className="tf-form-grid" style={{ marginTop: 10 }}>
            <label className="tf-field">Name
              <input className="tf-input" value={workloadName} onChange={(event) => setWorkloadName(event.target.value)} />
            </label>
            <label className="tf-field">Agent ID
              <input className="tf-input" value={workloadAgentId} onChange={(event) => setWorkloadAgentId(event.target.value)} />
            </label>
            <label className="tf-field">Kind
              <select className="tf-select" value={workloadKind} onChange={(event) => setWorkloadKind(event.target.value)}>
                {["token", "spiffe", "kubernetes", "aws", "gcp", "azure"].map((kind) => (
                  <option key={kind} value={kind}>{kind}</option>
                ))}
              </select>
            </label>
            <label className="tf-field">Issuer
              <input className="tf-input" value={workloadIssuer} onChange={(event) => setWorkloadIssuer(event.target.value)} placeholder="spiffe://cluster.local" />
            </label>
            <label className="tf-field">Subject
              <input className="tf-input" value={workloadSubject} onChange={(event) => setWorkloadSubject(event.target.value)} placeholder="spiffe://cluster.local/ns/agents/sa/billing" />
            </label>
            <label className="tf-field">JWKS URL (optional for discovery)
              <input className="tf-input" value={workloadJwksUrl} onChange={(event) => setWorkloadJwksUrl(event.target.value)} placeholder="https://issuer/.well-known/jwks.json" />
            </label>
            <label className="tf-field">Audience (optional)
              <input className="tf-input" value={workloadAudience} onChange={(event) => setWorkloadAudience(event.target.value)} />
            </label>
          </div>
        ) : null}
        {canManage ? (
          <div className="tf-actions" style={{ marginTop: 10 }}>
            <Button
              variant="primary"
              onClick={() => createWorkload.mutate()}
              disabled={createWorkload.isPending || !workloadName.trim() || !workloadAgentId.trim() || !workloadIssuer.trim() || !workloadSubject.trim()}
            >
              {createWorkload.isPending ? "Creating…" : "Create workload identity"}
            </Button>
          </div>
        ) : null}
        <ErrorBanner message={workloadError} />
        {workloadNotice ? <div className="tf-notice ok" role="status" style={{ marginTop: 10 }}><span>{workloadNotice}</span></div> : null}
        {workloadToken ? (
          <div style={{ marginTop: 10 }}>
            <div className="tf-muted">Token (shown once):</div>
            <code className="tf-mono" style={{ wordBreak: "break-all" }}>{workloadToken}</code>
          </div>
        ) : null}
        <div className="tf-list" style={{ marginTop: 12 }}>
          {workloadIdentities.data?.items.map((identity) => (
            <div className="tf-list-row" key={identity.id}>
              <div>
                <strong>{identity.name}</strong>
                <div className="tf-mono tf-muted">
                  {identity.kind} · agent {identity.agentId} · {identity.issuer} · {identity.subject}
                </div>
              </div>
              <div className="tf-actions">
                <Badge tone={identity.revokedAt ? "bad" : "ok"}>{identity.revokedAt ? "revoked" : "active"}</Badge>
                {canManage && !identity.revokedAt ? (
                  <Button variant="danger" onClick={() => revokeWorkload.mutate(identity.id)} disabled={revokeWorkload.isPending}>
                    Revoke
                  </Button>
                ) : null}
              </div>
            </div>
          ))}
          {!workloadIdentities.data?.items.length ? <p className="tf-muted">No workload identities yet.</p> : null}
        </div>
      </Card>
    </>
  );
}
