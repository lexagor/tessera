import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api, environmentQuery, type ActionSummary } from "../api";
import { useWorkspace } from "../App";
import { Badge, Button, Card, ErrorBanner, PageHeader, formatDate } from "@tessera/ui";

type PolicyMode = "monitor" | "recommend" | "enforce";

interface Constraint {
  type: string;
  field?: string;
  value?: string | number;
  values?: string[];
  prefix?: string;
}

interface Policy {
  id: string;
  version: number;
  name: string;
  mode?: PolicyMode;
  grants: Array<{
    resource: string;
    condition?: string | null;
    constraints?: Constraint[];
    /** Hold the call for an authenticated human instead of issuing a credential. */
    requiresApproval?: boolean;
    approvalTtlSeconds?: number;
  }>;
  fail_open: boolean;
  limits?: Record<string, unknown>;
}

interface PolicyDiff {
  modeBefore?: string;
  modeAfter?: string;
  nameChanged: boolean;
  failOpenChanged: boolean;
  grantsAdded: number;
  grantsRemoved: number;
  grantsModified: number;
  grants: Array<{ resource: string; change: "added" | "removed" | "modified" }>;
}

interface PolicyImpact {
  resourceLevelOnly: true;
  totalActions: number;
  matched: number;
  unmatched: number;
  newlyGoverned: number;
  droppedFromScope: number;
  wouldBlockUncovered: number;
  mayAllowPreviouslyDenied: number;
  approvalGated: number;
  sample: Array<{
    actionId: string;
    agentId: string;
    tool: string;
    decision: string;
    outcomeStatus: string | null;
    matched: boolean;
    matchedCurrent: boolean | null;
    approvalGated: boolean;
    effect: string;
  }>;
  note: string;
}

interface PolicyImpactResponse {
  current: Policy | null;
  diff: PolicyDiff;
  impact: PolicyImpact;
}

interface PolicySimulationResult {
  decision: "allow" | "deny";
  allow: boolean;
  wouldDeny: boolean;
  requiresApproval: boolean;
  approval?: { reason: string; ttlSeconds: number } | null;
  reason: string;
  strictReason: string;
  policyId: string;
  policyVersion: number;
  policyHash?: string | null;
  mode: string;
  resource: string;
  tool: string;
}

interface PolicyChange {
  id: string;
  environmentId: string;
  policyId: string;
  policyVersion: number;
  proposedPolicy: Policy;
  summary: {
    diff?: PolicyDiff;
    impact?: Pick<PolicyImpact, "totalActions" | "matched" | "unmatched" | "newlyGoverned" | "droppedFromScope" | "wouldBlockUncovered" | "mayAllowPreviouslyDenied" | "approvalGated">;
  };
  note: string | null;
  status: "pending" | "scheduled" | "approved" | "rejected" | "cancelled";
  requestedBy: { id: string; email: string; name: string | null } | null;
  decidedBy: { id: string; email: string; name: string | null } | null;
  decisionNote: string | null;
  activateAt: string | null;
  previousPolicy: Policy | null;
  createdAt: string;
  decidedAt: string | null;
}

const NEW_POLICY: Policy = {
  id: "refunds",
  version: 1,
  name: "Refunds under $500",
  mode: "enforce",
  grants: [
    {
      resource: "stripe:refunds.create",
      constraints: [{ type: "max_number", field: "amount", value: 500 }],
    },
  ],
  fail_open: false,
};

const MODES: Array<{ id: PolicyMode; label: string; note: string }> = [
  { id: "monitor", label: "Monitor", note: "Observe and mark would-deny; never block." },
  { id: "recommend", label: "Recommend", note: "Allow with an advisory reason; flag for review." },
  { id: "enforce", label: "Enforce", note: "Block violations before a credential is issued." },
];

const EFFECT_LABELS: Record<string, string> = {
  unchanged: "unchanged",
  newly_governed: "newly governed",
  dropped_from_scope: "dropped from scope",
  would_block_uncovered: "would block",
  may_allow_previously_denied: "may now allow",
};

function resourceForTool(tool: string): string {
  if (tool.includes(":")) return tool;
  const [provider, ...rest] = tool.split(".");
  return `${provider}:${rest.join(".")}`;
}

function matches(pattern: string, resource: string): boolean {
  return pattern === "*" || pattern === resource || (pattern.endsWith("*") && resource.startsWith(pattern.slice(0, -1)));
}

function constraintText(constraint: Constraint): string {
  switch (constraint.type) {
    case "max_number":
      return `${constraint.field} ≤ ${constraint.value}`;
    case "min_number":
      return `${constraint.field} ≥ ${constraint.value}`;
    case "allowlist":
      return `${constraint.field} in [${(constraint.values ?? []).join(", ")}]`;
    case "prefix":
      return `${constraint.field} starts with "${constraint.prefix}"`;
    case "required":
      return `${constraint.field} required`;
    default:
      return constraint.type;
  }
}

function parsePolicyDraft(draft: string): Policy | null {
  let value: unknown;
  try {
    value = JSON.parse(draft);
  } catch {
    return null;
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const policy = value as Record<string, unknown>;
  if (
    typeof policy.id !== "string" ||
    typeof policy.name !== "string" ||
    typeof policy.version !== "number" ||
    !Number.isFinite(policy.version) ||
    !Array.isArray(policy.grants)
  ) {
    return null;
  }
  if (
    policy.grants.some(
      (grant) =>
        !grant ||
        typeof grant !== "object" ||
        typeof (grant as Record<string, unknown>).resource !== "string",
    )
  ) {
    return null;
  }
  return policy as unknown as Policy;
}

export function PoliciesPage() {
  const { environmentId, me } = useWorkspace();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const [selected, setSelected] = useState<string | null>(null);
  const [draft, setDraft] = useState(JSON.stringify(NEW_POLICY, null, 2));
  const [notes, setNotes] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [changeNote, setChangeNote] = useState("");
  const [activateAt, setActivateAt] = useState("");
  const [fixtureName, setFixtureName] = useState("Refund threshold tests");
  const [fixtureDraft, setFixtureDraft] = useState(JSON.stringify({
    policy: NEW_POLICY,
    calls: [
      { tool: "stripe.refunds.create", args: { amount: 4200 }, expect: { decision: "allow", wouldDeny: true } },
      { tool: "stripe.refunds.create", args: { amount: 120 }, expect: { decision: "allow", wouldDeny: false } },
    ],
  }, null, 2));
  const [fixtureResults, setFixtureResults] = useState<Record<string, { passed: boolean; results: Array<Record<string, any>> }>>({});
  const [decisionNotes, setDecisionNotes] = useState<Record<string, string>>({});
  const [impactResult, setImpactResult] = useState<PolicyImpactResponse | null>(null);
  const [simTool, setSimTool] = useState("stripe.refunds.create");
  const [simArgs, setSimArgs] = useState('{\n  "amount": 4200,\n  "currency": "usd"\n}');
  const [simAgent, setSimAgent] = useState("billing-agent");
  const [simUser, setSimUser] = useState("user_42");
  const [simResult, setSimResult] = useState<PolicySimulationResult | null>(null);
  const [simError, setSimError] = useState<string | null>(null);

  const canApprove = me.role === "owner" || me.role === "admin";

  const policies = useQuery({
    queryKey: ["policies", environmentId],
    queryFn: () => api<{ items: Policy[] }>(`/v1/policies${environmentQuery(environmentId)}`),
    enabled: Boolean(environmentId),
  });
  const actions = useQuery({
    queryKey: ["actions", environmentId, "policies"],
    queryFn: () =>
      api<{ items: ActionSummary[] }>(
        `/v1/actions?limit=100${environmentId ? `&environmentId=${environmentId}` : ""}`,
      ),
    enabled: Boolean(environmentId),
  });
  const changes = useQuery({
    queryKey: ["policy-changes", environmentId],
    queryFn: () =>
      api<{ items: PolicyChange[] }>(`/v1/policy-changes${environmentQuery(environmentId)}`),
    enabled: Boolean(environmentId),
  });
  const drift = useQuery({
    queryKey: ["policy-drift", environmentId],
    queryFn: () =>
      api<{ items: Array<{ policyId: string; name: string; mode: string; version: number; totalActions: number; violations: number; violationRate: number; recentViolations: Array<{ actionId: string; tool: string; agentId: string; createdAt: string }> }> }>(
        `/v1/policy-drift${environmentQuery(environmentId)}`,
      ),
    enabled: Boolean(environmentId),
  });
  const fixtures = useQuery({
    queryKey: ["policy-fixtures", environmentId],
    queryFn: () =>
      api<{ items: Array<{ id: string; name: string; policyId: string; fixture: Record<string, unknown> }> }>(
        `/v1/policy-fixtures${environmentQuery(environmentId)}`,
      ),
    enabled: Boolean(environmentId),
  });

  // Switching environments must not leave the previous environment's policy selected:
  // saving it would write that policy into the newly selected environment.
  useEffect(() => {
    setSelected(null);
    setDraft(JSON.stringify(NEW_POLICY, null, 2));
    setNotes([]);
    setError(null);
    setNotice(null);
    setShowAdvanced(false);
    setChangeNote("");
    setActivateAt("");
    setFixtureResults({});
    setDecisionNotes({});
    setImpactResult(null);
    setSimResult(null);
    setSimError(null);
  }, [environmentId]);

  useEffect(() => {
    const wanted = searchParams.get("policy");
    if (wanted) {
      const found = policies.data?.items.find((policy) => policy.id === wanted);
      if (found && selected !== found.id) {
        setSelected(found.id);
        setDraft(JSON.stringify(found, null, 2));
        setNotes([]);
        setSearchParams({}, { replace: true });
      }
      if (found) return;
      if (policies.data) setSearchParams({}, { replace: true });
    }
    if (selected) return;
    const first = policies.data?.items[0];
    if (first) {
      setSelected(first.id);
      setDraft(JSON.stringify(first, null, 2));
    }
  }, [policies.data, searchParams, selected, setSearchParams]);

  const parsed = useMemo<Policy | null>(() => parsePolicyDraft(draft), [draft]);
  const savedPolicy = policies.data?.items.find((policy) => policy.id === selected) ?? null;
  const dirty = parsed ? (!savedPolicy || JSON.stringify(parsed) !== JSON.stringify(savedPolicy)) : false;

  const save = useMutation({
    mutationFn: async (body: string) => {
      const policy = JSON.parse(body) as Policy;
      return api(`/v1/policies/${encodeURIComponent(policy.id)}${environmentQuery(environmentId)}`, {
        method: "PUT",
        body: JSON.stringify(policy),
      });
    },
    onSuccess: async () => {
      setError(null);
      setNotice("Policy saved.");
      await queryClient.invalidateQueries({ queryKey: ["policies"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const remove = useMutation({
    mutationFn: (id: string) => api(`/v1/policies/${encodeURIComponent(id)}${environmentQuery(environmentId)}`, { method: "DELETE" }),
    onSuccess: async () => {
      setSelected(null);
      setDraft(JSON.stringify(NEW_POLICY, null, 2));
      setNotice("Policy deleted.");
      await queryClient.invalidateQueries({ queryKey: ["policies"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const propose = useMutation({
    mutationFn: () => api<{ policy: Policy; notes?: string[] }>(`/v1/policies/propose${environmentQuery(environmentId)}`),
    onSuccess: (data) => {
      setSelected(data.policy.id);
      setDraft(JSON.stringify(data.policy, null, 2));
      setNotes(data.notes ?? []);
      setError(null);
      setImpactResult(null);
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const impactPreview = useMutation({
    mutationFn: (policy: Policy) =>
      api<PolicyImpactResponse>(`/v1/policies/impact${environmentQuery(environmentId)}`, {
        method: "POST",
        body: JSON.stringify({ policy }),
      }),
    onSuccess: (data) => {
      setError(null);
      setImpactResult(data);
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const simulate = useMutation({
    mutationFn: async () => {
      if (!parsed) throw new Error("The policy JSON is invalid.");
      let args: unknown;
      try {
        args = simArgs.trim() ? JSON.parse(simArgs) : {};
      } catch {
        throw new Error("Sample arguments must be valid JSON.");
      }
      const result = await api<{ results: PolicySimulationResult[] }>(
        `/v1/policies/simulate${environmentQuery(environmentId)}`,
        {
          method: "POST",
          body: JSON.stringify({
            policy: parsed,
            calls: [
              {
                tool: simTool,
                args,
                agentId: simAgent || undefined,
                userId: simUser || undefined,
              },
            ],
          }),
        },
      );
      return result.results[0] ?? null;
    },
    onSuccess: (data) => {
      setSimError(null);
      setSimResult(data);
    },
    onError: (err) => {
      setSimResult(null);
      setSimError(err instanceof Error ? err.message : String(err));
    },
  });

  const requestChange = useMutation({
    mutationFn: async () => {
      if (!parsed) throw new Error("The policy JSON is invalid.");
      return api<PolicyChange>(`/v1/policy-changes${environmentQuery(environmentId)}`, {
        method: "POST",
        body: JSON.stringify({
          policy: parsed,
          note: changeNote.trim() || undefined,
          activateAt: activateAt ? new Date(activateAt).toISOString() : undefined,
        }),
      });
    },
    onSuccess: async () => {
      setError(null);
      setChangeNote("");
      setActivateAt("");
      setNotice("Change requested. A different owner or admin must approve it before it is applied.");
      await queryClient.invalidateQueries({ queryKey: ["policy-changes"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const decideChange = useMutation({
    mutationFn: async ({ id, action }: { id: string; action: "approve" | "reject" | "cancel" }) =>
      api<PolicyChange>(`/v1/policy-changes/${encodeURIComponent(id)}/${action}${environmentQuery(environmentId)}`, {
        method: "POST",
        body: JSON.stringify({ note: decisionNotes[id]?.trim() || undefined }),
      }),
    onSuccess: async (data) => {
      setError(null);
      setNotice(
        data.status === "approved"
          ? "Policy change approved and applied."
          : data.status === "rejected"
            ? "Policy change rejected."
            : "Policy change cancelled.",
      );
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["policy-changes"] }),
        queryClient.invalidateQueries({ queryKey: ["policies"] }),
      ]);
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const rollback = useMutation({
    mutationFn: () =>
      api(`/v1/policies/${encodeURIComponent(selected ?? "")}/rollback${environmentQuery(environmentId)}`, {
        method: "POST",
        body: "{}",
      }),
    onSuccess: async () => {
      setError(null);
      setNotice("Policy rolled back to the previous approved version.");
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["policies"] }),
        queryClient.invalidateQueries({ queryKey: ["policy-changes"] }),
      ]);
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const saveFixture = useMutation({
    mutationFn: async () => {
      if (!parsed) throw new Error("Policy JSON is invalid.");
      let fixture: Record<string, unknown>;
      try {
        fixture = JSON.parse(fixtureDraft) as Record<string, unknown>;
      } catch {
        throw new Error("Fixture must be valid JSON.");
      }
      return api(`/v1/policy-fixtures${environmentQuery(environmentId)}`, {
        method: "POST",
        body: JSON.stringify({ name: fixtureName, policyId: parsed.id, fixture }),
      });
    },
    onSuccess: async () => {
      setError(null);
      setNotice("Policy test fixture saved.");
      await queryClient.invalidateQueries({ queryKey: ["policy-fixtures"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const runFixture = useMutation({
    mutationFn: (id: string) =>
      api<{ passed: boolean; results: Array<Record<string, any>> }>(
        `/v1/policy-fixtures/${encodeURIComponent(id)}/run${environmentQuery(environmentId)}`,
        { method: "POST", body: "{}" },
      ),
    onSuccess: (data, id) => {
      setError(null);
      setFixtureResults((current) => ({ ...current, [id]: data }));
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const deleteFixture = useMutation({
    mutationFn: (id: string) =>
      api(`/v1/policy-fixtures/${encodeURIComponent(id)}${environmentQuery(environmentId)}`, { method: "DELETE" }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["policy-fixtures"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  function selectPolicy(policy: Policy) {
    setSelected(policy.id);
    setDraft(JSON.stringify(policy, null, 2));
    setNotes([]);
    setImpactResult(null);
    setSimResult(null);
    setSimError(null);
    setError(null);
    setNotice(null);
  }

  function setMode(mode: PolicyMode) {
    if (!parsed) return;
    if ((parsed.mode ?? "enforce") === mode) return;
    const next = { ...parsed, mode, version: Number(parsed.version) + 1 };
    setDraft(JSON.stringify(next, null, 2));
    setImpactResult(null);
  }

  const mode = parsed?.mode ?? "enforce";
  const recent = actions.data?.items ?? [];
  const coverage = parsed
    ? recent.filter((action) =>
        parsed.grants.some((grant) => matches(grant.resource, resourceForTool(action.tool))),
      ).length
    : 0;
  const pendingChanges = (changes.data?.items ?? []).filter((change) => change.status === "pending");
  const recentChanges = (changes.data?.items ?? []).filter((change) => change.status !== "pending").slice(0, 5);

  return (
    <>
      <PageHeader
        title="Policies"
        subtitle="Write intent, prove it against traffic, then tighten the boundary."
        actions={
          <>
            <Button onClick={() => propose.mutate()} disabled={propose.isPending || !environmentId}>
              {propose.isPending ? "Proposing…" : "Propose from traffic"}
            </Button>
            {selected ? (
              <Button
                variant="primary"
                onClick={() => requestChange.mutate()}
                disabled={requestChange.isPending || !environmentId || !parsed || !dirty || !canApprove}
              >
                {requestChange.isPending ? "Requesting…" : "Request change"}
              </Button>
            ) : (
              <Button
                variant="primary"
                onClick={() => save.mutate(draft)}
                disabled={save.isPending || !environmentId || !parsed}
              >
                {save.isPending ? "Saving…" : "Save policy"}
              </Button>
            )}
          </>
        }
      />
      <ErrorBanner message={error} />
      {notice ? <div className="tf-notice ok" role="status"><span>{notice}</span></div> : null}

      <div className="tf-grid" style={{ gridTemplateColumns: "280px 1fr", alignItems: "start" }}>
        <Card>
          <div className="tf-actions" style={{ justifyContent: "space-between", marginBottom: 8 }}>
            <h2 style={{ margin: 0, fontSize: 18 }}>Policies</h2>
            <Button
              variant="ghost"
              onClick={() => {
                setSelected(null);
                setDraft(JSON.stringify({ ...NEW_POLICY, id: `policy-${Date.now()}` }, null, 2));
                setImpactResult(null);
                setSimResult(null);
                setNotice(null);
              }}
            >
              New
            </Button>
          </div>
          <div className="tf-list">
            {policies.data?.items.length ? (
              policies.data.items.map((policy) => (
                <button
                  key={policy.id}
                  className={`tf-policy-item ${selected === policy.id ? "active" : ""}`}
                  onClick={() => selectPolicy(policy)}
                >
                  <div>
                    <strong>{policy.name}</strong>
                    <div className="tf-muted">{policy.id} · v{policy.version}</div>
                  </div>
                  <Badge tone={(policy.mode ?? "enforce") === "enforce" ? "ok" : "warn"}>
                    {policy.mode ?? "enforce"}
                  </Badge>
                </button>
              ))
            ) : (
              <p className="tf-muted">No policies yet. Create one or propose from traffic.</p>
            )}
          </div>
          {pendingChanges.length ? (
            <p className="tf-muted" style={{ margin: "12px 0 0", fontSize: 11 }}>
              {pendingChanges.length} pending change{pendingChanges.length === 1 ? "" : "s"} awaiting approval.
            </p>
          ) : null}
        </Card>

        <div className="tf-grid" style={{ gap: 16 }}>
          {parsed ? (
            <>
              <Card>
                <div className="tf-actions" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
                  <div>
                    <div className="tf-kpi-label">Trust ladder</div>
                    <h2 style={{ margin: "5px 0 4px", fontSize: 22 }}>{parsed.name}</h2>
                    <p className="tf-muted" style={{ margin: 0 }}>
                      {MODES.find((item) => item.id === mode)?.note}
                    </p>
                  </div>
                  <Badge tone={mode === "enforce" ? "ok" : "warn"}>{mode}</Badge>
                </div>
                <div className="tf-ladder">
                  {MODES.map((item, index) => (
                    <button
                      key={item.id}
                      className={`tf-ladder-step ${mode === item.id ? "active" : ""}`}
                      onClick={() => setMode(item.id)}
                      disabled={save.isPending}
                    >
                      <span className="tf-ladder-number">{index + 1}</span>
                      <span>
                        <strong>{item.label}</strong>
                        <small>{item.note}</small>
                      </span>
                    </button>
                  ))}
                </div>
                <p className="tf-muted" style={{ margin: "12px 0 0", fontSize: 11 }}>
                  Changing the posture creates a new immutable policy version. Shadow modes evaluate against real
                  traffic but do not block. Existing policy changes are applied only after a second owner/admin approves.
                </p>
                {selected && !canApprove ? (
                  <p className="tf-muted" style={{ margin: "8px 0 0", fontSize: 11 }}>
                    Only owners and admins can request policy changes.
                  </p>
                ) : null}
              </Card>

              <div className="tf-grid tf-grid-3">
                <Card>
                  <div className="tf-kpi-label">Governed actions</div>
                  <div className="tf-kpi" style={{ marginTop: 7 }}>{coverage}</div>
                  <div className="tf-muted">of {recent.length} recent actions</div>
                </Card>
                <Card>
                  <div className="tf-kpi-label">Rules</div>
                  <div className="tf-kpi" style={{ marginTop: 7 }}>{parsed.grants.length}</div>
                  <div className="tf-muted">resource grants</div>
                </Card>
                <Card>
                  <div className="tf-kpi-label">Version</div>
                  <div className="tf-kpi" style={{ marginTop: 7 }}>v{parsed.version}</div>
                  <div className="tf-muted">immutable history</div>
                </Card>
              </div>

              <Card>
                <div className="tf-actions" style={{ justifyContent: "space-between", marginBottom: 12 }}>
                  <h2 style={{ margin: 0, fontSize: 18 }}>Rules</h2>
                  <Button variant="ghost" onClick={() => setShowAdvanced((value) => !value)}>
                    {showAdvanced ? "Hide JSON" : "Advanced JSON"}
                  </Button>
                </div>
                <div className="tf-rule-list">
                  {parsed.grants.map((grant, index) => (
                    <div className="tf-rule" key={`${grant.resource}-${index}`}>
                      <div>
                        <span className="tf-rule-resource">{grant.resource}</span>
                        {grant.condition ? <span className="tf-muted"> · CEL: {grant.condition}</span> : null}
                        {grant.requiresApproval ? (
                          <span className="tf-badge warn">
                            requires human approval
                            {grant.approvalTtlSeconds ? ` · ${grant.approvalTtlSeconds}s` : ""}
                          </span>
                        ) : null}
                      </div>
                      <div className="tf-rule-constraints">
                        {grant.constraints?.length
                          ? grant.constraints.map((constraint, constraintIndex) => (
                              <span className="tf-rule-chip" key={constraintIndex}>{constraintText(constraint)}</span>
                            ))
                          : <span className="tf-muted">No constraints</span>}
                      </div>
                    </div>
                  ))}
                </div>
                {showAdvanced ? (
                  <textarea
                    className="tf-textarea"
                    aria-label="Policy JSON"
                    style={{ marginTop: 14 }}
                    value={draft}
                    onChange={(event) => {
                      setDraft(event.target.value);
                      setImpactResult(null);
                    }}
                    spellCheck={false}
                  />
                ) : null}
              </Card>

              <div className="tf-grid tf-grid-3" style={{ alignItems: "start" }}>
                <Card className="tf-framework-card">
                  <div className="tf-kpi-label">Impact preview</div>
                  <h2 style={{ margin: "4px 0 4px", fontSize: 17 }}>Recent traffic</h2>
                  <p className="tf-muted" style={{ margin: 0, fontSize: 12 }}>
                    Compare resource coverage against recent actions before requesting approval.
                  </p>
                  <Button
                    onClick={() => impactPreview.mutate(parsed)}
                    disabled={impactPreview.isPending || !environmentId}
                  >
                    {impactPreview.isPending ? "Previewing…" : "Preview impact"}
                  </Button>
                  {impactResult ? (
                    <div style={{ display: "grid", gap: 8 }}>
                      <div className="tf-proof-rows">
                        <div className="tf-proof-row"><span>Matched actions</span><strong>{impactResult.impact.matched}/{impactResult.impact.totalActions}</strong></div>
                        <div className="tf-proof-row"><span>Newly governed</span><strong>{impactResult.impact.newlyGoverned}</strong></div>
                        <div className="tf-proof-row"><span>Dropped from scope</span><strong>{impactResult.impact.droppedFromScope}</strong></div>
                        <div className="tf-proof-row"><span>Would block (uncovered)</span><strong>{impactResult.impact.wouldBlockUncovered}</strong></div>
                        <div className="tf-proof-row"><span>May now allow</span><strong>{impactResult.impact.mayAllowPreviouslyDenied}</strong></div>
                        <div className="tf-proof-row"><span>Approval gated</span><strong>{impactResult.impact.approvalGated}</strong></div>
                      </div>
                      <div className="tf-muted" style={{ fontSize: 11 }}>
                        Diff: +{impactResult.diff.grantsAdded} added · −{impactResult.diff.grantsRemoved} removed · ~{impactResult.diff.grantsModified} modified
                        {impactResult.diff.modeBefore !== impactResult.diff.modeAfter
                          ? ` · mode ${impactResult.diff.modeBefore ?? "new"} → ${impactResult.diff.modeAfter}`
                          : ""}
                      </div>
                      {impactResult.impact.sample.length ? (
                        <div className="tf-list">
                          {impactResult.impact.sample.slice(0, 6).map((item) => (
                            <div className="tf-list-row" key={item.actionId} style={{ padding: "7px 0" }}>
                              <div style={{ minWidth: 0 }}>
                                <div className="tf-mono" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{item.tool}</div>
                                <div className="tf-muted" style={{ fontSize: 11 }}>{item.agentId} · {item.decision}</div>
                              </div>
                              <Badge tone={item.effect === "would_block_uncovered" ? "bad" : item.effect === "unchanged" ? "muted" : "warn"}>
                                {EFFECT_LABELS[item.effect] ?? item.effect}
                              </Badge>
                            </div>
                          ))}
                        </div>
                      ) : null}
                      <p className="tf-muted" style={{ margin: 0, fontSize: 11 }}>{impactResult.impact.note}</p>
                    </div>
                  ) : null}
                </Card>

                <Card className="tf-framework-card">
                  <div className="tf-kpi-label">Policy simulator</div>
                  <h2 style={{ margin: "4px 0 4px", fontSize: 17 }}>Test a sample call</h2>
                  <p className="tf-muted" style={{ margin: 0, fontSize: 12 }}>
                    Evaluate constraints and CEL conditions exactly as the broker would.
                  </p>
                  <label className="tf-field">Tool
                    <input className="tf-input" value={simTool} onChange={(event) => setSimTool(event.target.value)} />
                  </label>
                  <label className="tf-field">Arguments (JSON)
                    <textarea
                      className="tf-textarea"
                      style={{ minHeight: 84 }}
                      value={simArgs}
                      onChange={(event) => setSimArgs(event.target.value)}
                      spellCheck={false}
                    />
                  </label>
                  <div className="tf-form-grid">
                    <label className="tf-field">Agent
                      <input className="tf-input" value={simAgent} onChange={(event) => setSimAgent(event.target.value)} />
                    </label>
                    <label className="tf-field">User
                      <input className="tf-input" value={simUser} onChange={(event) => setSimUser(event.target.value)} />
                    </label>
                  </div>
                  <Button
                    variant="primary"
                    onClick={() => simulate.mutate()}
                    disabled={simulate.isPending || !environmentId || !parsed}
                  >
                    {simulate.isPending ? "Simulating…" : "Run simulation"}
                  </Button>
                  {simError ? <div className="tf-error" role="alert">{simError}</div> : null}
                  {simResult ? (
                    <div className="tf-quickstart-result">
                      <div className="tf-actions" style={{ marginBottom: 6 }}>
                        <Badge tone={simResult.allow ? "ok" : "bad"}>{simResult.decision}</Badge>
                        {simResult.wouldDeny ? <Badge tone="bad">would deny under enforce</Badge> : null}
                        {simResult.requiresApproval ? <Badge tone="warn">approval required</Badge> : null}
                      </div>
                      <p style={{ margin: "0 0 4px" }}><strong>{simResult.reason}</strong></p>
                      {simResult.strictReason !== simResult.reason ? (
                        <p className="tf-muted" style={{ margin: "0 0 4px", fontSize: 11 }}>Enforce-mode result: {simResult.strictReason}</p>
                      ) : null}
                      <div className="tf-mono tf-muted" style={{ fontSize: 10 }}>
                        {simResult.resource} · policy v{simResult.policyVersion} · mode {simResult.mode}
                      </div>
                    </div>
                  ) : null}
                </Card>

                <Card className="tf-framework-card">
                  <div className="tf-kpi-label">Change approval</div>
                  <h2 style={{ margin: "4px 0 4px", fontSize: 17 }}>Requested change</h2>
                  <p className="tf-muted" style={{ margin: 0, fontSize: 12 }}>
                    {selected
                      ? "Existing policy edits are queued for a second owner/admin before the broker is updated."
                      : "New policies can be saved directly. Edit an existing policy to use change approval."}
                  </p>
                  {selected ? (
                    <>
                      <label className="tf-field">Note for approver
                        <textarea
                          className="tf-textarea"
                          style={{ minHeight: 64 }}
                          value={changeNote}
                          onChange={(event) => setChangeNote(event.target.value)}
                          placeholder="Why is this change needed?"
                        />
                      </label>
                      <label className="tf-field">Activate at (optional)
                        <input
                          className="tf-input"
                          type="datetime-local"
                          value={activateAt}
                          onChange={(event) => setActivateAt(event.target.value)}
                        />
                      </label>
                      <Button
                        variant="primary"
                        onClick={() => requestChange.mutate()}
                        disabled={requestChange.isPending || !dirty || !canApprove}
                      >
                        {requestChange.isPending ? "Requesting…" : dirty ? "Request change" : "No changes to request"}
                      </Button>
                    </>
                  ) : (
                    <Badge tone="muted">new policy</Badge>
                  )}
                </Card>
              </div>

              <div className="tf-grid" style={{ gridTemplateColumns: "1fr 1fr", alignItems: "start" }}>
                <Card>
                  <div className="tf-kpi-label">Shadow mode drift</div>
                  <h2 style={{ margin: "4px 0 4px", fontSize: 17 }}>Advisory violations on live traffic</h2>
                  <p className="tf-muted" style={{ margin: 0, fontSize: 12 }}>
                    Monitor/recommend policies allow calls with an advisory reason. These counts show
                    what would be blocked if the policy were switched to enforce.
                  </p>
                  {drift.data?.items.length ? (
                    <div className="tf-list" style={{ marginTop: 10 }}>
                      {drift.data.items.map((item) => (
                        <div className="tf-list-row" key={item.policyId}>
                          <div style={{ minWidth: 0 }}>
                            <strong>{item.name}</strong>
                            <div className="tf-muted" style={{ fontSize: 11 }}>
                              {item.mode} · v{item.version} · {item.violations}/{item.totalActions} advisory violations ({Math.round(item.violationRate * 100)}%)
                            </div>
                            {item.recentViolations.slice(0, 3).map((violation) => (
                              <div className="tf-mono tf-muted" key={violation.actionId} style={{ fontSize: 10 }}>
                                {violation.tool} · {violation.agentId}
                              </div>
                            ))}
                          </div>
                          <Badge tone={item.violations ? "warn" : "ok"}>{item.violations ? "drift" : "clean"}</Badge>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="tf-muted" style={{ margin: "10px 0 0", fontSize: 12 }}>No shadow-mode policies with recent traffic.</p>
                  )}
                </Card>

                <Card>
                  <div className="tf-kpi-label">Policy tests</div>
                  <h2 style={{ margin: "4px 0 4px", fontSize: 17 }}>Fixtures &amp; regression checks</h2>
                  <p className="tf-muted" style={{ margin: 0, fontSize: 12 }}>
                    Save a fixture of sample calls with expected decisions. Run it after every edit.
                  </p>
                  <label className="tf-field" style={{ marginTop: 10 }}>Fixture name
                    <input className="tf-input" value={fixtureName} onChange={(event) => setFixtureName(event.target.value)} />
                  </label>
                  <label className="tf-field">Fixture JSON
                    <textarea
                      className="tf-textarea"
                      style={{ minHeight: 120 }}
                      value={fixtureDraft}
                      onChange={(event) => setFixtureDraft(event.target.value)}
                      spellCheck={false}
                    />
                  </label>
                  <div className="tf-actions" style={{ marginTop: 8 }}>
                    <Button onClick={() => saveFixture.mutate()} disabled={saveFixture.isPending || !parsed}>
                      {saveFixture.isPending ? "Saving…" : "Save fixture"}
                    </Button>
                  </div>
                  {fixtures.data?.items.length ? (
                    <div className="tf-list" style={{ marginTop: 10 }}>
                      {fixtures.data.items.map((fixture) => {
                        const result = fixtureResults[fixture.id];
                        return (
                          <div className="tf-review-item" key={fixture.id}>
                            <div className="tf-review-main">
                              <div className="tf-review-title">
                                <strong>{fixture.name}</strong>
                                <span className="tf-mono tf-muted" style={{ fontSize: 10 }}>{fixture.policyId}</span>
                                {result ? <Badge tone={result.passed ? "ok" : "bad"}>{result.passed ? "passed" : "failed"}</Badge> : null}
                              </div>
                              {result?.results.some((item) => !item.passed) ? (
                                <div className="tf-muted" style={{ fontSize: 11 }}>
                                  {result.results.filter((item) => !item.passed).map((item, index) => (
                                    <div key={index}>{String(item.tool)}: {(item.failures ?? []).join("; ")}</div>
                                  ))}
                                </div>
                              ) : null}
                            </div>
                            <div className="tf-review-actions">
                              <Button variant="ghost" onClick={() => runFixture.mutate(fixture.id)} disabled={runFixture.isPending}>Run</Button>
                              <Button variant="danger" onClick={() => deleteFixture.mutate(fixture.id)} disabled={deleteFixture.isPending}>Delete</Button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : null}
                </Card>
              </div>

              {notes.length ? (
                <Card>
                  <h2 style={{ margin: 0, fontSize: 18 }}>Proposal notes</h2>
                  <ul className="tf-muted" style={{ margin: "10px 0 0", paddingLeft: 18 }}>
                    {notes.map((note, index) => <li key={index}>{note}</li>)}
                  </ul>
                </Card>
              ) : null}

              {pendingChanges.length || recentChanges.length ? (
                <Card>
                  <div className="tf-actions" style={{ justifyContent: "space-between", marginBottom: 10 }}>
                    <div>
                      <h2 style={{ margin: 0, fontSize: 18 }}>Change approvals</h2>
                      <p className="tf-muted" style={{ margin: "3px 0 0" }}>Pending requests need a different owner or admin to approve.</p>
                    </div>
                    <div className="tf-actions">
                      {selected && (changes.data?.items ?? []).some((change) => change.status === "approved" && change.policyId === selected && change.previousPolicy) ? (
                        <Button variant="danger" onClick={() => rollback.mutate()} disabled={rollback.isPending}>
                          {rollback.isPending ? "Rolling back…" : "Rollback previous version"}
                        </Button>
                      ) : null}
                      <Badge tone={pendingChanges.length ? "warn" : "muted"}>{pendingChanges.length} pending</Badge>
                    </div>
                  </div>
                  <div className="tf-review-list">
                    {[...pendingChanges, ...recentChanges].map((change) => {
                      const ownRequest = change.requestedBy?.id === me.user.id;
                      const pending = change.status === "pending";
                      return (
                        <div className="tf-review-item tf-approval-item" key={change.id}>
                          <div className="tf-review-main">
                            <div className="tf-review-title">
                              <strong>{change.proposedPolicy.name}</strong>
                              <Badge tone={change.status === "approved" ? "ok" : change.status === "rejected" ? "bad" : change.status === "cancelled" ? "muted" : "warn"}>
                                {change.status}
                              </Badge>
                            </div>
                            <div className="tf-muted tf-mono" style={{ fontSize: 11 }}>
                              {change.policyId} · v{change.policyVersion} · requested by {change.requestedBy?.email ?? "unknown"} · {formatDate(change.createdAt)}
                            </div>
                            {change.note ? <div className="tf-review-reason">{change.note}</div> : null}
                            {change.activateAt ? <div className="tf-muted" style={{ fontSize: 11 }}>Scheduled activation: {formatDate(change.activateAt)}</div> : null}
                            {change.summary?.impact ? (
                              <div className="tf-muted" style={{ fontSize: 11 }}>
                                Impact: {change.summary.impact.matched}/{change.summary.impact.totalActions} matched · {change.summary.impact.newlyGoverned} newly governed · {change.summary.impact.wouldBlockUncovered} would block
                              </div>
                            ) : null}
                            {change.decidedBy ? (
                              <div className="tf-muted" style={{ fontSize: 11 }}>
                                {change.status} by {change.decidedBy.email} · {formatDate(change.decidedAt)}
                                {change.decisionNote ? ` · ${change.decisionNote}` : ""}
                              </div>
                            ) : null}
                          </div>
                          {pending ? (
                            <div className="tf-review-actions tf-approval-actions">
                              <input
                                className="tf-input"
                                placeholder="Decision note (optional)"
                                aria-label={`Decision note for ${change.policyId}`}
                                value={decisionNotes[change.id] ?? ""}
                                onChange={(event) => setDecisionNotes((current) => ({ ...current, [change.id]: event.target.value }))}
                              />
                              {ownRequest ? (
                                <span className="tf-muted" style={{ fontSize: 11 }}>Awaiting another owner or admin</span>
                              ) : (
                                <>
                                  <Button
                                    variant="primary"
                                    onClick={() => decideChange.mutate({ id: change.id, action: "approve" })}
                                    disabled={decideChange.isPending || !canApprove}
                                  >
                                    Approve &amp; apply
                                  </Button>
                                  <Button
                                    variant="danger"
                                    onClick={() => decideChange.mutate({ id: change.id, action: "reject" })}
                                    disabled={decideChange.isPending || !canApprove}
                                  >
                                    Reject
                                  </Button>
                                </>
                              )}
                              {ownRequest ? (
                                <Button
                                  variant="ghost"
                                  onClick={() => decideChange.mutate({ id: change.id, action: "cancel" })}
                                  disabled={decideChange.isPending}
                                >
                                  Cancel request
                                </Button>
                              ) : null}
                            </div>
                          ) : null}
                        </div>
                      );
                    })}
                  </div>
                </Card>
              ) : null}

              <div className="tf-actions" style={{ justifyContent: "flex-end" }}>
                {selected ? (
                  <Button variant="danger" onClick={() => remove.mutate(selected)} disabled={remove.isPending}>
                    Delete policy
                  </Button>
                ) : null}
              </div>
            </>
          ) : (
            <Card>
              <p className="tf-muted">The policy JSON is invalid. Open the advanced editor and fix the document.</p>
            </Card>
          )}
        </div>
      </div>
    </>
  );
}
