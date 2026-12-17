import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";

import { useWorkspace } from "../App";
import { ApiError, api, decideApproval, environmentQuery, listApprovals, type ApprovalHold, type ApprovalStatus } from "../api";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  ErrorState,
  PageHeader,
  Skeleton,
  formatDate,
  shortHash,
} from "@tessera/ui";

type Filter = ApprovalStatus | "all";

interface ApprovalSettings {
  enabled: boolean;
  reminderMinutes: number;
  escalateMinutes: number;
  notifyOnRequest: boolean;
  escalationRecipients: string[];
  approvalQuorum: number;
  slackWebhookConfigured: boolean;
  teamsWebhookConfigured: boolean;
  riskStepUpEnabled: boolean;
  stepUpRiskLevel: "medium" | "high" | "critical";
  stepUpAmountThreshold: number | null;
  stepUpNewTool: boolean;
  stepUpVelocityThreshold: number | null;
}

interface ApprovalEvent {
  id: string;
  environmentId: string;
  actionId: string;
  level: "requested" | "reminder" | "escalated";
  recipients: string[];
  channels: string[];
  createdAt: string;
}

const FILTERS: Array<{ id: Filter; label: string }> = [
  { id: "pending", label: "Pending" },
  { id: "approved", label: "Approved" },
  { id: "rejected", label: "Rejected" },
  { id: "expired", label: "Expired" },
  { id: "all", label: "All" },
];

/**
 * Approval queue. This is a real gate, not a review trail: a held action has no receipt and no
 * credential, so approving is what releases the grant, and rejecting or letting it expire is a
 * signed denial.
 */
export function ApprovalsPage() {
  const { environmentId, me } = useWorkspace();
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const highlightedHold = searchParams.get("hold");
  const [filter, setFilter] = useState<Filter>("pending");
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [settingsDraft, setSettingsDraft] = useState<ApprovalSettings>({
    enabled: true,
    reminderMinutes: 3,
    escalateMinutes: 7,
    notifyOnRequest: true,
    escalationRecipients: [],
    approvalQuorum: 1,
    slackWebhookConfigured: false,
    teamsWebhookConfigured: false,
    riskStepUpEnabled: false,
    stepUpRiskLevel: "high",
    stepUpAmountThreshold: null,
    stepUpNewTool: false,
    stepUpVelocityThreshold: null,
  });
  const [recipientText, setRecipientText] = useState("");
  const [slackWebhookText, setSlackWebhookText] = useState("");
  const [teamsWebhookText, setTeamsWebhookText] = useState("");
  const [slackClear, setSlackClear] = useState(false);
  const [teamsClear, setTeamsClear] = useState(false);
  const canDecide = me.role === "owner" || me.role === "admin";

  const approvals = useQuery({
    queryKey: ["approvals", filter, environmentId],
    queryFn: () => listApprovals(filter, environmentId),
    // A hold expires on its own: keep the countdown honest without a manual refresh.
    refetchInterval: filter === "pending" ? 30_000 : false,
  });

  const decide = useMutation({
    mutationFn: ({
      actionId,
      decision,
    }: {
      actionId: string;
      decision: "approve" | "reject";
    }) =>
      decideApproval(actionId, decision, {
        note: notes[actionId]?.trim() || undefined,
        environmentId,
      }),
    onSuccess: async (result, variables) => {
      setError(null);
      if (result?.status === "pending_quorum") {
        setNotice(`Approval recorded (${result.approvals}/${result.required}). Another approver is required before release.`);
      }
      setNotes((current) => {
        const next = { ...current };
        delete next[variables.actionId];
        return next;
      });
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["approvals"] }),
        queryClient.invalidateQueries({ queryKey: ["actions"] }),
        queryClient.invalidateQueries({ queryKey: ["action"] }),
        queryClient.invalidateQueries({ queryKey: ["analytics"] }),
        queryClient.invalidateQueries({ queryKey: ["overview"] }),
      ]);
    },
    onError: (err) => {
      setError(
        err instanceof ApiError && err.status === 409
          ? `${err.message} Refresh the queue: another approver may have decided it, or the window closed.`
          : err instanceof Error
            ? err.message
            : String(err),
      );
      void queryClient.invalidateQueries({ queryKey: ["approvals"] });
    },
  });

  const settings = useQuery({
    queryKey: ["approval-settings", environmentId],
    queryFn: () => api<ApprovalSettings>(`/v1/approval-settings${environmentQuery(environmentId)}`),
    enabled: Boolean(environmentId),
  });
  const events = useQuery({
    queryKey: ["approval-events", environmentId],
    queryFn: () =>
      api<{ items: ApprovalEvent[] }>(`/v1/approval-events${environmentQuery(environmentId)}`),
    enabled: Boolean(environmentId),
    refetchInterval: filter === "pending" ? 30_000 : false,
  });

  useEffect(() => {
    if (!settings.data) return;
    const data = settings.data as Partial<ApprovalSettings>;
    const recipients = Array.isArray(data.escalationRecipients) ? data.escalationRecipients : [];
    setSettingsDraft({
      enabled: data.enabled !== false,
      reminderMinutes: Number(data.reminderMinutes) || 3,
      escalateMinutes: Number(data.escalateMinutes) || 7,
      notifyOnRequest: data.notifyOnRequest !== false,
      escalationRecipients: recipients,
      approvalQuorum: Number(data.approvalQuorum) || 1,
      slackWebhookConfigured: Boolean(data.slackWebhookConfigured),
      teamsWebhookConfigured: Boolean(data.teamsWebhookConfigured),
      riskStepUpEnabled: Boolean(data.riskStepUpEnabled),
      stepUpRiskLevel: data.stepUpRiskLevel ?? "high",
      stepUpAmountThreshold:
        data.stepUpAmountThreshold === null || data.stepUpAmountThreshold === undefined
          ? null
          : Number(data.stepUpAmountThreshold),
      stepUpNewTool: Boolean(data.stepUpNewTool),
      stepUpVelocityThreshold:
        data.stepUpVelocityThreshold === null || data.stepUpVelocityThreshold === undefined
          ? null
          : Number(data.stepUpVelocityThreshold),
    });
    setRecipientText(recipients.join(", "));
    setSlackWebhookText("");
    setTeamsWebhookText("");
    setSlackClear(false);
    setTeamsClear(false);
  }, [settings.data]);

  const saveSettings = useMutation({
    mutationFn: (next: ApprovalSettings) =>
      api<ApprovalSettings>(`/v1/approval-settings${environmentQuery(environmentId)}`, {
        method: "PUT",
        body: JSON.stringify({
          ...next,
          ...(slackClear
            ? { slackWebhookUrl: "" }
            : slackWebhookText.trim()
              ? { slackWebhookUrl: slackWebhookText.trim() }
              : {}),
          ...(teamsClear
            ? { teamsWebhookUrl: "" }
            : teamsWebhookText.trim()
              ? { teamsWebhookUrl: teamsWebhookText.trim() }
              : {}),
        }),
      }),
    onSuccess: async () => {
      setError(null);
      setNotice("Approval escalation settings saved.");
      await queryClient.invalidateQueries({ queryKey: ["approval-settings"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const runEscalation = useMutation({
    mutationFn: () =>
      api<{ created: ApprovalEvent[]; checked: number }>(
        `/v1/approvals/run-escalation${environmentQuery(environmentId)}`,
        { method: "POST", body: "{}" },
      ),
    onSuccess: async (result) => {
      setError(null);
      setNotice(`Escalation check complete: ${result.created.length} new notification${result.created.length === 1 ? "" : "s"}.`);
      await queryClient.invalidateQueries({ queryKey: ["approval-events"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const pendingCount = useMemo(
    () => (approvals.data?.items ?? []).filter((hold) => hold.status === "pending").length,
    [approvals.data],
  );
  const eventItems: ApprovalEvent[] = (events.data?.items ?? [])
    .filter(
      (event) =>
        event &&
        typeof event === "object" &&
        typeof (event as ApprovalEvent).actionId === "string" &&
        typeof (event as ApprovalEvent).level === "string",
    )
    .map((event) => ({
      ...(event as ApprovalEvent),
      recipients: Array.isArray((event as ApprovalEvent).recipients)
        ? (event as ApprovalEvent).recipients
        : [],
      channels: Array.isArray((event as ApprovalEvent).channels)
        ? (event as ApprovalEvent).channels
        : [],
    }));

  return (
    <>
      <PageHeader
        title="Approvals"
        subtitle="Actions a policy held for a human decision. Nothing is issued, signed, or executed until you decide."
        actions={<Link className="tf-btn" to="/reviews">Post-hoc reviews</Link>}
      />
      <ErrorBanner message={error} />
      {notice ? <div className="tf-notice ok" role="status"><span>{notice}</span></div> : null}

      {!canDecide ? (
        <div className="tf-review-banner pending" role="note">
          <div>
            <strong>Viewing only</strong>
            <span>Only owners and admins can approve or reject a held action.</span>
          </div>
        </div>
      ) : null}

      <Card>
        <div className="tf-saved-views" role="tablist" aria-label="Approval filters">
          {FILTERS.map((item) => (
            <button
              key={item.id}
              className={`tf-saved-view ${filter === item.id ? "active" : ""}`}
              onClick={() => setFilter(item.id)}
              role="tab"
              aria-selected={filter === item.id}
            >
              {item.label}
              {item.id === "pending" && pendingCount > 0 ? ` (${pendingCount})` : ""}
            </button>
          ))}
        </div>

        {approvals.isLoading ? (
          <div className="tf-review-list">
            {Array.from({ length: 3 }).map((_, index) => (
              <div className="tf-review-item" key={index}>
                <div className="tf-review-main">
                  <Skeleton width="30%" height={14} />
                  <Skeleton width="58%" height={10} style={{ marginTop: 10 }} />
                  <Skeleton width="76%" height={10} style={{ marginTop: 10 }} />
                </div>
              </div>
            ))}
          </div>
        ) : approvals.isError ? (
          <ErrorState
            title="Approvals are unavailable"
            message={
              approvals.error instanceof Error
                ? approvals.error.message
                : "Could not load the approval queue."
            }
            action={<Button onClick={() => approvals.refetch()}>Retry</Button>}
          />
        ) : approvals.data?.items.length ? (
          <div className="tf-review-list">
            {approvals.data.items.map((hold) => (
              <ApprovalRow
                key={hold.actionId}
                hold={hold}
                canDecide={canDecide}
                note={notes[hold.actionId] ?? ""}
                events={eventItems.filter((event) => event.actionId === hold.actionId)}
                highlighted={highlightedHold === hold.actionId}
                onNote={(value) =>
                  setNotes((current) => ({ ...current, [hold.actionId]: value }))
                }
                onDecide={(decision) => decide.mutate({ actionId: hold.actionId, decision })}
                busy={decide.isPending && decide.variables?.actionId === hold.actionId}
              />
            ))}
          </div>
        ) : (
          <EmptyState title={filter === "pending" ? "Nothing waiting" : `No ${filter} approvals`}>
            {filter === "pending"
              ? "A policy grant with requiresApproval sends calls here instead of issuing a credential. Add one in Policies to gate a resource."
              : "Decided holds stay here with the approver, the note, and the signed evidence."}
          </EmptyState>
        )}
      </Card>

      <Card style={{ marginTop: 16 }}>
        <div className="tf-actions" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
          <div>
            <div className="tf-kpi-label">Approval notifications</div>
            <h2 style={{ margin: "6px 0 4px", fontSize: 18 }}>Reminders &amp; escalation</h2>
            <p className="tf-muted" style={{ margin: 0, maxWidth: "66ch" }}>
              Owners and admins are notified when a hold is created. Send a reminder after a delay,
              then escalate to extra recipients when the window is close to expiring.
            </p>
          </div>
          <Badge tone={settingsDraft.enabled ? "ok" : "muted"}>
            {settingsDraft.enabled ? "enabled" : "disabled"}
          </Badge>
        </div>
        <div className="tf-form-grid" style={{ marginTop: 14 }}>
          <label className="tf-field">Reminder after (minutes)
            <input
              className="tf-input"
              type="number"
              min={1}
              max={1440}
              disabled={!canDecide}
              value={settingsDraft.reminderMinutes}
              onChange={(event) =>
                setSettingsDraft((current) => ({ ...current, reminderMinutes: Number(event.target.value) || 1 }))
              }
            />
          </label>
          <label className="tf-field">Escalate after (minutes)
            <input
              className="tf-input"
              type="number"
              min={1}
              max={1440}
              disabled={!canDecide}
              value={settingsDraft.escalateMinutes}
              onChange={(event) =>
                setSettingsDraft((current) => ({ ...current, escalateMinutes: Number(event.target.value) || 1 }))
              }
            />
          </label>
          <label className="tf-field">Approvals required (quorum)
            <input
              className="tf-input"
              type="number"
              min={1}
              max={10}
              disabled={!canDecide}
              value={settingsDraft.approvalQuorum}
              onChange={(event) =>
                setSettingsDraft((current) => ({ ...current, approvalQuorum: Number(event.target.value) || 1 }))
              }
            />
          </label>
          <label className="tf-field">Slack incoming webhook {settingsDraft.slackWebhookConfigured ? "(configured)" : ""}
            <input
              className="tf-input"
              type="password"
              disabled={!canDecide}
              placeholder={settingsDraft.slackWebhookConfigured ? "Paste a new URL to replace" : "https://hooks.slack.com/services/…"}
              value={slackWebhookText}
              onChange={(event) => {
                setSlackWebhookText(event.target.value);
                setSlackClear(false);
              }}
            />
            {settingsDraft.slackWebhookConfigured ? (
              <span className="tf-check" style={{ marginTop: 4 }}>
                <input
                  type="checkbox"
                  checked={slackClear}
                  disabled={!canDecide}
                  onChange={(event) => setSlackClear(event.target.checked)}
                />
                Remove Slack webhook
              </span>
            ) : null}
          </label>
          <label className="tf-field">Teams incoming webhook {settingsDraft.teamsWebhookConfigured ? "(configured)" : ""}
            <input
              className="tf-input"
              type="password"
              disabled={!canDecide}
              placeholder={settingsDraft.teamsWebhookConfigured ? "Paste a new URL to replace" : "https://outlook.office.com/webhook/…"}
              value={teamsWebhookText}
              onChange={(event) => {
                setTeamsWebhookText(event.target.value);
                setTeamsClear(false);
              }}
            />
            {settingsDraft.teamsWebhookConfigured ? (
              <span className="tf-check" style={{ marginTop: 4 }}>
                <input
                  type="checkbox"
                  checked={teamsClear}
                  disabled={!canDecide}
                  onChange={(event) => setTeamsClear(event.target.checked)}
                />
                Remove Teams webhook
              </span>
            ) : null}
          </label>
          <label className="tf-field">Risk-based step-up
            <select
              className="tf-select"
              disabled={!canDecide}
              value={settingsDraft.riskStepUpEnabled ? "on" : "off"}
              onChange={(event) =>
                setSettingsDraft((current) => ({ ...current, riskStepUpEnabled: event.target.value === "on" }))
              }
            >
              <option value="off">Off — only policy approval grants</option>
              <option value="on">On — hold risky calls automatically</option>
            </select>
          </label>
          <label className="tf-field">Step-up risk threshold
            <select
              className="tf-select"
              disabled={!canDecide || !settingsDraft.riskStepUpEnabled}
              value={settingsDraft.stepUpRiskLevel}
              onChange={(event) =>
                setSettingsDraft((current) => ({
                  ...current,
                  stepUpRiskLevel: event.target.value as ApprovalSettings["stepUpRiskLevel"],
                }))
              }
            >
              <option value="medium">Medium and above</option>
              <option value="high">High and above</option>
              <option value="critical">Critical only</option>
            </select>
          </label>
          <label className="tf-field">Amount threshold (optional)
            <input
              className="tf-input"
              type="number"
              min={0}
              step="any"
              disabled={!canDecide || !settingsDraft.riskStepUpEnabled}
              value={settingsDraft.stepUpAmountThreshold ?? ""}
              onChange={(event) =>
                setSettingsDraft((current) => ({
                  ...current,
                  stepUpAmountThreshold: event.target.value === "" ? null : Number(event.target.value),
                }))
              }
            />
          </label>
          <label className="tf-field">Velocity threshold (actions/hour, optional)
            <input
              className="tf-input"
              type="number"
              min={1}
              disabled={!canDecide || !settingsDraft.riskStepUpEnabled}
              value={settingsDraft.stepUpVelocityThreshold ?? ""}
              onChange={(event) =>
                setSettingsDraft((current) => ({
                  ...current,
                  stepUpVelocityThreshold: event.target.value === "" ? null : Number(event.target.value),
                }))
              }
            />
          </label>
          <label className="tf-check" style={{ alignSelf: "end" }}>
            <input
              type="checkbox"
              disabled={!canDecide || !settingsDraft.riskStepUpEnabled}
              checked={settingsDraft.stepUpNewTool}
              onChange={(event) =>
                setSettingsDraft((current) => ({ ...current, stepUpNewTool: event.target.checked }))
              }
            />
            Hold first use of a new tool by an agent
          </label>
          <label className="tf-field" style={{ gridColumn: "1 / -1" }}>Extra escalation recipients (comma-separated emails)
            <input
              className="tf-input"
              disabled={!canDecide}
              placeholder="security@company.com, oncall@company.com"
              value={recipientText}
              onChange={(event) => setRecipientText(event.target.value)}
            />
          </label>
        </div>
        <div className="tf-actions" style={{ marginTop: 12 }}>
          <label className="tf-check">
            <input
              type="checkbox"
              disabled={!canDecide}
              checked={settingsDraft.enabled}
              onChange={(event) => setSettingsDraft((current) => ({ ...current, enabled: event.target.checked }))}
            />
            Enable notifications
          </label>
          <label className="tf-check">
            <input
              type="checkbox"
              disabled={!canDecide}
              checked={settingsDraft.notifyOnRequest}
              onChange={(event) => setSettingsDraft((current) => ({ ...current, notifyOnRequest: event.target.checked }))}
            />
            Notify on request
          </label>
        </div>
        <div className="tf-actions" style={{ marginTop: 12 }}>
          <Button
            variant="primary"
            disabled={!canDecide || saveSettings.isPending || settingsDraft.escalateMinutes < settingsDraft.reminderMinutes}
            onClick={() => {
              const escalationRecipients = recipientText
                .split(",")
                .map((item) => item.trim())
                .filter(Boolean);
              saveSettings.mutate({ ...settingsDraft, escalationRecipients });
            }}
          >
            {saveSettings.isPending ? "Saving…" : "Save settings"}
          </Button>
          <Button
            onClick={() => runEscalation.mutate()}
            disabled={!canDecide || runEscalation.isPending}
          >
            {runEscalation.isPending ? "Checking…" : "Run escalation check"}
          </Button>
        </div>
        {eventItems.length ? (
          <div style={{ marginTop: 18 }}>
            <div className="tf-kpi-label">Recent notifications</div>
            <div className="tf-list" style={{ marginTop: 8 }}>
              {eventItems.slice(0, 8).map((event) => (
                <div className="tf-list-row" key={event.id}>
                  <div>
                    <div className="tf-actions" style={{ gap: 6 }}>
                      <Badge tone={event.level === "escalated" ? "bad" : event.level === "reminder" ? "warn" : "muted"}>
                        {event.level}
                      </Badge>
                      <span className="tf-mono" style={{ fontSize: 11 }}>{shortId(event.actionId)}</span>
                    </div>
                    <div className="tf-muted" style={{ fontSize: 11 }}>
                      {event.recipients.length} recipient{event.recipients.length === 1 ? "" : "s"} · {event.channels.join(", ") || "no channel"}
                    </div>
                  </div>
                  <span className="tf-muted">{formatDate(event.createdAt)}</span>
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </Card>
    </>
  );
}

function ApprovalRow({
  hold,
  canDecide,
  note,
  events,
  highlighted,
  onNote,
  onDecide,
  busy,
}: {
  hold: ApprovalHold;
  canDecide: boolean;
  note: string;
  events: ApprovalEvent[];
  highlighted: boolean;
  onNote: (value: string) => void;
  onDecide: (decision: "approve" | "reject") => void;
  busy: boolean;
}) {
  const pending = hold.status === "pending";
  const expired = pending && expiry(hold.expiresAt) === "expired";
  const args = JSON.stringify(hold.args ?? {}, null, 2);

  const latestEvent = events[0] ?? null;
  return (
    <div
      className="tf-review-item tf-approval-item"
      style={highlighted ? { boxShadow: "inset 3px 0 0 var(--tf-warning)", paddingLeft: 12 } : undefined}
    >
      <div className="tf-review-main">
        <div className="tf-review-title">
          <span>{hold.tool}</span>
          <Badge tone={tone(hold.status)}>{expired ? "expired" : hold.status}</Badge>
          {pending && !expired ? (
            <span className="tf-muted tf-mono">· {expiry(hold.expiresAt)}</span>
          ) : null}
          {latestEvent ? (
            <Badge tone={latestEvent.level === "escalated" ? "bad" : latestEvent.level === "reminder" ? "warn" : "muted"}>
              {latestEvent.level}
            </Badge>
          ) : null}
        </div>
        <div className="tf-muted">
          {hold.agentId} · {hold.userId} · {hold.policyId} v{hold.policyVersion} · action{" "}
          <code className="tf-mono">{shortId(hold.actionId)}</code>
        </div>
        <div className="tf-review-reason">{hold.reason}</div>

        <div>
          <div className="tf-approval-label">Arguments being approved</div>
          <pre className="tf-approval-args" aria-label="Action arguments">{args}</pre>
          <div className="tf-muted tf-mono">
            argsHash {shortHash(hold.argsHash)} · this exact hash is bound to the credential
          </div>
        </div>

        <div className="tf-muted tf-mono">
          requested {formatDate(hold.createdAt)} · window ends {formatDate(hold.expiresAt)}
          {hold.approver
            ? ` · ${hold.status} by ${hold.approver.id} (${hold.approver.method}) ${formatDate(hold.decidedAt ?? null)}`
            : ""}
        </div>
        {hold.note ? <div className="tf-review-reason">note: {hold.note}</div> : null}
      </div>

      <div className="tf-review-actions tf-approval-actions">
        {pending && !expired ? (
          canDecide ? (
            <>
              <input
                className="tf-input"
                placeholder="Add a note (optional)"
                aria-label={`Decision note for ${hold.tool}`}
                value={note}
                maxLength={512}
                onChange={(event) => onNote(event.target.value)}
              />
              <Button variant="primary" onClick={() => onDecide("approve")} disabled={busy}>
                {busy ? "Deciding…" : "Approve"}
              </Button>
              <Button variant="danger" onClick={() => onDecide("reject")} disabled={busy}>
                Reject
              </Button>
            </>
          ) : null
        ) : hold.status === "approved" ? (
          <Link className="tf-btn ghost" to={`/actions/${hold.actionId}`}>Open action</Link>
        ) : null}
      </div>
    </div>
  );
}

function tone(status: ApprovalStatus): "ok" | "bad" | "warn" | "muted" {
  switch (status) {
    case "approved":
      return "ok";
    case "rejected":
      return "bad";
    case "expired":
      return "muted";
    default:
      return "warn";
  }
}

/** `expires in 9m` / `expired`, computed from the hold's deadline. */
function expiry(expiresAt: string): string {
  const remaining = new Date(expiresAt).getTime() - Date.now();
  if (!Number.isFinite(remaining)) return "expiry unknown";
  if (remaining <= 0) return "expired";
  const minutes = Math.floor(remaining / 60_000);
  if (minutes < 1) return "expires in under a minute";
  if (minutes < 60) return `expires in ${minutes}m`;
  const hours = Math.floor(minutes / 60);
  return `expires in ${hours}h ${minutes % 60}m`;
}

function shortId(value: string): string {
  return value.length > 14 ? `${value.slice(0, 8)}…${value.slice(-4)}` : value;
}
