import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { useWorkspace } from "../App";
import { ApiError, decideApproval, listApprovals, type ApprovalHold, type ApprovalStatus } from "../api";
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
  const [filter, setFilter] = useState<Filter>("pending");
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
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
    onSuccess: async (_result, variables) => {
      setError(null);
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

  const pendingCount = useMemo(
    () => (approvals.data?.items ?? []).filter((hold) => hold.status === "pending").length,
    [approvals.data],
  );

  return (
    <>
      <PageHeader
        title="Approvals"
        subtitle="Actions a policy held for a human decision. Nothing is issued, signed, or executed until you decide."
        actions={<Link className="tf-btn" to="/reviews">Post-hoc reviews</Link>}
      />
      <ErrorBanner message={error} />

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
    </>
  );
}

function ApprovalRow({
  hold,
  canDecide,
  note,
  onNote,
  onDecide,
  busy,
}: {
  hold: ApprovalHold;
  canDecide: boolean;
  note: string;
  onNote: (value: string) => void;
  onDecide: (decision: "approve" | "reject") => void;
  busy: boolean;
}) {
  const pending = hold.status === "pending";
  const expired = pending && expiry(hold.expiresAt) === "expired";
  const args = JSON.stringify(hold.args ?? {}, null, 2);

  return (
    <div className="tf-review-item tf-approval-item">
      <div className="tf-review-main">
        <div className="tf-review-title">
          <span>{hold.tool}</span>
          <Badge tone={tone(hold.status)}>{expired ? "expired" : hold.status}</Badge>
          {pending && !expired ? (
            <span className="tf-muted tf-mono">· {expiry(hold.expiresAt)}</span>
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
                placeholder="Note (recorded with the decision)"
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
