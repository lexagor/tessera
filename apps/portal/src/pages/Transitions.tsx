import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api, environmentQuery } from "../api";
import { useWorkspace } from "../App";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  PageHeader,
  SkeletonTable,
  formatDate,
  shortHash,
} from "@tessera/ui";

interface TransitionEvent {
  id: string;
  kind: string;
  // The broker serializes key events in camelCase; snake_case is tolerated for older fixtures.
  keyId?: string;
  keyName?: string;
  key_id?: string;
  key_name?: string;
  at: string;
  eventHash?: string;
  event_hash?: string;
  details: {
    transitionType?: string;
    target?: string;
    reason?: string | null;
    provider?: string | null;
    before?: unknown;
    after?: unknown;
  };
}

export function TransitionsPage() {
  const { environmentId, me } = useWorkspace();
  const queryClient = useQueryClient();
  const canManage = me.role === "owner" || me.role === "admin";
  const [drillNotice, setDrillNotice] = useState<string | null>(null);
  const [drillError, setDrillError] = useState<string | null>(null);
  const drills = useQuery({
    queryKey: ["revocation-drills", environmentId],
    queryFn: () =>
      api<{ items: Array<{ id: string; target: string; status: string; reportDigest: string; createdAt: string; report: { checks: Array<{ name: string; ok: boolean }> } }> }>(
        `/v1/revocation-drills${environmentQuery(environmentId)}`,
      ),
    enabled: Boolean(environmentId),
  });
  const runDrill = useMutation({
    mutationFn: () =>
      api<{ id: string; status: string; reportDigest: string }>(
        `/v1/revocation-drills${environmentQuery(environmentId)}`,
        { method: "POST", body: "{}" },
      ),
    onSuccess: async (result) => {
      setDrillError(null);
      setDrillNotice(`Revocation drill ${result.status}. Signed report digest ${shortHash(result.reportDigest, 16)}.`);
      await queryClient.invalidateQueries({ queryKey: ["revocation-drills"] });
    },
    onError: (err) => {
      setDrillNotice(null);
      setDrillError(err instanceof Error ? err.message : String(err));
    },
  });
  const query = useQuery({
    queryKey: ["transitions", environmentId],
    queryFn: () =>
      api<{ items: TransitionEvent[]; verified?: boolean; signaturesValid?: boolean }>(
        `/v1/transitions${environmentQuery(environmentId)}`,
      ),
    enabled: Boolean(environmentId),
  });

  const items = query.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="Authority transitions"
        subtitle="Signed, hash-linked revocations, rotations, and scope changes."
        actions={
          <>
          {canManage ? (
            <Button variant="danger" onClick={() => runDrill.mutate()} disabled={runDrill.isPending || !environmentId}>
              {runDrill.isPending ? "Running drill…" : "Run revocation drill"}
            </Button>
          ) : null}
          {query.isLoading
            ? null
            : query.isError
              ? <Badge tone="bad">ledger unavailable</Badge>
              : query.data?.verified === true
                ? <Badge tone="ok">ledger verified</Badge>
                : <Badge tone="bad">ledger invalid</Badge>}
          </>
        }
      />
      <ErrorBanner message={drillError} />
      {drillNotice ? <div className={`tf-notice ${drillNotice.startsWith("Revocation drill failed") ? "warn" : "ok"}`} role="status"><span>{drillNotice}</span></div> : null}
      <ErrorBanner
        message={
          query.isError
            ? query.error instanceof Error
              ? query.error.message
              : "Could not load authority transitions."
            : null
        }
      />
      <Card>
        {query.isLoading ? (
          <SkeletonTable rows={4} columns={5} />
        ) : items.length ? (
          <table className="tf-table">
            <thead>
              <tr>
                <th>Transition</th>
                <th>Target</th>
                <th>Reason</th>
                <th>When</th>
                <th>Event hash</th>
              </tr>
            </thead>
            <tbody>
              {items.map((event) => (
                <tr key={event.id}>
                  <td>
                    <Badge tone={event.kind === "authority.revoked" ? "bad" : "warn"}>
                      {event.details.transitionType ?? event.kind}
                    </Badge>
                  </td>
                  <td className="tf-mono">
                    {event.details.target ?? event.keyName ?? event.key_name ?? event.keyId ?? event.key_id}
                  </td>
                  <td className="tf-muted">{event.details.reason ?? "—"}</td>
                  <td>{formatDate(event.at)}</td>
                  <td className="tf-mono">
                    {shortHash(event.eventHash ?? event.event_hash, 14)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : query.isError ? null : (
          <EmptyState title="No authority transitions">
            Revoke a grant or agent, rotate a key, or narrow a key scope. The signed event appears
            here and in the evidence pack.
          </EmptyState>
        )}
      </Card>

      {drills.data?.items.length ? (
        <Card style={{ marginTop: 16 }}>
          <div className="tf-kpi-label">Revocation drills</div>
          <h2 style={{ margin: "6px 0 10px", fontSize: 18 }}>Signed kill-switch drills</h2>
          <div className="tf-list">
            {drills.data.items.slice(0, 5).map((drill) => (
              <div className="tf-list-row" key={drill.id}>
                <div>
                  <div className="tf-mono">{drill.target}</div>
                  <div className="tf-muted" style={{ fontSize: 11 }}>
                    {drill.report.checks.map((check) => `${check.name}: ${check.ok ? "ok" : "failed"}`).join(" · ")}
                  </div>
                </div>
                <div className="tf-actions">
                  <Badge tone={drill.status === "passed" ? "ok" : "bad"}>{drill.status}</Badge>
                  <span className="tf-mono tf-muted" style={{ fontSize: 10 }}>{shortHash(drill.reportDigest, 12)}</span>
                </div>
              </div>
            ))}
          </div>
        </Card>
      ) : null}
    </>
  );
}
