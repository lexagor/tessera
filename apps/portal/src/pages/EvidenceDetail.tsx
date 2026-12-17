import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";

import { api } from "../api";
import {
  Badge,
  Button,
  Card,
  CopyButton,
  EmptyState,
  ErrorBanner,
  PageHeader,
  formatDate,
  shortHash,
} from "@tessera/ui";
import { EvidenceBoundaries, ReviewerChecklist, ReviewerReport, reviewerChecklistItems } from "../components/Evidence";
import { ArchiveVerifier } from "../components/ArchiveVerifier";
import { ReviewRoom } from "../components/ReviewRoom";
import {
  isEvidenceSummary,
  readinessTone,
  type EvidencePack,
  type EvidenceReviewRoom,
  type EvidenceSummary,
} from "../lib/evidence";

interface PackDetail extends EvidencePack {
  summary: EvidenceSummary | Record<string, never>;
  reviewRoom?: EvidenceReviewRoom | null;
  legal_hold?: boolean;
}

interface EvidenceDiff {
  fromPack: { id: string; createdAt: string } | null;
  readiness: { before: number; after: number; delta: number };
  inventory: Record<string, { before: number; after: number; delta: number }>;
  frameworks: Array<{ id: string; name: string; before: number; after: number; delta: number }>;
  records: { added: number; removed: number; changed: number; addedItems: Array<{ actionId: string; tool: string; agentId: string }>; removedItems: Array<{ actionId: string; tool: string; agentId: string }> };
  policies: { added: string[]; removed: string[]; changed: string[] };
  counts: { reviews: { before: number; after: number; delta: number }; transitions: { before: number; after: number; delta: number }; verificationLinks: { before: number; after: number; delta: number } };
}

export function EvidenceDetailPage() {
  const { packId = "" } = useParams();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<"reviewer" | "artifacts" | "review" | "changes">("reviewer");
  const [error, setError] = useState<string | null>(null);
  const [shareUrl, setShareUrl] = useState<string | null>(null);

  const query = useQuery({
    queryKey: ["evidence-pack", packId],
    queryFn: () => api<PackDetail>(`/v1/evidence-packs/${encodeURIComponent(packId)}`),
    enabled: Boolean(packId),
  });

  const share = useMutation({
    mutationFn: () =>
      api<{ url: string; expiresAt: string }>(
        `/v1/evidence-packs/${encodeURIComponent(packId)}/share`,
        { method: "POST", body: JSON.stringify({ expiresInDays: 30 }) },
      ),
    onSuccess: async (result) => {
      setError(null);
      setShareUrl(result.url);
      await queryClient.invalidateQueries({ queryKey: ["evidence-pack", packId] });
      await queryClient.invalidateQueries({ queryKey: ["evidence-packs"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const diff = useQuery({
    queryKey: ["evidence-pack-diff", packId],
    queryFn: () => api<EvidenceDiff>(`/v1/evidence-packs/${encodeURIComponent(packId)}/diff`),
    enabled: Boolean(packId),
  });
  const legalHold = useMutation({
    mutationFn: (hold: boolean) =>
      api(`/v1/evidence-packs/${encodeURIComponent(packId)}/legal-hold`, {
        method: "POST",
        body: JSON.stringify({ legalHold: hold }),
      }),
    onSuccess: async () => {
      setError(null);
      await queryClient.invalidateQueries({ queryKey: ["evidence-pack", packId] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });
  const revoke = useMutation({
    mutationFn: () =>
      api(`/v1/evidence-packs/${encodeURIComponent(packId)}/share`, { method: "DELETE" }),
    onSuccess: async () => {
      setError(null);
      setShareUrl(null);
      await queryClient.invalidateQueries({ queryKey: ["evidence-pack", packId] });
      await queryClient.invalidateQueries({ queryKey: ["evidence-packs"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  if (query.isLoading) return <Card>Loading evidence pack…</Card>;
  if (query.isError || !query.data) {
    return <ErrorBanner message={query.error instanceof Error ? query.error.message : "Evidence pack not found"} />;
  }

  const pack = query.data;
  const summary = isEvidenceSummary(pack.summary) ? pack.summary : null;

  return (
    <>
      <PageHeader
        title="Evidence pack"
        subtitle={summary ? `${summary.orgName} · ${summary.environmentName} · ${formatDate(summary.window.since)} to ${formatDate(summary.window.until)}` : "Legacy evidence pack"}
        actions={
          <>
            <Link className="tf-btn ghost" to="/evidence">Back to evidence</Link>
            {pack.status === "ready" ? <a className="tf-btn" href={pack.downloadUrl}>Download archive</a> : null}
            {summary ? <a className="tf-btn" href={pack.reportUrl}>Download report</a> : null}
            {summary ? (
              <a className="tf-btn ghost" href="https://thetessera.xyz/proof/reviewer-pack-sample.html" target="_blank" rel="noreferrer">Sample pack</a>
            ) : null}
            {pack.legal_hold ? <Badge tone="warn">legal hold</Badge> : null}
            {pack.status === "ready" ? (
              <Button
                variant={pack.legal_hold ? "ghost" : "danger"}
                onClick={() => legalHold.mutate(!pack.legal_hold)}
                disabled={legalHold.isPending}
              >
                {legalHold.isPending ? "Updating…" : pack.legal_hold ? "Clear legal hold" : "Set legal hold"}
              </Button>
            ) : null}
            {summary ? (
              <Button variant="primary" onClick={() => share.mutate()} disabled={share.isPending}>
                {share.isPending ? "Creating…" : pack.hasShare ? "Rotate reviewer link" : "Share with reviewer"}
              </Button>
            ) : null}
            {summary && pack.hasShare ? (
              <Button variant="danger" onClick={() => revoke.mutate()} disabled={revoke.isPending}>
                {revoke.isPending ? "Revoking…" : "Revoke link"}
              </Button>
            ) : null}
          </>
        }
      />
      <ErrorBanner message={error} />

      <div className="tf-pack-meta-row">
        <Card>
          <div className="tf-kpi-label">Pack</div>
          <div className="tf-mono" style={{ marginTop: 6 }}>{shortHash(pack.id, 16)}</div>
          <div className="tf-muted">{formatDate(pack.created_at)}</div>
        </Card>
        <Card>
          <div className="tf-kpi-label">Status</div>
          <div style={{ marginTop: 6 }}><Badge tone={pack.status === "ready" ? "ok" : pack.status === "failed" ? "bad" : "warn"}>{pack.status}</Badge></div>
          <div className="tf-muted">{pack.expires_at ? `expires ${formatDate(pack.expires_at)}` : "no expiry"}</div>
        </Card>
        <Card>
          <div className="tf-kpi-label">Readiness</div>
          <div style={{ marginTop: 6 }}>{summary ? <Badge tone={readinessTone(summary.readiness.status)}>{summary.readiness.score}%</Badge> : <Badge tone="muted">not recorded</Badge>}</div>
          <div className="tf-muted">{summary ? `${summary.readiness.covered} covered · ${summary.readiness.partial} partial · ${summary.readiness.gap} gap` : "Rebuild this pack for a reviewer report."}</div>
        </Card>
        <Card>
          <div className="tf-kpi-label">Reviewer access</div>
          <div style={{ marginTop: 6 }}>{pack.hasShare ? <Badge tone="ok">link active</Badge> : <Badge tone="muted">private</Badge>}</div>
          <div className="tf-muted">{pack.hasShare && pack.share_expires_at ? `expires ${formatDate(pack.share_expires_at)}` : "No external access"}</div>
          {pack.reviewRoom?.acceptance ? (
            <div className="tf-muted" style={{ marginTop: 4 }}>review: {pack.reviewRoom.acceptance.decision.replaceAll("_", " ")}</div>
          ) : null}
        </Card>
      </div>

      {shareUrl ? (
        <Card className="tf-share-card">
          <div>
            <div className="tf-kpi-label">Reviewer link</div>
            <p className="tf-muted" style={{ margin: "4px 0 8px" }}>Anyone with this link can read the report and download the archive until it expires. Rotate it if it leaks.</p>
            <CopyRowInline value={shareUrl} />
          </div>
        </Card>
      ) : null}

      {summary ? (
        <div className="tf-evidence-bottom-grid">
          <ReviewerChecklist summary={summary} />
          <EvidenceBoundaries summary={summary} />
        </div>
      ) : null}

      {!summary ? (
        <Card>
          <EmptyState title="This pack predates reviewer reports" action={<Link className="tf-btn primary" to="/evidence">Build a new pack</Link>}>
            The archive is still downloadable, but rebuild the pack to include control coverage,
            reviewer view, and the signed report.
          </EmptyState>
        </Card>
      ) : (
        <>
          <div className="tf-evidence-tabs" role="tablist" aria-label="Evidence pack views">
            <button className={`tf-saved-view ${tab === "reviewer" ? "active" : ""}`} onClick={() => setTab("reviewer")} role="tab" aria-selected={tab === "reviewer"}>Reviewer view</button>
            <button className={`tf-saved-view ${tab === "artifacts" ? "active" : ""}`} onClick={() => setTab("artifacts")} role="tab" aria-selected={tab === "artifacts"}>Artifacts</button>
            <button className={`tf-saved-view ${tab === "review" ? "active" : ""}`} onClick={() => setTab("review")} role="tab" aria-selected={tab === "review"}>
              Review room{pack.reviewRoom?.comments.length ? ` (${pack.reviewRoom.comments.length})` : ""}
            </button>
            <button className={`tf-saved-view ${tab === "changes" ? "active" : ""}`} onClick={() => setTab("changes")} role="tab" aria-selected={tab === "changes"}>
              Changes since previous
            </button>
          </div>
          {tab === "reviewer" ? (
            <Card className="tf-report-shell">
              <ReviewerReport summary={summary} pack={{ id: pack.id, createdAt: pack.created_at, expiresAt: pack.expires_at }} linkActions />
            </Card>
          ) : tab === "artifacts" ? (
            <div className="tf-grid" style={{ gap: 16 }}>
              <ArtifactView summary={summary} pack={pack} />
              <ArchiveVerifier downloadUrl={pack.downloadUrl} />
            </div>
          ) : tab === "review" ? (
            <ReviewRoom
              reviewRoom={pack.reviewRoom}
              mode="internal"
              packId={pack.id}
              checklist={summary ? reviewerChecklistItems(summary) : []}
              onRefresh={() => query.refetch()}
            />
          ) : diff.isLoading ? (
            <Card>Loading changes…</Card>
          ) : diff.isError || !diff.data ? (
            <Card><p className="tf-muted">No previous pack is available for comparison.</p></Card>
          ) : (
            <Card>
              <div className="tf-actions" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
                <div>
                  <div className="tf-kpi-label">What changed since the previous pack</div>
                  <h2 style={{ margin: "6px 0 4px", fontSize: 18 }}>
                    Readiness {diff.data.readiness.before}% → {diff.data.readiness.after}% ({diff.data.readiness.delta >= 0 ? "+" : ""}{diff.data.readiness.delta}%)
                  </h2>
                  <p className="tf-muted" style={{ margin: 0 }}>
                    {diff.data.fromPack ? `Compared with pack ${shortHash(diff.data.fromPack.id, 12)} from ${formatDate(diff.data.fromPack.createdAt)}` : "First pack in this environment."}
                  </p>
                </div>
                <Badge tone={diff.data.readiness.delta >= 0 ? "ok" : "warn"}>
                  {diff.data.readiness.delta >= 0 ? "improved" : "regressed"}
                </Badge>
              </div>
              <div className="tf-delta-grid" style={{ marginTop: 16 }}>
                <div><strong>{diff.data.records.added}</strong><span>records added</span></div>
                <div><strong>{diff.data.records.changed}</strong><span>records changed</span></div>
                <div><strong>{diff.data.records.removed}</strong><span>records removed</span></div>
                <div><strong>{diff.data.policies.added.length + diff.data.policies.changed.length}</strong><span>policy changes</span></div>
                <div><strong>{diff.data.counts.reviews.delta >= 0 ? "+" : ""}{diff.data.counts.reviews.delta}</strong><span>review decisions</span></div>
              </div>
              {diff.data.frameworks.length ? (
                <div className="tf-proof-rows" style={{ marginTop: 16 }}>
                  {diff.data.frameworks.map((framework) => (
                    <div className="tf-proof-row" key={framework.id}>
                      <span>{framework.name}</span>
                      <strong>{framework.before}% → {framework.after}% ({framework.delta >= 0 ? "+" : ""}{framework.delta}%)</strong>
                    </div>
                  ))}
                </div>
              ) : null}
              {diff.data.policies.added.length || diff.data.policies.removed.length || diff.data.policies.changed.length ? (
                <div style={{ marginTop: 14 }}>
                  <div className="tf-approval-label">Policies</div>
                  <div className="tf-muted" style={{ fontSize: 12 }}>
                    Added: {diff.data.policies.added.join(", ") || "none"} · Removed: {diff.data.policies.removed.join(", ") || "none"} · Changed: {diff.data.policies.changed.join(", ") || "none"}
                  </div>
                </div>
              ) : null}
              {diff.data.records.addedItems.length || diff.data.records.removedItems.length ? (
                <div style={{ marginTop: 14 }}>
                  <div className="tf-approval-label">Sample record changes</div>
                  <div className="tf-list">
                    {diff.data.records.addedItems.slice(0, 5).map((item) => (
                      <div className="tf-list-row" key={`add-${item.actionId}`}>
                        <div><div className="tf-mono">{item.tool}</div><div className="tf-muted">{item.agentId}</div></div>
                        <Badge tone="ok">added</Badge>
                      </div>
                    ))}
                    {diff.data.records.removedItems.slice(0, 5).map((item) => (
                      <div className="tf-list-row" key={`rem-${item.actionId}`}>
                        <div><div className="tf-mono">{item.tool}</div><div className="tf-muted">{item.agentId}</div></div>
                        <Badge tone="bad">removed</Badge>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}
            </Card>
          )}
        </>
      )}
    </>
  );
}

function ArtifactView({ summary, pack }: { summary: EvidenceSummary; pack: EvidencePack }) {
  return (
    <div className="tf-evidence-bottom-grid">
      <Card>
        <div className="tf-kpi-label">Archive contents</div>
        <h2 style={{ margin: "6px 0 12px", fontSize: 18 }}>Signed artifacts</h2>
        <div className="tf-proof-rows">
          <ArtifactRow label="Action records" value={summary.records.length} note={`${summary.inventory.verified} verified`} />
          <ArtifactRow label="Policy versions" value={summary.policies.length} note={summary.policies.map((policy) => `${policy.id} v${policy.version}`).join(", ") || "none"} />
          <ArtifactRow label="Authority transitions" value={summary.transitions.length} note="signed and hash-linked" />
          <ArtifactRow label="Active agent keys" value={summary.inventory.agentKeys} note="environment-scoped" />
          <ArtifactRow label="Review decisions" value={summary.reviews.total} note={`${summary.reviews.pending} pending`} />
          <ArtifactRow label="Verification links" value={summary.verificationLinks.length} note={`${summary.inventory.verificationLinks} active`} />
          <ArtifactRow label="Anchor batches" value={summary.proof.anchors} note={summary.proof.anchors ? "on-chain" : "not anchored"} />
        </div>
      </Card>
      <Card>
        <div className="tf-kpi-label">Pack scope</div>
        <h2 style={{ margin: "6px 0 12px", fontSize: 18 }}>Included evidence</h2>
        <div className="tf-proof-rows">
          <ArtifactRow label="Environment" value={summary.environmentName} />
          <ArtifactRow label="Scope" value={summary.scope.type === "agent" ? `Agent ${summary.scope.agentId}` : "All agents"} />
          <ArtifactRow label="Window" value={`${formatDate(summary.window.since)} – ${formatDate(summary.window.until)}`} />
          <ArtifactRow label="Frameworks" value={summary.frameworks.map((framework) => framework.name).join(", ")} />
          <ArtifactRow label="Recipients" value={summary.recipients.join(", ") || "Internal"} />
          <ArtifactRow label="Download" value={<a href={pack.downloadUrl}>Signed archive</a>} />
        </div>
      </Card>
    </div>
  );
}

function ArtifactRow({ label, value, note }: { label: string; value: React.ReactNode; note?: string }) {
  return (
    <div className="tf-artifact-row">
      <div>
        <span>{label}</span>
        {note ? <div className="tf-muted">{note}</div> : null}
      </div>
      <strong>{value}</strong>
    </div>
  );
}

function CopyRowInline({ value }: { value: string }) {
  return (
    <div className="tf-copy-row">
      <code className="tf-code">{value}</code>
      <CopyButton value={value} />
    </div>
  );
}
