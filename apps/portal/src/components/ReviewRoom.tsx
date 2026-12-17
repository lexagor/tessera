import { useState } from "react";

import { api } from "../api";
import { Badge, Button, Card, formatDate, shortHash } from "@tessera/ui";
import type { EvidenceReviewRoom, ReviewComment } from "../lib/evidence";

const DECISIONS: Array<{ id: "accepted" | "accepted_with_gaps" | "changes_requested"; label: string; tone: "ok" | "warn" | "bad" }> = [
  { id: "accepted", label: "Accept evidence", tone: "ok" },
  { id: "accepted_with_gaps", label: "Accept with gaps", tone: "warn" },
  { id: "changes_requested", label: "Request changes", tone: "bad" },
];

function decisionLabel(decision: string): string {
  return DECISIONS.find((item) => item.id === decision)?.label ?? decision;
}

function decisionTone(decision: string): "ok" | "warn" | "bad" {
  return DECISIONS.find((item) => item.id === decision)?.tone ?? "muted" as never;
}

export function ReviewRoom({
  reviewRoom,
  mode,
  token,
  packId,
  checklist = [],
  onRefresh,
}: {
  reviewRoom?: EvidenceReviewRoom | null;
  mode: "public" | "internal";
  token?: string;
  packId?: string;
  checklist?: Array<{ id: string; label: string; done?: boolean }>;
  onRefresh: () => Promise<unknown> | unknown;
}) {
  const [reviewerName, setReviewerName] = useState("");
  const [reviewerEmail, setReviewerEmail] = useState("");
  const [reviewerOrganization, setReviewerOrganization] = useState("");
  const [decision, setDecision] = useState<"accepted" | "accepted_with_gaps" | "changes_requested">("accepted");
  const [decisionNote, setDecisionNote] = useState("");
  const [checkedItems, setCheckedItems] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(checklist.map((item) => [item.id, Boolean(item.done)])),
  );
  const [commentName, setCommentName] = useState("");
  const [commentEmail, setCommentEmail] = useState("");
  const [commentBody, setCommentBody] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const comments = reviewRoom?.comments ?? [];
  const acceptances = reviewRoom?.acceptances ?? [];
  const acceptance = reviewRoom?.acceptance ?? null;

  async function submitAcceptance() {
    if (!token) return;
    setBusy("acceptance");
    setError(null);
    setNotice(null);
    try {
      await api(`/v1/public/evidence/${encodeURIComponent(token)}/acceptance`, {
        method: "POST",
        body: JSON.stringify({
          decision,
          reviewerName,
          reviewerEmail: reviewerEmail || undefined,
          reviewerOrganization: reviewerOrganization || undefined,
          note: decisionNote || undefined,
          checklist: checklist.map((item) => ({
            id: item.id,
            label: item.label,
            checked: Boolean(checkedItems[item.id]),
          })),
        }),
      });
      setNotice("Review decision recorded.");
      setDecisionNote("");
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function submitComment() {
    setBusy("comment");
    setError(null);
    setNotice(null);
    try {
      if (mode === "public") {
        if (!token) return;
        await api(`/v1/public/evidence/${encodeURIComponent(token)}/comments`, {
          method: "POST",
          body: JSON.stringify({
            authorName: commentName,
            authorEmail: commentEmail || undefined,
            body: commentBody,
          }),
        });
        setCommentBody("");
      } else {
        if (!packId) return;
        await api(`/v1/evidence-packs/${encodeURIComponent(packId)}/comments`, {
          method: "POST",
          body: JSON.stringify({ body: commentBody }),
        });
        setCommentBody("");
      }
      setNotice("Comment posted.");
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function resolveComment(commentId: string) {
    if (!packId) return;
    setBusy(commentId);
    setError(null);
    try {
      await api(`/v1/evidence-packs/${encodeURIComponent(packId)}/comments/${encodeURIComponent(commentId)}/resolve`, {
        method: "POST",
        body: "{}",
      });
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="tf-grid" style={{ gap: 16 }}>
      <Card>
        <div className="tf-actions" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
          <div>
            <div className="tf-kpi-label">Review room</div>
            <h2 style={{ margin: "6px 0 4px", fontSize: 18 }}>Reviewer decision &amp; discussion</h2>
            <p className="tf-muted" style={{ margin: 0, maxWidth: "68ch" }}>
              Reviewers can record an acceptance decision and ask questions here. Decisions are
              bound to the pack summary hash below.
            </p>
          </div>
          {acceptance ? (
            <Badge tone={decisionTone(acceptance.decision)}>{decisionLabel(acceptance.decision)}</Badge>
          ) : (
            <Badge tone="muted">awaiting review</Badge>
          )}
        </div>
        {reviewRoom?.summaryHash ? (
          <p className="tf-mono tf-muted" style={{ margin: "12px 0 0", fontSize: 10, overflowWrap: "anywhere" }}>
            Pack summary hash: {reviewRoom.summaryHash}
          </p>
        ) : null}
        {acceptance ? (
          <div className="tf-review-banner approved" style={{ marginTop: 14 }}>
            <div>
              <strong>{decisionLabel(acceptance.decision)} · {acceptance.reviewerName}</strong>
              <span>
                {[acceptance.reviewerOrganization, acceptance.reviewerEmail].filter(Boolean).join(" · ") || "Reviewer"}
                {" · "}{formatDate(acceptance.createdAt)}
              </span>
              {acceptance.note ? <span>{acceptance.note}</span> : null}
              {acceptance.checklist?.length ? (
                <span>
                  Checklist: {acceptance.checklist.filter((item) => item.checked).length}/{acceptance.checklist.length} signed off
                </span>
              ) : null}
              <span className="tf-mono" style={{ overflowWrap: "anywhere" }}>
                Acceptance digest: {shortHash(acceptance.acceptanceDigest, 20)}
              </span>
            </div>
          </div>
        ) : null}
        {acceptances.length > 1 ? (
          <details style={{ marginTop: 12 }}>
            <summary style={{ cursor: "pointer", fontSize: 12, color: "var(--tf-muted)" }}>
              Previous review decisions ({acceptances.length - 1})
            </summary>
            <div className="tf-list" style={{ marginTop: 8 }}>
              {acceptances.slice(1).map((item) => (
                <div className="tf-list-row" key={item.id}>
                  <div>
                    <strong>{decisionLabel(item.decision)} · {item.reviewerName}</strong>
                    <div className="tf-muted">{formatDate(item.createdAt)}</div>
                  </div>
                  <Badge tone={decisionTone(item.decision)}>{item.decision.replaceAll("_", " ")}</Badge>
                </div>
              ))}
            </div>
          </details>
        ) : null}
        {mode === "public" ? (
          <div style={{ marginTop: 18, borderTop: "1px solid var(--tf-line)", paddingTop: 14 }}>
            <h3 style={{ margin: "0 0 10px", fontSize: 14 }}>Record your review decision</h3>
            <div className="tf-form-grid">
              <label className="tf-field">Your name
                <input className="tf-input" value={reviewerName} onChange={(event) => setReviewerName(event.target.value)} />
              </label>
              <label className="tf-field">Email (optional)
                <input className="tf-input" type="email" value={reviewerEmail} onChange={(event) => setReviewerEmail(event.target.value)} />
              </label>
              <label className="tf-field">Organization (optional)
                <input className="tf-input" value={reviewerOrganization} onChange={(event) => setReviewerOrganization(event.target.value)} />
              </label>
              <label className="tf-field">Decision
                <select className="tf-select" value={decision} onChange={(event) => setDecision(event.target.value as typeof decision)}>
                  {DECISIONS.map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}
                </select>
              </label>
            </div>
            {checklist.length ? (
              <div style={{ marginTop: 12 }}>
                <div className="tf-approval-label">Checklist sign-off</div>
                <div className="tf-checklist">
                  {checklist.map((item) => (
                    <label className="tf-checklist-item done" key={item.id} style={{ cursor: "pointer" }}>
                      <input
                        type="checkbox"
                        checked={Boolean(checkedItems[item.id])}
                        onChange={(event) =>
                          setCheckedItems((current) => ({ ...current, [item.id]: event.target.checked }))
                        }
                      />
                      <span>{item.label}</span>
                    </label>
                  ))}
                </div>
              </div>
            ) : null}
            <label className="tf-field" style={{ marginTop: 12 }}>Note (optional)
              <textarea className="tf-textarea" style={{ minHeight: 76 }} value={decisionNote} onChange={(event) => setDecisionNote(event.target.value)} />
            </label>
            <div className="tf-actions" style={{ marginTop: 12 }}>
              <Button variant="primary" onClick={() => void submitAcceptance()} disabled={busy !== null || !reviewerName.trim()}>
                {busy === "acceptance" ? "Recording…" : "Submit decision"}
              </Button>
            </div>
          </div>
        ) : null}
      </Card>

      <Card>
        <div className="tf-actions" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
          <div>
            <div className="tf-kpi-label">Discussion</div>
            <h2 style={{ margin: "6px 0 4px", fontSize: 18 }}>Reviewer questions &amp; responses</h2>
          </div>
          <Badge tone="muted">{comments.length} comment{comments.length === 1 ? "" : "s"}</Badge>
        </div>
        {comments.length ? (
          <div className="tf-review-list" style={{ marginTop: 10 }}>
            {comments.map((comment: ReviewComment) => (
              <div className="tf-review-item tf-approval-item" key={comment.id}>
                <div className="tf-review-main">
                  <div className="tf-review-title">
                    <strong>{comment.authorName || (comment.authorKind === "reviewer" ? "Reviewer" : "Tessera team")}</strong>
                    <Badge tone={comment.authorKind === "reviewer" ? "warn" : "ok"}>
                      {comment.authorKind === "reviewer" ? "reviewer" : "tessera"}
                    </Badge>
                    {comment.resolvedAt ? <Badge tone="muted">resolved</Badge> : null}
                  </div>
                  <div className="tf-muted tf-mono" style={{ fontSize: 10 }}>
                    {comment.authorEmail ? `${comment.authorEmail} · ` : ""}{formatDate(comment.createdAt)}
                  </div>
                  <div className="tf-review-reason" style={{ whiteSpace: "pre-wrap" }}>{comment.body}</div>
                </div>
                {mode === "internal" && !comment.resolvedAt ? (
                  <div className="tf-review-actions">
                    <Button variant="ghost" onClick={() => void resolveComment(comment.id)} disabled={busy === comment.id}>
                      {busy === comment.id ? "Resolving…" : "Resolve"}
                    </Button>
                  </div>
                ) : null}
              </div>
            ))}
          </div>
        ) : (
          <p className="tf-muted" style={{ margin: "10px 0 0" }}>No questions yet.</p>
        )}
        <div style={{ marginTop: 16, borderTop: "1px solid var(--tf-line)", paddingTop: 14 }}>
          {mode === "public" ? (
            <div className="tf-form-grid" style={{ marginBottom: 10 }}>
              <label className="tf-field">Name
                <input className="tf-input" value={commentName} onChange={(event) => setCommentName(event.target.value)} />
              </label>
              <label className="tf-field">Email (optional)
                <input className="tf-input" type="email" value={commentEmail} onChange={(event) => setCommentEmail(event.target.value)} />
              </label>
            </div>
          ) : null}
          <label className="tf-field">Add a comment
            <textarea className="tf-textarea" style={{ minHeight: 76 }} value={commentBody} onChange={(event) => setCommentBody(event.target.value)} />
          </label>
          <div className="tf-actions" style={{ marginTop: 10 }}>
            <Button
              onClick={() => void submitComment()}
              disabled={busy !== null || !commentBody.trim() || (mode === "public" && !commentName.trim())}
            >
              {busy === "comment" ? "Posting…" : mode === "public" ? "Post question" : "Post reply"}
            </Button>
          </div>
        </div>
        {error ? <div className="tf-error" role="alert">{error}</div> : null}
        {notice ? <div className="tf-notice ok" role="status" style={{ marginTop: 10, marginBottom: 0 }}><span>{notice}</span></div> : null}
      </Card>
    </div>
  );
}
