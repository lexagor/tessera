import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";

import { api, environmentQuery } from "../api";
import { useWorkspace } from "../App";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  ErrorState,
  Modal,
  PageHeader,
  Skeleton,
  formatDate,
} from "@tessera/ui";
import {
  DeltaCard,
  FrameworkGrid,
  GapList,
  ProofHealth,
  ReadinessCard,
  ReviewerChecklist,
} from "../components/Evidence";
import {
  FRAMEWORK_OPTIONS,
  isEvidenceSummary,
  readinessTone,
  type EvidencePack,
  type EvidenceSummary,
} from "../lib/evidence";

function day(value: Date): string {
  return value.toISOString().slice(0, 10);
}

export function EvidencePage() {
  const { environmentId } = useWorkspace();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [error, setError] = useState<string | null>(null);
  const [showBuild, setShowBuild] = useState(false);
  const [frameworks, setFrameworks] = useState<string[]>(FRAMEWORK_OPTIONS.map((item) => item.id));
  const [since, setSince] = useState(() => day(new Date(Date.now() - 30 * 86_400_000)));
  const [until, setUntil] = useState(() => day(new Date()));
  const [recipients, setRecipients] = useState("");
  const [scheduleCadence, setScheduleCadence] = useState<"daily" | "weekly" | "monthly">("weekly");
  const [scheduleEnabled, setScheduleEnabled] = useState(false);
  const [scheduleRecipients, setScheduleRecipients] = useState("");
  const [scheduleSlack, setScheduleSlack] = useState("");
  const [scheduleSlackClear, setScheduleSlackClear] = useState(false);
  const [scheduleNotice, setScheduleNotice] = useState<string | null>(null);

  const readiness = useQuery({
    queryKey: ["evidence-readiness", environmentId],
    queryFn: () => api<EvidenceSummary>(`/v1/evidence/readiness${environmentQuery(environmentId)}`),
    enabled: Boolean(environmentId),
  });
  const packs = useQuery({
    queryKey: ["evidence-packs", environmentId],
    queryFn: () =>
      api<{ items: EvidencePack[] }>(`/v1/evidence-packs${environmentQuery(environmentId)}`),
    enabled: Boolean(environmentId),
  });
  const schedule = useQuery({
    queryKey: ["evidence-schedule", environmentId],
    queryFn: () =>
      api<{
        enabled: boolean;
        cadence: "daily" | "weekly" | "monthly";
        frameworks: string[];
        sinceDays: number;
        recipients: string[];
        hasSlackWebhook: boolean;
        nextRunAt: string | null;
      }>(`/v1/evidence-schedule${environmentQuery(environmentId)}`),
    enabled: Boolean(environmentId),
  });
  useEffect(() => {
    if (!schedule.data) return;
    setScheduleEnabled(Boolean(schedule.data.enabled));
    setScheduleCadence(schedule.data.cadence ?? "weekly");
    setScheduleRecipients((schedule.data.recipients ?? []).join(", "));
  }, [schedule.data]);
  const saveSchedule = useMutation({
    mutationFn: () =>
      api(`/v1/evidence-schedule${environmentQuery(environmentId)}`, {
        method: "PUT",
        body: JSON.stringify({
          enabled: scheduleEnabled,
          cadence: scheduleCadence,
          frameworks: FRAMEWORK_OPTIONS.map((item) => item.id),
          sinceDays: 30,
          recipients: scheduleRecipients.split(",").map((item) => item.trim()).filter(Boolean),
          ...(scheduleSlackClear
            ? { slackWebhookUrl: "" }
            : scheduleSlack.trim()
              ? { slackWebhookUrl: scheduleSlack.trim() }
              : {}),
        }),
      }),
    onSuccess: async () => {
      setError(null);
      setScheduleNotice("Evidence schedule saved.");
      setScheduleSlack("");
      setScheduleSlackClear(false);
      await queryClient.invalidateQueries({ queryKey: ["evidence-schedule"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });
  const runSchedule = useMutation({
    mutationFn: () =>
      api<{ created: Array<{ id: string }> }>(`/v1/evidence-schedule/run${environmentQuery(environmentId)}`, {
        method: "POST",
        body: "{}",
      }),
    onSuccess: async (result) => {
      setError(null);
      setScheduleNotice(`Generated ${result.created.length} scheduled pack${result.created.length === 1 ? "" : "s"}.`);
      await queryClient.invalidateQueries({ queryKey: ["evidence-packs"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const create = useMutation({
    mutationFn: () =>
      api<{ id: string }>(`/v1/evidence-packs${environmentQuery(environmentId)}`, {
        method: "POST",
        body: JSON.stringify({
          frameworks,
          since,
          until,
          recipients: recipients.split(",").map((item) => item.trim()).filter(Boolean),
        }),
      }),
    onSuccess: async (pack) => {
      setError(null);
      setShowBuild(false);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["evidence-packs"] }),
        queryClient.invalidateQueries({ queryKey: ["evidence-readiness"] }),
      ]);
      navigate(`/evidence/${pack.id}`);
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const summary = readiness.data;
  const packItems = packs.data?.items ?? [];
  const latestDeltaSummary = useMemo(() => {
    for (const pack of packItems) {
      if (isEvidenceSummary(pack.summary) && pack.summary.delta) return pack.summary;
    }
    return summary;
  }, [packItems, summary]);

  function toggleFramework(id: string) {
    setFrameworks((current) =>
      current.includes(id) ? current.filter((item) => item !== id) : [...current, id],
    );
  }

  return (
    <>
      <PageHeader
        title="Evidence"
        subtitle="Answer a security reviewer with signed records, mapped controls, and a shareable pack."
        actions={
          <Button variant="primary" onClick={() => setShowBuild(true)} disabled={!environmentId}>
            Build evidence pack
          </Button>
        }
      />
      <ErrorBanner message={error} />
      {summary ? (
        <>
          <ReadinessCard summary={summary} />
          <div className="tf-evidence-top-grid">
            <DeltaCard summary={latestDeltaSummary ?? summary} />
            <ProofHealth summary={summary} />
          </div>
          <SectionTitle title="Framework coverage" note="Coverage is mapped evidence, not a certification." />
          <FrameworkGrid frameworks={summary.frameworks} />
          <div className="tf-evidence-bottom-grid">
            <GapList summary={summary} />
            <ReviewerChecklist summary={summary} />
          </div>
        </>
      ) : readiness.isLoading ? (
        <div className="tf-stat-row">
          {Array.from({ length: 4 }).map((_, index) => (
            <Card key={index}>
              <Skeleton width="42%" height={10} />
              <Skeleton width="60%" height={28} style={{ marginTop: 12 }} />
              <Skeleton width="76%" height={10} style={{ marginTop: 10 }} />
            </Card>
          ))}
        </div>
      ) : readiness.isError ? (
        <ErrorState
          title="Evidence posture is unavailable"
          message={readiness.error instanceof Error ? readiness.error.message : "Could not load evidence readiness."}
          action={<Button onClick={() => readiness.refetch()}>Retry</Button>}
        />
      ) : (
        <Card>
          <EmptyState title="No evidence posture yet">
            Create an environment, instrument an action, then build the first evidence pack.
          </EmptyState>
        </Card>
      )}

      <SectionTitle title="Evidence packs" note="Each pack is a signed snapshot with a reviewer report." />
      <Card>
        {packItems.length ? (
          <table className="tf-table">
            <thead>
              <tr><th>Created</th><th>Window</th><th>Scope</th><th>Readiness</th><th>Reviewer link</th><th /></tr>
            </thead>
            <tbody>
              {packItems.map((pack) => {
                const report = isEvidenceSummary(pack.summary);
                return (
                  <tr key={pack.id}>
                    <td>{formatDate(pack.created_at)}</td>
                    <td className="tf-muted">
                      {report ? `${formatDate(pack.summary.window.since)} – ${formatDate(pack.summary.window.until)}` : "Legacy pack"}
                    </td>
                    <td>{report ? (pack.summary.scope.type === "agent" ? `Agent ${pack.summary.scope.agentId}` : "Environment") : "—"}</td>
                    <td>
                      {report ? (
                        <div className="tf-pack-readiness">
                          <Badge tone={readinessTone(pack.summary.readiness.status)}>{pack.summary.readiness.score}%</Badge>
                          <span>{pack.summary.readiness.covered} covered{pack.summary.readiness.partial ? ` · ${pack.summary.readiness.partial} partial` : ""}</span>
                        </div>
                      ) : <Badge tone="muted">rebuild</Badge>}
                    </td>
                    <td>{pack.hasShare ? <Badge tone="ok">shared</Badge> : <span className="tf-muted">not shared</span>}</td>
                    <td>
                      <div className="tf-actions" style={{ justifyContent: "flex-end" }}>
                        {report ? <Link className="tf-btn ghost" to={`/evidence/${pack.id}`}>Review</Link> : null}
                        {pack.status === "ready" ? <a className="tf-btn ghost" href={pack.downloadUrl}>Download</a> : null}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        ) : (
          <EmptyState title="No evidence packs yet" action={<Button variant="primary" onClick={() => setShowBuild(true)}>Build the first pack</Button>}>
            A pack contains the signed archive, policy versions, authority transitions, anchors, and a
            reviewer-ready report.
          </EmptyState>
        )}
      </Card>

      <Card style={{ marginTop: 16 }}>
        <div className="tf-actions" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
          <div>
            <div className="tf-kpi-label">Scheduled packs</div>
            <h2 style={{ margin: "6px 0 4px", fontSize: 18 }}>Automatic evidence snapshots</h2>
            <p className="tf-muted" style={{ margin: 0, maxWidth: "66ch" }}>
              Generate a signed evidence pack on a cadence and email recipients or post a Slack
              notification when it is ready.
            </p>
          </div>
          <Badge tone={schedule.data?.enabled ? "ok" : "muted"}>
            {schedule.data?.enabled ? "enabled" : "disabled"}
          </Badge>
        </div>
        {scheduleNotice ? <div className="tf-notice ok" role="status" style={{ marginTop: 12, marginBottom: 0 }}><span>{scheduleNotice}</span></div> : null}
        <div className="tf-form-grid" style={{ marginTop: 14 }}>
          <label className="tf-field">Cadence
            <select className="tf-select" value={scheduleCadence} onChange={(event) => setScheduleCadence(event.target.value as typeof scheduleCadence)}>
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
              <option value="monthly">Monthly</option>
            </select>
          </label>
          <label className="tf-field">Email recipients (comma-separated)
            <input className="tf-input" value={scheduleRecipients} onChange={(event) => setScheduleRecipients(event.target.value)} placeholder="security@company.com" />
          </label>
          <label className="tf-field" style={{ gridColumn: "1 / -1" }}>Slack webhook URL (optional{schedule.data?.hasSlackWebhook ? " · configured" : ""})
            <input
              className="tf-input"
              type="password"
              value={scheduleSlack}
              onChange={(event) => {
                setScheduleSlack(event.target.value);
                setScheduleSlackClear(false);
              }}
              placeholder={schedule.data?.hasSlackWebhook ? "Paste a new URL to replace" : "https://hooks.slack.com/services/…"}
            />
            {schedule.data?.hasSlackWebhook ? (
              <span className="tf-check" style={{ marginTop: 4 }}>
                <input
                  type="checkbox"
                  checked={scheduleSlackClear}
                  onChange={(event) => setScheduleSlackClear(event.target.checked)}
                />
                Remove Slack webhook
              </span>
            ) : null}
          </label>
        </div>
        <div className="tf-actions" style={{ marginTop: 12 }}>
          <label className="tf-check">
            <input type="checkbox" checked={scheduleEnabled} onChange={(event) => setScheduleEnabled(event.target.checked)} />
            Enable schedule
          </label>
          <Button variant="primary" onClick={() => saveSchedule.mutate()} disabled={saveSchedule.isPending}>
            {saveSchedule.isPending ? "Saving…" : "Save schedule"}
          </Button>
          <Button onClick={() => runSchedule.mutate()} disabled={runSchedule.isPending}>
            {runSchedule.isPending ? "Generating…" : "Generate now"}
          </Button>
          {schedule.data?.nextRunAt ? (
            <span className="tf-muted" style={{ fontSize: 12 }}>Next run {formatDate(schedule.data.nextRunAt)}</span>
          ) : null}
        </div>
      </Card>

      {showBuild ? (
        <Modal title="Build evidence pack" onClose={() => setShowBuild(false)}>
          <p>Choose the scope, window, and frameworks a reviewer should see.</p>
          <div className="tf-form-grid">
            <label className="tf-field">Since
              <input className="tf-input" type="date" value={since} onChange={(event) => setSince(event.target.value)} />
            </label>
            <label className="tf-field">Until
              <input className="tf-input" type="date" value={until} onChange={(event) => setUntil(event.target.value)} />
            </label>
            <label className="tf-field" style={{ gridColumn: "1 / -1" }}>Recipients
              <input className="tf-input" placeholder="security@customer.com" value={recipients} onChange={(event) => setRecipients(event.target.value)} />
            </label>
          </div>
          <p className="tf-muted" style={{ marginTop: 10, fontSize: 12 }}>Packs cover the whole environment; the date range scopes the reviewer report and control coverage.</p>
          <div className="tf-field" style={{ marginTop: 14 }}>
            Frameworks
            <div className="tf-framework-picker">
              {FRAMEWORK_OPTIONS.map((framework) => (
                <label key={framework.id} className={`tf-check ${frameworks.includes(framework.id) ? "checked" : ""}`}>
                  <input
                    type="checkbox"
                    checked={frameworks.includes(framework.id)}
                    onChange={() => toggleFramework(framework.id)}
                  />
                  {framework.name}
                </label>
              ))}
            </div>
          </div>
          <div className="tf-modal-actions">
            <Button variant="ghost" onClick={() => setShowBuild(false)}>Cancel</Button>
            <Button
              variant="primary"
              onClick={() => create.mutate()}
              disabled={create.isPending || !frameworks.length}
            >
              {create.isPending ? "Building…" : "Build evidence pack"}
            </Button>
          </div>
        </Modal>
      ) : null}
    </>
  );
}

function SectionTitle({ title, note }: { title: string; note: string }) {
  return (
    <div className="tf-section-title">
      <h2>{title}</h2>
      <span>{note}</span>
    </div>
  );
}
