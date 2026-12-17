import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api, type Usage } from "../api";
import { useWorkspace } from "../App";
import {
  Badge,
  Button,
  Card,
  CopyRow,
  EmptyState,
  ErrorBanner,
  PageHeader,
  formatDate,
} from "@tessera/ui";

interface BillingState {
  plan: string;
  status: string;
  customerId: string | null;
  subscriptionId: string | null;
  currentPeriodEnd: string | null;
  cancelAtPeriodEnd: boolean;
  usage: { used: number; limit: number };
  stripeConfigured: boolean;
}

interface AuditEvent {
  id: string;
  actor_type: string;
  action: string;
  target: string | null;
  created_at: string;
}

export function SettingsPage() {
  const { me, environmentId, refresh } = useWorkspace();
  const queryClient = useQueryClient();
  const [name, setName] = useState(me.org.name);
  const [envName, setEnvName] = useState("");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [webhookSecret, setWebhookSecret] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState("");
  const [retentionDays, setRetentionDays] = useState(String(me.org.retention_days ?? 365));
  const [scimToken, setScimToken] = useState<string | null>(null);
  const [ssoIssuer, setSsoIssuer] = useState("");
  const [ssoClientId, setSsoClientId] = useState("");
  const [ssoClientSecret, setSsoClientSecret] = useState("");
  const [ssoRedirectUri, setSsoRedirectUri] = useState("");
  const [ssoDomains, setSsoDomains] = useState("");
  const [ssoEmails, setSsoEmails] = useState("");
  const [ssoEnabled, setSsoEnabled] = useState(true);
  const [ssoNotice, setSsoNotice] = useState<string | null>(null);
  const [exportName, setExportName] = useState("");
  const [exportKind, setExportKind] = useState<"otlp_http" | "syslog_udp" | "webhook">("otlp_http");
  const [exportEndpoint, setExportEndpoint] = useState("");

  const usage = useQuery({
    queryKey: ["usage", environmentId],
    queryFn: () => api<Usage>(`/v1/usage?environmentId=${environmentId}`),
    enabled: Boolean(environmentId),
  });
  const audit = useQuery({
    queryKey: ["audit"],
    queryFn: () => api<{ items: AuditEvent[] }>("/v1/audit"),
  });
  const billing = useQuery({
    queryKey: ["billing"],
    queryFn: () => api<BillingState>("/v1/billing"),
  });
  const canManageWebhooks = me.role === "owner" || me.role === "admin";
  const webhooks = useQuery({
    queryKey: ["webhooks"],
    queryFn: () =>
      api<{ items: Array<{ id: string; url: string; events: string[]; active: boolean; created_at: string }> }>(
        "/v1/webhooks",
      ),
    enabled: canManageWebhooks,
  });
  const scimTokens = useQuery({
    queryKey: ["scim-tokens"],
    queryFn: () => api<{ items: Array<{ id: string; name: string; created_at: string; last_used_at: string | null; expires_at: string | null; revoked_at: string | null }> }>("/v1/scim-tokens"),
    enabled: me.role === "owner" || me.role === "admin",
  });
  const deliveries = useQuery({
    queryKey: ["webhook-deliveries"],
    queryFn: () =>
      api<{ items: Array<{ id: string; event: string; status: string; attempts: number; last_error: string | null; created_at: string }> }>(
        "/v1/webhook-deliveries",
      ),
    enabled: canManageWebhooks,
  });

  const saveOrg = useMutation({
    mutationFn: () =>
      api("/v1/org", { method: "PATCH", body: JSON.stringify({ name }) }),
    onSuccess: async () => {
      setError(null);
      refresh();
      await queryClient.invalidateQueries();
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const createEnvironment = useMutation({
    mutationFn: () =>
      api("/v1/environments", { method: "POST", body: JSON.stringify({ name: envName }) }),
    onSuccess: async () => {
      setEnvName("");
      setError(null);
      refresh();
      await queryClient.invalidateQueries();
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const createWebhook = useMutation({
    mutationFn: () =>
      api<{ secret: string }>("/v1/webhooks", {
        method: "POST",
        body: JSON.stringify({ url: webhookUrl, events: [] }),
      }),
    onSuccess: async (data) => {
      setWebhookSecret(data.secret);
      setWebhookUrl("");
      setError(null);
      await queryClient.invalidateQueries({ queryKey: ["webhooks"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const checkout = useMutation({
    mutationFn: (plan: "team" | "growth") =>
      api<{ url: string }>("/v1/billing/checkout", {
        method: "POST",
        body: JSON.stringify({ plan }),
      }),
    onSuccess: (data) => {
      if (data.url) window.location.href = data.url;
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const portal = useMutation({
    mutationFn: () => api<{ url: string }>("/v1/billing/portal", { method: "POST", body: "{}" }),
    onSuccess: (data) => {
      if (data.url) window.location.href = data.url;
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const createScimToken = useMutation({
    mutationFn: () =>
      api<{ token: string }>("/v1/scim-tokens", {
        method: "POST",
        body: JSON.stringify({ name: "Identity provider" }),
      }),
    onSuccess: async (data) => {
      setScimToken(data.token);
      setError(null);
      await queryClient.invalidateQueries({ queryKey: ["scim-tokens"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const revokeScimToken = useMutation({
    mutationFn: (id: string) => api(`/v1/scim-tokens/${id}`, { method: "DELETE" }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["scim-tokens"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const requestDeletion = useMutation({
    mutationFn: () =>
      api<{ purgeAfter: string }>("/v1/org/deletion-request", {
        method: "POST",
        body: JSON.stringify({ confirm: confirmDelete }),
      }),
    onSuccess: async () => {
      setConfirmDelete("");
      setError(null);
      refresh();
      await queryClient.invalidateQueries();
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const cancelDeletion = useMutation({
    mutationFn: () => api("/v1/org/deletion-cancel", { method: "POST", body: "{}" }),
    onSuccess: async () => {
      setError(null);
      refresh();
      await queryClient.invalidateQueries();
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const saveRetention = useMutation({
    mutationFn: () =>
      api("/v1/org/retention", {
        method: "PATCH",
        body: JSON.stringify({ retentionDays: Number(retentionDays) }),
      }),
    onSuccess: async () => {
      setError(null);
      await queryClient.invalidateQueries();
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const removeWebhook = useMutation({
    mutationFn: (id: string) => api(`/v1/webhooks/${id}`, { method: "DELETE" }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["webhooks"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  interface SsoView {
    configured: boolean;
    enabled: boolean;
    issuer: string | null;
    clientId: string | null;
    redirectUri: string | null;
    allowedDomains: string[];
    allowedEmails: string[];
    scopes: string;
    hasClientSecret: boolean;
  }
  const sso = useQuery({
    queryKey: ["sso"],
    queryFn: () => api<SsoView>("/v1/sso"),
    enabled: me.role === "owner" || me.role === "admin",
  });
  useEffect(() => {
    if (!sso.data?.configured) {
      if (!ssoRedirectUri) setSsoRedirectUri(`${window.location.origin}/auth/callback`);
      return;
    }
    setSsoIssuer(sso.data.issuer ?? "");
    setSsoClientId(sso.data.clientId ?? "");
    setSsoRedirectUri(sso.data.redirectUri ?? `${window.location.origin}/auth/callback`);
    setSsoDomains((sso.data.allowedDomains ?? []).join(", "));
    setSsoEmails((sso.data.allowedEmails ?? []).join(", "));
    setSsoEnabled(sso.data.enabled);
  }, [sso.data]);
  const saveSso = useMutation({
    mutationFn: () =>
      api<SsoView>("/v1/sso", {
        method: "PUT",
        body: JSON.stringify({
          enabled: ssoEnabled,
          issuer: ssoIssuer,
          clientId: ssoClientId,
          ...(ssoClientSecret.trim() ? { clientSecret: ssoClientSecret.trim() } : {}),
          redirectUri: ssoRedirectUri,
          allowedDomains: ssoDomains.split(",").map((item) => item.trim()).filter(Boolean),
          allowedEmails: ssoEmails.split(",").map((item) => item.trim()).filter(Boolean),
        }),
      }),
    onSuccess: async () => {
      setSsoClientSecret("");
      setSsoNotice("SSO configuration saved.");
      setError(null);
      await queryClient.invalidateQueries({ queryKey: ["sso"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });
  const removeSso = useMutation({
    mutationFn: () => api("/v1/sso", { method: "DELETE" }),
    onSuccess: async () => {
      setSsoNotice("SSO configuration removed.");
      await queryClient.invalidateQueries({ queryKey: ["sso"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const auditExports = useQuery({
    queryKey: ["audit-exports"],
    queryFn: () =>
      api<{ items: Array<{ id: string; name: string; kind: string; endpoint: string; enabled: boolean; createdAt: string }> }>(
        "/v1/audit-exports",
      ),
    enabled: canManageWebhooks,
  });
  const auditDeliveries = useQuery({
    queryKey: ["audit-export-deliveries"],
    queryFn: () =>
      api<{ items: Array<{ id: string; targetName: string | null; auditEventId: string; status: string; attempts: number; lastError: string | null; createdAt: string }>; summary: Record<string, number> }>(
        "/v1/audit-exports/deliveries",
      ),
    enabled: canManageWebhooks,
  });
  const createAuditExport = useMutation({
    mutationFn: () =>
      api("/v1/audit-exports", {
        method: "POST",
        body: JSON.stringify({ name: exportName, kind: exportKind, endpoint: exportEndpoint }),
      }),
    onSuccess: async () => {
      setExportName("");
      setExportEndpoint("");
      setError(null);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["audit-exports"] }),
        queryClient.invalidateQueries({ queryKey: ["audit-export-deliveries"] }),
      ]);
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });
  const removeAuditExport = useMutation({
    mutationFn: (id: string) => api(`/v1/audit-exports/${encodeURIComponent(id)}`, { method: "DELETE" }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["audit-exports"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });
  const retryAuditExports = useMutation({
    mutationFn: () => api("/v1/audit-exports/deliveries/retry", { method: "POST", body: "{}" }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["audit-export-deliveries"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  return (
    <>
      <PageHeader title="Settings" subtitle="Organization, environments, usage, webhooks, and audit." />
      <ErrorBanner message={error} />

      <div className="tf-grid" style={{ gridTemplateColumns: "1fr 1fr", alignItems: "start" }}>
        <Card>
          <h2 style={{ margin: 0, fontSize: 18 }}>Organization</h2>
          <label className="tf-field" style={{ marginTop: 12 }}>
            Workspace name
            <input className="tf-input" value={name} onChange={(event) => setName(event.target.value)} />
          </label>
          <div className="tf-actions" style={{ marginTop: 12 }}>
            <Button variant="primary" onClick={() => saveOrg.mutate()} disabled={saveOrg.isPending || !name.trim()}>
              {saveOrg.isPending ? "Saving…" : "Save"}
            </Button>
            <Badge tone="muted">{me.org.plan} plan</Badge>
          </div>
        </Card>

        <Card>
          <h2 style={{ margin: 0, fontSize: 18 }}>Environments</h2>
          <div className="tf-list" style={{ marginTop: 10 }}>
            {me.environments.map((environment) => (
              <div className="tf-list-row" key={environment.id}>
                <div>
                  <strong>{environment.name}</strong>
                  <div className="tf-mono tf-muted">{environment.broker_tenant}</div>
                </div>
                {environment.id === environmentId ? <Badge tone="ok">active</Badge> : null}
              </div>
            ))}
          </div>
          {me.role === "owner" || me.role === "admin" ? (
            <div className="tf-actions" style={{ marginTop: 14 }}>
              <input
                className="tf-input"
                aria-label="New environment name"
                style={{ maxWidth: 200 }}
                placeholder="Staging"
                value={envName}
                onChange={(event) => setEnvName(event.target.value)}
              />
              <Button
                onClick={() => createEnvironment.mutate()}
                disabled={createEnvironment.isPending || !envName.trim()}
              >
                Add environment
              </Button>
            </div>
          ) : null}
        </Card>
      </div>

      <div className="tf-grid" style={{ gridTemplateColumns: "1fr 1fr", marginTop: 16, alignItems: "start" }}>
        <Card>
          <h2 style={{ margin: 0, fontSize: 18 }}>Usage</h2>
          {usage.data ? (
            <>
              <div className="tf-kpi" style={{ marginTop: 12 }}>{usage.data.used.toLocaleString()}</div>
              <div className="tf-muted">of {usage.data.limit.toLocaleString()} actions this plan</div>
              <div style={{ height: 8, background: "var(--tf-surface-2)", borderRadius: 999, marginTop: 14, overflow: "hidden" }}>
                <div
                  style={{
                    height: "100%",
                    width: `${Math.min(100, Math.round((usage.data.used / usage.data.limit) * 100))}%`,
                    background: "var(--tf-accent)",
                  }}
                />
              </div>
            </>
          ) : (
            <p className="tf-muted">No usage yet.</p>
          )}
        </Card>

        <Card>
          <h2 style={{ margin: 0, fontSize: 18 }}>Audit log</h2>
          {audit.data?.items.length ? (
            <div className="tf-list" style={{ marginTop: 10 }}>
              {audit.data.items.slice(0, 8).map((event) => (
                <div className="tf-list-row" key={event.id}>
                  <div>
                    <div className="tf-mono">{event.action}</div>
                    <div className="tf-muted">{event.actor_type} · {event.target ?? "—"}</div>
                  </div>
                  <span className="tf-muted">{formatDate(event.created_at)}</span>
                </div>
              ))}
            </div>
          ) : (
            <EmptyState title="No audit events yet" />
          )}
        </Card>
      </div>

      <Card style={{ marginTop: 16 }}>
        <div className="tf-actions" style={{ justifyContent: "space-between" }}>
          <h2 style={{ margin: 0, fontSize: 18 }}>Billing</h2>
          <Badge tone={billing.data?.stripeConfigured ? "ok" : "muted"}>
            {billing.data?.stripeConfigured ? "Stripe connected" : "not configured"}
          </Badge>
        </div>
        {billing.data ? (
          <>
            <p className="tf-muted">
              Plan <strong>{billing.data.plan}</strong> · status{" "}
              <strong>{billing.data.status}</strong>
              {billing.data.currentPeriodEnd
                ? ` · renews ${formatDate(billing.data.currentPeriodEnd)}`
                : ""}
            </p>
            <div style={{ height: 8, background: "var(--tf-surface-2)", borderRadius: 999, overflow: "hidden" }}>
              <div
                style={{
                  height: "100%",
                  width: `${Math.min(100, Math.round((billing.data.usage.used / billing.data.usage.limit) * 100))}%`,
                  background: "var(--tf-accent)",
                }}
              />
            </div>
            <p className="tf-muted">
              {billing.data.usage.used.toLocaleString()} of{" "}
              {billing.data.usage.limit.toLocaleString()} actions this month
            </p>
            {billing.data.stripeConfigured ? (
              <div className="tf-actions">
                <Button
                  variant="primary"
                  onClick={() => checkout.mutate("team")}
                  disabled={checkout.isPending}
                >
                  Upgrade to Team
                </Button>
                <Button
                  onClick={() => checkout.mutate("growth")}
                  disabled={checkout.isPending}
                >
                  Upgrade to Growth
                </Button>
                {billing.data.customerId ? (
                  <Button onClick={() => portal.mutate()} disabled={portal.isPending}>
                    Manage billing
                  </Button>
                ) : null}
              </div>
            ) : (
              <p className="tf-muted">
                The hosted service is currently in free early access. Paid plans are not enabled
                for this workspace yet; usage limits still apply.
              </p>
            )}
          </>
        ) : (
          <p className="tf-muted">Loading billing…</p>
        )}
      </Card>

      {me.role === "owner" || me.role === "admin" ? (
      <Card style={{ marginTop: 16 }}>
        <div className="tf-actions" style={{ justifyContent: "space-between" }}>
          <h2 style={{ margin: 0, fontSize: 18 }}>Data controls</h2>
          <Badge tone="muted">owner/admin</Badge>
        </div>
        <p className="tf-muted">
          Export tenant metadata and the action read model as JSON. Broker receipts remain in the
          broker tenant and are available through evidence packs.
        </p>
        <div className="tf-actions">
          <Button onClick={() => window.location.assign("/v1/org/export")}>Export data</Button>
          <input
            className="tf-input"
            style={{ maxWidth: 160 }}
            type="number"
            min={30}
            max={3650}
            value={retentionDays}
            onChange={(event) => setRetentionDays(event.target.value)}
            aria-label="Retention days"
          />
          <Button
            onClick={() => saveRetention.mutate()}
            disabled={saveRetention.isPending || Number(retentionDays) < 30}
          >
            Save retention
          </Button>
        </div>
        {me.role === "owner" ? (
          <div style={{ marginTop: 18, borderTop: "1px solid var(--tf-line)", paddingTop: 14 }}>
            {me.org.deletion_scheduled_for ? (
              <>
                <p className="tf-muted">
                  Deletion requested. Purge date: <strong>{formatDate(me.org.deletion_scheduled_for)}</strong>.
                  Export anything you need before then.
                </p>
                <Button variant="danger" onClick={() => cancelDeletion.mutate()} disabled={cancelDeletion.isPending}>
                  Cancel deletion
                </Button>
              </>
            ) : (
              <>
                <p className="tf-muted">
                  Request workspace deletion. This records a 30-day grace period; it does not delete
                  broker receipts or evidence automatically. Operator purge follows the documented
                  data-lifecycle runbook.
                </p>
                <div className="tf-actions">
                  <input
                    className="tf-input"
                    aria-label={`Type the workspace name "${me.org.name}" to confirm deletion`}
                    style={{ maxWidth: 220 }}
                    placeholder={`Type "${me.org.name}"`}
                    value={confirmDelete}
                    onChange={(event) => setConfirmDelete(event.target.value)}
                  />
                  <Button
                    variant="danger"
                    onClick={() => requestDeletion.mutate()}
                    disabled={requestDeletion.isPending || confirmDelete !== me.org.name}
                  >
                    Request deletion
                  </Button>
                </div>
              </>
            )}
          </div>
        ) : null}
      </Card>

      ) : null}
      {me.role === "owner" || me.role === "admin" ? (
        <Card style={{ marginTop: 16 }}>
          <div className="tf-actions" style={{ justifyContent: "space-between" }}>
            <h2 style={{ margin: 0, fontSize: 18 }}>SCIM provisioning</h2>
            <Badge tone="muted">Users</Badge>
          </div>
          <p className="tf-muted">
            Create an organization-scoped token for your identity provider. Tokens are shown once
            and can provision users and admins in this workspace.
          </p>
          <div className="tf-actions">
            <Button variant="primary" onClick={() => createScimToken.mutate()} disabled={createScimToken.isPending}>
              {createScimToken.isPending ? "Creating…" : "Create SCIM token"}
            </Button>
          </div>
          {scimToken ? (
            <div style={{ marginTop: 12 }}>
              <p className="tf-muted">Store this token in your IdP now; it will not be shown again.</p>
              <CopyRow value={scimToken} />
            </div>
          ) : null}
          <div className="tf-list" style={{ marginTop: 12 }}>
            {scimTokens.data?.items.filter((token) => !token.revoked_at).map((token) => (
              <div className="tf-list-row" key={token.id}>
                <div>
                  <div>{token.name}</div>
                  <div className="tf-muted">
                    created {formatDate(token.created_at)}
                    {token.last_used_at ? ` · last used ${formatDate(token.last_used_at)}` : ""}
                    {token.expires_at ? ` · expires ${formatDate(token.expires_at)}` : ""}
                  </div>
                </div>
                <Button variant="danger" onClick={() => revokeScimToken.mutate(token.id)} disabled={revokeScimToken.isPending}>
                  Revoke
                </Button>
              </div>
            ))}
            {!scimTokens.data?.items.filter((token) => !token.revoked_at).length ? (
              <p className="tf-muted">No active SCIM tokens.</p>
            ) : null}
          </div>
        </Card>
      ) : null}

      {canManageWebhooks ? (
      <Card style={{ marginTop: 16 }}>
        <div className="tf-actions" style={{ justifyContent: "space-between" }}>
          <h2 style={{ margin: 0, fontSize: 18 }}>Webhooks</h2>
          <Badge tone="muted">signed deliveries</Badge>
        </div>
        <p className="tf-muted">
          Receive signed event deliveries for actions, evidence packs, verification links, keys,
          environments, and policies. Verify the `x-tessera-signature` header with your endpoint
          secret.
        </p>
        <div className="tf-actions">
          <input
            className="tf-input"
            aria-label="Webhook endpoint URL"
            style={{ maxWidth: 380 }}
            placeholder="https://example.com/tessera/webhook"
            value={webhookUrl}
            onChange={(event) => setWebhookUrl(event.target.value)}
          />
          <Button
            variant="primary"
            onClick={() => createWebhook.mutate()}
            disabled={createWebhook.isPending || !webhookUrl.trim()}
          >
            {createWebhook.isPending ? "Adding…" : "Add webhook"}
          </Button>
        </div>
        {webhookSecret ? (
          <p className="tf-muted" style={{ marginTop: 10 }}>
            Signing secret (shown once): <span className="tf-mono">{webhookSecret}</span>
          </p>
        ) : null}
        <div className="tf-list" style={{ marginTop: 14 }}>
          {webhooks.data?.items.map((webhook) => (
            <div className="tf-list-row" key={webhook.id}>
              <div>
                <div className="tf-mono">{webhook.url}</div>
                <div className="tf-muted">{webhook.events.join(", ") || "all events"}</div>
              </div>
              <div className="tf-actions">
                <Badge tone={webhook.active ? "ok" : "muted"}>{webhook.active ? "active" : "disabled"}</Badge>
                <Button variant="danger" onClick={() => removeWebhook.mutate(webhook.id)}>Remove</Button>
              </div>
            </div>
          ))}
          {!webhooks.data?.items.length ? <p className="tf-muted">No webhooks yet.</p> : null}
        </div>
        {deliveries.data?.items.length ? (
          <>
            <h3 style={{ marginTop: 18, fontSize: 14 }}>Recent deliveries</h3>
            <div className="tf-list">
              {deliveries.data.items.slice(0, 8).map((delivery) => (
                <div className="tf-list-row" key={delivery.id}>
                  <div>
                    <div className="tf-mono">{delivery.event}</div>
                    <div className="tf-muted">
                      attempts {delivery.attempts} · {formatDate(delivery.created_at)}
                    </div>
                  </div>
                  <Badge tone={delivery.status === "delivered" ? "ok" : delivery.status === "failed" ? "bad" : "warn"}>
                    {delivery.status}
                  </Badge>
                </div>
              ))}
            </div>
          </>
        ) : null}
      </Card>
      ) : null}

      {me.role === "owner" || me.role === "admin" ? (
        <Card style={{ marginTop: 16 }}>
          <div className="tf-actions" style={{ justifyContent: "space-between" }}>
            <h2 style={{ margin: 0, fontSize: 18 }}>Customer SSO (OIDC)</h2>
            <Badge tone={sso.data?.configured && sso.data.enabled ? "ok" : "muted"}>
              {sso.data?.configured ? (sso.data.enabled ? "configured" : "disabled") : "not configured"}
            </Badge>
          </div>
          <p className="tf-muted">
            Configure your own Okta, Microsoft Entra ID, or Google Workspace OIDC application for this
            workspace. Members sign in at <span className="tf-mono">/auth/login?org={me.org.slug}</span> or
            enter their work email on the login page.
          </p>
          <div className="tf-form-grid">
            <label className="tf-field">Issuer URL
              <input className="tf-input" value={ssoIssuer} onChange={(event) => setSsoIssuer(event.target.value)} placeholder="https://your-idp.example.com" disabled={me.role !== "owner"} />
            </label>
            <label className="tf-field">Client ID
              <input className="tf-input" value={ssoClientId} onChange={(event) => setSsoClientId(event.target.value)} disabled={me.role !== "owner"} />
            </label>
            <label className="tf-field">Client secret {sso.data?.hasClientSecret ? "(leave blank to keep)" : ""}
              <input className="tf-input" type="password" value={ssoClientSecret} onChange={(event) => setSsoClientSecret(event.target.value)} disabled={me.role !== "owner"} />
            </label>
            <label className="tf-field">Redirect URI
              <input className="tf-input" value={ssoRedirectUri} onChange={(event) => setSsoRedirectUri(event.target.value)} disabled={me.role !== "owner"} />
            </label>
            <label className="tf-field">Allowed email domains (comma-separated)
              <input className="tf-input" value={ssoDomains} onChange={(event) => setSsoDomains(event.target.value)} placeholder="company.com" disabled={me.role !== "owner"} />
            </label>
            <label className="tf-field">Allowed emails (comma-separated)
              <input className="tf-input" value={ssoEmails} onChange={(event) => setSsoEmails(event.target.value)} disabled={me.role !== "owner"} />
            </label>
          </div>
          <div className="tf-actions" style={{ marginTop: 12 }}>
            <label className="tf-check">
              <input type="checkbox" checked={ssoEnabled} onChange={(event) => setSsoEnabled(event.target.checked)} disabled={me.role !== "owner"} />
              Enabled
            </label>
            {me.role === "owner" ? (
              <>
                <Button variant="primary" onClick={() => saveSso.mutate()} disabled={saveSso.isPending || !ssoIssuer.trim() || !ssoClientId.trim() || !ssoRedirectUri.trim()}>
                  {saveSso.isPending ? "Saving…" : "Save SSO"}
                </Button>
                {sso.data?.configured ? (
                  <Button variant="danger" onClick={() => removeSso.mutate()} disabled={removeSso.isPending}>
                    Remove SSO
                  </Button>
                ) : null}
              </>
            ) : null}
          </div>
          {ssoNotice ? <p className="tf-muted" role="status" style={{ marginTop: 10 }}>{ssoNotice}</p> : null}
        </Card>
      ) : null}

      {canManageWebhooks ? (
        <Card style={{ marginTop: 16 }}>
          <div className="tf-actions" style={{ justifyContent: "space-between" }}>
            <h2 style={{ margin: 0, fontSize: 18 }}>Audit export &amp; SIEM</h2>
            <Badge tone="muted">durable retry queue</Badge>
          </div>
          <p className="tf-muted">
            Stream audit events to an OTLP/HTTP collector, syslog receiver, or webhook. Failed
            deliveries retry with exponential backoff (up to 8 attempts).
          </p>
          <div className="tf-actions">
            <input className="tf-input" style={{ maxWidth: 160 }} placeholder="Name" aria-label="Audit export name" value={exportName} onChange={(event) => setExportName(event.target.value)} />
            <select className="tf-select" style={{ maxWidth: 140 }} aria-label="Audit export kind" value={exportKind} onChange={(event) => setExportKind(event.target.value as typeof exportKind)}>
              <option value="otlp_http">OTLP HTTP</option>
              <option value="syslog_udp">Syslog UDP</option>
              <option value="webhook">Webhook</option>
            </select>
            <input className="tf-input" style={{ maxWidth: 340 }} placeholder={exportKind === "syslog_udp" ? "host:514" : "https://collector.example/v1/logs"} aria-label="Audit export endpoint" value={exportEndpoint} onChange={(event) => setExportEndpoint(event.target.value)} />
            <Button variant="primary" onClick={() => createAuditExport.mutate()} disabled={createAuditExport.isPending || !exportName.trim() || !exportEndpoint.trim()}>
              {createAuditExport.isPending ? "Adding…" : "Add target"}
            </Button>
          </div>
          <div className="tf-list" style={{ marginTop: 12 }}>
            {auditExports.data?.items.map((target) => (
              <div className="tf-list-row" key={target.id}>
                <div>
                  <strong>{target.name}</strong>
                  <div className="tf-mono tf-muted">{target.kind} · {target.endpoint}</div>
                </div>
                <div className="tf-actions">
                  <Badge tone={target.enabled ? "ok" : "muted"}>{target.enabled ? "enabled" : "disabled"}</Badge>
                  <Button variant="danger" onClick={() => removeAuditExport.mutate(target.id)} disabled={removeAuditExport.isPending}>Remove</Button>
                </div>
              </div>
            ))}
            {!auditExports.data?.items.length ? <p className="tf-muted">No audit export targets yet.</p> : null}
          </div>
          {auditDeliveries.data ? (
            <div style={{ marginTop: 16 }}>
              <div className="tf-actions" style={{ justifyContent: "space-between" }}>
                <div className="tf-muted">
                  pending {auditDeliveries.data.summary.pending ?? 0} · delivered {auditDeliveries.data.summary.delivered ?? 0} · dead {auditDeliveries.data.summary.dead ?? 0}
                </div>
                <Button onClick={() => retryAuditExports.mutate()} disabled={retryAuditExports.isPending}>
                  {retryAuditExports.isPending ? "Retrying…" : "Retry pending/dead"}
                </Button>
              </div>
              <div className="tf-list" style={{ marginTop: 8 }}>
                {auditDeliveries.data.items.slice(0, 8).map((delivery) => (
                  <div className="tf-list-row" key={delivery.id}>
                    <div>
                      <div className="tf-mono">{delivery.targetName ?? "target"} · {delivery.auditEventId.slice(0, 8)}</div>
                      <div className="tf-muted">attempts {delivery.attempts}{delivery.lastError ? ` · ${delivery.lastError}` : ""}</div>
                    </div>
                    <Badge tone={delivery.status === "delivered" ? "ok" : delivery.status === "dead" ? "bad" : "warn"}>{delivery.status}</Badge>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </Card>
      ) : null}
    </>
  );
}
