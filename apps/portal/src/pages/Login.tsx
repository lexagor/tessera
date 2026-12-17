import { useState } from "react";
import { useQuery } from "@tanstack/react-query";

import { getAuthConfig } from "../api";

export function LoginPage() {
  const config = useQuery({ queryKey: ["auth-config"], queryFn: getAuthConfig, retry: false });
  const [email, setEmail] = useState("");
  const [ssoError, setSsoError] = useState<string | null>(null);
  const [ssoBusy, setSsoBusy] = useState(false);

  async function discoverSso() {
    const value = email.trim().toLowerCase();
    if (!value) return;
    setSsoBusy(true);
    setSsoError(null);
    try {
      const response = await fetch(`/auth/sso/discover?email=${encodeURIComponent(value)}`);
      const body = (await response.json().catch(() => ({}))) as {
        sso?: boolean;
        loginUrl?: string;
        error?: string;
      };
      if (body.sso && body.loginUrl) {
        window.location.href = body.loginUrl;
        return;
      }
      if (config.data?.oidc) {
        window.location.href = `/auth/login?email=${encodeURIComponent(value)}`;
        return;
      }
      setSsoError(body.error ?? "No workspace SSO is configured for that email domain.");
    } catch {
      setSsoError("Could not look up workspace SSO.");
    } finally {
      setSsoBusy(false);
    }
  }

  return (
    <main className="tf-login">
      <div className="tf-login-card">
        <p className="tf-kpi-label">Tessera</p>
        <h1>Prove every agent action.</h1>
        <p>
          Sign in to your workspace to see actions, generate verification links, and export
          evidence for your enterprise reviewers.
        </p>
        <div className="tf-actions" style={{ marginTop: 22 }}>
          {config.data?.oidc === true ? (
            <a className="tf-btn primary" href="/auth/login">Continue with SSO</a>
          ) : null}
          {config.data?.devAuth ? (
            <a className="tf-btn ghost" href="/auth/dev-login">Dev sign in</a>
          ) : null}
        </div>
        <form
          style={{ marginTop: 22 }}
          onSubmit={(event) => {
            event.preventDefault();
            void discoverSso();
          }}
        >
          <label className="tf-field" htmlFor="sso-email">
            Work email (organization SSO)
            <input
              id="sso-email"
              className="tf-input"
              type="email"
              autoComplete="email"
              placeholder="you@company.com"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
          </label>
          <div className="tf-actions" style={{ marginTop: 10 }}>
            <button className="tf-btn" type="submit" disabled={ssoBusy || !email.trim()}>
              {ssoBusy ? "Looking up…" : "Continue with workspace SSO"}
            </button>
          </div>
          {ssoError ? <p className="tf-muted" role="alert" style={{ marginTop: 10 }}>{ssoError}</p> : null}
        </form>
        <p className="tf-muted" style={{ marginTop: 18, fontSize: 12 }}>
          Access is invite-only. Ask your workspace owner for an invitation.
        </p>
      </div>
    </main>
  );
}
