import { createContext, useContext, useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, NavLink, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";

import { getMe, logout, type Me } from "./api";
import { ActionsPage } from "./pages/Actions";
import { ActionDetailPage } from "./pages/ActionDetail";
import { AgentsPage } from "./pages/Agents";
import { AnalyticsPage } from "./pages/Analytics";
import { ApprovalsPage } from "./pages/Approvals";
import { AgentDetailPage } from "./pages/AgentDetail";
import { EvidencePage } from "./pages/Evidence";
import { EvidenceDetailPage } from "./pages/EvidenceDetail";
import { TransitionsPage } from "./pages/Transitions";
import { IntegrationsPage } from "./pages/Integrations";
import { ToolsPage } from "./pages/Tools";
import { InvitePage } from "./pages/Invite";
import { KeysPage } from "./pages/Keys";
import { LoginPage } from "./pages/Login";
import { OverviewPage } from "./pages/Overview";
import { PoliciesPage } from "./pages/Policies";
import { QuickstartPage } from "./pages/Quickstart";
import { PublicEvidencePage } from "./pages/PublicEvidence";
import { PublicVerifyPage } from "./pages/PublicVerify";
import { ReviewsPage } from "./pages/Reviews";
import { SettingsPage } from "./pages/Settings";
import { TeamPage } from "./pages/Team";
import { CommandPalette } from "./components/CommandPalette";
import { NotificationCenter } from "./components/NotificationCenter";
import { ShortcutsModal } from "./components/ShortcutsModal";
import { applyDesign, readMode, type DesignMode } from "./design";

interface Workspace {
  me: Me;
  environmentId: string;
  setEnvironmentId: (id: string) => void;
  refresh: () => Promise<unknown>;
}

const WorkspaceContext = createContext<Workspace | null>(null);

export function useWorkspace(): Workspace {
  const value = useContext(WorkspaceContext);
  if (!value) throw new Error("Workspace context is not available");
  return value;
}

export function App() {
  const navigate = useNavigate();
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [mode, setMode] = useState<DesignMode>(readMode);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const meQuery = useQuery({ queryKey: ["me"], queryFn: getMe, retry: false });
  const [environmentId, setEnvironmentIdState] = useState(
    () => localStorage.getItem("tessera.environment") ?? "",
  );
  const location = useLocation();
  const publicVerify = location.pathname.startsWith("/verify/");
  const publicInvite = location.pathname.startsWith("/invite/");
  const publicEvidence = location.pathname.startsWith("/evidence/share/");

  useEffect(() => {
    applyDesign(mode);
  }, [mode]);

  useEffect(() => {
    setMobileNavOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    function isEditable(target: EventTarget | null): boolean {
      if (!(target instanceof HTMLElement)) return false;
      return (
        target.tagName === "INPUT" ||
        target.tagName === "TEXTAREA" ||
        target.tagName === "SELECT" ||
        target.isContentEditable
      );
    }
    function onKeyDown(event: KeyboardEvent) {
      if (publicVerify || publicInvite || publicEvidence) return;
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((current) => !current);
        return;
      }
      if (event.key === "?" && !isEditable(event.target)) {
        event.preventDefault();
        setShortcutsOpen(true);
        return;
      }
      if (event.altKey && !event.metaKey && !event.ctrlKey) {
        const paths: Record<string, string> = {
          "1": "/",
          "2": "/analytics",
          "3": "/actions",
          "4": "/agents",
          "5": "/integrations",
          "6": "/evidence",
        };
        const path = paths[event.key];
        if (path) {
          event.preventDefault();
          navigate(path);
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [navigate, publicEvidence, publicInvite, publicVerify]);

  function selectMode(next: DesignMode) {
    setMode(next);
  }

  useEffect(() => {
    if (!meQuery.data) return;
    if (environmentId && meQuery.data.environments.some((environment) => environment.id === environmentId)) {
      return;
    }
    const first = meQuery.data.environments[0]?.id ?? "";
    setEnvironmentIdState(first);
    if (first) localStorage.setItem("tessera.environment", first);
  }, [environmentId, meQuery.data]);

  function setEnvironmentId(id: string) {
    setEnvironmentIdState(id);
    localStorage.setItem("tessera.environment", id);
  }

  const workspace = useMemo<Workspace | null>(() => {
    if (!meQuery.data) return null;
    return {
      me: meQuery.data,
      environmentId,
      setEnvironmentId,
      refresh: () => meQuery.refetch(),
    };
  }, [environmentId, meQuery.data]);

  if (publicVerify) {
    return (
      <Routes>
        <Route path="/verify/:token" element={<PublicVerifyPage />} />
      </Routes>
    );
  }

  if (publicInvite) {
    return (
      <Routes>
        <Route path="/invite/:token" element={<InvitePage />} />
      </Routes>
    );
  }

  if (publicEvidence) {
    return (
      <Routes>
        <Route path="/evidence/share/:token" element={<PublicEvidencePage />} />
      </Routes>
    );
  }

  if (meQuery.isLoading) {
    return <div className="tf-login"><div className="tf-login-card">Loading…</div></div>;
  }

  if (meQuery.isError || !workspace) {
    return <LoginPage />;
  }

  return (
    <WorkspaceContext.Provider value={workspace}>
      <div className="tf-app">
        <a className="tf-skip-link" href="#main">Skip to content</a>
        <aside className="tf-sidebar">
          <div className="tf-sidebar-head">
            <Link to="/" className="tf-brand">Tessera</Link>
            <button
              type="button"
              className="tf-nav-toggle"
              aria-expanded={mobileNavOpen}
              aria-controls="tf-primary-nav"
              onClick={() => setMobileNavOpen((open) => !open)}
            >
              {mobileNavOpen ? "Close" : "Menu"}
            </button>
          </div>
          <p className="tf-tagline">Proof of action for AI agents</p>
          <nav id="tf-primary-nav" className={`tf-nav${mobileNavOpen ? " open" : ""}`} aria-label="Primary">
            <NavLink to="/" end>Overview</NavLink>
            <NavLink to="/quickstart">Quickstart</NavLink>
            <NavLink to="/analytics">Analytics</NavLink>
            <NavLink to="/actions">Actions</NavLink>
            <NavLink to="/agents">Agents</NavLink>
            <NavLink to="/integrations">Integrations</NavLink>
            <NavLink to="/tools">Tool registry</NavLink>
            <NavLink to="/evidence">Evidence</NavLink>
            <NavLink to="/approvals">Approvals</NavLink>
            <NavLink to="/reviews">Reviews</NavLink>
            <NavLink to="/transitions">Transitions</NavLink>
            <NavLink to="/policies">Policies</NavLink>
            <NavLink to="/keys">Agent keys</NavLink>
            <NavLink to="/team">Team</NavLink>
            <NavLink to="/settings">Settings</NavLink>
          </nav>
          <div className="tf-sidebar-foot">
            <div>{workspace.me.org.name}</div>
            <div className="tf-muted" style={{ marginTop: 4 }}>{workspace.me.role} · {workspace.me.org.plan}</div>
            <button
              className="tf-btn ghost tf-signout-btn"
              onClick={async () => {
                const result = await logout();
                window.location.href = result.logoutUrl ?? "/";
              }}
            >
              Sign out
            </button>
          </div>
        </aside>
        <main className="tf-main" id="main" tabIndex={-1}>
          <header className="tf-topbar">
            <div className="tf-org">
              <label htmlFor="tf-environment-select">Environment</label>
              <select
                id="tf-environment-select"
                className="tf-select tf-env-select"
                value={workspace.environmentId}
                onChange={(event) => workspace.setEnvironmentId(event.target.value)}
              >
                {workspace.me.environments.map((environment) => (
                  <option key={environment.id} value={environment.id}>
                    {environment.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="tf-topbar-right">
              <button className="tf-search-trigger" onClick={() => setPaletteOpen(true)}>
                <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="8.5" cy="8.5" r="5" fill="none" stroke="currentColor" strokeWidth="1.5" /><path d="m12.5 12.5 4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" /></svg>
                <span>Search</span>
                <kbd aria-hidden="true">⌘K</kbd>
                <span className="tf-sr-only"> — open command palette</span>
              </button>
              <NotificationCenter />
              <button
                className="tf-btn ghost tf-theme-toggle"
                onClick={() => selectMode(mode === "dark" ? "light" : "dark")}
                aria-label={`Switch to ${mode === "dark" ? "light" : "dark"} mode`}
              >
                {mode === "dark" ? "Light" : "Dark"}
              </button>
              <span className="tf-muted">{workspace.me.user.email}</span>
            </div>
          </header>
          <div className="tf-page">
            <Routes>
              <Route path="/" element={<OverviewPage />} />
              <Route path="/quickstart" element={<QuickstartPage />} />
              <Route path="/analytics" element={<AnalyticsPage />} />
              <Route path="/actions" element={<ActionsPage />} />
              <Route path="/actions/:actionId" element={<ActionDetailPage />} />
              <Route path="/agents" element={<AgentsPage />} />
              <Route path="/agents/:agentId" element={<AgentDetailPage />} />
              <Route path="/integrations" element={<IntegrationsPage />} />
              <Route path="/tools" element={<ToolsPage />} />
              <Route path="/evidence" element={<EvidencePage />} />
              <Route path="/evidence/:packId" element={<EvidenceDetailPage />} />
              <Route path="/approvals" element={<ApprovalsPage />} />
              <Route path="/reviews" element={<ReviewsPage />} />
              <Route path="/transitions" element={<TransitionsPage />} />
              <Route path="/designs" element={<Navigate to="/" replace />} />
              <Route path="/policies" element={<PoliciesPage />} />
              <Route path="/keys" element={<KeysPage />} />
              <Route path="/team" element={<TeamPage />} />
              <Route path="/invite/:token" element={<InvitePage />} />
              <Route path="/settings" element={<SettingsPage />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </div>
        </main>
      </div>
      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
      {shortcutsOpen ? <ShortcutsModal onClose={() => setShortcutsOpen(false)} /> : null}
    </WorkspaceContext.Provider>
  );
}
