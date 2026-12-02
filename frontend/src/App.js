import { BrowserRouter, Routes, Route, Navigate, useLocation } from "react-router-dom";
import "./App.css";
import Login from "./Login/Login";
import Register from "./Register/Register";
import { TrialSignup, TrialVerify, TrialSetup } from "./Saas/TrialPages";   // v9.17.0 SaaS mode
import AccountsPage from "./Saas/AccountsPage";
import Dashboard from "./Dashboard/Dashboard";
import ForgotPage from "./ForgotPage/forgot-page";
import EnterOtp from "./EnterOtp/EnterOtp";
import ScanQR from "./ScanQR/ScanQR";
import VerifyOtp from "./VerifyOtp/VerifyOtp";
import InstallationProcess from "./InstallationProcess/InstallationProcess";
import ProtectedRoute from "./components/ProtectedRoute";
import ErrorBoundary from "./components/ErrorBoundary/ErrorBoundary";
import { LoadingProvider } from "./context/LoadingContext";
import Loader from "./components/Loader/Loader";
import { useEffect, useState } from "react";
import { registerLoaderCallbacks } from "./api/api";
import AgentCardGrid from "./Dashboard/AgentDashboard/AgentCardGrid";
import SOC2Report from "./Reports/SOC2Report";
import CompliancePage from "./Compliance/CompliancePage";
import BoardPage from "./Board/BoardPage";
import XdrPage from "./Xdr/XdrPage";
import SocPage from "./Soc/SocPage";
import SyslogPage from "./Syslog/SyslogPage";
import NetmonPage from "./Netmon/NetmonPage";
import WafPage from "./Waf/WafPage";
import DesktopPage from "./Desktop/DesktopPage";
import AiFlowsPage from "./AiFlows/AiFlowsPage";
import ApmPage from "./Apm/ApmPage";
import SettingsPage from "./Console/SettingsPage";
import CloudPage from "./Cloud/CloudPage";
import CloudMonPage from "./CloudMon/CloudMonPage";   // v9.2 cloud monitoring
import KubernetesPage from "./Kubernetes/KubernetesPage";   // v9.4 Kubernetes monitoring
import DashboardsPage from "./Dashboards/DashboardsPage";   // v9.2 dashboards
import VpnPage from "./Vpn/VpnPage";   // v9.1 site-to-site VPN
import AgentUpdatesPage from "./AgentUpdates/AgentUpdatesPage";   // v9.1 agent releases / one-click upgrades
import BackupsPage from "./Backups/BackupsPage";   // v9.3 backups to cloud buckets
import DatabasePage from "./Database/DatabasePage";   // v9.5.3 Administration -> Database
import RetentionPage from "./Retention/RetentionPage";   // v9.38.x Settings -> Data retention
import ContainersPage from "./Containers/ContainersPage";   // v9.4 containers (Docker / Podman / CRI, Kubernetes node agent)
import IdentityPage from "./Identity/IdentityPage";   // v9.1.1 Identity (AD / PAM / Entra)
import ActivityLogsPage from "./Console/ActivityLogsPage";
import GroupsPage from "./Console/GroupsPage";
import PoliciesPage from "./Console/PoliciesPage";
import { AccessProvider } from "./Access/AccessContext";
import AccessManagement from "./Access/AccessManagement";
import CapacityDashboard from "./Reports/CapacityDashboard";
import AgentInfoDashboard from "./Reports/AgentInfoDashboard";
import Unauthorized from "./pages/Unauthorized/Unauthorized";
import NotFound from "./pages/NotFound/NotFound";
import DbHealthPage from "./DbHealth/DbHealthPage";
import DbTrendsPage from "./DbHealth/DbTrendsPage";
import DbReplicationPage from "./DbHealth/DbReplicationPage";   // v9.1 primary / DR pairs
import EventsPage from "./Events/EventsPage";
import {
  RequireSession,
  RequireTempToken,
  TwoFactorProvider,
} from "./TwoFactor/TwoFactorContext";
import EnableTwoFactorPrompt from "./TwoFactor/EnableTwoFactorPrompt";
import TwoFactorSetup from "./TwoFactor/TwoFactorSetup";
import TwoFactorVerify from "./TwoFactor/TwoFactorVerify";
import EmailOtpVerify from "./TwoFactor/EmailOtpVerify";
import Messaging from "./Messaging/Messaging";
import AlertCentre from "./AlertSettings/AlertCentre";
import HuntPage from "./Edr/HuntPage";   // v9.19.0 EDR
import Storyline from "./Edr/Storyline";
import EppPage from "./Epp/EppPage";   // v9.20.0 endpoint protection
import PhishPage from "./Phish/PhishPage";   // v9.21.0 security awareness / phishing simulation
import IntegrationsPage from "./Integrations/IntegrationsPage";
import ThreatPage from "./Threat/ThreatPage";   // v9.1 threat intelligence
import VulnPage from "./Vulnerabilities/VulnPage";   // v9.3 vulnerabilities (replaces the VAPT menu)

/**
 * v9.3: VAPT became the Web scans tab of Vulnerabilities. Its old address (and
 * links to a scan, ?scan=31) keep working: the query string is carried over.
 */
function VaptToWebScans() {
  const { search } = useLocation();
  const sp = new URLSearchParams(search);
  sp.set("view", "web");
  return <Navigate to={{ pathname: "/app/vulnerabilities", search: `?${sp.toString()}` }} replace />;
}

/**
 * The old address for what is now /app/events.
 *
 * Plain <Navigate to="/app/events"> would drop the query string, and this
 * page keeps its whole view in it — severity, agent, window, page. A link
 * somebody shared last week would arrive stripped of everything it was sent
 * to show, which is worse than a 404 because it looks like it worked.
 */
function RenamedToEvents() {
  const { search } = useLocation();
  return <Navigate to={{ pathname: "/app/events", search }} replace />;
}

/**
 * Endpoints was a second menu entry for the agent list (one agent per
 * endpoint) and had no page. Its address now opens the agents table, keeping
 * any query string.
 */
function EndpointsToAgents() {
  const { search } = useLocation();
  const sp = new URLSearchParams(search);
  if (!sp.has("view")) sp.set("view", "table");
  return <Navigate to={{ pathname: "/app/agents", search: `?${sp.toString()}` }} replace />;
}

function AppContent() {
  const [isLoading, setIsLoading] = useState(false);

  useEffect(() => {
    // Register the loader callbacks with the API
    registerLoaderCallbacks(
      () => setIsLoading(true),
      () => setIsLoading(false),
    );
  }, []);

  return (
    <div className="App">
      <Loader isVisible={isLoading} />
      <BrowserRouter>
        <ErrorBoundary>
          {/* The pre-auth token lives here, in memory, for the length of one
              sign-in attempt. */}
          <TwoFactorProvider>
          <Routes>
          {/* Root → send users into the /app-prefixed app */}
          <Route path="/" element={<Navigate to="/app/login" replace />} />

          {/* Public Routes - No authentication required */}
          <Route path="/app" element={<Login />} />
          <Route path="/app/login" element={<Login />} />
          <Route path="/app/register" element={<Register />} />
          {/* v9.17.0 SaaS mode: trial sign-up (the pages say so themselves on an on-premises RADIS) */}
          <Route path="/app/trial" element={<TrialSignup />} />
          <Route path="/app/trial/verify" element={<TrialVerify />} />
          <Route path="/app/trial/setup" element={<TrialSetup />} />
          <Route path="/app/forgot-password" element={<ForgotPage />} />
          <Route path="/app/enter-otp" element={<EnterOtp />} />
          <Route path="/app/scan-qr" element={<ScanQR />} />
          <Route path="/app/verify-otp" element={<VerifyOtp />} />
          {/* 403 — full-screen, no app chrome; the guard redirects here */}
          <Route path="/app/unauthorized" element={<Unauthorized />} />

          {/* Two-step verification. Turning it on runs on a real session —
              that is what the API requires — so those two pages need a token;
              the challenge step needs a sign-in attempt in progress. */}
          <Route
            path="/app/2fa/enable"
            element={
              <RequireSession>
                <EnableTwoFactorPrompt />
              </RequireSession>
            }
          />
          <Route
            path="/app/2fa/setup"
            element={
              <RequireSession>
                <TwoFactorSetup />
              </RequireSession>
            }
          />
          <Route
            path="/app/2fa/verify"
            element={
              <RequireTempToken>
                <TwoFactorVerify />
              </RequireTempToken>
            }
          />
          <Route
            path="/app/2fa/email-otp"
            element={
              <RequireTempToken>
                <EmailOtpVerify />
              </RequireTempToken>
            }
          />

          {/* Protected Routes - Authentication required */}
          <Route
            path="/app/dashboard"
            element={<ProtectedRoute element={<Dashboard />} />}
          />
          {/* The agent list on its own (sidebar → Agents); Endpoints is an alias. */}
          <Route
            path="/app/agents"
            element={<ProtectedRoute element={<Dashboard mode="agents" />} />}
          />
          <Route path="/app/endpoints" element={<EndpointsToAgents />} />
          {/* Administration → Integrations: every integration and its live state. */}
          <Route
            path="/app/integrations"
            element={<ProtectedRoute element={<IntegrationsPage />} />}
          />
          <Route
            path="/app/installation"
            element={<ProtectedRoute element={<InstallationProcess />} />}
          />
          <Route
            path="/app/agentDetailsCard"
            element={<ProtectedRoute element={<AgentCardGrid />} />}
          />
          <Route path="/app/overview" element={<ProtectedRoute element={<BoardPage />} />} />
          <Route path="/app/xdr" element={<ProtectedRoute element={<XdrPage />} />} />
          <Route path="/app/xdr/:tab" element={<ProtectedRoute element={<XdrPage />} />} />
          <Route path="/app/xdr/desktop/:agent" element={<ProtectedRoute element={<XdrPage />} />} />{/* v9.3 desktop drill-down */}
          <Route path="/app/soc" element={<ProtectedRoute element={<SocPage />} withLayout={false} />} />
          <Route path="/app/syslog" element={<ProtectedRoute element={<SyslogPage />} />} />
          <Route path="/app/network" element={<ProtectedRoute element={<NetmonPage />} />} />
          <Route path="/app/desktop" element={<ProtectedRoute element={<DesktopPage />} withLayout={false} />} />
          <Route path="/app/waf" element={<ProtectedRoute element={<WafPage />} />} />
          <Route path="/app/email" element={<Navigate to="/app/xdr/email" replace />} />
          <Route path="/app/flows" element={<ProtectedRoute element={<AiFlowsPage />} />} />
          <Route path="/app/apm" element={<ProtectedRoute element={<ApmPage />} />} />
          <Route path="/app/vapt" element={<VaptToWebScans />} />   {/* v9.3: the web scanner is the Web scans tab of Vulnerabilities */}
          <Route path="/app/vulnerabilities" element={<ProtectedRoute element={<VulnPage />} />} />
          <Route path="/app/threat" element={<ProtectedRoute element={<ThreatPage />} />} />
          <Route path="/app/settings" element={<ProtectedRoute element={<SettingsPage />} />} />
          <Route path="/app/cloud" element={<ProtectedRoute element={<CloudPage />} />} />
          <Route path="/app/cloud-monitoring" element={<ProtectedRoute element={<CloudMonPage />} />} />
          <Route path="/app/kubernetes" element={<ProtectedRoute element={<KubernetesPage />} />} />{/* v9.4 */}
          <Route path="/app/dashboards" element={<ProtectedRoute element={<DashboardsPage />} />} />
          <Route path="/app/dashboards/explore" element={<ProtectedRoute element={<DashboardsPage explore />} />} />
          <Route path="/app/vpn" element={<ProtectedRoute element={<VpnPage />} />} />
          <Route path="/app/agent-updates" element={<ProtectedRoute element={<AgentUpdatesPage />} />} />
          <Route path="/app/backups" element={<ProtectedRoute element={<BackupsPage />} />} />
          <Route path="/app/database" element={<ProtectedRoute element={<DatabasePage />} />} />
          <Route path="/app/retention" element={<ProtectedRoute element={<RetentionPage />} />} />
          <Route path="/app/containers" element={<ProtectedRoute element={<ContainersPage />} />} />
          <Route path="/app/identity" element={<ProtectedRoute element={<IdentityPage />} />} />
          <Route path="/app/activity-logs" element={<ProtectedRoute element={<ActivityLogsPage />} />} />
          <Route path="/app/groups" element={<ProtectedRoute element={<GroupsPage />} />} />
          <Route path="/app/policies" element={<ProtectedRoute element={<PoliciesPage />} />} />
          <Route
            path="/app/compliance"
            element={<ProtectedRoute element={<CompliancePage />} />}
          />
          <Route
            path="/app/compliance/:tab"
            element={<ProtectedRoute element={<CompliancePage />} />}
          />
          <Route
            path="/app/reports/soc2"
            element={<ProtectedRoute element={<SOC2Report />} />}
          />
          <Route
            path="/app/reports/capacity1"
            element={<ProtectedRoute element={<CapacityDashboard />} />}
          />
          <Route
            path="/app/reports/capacity"
            element={<ProtectedRoute element={<CapacityDashboard />} />}
          />
          {/* Embedded Grafana dashboard, agent/OS switchable at runtime */}
          <Route
            path="/app/reports/agent-info"
            element={<ProtectedRoute element={<AgentInfoDashboard />} />}
          />

          {/* RBAC — self-contained, uses its own sign-in / role gate */}
          <Route path="/app/access"     element={<ProtectedRoute element={<AccessManagement />} />} />
          <Route path="/app/accounts"   element={<ProtectedRoute element={<AccountsPage />} />} />
          {/* v9.19.0 EDR */}
          <Route path="/app/xdr/protection" element={<ProtectedRoute element={<EppPage />} />} />
          <Route path="/app/xdr/hunt" element={<ProtectedRoute element={<HuntPage />} />} />
          <Route path="/app/xdr/storyline/:id" element={<ProtectedRoute element={<Storyline />} />} />
          {/* v9.21.0 security awareness */}
          <Route path="/app/awareness/phishing" element={<ProtectedRoute element={<PhishPage />} />} />

          {/* Messaging / Notifications — frontend-only broadcast composer */}
          <Route path="/app/messages1"   element={<ProtectedRoute element={<Messaging />} />} />

          {/* Channels — register/manage notification destinations */}
          {/* v9.18.0: "Messages" is "Alerts": alert settings + the channels (the address is unchanged) */}
          <Route path="/app/messages"   element={<ProtectedRoute element={<AlertCentre />} />} />

          {/*
            Role-based protection examples (ProtectedRoute now accepts `roles`
            and `perm`; omit both for an auth-only route as above):

              // only Admin (super_admin) or Manager (admin) may enter:
              <Route
                path="/reports/capacity"
                element={
                  <ProtectedRoute roles={["super_admin", "admin"]} element={<CapacityDashboard />} />
                }
              />

              // require a specific permission action instead of a role:
              <Route
                path="/access"
                element={<ProtectedRoute perm="manageUsers" element={<AccessManagement />} />}
              />

            Not signed in        -> /login (the attempted route is remembered).
            Signed in, no access -> /unauthorized (the 403 page).
          */}
          <Route path="/app/grafanaDashboard" element={<Navigate to="/app/dashboards" replace />} />

          {/* Every detection the agents raised, newest first. */}
          <Route
            path="/app/events"
            element={<ProtectedRoute element={<EventsPage />} />}
          />

          {/* The section was called Alerts until recently. */}
          <Route path="/app/alerts" element={<RenamedToEvents />} />

          {/* One database's stored health record. The services panel hands
              over ?agent=…&engine=…&service=… */}
          <Route
            path="/app/db-trends"
            element={<ProtectedRoute element={<DbTrendsPage />} />}
          />
          <Route
            path="/app/db-health"
            element={<ProtectedRoute element={<DbHealthPage />} />}
          />
          <Route path="/app/db-replication" element={<ProtectedRoute element={<DbReplicationPage />} />} />

          {/* Anything that matched none of the above — a mistyped, moved or
              stale address. Must stay last: it matches everything. */}
          {/* The design system documents itself from the live stylesheet,
              so it is deliberately open: it holds no data, and it is the
              quickest way to see whether a build carries the current CSS. */}
          {/* v9.18.0: the design system is a tab of Settings; the old address still works */}
          <Route path="/app/design-system" element={<Navigate to="/app/settings?tab=design" replace />} />

          <Route path="*" element={<NotFound />} />
          </Routes>
          </TwoFactorProvider>
        </ErrorBoundary>
      </BrowserRouter>
    </div>
  );
}

function App() {
  return (
    <LoadingProvider>
      <AccessProvider>
        <AppContent />
      </AccessProvider>
    </LoadingProvider>
  );
}

export default App;
