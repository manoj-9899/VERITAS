import { useEffect } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router";
import { AppShell } from "./components/layout/AppShell.jsx";
import { AuthProvider, useAuth } from "./context/AuthContext.jsx";
import { useSystemHealth } from "./hooks/useSystemHealth.js";
import { LoginPage } from "./pages/LoginPage.jsx";
import { NotFoundPage } from "./pages/NotFoundPage.jsx";
import { OverviewPage } from "./pages/OverviewPage.jsx";
import { SettingsPage } from "./pages/SettingsPage.jsx";
import { AuditLedgerPage } from "./pages/admin/AuditLedgerPage.jsx";
import { DistributionPage } from "./pages/admin/DistributionPage.jsx";
import { DocumentsPage } from "./pages/admin/DocumentsPage.jsx";
import { RecipientsPage } from "./pages/admin/RecipientsPage.jsx";
import { InvestigationHistoryPage } from "./pages/investigations/InvestigationHistoryPage.jsx";
import { InvestigationReportDetailPage } from "./pages/investigations/InvestigationReportDetailPage.jsx";
import { InvestigatorOverviewPage } from "./pages/investigations/InvestigatorOverviewPage.jsx";
import { NewInvestigationPage } from "./pages/investigations/NewInvestigationPage.jsx";

const ROUTE_TITLES = {
  "/": "Security Overview",
  "/documents": "Documents",
  "/recipients": "Recipients",
  "/distribution": "Distribution",
  "/audit-ledger": "Audit Ledger",
  "/investigations": "Investigator Overview",
  "/investigations/new": "New Investigation",
  "/investigations/history": "Investigation History",
  "/settings": "Settings",
};

function resolvePageTitle(pathname) {
  if (ROUTE_TITLES[pathname]) return ROUTE_TITLES[pathname];
  if (pathname.startsWith("/investigations/reports/")) return "Attribution Report Details";
  return "Route Not Bound";
}

function AuthenticatedWorkspace() {
  const location = useLocation();
  const { authState, authUser, signIn, signOut } = useAuth();
  const pageTitle = resolvePageTitle(location.pathname);
  const {
    connectionState,
    healthData,
    infoData,
    error,
    lastCheckedAt,
    refresh,
  } = useSystemHealth();

  useEffect(() => {
    if (authState === "authenticated") {
      document.title = `${pageTitle} | VERITAS`;
    } else {
      document.title = "Sign In | VERITAS";
    }
  }, [authState, pageTitle]);

  if (authState === "checking") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#F7F6F2] text-xs font-medium text-[#69736D]">
        Verifying local VERITAS session...
      </div>
    );
  }

  if (authState !== "authenticated" || !authUser) {
    return (
      <LoginPage
        onSignIn={signIn}
        connectionState={connectionState}
        onRefreshHealth={refresh}
      />
    );
  }

  const isInvestigator = authUser.role === "investigator";

  return (
    <AppShell
      pageTitle={pageTitle}
      connectionState={connectionState}
      healthData={healthData}
      lastCheckedAt={lastCheckedAt}
      onRefreshHealth={refresh}
      authUser={authUser}
      onSignOut={signOut}
    >
      <Routes>
        {isInvestigator ? (
          <>
            <Route path="/" element={<Navigate to="/investigations" replace />} />
            <Route path="/investigations" element={<InvestigatorOverviewPage />} />
            <Route path="/investigations/new" element={<NewInvestigationPage />} />
            <Route path="/investigations/history" element={<InvestigationHistoryPage />} />
            <Route
              path="/investigations/reports/:reportId"
              element={<InvestigationReportDetailPage />}
            />
            <Route path="/documents" element={<Navigate to="/investigations" replace />} />
            <Route path="/recipients" element={<Navigate to="/investigations" replace />} />
            <Route path="/distribution" element={<Navigate to="/investigations" replace />} />
            <Route path="/audit-ledger" element={<Navigate to="/investigations" replace />} />
            <Route path="/settings" element={<Navigate to="/investigations" replace />} />
            <Route path="*" element={<NotFoundPage />} />
          </>
        ) : (
          <>
            <Route
              path="/"
              element={
                <OverviewPage
                  connectionState={connectionState}
                  healthData={healthData}
                />
              }
            />
            <Route path="/documents" element={<DocumentsPage />} />
            <Route path="/recipients" element={<RecipientsPage />} />
            <Route path="/distribution" element={<DistributionPage />} />
            <Route path="/audit-ledger" element={<AuditLedgerPage />} />
            <Route
              path="/settings"
              element={
                <SettingsPage
                  connectionState={connectionState}
                  healthData={healthData}
                  infoData={infoData}
                  error={error}
                  lastCheckedAt={lastCheckedAt}
                />
              }
            />
            <Route path="/investigations/*" element={<Navigate to="/" replace />} />
            <Route path="*" element={<NotFoundPage />} />
          </>
        )}
      </Routes>
    </AppShell>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <AuthenticatedWorkspace />
    </AuthProvider>
  );
}
