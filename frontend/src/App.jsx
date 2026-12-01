import { useEffect } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router";
import { AppShell } from "./components/layout/AppShell.jsx";
import { useSystemHealth } from "./hooks/useSystemHealth.js";
import { ModulePlaceholderPage } from "./pages/ModulePlaceholderPage.jsx";
import { OverviewPage } from "./pages/OverviewPage.jsx";
import { SettingsPage } from "./pages/SettingsPage.jsx";
import { InvestigationHistoryPage } from "./pages/investigations/InvestigationHistoryPage.jsx";
import { InvestigationReportDetailPage } from "./pages/investigations/InvestigationReportDetailPage.jsx";
import { InvestigatorOverviewPage } from "./pages/investigations/InvestigatorOverviewPage.jsx";
import { NewInvestigationPage } from "./pages/investigations/NewInvestigationPage.jsx";

const ROUTE_TITLES = {
  "/": "Overview",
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
  return "Overview";
}

export default function App() {
  const location = useLocation();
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
    document.title = `${pageTitle} | VERITAS Security Console`;
  }, [pageTitle]);

  return (
    <AppShell
      pageTitle={pageTitle}
      connectionState={connectionState}
      healthData={healthData}
      onRefreshHealth={refresh}
    >
      <Routes>
        <Route
          path="/"
          element={
            <OverviewPage
              connectionState={connectionState}
              healthData={healthData}
              infoData={infoData}
              error={error}
              lastCheckedAt={lastCheckedAt}
            />
          }
        />
        <Route
          path="/documents"
          element={<ModulePlaceholderPage moduleKey="documents" />}
        />
        <Route
          path="/recipients"
          element={<ModulePlaceholderPage moduleKey="recipients" />}
        />
        <Route
          path="/distribution"
          element={<ModulePlaceholderPage moduleKey="distribution" />}
        />
        <Route
          path="/audit-ledger"
          element={<ModulePlaceholderPage moduleKey="ledger" />}
        />
        <Route
          path="/investigations"
          element={<InvestigatorOverviewPage />}
        />
        <Route
          path="/investigations/new"
          element={<NewInvestigationPage />}
        />
        <Route
          path="/investigations/history"
          element={<InvestigationHistoryPage />}
        />
        <Route
          path="/investigations/reports/:reportId"
          element={<InvestigationReportDetailPage />}
        />
        <Route
          path="/settings"
          element={
            <SettingsPage
              connectionState={connectionState}
              healthData={healthData}
            />
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AppShell>
  );
}
