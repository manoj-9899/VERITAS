import { useEffect } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router";
import { AppShell } from "./components/layout/AppShell.jsx";
import { useSystemHealth } from "./hooks/useSystemHealth.js";
import { ModulePlaceholderPage } from "./pages/ModulePlaceholderPage.jsx";
import { OverviewPage } from "./pages/OverviewPage.jsx";
import { SettingsPage } from "./pages/SettingsPage.jsx";

const ROUTE_TITLES = {
  "/": "Overview",
  "/documents": "Documents",
  "/recipients": "Recipients",
  "/distribution": "Distribution",
  "/audit-ledger": "Audit Ledger",
  "/investigations": "Investigations",
  "/settings": "Settings",
};

export default function App() {
  const location = useLocation();
  const pageTitle = ROUTE_TITLES[location.pathname] || "Overview";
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
          element={<ModulePlaceholderPage moduleKey="investigations" />}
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
