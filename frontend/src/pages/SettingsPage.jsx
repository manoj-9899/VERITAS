import { ExternalLink, Lock, Server, Settings as SettingsIcon } from "lucide-react";
import { StatusBadge } from "../components/common/StatusBadge.jsx";
import { ModuleReadinessPanel } from "../components/dashboard/ModuleReadinessPanel.jsx";
import { SystemHealthPanel } from "../components/dashboard/SystemHealthPanel.jsx";
import { DataTable } from "../components/ui/DataTable.jsx";
import { PageHeader } from "../components/ui/PageHeader.jsx";
import { Panel } from "../components/ui/Panel.jsx";
import { ENV } from "../config/env.js";

/**
 * Runtime configuration, localhost boundary checks, live SQLite/subsystem telemetry, and local API inspection.
 */
export function SettingsPage({
  connectionState,
  healthData,
  infoData = null,
  error = null,
  lastCheckedAt = null,
}) {
  return (
    <div className="space-y-8">
      <PageHeader
        title="Platform Configuration & Boundaries"
        description="Read-only operational configuration, localhost isolation verification, backend diagnostics, and API documentation links."
        actions={
          <a
            href={`${ENV.API_BASE_URL}/docs`}
            target="_blank"
            rel="noreferrer"
            className="vt-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
          >
            <span>Open Swagger /docs</span>
            <ExternalLink aria-hidden="true" className="h-3.5 w-3.5 text-[#347A6A]" />
          </a>
        }
      />

      <Panel
        title="Web Console Runtime Telemetry"
        icon={SettingsIcon}
        badge={
          <StatusBadge
            variant={connectionState}
            label={
              connectionState === "connected"
                ? "Backend Reachable"
                : connectionState === "checking"
                  ? "Probing Backend"
                  : "Backend Disconnected"
            }
          />
        }
        headingId="settings-heading"
      >
        <dl className="grid gap-4 sm:grid-cols-2">
          <div className="veritas-subpanel p-4">
            <dt className="text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
              Configured API Base URL
            </dt>
            <dd className="mt-1.5 font-mono text-sm text-[#202824]">
              {ENV.API_BASE_URL}
            </dd>
          </div>

          <div className="veritas-subpanel p-4">
            <dt className="text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
              Runtime Mode
            </dt>
            <dd className="mt-1.5 font-mono text-sm text-[#202824]">
              {healthData?.mode || "offline (default)"}
            </dd>
          </div>

          <div className="veritas-subpanel p-4">
            <dt className="text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
              Health Poll Interval
            </dt>
            <dd className="mt-1.5 font-mono text-sm text-[#202824] tabular-nums">
              {ENV.HEALTH_POLL_INTERVAL_MS / 1000}s
            </dd>
          </div>

          <div className="veritas-subpanel p-4">
            <dt className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
              <Lock aria-hidden="true" className="h-3.5 w-3.5 text-[#27845B]" />
              <span>Private Key &amp; Plaintext Isolation</span>
            </dt>
            <dd className="mt-1.5 text-xs leading-relaxed text-[#69736D]">
              Recipient private keys never leave the PySide6 local vault. Plaintext uploaded PDFs and
              suspected leak PDFs are never persisted unencrypted on disk.
            </dd>
          </div>
        </dl>
      </Panel>

      <SystemHealthPanel
        connectionState={connectionState}
        healthData={healthData}
        error={error}
        lastCheckedAt={lastCheckedAt}
      />

      <ModuleReadinessPanel infoData={infoData} connectionState={connectionState} />

      <Panel
        title="Localhost Port Allocation (127.0.0.1 Only)"
        subtitle="All operational services bind strictly to loopback addresses"
        icon={Server}
        headingId="ports-heading"
        noPadding
      >
        <DataTable
          columns={[
            { key: "service", label: "Service" },
            { key: "endpoint", label: "Endpoint" },
            { key: "role", label: "Role" },
          ]}
        >
          <tr className="hover:bg-[#F7F6F2]">
            <td className="px-5 py-3 font-medium text-[#202824]">Web Operations Console</td>
            <td className="px-5 py-3 font-mono text-[#347A6A]">http://127.0.0.1:5173</td>
            <td className="px-5 py-3 text-[#69736D]">React + Vite Administrator &amp; Investigator UI</td>
          </tr>
          <tr className="hover:bg-[#F7F6F2]">
            <td className="px-5 py-3 font-medium text-[#202824]">FastAPI Backend</td>
            <td className="px-5 py-3 font-mono text-[#347A6A]">http://127.0.0.1:8000</td>
            <td className="px-5 py-3 text-[#69736D]">Encryption, distribution, provenance verification &amp; attribution</td>
          </tr>
          <tr className="hover:bg-[#F7F6F2]">
            <td className="px-5 py-3 font-medium text-[#202824]">Validators 1–4</td>
            <td className="px-5 py-3 font-mono text-[#347A6A]">http://127.0.0.1:8101–8104</td>
            <td className="px-5 py-3 text-[#69736D]">Independent ML-DSA-65 replicated 3-of-4 consensus nodes</td>
          </tr>
        </DataTable>
      </Panel>
    </div>
  );
}
