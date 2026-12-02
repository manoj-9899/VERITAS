import { ExternalLink, Lock, Server, Settings as SettingsIcon } from "lucide-react";
import { StatusBadge } from "../components/common/StatusBadge.jsx";
import { PageHeader } from "../components/ui/PageHeader.jsx";
import { Panel } from "../components/ui/Panel.jsx";
import { ENV } from "../config/env.js";

/**
 * Runtime configuration, localhost boundary checks, and local API inspection.
 */
export function SettingsPage({ connectionState, healthData }) {
  return (
    <div className="space-y-6">
      <PageHeader
        breadcrumbs={[{ label: "Administrator Plane", to: "/" }, { label: "Settings" }]}
        title="Platform Configuration & Boundaries"
        description="Read-only operational configuration, localhost isolation verification, and API documentation links."
        actions={
          <a
            href={`${ENV.API_BASE_URL}/docs`}
            target="_blank"
            rel="noreferrer"
            className="vt-action-btn inline-flex items-center gap-1.5 rounded-md border border-[#26344b] bg-[#101726] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-sky-500/40"
          >
            <span>Open Swagger /docs</span>
            <ExternalLink aria-hidden="true" className="h-3.5 w-3.5 text-sky-400" />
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
            <dt className="text-[11px] font-medium uppercase tracking-wider text-[#93a3ba]">
              Configured API Base URL
            </dt>
            <dd className="mt-1.5 font-mono text-sm text-[#eef2f7]">
              {ENV.API_BASE_URL}
            </dd>
          </div>

          <div className="veritas-subpanel p-4">
            <dt className="text-[11px] font-medium uppercase tracking-wider text-[#93a3ba]">
              Runtime Mode
            </dt>
            <dd className="mt-1.5 font-mono text-sm text-[#eef2f7]">
              {healthData?.mode || "offline (default)"}
            </dd>
          </div>

          <div className="veritas-subpanel p-4">
            <dt className="text-[11px] font-medium uppercase tracking-wider text-[#93a3ba]">
              Health Poll Interval
            </dt>
            <dd className="mt-1.5 font-mono text-sm text-[#eef2f7] tabular-nums">
              {ENV.HEALTH_POLL_INTERVAL_MS / 1000}s
            </dd>
          </div>

          <div className="veritas-subpanel p-4">
            <dt className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#93a3ba]">
              <Lock aria-hidden="true" className="h-3.5 w-3.5 text-emerald-400" />
              <span>Private Key &amp; Plaintext Isolation</span>
            </dt>
            <dd className="mt-1.5 text-xs leading-relaxed text-slate-300">
              Recipient private keys never leave the PySide6 local vault. Plaintext uploaded PDFs and
              suspected leak PDFs are never persisted unencrypted on disk.
            </dd>
          </div>
        </dl>
      </Panel>

      <Panel
        title="Localhost Port Allocation (127.0.0.1 Only)"
        subtitle="All operational services bind strictly to loopback addresses"
        icon={Server}
        headingId="ports-heading"
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1c2638] text-[11px] uppercase tracking-wider text-[#93a3ba]">
                <th className="py-2.5 pr-4 font-semibold">Service</th>
                <th className="py-2.5 pr-4 font-semibold">Endpoint</th>
                <th className="py-2.5 font-semibold">Role</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c2638] text-slate-300">
              <tr>
                <td className="py-2.5 pr-4 font-medium text-[#eef2f7]">Web Operations Console</td>
                <td className="py-2.5 pr-4 font-mono text-sky-300">http://127.0.0.1:5173</td>
                <td className="py-2.5">React + Vite Administrator &amp; Investigator UI</td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4 font-medium text-[#eef2f7]">FastAPI Backend</td>
                <td className="py-2.5 pr-4 font-mono text-sky-300">http://127.0.0.1:8000</td>
                <td className="py-2.5">Encryption, distribution, provenance verification &amp; attribution</td>
              </tr>
              <tr>
                <td className="py-2.5 pr-4 font-medium text-[#eef2f7]">Validators 1–4</td>
                <td className="py-2.5 pr-4 font-mono text-sky-300">http://127.0.0.1:8101–8104</td>
                <td className="py-2.5">Independent ML-DSA-65 replicated 3-of-4 consensus nodes</td>
              </tr>
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
