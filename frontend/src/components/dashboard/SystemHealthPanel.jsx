import { AlertTriangle, Database, Server, Terminal } from "lucide-react";
import { ENV } from "../../config/env.js";
import { StatusBadge } from "../common/StatusBadge.jsx";
import { Panel } from "../ui/Panel.jsx";

/**
 * Displays live /api/system/health telemetry and actionable localhost recovery guidance.
 */
export function SystemHealthPanel({
  connectionState,
  healthData,
  error,
  lastCheckedAt,
}) {
  const formattedTime = lastCheckedAt
    ? new Date(lastCheckedAt).toLocaleTimeString()
    : "Not checked yet";

  const badge = (
    <StatusBadge
      variant={connectionState}
      label={
        connectionState === "connected"
          ? "Connected"
          : connectionState === "checking"
            ? "Probing"
            : "Disconnected"
      }
    />
  );

  return (
    <Panel
      title="Backend & SQLite Telemetry"
      subtitle="Live connectivity to the local FastAPI control plane"
      icon={Server}
      badge={badge}
      headingId="system-health-heading"
    >
      {connectionState === "disconnected" && error && (
        <div
          role="alert"
          className="mb-4 rounded-lg border border-[#C34D4D]/25 bg-[#FCEAEA] p-4 text-sm text-[#202824]"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle
              aria-hidden="true"
              className="mt-0.5 h-4 w-4 shrink-0 text-[#C34D4D]"
            />
            <div className="min-w-0 flex-1">
              <p className="font-medium text-[#202824]">{error.message}</p>
              <p className="mt-2 text-xs text-[#69736D]">
                Start the local VERITAS stack from the repository root:
              </p>
              <pre className="mt-2 overflow-x-auto rounded border border-[#C34D4D]/25 bg-[#FFFFFF] px-3 py-2 font-mono text-xs text-[#202824]">
                ./scripts/start_all.sh
              </pre>
            </div>
          </div>
        </div>
      )}

      <dl className="grid gap-3 sm:grid-cols-2">
        <div className="veritas-subpanel p-3.5">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
            Health Endpoint
          </dt>
          <dd className="mt-1 truncate font-mono text-xs text-[#202824]">
            {ENV.API_BASE_URL}/api/system/health
          </dd>
        </div>

        <div className="veritas-subpanel p-3.5">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
            Last Telemetry Poll
          </dt>
          <dd className="mt-1 font-mono text-xs text-[#202824] tabular-nums">
            {formattedTime}
          </dd>
        </div>

        <div className="veritas-subpanel p-3.5">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
            Control Plane Build
          </dt>
          <dd className="mt-1 font-mono text-xs text-[#202824]">
            {healthData
              ? `${healthData.application} v${healthData.version}`
              : "Unavailable"}
          </dd>
        </div>

        <div className="veritas-subpanel p-3.5">
          <dt className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#69736D]">
            <Database aria-hidden="true" className="h-3.5 w-3.5 text-[#347A6A]" />
            <span>SQLite Persistence</span>
          </dt>
          <dd className="mt-1 font-mono text-xs text-[#202824]">
            {healthData?.database
              ? `${healthData.database.engine} (${healthData.database.status}) · schema ${healthData.database.schema_version || "n/a"}`
              : "Unavailable"}
          </dd>
        </div>
      </dl>

      <div className="mt-4 flex items-center gap-2 border-t border-[#E5E5DE] pt-3 text-xs text-[#929A94]">
        <Terminal aria-hidden="true" className="h-3.5 w-3.5 text-[#347A6A]" />
        <span>
          Strict localhost binding active; external outbound telemetry is disabled.
        </span>
      </div>
    </Panel>
  );
}
