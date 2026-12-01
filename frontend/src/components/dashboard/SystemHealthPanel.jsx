import { AlertTriangle, Database, Server, Terminal } from "lucide-react";
import { ENV } from "../../config/env.js";
import { StatusBadge } from "../common/StatusBadge.jsx";

/**
 * Displays live /api/system/health response details or actionable recovery steps
 * when the local FastAPI backend is offline.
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

  return (
    <section
      aria-labelledby="system-health-heading"
      className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-6"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-2.5">
          <Server aria-hidden="true" className="h-5 w-5 text-sky-400" />
          <h2
            id="system-health-heading"
            className="text-base font-semibold text-slate-100"
          >
            System Health &amp; API Telemetry
          </h2>
        </div>
        <StatusBadge
          variant={connectionState}
          label={
            connectionState === "connected"
              ? "Connected"
              : connectionState === "checking"
                ? "Checking"
                : "Disconnected"
          }
        />
      </div>

      {connectionState === "disconnected" && error && (
        <div
          role="alert"
          className="mt-4 rounded-lg border border-rose-500/30 bg-rose-950/30 p-4 text-sm text-rose-200"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle
              aria-hidden="true"
              className="mt-0.5 h-4 w-4 shrink-0 text-rose-400"
            />
            <div className="min-w-0 flex-1">
              <p className="font-medium text-rose-100">{error.message}</p>
              <p className="mt-2 text-xs text-rose-200/80">
                Start the local FastAPI server from the repository root:
              </p>
              <pre className="mt-2 overflow-x-auto rounded border border-rose-500/20 bg-slate-950/80 px-3 py-2 font-mono text-xs text-slate-200">
                .venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000
              </pre>
            </div>
          </div>
        </div>
      )}

      <dl className="mt-5 grid gap-3 sm:grid-cols-2">
        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="text-xs font-medium text-slate-400">API Endpoint</dt>
          <dd className="mt-1 truncate font-mono text-xs text-slate-200">
            {ENV.API_BASE_URL}/api/system/health
          </dd>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="text-xs font-medium text-slate-400">Last Check</dt>
          <dd className="mt-1 font-mono text-xs text-slate-200">
            {formattedTime}
          </dd>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="text-xs font-medium text-slate-400">
            Application &amp; Version
          </dt>
          <dd className="mt-1 font-mono text-xs text-slate-200">
            {healthData
              ? `${healthData.application} v${healthData.version}`
              : "Unavailable"}
          </dd>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="flex items-center gap-1.5 text-xs font-medium text-slate-400">
            <Database aria-hidden="true" className="h-3.5 w-3.5 text-sky-400" />
            <span>SQLite Storage</span>
          </dt>
          <dd className="mt-1 font-mono text-xs text-slate-200">
            {healthData?.database
              ? `${healthData.database.status} (${healthData.database.engine}, schema ${healthData.database.schema_version ?? "n/a"})`
              : "Unavailable"}
          </dd>
        </div>
      </dl>

      {healthData && (
        <div className="mt-4 rounded-lg border border-slate-800/80 bg-slate-950/70 p-3.5">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-400">
            <Terminal aria-hidden="true" className="h-3.5 w-3.5 text-sky-400" />
            <span>Live Health Payload</span>
          </div>
          <pre className="mt-2 overflow-x-auto font-mono text-xs leading-relaxed text-sky-200/90">
            {JSON.stringify(healthData, null, 2)}
          </pre>
        </div>
      )}
    </section>
  );
}
