import { Settings as SettingsIcon } from "lucide-react";
import { StatusBadge } from "../components/common/StatusBadge.jsx";
import { ENV } from "../config/env.js";

/**
 * Settings page showing live frontend configuration and upcoming Milestone controls.
 */
export function SettingsPage({ connectionState, healthData }) {
  return (
    <div className="space-y-6">
      <section
        aria-labelledby="settings-heading"
        className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-6"
      >
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-5">
          <div className="flex items-start gap-3">
            <div className="rounded-lg border border-sky-500/20 bg-sky-500/10 p-2.5 text-sky-400">
              <SettingsIcon aria-hidden="true" className="h-5 w-5" />
            </div>
            <div>
              <h1
                id="settings-heading"
                className="text-xl font-semibold text-slate-100"
              >
                Platform Configuration
              </h1>
              <p className="mt-1 text-sm text-slate-400">
                Active local runtime settings for the VERITAS web console.
              </p>
            </div>
          </div>
          <StatusBadge
            variant={connectionState}
            label={
              connectionState === "connected"
                ? "Backend Reachable"
                : connectionState === "checking"
                  ? "Checking Backend"
                  : "Backend Disconnected"
            }
          />
        </div>

        <dl className="mt-5 grid gap-4 sm:grid-cols-2">
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <dt className="text-xs font-medium text-slate-400">
              Configured API Base URL
            </dt>
            <dd className="mt-1 font-mono text-sm text-slate-200">
              {ENV.API_BASE_URL}
            </dd>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <dt className="text-xs font-medium text-slate-400">
              Runtime Mode
            </dt>
            <dd className="mt-1 font-mono text-sm text-slate-200">
              {healthData?.mode || "offline (default)"}
            </dd>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <dt className="text-xs font-medium text-slate-400">
              Health Poll Interval
            </dt>
            <dd className="mt-1 font-mono text-sm text-slate-200">
              {ENV.HEALTH_POLL_INTERVAL_MS / 1000}s
            </dd>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <dt className="text-xs font-medium text-slate-400">
              Security Policy &amp; Binding
            </dt>
            <dd className="mt-1 text-sm text-slate-300">
              Services bound strictly to 127.0.0.1 with 3-of-4 ML-DSA-65 ledger quorum and
              metadata-only investigation retention.
            </dd>
          </div>
        </dl>
      </section>
    </div>
  );
}
