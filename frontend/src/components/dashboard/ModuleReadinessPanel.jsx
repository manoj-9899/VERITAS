import { Layers } from "lucide-react";
import { StatusBadge } from "../common/StatusBadge.jsx";

/**
 * Displays backend-reported subsystem readiness across planned VERITAS milestones.
 */
export function ModuleReadinessPanel({ infoData, connectionState }) {
  const modules = infoData?.modules || [];

  return (
    <section
      aria-labelledby="module-readiness-heading"
      className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-6"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-2.5">
          <Layers aria-hidden="true" className="h-5 w-5 text-sky-400" />
          <h2
            id="module-readiness-heading"
            className="text-base font-semibold text-slate-100"
          >
            Platform Subsystem Readiness
          </h2>
        </div>
        <span className="font-mono text-xs text-slate-400">
          /api/system/info
        </span>
      </div>

      {modules.length === 0 ? (
        <p className="mt-4 text-sm text-slate-400">
          {connectionState === "checking"
            ? "Querying backend subsystem inventory..."
            : "Subsystem inventory unavailable while backend is disconnected."}
        </p>
      ) : (
        <ul className="mt-4 grid gap-3 md:grid-cols-2">
          {modules.map((mod) => (
            <li
              key={mod.key}
              className="rounded-lg border border-slate-800/90 bg-slate-950/60 p-4"
            >
              <div className="flex items-start justify-between gap-3">
                <div>
                  <p className="text-sm font-semibold text-slate-100">
                    {mod.name}
                  </p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-400">
                    {mod.description}
                  </p>
                </div>
                <StatusBadge
                  variant={mod.status === "active" ? "active" : "neutral"}
                  label={
                    mod.status === "active"
                      ? "Active"
                      : `Coming soon · ${mod.milestone}`
                  }
                  className="shrink-0"
                />
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
