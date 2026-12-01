import { Clock, ShieldAlert } from "lucide-react";
import { StatusBadge } from "./StatusBadge.jsx";

/**
 * Clean enterprise placeholder view for modules scheduled in upcoming milestones.
 */
export function ComingSoonView({
  title,
  milestone,
  description,
  plannedCapabilities = [],
  icon: Icon = ShieldAlert,
}) {
  return (
    <section
      aria-labelledby="module-heading"
      className="veritas-surface-border rounded-xl border border-slate-800 bg-[#0c1220] p-6 sm:p-8"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-6">
        <div className="flex items-start gap-4">
          <div className="rounded-xl border border-sky-500/20 bg-sky-500/10 p-3 text-sky-400">
            <Icon aria-hidden="true" className="h-6 w-6" />
          </div>
          <div>
            <h1
              id="module-heading"
              className="text-xl font-semibold tracking-tight text-slate-100"
            >
              {title}
            </h1>
            <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-400">
              {description}
            </p>
          </div>
        </div>
        <StatusBadge variant="neutral" label={`Coming soon · ${milestone}`} />
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-800/90 bg-slate-950/60 p-5">
          <h2 className="text-sm font-semibold text-slate-200">
            Planned Capabilities
          </h2>
          <ul className="mt-3 space-y-2.5 text-sm text-slate-400">
            {plannedCapabilities.map((item) => (
              <li key={item} className="flex items-start gap-2.5">
                <Clock
                  aria-hidden="true"
                  className="mt-0.5 h-4 w-4 shrink-0 text-sky-400"
                />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="rounded-lg border border-slate-800/90 bg-slate-950/60 p-5">
          <h2 className="text-sm font-semibold text-slate-200">
            Implementation Status
          </h2>
          <p className="mt-3 text-sm leading-relaxed text-slate-400">
            This module is intentionally inactive in Milestone 1 so the platform
            foundation stays clean, verifiable, and free of simulated security
            events or mock cryptographic operations.
          </p>
          <p className="mt-3 font-mono text-xs text-slate-500">
            Target schedule: {milestone} (see docs/implementation_roadmap.md)
          </p>
        </div>
      </div>
    </section>
  );
}
