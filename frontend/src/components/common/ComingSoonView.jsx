import { Clock, ShieldAlert } from "lucide-react";
import { StatusBadge } from "./StatusBadge.jsx";

/**
 * Clean enterprise placeholder view preserved for completeness.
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
      className="veritas-panel veritas-surface-border p-6 sm:p-8"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#E5E5DE] pb-6">
        <div className="flex items-start gap-4">
          <div className="rounded-lg border border-[#347A6A]/25 bg-[#E8F1ED] p-3 text-[#347A6A]">
            <Icon aria-hidden="true" className="h-6 w-6" />
          </div>
          <div>
            <h1
              id="module-heading"
              className="font-headline text-2xl font-medium tracking-tight text-[#202824]"
            >
              {title}
            </h1>
            <p className="mt-1 max-w-2xl text-sm leading-relaxed text-[#69736D]">
              {description}
            </p>
          </div>
        </div>
        <StatusBadge variant="neutral" label={`Scheduled · ${milestone}`} />
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <div className="veritas-subpanel p-5">
          <h2 className="text-sm font-semibold text-[#202824]">
            Planned Capabilities
          </h2>
          <ul className="mt-3 space-y-2.5 text-sm text-[#69736D]">
            {plannedCapabilities.map((item) => (
              <li key={item} className="flex items-start gap-2.5">
                <Clock
                  aria-hidden="true"
                  className="mt-0.5 h-4 w-4 shrink-0 text-[#347A6A]"
                />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="veritas-subpanel p-5">
          <h2 className="text-sm font-semibold text-[#202824]">
            Implementation Status
          </h2>
          <p className="mt-3 text-sm leading-relaxed text-[#69736D]">
            This placeholder component keeps navigation boundaries transparent without
            simulated security events or mock cryptographic operations.
          </p>
          <p className="mt-3 font-mono text-xs text-[#929A94]">
            Target schedule: {milestone}
          </p>
        </div>
      </div>
    </section>
  );
}
