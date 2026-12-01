import { Clock3, ShieldCheck } from "lucide-react";

/**
 * Summary panel directing operators to live forensic and API audit endpoints.
 */
export function RecentActivityPanel() {
  return (
    <section
      aria-labelledby="recent-activity-heading"
      className="veritas-surface-border flex flex-col justify-between rounded-xl border border-slate-800 bg-[#0c1220] p-6"
    >
      <div>
        <div className="flex items-center justify-between gap-3 border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2.5">
            <Clock3 aria-hidden="true" className="h-5 w-5 text-sky-400" />
            <h2
              id="recent-activity-heading"
              className="text-base font-semibold text-slate-100"
            >
              Operational Endpoints
            </h2>
          </div>
          <span className="font-mono text-xs text-slate-400">Audit &amp; Forensics</span>
        </div>

        <div className="mt-6 rounded-lg border border-dashed border-slate-700/80 bg-slate-950/50 px-5 py-8 text-center">
          <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-full border border-slate-800 bg-slate-900 text-sky-400">
            <ShieldCheck aria-hidden="true" className="h-5 w-5" />
          </div>
          <h3 className="mt-3 text-sm font-semibold text-slate-200">
            Live Cryptographic &amp; Ledger APIs Active
          </h3>
          <p className="mx-auto mt-1.5 max-w-sm text-xs leading-relaxed text-slate-400">
            Use the Investigator Console to run leak attributions and inspect
            ledger quorum proofs, or explore all backend REST routes via the
            local OpenAPI documentation.
          </p>
        </div>
      </div>

      <p className="mt-5 border-t border-slate-800/80 pt-3 font-mono text-[11px] text-slate-500">
        Integrity policy: provenance and validator records are never simulated.
      </p>
    </section>
  );
}
